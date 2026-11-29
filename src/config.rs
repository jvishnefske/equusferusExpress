//! Settings, all from the environment. Nothing here names a deployment: the
//! identity provider, the upstreams and the token are whatever the
//! environment says, and a feature whose settings are absent is off.

use std::env;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::time::Duration;

#[derive(Debug, Clone)]
pub struct Config {
    /// EQUUS_LISTEN: the one port (default 0.0.0.0:8443).
    pub listen: SocketAddr,
    /// EQUUS_PUBLIC_URL: how browsers reach this server (the OIDC redirect
    /// URI is <public>/auth/callback, and the Origin cookie requests must
    /// carry). Required with OIDC.
    pub public_url: Option<url::Url>,
    /// EQUUS_TLS_CERT / EQUUS_TLS_KEY: the server's certificate chain and key (PEM).
    pub tls_cert: PathBuf,
    pub tls_key: PathBuf,
    /// EQUUS_CLIENT_CA: the CA bundle (PEM) device certificates chain to.
    /// Without it no client certificate is asked for.
    pub client_ca: Option<PathBuf>,
    /// EQUUS_PROXY_CA / EQUUS_PROXY_NAMES: a TLS-terminating proxy that does
    /// the device mTLS and forwards the certificate (Traefik's
    /// passTLSClientCert). The proxy's own client certificate chains to the
    /// CA and its CN is one of the names; only then is
    /// X-Forwarded-Tls-Client-Cert read.
    pub proxy_ca: Option<PathBuf>,
    pub proxy_names: Vec<String>,
    pub oidc: Option<OidcConfig>,
    /// EQUUS_POLICY: the access policy (TOML). Required: no policy, no access.
    pub policy: PathBuf,
    /// EQUUS_DB: the device registry (SQLite).
    pub db: PathBuf,
    /// EQUUS_ZENOH_CONNECT: zenohd endpoint(s), comma-separated (e.g.
    /// tcp/127.0.0.1:7447). Without it /zenoh answers 503.
    pub zenoh_connect: Vec<String>,
    /// EQUUS_ROSBRIDGE_URL: rosbridge_server's WebSocket (ws://...). Without
    /// it /ros answers 503.
    pub rosbridge: Option<url::Url>,
    pub pkcs11: Pkcs11Config,
    /// EQUUS_OTLP_ENDPOINT / EQUUS_OTLP_HEADERS: where SenML readings go as
    /// OpenTelemetry metrics (OTLP/HTTP). Without it they are only kept as
    /// the latest value per sensor.
    pub otlp: Option<crate::otlp::OtlpConfig>,
}

#[derive(Debug, Clone)]
pub struct OidcConfig {
    /// EQUUS_OIDC_ISSUER: the issuer; its discovery document is
    /// <issuer>/.well-known/openid-configuration.
    pub issuer: String,
    /// EQUUS_OIDC_CLIENT_ID, EQUUS_OIDC_CLIENT_SECRET (a confidential
    /// client; PKCE is used either way).
    pub client_id: String,
    pub client_secret: Option<String>,
    /// EQUUS_OIDC_AUDIENCE: the `aud` bearer tokens must carry (default:
    /// the client id).
    pub audience: String,
    /// EQUUS_OIDC_SCOPES (default "openid profile email").
    pub scopes: String,
    /// EQUUS_OIDC_GROUPS_CLAIM (default "groups"): the claim policy
    /// `group:` rules match. Dotted paths reach into objects
    /// (realm_access.roles).
    pub groups_claim: String,
    /// EQUUS_SESSION_HOURS (default 8): how long a browser login lasts.
    pub session_lifetime: Duration,
}

#[derive(Debug, Clone)]
pub struct Pkcs11Config {
    /// EQUUS_PKCS11_MODULE: the token's PKCS#11 module (tpm2-pkcs11,
    /// YubiHSM, SoftHSM...). Required: keys live in a token or nowhere.
    pub module: PathBuf,
    /// EQUUS_PKCS11_TOKEN: the token label (default: the only initialised one).
    pub token: Option<String>,
    /// EQUUS_PKCS11_PIN_FILE (preferred) or EQUUS_PKCS11_PIN.
    pub pin: String,
    /// EQUUS_PKCS11_SO_PIN_FILE (preferred) or EQUUS_PKCS11_SO_PIN: when set,
    /// a token labelled EQUUS_PKCS11_TOKEN that doesn't exist yet is
    /// initialised in a free slot with this SO PIN and the user PIN above
    /// (SoftHSM; a token that can't be initialised this way is unaffected).
    pub so_pin: Option<String>,
}

fn var(k: &str) -> Option<String> {
    env::var(k).ok().map(|v| v.trim().to_string()).filter(|v| !v.is_empty())
}

fn required(k: &str) -> Result<String, String> {
    var(k).ok_or_else(|| format!("{k} is not set"))
}

impl Config {
    pub fn from_env() -> Result<Config, String> {
        let listen = match var("EQUUS_LISTEN") {
            Some(s) => s.parse().map_err(|_| format!("EQUUS_LISTEN={s} is not host:port"))?,
            None => "0.0.0.0:8443".parse().unwrap(),
        };
        let public_url = match var("EQUUS_PUBLIC_URL") {
            Some(s) => {
                let u = url::Url::parse(&s).map_err(|e| format!("EQUUS_PUBLIC_URL={s}: {e}"))?;
                if u.scheme() != "https" && u.host_str() != Some("localhost") {
                    return Err(format!("EQUUS_PUBLIC_URL={s} must be https"));
                }
                Some(u)
            }
            None => None,
        };
        let oidc = match var("EQUUS_OIDC_ISSUER") {
            None => None,
            Some(issuer) => {
                let client_id = required("EQUUS_OIDC_CLIENT_ID")?;
                if public_url.is_none() {
                    return Err("EQUUS_OIDC_ISSUER needs EQUUS_PUBLIC_URL (the redirect URI)".into());
                }
                let hours: u64 = match var("EQUUS_SESSION_HOURS") {
                    Some(h) => h.parse().map_err(|_| format!("EQUUS_SESSION_HOURS={h} is not a number"))?,
                    None => 8,
                };
                Some(OidcConfig {
                    issuer: issuer.trim_end_matches('/').to_string(),
                    audience: var("EQUUS_OIDC_AUDIENCE").unwrap_or_else(|| client_id.clone()),
                    client_id,
                    client_secret: var("EQUUS_OIDC_CLIENT_SECRET"),
                    scopes: var("EQUUS_OIDC_SCOPES").unwrap_or_else(|| "openid profile email".into()),
                    groups_claim: var("EQUUS_OIDC_GROUPS_CLAIM").unwrap_or_else(|| "groups".into()),
                    session_lifetime: Duration::from_secs(hours.clamp(1, 24 * 30) * 3600),
                })
            }
        };
        let pin = match (var("EQUUS_PKCS11_PIN_FILE"), var("EQUUS_PKCS11_PIN")) {
            (Some(f), _) => std::fs::read_to_string(&f)
                .map_err(|e| format!("EQUUS_PKCS11_PIN_FILE={f}: {e}"))?
                .trim_end_matches(['\r', '\n'])
                .to_string(),
            (None, Some(p)) => p,
            (None, None) => return Err("EQUUS_PKCS11_PIN_FILE (or EQUUS_PKCS11_PIN) is not set".into()),
        };
        let so_pin = match (var("EQUUS_PKCS11_SO_PIN_FILE"), var("EQUUS_PKCS11_SO_PIN")) {
            (Some(f), _) => Some(
                std::fs::read_to_string(&f)
                    .map_err(|e| format!("EQUUS_PKCS11_SO_PIN_FILE={f}: {e}"))?
                    .trim_end_matches(['\r', '\n'])
                    .to_string(),
            ),
            (None, so) => so,
        };
        if so_pin.is_some() && var("EQUUS_PKCS11_TOKEN").is_none() {
            return Err("EQUUS_PKCS11_SO_PIN needs EQUUS_PKCS11_TOKEN (the label to initialise)".into());
        }
        let rosbridge = match var("EQUUS_ROSBRIDGE_URL") {
            Some(s) => {
                let u = url::Url::parse(&s).map_err(|e| format!("EQUUS_ROSBRIDGE_URL={s}: {e}"))?;
                if u.scheme() != "ws" {
                    return Err(format!("EQUUS_ROSBRIDGE_URL={s}: want ws:// (a loopback or in-cluster rosbridge)"));
                }
                Some(u)
            }
            None => None,
        };
        Ok(Config {
            listen,
            public_url,
            tls_cert: required("EQUUS_TLS_CERT")?.into(),
            tls_key: required("EQUUS_TLS_KEY")?.into(),
            client_ca: var("EQUUS_CLIENT_CA").map(Into::into),
            proxy_ca: var("EQUUS_PROXY_CA").map(Into::into),
            proxy_names: var("EQUUS_PROXY_NAMES")
                .map(|s| s.split(',').map(|n| n.trim().to_string()).filter(|n| !n.is_empty()).collect())
                .unwrap_or_default(),
            oidc,
            policy: required("EQUUS_POLICY")?.into(),
            db: var("EQUUS_DB").unwrap_or_else(|| "/var/lib/equus-express/equus.db".into()).into(),
            zenoh_connect: var("EQUUS_ZENOH_CONNECT")
                .map(|s| s.split(',').map(|e| e.trim().to_string()).filter(|e| !e.is_empty()).collect())
                .unwrap_or_default(),
            rosbridge,
            otlp: match var("EQUUS_OTLP_ENDPOINT") {
                Some(e) => Some(crate::otlp::OtlpConfig {
                    url: crate::otlp::metrics_url(&e)?,
                    headers: crate::otlp::parse_headers(&var("EQUUS_OTLP_HEADERS").unwrap_or_default())?,
                }),
                None => None,
            },
            pkcs11: Pkcs11Config {
                module: required("EQUUS_PKCS11_MODULE")?.into(),
                token: var("EQUUS_PKCS11_TOKEN"),
                pin,
                so_pin,
            },
        })
    }
}
