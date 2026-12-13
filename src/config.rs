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
    pub console: ConsoleConfig,
}

/// The owner's console: certificate requests, the signer's queue, mesh
/// enrolment and Prometheus metrics. Each part is off until its settings
/// are present.
#[derive(Debug, Clone, Default)]
pub struct ConsoleConfig {
    /// EQUUS_DATA_DIR: where requests.json and audit.log live (default: the
    /// directory of EQUUS_DB).
    pub data_dir: PathBuf,
    /// EQUUS_AUDIT_MAX_BYTES (default 10 MiB): audit.log moves to
    /// audit.log.1 at this size.
    pub audit_max_bytes: u64,
    /// EQUUS_SIGNER_TOKEN_FILE (or EQUUS_SIGNER_TOKEN): the bearer token of
    /// the certificate signer, `service:signer` in the policy.
    pub signer_token: Option<String>,
    /// EQUUS_METRICS_TOKEN_FILE (or EQUUS_METRICS_TOKEN): the bearer token
    /// Prometheus scrapes /metrics with, `service:metrics` in the policy.
    pub metrics_token: Option<String>,
    /// EQUUS_TRUSTED_PROXY: addresses or CIDRs of a reverse proxy. Only a
    /// request from one of them has its client address taken from the
    /// rightmost X-Forwarded-For entry.
    pub trusted_proxy: Vec<Cidr>,
    /// EQUUS_ENROLL_CLIENT_ID (default `mwctl`): the client an enrolment
    /// token must have been issued to.
    pub enroll_client_id: String,
    /// EQUUS_ENROLL_AUDIENCE (default: the OIDC client id): the audience an
    /// enrolment token must carry.
    pub enroll_audience: Option<String>,
    /// EQUUS_ENROLL_RATE_BURST and EQUUS_ENROLL_RATE_PER_MIN (default 10
    /// each): attempts per client address.
    pub enroll_burst: u32,
    pub enroll_per_min: u32,
    /// EQUUS_ROUTER_NAMES: the DNS names a `router` certificate may carry,
    /// comma-separated. Empty refuses the profile.
    pub router_names: Vec<String>,
    /// EQUUS_MW_PKI_BIN, EQUUS_MW_PKI_KEY, EQUUS_MW_PKI_CA: the mesh CA
    /// tool, the CA key's label on its token and the CA certificate (PEM).
    /// Enrolment answers 503 until all three are set.
    pub pki_bin: Option<PathBuf>,
    pub pki_key: Option<String>,
    pub pki_ca: Option<PathBuf>,
    /// EQUUS_NATS_MONITOR_URL: a NATS server's monitoring port, for the
    /// broker view (/api/channels) and the pubsub_* metrics.
    pub nats_monitor: Option<url::Url>,
    /// EQUUS_GRAFANA_URL and EQUUS_GRAFANA_DASHBOARD: panels the page embeds.
    pub grafana_url: Option<url::Url>,
    pub grafana_dashboard: Option<String>,
    /// Hardware target descriptions, one TOML file each (fleet.rs).
    pub targets_dir: Option<PathBuf>,
    /// How often the fleet is scanned; None: never.
    pub fleet_scan: Option<std::time::Duration>,
}

/// An address block: one address, or `address/bits`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Cidr {
    addr: std::net::IpAddr,
    bits: u8,
}

impl Cidr {
    pub fn parse(s: &str) -> Result<Cidr, String> {
        let (a, bits) = match s.split_once('/') {
            Some((a, b)) => (a, Some(b)),
            None => (s, None),
        };
        let addr: std::net::IpAddr = a.trim().parse().map_err(|_| format!("not an address: {s}"))?;
        let max = if addr.is_ipv4() { 32 } else { 128 };
        let bits = match bits {
            Some(b) => b.trim().parse::<u8>().ok().filter(|b| *b <= max).ok_or_else(|| format!("bad prefix length: {s}"))?,
            None => max,
        };
        // `contains` sees an IPv4-mapped peer (::ffff:a.b.c.d) as the IPv4
        // address it is, so a block written in that form is the IPv4 block.
        if let std::net::IpAddr::V6(v6) = addr {
            if let Some(v4) = v6.to_ipv4_mapped() {
                if bits < 96 {
                    return Err(format!("an IPv4-mapped block is /96 or longer (write the IPv4 block): {s}"));
                }
                return Ok(Cidr { addr: std::net::IpAddr::V4(v4), bits: bits - 96 });
            }
        }
        Ok(Cidr { addr, bits })
    }

    pub fn contains(&self, ip: std::net::IpAddr) -> bool {
        use std::net::IpAddr::{V4, V6};
        let ip = match ip {
            V6(v6) => v6.to_ipv4_mapped().map(V4).unwrap_or(V6(v6)),
            v4 => v4,
        };
        match (self.addr, ip) {
            (V4(a), V4(b)) => {
                let mask = if self.bits == 0 { 0 } else { u32::MAX << (32 - u32::from(self.bits)) };
                u32::from(a) & mask == u32::from(b) & mask
            }
            (V6(a), V6(b)) => {
                let mask = if self.bits == 0 { 0 } else { u128::MAX << (128 - u32::from(self.bits)) };
                u128::from(a) & mask == u128::from(b) & mask
            }
            _ => false,
        }
    }
}

fn list(k: &str) -> Vec<String> {
    var(k).map(|s| s.split(',').map(|n| n.trim().to_string()).filter(|n| !n.is_empty()).collect()).unwrap_or_default()
}

/// A secret from NAME_FILE (preferred) or NAME.
fn secret(name: &str) -> Result<Option<String>, String> {
    match (var(&format!("{name}_FILE")), var(name)) {
        (Some(f), _) => {
            let v = std::fs::read_to_string(&f).map_err(|e| format!("{name}_FILE={f}: {e}"))?;
            Ok(Some(v.trim_end_matches(['\r', '\n']).to_string()).filter(|v| !v.is_empty()))
        }
        (None, v) => Ok(v),
    }
}

fn number<T: std::str::FromStr>(k: &str, default: T) -> Result<T, String> {
    match var(k) {
        Some(v) => v.parse().map_err(|_| format!("{k}={v} is not a number")),
        None => Ok(default),
    }
}

fn http_url(k: &str) -> Result<Option<url::Url>, String> {
    match var(k) {
        None => Ok(None),
        Some(s) => {
            let u = url::Url::parse(&s).map_err(|e| format!("{k}={s}: {e}"))?;
            if !matches!(u.scheme(), "http" | "https") {
                return Err(format!("{k}={s}: want http:// or https://"));
            }
            Ok(Some(u))
        }
    }
}

impl ConsoleConfig {
    fn from_env(db: &std::path::Path) -> Result<ConsoleConfig, String> {
        let data_dir = match var("EQUUS_DATA_DIR") {
            Some(d) => PathBuf::from(d),
            None => db.parent().filter(|d| !d.as_os_str().is_empty()).map(PathBuf::from).unwrap_or_else(|| ".".into()),
        };
        Ok(ConsoleConfig {
            data_dir,
            audit_max_bytes: number("EQUUS_AUDIT_MAX_BYTES", 10 * 1024 * 1024)?,
            signer_token: secret("EQUUS_SIGNER_TOKEN")?,
            metrics_token: secret("EQUUS_METRICS_TOKEN")?,
            trusted_proxy: list("EQUUS_TRUSTED_PROXY")
                .iter()
                .map(|s| Cidr::parse(s).map_err(|e| format!("EQUUS_TRUSTED_PROXY: {e}")))
                .collect::<Result<_, _>>()?,
            enroll_client_id: var("EQUUS_ENROLL_CLIENT_ID").unwrap_or_else(|| "mwctl".into()),
            enroll_audience: var("EQUUS_ENROLL_AUDIENCE"),
            enroll_burst: number("EQUUS_ENROLL_RATE_BURST", 10)?,
            enroll_per_min: number("EQUUS_ENROLL_RATE_PER_MIN", 10)?,
            router_names: list("EQUUS_ROUTER_NAMES"),
            pki_bin: var("EQUUS_MW_PKI_BIN").map(Into::into),
            pki_key: var("EQUUS_MW_PKI_KEY"),
            pki_ca: var("EQUUS_MW_PKI_CA").map(Into::into),
            nats_monitor: http_url("EQUUS_NATS_MONITOR_URL")?,
            grafana_url: http_url("EQUUS_GRAFANA_URL")?,
            grafana_dashboard: var("EQUUS_GRAFANA_DASHBOARD"),
            targets_dir: var("EQUUS_TARGETS_DIR").map(Into::into),
            fleet_scan: match number::<u64>("EQUUS_FLEET_SCAN_SECS", 15)? {
                0 => None,
                n => Some(std::time::Duration::from_secs(n.max(2))),
            },
        })
    }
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
        let db: PathBuf = var("EQUUS_DB").unwrap_or_else(|| "/var/lib/equus-express/equus.db".into()).into();
        Ok(Config {
            console: ConsoleConfig::from_env(&db)?,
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
            db,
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
            pkcs11: Pkcs11Config { module: required("EQUUS_PKCS11_MODULE")?.into(), token: var("EQUUS_PKCS11_TOKEN"), pin, so_pin },
        })
    }
}

#[cfg(test)]
mod tests {
    use super::Cidr;

    #[test]
    fn an_address_block_holds_its_addresses_and_no_others() {
        let c = Cidr::parse("10.42.0.0/16").unwrap();
        assert!(c.contains("10.42.3.7".parse().unwrap()));
        assert!(!c.contains("10.43.0.1".parse().unwrap()));
        assert!(c.contains("::ffff:10.42.0.9".parse().unwrap()), "an IPv4-mapped peer");
        let one = Cidr::parse("192.0.2.7").unwrap();
        assert!(one.contains("192.0.2.7".parse().unwrap()) && !one.contains("192.0.2.8".parse().unwrap()));
        let v6 = Cidr::parse("fd00::/8").unwrap();
        assert!(v6.contains("fd12::1".parse().unwrap()) && !v6.contains("fe80::1".parse().unwrap()));
        assert!(Cidr::parse("0.0.0.0/0").unwrap().contains("203.0.113.9".parse().unwrap()));
        for bad in ["traefik", "10.0.0.0/33", "10.0.0.0/x", ""] {
            assert!(Cidr::parse(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn an_ipv4_mapped_block_is_the_ipv4_block() {
        // Found by fuzzing: a proxy written as ::ffff:10.0.0.1 matched nobody,
        // not even itself, since peers are compared as IPv4.
        let one = Cidr::parse("::ffff:10.0.0.1").unwrap();
        assert_eq!(one, Cidr::parse("10.0.0.1/32").unwrap());
        assert!(one.contains("10.0.0.1".parse().unwrap()) && one.contains("::ffff:10.0.0.1".parse().unwrap()));
        assert!(!one.contains("10.0.0.2".parse().unwrap()));
        let net = Cidr::parse("::ffff:10.42.0.0/112").unwrap();
        assert_eq!(net, Cidr::parse("10.42.0.0/16").unwrap());
        assert!(net.contains("::ffff:10.42.7.1".parse().unwrap()) && !net.contains("10.43.0.1".parse().unwrap()));
        // Shorter than /96 it would reach outside the IPv4 space.
        assert!(Cidr::parse("::ffff:10.0.0.0/95").is_err());
        assert!(Cidr::parse("::/0").unwrap().contains("fe80::1".parse().unwrap()));
    }
}
