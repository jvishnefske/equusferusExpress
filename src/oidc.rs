//! OpenID Connect against whatever issuer EQUUS_OIDC_ISSUER names: its
//! discovery document says where to send people and where its keys are.
//!
//! * Browsers: authorization code with PKCE (S256) and a nonce, then a
//!   server-side session behind an HttpOnly, Secure, SameSite=Lax cookie.
//! * API clients: `Authorization: Bearer <JWT>`, checked against the
//!   issuer's JWKS (signature, `iss`, `aud`, `exp`, `nbf`). Opaque access
//!   tokens are not accepted: there is nothing here to introspect them with.
//!
//! Only asymmetric algorithms are accepted (RS*, PS*, ES256/384, EdDSA): an
//! HMAC token would be forgeable with the public key as the secret.

use crate::config::OidcConfig;
use crate::identity::User;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use jsonwebtoken::jwk::JwkSet;
use jsonwebtoken::{Algorithm, DecodingKey, Validation};
use rand::RngCore;
use serde::Deserialize;
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::sync::{Mutex, RwLock};
use std::time::{Duration, Instant};

const ALGS: [Algorithm; 9] = [
    Algorithm::RS256,
    Algorithm::RS384,
    Algorithm::RS512,
    Algorithm::PS256,
    Algorithm::PS384,
    Algorithm::PS512,
    Algorithm::ES256,
    Algorithm::ES384,
    Algorithm::EdDSA,
];
const JWKS_MIN_REFRESH: Duration = Duration::from_secs(60);
const LOGIN_TTL: Duration = Duration::from_secs(600);
const MAX_PENDING: usize = 10_000;
pub const SESSION_COOKIE: &str = "equus_session";
/// Ties a login's callback to the browser that started it (login CSRF).
pub const LOGIN_COOKIE: &str = "equus_login";

#[derive(Debug, Clone, Deserialize)]
pub struct Discovery {
    pub issuer: String,
    pub authorization_endpoint: String,
    pub token_endpoint: String,
    pub jwks_uri: String,
    #[serde(default)]
    pub end_session_endpoint: Option<String>,
    #[serde(default)]
    pub code_challenge_methods_supported: Option<Vec<String>>,
}

struct Pending {
    /// SHA-256 of the login cookie's value.
    binding: [u8; 32],
    verifier: String,
    nonce: String,
    next: String,
    at: Instant,
}

struct Keys {
    fetched: Instant,
    keys: Vec<(Option<String>, DecodingKey, Option<Algorithm>)>,
}

pub struct Oidc {
    cfg: OidcConfig,
    pub discovery: Discovery,
    redirect_uri: String,
    post_logout: String,
    http: reqwest::Client,
    keys: RwLock<Keys>,
    pending: Mutex<HashMap<String, Pending>>,
    sessions: Mutex<HashMap<String, (User, Instant)>>,
}

pub fn random_token() -> String {
    let mut b = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut b);
    URL_SAFE_NO_PAD.encode(b)
}

fn alg_of(jwk_alg: Option<jsonwebtoken::jwk::KeyAlgorithm>) -> Option<Algorithm> {
    use jsonwebtoken::jwk::KeyAlgorithm as K;
    Some(match jwk_alg? {
        K::RS256 => Algorithm::RS256,
        K::RS384 => Algorithm::RS384,
        K::RS512 => Algorithm::RS512,
        K::PS256 => Algorithm::PS256,
        K::PS384 => Algorithm::PS384,
        K::PS512 => Algorithm::PS512,
        K::ES256 => Algorithm::ES256,
        K::ES384 => Algorithm::ES384,
        K::EdDSA => Algorithm::EdDSA,
        _ => return None,
    })
}

/// The JSON value at a dotted path (`realm_access.roles`).
fn claim<'a>(claims: &'a Value, path: &str) -> Option<&'a Value> {
    path.split('.').try_fold(claims, |v, k| v.get(k))
}

/// The claims of a verified token as a person.
pub fn user_from_claims(claims: &Value, groups_claim: &str, via: &'static str) -> Result<User, String> {
    let s = |k: &str| claims.get(k).and_then(Value::as_str).map(str::to_string);
    let sub = s("sub").ok_or("the token has no `sub`")?;
    let groups = match claim(claims, groups_claim) {
        Some(Value::Array(a)) => a.iter().filter_map(Value::as_str).map(str::to_string).collect(),
        Some(Value::String(g)) => g.split_whitespace().map(str::to_string).collect(),
        _ => Vec::new(),
    };
    // Policy may authorize by email, so only an address the issuer says it
    // verified is kept.
    let email = s("email").filter(|_| claims.get("email_verified").and_then(Value::as_bool) == Some(true));
    Ok(User { sub, email, name: s("name").or_else(|| s("preferred_username")), groups, via })
}

impl Oidc {
    pub async fn discover(cfg: OidcConfig, public_url: &url::Url) -> Result<Oidc, String> {
        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(15))
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .map_err(|e| e.to_string())?;
        let url = format!("{}/.well-known/openid-configuration", cfg.issuer);
        let discovery: Discovery = http
            .get(&url)
            .send()
            .await
            .and_then(|r| r.error_for_status())
            .map_err(|e| format!("{url}: {e}"))?
            .json()
            .await
            .map_err(|e| format!("{url}: {e}"))?;
        if discovery.issuer.trim_end_matches('/') != cfg.issuer {
            return Err(format!("{url} names issuer {:?}, not {:?}", discovery.issuer, cfg.issuer));
        }
        if let Some(m) = &discovery.code_challenge_methods_supported {
            if !m.iter().any(|x| x == "S256") {
                return Err("the issuer does not offer PKCE S256".into());
            }
        }
        let base = public_url.as_str().trim_end_matches('/');
        let me = Oidc {
            redirect_uri: format!("{base}/auth/callback"),
            post_logout: format!("{base}/"),
            cfg,
            discovery,
            http,
            keys: RwLock::new(Keys { fetched: Instant::now() - JWKS_MIN_REFRESH * 2, keys: vec![] }),
            pending: Mutex::new(HashMap::new()),
            sessions: Mutex::new(HashMap::new()),
        };
        me.refresh_keys().await?;
        Ok(me)
    }

    async fn refresh_keys(&self) -> Result<(), String> {
        let set: JwkSet = self
            .http
            .get(&self.discovery.jwks_uri)
            .send()
            .await
            .and_then(|r| r.error_for_status())
            .map_err(|e| format!("JWKS: {e}"))?
            .json()
            .await
            .map_err(|e| format!("JWKS: {e}"))?;
        let mut keys = Vec::new();
        for jwk in &set.keys {
            if let Ok(k) = DecodingKey::from_jwk(jwk) {
                keys.push((jwk.common.key_id.clone(), k, alg_of(jwk.common.key_algorithm)));
            }
        }
        if keys.is_empty() {
            return Err("the issuer's JWKS has no usable keys".into());
        }
        *self.keys.write().unwrap() = Keys { fetched: Instant::now(), keys };
        Ok(())
    }

    fn find_key(&self, kid: Option<&str>, alg: Algorithm) -> Option<DecodingKey> {
        let g = self.keys.read().unwrap();
        let fits = |a: &Option<Algorithm>| a.is_none_or(|a| a == alg);
        match kid {
            Some(kid) => g.keys.iter().find(|(k, _, a)| k.as_deref() == Some(kid) && fits(a)).map(|(_, k, _)| k.clone()),
            None => match g.keys.as_slice() {
                [(_, k, a)] if fits(a) => Some(k.clone()),
                _ => None,
            },
        }
    }

    /// Verifies a JWT from this issuer for `audience`.
    async fn verify(&self, token: &str, audience: &str) -> Result<Value, String> {
        let header = jsonwebtoken::decode_header(token).map_err(|e| format!("token header: {e}"))?;
        if !ALGS.contains(&header.alg) {
            return Err(format!("token algorithm {:?} is not accepted", header.alg));
        }
        let mut key = self.find_key(header.kid.as_deref(), header.alg);
        if key.is_none() && self.keys.read().unwrap().fetched.elapsed() >= JWKS_MIN_REFRESH {
            self.refresh_keys().await?; // the issuer may have rotated
            key = self.find_key(header.kid.as_deref(), header.alg);
        }
        let key = key.ok_or("no issuer key for the token's kid")?;
        let mut v = Validation::new(header.alg);
        v.set_issuer(&[self.discovery.issuer.as_str(), self.cfg.issuer.as_str()]);
        v.set_audience(&[audience]);
        v.set_required_spec_claims(&["exp", "iss", "aud", "sub"]);
        v.leeway = 60;
        v.validate_nbf = true;
        jsonwebtoken::decode::<Value>(token, &key, &v).map(|d| d.claims).map_err(|e| format!("token: {e}"))
    }

    pub async fn bearer(&self, token: &str) -> Result<User, String> {
        let claims = self.verify(token, &self.cfg.audience).await?;
        user_from_claims(&claims, &self.cfg.groups_claim, "bearer")
    }

    /// Where to send a browser to sign in, and the value of the login
    /// cookie to set on it; `next` is where it comes back to.
    pub fn login_url(&self, next: &str) -> Result<(String, String), String> {
        let (state, nonce, verifier, binding) = (random_token(), random_token(), random_token(), random_token());
        let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));
        {
            let mut p = self.pending.lock().unwrap();
            p.retain(|_, v| v.at.elapsed() < LOGIN_TTL);
            if p.len() >= MAX_PENDING {
                return Err("too many logins in progress".into());
            }
            let pending = Pending {
                binding: Sha256::digest(binding.as_bytes()).into(),
                verifier,
                nonce: nonce.clone(),
                next: safe_next(next),
                at: Instant::now(),
            };
            p.insert(state.clone(), pending);
        }
        let mut u = url::Url::parse(&self.discovery.authorization_endpoint).map_err(|e| e.to_string())?;
        u.query_pairs_mut()
            .append_pair("response_type", "code")
            .append_pair("client_id", &self.cfg.client_id)
            .append_pair("redirect_uri", &self.redirect_uri)
            .append_pair("scope", &self.cfg.scopes)
            .append_pair("state", &state)
            .append_pair("nonce", &nonce)
            .append_pair("code_challenge", &challenge)
            .append_pair("code_challenge_method", "S256");
        Ok((u.into(), binding))
    }

    /// Finishes a login: the code for tokens, the ID token checked (and its
    /// nonce), a session made. `binding` is the login cookie this browser
    /// sent: a callback from a browser that did not start the login (a
    /// forged one, carrying someone else's code) is refused. Returns
    /// (session id, where to go, lifetime).
    pub async fn callback(&self, code: &str, state: &str, binding: Option<&str>) -> Result<(String, String, Duration), String> {
        let p = self
            .pending
            .lock()
            .unwrap()
            .remove(state)
            .filter(|p| p.at.elapsed() < LOGIN_TTL)
            .ok_or("unknown or expired login (start again)")?;
        let sent: Option<[u8; 32]> = binding.map(|b| Sha256::digest(b.as_bytes()).into());
        if sent != Some(p.binding) {
            return Err("this browser did not start that login".into());
        }
        let form = [
            ("grant_type", "authorization_code"),
            ("code", code),
            ("redirect_uri", self.redirect_uri.as_str()),
            ("client_id", self.cfg.client_id.as_str()),
            ("code_verifier", p.verifier.as_str()),
        ];
        let mut req = self.http.post(&self.discovery.token_endpoint).form(&form);
        if let Some(secret) = &self.cfg.client_secret {
            req = req.basic_auth(&self.cfg.client_id, Some(secret));
        }
        let resp: Value = req
            .send()
            .await
            .map_err(|e| format!("token endpoint: {e}"))?
            .json()
            .await
            .map_err(|e| format!("token endpoint: {e}"))?;
        let id_token = resp.get("id_token").and_then(Value::as_str).ok_or_else(|| match resp.get("error") {
            Some(e) => format!("token endpoint: {e}"),
            None => "token endpoint returned no id_token".into(),
        })?;
        let claims = self.verify(id_token, &self.cfg.client_id).await?;
        if claims.get("nonce").and_then(Value::as_str) != Some(p.nonce.as_str()) {
            return Err("ID token nonce does not match this login".into());
        }
        let user = user_from_claims(&claims, &self.cfg.groups_claim, "session")?;
        // The session lasts EQUUS_SESSION_HOURS: ID tokens are often minutes
        // long, and what they vouch for is the login, which this records.
        let life = self.cfg.session_lifetime;
        let id = random_token();
        let mut s = self.sessions.lock().unwrap();
        s.retain(|_, (_, exp)| *exp > Instant::now());
        s.insert(id.clone(), (user, Instant::now() + life));
        Ok((id, p.next, life))
    }

    pub fn session(&self, id: &str) -> Option<User> {
        let s = self.sessions.lock().unwrap();
        s.get(id).filter(|(_, exp)| *exp > Instant::now()).map(|(u, _)| u.clone())
    }

    /// Ends a session; returns where to send the browser.
    pub fn logout(&self, id: Option<&str>) -> String {
        if let Some(id) = id {
            self.sessions.lock().unwrap().remove(id);
        }
        match &self.discovery.end_session_endpoint {
            Some(end) => match url::Url::parse(end) {
                Ok(mut u) => {
                    u.query_pairs_mut()
                        .append_pair("client_id", &self.cfg.client_id)
                        .append_pair("post_logout_redirect_uri", &self.post_logout);
                    u.into()
                }
                Err(_) => "/".into(),
            },
            None => "/".into(),
        }
    }
}

/// Only a path on this server: `/admin`, not `//evil`, `/\\evil` or
/// `/\t/evil` (browsers drop tabs and newlines, then see `//evil`). One
/// leading `/`, then only URL path and query characters.
pub fn safe_next(next: &str) -> String {
    let b = next.as_bytes();
    let ok = b.len() <= 512
        && b.first() == Some(&b'/')
        && !matches!(b.get(1), Some(b'/') | Some(b'\\'))
        && b.iter().all(|&c| c.is_ascii_alphanumeric() || b"/-._~%?=&+:@!$'()*,;".contains(&c))
        && !next.contains("://");
    if ok { next.to_string() } else { "/admin".into() }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn claims_become_a_user_with_groups_from_any_path() {
        let c = json!({"sub": "u1", "email": "a@x.org", "email_verified": true, "name": "A", "groups": ["admins", "ops"]});
        let u = user_from_claims(&c, "groups", "bearer").unwrap();
        assert_eq!((u.sub.as_str(), u.email.as_deref(), u.groups.len()), ("u1", Some("a@x.org"), 2));

        let kc = json!({"sub": "u2", "realm_access": {"roles": ["equus-admin"]}});
        assert_eq!(user_from_claims(&kc, "realm_access.roles", "bearer").unwrap().groups, ["equus-admin"]);

        let spaced = json!({"sub": "u3", "scope": "a b"});
        assert_eq!(user_from_claims(&spaced, "scope", "bearer").unwrap().groups, ["a", "b"]);

        assert!(user_from_claims(&json!({"email": "x"}), "groups", "bearer").is_err());
    }

    #[test]
    fn only_a_verified_email_is_kept() {
        for c in [
            json!({"sub": "u1", "email": "a@x.org", "email_verified": false}),
            json!({"sub": "u1", "email": "a@x.org"}),
            json!({"sub": "u1", "email": "a@x.org", "email_verified": "true"}),
        ] {
            assert_eq!(user_from_claims(&c, "groups", "bearer").unwrap().email, None, "{c}");
        }
    }

    #[test]
    fn next_stays_on_this_server() {
        assert_eq!(safe_next("/admin/keys"), "/admin/keys");
        assert_eq!(safe_next("/admin?tab=keys"), "/admin?tab=keys");
        for bad in ["//evil.example", "https://evil.example", "/\\evil", "evil", "/x?u=https://e",
                    "/\t/evil.example", "/\n/evil.example", "/ /evil", "/\r//evil", "/a\u{0}b", "/é"] {
            assert_eq!(safe_next(bad), "/admin", "{bad}");
        }
    }
}
