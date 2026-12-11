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
    /// RFC 7662; enrolment checks an operator's token with it.
    #[serde(default)]
    pub introspection_endpoint: Option<String>,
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

/// Why a login's callback failed.
#[derive(Debug)]
pub enum LoginError {
    /// The callback does not belong to a login this browser started.
    State(&'static str),
    /// The issuer would not exchange the code.
    Exchange(String),
    /// The ID token is not one for this login.
    Token(String),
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

    /// Whether `state` belongs to a login this browser (`binding`) started:
    /// None when either is missing or the login is unknown. Changes nothing.
    pub fn login_matches(&self, state: Option<&str>, binding: Option<&str>) -> Option<bool> {
        let (state, binding) = (state?, binding?);
        let p = self.pending.lock().unwrap();
        let pending = p.get(state).filter(|p| p.at.elapsed() < LOGIN_TTL)?;
        let sent: [u8; 32] = Sha256::digest(binding.as_bytes()).into();
        Some(sent == pending.binding)
    }

    /// Finishes a login: the code for tokens, the ID token checked (and its
    /// nonce), a session made. `binding` is the login cookie this browser
    /// sent: a callback from a browser that did not start the login (a
    /// forged one, carrying someone else's code) is refused. Returns
    /// (session id, where to go, lifetime, who).
    pub async fn callback(&self, code: &str, state: &str, binding: Option<&str>) -> Result<(String, String, Duration, User), LoginError> {
        let p = self
            .pending
            .lock()
            .unwrap()
            .remove(state)
            .filter(|p| p.at.elapsed() < LOGIN_TTL)
            .ok_or(LoginError::State("unknown or expired login"))?;
        let sent: Option<[u8; 32]> = binding.map(|b| Sha256::digest(b.as_bytes()).into());
        if sent != Some(p.binding) {
            return Err(LoginError::State("this browser did not start that login"));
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
        // Only the status and the error code are kept: the body is the
        // issuer's, and is not ours to copy into logs.
        let resp = req.send().await.map_err(|e| LoginError::Exchange(format!("token endpoint: {}", e.without_url())))?;
        let status = resp.status();
        let resp: Value = resp.json().await.map_err(|_| LoginError::Exchange(format!("token endpoint: HTTP {}", status.as_u16())))?;
        let id_token = resp.get("id_token").and_then(Value::as_str).ok_or_else(|| {
            LoginError::Exchange(match resp.get("error").and_then(Value::as_str) {
                Some(e) => format!("token endpoint: HTTP {} ({})", status.as_u16(), provider_refusal(e).2),
                None => format!("token endpoint: HTTP {}, no id_token", status.as_u16()),
            })
        })?;
        let claims = self.verify(id_token, &self.cfg.client_id).await.map_err(LoginError::Token)?;
        if let Some(why) = id_token_refusal(&claims, &self.cfg.client_id, &p.nonce) {
            return Err(LoginError::Token(why.into()));
        }
        let user = user_from_claims(&claims, &self.cfg.groups_claim, "session").map_err(LoginError::Token)?;
        // The session lasts EQUUS_SESSION_HOURS: ID tokens are often minutes
        // long, and what they vouch for is the login, which this records.
        let life = self.cfg.session_lifetime;
        let id = random_token();
        let mut s = self.sessions.lock().unwrap();
        s.retain(|_, (_, exp)| *exp > Instant::now());
        s.insert(id.clone(), (user.clone(), Instant::now() + life));
        Ok((id, p.next, life, user))
    }

    /// The issuer's own view of a token (RFC 7662), asked as this server's
    /// client. The answer's `active` says whether the token still stands,
    /// which a signature check alone cannot (a revoked session, a sign-out).
    pub async fn introspect(&self, token: &str) -> Result<Value, String> {
        let endpoint = self.discovery.introspection_endpoint.as_deref().ok_or("the issuer names no introspection endpoint")?;
        let secret = self.cfg.client_secret.as_deref().ok_or("introspection needs the client secret")?;
        // RFC 6749 2.3.1: the id and the secret are form-encoded before base64.
        let enc = |s: &str| url::form_urlencoded::byte_serialize(s.as_bytes()).collect::<String>();
        let basic = base64::engine::general_purpose::STANDARD.encode(format!("{}:{}", enc(&self.cfg.client_id), enc(secret)));
        let r = self
            .http
            .post(endpoint)
            .header("authorization", format!("Basic {basic}"))
            .timeout(Duration::from_secs(5))
            .form(&[("token", token), ("token_type_hint", "access_token")])
            .send()
            .await
            .map_err(|e| format!("introspection: {}", e.without_url()))?;
        if !r.status().is_success() {
            // Only the status: the body is the issuer's, and is not ours to log.
            return Err(format!("introspection answered HTTP {}", r.status().as_u16()));
        }
        r.json().await.map_err(|_| "introspection answered something that is not JSON".to_string())
    }

    pub fn issuer(&self) -> &str {
        &self.cfg.issuer
    }

    pub fn client_id(&self) -> &str {
        &self.cfg.client_id
    }

    pub fn groups_claim(&self) -> &str {
        &self.cfg.groups_claim
    }

    /// An instance that never talks to an issuer until asked to, for tests.
    #[cfg(test)]
    pub fn for_tests(cfg: OidcConfig, introspection_endpoint: Option<String>) -> Oidc {
        Oidc {
            redirect_uri: "https://equus.example.com/auth/callback".into(),
            post_logout: "https://equus.example.com/".into(),
            discovery: Discovery {
                issuer: cfg.issuer.clone(),
                authorization_endpoint: format!("{}/authorize", cfg.issuer),
                token_endpoint: format!("{}/token", cfg.issuer),
                jwks_uri: format!("{}/jwks", cfg.issuer),
                end_session_endpoint: None,
                introspection_endpoint,
                code_challenge_methods_supported: None,
            },
            cfg,
            http: reqwest::Client::new(),
            keys: RwLock::new(Keys { fetched: Instant::now(), keys: vec![] }),
            pending: Mutex::new(HashMap::new()),
            sessions: Mutex::new(HashMap::new()),
        }
    }

    /// A signed-in session for `user`; its cookie value.
    #[cfg(test)]
    pub fn insert_session(&self, user: User) -> String {
        let id = random_token();
        self.sessions.lock().unwrap().insert(id.clone(), (user, Instant::now() + Duration::from_secs(3600)));
        id
    }

    pub fn session(&self, id: &str) -> Option<User> {
        let s = self.sessions.lock().unwrap();
        s.get(id).filter(|(_, exp)| *exp > Instant::now()).map(|(u, _)| u.clone())
    }

    /// Ends a session.
    pub fn logout(&self, id: Option<&str>) {
        if let Some(id) = id {
            self.sessions.lock().unwrap().remove(id);
        }
    }

    /// Where a browser ends its session at the issuer too, if the issuer
    /// offers that.
    pub fn provider_logout_url(&self) -> Option<String> {
        let mut u = url::Url::parse(self.discovery.end_session_endpoint.as_deref()?).ok()?;
        u.query_pairs_mut().append_pair("client_id", &self.cfg.client_id).append_pair("post_logout_redirect_uri", &self.post_logout);
        Some(u.into())
    }
}

/// Why a verified ID token's claims do not belong to this login, or None
/// when they do (OpenID Connect Core 3.1.3.7). The signature, issuer,
/// audience and expiry are already checked; this keeps out a token meant
/// for another client (`azp`) or for another login (`nonce`).
pub fn id_token_refusal(claims: &Value, client_id: &str, nonce: &str) -> Option<&'static str> {
    let aud_count = match claims.get("aud") {
        Some(Value::Array(a)) => a.len(),
        Some(Value::String(_)) => 1,
        _ => 0,
    };
    match claims.get("azp") {
        Some(azp) if azp.as_str() != Some(client_id) => return Some("wrong authorized party"),
        None if aud_count > 1 => return Some("wrong authorized party"),
        _ => {}
    }
    if claims.get("nonce").and_then(Value::as_str) != Some(nonce) {
        return Some("wrong nonce");
    }
    None
}

/// What to tell a browser the identity provider sent back with `error`
/// (RFC 6749 4.1.2.1): the status and the page text. Only the error code
/// is shown, and only in the shape the specifications define; everything
/// in that redirect comes through the browser, so the provider's
/// `error_description` is never repeated. `access_denied` is the person's
/// own refusal (403); any other code means the request itself was one the
/// provider would not honour (400).
pub fn provider_refusal(error: &str) -> (u16, String, &str) {
    let shaped = !error.is_empty() && error.len() <= 64 && error.bytes().all(|b| b.is_ascii_lowercase() || b == b'_');
    let code = if shaped { error } else { "error" };
    if code == "access_denied" {
        (403, "Sign-in was cancelled or refused at the identity provider (access_denied). Start again at /login.".into(), code)
    } else {
        (400, format!("Sign-in was refused by the identity provider ({code}). Start again at /login."), code)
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
    if ok {
        next.to_string()
    } else {
        "/admin".into()
    }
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
    fn an_id_token_for_another_client_or_login_is_refused() {
        let ok = json!({"aud": "admin", "nonce": "n1"});
        assert_eq!(id_token_refusal(&ok, "admin", "n1"), None);
        assert_eq!(id_token_refusal(&json!({"aud": ["admin", "other"], "azp": "admin", "nonce": "n1"}), "admin", "n1"), None);
        assert_eq!(id_token_refusal(&json!({"aud": ["admin", "other"], "nonce": "n1"}), "admin", "n1"), Some("wrong authorized party"));
        assert_eq!(
            id_token_refusal(&json!({"aud": "admin", "azp": "other", "nonce": "n1"}), "admin", "n1"),
            Some("wrong authorized party")
        );
        assert_eq!(id_token_refusal(&json!({"aud": "admin", "azp": 7, "nonce": "n1"}), "admin", "n1"), Some("wrong authorized party"));
        assert_eq!(id_token_refusal(&json!({"aud": "admin", "nonce": "n2"}), "admin", "n1"), Some("wrong nonce"));
        assert_eq!(id_token_refusal(&json!({"aud": "admin"}), "admin", "n1"), Some("wrong nonce"));
    }

    #[test]
    fn a_provider_refusal_names_the_code_and_nothing_else() {
        let (status, text, code) = provider_refusal("invalid_scope");
        assert_eq!((status, code), (400, "invalid_scope"));
        assert_eq!(text, "Sign-in was refused by the identity provider (invalid_scope). Start again at /login.");
        let (status, text, _) = provider_refusal("access_denied");
        assert_eq!(status, 403);
        assert!(text.contains("cancelled or refused") && text.contains("(access_denied)"));
        for hostile in ["<script>alert(1)</script>", "Invalid_Scope", "a b", "", &"x".repeat(65)] {
            let (status, text, code) = provider_refusal(hostile);
            assert_eq!((status, code), (400, "error"), "{hostile}");
            assert!(!text.contains('<') && text.contains("(error)"));
        }
    }

    #[test]
    fn next_stays_on_this_server() {
        assert_eq!(safe_next("/admin/keys"), "/admin/keys");
        assert_eq!(safe_next("/admin?tab=keys"), "/admin?tab=keys");
        for bad in [
            "//evil.example",
            "https://evil.example",
            "/\\evil",
            "evil",
            "/x?u=https://e",
            "/\t/evil.example",
            "/\n/evil.example",
            "/ /evil",
            "/\r//evil",
            "/a\u{0}b",
            "/é",
        ] {
            assert_eq!(safe_next(bad), "/admin", "{bad}");
        }
    }
}
