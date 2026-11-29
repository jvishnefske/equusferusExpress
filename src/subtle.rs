//! A remote SubtleCrypto (https://w3c.github.io/webcrypto/) over the token:
//! the methods keep their names and arguments, so `static/subtle-remote.js`
//! offers the same calls as `crypto.subtle` with keys that never leave the
//! token. JSON stands in for BufferSource (base64url), and a key is named by
//! its id. ECDSA P-256 with SHA-256 only (what `SecureChip` holds);
//! signatures are raw `r || s` (IEEE P1363), as WebCrypto returns them.
//!
//! | method        | needs                     |
//! |---------------|---------------------------|
//! | `keys`        | role `keys` or `keys-admin` |
//! | `generateKey` | role `keys-admin`; `extractable` must be false |
//! | `sign`, `csr` | `key_sign` on the key id  |
//! | `verify`      | role `keys` or `keys-admin` |
//! | `digest`      | signed in                 |
//!
//! There is no `exportKey`: a private key cannot leave the token, and each
//! key's descriptor already carries its public half (`jwk`, `spki`). It and
//! every other unoffered method (`importKey`, `wrapKey`, `deriveBits`...)
//! answer NotSupportedError.

use crate::app::{ApiError, AppState};
use crate::identity::Principal;
use crate::keys::{Chip, KeyError, KeyStore};
use crate::policy::Action;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::Json;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use p256::ecdsa::signature::Verifier;
use p256::pkcs8::EncodePublicKey;
use serde::Deserialize;
use serde_json::{json, Value};
use std::cell::RefCell;

fn dom(status: StatusCode, name: &'static str, msg: impl Into<String>) -> ApiError {
    ApiError::Dom(status, name, msg.into())
}

fn not_supported(msg: impl Into<String>) -> ApiError {
    dom(StatusCode::BAD_REQUEST, "NotSupportedError", msg)
}

fn data_error(msg: impl Into<String>) -> ApiError {
    dom(StatusCode::BAD_REQUEST, "DataError", msg)
}

fn key_err(e: KeyError) -> ApiError {
    match e {
        KeyError::NoKey(s) => dom(StatusCode::NOT_FOUND, "NotFoundError", format!("no key slot-{s}")),
        KeyError::Full => dom(StatusCode::INSUFFICIENT_STORAGE, "QuotaExceededError", e.to_string()),
        e => dom(StatusCode::INTERNAL_SERVER_ERROR, "OperationError", e.to_string()),
    }
}

/// base64url, padded or not; standard base64 also taken.
pub fn b64(s: &str) -> Result<Vec<u8>, ApiError> {
    let s: String = s.trim().trim_end_matches('=').chars().map(|c| match c {
        '+' => '-',
        '/' => '_',
        c => c,
    }).collect();
    URL_SAFE_NO_PAD.decode(s).map_err(|_| data_error("not base64url"))
}

/// A WebCrypto AlgorithmIdentifier: a name, or an object with one.
fn alg_name(v: &Value) -> Option<&str> {
    match v {
        Value::String(s) => Some(s),
        Value::Object(o) => o.get("name").and_then(Value::as_str),
        _ => None,
    }
}

fn check_ecdsa_sha256(alg: &Value) -> Result<(), ApiError> {
    if !alg_name(alg).is_some_and(|n| n.eq_ignore_ascii_case("ECDSA")) {
        return Err(not_supported("only ECDSA is offered (the token's keys are P-256)"));
    }
    let hash = alg.get("hash").and_then(alg_name);
    if !hash.is_some_and(|h| h.eq_ignore_ascii_case("SHA-256")) {
        return Err(not_supported("ECDSA with hash SHA-256 only"));
    }
    Ok(())
}

/// `slot-3` (the private key) or `slot-3.pub` (its public key).
fn slot_of(id: &str) -> Result<u8, ApiError> {
    id.strip_prefix("slot-")
        .map(|r| r.strip_suffix(".pub").unwrap_or(r))
        .and_then(|n| n.parse::<u8>().ok())
        .filter(|&n| n != 0)
        .ok_or_else(|| dom(StatusCode::NOT_FOUND, "NotFoundError", format!("no key {id:?}")))
}

const ALGORITHM: fn() -> Value = || json!({"name": "ECDSA", "namedCurve": "P-256"});

fn public_descriptor(slot: u8, compressed: &[u8; 33]) -> Result<Value, ApiError> {
    let pk = p256::PublicKey::from_sec1_bytes(compressed).map_err(|_| key_err(KeyError::Token("bad public key".into())))?;
    let pt = p256::EncodedPoint::from(pk);
    let spki = pk.to_public_key_der().map_err(|e| ApiError::Internal(e.to_string()))?;
    Ok(json!({
        "id": format!("slot-{slot}.pub"),
        "type": "public",
        "extractable": true,
        "algorithm": ALGORITHM(),
        "usages": ["verify"],
        "jwk": {
            "kty": "EC", "crv": "P-256",
            "x": URL_SAFE_NO_PAD.encode(pt.x().unwrap()),
            "y": URL_SAFE_NO_PAD.encode(pt.y().unwrap()),
            "key_ops": ["verify"], "ext": true,
        },
        "spki": URL_SAFE_NO_PAD.encode(spki.as_bytes()),
    }))
}

fn pair(slot: u8, compressed: &[u8; 33]) -> Result<Value, ApiError> {
    Ok(json!({
        "privateKey": {
            "id": format!("slot-{slot}"),
            "type": "private",
            "extractable": false,
            "algorithm": ALGORITHM(),
            "usages": ["sign"],
        },
        "publicKey": public_descriptor(slot, compressed)?,
    }))
}

fn any_key_role(app: &AppState, p: &Principal) -> Result<(), ApiError> {
    if app.policy.allows(p, Action::Role, "keys-admin") {
        return app.role(p, "keys-admin");
    }
    app.role(p, "keys")
}

pub async fn list(State(app): State<AppState>, p: Principal) -> Result<Json<Value>, ApiError> {
    any_key_role(&app, &p)?;
    let keys = app
        .keys
        .run(|c| {
            let mut out = Vec::new();
            for s in c.slots_in_use()?.into_iter().filter(|&s| s != 0) {
                out.push((s, c.public_key(s)?));
            }
            Ok(out)
        })
        .await
        .map_err(key_err)?;
    let keys = keys.iter().map(|(s, k)| pair(*s, k)).collect::<Result<Vec<_>, _>>()?;
    Ok(Json(json!({"token": app.keys.token, "keys": keys})))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GenerateKey {
    algorithm: Value,
    extractable: bool,
    key_usages: Vec<String>,
}

pub async fn generate_key(
    State(app): State<AppState>,
    p: Principal,
    Json(r): Json<GenerateKey>,
) -> Result<Json<Value>, ApiError> {
    app.role(&p, "keys-admin")?;
    let name = alg_name(&r.algorithm).unwrap_or("");
    let curve = r.algorithm.get("namedCurve").and_then(Value::as_str);
    if !name.eq_ignore_ascii_case("ECDSA") || curve != Some("P-256") {
        return Err(not_supported(format!(
            "{name} {} is not offered: the token makes ECDSA P-256 keys",
            curve.unwrap_or("")
        )));
    }
    if r.extractable {
        return Err(not_supported("extractable keys are not offered: private keys stay in the token (use extractable: false)"));
    }
    if r.key_usages.iter().any(|u| u != "sign" && u != "verify") || !r.key_usages.iter().any(|u| u == "sign") {
        return Err(dom(StatusCode::BAD_REQUEST, "SyntaxError", "keyUsages must include \"sign\" and may add \"verify\""));
    }
    let (slot, public) = app
        .keys
        .run(|c| {
            let s = KeyStore::generate_next(c)?;
            Ok((s, c.public_key(s)?))
        })
        .await
        .map_err(key_err)?;
    tracing::info!(who = %p.label(), slot, "key generated");
    Ok(Json(pair(slot, &public)?))
}

#[derive(Deserialize)]
pub struct Sign {
    algorithm: Value,
    key: String,
    data: String,
}

pub async fn sign(State(app): State<AppState>, p: Principal, Json(r): Json<Sign>) -> Result<Json<Value>, ApiError> {
    check_ecdsa_sha256(&r.algorithm)?;
    if r.key.ends_with(".pub") {
        return Err(dom(StatusCode::BAD_REQUEST, "InvalidAccessError", "a public key cannot sign"));
    }
    let slot = slot_of(&r.key)?;
    app.check(&p, Action::KeySign, &format!("slot-{slot}"))?;
    let data = b64(&r.data)?;
    let sig = app.keys.run(move |c| c.sign(slot, &data)).await.map_err(key_err)?;
    Ok(Json(json!({"signature": URL_SAFE_NO_PAD.encode(sig)})))
}

#[derive(Deserialize)]
pub struct Verify {
    algorithm: Value,
    key: String,
    signature: String,
    data: String,
}

pub async fn verify(State(app): State<AppState>, p: Principal, Json(r): Json<Verify>) -> Result<Json<Value>, ApiError> {
    any_key_role(&app, &p)?;
    check_ecdsa_sha256(&r.algorithm)?;
    let slot = slot_of(&r.key)?;
    let (sig, data) = (b64(&r.signature)?, b64(&r.data)?);
    let public = app.keys.run(move |c| c.public_key(slot)).await.map_err(key_err)?;
    let vk = p256::ecdsa::VerifyingKey::from_sec1_bytes(&public).map_err(|e| ApiError::Internal(e.to_string()))?;
    // WebCrypto answers false, not an error, for a malformed signature.
    let valid = p256::ecdsa::Signature::from_slice(&sig).is_ok_and(|s| vk.verify(&data, &s).is_ok());
    Ok(Json(json!({"valid": valid})))
}

#[derive(Deserialize)]
pub struct DigestReq {
    algorithm: Value,
    data: String,
}

pub async fn digest(p: Principal, Json(r): Json<DigestReq>) -> Result<Json<Value>, ApiError> {
    if matches!(p, Principal::Anonymous) {
        return Err(ApiError::Unauthenticated);
    }
    use sha2::Digest;
    let data = b64(&r.data)?;
    let d = match alg_name(&r.algorithm).map(str::to_ascii_uppercase).as_deref() {
        Some("SHA-256") => sha2::Sha256::digest(&data).to_vec(),
        Some("SHA-384") => sha2::Sha384::digest(&data).to_vec(),
        Some("SHA-512") => sha2::Sha512::digest(&data).to_vec(),
        _ => return Err(not_supported("digest: SHA-256, SHA-384 or SHA-512")),
    };
    Ok(Json(json!({"digest": URL_SAFE_NO_PAD.encode(d)})))
}

#[derive(Deserialize, Default)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Subject {
    common_name: Option<String>,
    organization: Option<String>,
    organizational_unit: Option<String>,
    country: Option<String>,
    state: Option<String>,
    locality: Option<String>,
}

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct Sans {
    #[serde(default)]
    dns: Vec<String>,
    #[serde(default)]
    uri: Vec<String>,
    #[serde(default)]
    ip: Vec<String>,
    #[serde(default)]
    email: Vec<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Csr {
    key: String,
    #[serde(default)]
    subject: Subject,
    #[serde(default)]
    subject_alt_names: Sans,
}

/// rcgen's signer on a token key: the certificate's public point and the
/// token's signatures, raw r||s turned into the DER that X.509 carries.
struct TokenSigner<'a> {
    chip: RefCell<&'a mut dyn Chip>,
    slot: u8,
    point: Vec<u8>,
}

impl rcgen::PublicKeyData for TokenSigner<'_> {
    fn der_bytes(&self) -> &[u8] {
        &self.point
    }
    fn algorithm(&self) -> &'static rcgen::SignatureAlgorithm {
        &rcgen::PKCS_ECDSA_P256_SHA256
    }
}

impl rcgen::SigningKey for TokenSigner<'_> {
    fn sign(&self, msg: &[u8]) -> Result<Vec<u8>, rcgen::Error> {
        let raw = self.chip.borrow_mut().sign(self.slot, msg).map_err(|_| rcgen::Error::RemoteKeyError)?;
        let sig = p256::ecdsa::Signature::from_slice(&raw).map_err(|_| rcgen::Error::RemoteKeyError)?;
        Ok(sig.to_der().as_bytes().to_vec())
    }
}

fn csr_params(r: &Csr) -> Result<rcgen::CertificateParams, ApiError> {
    use rcgen::string::Ia5String;
    use rcgen::{DnType, SanType};
    let mut params = rcgen::CertificateParams::default();
    let mut dn = rcgen::DistinguishedName::new();
    for (t, v) in [
        (DnType::CommonName, &r.subject.common_name),
        (DnType::OrganizationName, &r.subject.organization),
        (DnType::OrganizationalUnitName, &r.subject.organizational_unit),
        (DnType::CountryName, &r.subject.country),
        (DnType::StateOrProvinceName, &r.subject.state),
        (DnType::LocalityName, &r.subject.locality),
    ] {
        if let Some(v) = v.as_ref().filter(|v| !v.is_empty()) {
            if v.len() > 256 {
                return Err(data_error("a subject field is over 256 characters"));
            }
            dn.push(t, v.as_str());
        }
    }
    params.distinguished_name = dn;
    let ia5 = |s: &String| Ia5String::try_from(s.clone()).map_err(|_| data_error(format!("{s:?} is not ASCII")));
    let s = &r.subject_alt_names;
    for d in &s.dns {
        params.subject_alt_names.push(SanType::DnsName(ia5(d)?));
    }
    for u in &s.uri {
        params.subject_alt_names.push(SanType::URI(ia5(u)?));
    }
    for e in &s.email {
        params.subject_alt_names.push(SanType::Rfc822Name(ia5(e)?));
    }
    for i in &s.ip {
        params.subject_alt_names.push(SanType::IpAddress(i.parse().map_err(|_| data_error(format!("{i:?} is not an IP address")))?));
    }
    if params.distinguished_name.iter().next().is_none() && params.subject_alt_names.is_empty() {
        return Err(data_error("a CSR needs a subject or a subject alternative name"));
    }
    Ok(params)
}

pub async fn csr(State(app): State<AppState>, p: Principal, Json(r): Json<Csr>) -> Result<Json<Value>, ApiError> {
    let slot = slot_of(&r.key)?;
    app.check(&p, Action::KeySign, &format!("slot-{slot}"))?;
    let params = csr_params(&r)?;
    let pem = app
        .keys
        .run(move |c| {
            let compressed = c.public_key(slot)?;
            let point = p256::PublicKey::from_sec1_bytes(&compressed)
                .map_err(|_| KeyError::Token("bad public key".into()))?;
            let point = p256::EncodedPoint::from(point).as_bytes().to_vec();
            let signer = TokenSigner { chip: RefCell::new(c), slot, point };
            let req = params
                .serialize_request(&signer)
                .map_err(|e| KeyError::Token(format!("CSR: {e}")))?;
            req.pem().map_err(|e| KeyError::Token(format!("CSR: {e}")))
        })
        .await
        .map_err(key_err)?;
    tracing::info!(who = %p.label(), slot, "CSR signed");
    Ok(Json(json!({"pem": pem})))
}

/// Every other SubtleCrypto method.
pub async fn unsupported(Path(method): Path<String>) -> ApiError {
    match method.as_str() {
        "exportKey" => not_supported(
            "exportKey is not offered: private keys never leave the token, and each key's public half \
             is in its descriptor (publicKey.jwk, publicKey.spki)",
        ),
        "importKey" | "unwrapKey" => not_supported(format!("{method} is not offered: keys are made in the token (generateKey)")),
        "wrapKey" => not_supported("wrapKey is not offered: it exports a key"),
        "encrypt" | "decrypt" | "deriveKey" | "deriveBits" => {
            not_supported(format!("{method} is not offered: the token's keys are ECDSA signing keys"))
        }
        _ => dom(StatusCode::NOT_FOUND, "NotFoundError", format!("no method {method:?}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keys::fake::FakeChip;

    #[test]
    fn base64url_padded_unpadded_and_standard_decode() {
        assert_eq!(b64("aGk").unwrap(), b"hi");
        assert_eq!(b64("aGk=").unwrap(), b"hi");
        assert_eq!(b64("-_8").unwrap(), b64("+/8=").unwrap());
        assert!(b64("a$b").is_err());
    }

    #[test]
    fn key_ids_name_slots_1_to_255() {
        assert_eq!(slot_of("slot-3").unwrap(), 3);
        assert_eq!(slot_of("slot-3.pub").unwrap(), 3);
        for bad in ["slot-0", "slot-256", "slot-", "3", "slot-3.priv", "slot--1"] {
            assert!(slot_of(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn only_ecdsa_sha256_is_offered() {
        assert!(check_ecdsa_sha256(&json!({"name": "ECDSA", "hash": "SHA-256"})).is_ok());
        assert!(check_ecdsa_sha256(&json!({"name": "ECDSA", "hash": {"name": "SHA-256"}})).is_ok());
        assert!(check_ecdsa_sha256(&json!({"name": "ECDSA", "hash": "SHA-384"})).is_err());
        assert!(check_ecdsa_sha256(&json!({"name": "RSASSA-PKCS1-v1_5", "hash": "SHA-256"})).is_err());
        assert!(check_ecdsa_sha256(&json!("ECDSA")).is_err(), "no hash");
    }

    #[test]
    fn public_descriptor_is_a_webcrypto_jwk_and_spki() {
        let mut c = FakeChip::default();
        let s = KeyStore::generate_next(&mut c).unwrap();
        let pk = Chip::public_key(&mut c, s).unwrap();
        let d = public_descriptor(s, &pk).unwrap();
        assert_eq!(d["jwk"]["kty"], "EC");
        assert_eq!(d["jwk"]["crv"], "P-256");
        let x = b64(d["jwk"]["x"].as_str().unwrap()).unwrap();
        assert_eq!(x.len(), 32);
        let spki = b64(d["spki"].as_str().unwrap()).unwrap();
        use p256::pkcs8::DecodePublicKey;
        assert_eq!(p256::PublicKey::from_public_key_der(&spki).unwrap(), p256::PublicKey::from_sec1_bytes(&pk).unwrap());
    }

    #[test]
    fn a_csr_is_signed_by_the_token_key_and_verifies() {
        let mut c = FakeChip::default();
        let slot = KeyStore::generate_next(&mut c).unwrap();
        let compressed = Chip::public_key(&mut c, slot).unwrap();
        let r = Csr {
            key: format!("slot-{slot}"),
            subject: Subject { common_name: Some("sensor-7".into()), organization: Some("MSI".into()), ..Default::default() },
            subject_alt_names: Sans { uri: vec!["spiffe://example.org/sensor-7".into()], ..Default::default() },
        };
        let params = csr_params(&r).unwrap();
        let point = p256::EncodedPoint::from(p256::PublicKey::from_sec1_bytes(&compressed).unwrap()).as_bytes().to_vec();
        let chip: &mut dyn Chip = &mut c;
        let signer = TokenSigner { chip: RefCell::new(chip), slot, point };
        let pem = params.serialize_request(&signer).unwrap().pem().unwrap();
        assert!(pem.starts_with("-----BEGIN CERTIFICATE REQUEST-----"));

        // Parse it back: subject, SAN, and the signature checks against the token key.
        let der = rustls_pemfile::csr(&mut pem.as_bytes()).unwrap().unwrap();
        use x509_parser::prelude::FromDer;
        let (_, req) = x509_parser::certification_request::X509CertificationRequest::from_der(der.as_ref()).unwrap();
        assert!(req.certification_request_info.subject.to_string().contains("CN=sensor-7"));
        req.verify_signature().expect("CSR self-signature verifies");
        let spki = req.certification_request_info.subject_pki.subject_public_key.data.to_vec();
        assert_eq!(p256::PublicKey::from_sec1_bytes(&spki).unwrap(), p256::PublicKey::from_sec1_bytes(&compressed).unwrap());
    }

    #[test]
    fn a_csr_needs_a_subject_and_ascii_names() {
        let empty = Csr { key: "slot-1".into(), subject: Subject::default(), subject_alt_names: Sans::default() };
        assert!(csr_params(&empty).is_err());
        let bad = Csr {
            key: "slot-1".into(),
            subject: Subject::default(),
            subject_alt_names: Sans { dns: vec!["bücher.example".into()], ..Default::default() },
        };
        assert!(csr_params(&bad).is_err());
    }
}
