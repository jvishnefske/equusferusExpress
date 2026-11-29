//! The one port: TLS (rustls, ring) with an optional client certificate.
//! With EQUUS_CLIENT_CA set, a client may present a certificate that chains
//! to it, and that connection is the device the certificate names; a client
//! without one goes on to OpenID Connect on the same port. A certificate
//! that does not verify fails the handshake.
//!
//! A TLS-terminating proxy (Traefik with `passTLSClientCert`) can do the
//! device mTLS instead. It connects with its own client certificate, which
//! must chain to EQUUS_PROXY_CA and carry a common name in
//! EQUUS_PROXY_NAMES; on that connection, and only there, the device
//! certificate it forwards in `X-Forwarded-Tls-Client-Cert` is read, and it
//! is verified against EQUUS_CLIENT_CA exactly as a direct one is. A header
//! from anyone else is ignored, so it cannot be forged into an identity.

use crate::app::{AppState, ConnInfo};
use crate::identity::Device;
use axum::Router;
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::server::conn::auto::Builder;
use hyper_util::service::TowerToHyperService;
use rustls::pki_types::{CertificateDer, UnixTime};
use rustls::server::danger::ClientCertVerifier;
use rustls::server::WebPkiClientVerifier;
use rustls::{RootCertStore, ServerConfig};
use sha2::{Digest, Sha256};
use std::fs::File;
use std::io::BufReader;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;
use tower::ServiceExt;

fn pem_certs(path: &Path) -> Result<Vec<CertificateDer<'static>>, String> {
    let f = File::open(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let certs: Vec<_> = rustls_pemfile::certs(&mut BufReader::new(f))
        .collect::<Result<_, _>>()
        .map_err(|e| format!("{}: {e}", path.display()))?;
    if certs.is_empty() {
        return Err(format!("{}: no certificates", path.display()));
    }
    Ok(certs)
}

/// Who may present a client certificate, and how each kind is checked.
pub struct Trust {
    /// Device certificates (EQUUS_CLIENT_CA), direct or forwarded.
    pub devices: Option<Arc<dyn ClientCertVerifier>>,
    /// The proxy's own certificate (EQUUS_PROXY_CA) and the common names
    /// it may carry (EQUUS_PROXY_NAMES).
    pub proxy: Option<(Arc<dyn ClientCertVerifier>, Vec<String>)>,
}

/// What a connection's certificate made it.
#[derive(Debug)]
pub enum Peer {
    Device(Device),
    Proxy(String),
    Nobody,
}

/// The header Traefik's passTLSClientCert (`pem: true`) sets.
pub const FORWARDED_CERT: &str = "x-forwarded-tls-client-cert";
const MAX_FORWARDED: usize = 64 * 1024;
const MAX_CHAIN: usize = 4;

fn roots(path: &Path, into: &mut RootCertStore) -> Result<(), String> {
    for c in pem_certs(path)? {
        into.add(c).map_err(|e| format!("{}: {e}", path.display()))?;
    }
    Ok(())
}

fn verifier(roots: RootCertStore, provider: &Arc<rustls::crypto::CryptoProvider>) -> Result<Arc<dyn ClientCertVerifier>, String> {
    WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider.clone())
        .allow_unauthenticated()
        .build()
        .map_err(|e| format!("client verifier: {e}"))
}

fn common_name(der: &[u8]) -> Result<String, String> {
    let (_, cert) = x509_parser::parse_x509_certificate(der).map_err(|e| format!("certificate: {e}"))?;
    let cn = cert.subject().iter_common_name().next().and_then(|cn| cn.as_str().ok()).map(str::to_string);
    cn.ok_or_else(|| "the certificate has no subject common name".into())
}

/// Sorts a verified handshake's certificate into a device, the proxy, or
/// nobody, by which trust anchor its chain verifies against.
pub fn classify(trust: &Trust, chain: &[CertificateDer<'_>]) -> Result<Peer, String> {
    let Some((leaf, rest)) = chain.split_first() else { return Ok(Peer::Nobody) };
    let now = UnixTime::now();
    if let Some((v, names)) = &trust.proxy {
        if v.verify_client_cert(leaf, rest, now).is_ok() {
            let cn = common_name(leaf)?;
            return if names.contains(&cn) {
                Ok(Peer::Proxy(cn))
            } else {
                Err(format!("proxy certificate {cn:?} is not in EQUUS_PROXY_NAMES"))
            };
        }
    }
    match &trust.devices {
        Some(v) if v.verify_client_cert(leaf, rest, now).is_ok() => device_identity(leaf).map(Peer::Device),
        _ => Err("the client certificate chains to no trusted CA".into()),
    }
}

/// The certificates in a forwarded header: URL-escaped base64 DER,
/// comma-separated leaf first (Traefik's form), PEM armour tolerated.
pub fn forwarded_chain(value: &str) -> Result<Vec<CertificateDer<'static>>, String> {
    use base64::Engine;
    if value.len() > MAX_FORWARDED {
        return Err("forwarded certificate header too long".into());
    }
    let unescaped = percent_decode(value)?;
    let mut out = Vec::new();
    for part in unescaped.split(',') {
        let b64: String = part
            .replace("-----BEGIN CERTIFICATE-----", "")
            .replace("-----END CERTIFICATE-----", "")
            .chars()
            .filter(|c| !c.is_whitespace())
            .collect();
        if b64.is_empty() {
            continue;
        }
        let der = base64::engine::general_purpose::STANDARD
            .decode(&b64)
            .map_err(|_| "forwarded certificate is not base64".to_string())?;
        out.push(CertificateDer::from(der));
        if out.len() > MAX_CHAIN {
            return Err(format!("forwarded chain longer than {MAX_CHAIN}"));
        }
    }
    if out.is_empty() {
        return Err("forwarded certificate header is empty".into());
    }
    Ok(out)
}

fn percent_decode(s: &str) -> Result<String, String> {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' {
            let hex = s.get(i + 1..i + 3).ok_or("truncated %-escape")?;
            out.push(u8::from_str_radix(hex, 16).map_err(|_| "bad %-escape")?);
            i += 3;
        } else {
            out.push(b[i]);
            i += 1;
        }
    }
    String::from_utf8(out).map_err(|_| "forwarded certificate header is not text".into())
}

/// The device a trusted proxy forwards, verified against the device CA as
/// a direct certificate is (the proxy vouches that the client holds the
/// key; the CA, checked here, vouches for the certificate).
pub fn forwarded_device(trust: &Trust, value: &str) -> Result<Device, String> {
    let v = trust.devices.as_ref().ok_or("no EQUUS_CLIENT_CA to check forwarded certificates against")?;
    let chain = forwarded_chain(value)?;
    let (leaf, rest) = chain.split_first().unwrap();
    v.verify_client_cert(leaf, rest, UnixTime::now())
        .map_err(|e| format!("forwarded certificate: {e}"))?;
    device_identity(leaf.as_ref())
}

pub fn server_config(
    cert: &Path,
    key: &Path,
    client_ca: Option<&Path>,
    proxy: Option<(&Path, &[String])>,
) -> Result<(Arc<ServerConfig>, Trust), String> {
    let chain = pem_certs(cert)?;
    let f = File::open(key).map_err(|e| format!("{}: {e}", key.display()))?;
    let key = rustls_pemfile::private_key(&mut BufReader::new(f))
        .map_err(|e| format!("{}: {e}", key.display()))?
        .ok_or_else(|| format!("{}: no private key", key.display()))?;
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let builder = ServerConfig::builder_with_provider(provider.clone())
        .with_safe_default_protocol_versions()
        .map_err(|e| e.to_string())?;
    if proxy.is_some() && client_ca.is_none() {
        return Err("EQUUS_PROXY_CA needs EQUUS_CLIENT_CA: forwarded device certificates are checked against it".into());
    }
    let mut trust = Trust { devices: None, proxy: None };
    // The handshake accepts a chain to either anchor; `classify` then says which.
    let mut any = RootCertStore::empty();
    if let Some(ca) = client_ca {
        let mut r = RootCertStore::empty();
        roots(ca, &mut r)?;
        roots(ca, &mut any)?;
        trust.devices = Some(verifier(r, &provider)?);
    }
    if let Some((ca, names)) = proxy {
        if names.is_empty() {
            return Err("EQUUS_PROXY_CA needs EQUUS_PROXY_NAMES (the proxy certificate's common name)".into());
        }
        let mut r = RootCertStore::empty();
        roots(ca, &mut r)?;
        roots(ca, &mut any)?;
        trust.proxy = Some((verifier(r, &provider)?, names.to_vec()));
    }
    let builder = if any.is_empty() {
        builder.with_no_client_auth()
    } else {
        builder.with_client_cert_verifier(verifier(any, &provider)?)
    };
    let mut c = builder.with_single_cert(chain, key).map_err(|e| format!("server certificate: {e}"))?;
    c.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    Ok((Arc::new(c), trust))
}

/// The device a verified certificate names: its subject CN is the id.
pub fn device_identity(der: &[u8]) -> Result<Device, String> {
    use x509_parser::extensions::GeneralName;
    let (_, cert) = x509_parser::parse_x509_certificate(der).map_err(|e| format!("client certificate: {e}"))?;
    let id = cert
        .subject()
        .iter_common_name()
        .next()
        .and_then(|cn| cn.as_str().ok())
        .ok_or("the client certificate has no subject common name")?
        .to_string();
    if id.is_empty() || id.len() > 128 || id.chars().any(|c| c.is_control()) {
        return Err(format!("client certificate CN {id:?} is not usable as a device id"));
    }
    let mut sans = Vec::new();
    if let Ok(Some(ext)) = cert.subject_alternative_name() {
        for n in &ext.value.general_names {
            match n {
                GeneralName::URI(u) => sans.push(format!("URI:{u}")),
                GeneralName::DNSName(d) => sans.push(format!("DNS:{d}")),
                _ => {}
            }
        }
    }
    Ok(Device {
        id,
        subject: cert.subject().to_string(),
        fingerprint: Sha256::digest(der).iter().map(|b| format!("{b:02x}")).collect(),
        sans,
        spki_der: cert.tbs_certificate.subject_pki.raw.to_vec(),
    })
}

pub async fn serve(listener: TcpListener, tls: Arc<ServerConfig>, router: Router, app: AppState) {
    let acceptor = TlsAcceptor::from(tls);
    let shutdown = shutdown_signal();
    tokio::pin!(shutdown);
    loop {
        let (tcp, peer) = tokio::select! {
            r = listener.accept() => match r {
                Ok(x) => x,
                Err(e) => {
                    tracing::warn!("accept: {e}");
                    tokio::time::sleep(Duration::from_millis(100)).await;
                    continue;
                }
            },
            _ = &mut shutdown => {
                tracing::info!("shutting down");
                return;
            }
        };
        let acceptor = acceptor.clone();
        let router = router.clone();
        let app = app.clone();
        tokio::spawn(async move {
            let stream = match tokio::time::timeout(Duration::from_secs(10), acceptor.accept(tcp)).await {
                Ok(Ok(s)) => s,
                Ok(Err(e)) => {
                    tracing::debug!(%peer, "TLS handshake: {e}");
                    return;
                }
                Err(_) => return,
            };
            let chain = stream.get_ref().1.peer_certificates().unwrap_or_default();
            let (device, proxy) = match classify(&app.trust, chain) {
                Ok(Peer::Device(d)) => (Some(d), None),
                Ok(Peer::Proxy(name)) => (None, Some(name)),
                Ok(Peer::Nobody) => (None, None),
                Err(e) => {
                    tracing::info!(%peer, "{e}; closing");
                    return;
                }
            };
            let info = ConnInfo { peer, device, proxy };
            let svc = router.map_request(move |mut req: axum::http::Request<hyper::body::Incoming>| {
                req.extensions_mut().insert(info.clone());
                req
            });
            if let Err(e) = Builder::new(TokioExecutor::new())
                .serve_connection_with_upgrades(TokioIo::new(stream), TowerToHyperService::new(svc))
                .await
            {
                tracing::debug!(%peer, "connection: {e}");
            }
        });
    }
}

async fn shutdown_signal() {
    let ctrl_c = tokio::signal::ctrl_c();
    #[cfg(unix)]
    {
        let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()).expect("SIGTERM handler");
        tokio::select! {
            _ = ctrl_c => {}
            _ = term.recv() => {}
        }
    }
    #[cfg(not(unix))]
    let _ = ctrl_c.await;
}

/// A small PKI for tests: CAs that issue client certificates.
#[cfg(test)]
pub mod testpki {
    use super::*;
    use rcgen::{BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair, KeyUsagePurpose};

    pub struct Ca {
        issuer: Issuer<'static, KeyPair>,
        pub der: CertificateDer<'static>,
    }

    impl Ca {
        pub fn new(name: &str) -> Ca {
            let key = KeyPair::generate().unwrap();
            let mut p = CertificateParams::new(vec![]).unwrap();
            p.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
            p.distinguished_name.push(DnType::CommonName, name);
            p.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
            let der = p.self_signed(&key).unwrap().der().clone();
            Ca { issuer: Issuer::new(p, key), der }
        }

        /// A client certificate for `cn`.
        pub fn leaf(&self, cn: &str) -> CertificateDer<'static> {
            let key = KeyPair::generate().unwrap();
            let mut p = CertificateParams::new(vec![]).unwrap();
            p.distinguished_name.push(DnType::CommonName, cn);
            p.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
            p.signed_by(&key, &self.issuer).unwrap().der().clone()
        }

        pub fn verifier(&self) -> Arc<dyn ClientCertVerifier> {
            let mut r = RootCertStore::empty();
            r.add(self.der.clone()).unwrap();
            verifier(r, &Arc::new(rustls::crypto::ring::default_provider())).unwrap()
        }
    }

    pub fn trust(devices: &Ca, proxy: Option<(&Ca, &[&str])>) -> Trust {
        Trust {
            devices: Some(devices.verifier()),
            proxy: proxy.map(|(ca, names)| (ca.verifier(), names.iter().map(|n| n.to_string()).collect())),
        }
    }

    /// The header value Traefik's passTLSClientCert (pem: true) sends:
    /// base64 DER without armour, url.QueryEscape'd, comma-separated.
    pub fn traefik_header(chain: &[&CertificateDer<'_>]) -> String {
        use base64::Engine;
        chain
            .iter()
            .map(|c| {
                base64::engine::general_purpose::STANDARD
                    .encode(c.as_ref())
                    .replace('+', "%2B")
                    .replace('/', "%2F")
                    .replace('=', "%3D")
            })
            .collect::<Vec<_>>()
            .join(",")
    }
}

#[cfg(test)]
mod tests {
    use super::testpki::{traefik_header, trust, Ca};
    use super::*;

    #[test]
    fn a_connection_is_a_device_or_the_proxy_by_its_trust_anchor() {
        let (devices, proxies, other) = (Ca::new("devices"), Ca::new("proxies"), Ca::new("other"));
        let t = trust(&devices, Some((&proxies, &["traefik"])));
        assert!(matches!(classify(&t, &[devices.leaf("sensor-7")]), Ok(Peer::Device(d)) if d.id == "sensor-7"));
        assert!(matches!(classify(&t, &[proxies.leaf("traefik")]), Ok(Peer::Proxy(n)) if n == "traefik"));
        assert!(matches!(classify(&t, &[]), Ok(Peer::Nobody)));
        // A device certificate named like the proxy is still a device.
        assert!(matches!(classify(&t, &[devices.leaf("traefik")]), Ok(Peer::Device(_))));
        // A proxy CA certificate with another name is refused, not a device.
        assert!(classify(&t, &[proxies.leaf("sensor-7")]).is_err());
        assert!(classify(&t, &[other.leaf("sensor-7")]).is_err());
    }

    #[test]
    fn a_forwarded_certificate_is_verified_against_the_device_ca() {
        let (devices, proxies, other) = (Ca::new("devices"), Ca::new("proxies"), Ca::new("other"));
        let t = trust(&devices, Some((&proxies, &["traefik"])));
        let leaf = devices.leaf("sensor-7");
        let d = forwarded_device(&t, &traefik_header(&[&leaf])).unwrap();
        assert_eq!(d.id, "sensor-7");
        // A chain (leaf, then the CA) as Traefik forwards it.
        assert_eq!(forwarded_device(&t, &traefik_header(&[&leaf, &devices.der])).unwrap().id, "sensor-7");
        // From another CA, or the proxy's own CA: refused.
        assert!(forwarded_device(&t, &traefik_header(&[&other.leaf("sensor-7")])).is_err());
        assert!(forwarded_device(&t, &traefik_header(&[&proxies.leaf("sensor-7")])).is_err());
    }

    #[test]
    fn forwarded_headers_parse_strictly() {
        let ca = Ca::new("devices");
        let leaf = ca.leaf("sensor-7");
        use base64::Engine;
        let b64 = base64::engine::general_purpose::STANDARD.encode(leaf.as_ref());
        let pem = format!("-----BEGIN CERTIFICATE-----\n{b64}\n-----END CERTIFICATE-----");
        assert_eq!(forwarded_chain(&b64).unwrap(), vec![leaf.clone()]);
        assert_eq!(forwarded_chain(&pem).unwrap(), vec![leaf.clone()]);
        assert_eq!(forwarded_chain(&traefik_header(&[&leaf])).unwrap(), vec![leaf.clone()]);
        for bad in ["", ",", "%zz", "%4", "not base64!", &format!("{b64},").repeat(6)] {
            assert!(forwarded_chain(bad).is_err(), "{bad:.20}");
        }
        assert!(forwarded_chain(&"A".repeat(MAX_FORWARDED + 1)).is_err());
    }

    #[test]
    fn a_proxy_needs_the_device_ca_and_names() {
        let dir = std::env::temp_dir().join(format!("equus-tls-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let key = rcgen::KeyPair::generate().unwrap();
        let cert = rcgen::CertificateParams::new(vec!["localhost".into()]).unwrap().self_signed(&key).unwrap();
        let (c, k, ca) = (dir.join("c.pem"), dir.join("k.pem"), dir.join("ca.pem"));
        std::fs::write(&c, cert.pem()).unwrap();
        std::fs::write(&k, key.serialize_pem()).unwrap();
        std::fs::write(&ca, cert.pem()).unwrap();
        let names = vec!["traefik".to_string()];
        assert!(server_config(&c, &k, None, Some((&ca, &names))).is_err(), "no device CA");
        assert!(server_config(&c, &k, Some(&ca), Some((&ca, &[]))).is_err(), "no names");
        assert!(server_config(&c, &k, Some(&ca), Some((&ca, &names))).is_ok());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_device_is_its_certificates_common_name() {
        let key = rcgen::KeyPair::generate().unwrap();
        let mut p = rcgen::CertificateParams::new(vec!["sensor-7.local".into()]).unwrap();
        p.distinguished_name.push(rcgen::DnType::CommonName, "sensor-7");
        p.subject_alt_names.push(rcgen::SanType::URI("spiffe://x/sensor-7".try_into().unwrap()));
        let cert = p.self_signed(&key).unwrap();
        let d = device_identity(cert.der()).unwrap();
        assert_eq!(d.id, "sensor-7");
        assert!(d.sans.contains(&"URI:spiffe://x/sensor-7".to_string()));
        assert!(d.sans.contains(&"DNS:sensor-7.local".to_string()));
        assert_eq!(d.fingerprint.len(), 64);

        let mut nocn = rcgen::CertificateParams::new(vec!["x".into()]).unwrap();
        nocn.distinguished_name = rcgen::DistinguishedName::new();
        let cert = nocn.self_signed(&key).unwrap();
        assert!(device_identity(cert.der()).is_err());
    }
}
