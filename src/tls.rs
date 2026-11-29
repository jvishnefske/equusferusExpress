//! The one port: TLS (rustls, ring) with an optional client certificate.
//! With EQUUS_CLIENT_CA set, a client may present a certificate that chains
//! to it, and that connection is the device the certificate names; a client
//! without one goes on to OpenID Connect on the same port. A certificate
//! that does not verify fails the handshake.

use crate::app::{AppState, ConnInfo};
use crate::identity::Device;
use axum::Router;
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::server::conn::auto::Builder;
use hyper_util::service::TowerToHyperService;
use rustls::pki_types::CertificateDer;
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

pub fn server_config(cert: &Path, key: &Path, client_ca: Option<&Path>) -> Result<Arc<ServerConfig>, String> {
    let chain = pem_certs(cert)?;
    let f = File::open(key).map_err(|e| format!("{}: {e}", key.display()))?;
    let key = rustls_pemfile::private_key(&mut BufReader::new(f))
        .map_err(|e| format!("{}: {e}", key.display()))?
        .ok_or_else(|| format!("{}: no private key", key.display()))?;
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let builder = ServerConfig::builder_with_provider(provider.clone())
        .with_safe_default_protocol_versions()
        .map_err(|e| e.to_string())?;
    let builder = match client_ca {
        Some(ca) => {
            let mut roots = RootCertStore::empty();
            for c in pem_certs(ca)? {
                roots.add(c).map_err(|e| format!("{}: {e}", ca.display()))?;
            }
            let v = WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider)
                .allow_unauthenticated()
                .build()
                .map_err(|e| format!("client verifier: {e}"))?;
            builder.with_client_cert_verifier(v)
        }
        None => builder.with_no_client_auth(),
    };
    let mut c = builder.with_single_cert(chain, key).map_err(|e| format!("server certificate: {e}"))?;
    c.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    Ok(Arc::new(c))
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

pub async fn serve(listener: TcpListener, tls: Arc<ServerConfig>, router: Router, _app: AppState) {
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
        tokio::spawn(async move {
            let stream = match tokio::time::timeout(Duration::from_secs(10), acceptor.accept(tcp)).await {
                Ok(Ok(s)) => s,
                Ok(Err(e)) => {
                    tracing::debug!(%peer, "TLS handshake: {e}");
                    return;
                }
                Err(_) => return,
            };
            let device = match stream.get_ref().1.peer_certificates().and_then(|c| c.first()) {
                Some(cert) => match device_identity(cert.as_ref()) {
                    Ok(d) => Some(d),
                    Err(e) => {
                        tracing::info!(%peer, "{e}; closing");
                        return;
                    }
                },
                None => None,
            };
            let info = ConnInfo { peer, device };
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

#[cfg(test)]
mod tests {
    use super::*;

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
