//! Who is asking: a device (a verified client certificate), a person (an
//! OpenID Connect login or bearer token), or nobody.

use serde::Serialize;

#[derive(Debug, Clone, Serialize)]
#[serde(tag = "kind", rename_all = "lowercase")]
pub enum Principal {
    Device(Device),
    User(User),
    /// A machine holding one of this server's own bearer tokens: the
    /// certificate signer (`signer`), the metrics scraper (`metrics`) or
    /// the rollout agent (`rollout`). The policy names it `service:<name>`.
    Service(Service),
    Anonymous,
}

#[derive(Debug, Clone, Serialize)]
pub struct Service {
    pub name: &'static str,
}

#[derive(Debug, Clone, Serialize)]
pub struct Device {
    /// The certificate's subject common name: the device id.
    pub id: String,
    pub subject: String,
    /// SHA-256 of the certificate (hex).
    pub fingerprint: String,
    /// URI and DNS subject alternative names (a SPIFFE ID, say).
    pub sans: Vec<String>,
    #[serde(skip)]
    pub spki_der: Vec<u8>,
}

#[derive(Debug, Clone, Serialize)]
pub struct User {
    pub sub: String,
    pub email: Option<String>,
    pub name: Option<String>,
    pub groups: Vec<String>,
    /// "session" (browser login), "bearer" (Authorization header) or
    /// "introspection" (an enrolment token the issuer vouched for).
    pub via: &'static str,
}

impl Principal {
    /// One line for logs and the audit trail.
    pub fn label(&self) -> String {
        match self {
            Principal::Device(d) => format!("device:{}", d.id),
            Principal::User(u) => match &u.email {
                Some(e) => format!("user:{} ({e})", u.sub),
                None => format!("user:{}", u.sub),
            },
            Principal::Service(s) => format!("service:{}", s.name),
            Principal::Anonymous => "anonymous".into(),
        }
    }
}
