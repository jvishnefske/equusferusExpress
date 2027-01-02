//! What the console keeps on disk: the certificate request list
//! (`requests.json`) and the event journal (`audit.log`).
//!
//! * A request list that does not parse is never replaced: every request
//!   that needs it fails, and the log names the file, until it is repaired
//!   by hand. Only a missing file is an empty list.
//! * The journal is one JSON object per line. It moves to `audit.log.1`
//!   when it reaches its size limit, so it cannot fill the volume that
//!   also holds the request list.

use crate::admin::rfc3339;
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use std::collections::VecDeque;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

pub fn now_secs() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

pub fn now_rfc3339() -> String {
    rfc3339(now_secs())
}

/// A random (version 4) UUID, lowercase.
pub fn uuid() -> String {
    use rand::RngCore;
    let mut b = [0u8; 16];
    rand::rngs::OsRng.fill_bytes(&mut b);
    b[6] = (b[6] & 0x0f) | 0x40;
    b[8] = (b[8] & 0x3f) | 0x80;
    let h: String = b.iter().map(|x| format!("{x:02x}")).collect();
    format!("{}-{}-{}-{}-{}", &h[0..8], &h[8..12], &h[12..16], &h[16..20], &h[20..32])
}

/// Lowercase `8-4-4-4-12` hex.
pub fn is_uuid(s: &str) -> bool {
    s.len() == 36
        && s.bytes().enumerate().all(|(i, b)| match i {
            8 | 13 | 18 | 23 => b == b'-',
            _ => b.is_ascii_digit() || (b'a'..=b'f').contains(&b),
        })
}

/// One certificate request: queued from the page for the signer, or issued
/// at once by enrolment (`via` = `mwctl`).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct CertRequest {
    pub rid: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub request_id: Option<String>,
    pub identity: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub profile: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub csr: Option<String>,
    pub requested_by: String,
    pub requested_at: String,
    pub status: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub claimed_at: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub serial: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub certificate: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub csr_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub completed_at: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub via: Option<String>,
}

impl CertRequest {
    /// What the page and the signer may see: never the CSR's bytes or the
    /// certificate (`/api/certs/<rid>/cert.pem` serves that).
    pub fn public(&self) -> Value {
        json!({
            "rid": self.rid,
            "identity": self.identity,
            "requested_by": self.requested_by,
            "requested_at": self.requested_at,
            "status": self.status,
            "claimed_at": self.claimed_at,
            "serial": self.serial,
            "error": self.error,
            "note": self.note,
            "completed_at": self.completed_at,
        })
    }

    /// Open requests block a second request for the same identity.
    pub fn open(&self) -> bool {
        matches!(self.status.as_str(), "pending" | "signing")
    }
}

pub const STATUSES: [&str; 4] = ["pending", "signing", "issued", "failed"];

#[derive(Debug)]
pub enum StoreError {
    /// The file exists and is not a JSON array of requests.
    Corrupt(PathBuf),
    Io(PathBuf, std::io::Error),
}

impl std::fmt::Display for StoreError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            StoreError::Corrupt(p) => {
                write!(f, "{} is not a JSON array of requests; refusing to use or overwrite it (repair or move it by hand)", p.display())
            }
            StoreError::Io(p, e) => write!(f, "{}: {e}", p.display()),
        }
    }
}

/// The request list, one JSON file, rewritten whole through a temporary
/// file and a rename.
pub struct Requests {
    path: PathBuf,
    lock: Mutex<()>,
}

impl Requests {
    pub fn new(dir: &Path) -> Requests {
        Requests { path: dir.join("requests.json"), lock: Mutex::new(()) }
    }

    fn read(&self) -> Result<Vec<CertRequest>, StoreError> {
        let text = match std::fs::read_to_string(&self.path) {
            Ok(t) => t,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(e) => return Err(StoreError::Io(self.path.clone(), e)),
        };
        serde_json::from_str(&text).map_err(|_| StoreError::Corrupt(self.path.clone()))
    }

    fn write(&self, list: &[CertRequest]) -> Result<(), StoreError> {
        let io = |e| StoreError::Io(self.path.clone(), e);
        if let Some(dir) = self.path.parent() {
            std::fs::create_dir_all(dir).map_err(io)?;
        }
        let tmp = self.path.with_extension("json.tmp");
        let text = serde_json::to_string_pretty(list).expect("requests serialise");
        std::fs::write(&tmp, text).map_err(io)?;
        std::fs::rename(&tmp, &self.path).map_err(io)
    }

    pub fn load(&self) -> Result<Vec<CertRequest>, StoreError> {
        let _g = self.lock.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        self.read()
    }

    /// Reads the list, lets `f` change it, and saves it when `f` says so
    /// (`Ok((value, true))`). One writer at a time.
    pub fn update<T, E: From<StoreError>>(&self, f: impl FnOnce(&mut Vec<CertRequest>) -> Result<(T, bool), E>) -> Result<T, E> {
        let _g = self.lock.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut list = self.read()?;
        let (value, changed) = f(&mut list)?;
        if changed {
            self.write(&list)?;
        }
        Ok(value)
    }
}

/// One JSON document in a file, with the request list's rules: a missing
/// file is the default value, a file that does not parse is never
/// replaced, and a write goes through a temporary file and a rename.
pub struct JsonFile<T> {
    path: PathBuf,
    lock: Mutex<()>,
    kind: std::marker::PhantomData<fn() -> T>,
}

impl<T: Default + serde::Serialize + serde::de::DeserializeOwned> JsonFile<T> {
    pub fn new(path: PathBuf) -> JsonFile<T> {
        JsonFile { path, lock: Mutex::new(()), kind: std::marker::PhantomData }
    }

    fn read(&self) -> Result<T, StoreError> {
        let text = match std::fs::read_to_string(&self.path) {
            Ok(t) => t,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(T::default()),
            Err(e) => return Err(StoreError::Io(self.path.clone(), e)),
        };
        serde_json::from_str(&text).map_err(|_| StoreError::Corrupt(self.path.clone()))
    }

    pub fn load(&self) -> Result<T, StoreError> {
        let _g = self.lock.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        self.read()
    }

    /// Reads the document, lets `f` change it, and saves it when `f` says
    /// so (`Ok((value, true))`). One writer at a time.
    pub fn update<V, E: From<StoreError>>(&self, f: impl FnOnce(&mut T) -> Result<(V, bool), E>) -> Result<V, E> {
        let _g = self.lock.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut doc = self.read()?;
        let (value, changed) = f(&mut doc)?;
        if changed {
            let io = |e| StoreError::Io(self.path.clone(), e);
            if let Some(dir) = self.path.parent() {
                std::fs::create_dir_all(dir).map_err(io)?;
            }
            let tmp = self.path.with_extension("json.tmp");
            std::fs::write(&tmp, serde_json::to_string_pretty(&doc).expect("the document serialises")).map_err(io)?;
            std::fs::rename(&tmp, &self.path).map_err(io)?;
        }
        Ok(value)
    }
}

/// The event journal: who did what, when. Kept in a file (when it has a
/// path) and, for the page, as the newest lines in memory.
pub struct Journal {
    path: Option<PathBuf>,
    max_bytes: u64,
    recent: Mutex<VecDeque<Value>>,
}

const RECENT: usize = 500;

impl Journal {
    pub fn file(dir: &Path, max_bytes: u64) -> Journal {
        Journal { path: Some(dir.join("audit.log")), max_bytes, recent: Mutex::new(VecDeque::new()) }
    }

    /// Appends `{at, who, action, ...detail}`. A journal that cannot be
    /// written is reported in the server log and does not fail the request
    /// that caused the line.
    pub fn record(&self, who: &str, action: &str, detail: Value) {
        let mut line = Map::new();
        line.insert("at".into(), json!(now_rfc3339()));
        line.insert("who".into(), json!(who));
        line.insert("action".into(), json!(action));
        if let Value::Object(d) = detail {
            for (k, v) in d {
                line.insert(k, v);
            }
        }
        let line = Value::Object(line);
        if let Some(path) = &self.path {
            if let Err(e) = self.append(path, &line) {
                tracing::error!("{}: {e}", path.display());
            }
        }
        {
            let mut r = self.recent.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
            if r.len() == RECENT {
                r.pop_front();
            }
            r.push_back(line);
        }
    }

    fn append(&self, path: &Path, line: &Value) -> std::io::Result<()> {
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir)?;
        }
        match std::fs::metadata(path) {
            Ok(m) if m.len() >= self.max_bytes => {
                let mut old = path.as_os_str().to_owned();
                old.push(".1");
                std::fs::rename(path, old)?;
            }
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(e),
        }
        let mut f = std::fs::OpenOptions::new().create(true).append(true).open(path)?;
        writeln!(f, "{line}")
    }

    /// The newest lines, newest first.
    pub fn recent(&self, limit: usize) -> Vec<Value> {
        self.recent.lock().unwrap_or_else(std::sync::PoisonError::into_inner).iter().rev().take(limit).cloned().collect()
    }
}

#[cfg(test)]
pub mod testdir {
    use std::path::PathBuf;

    /// A fresh directory under the build's temporary directory, removed
    /// when dropped.
    pub struct TestDir(pub PathBuf);

    impl TestDir {
        pub fn new(name: &str) -> TestDir {
            let d = std::env::temp_dir().join(format!("equus-{name}-{}-{}", std::process::id(), super::uuid()));
            std::fs::create_dir_all(&d).unwrap();
            TestDir(d)
        }
        pub fn path(&self) -> &std::path::Path {
            &self.0
        }
    }

    impl Drop for TestDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::testdir::TestDir;
    use super::*;

    fn request(identity: &str) -> CertRequest {
        CertRequest {
            rid: uuid(),
            request_id: None,
            identity: identity.into(),
            profile: None,
            csr: Some("csr".into()),
            requested_by: "owner@example.com".into(),
            requested_at: now_rfc3339(),
            status: "pending".into(),
            claimed_at: None,
            serial: None,
            certificate: None,
            csr_sha256: None,
            error: None,
            note: None,
            completed_at: None,
            via: None,
        }
    }

    #[test]
    fn uuids_are_version_4_and_recognised() {
        let u = uuid();
        assert!(is_uuid(&u), "uuid() is not in the lowercase hyphenated form");
        assert_eq!(&u[14..15], "4");
        assert_ne!(u, uuid());
        for bad in
            ["", "ABCDEF00-0000-4000-8000-000000000000", "abcdef00-0000-4000-8000-00000000000", "abcdef00_0000-4000-8000-000000000000"]
        {
            assert!(!is_uuid(bad), "{bad}");
        }
    }

    #[test]
    fn a_missing_request_list_is_empty_and_a_saved_one_reads_back() {
        let d = TestDir::new("store");
        let s = Requests::new(d.path());
        assert!(s.load().unwrap().is_empty());
        let r = request("sensor-1");
        s.update(|l| {
            l.push(r.clone());
            Ok::<_, StoreError>(((), true))
        })
        .unwrap();
        assert_eq!(s.load().unwrap(), vec![r]);
        assert!(!d.path().join("requests.json.tmp").exists(), "written through a rename");
    }

    #[test]
    fn a_corrupt_request_list_fails_loudly_and_is_never_overwritten() {
        let d = TestDir::new("corrupt");
        let s = Requests::new(d.path());
        for junk in ["{not json", "{\"an\": \"object\"}", "[{\"rid\": 1}]"] {
            std::fs::write(d.path().join("requests.json"), junk).unwrap();
            assert!(matches!(s.load(), Err(StoreError::Corrupt(_))), "{junk}");
            let r = s.update(|l| {
                l.push(request("x"));
                Ok::<_, StoreError>(((), true))
            });
            assert!(r.is_err());
            assert_eq!(std::fs::read_to_string(d.path().join("requests.json")).unwrap(), junk);
        }
    }

    #[test]
    fn the_public_view_never_carries_the_csr_or_the_certificate() {
        let mut r = request("sensor-1");
        r.certificate = Some("-----BEGIN CERTIFICATE-----".into());
        let v = r.public();
        assert!(v.get("csr").is_none() && v.get("certificate").is_none());
        assert_eq!(v["identity"], "sensor-1");
        assert!(r.open());
        r.status = "issued".into();
        assert!(!r.open());
    }

    #[test]
    fn the_journal_is_rotated_at_its_size_limit() {
        let d = TestDir::new("journal");
        let j = Journal::file(d.path(), 200);
        for i in 0..10 {
            j.record("owner@example.com", "cert_requested", json!({"rid": format!("r{i}"), "identity": "sensor-1"}));
        }
        let log = d.path().join("audit.log");
        let old = d.path().join("audit.log.1");
        assert!(old.exists(), "moved aside at the limit");
        assert!(std::fs::metadata(&log).unwrap().len() < 400);
        let line: Value = serde_json::from_str(std::fs::read_to_string(&log).unwrap().lines().last().unwrap()).unwrap();
        assert_eq!(
            (line["who"].as_str(), line["action"].as_str(), line["rid"].as_str()),
            (Some("owner@example.com"), Some("cert_requested"), Some("r9"))
        );
        assert!(line["at"].as_str().unwrap().ends_with('Z'));
        assert_eq!(j.recent(3).len(), 3);
        assert_eq!(j.recent(1)[0]["rid"], "r9");
    }
}
