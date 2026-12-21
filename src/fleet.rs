//! The fleet: which middleware nodes exist, what hardware each one is, and
//! which target specialization that makes it.
//!
//! The server's own Zenoh session asks every node for `sys/info` with one
//! wildcard query (`@mw/node/*/sys/info`, what `mwctl scout` asks), then
//! each node that answered for `sys/manifest`. A node is told apart by what
//! it reports itself: chip, board, ABI, payload store, import groups,
//! buses, sources and limits. Nothing is sent to a node besides those two
//! reads.
//!
//! A *target* is a hardware description in the form the model tool keeps
//! per target (`name`, `interpreter`, `max_memory_bytes`,
//! `max_image_bytes`, ...), read from `EQUUS_TARGETS_DIR`. A node's
//! *specialization* is the target whose `chips` patterns match the chip or
//! the board the node reports.

use crate::app::{AppState, Caller, Refusal};
use crate::policy::glob;
use crate::store::{now_secs, JsonFile, StoreError};
use axum::body::Bytes;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use middleware::loader::manifest::{Groups, Manifest};
use middleware::loader::{Caps, DeviceInfo, PayloadStatus};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;
use std::time::Duration;

/// The wildcard every node's `sys/info` answers on.
pub const INFO_QUERY: &str = "@mw/node/*/sys/info";
/// How long one query waits for answers.
const QUERY_WAIT: Duration = Duration::from_secs(2);
/// The most nodes kept; a mesh that answers with more is reported, not stored.
pub const MAX_NODES: usize = 4096;
const MAX_LABELS: usize = 16;

/// A node id as nodes and tools write it: 16 lowercase hex digits.
pub fn node_id_ok(s: &str) -> bool {
    s.len() == 16 && s.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// The node id in a reply key `@mw/node/<id>/<key>`.
pub fn node_of_key<'a>(key: &'a str, tail: &str) -> Option<&'a str> {
    let rest = key.strip_prefix("@mw/node/")?;
    let (id, t) = rest.split_once('/')?;
    (t == tail && node_id_ok(id)).then_some(id)
}

/// A label: a short lowercase name, for grouping nodes.
pub fn label_ok(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 32
        && s.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        && !s.starts_with('-')
        && !s.ends_with('-')
}

/// What a node offers payloads, from its `sys/manifest`.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Offers {
    pub abi: u16,
    pub groups: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub board: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub i2c: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub spi: Option<Value>,
    /// The sample sources by name (`imu`, `microphone`, `frames`), each
    /// with what it can be asked for.
    #[serde(default)]
    pub sources: BTreeMap<String, Value>,
    #[serde(default)]
    pub links: Vec<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limits: Option<Limits>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub control: Option<Value>,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Limits {
    pub routes: u8,
    pub subscriptions: u8,
    pub channels: u8,
    pub max_message: u16,
}

impl Offers {
    pub fn from_manifest(m: &Manifest) -> Offers {
        let mut sources = BTreeMap::new();
        if let Some(i) = &m.imu {
            sources.insert(
                "imu".to_string(),
                json!({
                    "rates_hz": i.rates_hz().collect::<Vec<_>>(),
                    "ranges_g": i.ranges_g().collect::<Vec<_>>(),
                    "mag_rates_hz": i.mag_rates_hz().collect::<Vec<_>>(),
                }),
            );
        }
        if let Some(mic) = &m.mic {
            sources
                .insert("microphone".to_string(), json!({"rates_hz": mic.rates_hz().collect::<Vec<_>>(), "max_gain_db": mic.max_gain_db}));
        }
        if let Some(f) = &m.frames {
            sources.insert("frames".to_string(), json!({"max_width": f.max_width, "max_height": f.max_height}));
        }
        Offers {
            abi: m.abi,
            groups: Groups::NAMED.iter().filter(|(g, _)| m.groups.contains(*g)).map(|(_, n)| n.to_string()).collect(),
            board: m.board.as_ref().and_then(|b| b.as_str()).map(clean),
            i2c: m.i2c.map(|b| json!({"buses": b.buses, "min_hz": b.min_hz, "max_hz": b.max_hz})),
            spi: m.spi.map(|b| json!({"buses": b.buses})),
            sources,
            links: m.links().iter().map(|l| json!({"id": l.id, "kind": l.kind.name().unwrap_or("unknown")})).collect(),
            limits: m.limits.map(|l| Limits {
                routes: l.routes,
                subscriptions: l.subscriptions,
                channels: l.channels,
                max_message: l.max_message,
            }),
            control: m.control.map(|c| json!({"points": c.points, "pages": c.pages})),
        }
    }
}

/// Text a node sent, made safe to show: printable ASCII, at most 64 characters.
fn clean(s: &str) -> String {
    s.chars().filter(|c| c.is_ascii_graphic() || *c == ' ').take(64).collect()
}

pub fn status_name(s: PayloadStatus) -> &'static str {
    match s {
        PayloadStatus::Empty => "empty",
        PayloadStatus::Stopped => "stopped",
        PayloadStatus::Running => "running",
        PayloadStatus::Trapped => "trapped",
        PayloadStatus::Loading => "loading",
    }
}

/// One node, as last heard.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Node {
    pub id: String,
    pub chip: String,
    pub firmware: String,
    pub abi: u16,
    /// The payload store's size in bytes; 0 for a node with no runtime.
    pub capacity: u32,
    /// `empty`, `stopped`, `running`, `trapped` or `loading`.
    pub payload: String,
    pub caps: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub offers: Option<Offers>,
    pub first_seen: u64,
    pub last_seen: u64,
    #[serde(default)]
    pub labels: Vec<String>,
    /// Whether the last scan heard it. Not stored: after a restart a node
    /// is offline until a scan hears it.
    #[serde(skip)]
    pub online: bool,
}

impl Node {
    /// Decodes a `sys/info` answer for the node `id`.
    pub fn from_info(id: &str, bytes: &[u8], now: u64) -> Option<Node> {
        let info = DeviceInfo::decode(bytes)?;
        Some(Node {
            id: id.to_string(),
            chip: clean(info.chip),
            firmware: clean(info.firmware),
            abi: info.abi_version,
            capacity: info.capacity,
            payload: status_name(info.status).to_string(),
            caps: Caps::NAMED.iter().filter(|(c, _)| info.caps.contains(*c)).map(|(_, n)| n.to_string()).collect(),
            first_seen: now,
            last_seen: now,
            online: true,
            ..Node::default()
        })
    }
}

/// A hardware target, in the model tool's per-target form. Keys this
/// server does not use are ignored.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Target {
    pub name: String,
    #[serde(default)]
    pub interpreter: Option<String>,
    #[serde(default)]
    pub sram_bytes: Option<u64>,
    #[serde(default)]
    pub payload_heap_bytes: Option<u64>,
    /// The most linear memory a payload may ask for.
    #[serde(default)]
    pub max_memory_bytes: Option<u64>,
    #[serde(default)]
    pub max_image_bytes: Option<u64>,
    /// Patterns (`*` matches any run) for the chip or the board a node of
    /// this target reports. Left out, the target's own name.
    #[serde(default)]
    pub chips: Vec<String>,
}

impl Target {
    pub fn parse(text: &str) -> Result<Target, String> {
        let t: Target = toml::from_str(text).map_err(|e| e.message().to_string())?;
        if !label_ok(&t.name) {
            return Err("name must be lowercase letters, digits and dashes".into());
        }
        if t.chips.iter().any(|c| c.is_empty() || c.len() > 64) {
            return Err("each chips pattern must be 1 to 64 characters".into());
        }
        Ok(t)
    }

    fn patterns(&self) -> Vec<&str> {
        if self.chips.is_empty() {
            vec![self.name.as_str()]
        } else {
            self.chips.iter().map(String::as_str).collect()
        }
    }
}

/// Reads every `*.toml` in `dir`. A file that does not parse stops the
/// server, named, as a bad policy does.
pub fn load_targets(dir: &std::path::Path) -> Result<Vec<Target>, String> {
    let mut out: Vec<Target> = Vec::new();
    let mut names: Vec<PathBuf> = std::fs::read_dir(dir)
        .map_err(|e| format!("{}: {e}", dir.display()))?
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|p| p.extension().is_some_and(|x| x == "toml"))
        .collect();
    names.sort();
    for p in names {
        let text = std::fs::read_to_string(&p).map_err(|e| format!("{}: {e}", p.display()))?;
        let t = Target::parse(&text).map_err(|e| format!("{}: {e}", p.display()))?;
        if out.iter().any(|o| o.name == t.name) {
            return Err(format!("{}: a second target named {}", p.display(), t.name));
        }
        out.push(t);
    }
    Ok(out)
}

/// Which target a node is, and how that was decided.
#[derive(Debug, Clone, Default, PartialEq, Serialize)]
pub struct Specialization {
    /// The matched target; None when no target's patterns fit.
    pub target: Option<String>,
    /// `board` or `chip`, and the pattern that matched.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub matched: Option<String>,
    /// Where what the node reports differs from what the target says.
    pub notes: Vec<String>,
}

/// The node's specialization among `targets`. The board is tried before
/// the chip (it is the more specific name), and of several patterns that
/// match the one with the most literal characters wins; a tie goes to the
/// first target by name.
pub fn classify(node: &Node, targets: &[Target]) -> Specialization {
    let board = node.offers.as_ref().and_then(|o| o.board.as_deref());
    let mut best: Option<(usize, &Target, String)> = None;
    for (rank, (what, value)) in [("board", board), ("chip", Some(node.chip.as_str()))].into_iter().enumerate() {
        let Some(value) = value.filter(|v| !v.is_empty()) else { continue };
        for t in targets {
            for pat in t.patterns() {
                if glob(pat, value) {
                    // A board match outranks any chip match.
                    let score = (1 - rank) * 1000 + pat.bytes().filter(|b| *b != b'*').count();
                    if best.as_ref().is_none_or(|(s, bt, _)| score > *s || (score == *s && t.name < bt.name)) {
                        best = Some((score, t, format!("{what} {value} matches {pat}")));
                    }
                }
            }
        }
    }
    let Some((_, t, matched)) = best else {
        return Specialization { target: None, matched: None, notes: vec![format!("no target describes chip {}", node.chip)] };
    };
    let mut notes = Vec::new();
    if let Some(max) = t.max_image_bytes {
        if u64::from(node.capacity) != max {
            notes.push(format!("the node's payload store is {} bytes; the target says {max}", node.capacity));
        }
    }
    if node.capacity == 0 {
        notes.push("the node has no payload runtime".into());
    }
    Specialization { target: Some(t.name.clone()), matched: Some(matched), notes }
}

#[derive(Default, Serialize, Deserialize)]
struct Saved {
    nodes: BTreeMap<String, Node>,
}

#[derive(Default)]
pub struct ScanStats {
    pub scans: AtomicU64,
    pub failed: AtomicU64,
    pub last: AtomicU64,
}

/// The registry: every node ever heard, kept in `nodes.json`.
pub struct Fleet {
    nodes: Mutex<BTreeMap<String, Node>>,
    file: JsonFile<Saved>,
    pub targets: Vec<Target>,
    pub stats: ScanStats,
}

impl Fleet {
    /// Opens the registry in `dir`. A `nodes.json` that does not parse is
    /// an error: it is never replaced.
    pub fn open(dir: &std::path::Path, targets: Vec<Target>) -> Result<Fleet, StoreError> {
        let file = JsonFile::<Saved>::new(dir.join("nodes.json"));
        let nodes = file.load()?.nodes;
        Ok(Fleet { nodes: Mutex::new(nodes), file, targets, stats: ScanStats::default() })
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, BTreeMap<String, Node>> {
        self.nodes.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn save(&self, nodes: &BTreeMap<String, Node>) {
        let r: Result<(), StoreError> = self.file.update(|doc| {
            doc.nodes = nodes.clone();
            Ok(((), true))
        });
        if let Err(e) = r {
            tracing::error!("the node registry was not saved: {e}");
        }
    }

    /// Takes one scan's answers: `heard` are the nodes that answered
    /// `sys/info` (with the manifest of each that answered that too).
    /// Every other known node goes offline. Returns what changed, for the
    /// journal: `(id, "appeared" | "returned" | "lost" | "changed")`.
    pub fn observe(&self, heard: Vec<Node>, now: u64) -> Vec<(String, &'static str)> {
        let mut events = Vec::new();
        let mut nodes = self.lock();
        let ids: BTreeSet<String> = heard.iter().map(|n| n.id.clone()).collect();
        for mut n in heard {
            match nodes.get(&n.id) {
                None if nodes.len() >= MAX_NODES => {
                    tracing::warn!("node {} not kept: the registry holds {MAX_NODES}", n.id);
                    continue;
                }
                None => events.push((n.id.clone(), "appeared")),
                Some(old) => {
                    n.first_seen = old.first_seen;
                    n.labels = old.labels.clone();
                    // A node that answered sys/info but not sys/manifest
                    // this time keeps the manifest it last sent.
                    if n.offers.is_none() {
                        n.offers = old.offers.clone();
                    }
                    if !old.online {
                        events.push((n.id.clone(), "returned"));
                    } else if (&old.chip, &old.firmware, old.abi, old.capacity, &old.payload, &old.offers)
                        != (&n.chip, &n.firmware, n.abi, n.capacity, &n.payload, &n.offers)
                    {
                        events.push((n.id.clone(), "changed"));
                    }
                }
            }
            nodes.insert(n.id.clone(), n);
        }
        for n in nodes.values_mut() {
            if n.online && !ids.contains(&n.id) {
                n.online = false;
                events.push((n.id.clone(), "lost"));
            }
        }
        self.stats.scans.fetch_add(1, Ordering::Relaxed);
        self.stats.last.store(now, Ordering::Relaxed);
        self.save(&nodes);
        events
    }

    pub fn all(&self) -> Vec<Node> {
        self.lock().values().cloned().collect()
    }

    pub fn get(&self, id: &str) -> Option<Node> {
        self.lock().get(id).cloned()
    }

    /// Replaces a node's labels; false when there is no such node.
    pub fn label(&self, id: &str, labels: Vec<String>) -> bool {
        let mut nodes = self.lock();
        let Some(n) = nodes.get_mut(id) else { return false };
        n.labels = labels;
        self.save(&nodes);
        true
    }

    /// A node as the API shows it: what it reported, and its specialization.
    pub fn view(&self, n: &Node) -> Value {
        let mut v = serde_json::to_value(n).expect("a node serialises");
        v["online"] = json!(n.online);
        v["specialization"] = serde_json::to_value(classify(n, &self.targets)).expect("serialises");
        v
    }

    /// (online, offline)
    pub fn counts(&self) -> (usize, usize) {
        let nodes = self.lock();
        let on = nodes.values().filter(|n| n.online).count();
        (on, nodes.len() - on)
    }
}

/// One scan over the server's Zenoh session: `sys/info` of every node,
/// then `sys/manifest` of each that answered. Reads only.
pub async fn scan(session: &zenoh::Session, now: u64) -> Result<Vec<Node>, String> {
    let replies = session.get(INFO_QUERY).timeout(QUERY_WAIT).await.map_err(|e| e.to_string())?;
    let mut heard: BTreeMap<String, Node> = BTreeMap::new();
    while let Ok(reply) = replies.recv_async().await {
        let Ok(sample) = reply.result() else { continue };
        let Some(id) = node_of_key(sample.key_expr().as_str(), "sys/info") else { continue };
        let Some(node) = Node::from_info(id, &sample.payload().to_bytes(), now) else {
            tracing::debug!("node {id}: sys/info did not decode");
            continue;
        };
        heard.insert(node.id.clone(), node);
    }
    let asks = heard.keys().cloned().map(|id| async move {
        let key = format!("@mw/node/{id}/sys/manifest");
        let replies = session.get(&key).timeout(QUERY_WAIT).await.ok()?;
        while let Ok(reply) = replies.recv_async().await {
            if let Ok(sample) = reply.result() {
                if let Ok(m) = Manifest::decode(&sample.payload().to_bytes()) {
                    return Some((id, Offers::from_manifest(&m)));
                }
            }
        }
        None
    });
    for (id, offers) in futures_util::future::join_all(asks).await.into_iter().flatten() {
        if let Some(n) = heard.get_mut(&id) {
            n.offers = Some(offers);
        }
    }
    Ok(heard.into_values().collect())
}

/// Scans once and records what changed. An error when the session is not
/// up or the query could not be sent.
pub async fn scan_now(app: &AppState) -> Result<usize, String> {
    let session = app.zenoh.get().ok_or("not connected to zenohd")?;
    let now = now_secs();
    match scan(session, now).await {
        Ok(heard) => {
            let n = heard.len();
            for (id, what) in app.fleet.observe(heard, now) {
                app.journal.record("fleet", &format!("node_{what}"), json!({"node": id}));
            }
            Ok(n)
        }
        Err(e) => {
            app.fleet.stats.failed.fetch_add(1, Ordering::Relaxed);
            Err(e)
        }
    }
}

/// Scans every `every` for as long as the server runs.
pub fn start(app: AppState, every: Duration) {
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(every);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tick.tick().await;
            if app.zenoh.get().is_some() {
                if let Err(e) = scan_now(&app).await {
                    tracing::warn!("fleet scan: {e}");
                }
            }
        }
    });
}

// --- the API ------------------------------------------------------------------

fn listing(app: &AppState) -> Value {
    let nodes: Vec<Value> = app.fleet.all().iter().map(|n| app.fleet.view(n)).collect();
    json!({
        "nodes": nodes,
        "scanned_at": app.fleet.stats.last.load(Ordering::Relaxed),
        "connected": app.zenoh.get().is_some(),
    })
}

/// `GET /api/nodes`: every node heard, online or not.
pub async fn nodes(State(app): State<AppState>, Caller(p): Caller) -> Result<Response, Refusal> {
    app.role(&p, "fleet")?;
    Ok(Json(listing(&app)).into_response())
}

/// `GET /api/nodes/<id>`
pub async fn node(State(app): State<AppState>, Caller(p): Caller, Path(id): Path<String>) -> Result<Response, Refusal> {
    app.role(&p, "fleet")?;
    let n = app.fleet.get(&id).ok_or_else(|| Refusal::new(StatusCode::NOT_FOUND, "no node with that id"))?;
    Ok(Json(app.fleet.view(&n)).into_response())
}

/// `GET /api/targets`: the hardware targets this server knows.
pub async fn targets(State(app): State<AppState>, Caller(p): Caller) -> Result<Response, Refusal> {
    app.role(&p, "fleet")?;
    Ok(Json(json!({"targets": app.fleet.targets})).into_response())
}

/// `POST /api/nodes/scan`: scan now, and answer with the listing.
pub async fn rescan(State(app): State<AppState>, Caller(p): Caller) -> Result<Response, Refusal> {
    app.role(&p, "admin")?;
    scan_now(&app).await.map_err(|e| Refusal::new(StatusCode::SERVICE_UNAVAILABLE, format!("the scan failed: {e}")))?;
    Ok(Json(listing(&app)).into_response())
}

/// `PUT /api/nodes/<id>/labels` `{labels: [...]}`
pub async fn set_labels(
    State(app): State<AppState>,
    Caller(p): Caller,
    Path(id): Path<String>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Response, Refusal> {
    app.role(&p, "admin")?;
    crate::certs::json_request(&headers)?;
    let body = crate::enroll::json_object(&body)?;
    let bad = || {
        Refusal::new(StatusCode::BAD_REQUEST, format!("labels must be at most {MAX_LABELS} lowercase names of letters, digits and dashes"))
    };
    let list = body.get("labels").and_then(Value::as_array).ok_or_else(bad)?;
    let mut labels = BTreeSet::new();
    for l in list {
        labels.insert(l.as_str().filter(|l| label_ok(l)).ok_or_else(bad)?.to_string());
    }
    if labels.len() > MAX_LABELS {
        return Err(bad());
    }
    let labels: Vec<String> = labels.into_iter().collect();
    if !app.fleet.label(&id, labels.clone()) {
        return Err(Refusal::new(StatusCode::NOT_FOUND, "no node with that id"));
    }
    app.journal.record(&crate::certs::who(&p), "node_labelled", json!({"node": id, "labels": labels}));
    let n = app.fleet.get(&id).expect("just labelled");
    Ok(Json(app.fleet.view(&n)).into_response())
}

/// The fleet's part of the Prometheus exposition.
pub fn metrics(app: &AppState, x: &mut crate::metrics::Exposition) {
    let (on, off) = app.fleet.counts();
    const NODES: &str = "Middleware nodes this server has heard, by whether the last scan heard them";
    x.sample("equus_fleet_nodes", NODES, on as f64, "{state=\"online\"}");
    x.sample("equus_fleet_nodes", NODES, off as f64, "{state=\"offline\"}");
    const SCANS: &str = "Fleet scans since start, by outcome";
    x.sample("equus_fleet_scans_total", SCANS, app.fleet.stats.scans.load(Ordering::Relaxed) as f64, "{outcome=\"ok\"}");
    x.sample("equus_fleet_scans_total", SCANS, app.fleet.stats.failed.load(Ordering::Relaxed) as f64, "{outcome=\"failed\"}");
}

#[cfg(test)]
pub mod testing {
    use super::*;
    use middleware::loader::manifest::{BoardName, ImuSource, Limits as MwLimits};
    use middleware::transport::SenderId;

    pub fn sender(id: &str) -> SenderId {
        let mut b = [0u8; 8];
        for (i, byte) in b.iter_mut().enumerate() {
            *byte = u8::from_str_radix(&id[2 * i..2 * i + 2], 16).unwrap();
        }
        SenderId(b)
    }

    /// A `sys/info` answer as a node encodes it.
    pub fn info(id: &str, chip: &str, abi: u16, capacity: u32, status: PayloadStatus) -> Vec<u8> {
        let i = DeviceInfo { abi_version: abi, capacity, status, chip, firmware: "1.2.3", node: Some(sender(id)), caps: Caps::SERVE };
        let mut out = [0u8; 256];
        let n = i.encode(&mut out).unwrap();
        out[..n].to_vec()
    }

    /// A `sys/manifest` answer: `groups` by name, an optional board name,
    /// an IMU when asked for.
    pub fn manifest(abi: u16, groups: &[&str], board: Option<&str>, imu: bool, channels: u8) -> Vec<u8> {
        let mut g = Groups::NONE;
        for name in groups {
            g = g.with(Groups::NAMED.iter().find(|(_, n)| n == name).unwrap().0);
        }
        let mut m = Manifest::new(abi).with_groups(g).with_limits(MwLimits { routes: 4, subscriptions: 8, channels, max_message: 512 });
        if let Some(b) = board {
            m = m.with_board(BoardName::new(b).unwrap());
        }
        if imu {
            m = m.with_imu(ImuSource::ALL);
        }
        let mut out = [0u8; 384];
        let n = m.encode(&mut out).unwrap();
        out[..n].to_vec()
    }

    /// A node as a scan hears it.
    pub fn node(id: &str, chip: &str, abi: u16, capacity: u32, manifest_bytes: Option<&[u8]>) -> Node {
        let mut n = Node::from_info(id, &info(id, chip, abi, capacity, PayloadStatus::Empty), 100).unwrap();
        n.offers = manifest_bytes.map(|b| Offers::from_manifest(&Manifest::decode(b).unwrap()));
        n
    }

    pub const POSIX: &str = "name = \"posix-node\"\ninterpreter = \"wasmi\"\nmax_memory_bytes = 1048576\nmax_image_bytes = 258048\nchips = [\"linux-*\"]\nprovenance = \"declared\"\n";
    pub const RP2040: &str =
        "name = \"rp2040\"\ninterpreter = \"micro\"\nsram_bytes = 270336\npayload_heap_bytes = 163840\nmax_memory_bytes = 65536\nmax_image_bytes = 32768\n";

    pub fn targets() -> Vec<Target> {
        vec![Target::parse(POSIX).unwrap(), Target::parse(RP2040).unwrap()]
    }
}

#[cfg(test)]
mod tests {
    use super::testing::{manifest, node, targets, POSIX, RP2040};
    use super::*;
    use crate::store::testdir::TestDir;

    #[test]
    fn a_node_is_what_its_sys_info_and_manifest_say() {
        let m = manifest(10, &["timers", "serve", "channels"], Some("pico <b>"), true, 16);
        let n = node("00000000000000a1", "linux-x86_64", 10, 258_048, Some(&m));
        assert_eq!(
            (n.chip.as_str(), n.firmware.as_str(), n.abi, n.capacity, n.payload.as_str()),
            ("linux-x86_64", "1.2.3", 10, 258_048, "empty")
        );
        assert_eq!(n.caps, ["serve"]);
        let o = n.offers.unwrap();
        assert_eq!(o.groups, ["timers", "serve", "channels"]);
        assert_eq!(o.board.as_deref(), Some("pico <b>"));
        assert_eq!(o.limits, Some(Limits { routes: 4, subscriptions: 8, channels: 16, max_message: 512 }));
        assert!(o.sources["imu"]["rates_hz"].as_array().is_some_and(|r| !r.is_empty()));
        // Bytes that are not a sys/info are no node.
        assert!(Node::from_info("00000000000000a1", b"\x01", 1).is_none());
    }

    #[test]
    fn node_ids_keys_and_labels_are_checked() {
        assert!(node_id_ok("00000000000000a1"));
        for bad in ["", "00000000000000A1", "00000000000000a", "00000000000000a11", "0000000000000/a1", "*"] {
            assert!(!node_id_ok(bad), "{bad}");
        }
        assert_eq!(node_of_key("@mw/node/00000000000000a1/sys/info", "sys/info"), Some("00000000000000a1"));
        assert_eq!(node_of_key("@mw/node/00000000000000a1/sys/manifest", "sys/info"), None);
        assert_eq!(node_of_key("@mw/node/zz/sys/info", "sys/info"), None);
        assert_eq!(node_of_key("other/00000000000000a1/sys/info", "sys/info"), None);
        assert!(label_ok("line-2") && label_ok("a"));
        for bad in ["", "Line", "-a", "a-", "a b", &"a".repeat(33)] {
            assert!(!label_ok(bad), "{bad}");
        }
    }

    #[test]
    fn a_target_is_read_from_the_model_tools_form() {
        let t = Target::parse(POSIX).unwrap();
        assert_eq!((t.name.as_str(), t.max_memory_bytes, t.max_image_bytes), ("posix-node", Some(1_048_576), Some(258_048)));
        assert_eq!(t.patterns(), ["linux-*"]);
        assert_eq!(Target::parse(RP2040).unwrap().patterns(), ["rp2040"]);
        assert!(Target::parse("name = \"Bad Name\"").is_err());
        assert!(Target::parse("interpreter = \"wasmi\"").is_err());
        assert!(Target::parse("name = \"x\"\nchips = [\"\"]").is_err());
    }

    #[test]
    fn targets_are_loaded_from_a_directory_and_a_bad_file_is_named() {
        let dir = TestDir::new("targets");
        std::fs::write(dir.path().join("posix-node.toml"), POSIX).unwrap();
        std::fs::write(dir.path().join("rp2040.toml"), RP2040).unwrap();
        std::fs::write(dir.path().join("notes.txt"), "not a target").unwrap();
        let names: Vec<String> = load_targets(dir.path()).unwrap().into_iter().map(|t| t.name).collect();
        assert_eq!(names, ["posix-node", "rp2040"]);
        std::fs::write(dir.path().join("again.toml"), RP2040).unwrap();
        assert!(load_targets(dir.path()).unwrap_err().contains("a second target named rp2040"));
        std::fs::write(dir.path().join("again.toml"), "name = 3").unwrap();
        assert!(load_targets(dir.path()).unwrap_err().contains("again.toml"));
        assert!(load_targets(&dir.path().join("missing")).is_err());
    }

    #[test]
    fn a_node_is_classified_by_its_board_then_its_chip() {
        let ts = targets();
        let linux = node("00000000000000a1", "linux-x86_64", 10, 258_048, None);
        let s = classify(&linux, &ts);
        assert_eq!(s.target.as_deref(), Some("posix-node"));
        assert_eq!(s.matched.as_deref(), Some("chip linux-x86_64 matches linux-*"));
        assert!(s.notes.is_empty());

        // The store the node reports is compared with the target's.
        let small = node("00000000000000a2", "rp2040", 10, 16_384, None);
        let s = classify(&small, &ts);
        assert_eq!(s.target.as_deref(), Some("rp2040"));
        assert_eq!(s.notes, ["the node's payload store is 16384 bytes; the target says 32768"]);

        // A board name wins over the chip.
        let m = manifest(10, &["gpio"], Some("rp2040"), false, 4);
        let odd = node("00000000000000a3", "linux-x86_64", 10, 32_768, Some(&m));
        assert_eq!(classify(&odd, &ts).target.as_deref(), Some("rp2040"));

        let unknown = node("00000000000000a4", "esp32c3", 10, 0, None);
        let s = classify(&unknown, &ts);
        assert_eq!(s.target, None);
        assert_eq!(s.notes, ["no target describes chip esp32c3"]);
    }

    #[test]
    fn the_more_literal_pattern_wins() {
        let mut ts = targets();
        ts.push(Target::parse("name = \"kd240\"\nchips = [\"linux-aarch64\"]").unwrap());
        ts.push(Target::parse("name = \"anything\"\nchips = [\"*\"]").unwrap());
        let n = node("00000000000000a1", "linux-aarch64", 10, 258_048, None);
        assert_eq!(classify(&n, &ts).target.as_deref(), Some("kd240"));
        let n = node("00000000000000a1", "stm32", 10, 258_048, None);
        assert_eq!(classify(&n, &ts).target.as_deref(), Some("anything"));
    }

    #[test]
    fn the_registry_tracks_nodes_across_scans_and_restarts() {
        let dir = TestDir::new("fleet");
        let fleet = Fleet::open(dir.path(), targets()).unwrap();
        let a = || node("00000000000000a1", "linux-x86_64", 10, 258_048, Some(&manifest(10, &["timers"], None, false, 16)));
        let b = || node("00000000000000b2", "rp2040", 10, 32_768, None);
        assert_eq!(
            fleet.observe(vec![a(), b()], 100),
            [("00000000000000a1".to_string(), "appeared"), ("00000000000000b2".to_string(), "appeared")]
        );
        assert!(fleet.label("00000000000000a1", vec!["line-2".into()]));
        assert!(!fleet.label("00000000000000ff", vec![]));
        // b does not answer: it is lost, and stays listed.
        let mut a2 = a();
        a2.last_seen = 200;
        assert_eq!(fleet.observe(vec![a2], 200), [("00000000000000b2".to_string(), "lost")]);
        assert_eq!(fleet.counts(), (1, 1));
        let kept = fleet.get("00000000000000a1").unwrap();
        assert_eq!((kept.first_seen, kept.last_seen, kept.labels.as_slice()), (100, 200, &["line-2".to_string()][..]));
        // A node that answers sys/info alone keeps its last manifest; a new payload state is a change.
        let mut a3 = node("00000000000000a1", "linux-x86_64", 10, 258_048, None);
        a3.payload = "running".into();
        assert_eq!(
            fleet.observe(vec![a3, b()], 300),
            [("00000000000000a1".to_string(), "changed"), ("00000000000000b2".to_string(), "returned")]
        );
        assert!(fleet.get("00000000000000a1").unwrap().offers.is_some());

        // After a restart the nodes are known and offline until heard.
        let again = Fleet::open(dir.path(), targets()).unwrap();
        assert_eq!(again.counts(), (0, 2));
        assert_eq!(again.get("00000000000000a1").unwrap().labels, ["line-2"]);
        let v = again.view(&again.get("00000000000000a1").unwrap());
        assert_eq!((v["online"].as_bool(), v["specialization"]["target"].as_str()), (Some(false), Some("posix-node")));

        // A registry that does not parse is never replaced.
        std::fs::write(dir.path().join("nodes.json"), "{ not json").unwrap();
        assert!(Fleet::open(dir.path(), vec![]).is_err());
        assert_eq!(std::fs::read_to_string(dir.path().join("nodes.json")).unwrap(), "{ not json");
    }
}
