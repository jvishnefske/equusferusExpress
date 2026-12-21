import { RemoteSubtle } from "./subtle-remote.js";

const subtle = new RemoteSubtle();
const $ = (id) => document.getElementById(id);

function el(tag, text, attrs = {}) {
  const e = document.createElement(tag);
  if (text !== undefined && text !== null) e.textContent = String(text);
  for (const [k, v] of Object.entries(attrs)) e.setAttribute(k, v);
  return e;
}

function row(cells, attrs) {
  const tr = el("tr", null, attrs);
  for (const c of cells) {
    const td = el("td");
    if (c instanceof Node) td.append(c); else td.textContent = c ?? "";
    tr.append(td);
  }
  return tr;
}

function showError(e) {
  const p = $("error");
  p.textContent = e ? `${e.name || "Error"}: ${e.message}` : "";
  p.hidden = !e;
}

async function get(path) {
  const r = await fetch(path, { credentials: "same-origin" });
  const j = await r.json().catch(() => ({}));
  if (r.status === 401) { location.href = "/login?next=/admin"; }
  if (!r.ok) throw Object.assign(new Error(j.message || `HTTP ${r.status}`), { name: j.error || "Error" });
  return j;
}

async function send(path, body) {
  const r = await fetch(path, { method: "POST", credentials: "same-origin", headers: { "content-type": "application/json" }, body: JSON.stringify(body) });
  const j = await r.json().catch(() => ({}));
  if (!r.ok) throw new Error(typeof j.error === "string" && !j.message ? j.error : j.message || `HTTP ${r.status}`);
  return j;
}

function bytes(n) {
  n = Number(n) || 0;
  const units = ["B", "KB", "MB", "GB"];
  let i = 0;
  while (n >= 1024 && i < units.length - 1) { n /= 1024; i++; }
  return `${n.toFixed(i ? 1 : 0)} ${units[i]}`;
}

let config = null;

async function loadChannels() {
  config = config || await get("/api/config");
  loadPanels();
  const note = $("broker-note");
  if (!config.broker) { note.textContent = "No broker monitor is configured (EQUUS_NATS_MONITOR_URL)."; return; }
  let d;
  try { d = await get("/api/channels"); } catch (e) { note.textContent = `Broker metrics unavailable: ${e.name}`; note.className = "bad"; return; }
  note.textContent = ""; note.className = "muted";
  const totals = $("broker-totals");
  totals.replaceChildren();
  for (const [k, v] of [["connections", d.connections], ["connects since start", d.total_connections], ["messages in", d.in_msgs], ["messages out", d.out_msgs],
    ["bytes in", bytes(d.in_bytes)], ["bytes out", bytes(d.out_bytes)], ["subscriptions", d.subscriptions], ["slow consumers", d.slow_consumers]]) {
    const card = el("div");
    card.append(el("dt", k), el("dd", v ?? 0));
    totals.append(card);
  }
  const tbody = $("broker-rows");
  tbody.replaceChildren();
  for (const c of d.clients) {
    tbody.append(row([c.identity, c.ip, c.uptime, c.subscriptions, c.in_msgs, c.out_msgs, bytes(c.in_bytes), bytes(c.out_bytes)]));
  }
}

let panelsShown = false;
function loadPanels() {
  if (panelsShown) return;
  panelsShown = true;
  if (!config.grafana_url) { $("panels-note").textContent = "No Grafana is configured (EQUUS_GRAFANA_URL)."; return; }
  $("panels-note").textContent = "Panels come from Grafana and need a Grafana session in this browser; the numbers above do not.";
  const dash = encodeURIComponent(config.grafana_dashboard || "");
  for (const id of [1, 2, 3, 4]) {
    const f = el("iframe", null, { loading: "lazy", title: `Grafana panel ${id}` });
    f.src = `${config.grafana_url}/d-solo/${dash}/${dash}?orgId=1&panelId=${id}&refresh=30s`;
    $("panels").append(f);
  }
}

const STUCK_MS = 10 * 60 * 1000; // a signer polls every few seconds; ten minutes in signing is not normal

// A form field as text; a File (never expected here) reads as empty.
function formText(form, name) {
  const v = form.get(name);
  return typeof v === "string" ? v : "";
}

function isStuck(r) {
  return r.status === "signing" && Boolean(r.claimed_at) && Date.now() - Date.parse(r.claimed_at) > STUCK_MS;
}

function certStatus(r, stuck) {
  let status = r.status;
  if (r.status === "signing" && r.claimed_at) status += ` since ${r.claimed_at.slice(11, 19)}`;
  if (r.error) status += ` (${r.error})`;
  if (r.note) status += ` (note: ${r.note})`;
  if (stuck) status += " (stuck?)";
  return status;
}

function certActions(r) {
  const act = el("span");
  if (r.status === "pending" || r.status === "signing") {
    const b = el("button", "cancel");
    b.addEventListener("click", () => cancelRequest(r).catch(showError));
    act.append(b);
  }
  return act;
}

function certDownload(r) {
  const cert = el("span");
  if (r.status === "issued") cert.append(el("a", "download .crt", { href: `/api/certs/${encodeURIComponent(r.rid)}/cert.pem` }));
  return cert;
}

async function loadCerts() {
  const list = await get("/api/certs");
  const tbody = $("cert-rows");
  tbody.replaceChildren();
  for (const r of list) {
    const stuck = isStuck(r);
    tbody.append(row([r.requested_at.replace("T", " ").slice(0, 19), r.requested_by, r.identity, el("span", certStatus(r, stuck), stuck ? { class: "bad" } : {}), r.serial || "", certDownload(r), certActions(r)]));
  }
}

async function cancelRequest(r) {
  const warn = r.status === "signing"
    ? "The signer claimed this request and may already have issued it. Check the signer first. Cancel anyway?"
    : "Cancel this request?";
  if (!confirm(warn)) return;
  await send(`/api/certs/${encodeURIComponent(r.rid)}/cancel`, {});
  await loadCerts();
}

async function loadStatus() {
  const s = await get("/api/admin/status");
  $("who").textContent = s.principal;
  const dl = $("status-list");
  dl.replaceChildren();
  for (const [k, v] of Object.entries(s.status)) {
    dl.append(el("dt", k), el("dd", typeof v === "object" ? JSON.stringify(v) : v));
  }
}

async function loadDevices() {
  const { devices } = await get("/api/admin/devices");
  const tbody = $("device-rows");
  tbody.replaceChildren();
  for (const d of devices) {
    const cert = d.certificate ? d.certificate.fingerprint.slice(0, 16) + "…" : "";
    const tr = row([d.device_id, d.status, d.last_seen, d.ip_address, el("code", cert)], { class: "link" });
    tr.addEventListener("click", () => loadTelemetry(d.device_id).catch(showError));
    tbody.append(tr);
  }
}

async function loadTelemetry(id) {
  const t = await get(`/api/admin/telemetry/${encodeURIComponent(id)}?limit=50`);
  $("telemetry-title").hidden = false;
  $("telemetry-title").textContent = `Telemetry · ${id}`;
  $("telemetry").textContent = JSON.stringify(t.telemetry, null, 2);
}

async function loadSensors() {
  const { sensors } = await get("/api/admin/sensors");
  const tbody = $("sensor-rows");
  tbody.replaceChildren();
  for (const s of sensors) {
    tbody.append(row([s.device_id, s.quantity, s.value, s.unit ?? "", new Date(s.time_ms).toLocaleString(), el("code", s.name)]));
  }
}

async function loadKeys() {
  const r = await get("/api/subtle/keys");
  $("token").textContent = r.token;
  const tbody = $("key-rows");
  tbody.replaceChildren();
  for (const { privateKey, publicKey } of r.keys) {
    const csr = el("button", "CSR…");
    csr.addEventListener("click", () => {
      $("csr-form").hidden = false;
      $("csr-key").textContent = privateKey.id;
      $("csr-form").dataset.key = privateKey.id;
      $("csr-out").textContent = "";
    });
    const test = el("button", "Sign test");
    test.addEventListener("click", () => signTest(privateKey, publicKey).catch(showError));
    const actions = el("span");
    actions.append(csr, " ", test);
    tbody.append(row([privateKey.id, el("code", JSON.stringify({ x: publicKey.jwk.x, y: publicKey.jwk.y })), actions]));
  }
}

async function signTest(privateKey, publicKey) {
  const data = new TextEncoder().encode(`equus ${new Date().toISOString()}`);
  const alg = { name: "ECDSA", hash: "SHA-256" };
  const sig = await subtle.sign(alg, privateKey, data);
  const local = await crypto.subtle.verify(alg, await subtle.importPublicKey(publicKey), sig, data);
  showError(null);
  $("key-msg").textContent = `Signed ${data.length} bytes with ${privateKey.id} in the token; verified in this browser: ${local}`;
}

async function loadAudit() {
  const j = await get("/api/admin/journal?limit=200");
  const events = $("journal-rows");
  events.replaceChildren();
  for (const e of j.entries) {
    const { at, who, action, ...detail } = e;
    events.append(row([at.replace("T", " ").slice(0, 19), who, action, el("code", Object.keys(detail).length ? JSON.stringify(detail) : "")]));
  }
  const a = await get("/api/admin/audit?limit=200");
  $("audit-totals").textContent = `${a.allowed} allowed, ${a.denied} denied since start`;
  const tbody = $("audit-rows");
  tbody.replaceChildren();
  for (const e of a.entries) {
    const d = el("span", e.allowed ? "allow" : "deny", { class: e.allowed ? "allow" : "deny" });
    tbody.append(row([new Date(e.at * 1000).toLocaleTimeString(), e.who, e.action, el("code", e.resource), d]));
  }
}

const loaders = { status: loadStatus, channels: loadChannels, certs: loadCerts, devices: loadDevices, sensors: loadSensors, keys: loadKeys, audit: loadAudit };
let current = "status";

function show(tab) {
  current = tab;
  for (const b of document.querySelectorAll("nav button")) b.classList.toggle("on", b.dataset.tab === tab);
  for (const s of document.querySelectorAll("main section")) s.hidden = s.id !== tab;
  loaders[tab]().then(() => showError(null), showError);
}

document.addEventListener("DOMContentLoaded", () => {
  for (const b of document.querySelectorAll("nav button")) b.addEventListener("click", () => show(b.dataset.tab));
  $("generate").addEventListener("click", async () => {
    try {
      await subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, false, ["sign", "verify"]);
      await loadKeys();
      showError(null);
    } catch (e) { showError(e); }
  });
  $("csr-form").addEventListener("submit", async (ev) => {
    ev.preventDefault();
    const f = new FormData(ev.target);
    const list = (k) => formText(f, k).split(",").map((s) => s.trim()).filter(Boolean);
    try {
      const pem = await subtle.csr(ev.target.dataset.key,
        { commonName: f.get("commonName"), organization: f.get("organization") || undefined },
        { dns: list("dns"), uri: list("uri") });
      $("csr-out").textContent = pem;
      showError(null);
    } catch (e) { showError(e); }
  });
  $("cert-form").addEventListener("submit", async (ev) => {
    ev.preventDefault();
    const f = new FormData(ev.target);
    $("cert-msg").textContent = "";
    try {
      await send("/api/certs", { identity: formText(f, "identity").trim(), csr: formText(f, "csr").trim() });
      $("cert-msg").textContent = "Queued. The signer picks it up on its next pass.";
      ev.target.elements.csr.value = "";
      await loadCerts();
      showError(null);
    } catch (e) { $("cert-msg").textContent = `Failed: ${e.message}`; }
  });
  show("status");
  setInterval(() => { if (["audit", "status", "sensors", "channels", "certs"].includes(current)) loaders[current]().catch(showError); }, 5000);
});
