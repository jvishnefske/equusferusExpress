import { RemoteSubtle } from "/static/subtle-remote.js";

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
  if (!r.ok) throw Object.assign(new Error(j.message || `HTTP ${r.status}`), { name: j.error || "Error" });
  return j;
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
  const a = await get("/api/admin/audit?limit=200");
  $("audit-totals").textContent = `${a.allowed} allowed, ${a.denied} denied since start`;
  const tbody = $("audit-rows");
  tbody.replaceChildren();
  for (const e of a.entries) {
    const d = el("span", e.allowed ? "allow" : "deny", { class: e.allowed ? "allow" : "deny" });
    tbody.append(row([new Date(e.at * 1000).toLocaleTimeString(), e.who, e.action, el("code", e.resource), d]));
  }
}

const loaders = { status: loadStatus, devices: loadDevices, sensors: loadSensors, keys: loadKeys, audit: loadAudit };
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
    const list = (k) => String(f.get(k) || "").split(",").map((s) => s.trim()).filter(Boolean);
    try {
      const pem = await subtle.csr(ev.target.dataset.key,
        { commonName: f.get("commonName"), organization: f.get("organization") || undefined },
        { dns: list("dns"), uri: list("uri") });
      $("csr-out").textContent = pem;
      showError(null);
    } catch (e) { showError(e); }
  });
  show("status");
  setInterval(() => { if (["audit", "status", "sensors"].includes(current)) loaders[current]().catch(showError); }, 5000);
});
