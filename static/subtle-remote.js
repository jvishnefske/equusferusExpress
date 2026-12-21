// RemoteSubtle: crypto.subtle's signing calls, with the keys held in the
// server's PKCS#11 token. Same method names and arguments as SubtleCrypto
// (https://developer.mozilla.org/en-US/docs/Web/API/SubtleCrypto); data in
// is any BufferSource, results out are ArrayBuffers; failures are
// DOMExceptions with WebCrypto's names. A key is the descriptor the server
// returns (or its id). There is no exportKey: private keys never leave the
// token. A key's public half is in its descriptor, and importPublicKey()
// makes it a real CryptoKey for crypto.subtle.verify in the browser.
//
//   import { RemoteSubtle } from "/static/subtle-remote.js";
//   const subtle = new RemoteSubtle();
//   const { privateKey, publicKey } = await subtle.generateKey(
//     { name: "ECDSA", namedCurve: "P-256" }, false, ["sign", "verify"]);
//   const sig = await subtle.sign({ name: "ECDSA", hash: "SHA-256" }, privateKey, data);
//   const ok = await crypto.subtle.verify({ name: "ECDSA", hash: "SHA-256" },
//     await subtle.importPublicKey(publicKey), sig, data);

function toBytes(data) {
  if (data instanceof ArrayBuffer) return new Uint8Array(data);
  if (ArrayBuffer.isView(data)) return new Uint8Array(data.buffer, data.byteOffset, data.byteLength);
  throw new TypeError("data must be a BufferSource (ArrayBuffer or a view of one)");
}

// Drops trailing "=" padding without a backtracking regex.
function stripPadding(s) {
  let end = s.length;
  while (end > 0 && s[end - 1] === "=") end--;
  return s.slice(0, end);
}

export function b64url(data) {
  const b = toBytes(data);
  let s = "";
  for (let i = 0; i < b.length; i += 0x8000) s += String.fromCodePoint(...b.subarray(i, i + 0x8000));
  return stripPadding(btoa(s).replaceAll("+", "-").replaceAll("/", "_"));
}

export function fromB64url(s) {
  const t = s.replaceAll("-", "+").replaceAll("_", "/");
  const bin = atob(t + "===".slice((t.length + 3) % 4));
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.codePointAt(i);
  return out.buffer;
}

const keyId = (key) => (typeof key === "string" ? key : key?.id);

export class RemoteSubtle {
  constructor(base = "/api/subtle", { bearer } = {}) {
    this.base = base;
    this.bearer = bearer;
  }

  async #call(method, body, verb = "POST") {
    const headers = { "content-type": "application/json" };
    if (this.bearer) headers.authorization = `Bearer ${this.bearer}`;
    const r = await fetch(`${this.base}/${method}`, {
      method: verb,
      headers,
      credentials: "same-origin",
      body: verb === "GET" ? undefined : JSON.stringify(body),
    });
    let j = {};
    try { j = await r.json(); } catch { /* not JSON */ }
    if (!r.ok) throw new DOMException(j.message || `${method}: HTTP ${r.status}`, j.error || "OperationError");
    return j;
  }

  /** Every key in the token: [{ privateKey, publicKey }]. Not a SubtleCrypto method. */
  async keys() {
    return (await this.#call("keys", null, "GET")).keys;
  }

  async generateKey(algorithm, extractable, keyUsages) {
    return this.#call("generateKey", { algorithm, extractable, keyUsages });
  }

  async sign(algorithm, key, data) {
    const r = await this.#call("sign", { algorithm, key: keyId(key), data: b64url(data) });
    return fromB64url(r.signature);
  }

  async verify(algorithm, key, signature, data) {
    const r = await this.#call("verify", { algorithm, key: keyId(key), signature: b64url(signature), data: b64url(data) });
    return r.valid;
  }

  async digest(algorithm, data) {
    const r = await this.#call("digest", { algorithm, data: b64url(data) });
    return fromB64url(r.digest);
  }

  /** A PKCS#10 request signed by a token key, as PEM. Not a SubtleCrypto method. */
  async csr(key, subject, subjectAltNames = {}) {
    return (await this.#call("csr", { key: keyId(key), subject, subjectAltNames })).pem;
  }

  /** The public half as a browser CryptoKey (verify only). */
  async importPublicKey(publicKey) {
    return crypto.subtle.importKey("jwk", publicKey.jwk, { name: "ECDSA", namedCurve: "P-256" }, true, ["verify"]);
  }

  async exportKey() {
    throw new DOMException("exportKey is not offered: private keys never leave the token; use publicKey.jwk", "NotSupportedError");
  }
}
