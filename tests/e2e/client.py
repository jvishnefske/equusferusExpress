#!/usr/bin/env python3
"""The end-to-end checks tests/e2e/run.sh runs against a live server: one
TLS port, devices by certificate, people by OIDC session or bearer token,
the key API, and the Zenoh and ROS WebSockets with their policy."""
import asyncio
import base64
import http.client
import json
import os
import ssl
import sys
import time
from pathlib import Path
from urllib.parse import quote, urlparse

import websockets
import websockets.exceptions

try:  # websockets 14+: the asyncio client, `additional_headers`, InvalidStatus
    from websockets.asyncio.client import connect as _connect

    def ws_connect(uri, ssl, headers=None, origin=None):
        return _connect(uri, ssl=ssl, additional_headers=headers, origin=origin)

    def rejected_status(e):
        return e.response.status_code

    WsRejected = websockets.exceptions.InvalidStatus
except ImportError:  # websockets 10-13: the legacy client
    def ws_connect(uri, ssl, headers=None, origin=None):
        return websockets.connect(uri, ssl=ssl, extra_headers=headers, origin=origin)

    def rejected_status(e):
        return e.status_code

    WsRejected = websockets.exceptions.InvalidStatusCode

PORT = int(os.environ["E2E_PORT"])
IDP = int(os.environ["E2E_IDP_PORT"])
D = os.environ["E2E_DIR"]
ORIGIN = f"https://localhost:{PORT}"
failures = []


def check(name, ok, detail=None):
    print(("  ok   " if ok else "  FAIL ") + name + ("" if ok else f"  ({detail})"))
    if not ok:
        failures.append(name)


def ctx(cert=None):
    c = ssl.create_default_context(cafile=f"{D}/ca.crt")
    c.verify_flags |= ssl.VERIFY_X509_STRICT  # as Python 3.13+ does by default
    if cert:
        c.load_cert_chain(f"{D}/{cert}.crt", f"{D}/{cert}.key")
    return c


def call(method, path, c=None, body=None, headers=None, host="localhost", port=PORT, body_raw=None):
    conn = (http.client.HTTPConnection(host, port, timeout=10) if port == IDP
            else http.client.HTTPSConnection(host, port, context=c or ctx(), timeout=10))
    h = dict(headers or {})
    data = body_raw
    if body is not None:
        data = json.dumps(body)
        h["content-type"] = "application/json"
    try:
        conn.request(method, path, body=data, headers=h)
        r = conn.getresponse()
        raw = r.read()
    except TimeoutError as e:
        raise TimeoutError(f"{method} {host}:{port}{path}: no answer in 10 s") from e
    try:
        j = json.loads(raw)
    except ValueError:
        j = raw.decode(errors="replace")
    hdrs = {}
    for k, v in r.getheaders():  # repeated headers (Set-Cookie) kept, one per line
        k = k.lower()
        hdrs[k] = f"{hdrs[k]}\n{v}" if k in hdrs else v
    return r.status, hdrs, j


def set_cookie(h, name):
    """The cookie `name` as a request would send it, and its attributes."""
    for line in h.get("set-cookie", "").split("\n"):
        if line.startswith(name + "="):
            return line.split(";")[0], line
    return "", ""


def bearer(user):
    _, _, j = call("GET", f"/issue?user={user}", host="127.0.0.1", port=IDP)
    return j["access_token"]


def b64u(b):
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


def device_api():
    print("device API over mTLS")
    dev = ctx("sensor-7")
    s, _, _ = call("POST", "/api/register", dev, {"device_id": "sensor-7", "public_key": "ignored"})
    check("a device registers with its certificate", s == 200, s)
    s, _, _ = call("POST", "/api/telemetry", dev, {"device_id": "sensor-7", "timestamp": "t", "data": {"temp": 21}})
    check("and posts telemetry", s == 200, s)
    s, _, j = call("GET", "/api/device/info", dev)
    check("and reads its info", s == 200 and j.get("device_id") == "sensor-7", j)
    s, _, _ = call("POST", "/api/telemetry", dev, {"device_id": "sensor-8", "timestamp": "t", "data": {}})
    check("but cannot post as another device", s == 403, s)
    s, _, _ = call("GET", "/api/device/info")
    check("no certificate, no device API", s == 401, s)
    try:
        call("GET", "/health", ctx("rogue"))
        check("a certificate from another CA fails the handshake", False, "connected")
    except (ssl.SSLError, ConnectionError, OSError):
        check("a certificate from another CA fails the handshake", True)


def browser_login():
    print("OIDC browser login on the same port")
    def start(nxt="/admin"):
        s, h, _ = call("GET", f"/auth/login?next={nxt}")
        loc = h.get("location", "")
        login, _ = set_cookie(h, "equus_login")
        u = urlparse(loc)
        _, h2, _ = call("GET", f"{u.path}?{u.query}", host="127.0.0.1", port=IDP)
        back = urlparse(h2.get("location", ""))
        return s, loc, login, f"{back.path}?{back.query}"

    s, loc, login, callback = start()
    check("login redirects to the provider with PKCE", s in (302, 303, 307) and "code_challenge=" in loc, loc)
    check("and sets an HttpOnly login cookie", login.startswith("equus_login="), login)
    # A forged callback: someone else's code, in a browser that did not start it.
    _, _, _, stolen = start()
    s, _, _ = call("GET", stolen)
    check("a callback without the login cookie is refused (login CSRF)", s == 400, s)
    s, h, _ = call("GET", callback, headers={"cookie": login})
    cookie, attrs = set_cookie(h, "equus_session")
    check("the callback sets an HttpOnly session cookie", s in (302, 303, 307) and cookie and "HttpOnly" in attrs, h)
    s, loc, login, cb = start("/%09/evil.example")
    s, h, _ = call("GET", cb, headers={"cookie": login})
    check("a next with a tab trick stays on this server", h.get("location") == "/admin", h.get("location"))
    s, _, page = call("GET", "/admin", headers={"cookie": cookie})
    check("the admin page opens with it", s == 200 and "Equus Express" in str(page), s)
    s, _, j = call("GET", "/api/admin/status", headers={"cookie": cookie})
    check("admin status names the person", s == 200 and "admin@example.org" in j.get("principal", ""), j)
    gen = {"algorithm": {"name": "ECDSA", "namedCurve": "P-256"}, "extractable": False, "keyUsages": ["sign"]}
    s, _, _ = call("POST", "/api/subtle/generateKey", body=gen, headers={"cookie": cookie})
    check("a cookie POST without Origin is refused (CSRF)", s == 403, s)
    s, _, _ = call("POST", "/api/subtle/generateKey", body=gen, headers={"cookie": cookie, "origin": "https://evil.example"})
    check("a cookie POST from another origin is refused", s == 403, s)
    s, _, j = call("POST", "/api/subtle/generateKey", body=gen, headers={"cookie": cookie, "origin": ORIGIN})
    check("a cookie POST from our own page works", s == 200 and j["privateKey"]["extractable"] is False, j)
    return cookie


def bearer_and_keys():
    print("bearer tokens and the SubtleCrypto API")
    admin, reader = bearer("admin"), bearer("reader")
    s, _, _ = call("GET", "/api/admin/status", headers={"authorization": f"Bearer {reader}"})
    check("a reader's token is not an admin's", s == 403, s)
    h, p, sig = admin.split(".")
    forged = f"{h}.{p}.{sig[:-4]}AAAA"
    s, _, _ = call("GET", "/api/admin/status", headers={"authorization": f"Bearer {forged}"})
    check("a forged signature is refused", s == 401, s)
    hs = b64u(json.dumps({"alg": "HS256", "typ": "JWT"}).encode()) + "." + p + ".x"
    s, _, _ = call("GET", "/api/admin/status", headers={"authorization": f"Bearer {hs}"})
    check("an HMAC token is refused", s == 401, s)
    s, _, _ = call("GET", "/api/admin/status", headers={"authorization": f"Bearer {bearer_wrong_aud()}"})
    check("a token for another audience is refused", s == 401, s)

    A = {"authorization": f"Bearer {admin}"}
    s, _, pair = call("POST", "/api/subtle/generateKey", headers=A,
                      body={"algorithm": {"name": "ECDSA", "namedCurve": "P-256"}, "extractable": False, "keyUsages": ["sign", "verify"]})
    check("generateKey makes a key in the token", s == 200, pair)
    key = pair["privateKey"]["id"]
    alg = {"name": "ECDSA", "hash": "SHA-256"}
    data = b64u(b"telemetry digest")
    s, _, j = call("POST", "/api/subtle/sign", headers=A, body={"algorithm": alg, "key": key, "data": data})
    check("sign returns raw r||s", s == 200 and len(base64.urlsafe_b64decode(j["signature"] + "==")) == 64, j)
    s, _, v = call("POST", "/api/subtle/verify", headers=A, body={"algorithm": alg, "key": pair["publicKey"]["id"], "signature": j["signature"], "data": data})
    check("verify accepts it", s == 200 and v["valid"] is True, v)
    s, _, c = call("POST", "/api/subtle/csr", headers=A, body={"key": key, "subject": {"commonName": "e2e"}, "subjectAltNames": {"dns": ["e2e.local"]}})
    check("csr signs a PKCS#10 request in the token", s == 200 and "BEGIN CERTIFICATE REQUEST" in c.get("pem", ""), c)
    with open(f"{D}/e2e.csr", "w") as f:
        f.write(c.get("pem", ""))
    s, _, e = call("POST", "/api/subtle/exportKey", headers=A, body={"format": "pkcs8", "key": key})
    check("exportKey is not offered", s == 400 and e.get("error") == "NotSupportedError", e)
    return admin, reader


def bearer_wrong_aud():
    _, _, j = call("GET", "/issue?user=admin&aud=someone-else", host="127.0.0.1", port=IDP)
    return j["access_token"]


async def recv_json(ws, timeout=3):
    return json.loads(await asyncio.wait_for(ws.recv(), timeout))


async def until(ws, pred, timeout=5):
    deadline = asyncio.get_event_loop().time() + timeout
    while True:
        m = await recv_json(ws, max(0.1, deadline - asyncio.get_event_loop().time()))
        if pred(m):
            return m


async def zenoh(admin, reader, cookie):
    print("Zenoh over WebSocket, terminated and policed")
    uri = f"wss://localhost:{PORT}/zenoh"
    async with ws_connect(uri, ctx(), headers={"authorization": f"Bearer {admin}"}) as a, \
               ws_connect(uri, ctx("sensor-7")) as d, \
               ws_connect(uri, ctx(), headers={"authorization": f"Bearer {reader}"}) as r:
        await a.send(json.dumps({"op": "subscribe", "id": 1, "key": "devices/**"}))
        check("an admin subscribes to devices/**", (await recv_json(a)).get("op") == "ok")
        await asyncio.sleep(0.5)
        await d.send(json.dumps({"op": "put", "id": 7, "key": "devices/sensor-7/temp", "value": "21.5"}))
        check("a device puts on its own key", (await recv_json(d)).get("op") == "ok")
        m = await until(a, lambda m: m.get("op") == "sample")
        check("the sample reaches the admin through zenohd", m.get("key") == "devices/sensor-7/temp" and m.get("value") == "21.5", m)
        await d.send(json.dumps({"op": "put", "id": 8, "key": "devices/sensor-8/temp", "value": "0"}))
        m = await recv_json(d)
        check("a device cannot put on another's key", m.get("error") == "forbidden", m)
        await d.send(json.dumps({"op": "subscribe", "id": 9, "key": "devices/sensor-7/**"}))
        m = await recv_json(d)
        check("nor subscribe wider than its grant", m.get("error") == "forbidden", m)
        await a.send(json.dumps({"op": "put", "id": 2, "key": "@/router/x", "value": "x"}))
        m = await recv_json(a)
        check("the deny on @/** wins over the admin's grant", m.get("error") == "forbidden", m)
        await a.send(json.dumps({"op": "subscribe", "id": 3, "key": "**"}))
        m = await recv_json(a)
        check("a wildcard that reaches a denied key is refused", m.get("error") == "forbidden", m)
        await a.send(json.dumps({"op": "get", "id": 4, "key": "secret/**"}))
        m = await recv_json(a)
        check("and so is a get on a denied key", m.get("error") == "forbidden", m)
        await d.send(json.dumps({"op": "delete", "id": 10, "key": "devices/sensor-7/*"}))
        m = await recv_json(d)
        check("a wildcard delete is refused", m.get("error") == "bad_request", m)
        await r.send(json.dumps({"op": "subscribe", "id": 1, "key": "public/**"}))
        check("a reader subscribes to public/**", (await recv_json(r)).get("op") == "ok")
    try:
        async with ws_connect(uri, ctx(), headers={"cookie": cookie}):
            check("a cookie WebSocket without our Origin is refused", False, "connected")
    except WsRejected as e:
        check("a cookie WebSocket without our Origin is refused", rejected_status(e) == 403, rejected_status(e))
    async with ws_connect(uri, ctx(), headers={"cookie": cookie}, origin=ORIGIN) as c:
        await c.send(json.dumps({"op": "subscribe", "id": 1, "key": "public/**"}))
        check("with our Origin it opens", (await recv_json(c)).get("op") == "ok")


async def ros(admin, reader):
    print("rosbridge over WebSocket, terminated and policed")
    uri = f"wss://localhost:{PORT}/ros"
    async with ws_connect(uri, ctx(), headers={"authorization": f"Bearer {admin}"}) as a, \
               ws_connect(uri, ctx(), headers={"authorization": f"Bearer {reader}"}) as r:
        await r.send(json.dumps({"op": "subscribe", "topic": "/chatter", "type": "std_msgs/String"}))
        await asyncio.sleep(0.3)
        await a.send(json.dumps({"op": "publish", "topic": "/chatter", "msg": {"data": "hello"}}))
        m = await recv_json(r)
        check("an admin's publish reaches a subscribed reader", m.get("op") == "publish" and m["msg"]["data"] == "hello", m)
        await r.send(json.dumps({"op": "publish", "id": "p1", "topic": "/chatter", "msg": {"data": "nope"}}))
        m = await recv_json(r)
        check("a reader may not publish", m.get("op") == "status" and m.get("level") == "error" and m.get("id") == "p1", m)
        await r.send(json.dumps({"op": "call_service", "id": "c1", "service": "/reset", "args": {}}))
        m = await recv_json(r)
        check("nor call a service", m.get("op") == "status" and m.get("level") == "error", m)
        await a.send(json.dumps({"op": "call_service", "id": "c2", "service": "/add_two_ints", "args": {"a": 1, "b": 2}}))
        m = await recv_json(a)
        check("an admin's service call is answered", m.get("op") == "service_response" and m.get("id") == "c2", m)
        await a.send(json.dumps({"op": "fragment", "id": "f", "data": "{}", "num": 0, "total": 1}))
        m = await recv_json(a)
        check("fragments are refused (they hide operations)", m.get("op") == "status" and "fragment" in m.get("msg", ""), m)
    await asyncio.sleep(0.2)
    with open(f"{D}/rosbridge.log") as f:
        seen = [json.loads(line) for line in f]
    leaked = [m for m in seen if m.get("op") in ("fragment", "call_service") and m.get("service") == "/reset"
              or (m.get("op") == "publish" and m.get("msg", {}).get("data") == "nope") or m.get("op") == "fragment"]
    check("nothing refused reached rosbridge", not leaked, leaked)


def traefik_header(path):
    """A certificate file as Traefik's passTLSClientCert forwards it."""
    with open(path) as f:
        b64 = "".join(line for line in f.read().splitlines() if not line.startswith("-----"))
    return quote(b64, safe="")


async def through_traefik(admin):
    if "E2E_TRAEFIK_PORT" not in os.environ:
        return
    tp = int(os.environ["E2E_TRAEFIK_PORT"])
    print("devices through Traefik (TLS terminated there, certificate forwarded)")
    dev = ctx("sensor-7")
    s, _, _ = call("POST", "/api/register", dev, {"device_id": "sensor-7"}, port=tp)
    check("a device registers through Traefik", s == 200, s)
    s, _, j = call("GET", "/api/device/info", dev, port=tp)
    check("and is the device its forwarded certificate names", s == 200 and j.get("device_id") == "sensor-7", j)
    check("recorded at its own address, not Traefik's", isinstance(j, dict) and j.get("ip_address") == "127.0.0.1", j)
    forged = traefik_header(f"{D}/sensor-7.crt")
    s, _, _ = call("GET", "/api/device/info", headers={"x-forwarded-tls-client-cert": forged}, port=tp)
    check("a forged header through Traefik, without the key, is refused", s == 401, s)
    s, _, _ = call("GET", "/api/device/info", headers={"x-forwarded-tls-client-cert": forged})
    check("a forged header straight to the server is ignored", s == 401, s)
    try:
        call("GET", "/health", ctx("rogue"), port=tp)
        check("Traefik refuses a certificate from another CA", False, "connected")
    except (ssl.SSLError, ConnectionError, OSError):
        check("Traefik refuses a certificate from another CA", True)
    s, _, j = call("GET", "/api/admin/status", headers={"authorization": f"Bearer {admin}"}, port=tp)
    check("people still sign in through Traefik (bearer)", s == 200 and "admin@example.org" in j.get("principal", ""), j)
    async with ws_connect(f"wss://localhost:{tp}/zenoh", dev) as d:
        await d.send(json.dumps({"op": "put", "id": 1, "key": "devices/sensor-7/via-traefik", "value": "1"}))
        m = await recv_json(d)
        check("the Zenoh WebSocket works through Traefik as the device", m.get("op") == "ok", m)
        await d.send(json.dumps({"op": "put", "id": 2, "key": "devices/sensor-8/x", "value": "1"}))
        m = await recv_json(d)
        check("with the device's policy", m.get("error") == "forbidden", m)


def sensors(admin):
    print("self-describing sensor readings (SenML) out over OTLP")
    pack = [
        {"bn": "urn:dev:sensor-8:", "n": "temperature", "u": "Cel", "v": 21.5},  # bn claims another device
        {"n": "humidity", "u": "%RH", "v": 41.2},
        {"n": "co2", "u": "ppm", "v": 612},
        {"n": "pressure", "u": "Pa", "v": 101325},
    ]
    s, _, j = call("POST", "/api/senml", ctx("sensor-7"), headers={"content-type": "application/senml+json"},
                   body_raw=json.dumps(pack))
    check("a device posts a SenML pack", s == 200 and isinstance(j, dict) and j.get("accepted") == 4, j)
    s, _, j = call("POST", "/api/senml", ctx("sensor-7"), headers={"content-type": "application/senml+json"},
                   body_raw='[{"n":"x","v":1,"must_":1}]')
    check("a pack it cannot understand is refused", s == 400, s)
    s, _, j = call("GET", "/api/admin/sensors", headers={"authorization": f"Bearer {admin}"})
    q = {r["quantity"]: (r["value"], r["unit"], r["device_id"]) for r in j.get("sensors", [])} if isinstance(j, dict) else {}
    check("the admin sees the latest of each", q.get("co2") == (612, "ppm", "sensor-7") and q.get("humidity") == (41.2, "%RH", "sensor-7"), q)
    path = os.environ.get("E2E_OTLP_FILE")
    if not path:
        return
    seen = {}
    for _ in range(60):
        try:
            with open(path) as f:
                for line in f:
                    for rm in json.loads(line).get("resourceMetrics", []):
                        for sm in rm.get("scopeMetrics", []):
                            for m in sm.get("metrics", []):
                                for dp in m.get("gauge", {}).get("dataPoints", []):
                                    attrs = {a["key"]: a["value"].get("stringValue") for a in dp.get("attributes", [])}
                                    seen[m["name"]] = (dp.get("asDouble"), m.get("unit"), attrs.get("device.id"))
        except FileNotFoundError:
            pass  # the collector has not written its file yet: poll again
        if len(seen) >= 4:
            break
        time.sleep(0.25)
    want = {
        "equus.sensor.temperature": (21.5, "Cel", "sensor-7"),
        "equus.sensor.humidity": (41.2, "%", "sensor-7"),
        "equus.sensor.co2": (612, "ppm", "sensor-7"),
        "equus.sensor.pressure": (101325, "Pa", "sensor-7"),
    }
    check("the collector accepts all four with their units", all(seen.get(k) == v for k, v in want.items()), seen)
    check("device.id is the certificate's, not the pack's base name", seen.get("equus.sensor.temperature", (0, 0, 0))[2] == "sensor-7", seen)


def console(cookie):
    print("the owner's console: certificate requests, the signer, enrolment, metrics")
    page = {"cookie": cookie, "origin": ORIGIN}
    signer = {"authorization": "Bearer " + Path(f"{D}/signer.token").read_text().strip()}
    scraper = {"authorization": "Bearer " + Path(f"{D}/metrics.token").read_text().strip()}
    csr = Path(f"{D}/console.csr").read_text()

    s, _, j = call("POST", "/api/certs", body={"identity": "console-1", "csr": csr}, headers=page)
    check("the owner queues a certificate request", s == 201 and j.get("status") == "pending", j)
    rid = j.get("rid", "")
    s, _, _ = call("POST", "/api/certs", body={"identity": "console-2", "csr": csr}, headers={"cookie": cookie})
    check("but not from another site (no Origin)", s == 403, s)
    s, _, j = call("GET", "/api/signer/pending", headers=signer)
    check("the signer sees it waiting, without the request", s == 200 and j == [{"rid": rid, "identity": "console-1"}], j)
    s, _, _ = call("GET", "/api/signer/pending", headers=scraper)
    check("the scraper's token is not the signer's", s == 403, s)
    s, _, _ = call("GET", "/api/signer/pending", headers=page)
    check("nor is the owner's session", s == 403, s)
    s, _, j = call("POST", "/api/signer/claim", body={"rid": rid}, headers=signer)
    check("the claim hands out the request", s == 200 and j.get("csr", "").strip() == csr.strip(), j)
    s, _, _ = call("POST", "/api/signer/claim", body={"rid": rid}, headers=signer)
    check("a second claim is refused", s == 409, s)
    cert = Path(f"{D}/sensor-7.crt").read_text()  # any certificate: the console stores what the signer posts
    s, _, j = call("POST", "/api/signer/result", body={"rid": rid, "status": "issued", "certificate": cert, "serial": "0A"}, headers=signer)
    check("the signer posts the certificate", s == 200 and j.get("status") == "issued", j)
    s, h, body = call("GET", f"/api/certs/{rid}/cert.pem", headers=page)
    check("the owner downloads it", s == 200 and body.strip() == cert.strip() and "console-1.crt" in h.get("content-disposition", ""), s)

    # Enrolment: an operator's token from the enrolment client, checked by introspection.
    def operator(user="admin", azp="mwctl", aud="equus-admin"):
        _, _, j = call("GET", f"/issue?user={user}&aud={aud}&azp={azp}", host="127.0.0.1", port=IDP)
        return j["access_token"]
    tool_csr = Path(f"{D}/tool-e2e.csr").read_text()
    body = {"cn": "tool-e2e", "csr": tool_csr, "profile": "tool", "request_id": "0123abcd-0123-4abc-8abc-0123456789ab"}
    token = operator()
    s, _, j = call("POST", "/api/enroll", body=body, headers={"authorization": f"Bearer {token}"})
    check("an operator enrols a tool certificate", s == 200 and "BEGIN CERTIFICATE" in j.get("certificate", "") and j.get("ca") and j.get("serial"), j)
    if s == 200:
        Path(f"{D}/tool-e2e.crt").write_text(j["certificate"])
        Path(f"{D}/tool-e2e.ca").write_text(j["ca"])
    s, _, again = call("POST", "/api/enroll", body=body, headers={"authorization": f"Bearer {token}"})
    check("a retry with the same request_id gets the same certificate", s == 200 and again == j, s)
    s, _, _ = call("POST", "/api/enroll", body={**body, "cn": "tool-other"}, headers={"authorization": f"Bearer {token}"})
    check("the same request_id for another name is a conflict", s == 409, s)
    for name, tok, want in [("a reader", operator("reader"), "this account may not enrol boards"),
                            ("a token from another client", operator(azp="equus-admin"), "the token is not from client mwctl"),
                            ("a token for another audience", operator(aud="equus"), "the token is not meant for equus-admin")]:
        s, _, e = call("POST", "/api/enroll", body=body, headers={"authorization": f"Bearer {tok}"})
        check(f"{name} may not enrol", s == 403 and e.get("error") == want, e)
    call("GET", f"/revoke?token={quote(token)}", host="127.0.0.1", port=IDP)
    s, _, e = call("POST", "/api/enroll", body=body, headers={"authorization": f"Bearer {token}"})
    check("a token whose session ended is refused, though its signature still verifies", s == 403 and e.get("error") == "the token is not active", e)
    s, _, e = call("POST", "/api/enroll", body={"cn": "kd240-xyz", "csr": tool_csr}, headers={"authorization": f"Bearer {operator()}"})
    check("a board name that is not kd240-<16 hex> is refused", s == 400, e)

    s, h, text = call("GET", "/metrics", headers=scraper)
    check("Prometheus scrapes the request counts", s == 200 and 'admin_cert_requests{status="issued"} 2' in text and h.get("content-type", "").startswith("text/plain"), text)
    s, _, _ = call("GET", "/metrics")
    check("not without its token", s == 401, s)
    s, _, j = call("GET", "/api/admin/journal", headers=page)
    actions = [e["action"] for e in j.get("entries", [])]
    check("the journal has each step", all(a in actions for a in ["login", "cert_requested", "cert_claimed", "cert_issued", "cert_enrolled", "enroll_repeated", "enroll_denied"]), actions)

    s, h, _ = call("GET", "/logout", headers=page)
    check("signing out is not a link", s == 405 and h.get("allow") == "POST", s)
    s, _, _ = call("POST", "/logout", headers={"cookie": cookie, "origin": "https://evil.example"})
    check("nor a form on another site", s == 403, s)
    s, h, _ = call("POST", "/logout", headers=page)
    check("a POST from the page signs out", s == 303 and "Max-Age=0" in h.get("set-cookie", ""), h)
    s, _, _ = call("GET", "/api/me", headers=page)
    check("and the session is gone", s == 401, s)


def fleet(admin, reader, cookie):
    print("the fleet: nodes heard over Zenoh, and what hardware each is")
    tool = {"authorization": f"Bearer {admin}"}
    s, _, j = call("POST", "/api/nodes/scan", headers={"cookie": cookie, "origin": ORIGIN})
    check("the owner scans the fleet", s == 200 and j.get("connected") is True, j)
    nodes = {}
    for _ in range(30):  # the nodes' queryables reach the router within a moment
        s, _, j = call("GET", "/api/nodes", headers=tool)
        nodes = {n["id"]: n for n in j.get("nodes", [])}
        if len(nodes) >= 2 and all(n.get("offers") for n in nodes.values()):
            break
        time.sleep(0.3)
    a, b = nodes.get("00000000000000a1", {}), nodes.get("00000000000000b2", {})
    check("both nodes are listed for a tool with the fleet role", s == 200 and a and b, list(nodes))
    check("the Linux node is the posix-node target, by its chip",
          a.get("specialization", {}).get("target") == "posix-node" and a.get("online") is True and a.get("abi") == 10, a)
    check("the Pico is the rp2040 target, by its board",
          b.get("specialization", {}).get("target") == "rp2040" and "board rp2040-pico" in b.get("specialization", {}).get("matched", ""), b)
    check("each node's manifest is read", a.get("offers", {}).get("groups") == ["timers", "serve", "channels"]
          and "imu" in b.get("offers", {}).get("sources", {}), (a.get("offers"), b.get("offers")))
    s, _, _ = call("GET", "/api/nodes", headers={"authorization": f"Bearer {reader}"})
    check("a reader without the role is refused", s == 403, s)
    s, _, _ = call("GET", "/api/nodes")
    check("and so is nobody", s == 401, s)
    s, _, j = call("PUT", "/api/nodes/00000000000000a1/labels", body={"labels": ["bench"]}, headers={"cookie": cookie, "origin": ORIGIN})
    check("the owner labels a node", s == 200 and j.get("labels") == ["bench"], j)
    s, _, j = call("GET", "/api/targets", headers=tool)
    check("the targets are listed", s == 200 and {"posix-node", "rp2040"} <= {t["name"] for t in j.get("targets", [])}, j)


def audit(admin):
    s, _, j = call("GET", "/api/admin/audit?limit=500", headers={"authorization": f"Bearer {admin}"})
    denies = [e for e in j.get("entries", []) if not e["allowed"]]
    check("the audit trail holds the refusals", s == 200 and len(denies) >= 6 and j.get("denied", 0) >= 6, j.get("denied"))


async def main():
    device_api()
    cookie = browser_login()
    admin, reader = bearer_and_keys()
    await zenoh(admin, reader, cookie)
    await ros(admin, reader)
    await through_traefik(admin)
    sensors(admin)
    fleet(admin, reader, cookie)
    audit(admin)
    console(cookie)
    print(f"\n{'FAILED: ' + ', '.join(failures) if failures else 'all checks passed'}")
    sys.exit(1 if failures else 0)


asyncio.run(main())
