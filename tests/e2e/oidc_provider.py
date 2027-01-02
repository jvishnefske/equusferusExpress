#!/usr/bin/env python3
"""A test-only OpenID Connect provider for tests/e2e: discovery, JWKS,
authorization code with PKCE (S256), ES256 JWTs and token introspection. Everyone who reaches
/authorize is signed in at once as the user named by ?login_hint= (default
"admin"). Never run it anywhere but a test.

    oidc_provider.py --port 18081
    GET /issue?user=reader   an access token for that user (test shortcut;
                             &aud= and &azp= set those claims)
    GET /revoke?token=...    introspection then calls that token inactive
"""
import argparse
import base64
import hashlib
import json
import secrets
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlencode, urlparse

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature

USERS = {
    "admin": {"sub": "u-admin", "email": "admin@example.org", "email_verified": True, "groups": ["equus-admins"]},
    "reader": {"sub": "u-reader", "email": "reader@example.org", "email_verified": True, "groups": []},
}
KEY = ec.generate_private_key(ec.SECP256R1())
KID = "e2e-1"
CODES = {}
ISSUED = {}  # access token -> its claims, for /introspect
CLIENT = ("equus-admin", "e2e-client-secret")  # the confidential client that may introspect


def b64u(b):
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


def jwt(claims):
    head = b64u(json.dumps({"alg": "ES256", "kid": KID, "typ": "JWT"}).encode())
    body = b64u(json.dumps(claims).encode())
    der = KEY.sign(f"{head}.{body}".encode(), ec.ECDSA(hashes.SHA256()))
    r, s = decode_dss_signature(der)
    return f"{head}.{body}.{b64u(r.to_bytes(32, 'big') + s.to_bytes(32, 'big'))}"


def claims_for(user, aud, **extra):
    now = int(time.time())
    return {"iss": ISSUER, "aud": aud, "iat": now, "nbf": now, "exp": now + 600, **USERS[user], **extra}


class H(BaseHTTPRequestHandler):
    def log_message(self, format, *args):  # noqa: A002 (the base class names it)
        pass

    def send_json(self, code, obj, headers=()):
        b = json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("content-type", "application/json")
        for k, v in headers:
            self.send_header(k, v)
        self.send_header("content-length", str(len(b)))
        self.end_headers()
        self.wfile.write(b)

    def do_GET(self):  # noqa: N802
        u = urlparse(self.path)
        q = {k: v[0] for k, v in parse_qs(u.query).items()}
        if u.path == "/.well-known/openid-configuration":
            self.send_json(200, {
                "issuer": ISSUER,
                "authorization_endpoint": ISSUER + "/authorize",
                "token_endpoint": ISSUER + "/token",
                "jwks_uri": ISSUER + "/jwks",
                "end_session_endpoint": ISSUER + "/logout",
                "introspection_endpoint": ISSUER + "/introspect",
                "code_challenge_methods_supported": ["S256"],
                "id_token_signing_alg_values_supported": ["ES256"],
            })
            return
        if u.path == "/jwks":
            n = KEY.public_key().public_numbers()
            self.send_json(200, {"keys": [{
                "kty": "EC", "crv": "P-256", "kid": KID, "alg": "ES256", "use": "sig",
                "x": b64u(n.x.to_bytes(32, "big")), "y": b64u(n.y.to_bytes(32, "big")),
            }]})
            return
        if u.path == "/authorize":
            if q.get("code_challenge_method") != "S256" or not q.get("code_challenge"):
                self.send_json(400, {"error": "invalid_request", "error_description": "PKCE S256 required"})
                return
            code = secrets.token_urlsafe(16)
            CODES[code] = {**q, "user": q.get("login_hint", "admin")}
            loc = q["redirect_uri"] + "?" + urlencode({"code": code, "state": q["state"]})
            self.send_response(302)
            self.send_header("location", loc)
            self.end_headers()
            return
        if u.path == "/issue":
            extra = {"azp": q["azp"]} if "azp" in q else {}
            claims = claims_for(q.get("user", "admin"), q.get("aud", "equus"), **extra)
            token = jwt(claims)
            ISSUED[token] = claims
            self.send_json(200, {"access_token": token})
            return
        if u.path == "/revoke":  # test shortcut: the token's session ends
            ISSUED.pop(q.get("token", ""), None)
            self.send_json(200, {})
            return
        self.send_json(404, {"error": "not_found"})

    def do_POST(self):  # noqa: N802
        n = int(self.headers.get("content-length", 0))
        f = {k: v[0] for k, v in parse_qs(self.rfile.read(n).decode()).items()}
        if urlparse(self.path).path == "/introspect":  # RFC 7662
            want = "Basic " + base64.b64encode(":".join(CLIENT).encode()).decode()
            if self.headers.get("authorization") != want:
                self.send_json(401, {"error": "invalid_client"})
                return
            claims = ISSUED.get(f.get("token", ""))
            self.send_json(200, {"active": True, **claims} if claims else {"active": False})
            return
        if urlparse(self.path).path != "/token" or f.get("grant_type") != "authorization_code":
            self.send_json(400, {"error": "unsupported_grant_type"})
            return
        c = CODES.pop(f.get("code", ""), None)
        if not c or c["redirect_uri"] != f.get("redirect_uri") or c["client_id"] != f.get("client_id"):
            self.send_json(400, {"error": "invalid_grant"})
            return
        verifier = f.get("code_verifier", "")
        if b64u(hashlib.sha256(verifier.encode()).digest()) != c["code_challenge"]:
            self.send_json(400, {"error": "invalid_grant", "error_description": "PKCE verifier mismatch"})
            return
        self.send_json(200, {
            "token_type": "Bearer",
            "id_token": jwt(claims_for(c["user"], c["client_id"], nonce=c["nonce"])),
            "access_token": jwt(claims_for(c["user"], "equus")),
            "expires_in": 600,
        })


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--port", type=int, default=18081)
    a = ap.parse_args()
    ISSUER = f"http://127.0.0.1:{a.port}"
    ThreadingHTTPServer(("127.0.0.1", a.port), H).serve_forever()
