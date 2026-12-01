# Equus Express 🐎

**Automation Engineers, are you tired of the complexity of managing and monitoring your custom industrial devices running critical batch processes?** ⚙️

Equus Express gives devices and people one secure front door. Take control of your industrial IoT deployment with confidence. ✨

## Badges

[![Docker](https://github.com/jvishnefske/equusExpress/actions/workflows/docker-publish.yml/badge.svg)](https://github.com/jvishnefske/equusExpress/actions/workflows/docker-publish.yml)
[![Docker](https://github.com/jvishnefske/equusExpress/actions/workflows/build.yml/badge.svg)](https://github.com/jvishnefske/equusExpress/actions/workflows/build.yml)
[![SonarCloud Quality Gate](https://sonarcloud.io/api/project_badges/measure?project=jvishnefske_equusExpress&metric=coverage)](https://sonarcloud.io/component_measures?id=jvishnefske_equusExpress&metric=coverage)
[![SonarCloud Quality Gate](https://sonarcloud.io/api/project_badges/measure?project=jvishnefske_equusExpress&metric=security_rating)](https://sonarcloud.io/component_measures?metric=Security&id=jvishnefske_equusExpress)
[![SonarCloud Quality Gate](https://sonarcloud.io/api/project_badges/measure?project=jvishnefske_equusExpress&metric=ncloc)](https://sonarcloud.io/dashboard?id=jvishnefske_equusExpress)
[![SonarCloud Quality Gate](https://sonarcloud.io/api/project_badges/measure?project=jvishnefske_equusExpress&metric=vulnerabilities)](https://sonarcloud.io/dashboard?id=jvishnefske_equusExpress)

## What it is

`equus-express` is one Rust server on one TLS port:

```
                       ┌──────────────────────── equus-express :8443 (TLS) ─────────────────────────┐
 device (client cert) ─┤ mTLS ──┐                                                                    │
                       │        ├─ who ─ policy (MAC) ─┬─ /api/...        device API, admin reads     │
 browser (OIDC login) ─┤ cookie ┤          │           ├─ /admin          admin interface             │
 tool (bearer JWT)    ─┤ bearer ┘        audit         ├─ /api/subtle/... keys in a PKCS#11 token ────┼─ TPM / HSM
                       │                               ├─ /zenoh  (WS) ── own Zenoh session ──────────┼─ zenohd
                       │                               └─ /ros    (WS) ── per-client upstream ────────┼─ rosbridge
                       └─────────────────────────────────────────────────────────────────────────────┘
```

* **One port for devices and people.** A device presents a client certificate
  that chains to `EQUUS_CLIENT_CA`, and it is the device its certificate's
  common name names. A person signs in with OpenID Connect (authorization
  code + PKCE, then an HttpOnly session cookie) or sends a bearer JWT. Both
  arrive on the same port; a connection without a certificate goes on to
  OIDC.
* **Mandatory access control.** Every request goes through the policy
  (`EQUUS_POLICY`): no grant, no access, and a deny always wins. Every
  decision is kept in the audit trail (`/admin`, `/api/admin/audit`).
* **Zenoh and ROS are terminated here.** `/zenoh` and `/ros` are WebSockets
  whose every operation is read and checked before anything reaches zenohd
  or rosbridge, so the policy can be as fine as one key expression or one
  topic, and the admin sees each decision.
* **Keys stay in hardware.** `/api/subtle/...` is a SubtleCrypto-shaped API
  over keys in a PKCS#11 token (a TPM through tpm2-pkcs11, or an HSM),
  through middleware's `SecureChip` trait: generateKey, sign, verify,
  digest, and certificate signing requests. There is no exportKey.

The Python package in `src/equus_express` is the device agent (`client.py`):
it now authenticates with its client certificate.

## Settings

All settings are environment variables; none has a default that names a
deployment.

| variable | | |
|---|---|---|
| `EQUUS_LISTEN` | `0.0.0.0:8443` | the one port |
| `EQUUS_TLS_CERT`, `EQUUS_TLS_KEY` | required | the server's certificate chain and key (PEM) |
| `EQUUS_CLIENT_CA` | off | the CA bundle device certificates chain to; without it no certificate is asked for |
| `EQUUS_PROXY_CA` | off | a TLS-terminating proxy that forwards device certificates (below): the CA its own client certificate chains to |
| `EQUUS_PROXY_NAMES` | — | that certificate's common name(s), comma-separated; required with `EQUUS_PROXY_CA` |
| `EQUUS_POLICY` | required | the policy (TOML), below |
| `EQUUS_PKCS11_MODULE` | required | the token's PKCS#11 module, e.g. `/usr/lib/x86_64-linux-gnu/pkcs11/libtpm2_pkcs11.so` |
| `EQUUS_PKCS11_TOKEN` | the only one | the token's label |
| `EQUUS_PKCS11_PIN_FILE` (or `_PIN`) | required | the user PIN |
| `EQUUS_PKCS11_SO_PIN_FILE` (or `_SO_PIN`) | off | with `EQUUS_PKCS11_TOKEN`: if no token has that label, initialise one in a free slot with this SO PIN and the user PIN (SoftHSM). An existing token is never re-initialised |
| `EQUUS_PUBLIC_URL` | — | how browsers reach this server (`https://...`); the OIDC redirect URI is `<url>/auth/callback`, and cookie requests must come from its origin |
| `EQUUS_OIDC_ISSUER` | off | the OpenID Connect issuer; everything else (endpoints, keys) comes from its discovery document |
| `EQUUS_OIDC_CLIENT_ID`, `EQUUS_OIDC_CLIENT_SECRET` | — | the client registered with the issuer (the secret only for a confidential client; PKCE is used either way) |
| `EQUUS_OIDC_AUDIENCE` | the client id | the `aud` bearer tokens must carry |
| `EQUUS_OIDC_SCOPES` | `openid profile email` | add `groups` if the issuer offers it |
| `EQUUS_OIDC_GROUPS_CLAIM` | `groups` | the claim `group:` rules match; a dotted path reaches into objects (`realm_access.roles`) |
| `EQUUS_SESSION_HOURS` | `8` | how long a browser login lasts |
| `EQUUS_ZENOH_CONNECT` | off | zenohd endpoint(s), e.g. `tcp/127.0.0.1:7447`; connected in the background, retried |
| `EQUUS_ROSBRIDGE_URL` | off | rosbridge_server's WebSocket, `ws://...` |
| `EQUUS_DB` | `/var/lib/equus-express/equus.db` | the device registry (SQLite) |

Register the client with your issuer with redirect URI
`<EQUUS_PUBLIC_URL>/auth/callback`. A login is bound to the browser that
started it (a short-lived HttpOnly cookie), so a callback replayed into
another browser is refused, and the page it returns to must be a path on
this server. Bearer tokens must be JWTs signed with an
asymmetric algorithm (RS\*, PS\*, ES256/384, EdDSA); opaque access tokens and
HMAC-signed tokens are refused.

## Policy

```toml
[[grant]]
who = ["group:equus-admins"]          # *, anonymous, device:<glob>, user:<sub>, email:<glob>, group:<name>
roles = ["admin", "keys-admin"]       # admin, keys, keys-admin, device
key_sign = ["slot-*"]                 # which token keys they may sign with
zenoh_put = ["**"]                    # key expressions
zenoh_sub = ["**"]
zenoh_get = ["**"]
ros_publish = ["**"]                  # ROS names, without the leading /
ros_subscribe = ["**"]
ros_call = ["**"]                     # services and action goals
ros_serve = []                        # services this caller may provide

[[grant]]
who = ["device:sensor-*"]
roles = ["device"]
zenoh_put = ["devices/${device}/**"]  # ${device}: the caller's certificate CN
zenoh_sub = ["devices/${device}/cmd/**"]

[[deny]]                              # a deny wins over every grant
who = ["*"]
zenoh_put = ["@/**"]
```

A grant covers a request when its key expression *includes* all of it, so
subscribing to `a/**` needs a grant that includes `a/**`, not merely `a/b`.
A deny refuses any request that *reaches* its keys: with a deny on
`secret/**`, subscribing to `**` is refused, whatever the grants say. Each
delivered sample and each `get` reply is checked again by its own key.
`${device}` and `${user}` stand for the caller's device id or subject. For a
caller whose name is not one plain key segment, a grant using one does not
apply, and a deny reads it as any segment, so a crafted name can neither
widen a grant nor slip a deny. `email:` rules match only an address the
issuer marks `email_verified: true`. A worked example is in
`deploy/policy.example.toml`.

## The terminated WebSockets

**`/zenoh`**: JSON text frames; the server's own Zenoh session carries them out.

```json
{"op":"put","key":"devices/sensor-7/temp","value":"21.5"}       // "encoding":"base64" for bytes
{"op":"delete","key":"devices/sensor-7/temp"}
{"op":"subscribe","id":1,"key":"devices/**"}
{"op":"unsubscribe","id":1}
{"op":"get","id":2,"key":"devices/**","timeout_ms":2000}
```

answered with `ok`, `sample`, `reply`, `reply_error`, `done` and `error`
(`{"op":"error","id":2,"error":"forbidden","message":"..."}`). A reply to a
`get` is passed on only if the caller may read its key too. At most 64
subscriptions per connection; a client too slow to read its samples loses
the newest (counted on the status page) rather than holding up the rest.

**`/ros`**: rosbridge v2. Each client gets its own upstream connection to
rosbridge_server; each operation it sends is checked first:
`advertise`/`publish` against `ros_publish`, `subscribe` against
`ros_subscribe`, `call_service` and `send_action_goal` against `ros_call`,
`advertise_service` against `ros_serve`. A refused operation is answered with
a rosbridge `status` error and goes no further. Anything the server cannot
read whole is refused: binary (CBOR/BSON) frames, `fragment`, `png`, and
rosauth's `auth` (the connection is already authenticated).

Browsers authenticate WebSockets with their session cookie; the handshake
must carry this server's `Origin`. Tools can send `Authorization: Bearer`, or
connect with a device certificate.

## Keys: a remote SubtleCrypto

`static/subtle-remote.js` exports `RemoteSubtle`, whose methods mirror
[SubtleCrypto](https://developer.mozilla.org/en-US/docs/Web/API/SubtleCrypto)
with the keys in the server's token:

```js
import { RemoteSubtle } from "/static/subtle-remote.js";
const subtle = new RemoteSubtle();
const { privateKey, publicKey } = await subtle.generateKey(
  { name: "ECDSA", namedCurve: "P-256" }, false, ["sign", "verify"]);
const sig = await subtle.sign({ name: "ECDSA", hash: "SHA-256" }, privateKey, data);  // ArrayBuffer, raw r||s
const ok  = await crypto.subtle.verify({ name: "ECDSA", hash: "SHA-256" },
  await subtle.importPublicKey(publicKey), sig, data);                                 // verified locally
const pem = await subtle.csr(privateKey, { commonName: "gateway-1" }, { dns: ["gateway-1.lan"] });
```

| endpoint | SubtleCrypto | needs |
|---|---|---|
| `GET /api/subtle/keys` | — (lists the token's keys) | role `keys` or `keys-admin` |
| `POST /api/subtle/generateKey` | `generateKey` | role `keys-admin`; ECDSA P-256; `extractable` must be `false` |
| `POST /api/subtle/sign` | `sign` | `key_sign` on the key id |
| `POST /api/subtle/verify` | `verify` | role `keys` or `keys-admin` |
| `POST /api/subtle/digest` | `digest` | signed in |
| `POST /api/subtle/csr` | — (PKCS#10, signed in the token) | `key_sign` on the key id |
| `POST /api/subtle/exportKey`, `importKey`, `wrapKey`, `deriveBits`, ... | | always `NotSupportedError` |

Data is base64url in JSON; errors carry WebCrypto's DOMException names
(`NotSupportedError`, `DataError`, `NotFoundError`, `OperationError`). Keys
are made on the token as sensitive and non-extractable; a key's public half
is in its descriptor (`publicKey.jwk`, `publicKey.spki`), which is why there
is no exportKey at all. Only ECDSA P-256 with SHA-256 is offered: it is what
`SecureChip` holds and what TPMs and HSMs sign.

## Device API

Unchanged from the Python server (same routes, JSON and SQLite schema),
except that a device is its client certificate: `POST /api/register`,
`GET /api/device/info`, `POST /api/telemetry`, `POST /api/device/status`,
`GET /api/device/{id}/config`. A `device_id` in a body or path that differs
from the certificate's is refused. The admin reads
(`/api/admin/devices`, `/api/admin/telemetry/{id}`), open before, need the
`admin` role.

The device agent:

```sh
EQUUS_SERVER_URL=https://equus.example:8443 \
EQUUS_CLIENT_CERT=sensor-7.crt EQUUS_CLIENT_KEY=sensor-7.key EQUUS_CA=ca.crt \
  python -m equus_express.client sensor-7
```

Its settings are environment variables, which it also reads from an env file:
`EQUUS_ENV_FILE`, else `/etc/equus-express/client.env` if that exists
(`deploy/client.env.example`). The file holds `EQUUS_*=value` lines, and a
variable already set in the environment wins over the file.

| Variable | |
|---|---|
| `EQUUS_SERVER_URL` | the server, `https://host[:port][/path]` (required). Not taken from the command line. |
| `EQUUS_DEVICE_ID` | the device id, if not given as the argument |
| `EQUUS_CLIENT_CERT`, `EQUUS_CLIENT_KEY` | the device's certificate and key (mutual TLS) |
| `EQUUS_CA` | the CA bundle for the server's certificate (default: the system store) |

The server URL must be `https://host[:port][/path]`; the agent refuses any
other scheme, credentials in the URL, a query or a fragment.

## Run it

Every push to `main` publishes the image, built by the flake, to
`ghcr.io/jvishnefske/equusferusexpress`, tagged with its datever (the
commit's time in UTC, `YYYY.MM.DD.HHMMSS`) and `latest`, and signed with
cosign (keyless, by the `OCI image` workflow):

```sh
docker pull ghcr.io/jvishnefske/equusferusexpress:latest
cosign verify ghcr.io/jvishnefske/equusferusexpress:latest \
  --certificate-identity-regexp '^https://github.com/jvishnefske/equusferusExpress/.github/workflows/oci.yml@' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
```

The image has no shell and runs as uid 65532; its state directory
`/var/lib/equus-express` is a volume. Its PKCS#11 modules are
`/usr/lib/pkcs11/libtpm2_pkcs11.so` (a TPM: pass `/dev/tpmrm0` through) and
`/usr/lib/pkcs11/libsofthsm2.so` (SoftHSM: set `SOFTHSM2_CONF`).

```sh
docker compose up -d      # builds the Dockerfile: equus-express on :443 and an internal zenohd
```

`./config` holds the server certificate (`tls.crt`, `tls.key`), the device
CA (`device-ca.crt`), `policy.toml` and `pkcs11.pin`; `.env` holds the
`EQUUS_PUBLIC_URL` and `EQUUS_OIDC_*` settings and `EQUUS_PKCS11_MODULE`.
For a TPM, pass `/dev/tpmrm0` through (commented in the compose file); the
image carries tpm2-pkcs11 and SoftHSM.

### Behind Traefik

Either way keeps mTLS.

**TLS passthrough.** Traefik routes by name and leaves TLS to equus-express,
which then owns its certificate:

```yaml
labels:
  - traefik.tcp.routers.equus.rule=HostSNI(`equus.example`)
  - traefik.tcp.routers.equus.tls.passthrough=true
  - traefik.tcp.services.equus.loadbalancer.server.port=8443
```

**Traefik terminates TLS and forwards the device certificate**
(`passTLSClientCert`). Traefik verifies device certificates against the
device CA, and connects to equus-express with a client certificate of its
own, from a separate CA. Only on that connection does equus-express read
`X-Forwarded-Tls-Client-Cert`, and it verifies the forwarded certificate
against `EQUUS_CLIENT_CA` exactly as a direct one. On any other connection
the header is ignored, so it cannot be forged into an identity.

```yaml
# Traefik dynamic configuration
tls:
  options:
    default:
      clientAuth:
        caFiles: [/certs/device-ca.crt]        # the same CA as EQUUS_CLIENT_CA
        clientAuthType: VerifyClientCertIfGiven  # browsers come without one
http:
  routers:
    equus:
      rule: Host(`equus.example`)
      tls: {certResolver: letsencrypt}
      middlewares: [device-cert]
      service: equus
  middlewares:
    device-cert:
      passTLSClientCert: {pem: true}
  services:
    equus:
      loadBalancer:
        serversTransport: equus
        servers: [{url: "https://equus:8443"}]
  serversTransports:
    equus:
      serverName: equus                        # in equus-express's certificate
      rootCAs: [/certs/equus-server-ca.crt]
      certificates:
        - {certFile: /certs/traefik.crt, keyFile: /certs/traefik.key}   # from EQUUS_PROXY_CA, CN in EQUUS_PROXY_NAMES
```

```sh
EQUUS_CLIENT_CA=/run/equus/device-ca.crt
EQUUS_PROXY_CA=/run/equus/proxy-ca.crt   # Traefik's client certificate's CA; keep it apart from the device CA
EQUUS_PROXY_NAMES=traefik
```

With this, Traefik is trusted to have checked that each device holds its
key: equus-express sees only the certificate, which is public. Two things
keep that sound. Traefik removes any `X-Forwarded-Tls-Client-Cert` a client
sends before adding its own (the end-to-end run checks it), and equus-express
listens only where Traefik can reach it, or at least refuses the header from
anyone but Traefik's certificate. The device's address is the last
`X-Forwarded-For` entry, the one Traefik adds. Do not use a TLS-terminating
proxy without this setup: equus-express would see every device as anonymous.

## Build and test

```sh
cargo test                # unit and router tests (in-memory chip and database)
tests/e2e/run.sh          # one live port: SoftHSM, zenohd, a rosbridge stand-in, a test OIDC provider

nix build                 # the server (the build runs the tests)
nix build .#image         # the OCI image (docker-archive): docker load -i result
nix eval --raw .#lib.datever   # the tag it is published with
nix develop               # cargo, clippy, SoftHSM, openssl, Traefik, Python for tests/e2e
```

`nix/package.nix` pins the middleware git dependency by the hash of its
source; update `outputHashes` when `Cargo.lock` moves to another revision
(the build prints the new hash).

`cargo test` also runs against a real token when
`EQUUS_TEST_PKCS11_MODULE`, `EQUUS_TEST_PKCS11_TOKEN` and
`EQUUS_TEST_PKCS11_PIN` name one (CI does, with SoftHSM). The end-to-end run
needs openssl, SoftHSM, Python with `websockets` and `cryptography`, and
`zenohd` (`ZENOHD=...`); with `traefik` (`TRAEFIK=...`) it also runs the
devices through Traefik forwarding their certificates, and checks that a
forged header gets nowhere. It signs in through the test provider, uses the
device certificate and bearer tokens, drives the key API (and checks the CSR
with openssl), and checks that the Zenoh and ROS policies let through what
they grant and nothing else.
