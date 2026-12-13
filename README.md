# equus-express

One Rust server on one TLS port for a fleet of devices and the people who
run it. Devices present client certificates, people sign in with OpenID
Connect, tools send bearer tokens, and every request is decided by one
policy and recorded.

[![Build](https://github.com/jvishnefske/equusferusExpress/actions/workflows/build.yml/badge.svg)](https://github.com/jvishnefske/equusferusExpress/actions/workflows/build.yml)
[![OCI image](https://github.com/jvishnefske/equusferusExpress/actions/workflows/oci.yml/badge.svg)](https://github.com/jvishnefske/equusferusExpress/actions/workflows/oci.yml)

The requirements, each with the test that holds it, are in
[design.md](design.md).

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
* **Sensors describe themselves.** A device posts SenML (RFC 8428):
  temperature, humidity, CO₂, pressure or anything else, each value with its
  name, unit and time. equus-express exports them as OpenTelemetry metrics
  over OTLP to Grafana (through Alloy, a collector, or Grafana Cloud), with
  the device named by its certificate, and shows the latest on `/admin`.
* **The fleet.** The server finds middleware nodes over its Zenoh session,
  reads what hardware each one reports, and names the hardware target it
  is: `GET /api/nodes`.
* **The owner's console.** Certificate requests that a signer elsewhere
  fulfils, mesh enrolment for boards and operator tools (`mwctl enroll`),
  a view of the message broker, and Prometheus metrics. The server holds no
  CA key: a signer claims queued requests, and enrolment runs the CA tool,
  whose key is in a PKCS#11 token.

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
| `EQUUS_OTLP_ENDPOINT` | off | where SenML readings go as OTLP/HTTP metrics, e.g. `http://alloy:4318` (`/v1/metrics` is added) |
| `EQUUS_OTLP_HEADERS` | — | headers for it, `key=value,key=value` with URL-encoded values (as `OTEL_EXPORTER_OTLP_HEADERS`), e.g. `Authorization=Basic%20...` |
| `EQUUS_DB` | `/var/lib/equus-express/equus.db` | the device registry (SQLite) |
| `EQUUS_DATA_DIR` | the directory of `EQUUS_DB` | where the console keeps `requests.json` and `audit.log` |
| `EQUUS_AUDIT_MAX_BYTES` | `10485760` | `audit.log` moves to `audit.log.1` at this size |
| `EQUUS_SIGNER_TOKEN_FILE` (or `_TOKEN`) | off | the certificate signer's bearer token; its holder is `service:signer` in the policy |
| `EQUUS_METRICS_TOKEN_FILE` (or `_TOKEN`) | off | the bearer token Prometheus scrapes `/metrics` with; its holder is `service:metrics` |
| `EQUUS_MW_PKI_BIN`, `EQUUS_MW_PKI_KEY`, `EQUUS_MW_PKI_CA` | off | enrolment's CA tool (`mw-pki`), the CA key's label on its token, and the CA certificate (PEM). Until all three are set `/api/enroll` answers 503 |
| `PKCS11_MODULE`, `PKCS11_TOKEN`, `MW_PKI_PIN`, `SOFTHSM2_CONF`, `TPM2_PKCS11_STORE`, `TPM2_PKCS11_TCTI`, `TPM2_PKCS11_BACKEND`, `TPM2_PKCS11_LOG_LEVEL`, `TPM2TOOLS_TCTI`, `TSS2_LOG` | — | the CA tool's own token settings. They are passed to it and to nothing else; besides `PATH` and `HOME` it gets nothing of the server's environment |
| `EQUUS_ENROLL_CLIENT_ID` | `mwctl` | the client an enrolment token must have been issued to |
| `EQUUS_ENROLL_AUDIENCE` | the OIDC client id | the audience an enrolment token must carry |
| `EQUUS_ENROLL_RATE_BURST`, `EQUUS_ENROLL_RATE_PER_MIN` | `10`, `10` | enrolment attempts per client address: a burst, then a steady rate |
| `EQUUS_ROUTER_NAMES` | empty | the DNS names a `router` certificate may carry, comma-separated; empty refuses the profile |
| `EQUUS_TRUSTED_PROXY` | empty | addresses or CIDRs of a reverse proxy (an IPv4-mapped one, `::ffff:10.0.0.1`, is its IPv4 address). Only a request from one of them has its client address taken from the rightmost `X-Forwarded-For` entry. Leave it empty unless every request arrives through that proxy |
| `EQUUS_TARGETS_DIR` | off | hardware target descriptions, one TOML file each ([deploy/targets](deploy/targets)) |
| `EQUUS_FLEET_SCAN_SECS` | `15` | how often nodes are asked for `sys/info` and `sys/manifest`; `0` never |
| `EQUUS_NATS_MONITOR_URL` | off | a NATS server's monitoring port (`http://nats:8222`), for the broker view and the `pubsub_*` metrics |
| `EQUUS_GRAFANA_URL`, `EQUUS_GRAFANA_DASHBOARD` | off | a Grafana whose dashboard panels 1 to 4 the page embeds; its origin is the only one the page may frame |

Register the client with your issuer with redirect URI
`<EQUUS_PUBLIC_URL>/auth/callback`. Sign-in is whatever the issuer offers
(passkeys, another provider); this server has no password form. A login is
bound to the browser that started it (a short-lived HttpOnly cookie), so a
callback replayed into another browser is refused, and the page it returns
to must be a path on this server. The ID token's signature, issuer,
audience, expiry, authorized party and nonce are checked. When the issuer
refuses the request itself, the page names the error code
("Sign-in was refused by the identity provider (invalid_scope)") and never
the issuer's description, which arrives through the browser. Sessions are
kept in memory: a restart signs everyone out. Bearer tokens must be JWTs signed with an
asymmetric algorithm (RS\*, PS\*, ES256/384, EdDSA); opaque access tokens and
HMAC-signed tokens are refused.

## Policy

```toml
[[grant]]
who = ["group:equus-admins"]          # *, anonymous, device:<glob>, user:<sub>, email:<glob>, group:<name>, service:<name>
roles = ["admin", "keys-admin", "enroll", "fleet"]   # admin, keys, keys-admin, device, enroll, fleet, signer, metrics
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

[[grant]]                             # this server's own bearer tokens
who = ["service:signer"]
roles = ["signer"]

[[grant]]
who = ["service:metrics"]
roles = ["metrics"]

[[deny]]                              # a deny wins over every grant
who = ["*"]
zenoh_put = ["@/**"]
```

`*` is any device or person. It does not cover `service:` identities: a
machine token gets only what a rule names it for.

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

## The owner's console

| endpoint | what it does | needs |
|---|---|---|
| `GET /admin` | the page | role `admin` |
| `POST /api/certs` | queue a client-certificate request, `{identity, csr}` (same-origin JSON) | role `admin` |
| `GET /api/certs` | every request with requester, time, status and serial; never the request's bytes or the certificate | role `admin` |
| `GET /api/certs/<rid>/cert.pem` | an issued certificate | role `admin` |
| `POST /api/certs/<rid>/cancel` | give up on a `pending` or `signing` request; it becomes `failed` | role `admin` |
| `GET /api/signer/pending`, `POST /api/signer/claim`, `POST /api/signer/result` | the signer's side of the queue | role `signer` (`service:signer`) |
| `POST /api/enroll` | mesh enrolment, `{cn, csr, profile?, dns?, request_id?}`; answers `{certificate, ca, serial}` | an operator's token (below) and role `enroll` |
| `GET /api/channels` | the broker's connections and totals, from NATS `/varz` and `/connz` | role `admin` |
| `GET /metrics` | Prometheus text | role `metrics` (`service:metrics`) |
| `GET /api/admin/journal` | the newest lines of `audit.log` | role `admin` |
| `POST /logout` | sign out; a same-origin POST (`GET` answers 405) | — |
| `GET /healthz` | `ok` | — |

Errors on these routes are `{"error": "<what went wrong>"}`.

### Certificate requests and the signer

The owner makes a key and a request on their own machine (the subject is
exactly `CN=<identity>`, no extensions) and queues the request: `pending`.
A signer that holds the CA key somewhere else polls `pending`, **claims** a
request (`signing`; only the claim hands out the request), signs it, and
posts the result: `issued` with the certificate and its serial, or `failed`
with the reason.

Each request is signed at most once. It leaves `pending` before the signer
signs, and a request in `signing` never goes back by itself, because that
could issue twice. The owner cancels it on the page after checking the
signer; a late result is then refused, and a new request for the identity
can be queued. A repeat of a result the server already took is
acknowledged, so a signer whose answer was lost can retry safely.

A `requests.json` that does not parse is never replaced: every request
that needs it answers 500 and the log names the file, until it is repaired
by hand.

### Enrolment

`mwctl enroll` (from [middleware](https://github.com/jvishnefske/middleware))
sends a board's or a tool's certificate request with the operator's bearer
token and gets the certificate back at once:

```sh
export MW_AUTH_ISSUER=https://auth.example.com/realms/fleet
export MW_ADMIN_URL=https://equus.example.com
mwctl auth login                 # once: a URL and a code to approve in a browser
mwctl enroll --profile tool --cn tool-laptop --p256 tool.key --out-dir tls/
```

The token is checked with the issuer's introspection endpoint, as this
server's client. It must be active, from this issuer, issued to
`EQUUS_ENROLL_CLIENT_ID`, carry the audience `EQUUS_ENROLL_AUDIENCE`, and
belong to an account the policy gives the `enroll` role. Asking the issuer,
rather than only checking the signature, is what makes a signed-out or
revoked token stop working.

| `profile` | CN | issued with |
|---|---|---|
| `node` | `kd240-<id>`, the id exactly 16 lowercase hex digits | `mw-pki client` (clientAuth) |
| `tool` | `tool-<id>`, the id 1 to 63 of `[a-z0-9-]` starting with `[a-z0-9]`, no trailing and no doubled dash | `mw-pki client` (clientAuth) |
| `router` | a DNS name in `EQUUS_ROUTER_NAMES` | `mw-pki server` (serverAuth), the CN first in the SAN list |

Left out, `profile` is inferred from the CN (`kd240-…` is `node`,
`tool-…` is `tool`). `router` is never inferred. Its SANs come from `dns`,
an array of 1 to 8 DNS names (left out, `[cn]`); each is checked as a DNS
name before it is compared with the allowlist, so a malformed `dns` is a
400 and a well-formed name outside the list is a 403. The CN rules are the
CA tool's own, so a name accepted here is not refused there.

`request_id` is a lowercase UUID the client makes once and reuses when it
retries. If an enrolment with that id already issued for the same account,
CN, request and profile, the stored answer comes back and nothing is signed
again; the same id for anything else is a 409.

The server does not sign. It runs the CA tool with the request in a private
directory, one signing at a time, and the tool sets every field of the
certificate and keeps only the request's public key. The tool's stderr goes
to the server log, never to the client (the answer is a 422).

The endpoint is reachable without a session, so each client address gets
`EQUUS_ENROLL_RATE_BURST` attempts and then `EQUUS_ENROLL_RATE_PER_MIN` a
minute; past that it answers 429 before the issuer is asked. A refusal of
an inactive or unknown token goes to the server log only; a real token
that is refused, an issued certificate (`cert_enrolled`, with the CN, the
profile and the serial) and a refusal by the CA (`enroll_failed`) are
lines in `audit.log`.

### Metrics

`/metrics` has the certificate request counts (`admin_cert_requests` by
status), the broker's totals and per-identity counts when
`EQUUS_NATS_MONITOR_URL` is set (`pubsub_up`, `pubsub_connections`,
`pubsub_in_msgs_total`, `pubsub_identity_connections{identity=…}` and so
on), and the server's own counters (`equus_policy_decisions_total`,
`equus_websockets`, `equus_zenoh_connected`, `equus_otlp_points_total`).

```yaml
scrape_configs:
  - job_name: equus-express
    scheme: https
    authorization: { type: Bearer, credentials_file: /etc/prometheus/equus.token }
    static_configs: [{ targets: ["equus.example.com:8443"] }]
```

## The fleet

| endpoint | what it does | needs |
|---|---|---|
| `GET /api/nodes` | every middleware node heard, online or not | role `fleet` |
| `GET /api/nodes/<id>` | one node | role `fleet` |
| `GET /api/targets` | the hardware targets from `EQUUS_TARGETS_DIR` | role `fleet` |
| `POST /api/nodes/scan` | scan now and answer with the listing | role `admin` |
| `PUT /api/nodes/<id>/labels` | `{labels: [...]}`, to group nodes | role `admin` |

Every `EQUUS_FLEET_SCAN_SECS` the server sends one query on
`@mw/node/*/sys/info` over its own Zenoh session (the query `mwctl scout`
sends) and asks each node that answers for `sys/manifest`. It sends
nothing else to a node. On a mesh whose router checks certificates, the
server's Zenoh identity needs read access to those two keys.

```json
{ "id": "00000000000000a1", "chip": "linux-x86_64", "firmware": "26.11.21",
  "abi": 10, "capacity": 258048, "payload": "running", "caps": ["serve"],
  "offers": { "abi": 10, "groups": ["timers", "serve", "channels"], "sources": {},
              "links": [{ "id": 0, "kind": "serial" }],
              "limits": { "routes": 0, "subscriptions": 16, "channels": 16, "max_message": 512 } },
  "first_seen": 1797000000, "last_seen": 1797000600, "online": true, "labels": ["bench"],
  "specialization": { "target": "posix-node", "matched": "chip linux-x86_64 matches linux-*", "notes": [] } }
```

A node's *specialization* is the hardware target whose `chips` patterns
match the board the node reports, else its chip; the most literal pattern
wins. Targets are TOML files in the form the model tool keeps per target,
so they can be copied from a model repository and given a `chips` line.
`notes` says where the node differs from its target (a payload store of
another size, no payload runtime). A node that stops answering stays
listed with `online: false`. The registry is `nodes.json` in
`EQUUS_DATA_DIR`.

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

The routes, JSON and SQLite schema of the original (Python) server, kept,
except that a device is its client certificate: `POST /api/register`,
`GET /api/device/info`, `POST /api/telemetry`, `POST /api/device/status`,
`GET /api/device/{id}/config`. A `device_id` in a body or path that differs
from the certificate's is refused. The admin reads
(`/api/admin/devices`, `/api/admin/telemetry/{id}`), open before, need the
`admin` role.

## Sensors: SenML to Grafana

A device posts its readings to `POST /api/senml` as a SenML pack
([RFC 8428](https://www.rfc-editor.org/rfc/rfc8428)), JSON
(`application/senml+json`) or CBOR (`application/senml+cbor`). Each record
says what it measures, in what unit and when, so the server needs no
per-sensor setup:

```sh
curl --cert sensor-7.crt --key sensor-7.key --cacert ca.crt \
  -H 'content-type: application/senml+json' https://equus.example:8443/api/senml -d '[
  {"bn":"urn:dev:sensor-7:","n":"temperature","u":"Cel","v":21.5},
  {"n":"humidity","u":"%RH","v":41.2},
  {"n":"co2","u":"ppm","v":612},
  {"n":"pressure","u":"Pa","v":101325}]'
# {"accepted":4,"skipped":0,"exported":4,"dropped":0}
```

| measure | name | SenML unit |
|---|---|---|
| temperature | `temperature` | `Cel` (or `K`) |
| relative humidity | `humidity` | `%RH` |
| CO₂ | `co2` | `ppm` |
| pressure | `pressure` | `Pa` (or `hPa`) |

Any other name and unit is taken too; those four are what the Grafana
dashboard shows. The pack is resolved as RFC 8428 §4.6 says (base name,
time, value and unit; a time under 2^28 s is relative to now); a field it
does not know whose name ends in `_`, or a `bver` above 10, refuses the
pack, and so does anything malformed. At most 1000 records per pack. The
caller must be a device with the `device` role; it speaks only for itself.

Numbers go out over OTLP (`EQUUS_OTLP_ENDPOINT`) as gauges, sums as
cumulative sums, named `equus.sensor.<name>` with the SenML unit (`%RH` as
`%`) and the attributes `device.id` (the certificate's name, whatever the
pack's base name says), `sensor.name` (the full SenML name) and
`senml.unit`. They are batched (up to 1000, or every second) and retried;
the status page counts what was sent, dropped and failed. The latest value
of each sensor is on the admin page (Sensors) and at `/api/admin/sensors`.

`deploy/grafana/equus-sensors.json` is a dashboard for them (import it, pick
the Prometheus or Mimir data source the collector writes to): the latest
values, and temperature, humidity, CO₂ (1000 and 1500 ppm marked) and
pressure over time, per device. Its queries match the metric names whether
the OTLP-to-Prometheus translation adds unit suffixes
(`equus_sensor_co2_ppm`) or keeps UTF-8 names (`equus.sensor.co2`).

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
cargo test                # unit, router and contract tests (in-memory chip and database)
tests/e2e/run.sh          # one live port: SoftHSM, zenohd, a rosbridge stand-in, a test OIDC provider
scripts/coverage.sh 88    # line coverage of both together, against the floor CI holds
cargo fmt --check && cargo clippy --locked --all-targets -- -D warnings
cargo +nightly fuzz run policy   # fuzz targets for the parsers (fuzz/README.md)

nix build                 # the server (the build runs the tests)
nix build .#image         # the OCI image (docker-archive): docker load -i result
nix eval --raw .#lib.datever   # the tag it is published with
nix develop               # cargo, clippy, SoftHSM, openssl, Traefik, otelcol, Python for tests/e2e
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
forged header gets nowhere; with `otelcol-contrib` (`OTELCOL=...`) a real
OpenTelemetry Collector receives the SenML readings and the run checks
what it got; with the mesh CA tools (`MW_PKI=...` and `MWCTL=...`, from
middleware) enrolment signs with a CA key made on a second SoftHSM token
and the run verifies the certificate against that CA. It signs in through the test provider, uses the
device certificate and bearer tokens, drives the key API (and checks the CSR
with openssl), and checks that the Zenoh and ROS policies let through what
they grant and nothing else.
