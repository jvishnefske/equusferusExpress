# equus-express: design

One Rust server on one TLS port. It identifies every caller, decides every
request with one policy, records every decision, and holds no key outside a
PKCS#11 token. This document states what it must do. Each requirement names
the test that holds it; `src/trace.rs` fails the build when a named test
does not exist.

A test is named as it is in the source: a Rust test function (run by
`cargo test`), or `e2e:` and the text of a check in `tests/e2e/client.py`
(run by `tests/e2e/run.sh` against a live server).

## 1. Identity

One port serves devices, people, tools and this server's own machine
clients. Who a request is from is decided once, in `app.rs`, in this order:
a verified client certificate, one of the server's own bearer tokens, the
issuer's bearer token, a browser session.

| id | requirement | test |
|---|---|---|
| ID-01 | A device is the common name of a client certificate that chains to the device CA; a certificate from another CA fails. | `a_connection_is_a_device_or_the_proxy_by_its_trust_anchor` |
| ID-02 | A forwarded device certificate is read only on a connection that is the trusted proxy's own certificate, and is verified against the device CA as a direct one is. | `the_trusted_proxy_forwards_device_certificates_and_nobody_else_can` |
| ID-03 | A person signs in with OpenID Connect: authorization code with PKCE (S256), a nonce, and a login cookie that binds the callback to the browser that started it. There is no password form. | `a_login_starts_with_pkce_a_nonce_and_a_cookie_bound_to_the_browser` |
| ID-04 | An ID token is refused when it is for another client (`azp`), or carries another login's nonce; its signature, issuer, audience and expiry are checked against the issuer's keys. | `an_id_token_for_another_client_or_login_is_refused` |
| ID-05 | When the issuer refuses the authorization request, the page shows the error code in the specifications' shape and nothing else from the redirect; `access_denied` is a 403, any other code a 400; the login cookie is cleared on every outcome; nothing is written to the journal. | `a_refused_authorization_request_names_the_error_code_and_clears_the_login_cookie` |
| ID-06 | Only an email address the issuer marks verified is kept for policy `email:` rules. | `only_a_verified_email_is_kept` |
| ID-07 | Groups come from a configurable claim, by dotted path. | `claims_become_a_user_with_groups_from_any_path` |
| ID-08 | After sign-in a browser returns only to a path on this server. | `next_stays_on_this_server` |
| ID-09 | A request that changes state with a session cookie or a browser-installed client certificate must carry this server's Origin. | `a_foreign_page_cannot_use_a_browsers_client_certificate` |
| ID-10 | Signing out is a same-origin POST; a GET answers 405; the server-side session ends. | `signing_out_is_a_same_origin_post` |
| ID-11 | A holder of the signer token or the metrics token is `service:signer` or `service:metrics`; a token that is not configured is nobody's. | `a_token_that_is_not_configured_is_nobodys` |
| ID-12 | Every answer carries HSTS, no-sniff, no-referrer, no-framing and a content security policy that allows scripts and styles from this server only. | `every_answer_carries_the_security_headers` |
| ID-13 | Bearer tokens from the issuer are JWTs with an asymmetric signature for this server's audience; forged, HMAC-signed and wrong-audience tokens are refused. | e2e: `a forged signature is refused` |

## 2. Policy and audit

| id | requirement | test |
|---|---|---|
| PO-01 | No grant, no access. A grant covers a request when its key expression includes all of it. | `grants_roles_and_key_expressions_by_inclusion` |
| PO-02 | A deny wins over every grant and refuses any request that reaches its keys. | `a_deny_refuses_any_request_that_reaches_its_keys` |
| PO-03 | `${device}` and `${user}` scope a rule to the caller; a crafted name can neither widen a grant nor slip a deny. | `a_crafted_device_name_cannot_widen_a_rule` |
| PO-04 | Anonymous callers get nothing unless a rule names `anonymous`. | `deny_wins_and_anonymous_gets_nothing` |
| PO-05 | `*` covers devices and people, not services: a machine token gets only what a rule names `service:<name>` for. | `a_service_gets_only_what_a_rule_names_it_for` |
| PO-06 | A policy that does not parse, names an unknown field or an invalid key expression stops the server, naming the rule. | `bad_policies_are_refused_with_the_rule` |
| PO-07 | Every decision is kept in a bounded audit trail with totals. | `audit_keeps_the_newest_and_counts_all` |
| PO-08 | Every console route goes through the policy: anonymous, an unnamed person, a device and the wrong service are each refused, and each refusal is in the audit trail. | `every_console_route_goes_through_the_policy_and_default_deny_holds` |
| PO-09 | With an empty policy nothing in the console is reachable, enrolment included. | `with_an_empty_policy_nothing_in_the_console_is_reachable` |
| PO-10 | The admin reads of the device API need the `admin` role. | `admin_reads_need_the_admin_role` |

## 3. The owner's console

The console replaces a separate admin server. Its endpoints keep that
server's requests and answers, so its clients (`mwctl enroll`,
`just provision`, the certificate signer, Prometheus) work unchanged.
Section 10 maps each of that server's documented behaviours to its place
here.

### 3.1 Certificate requests and the signer

| id | requirement | test |
|---|---|---|
| CR-01 | The owner queues `{identity, csr}`; the request is `pending`; a second open request for the identity is a 409. The list never carries the request's bytes or the certificate. | `a_request_is_queued_claimed_and_issued_once` |
| CR-02 | Queueing and cancelling are same-origin JSON requests; identity and request are checked for shape. | `requests_are_checked_before_they_are_queued` |
| CR-03 | The signer sees what is pending without the requests; only a claim hands one out and moves it to `signing`; a second claim and a result before the claim are 409. | `a_request_is_queued_claimed_and_issued_once` |
| CR-04 | A result is taken only for a `signing` request: `issued` needs a certificate and a serial and may carry a note; a repeat of a result already taken is acknowledged; a different one is a 409. | `a_request_is_queued_claimed_and_issued_once` |
| CR-05 | The owner can cancel a `pending` or `signing` request; it becomes `failed`, a late result is refused, and the identity can be requested again. A request in `signing` never returns to `pending` by itself. | `the_owner_can_cancel_a_request_stuck_in_signing_and_a_late_result_is_refused` |
| CR-06 | A `failed` result is recorded with its reason, cut to 300 characters. | `a_failed_result_is_recorded_with_its_reason` |
| CR-07 | A body that is not a JSON object is a 400 on every console endpoint that takes one. | `bodies_that_are_not_a_json_object_get_400_everywhere` |
| CR-08 | A request list that does not parse is never replaced: every request that needs it answers 500. | `a_corrupt_request_list_fails_loudly_and_is_never_overwritten` |
| CR-09 | The list is written through a temporary file and a rename; a missing file is an empty list. | `a_missing_request_list_is_empty_and_a_saved_one_reads_back` |
| CR-10 | Against a live server: queue, claim, result and download, with each kind of caller refused where it should be. | e2e: `the signer posts the certificate` |

### 3.2 Enrolment

| id | requirement | test |
|---|---|---|
| EN-01 | An operator's request is signed by running the CA tool as `client --key <label> <ca> <csr> <cn> <out>` in a private directory that is removed; the answer is `{certificate, ca, serial}`. | `enrolment_signs_an_operators_request_through_the_ca_tool` |
| EN-02 | The CA tool's environment holds `PATH`, `HOME` and its token settings, and nothing else of the server's. | `enrolment_signs_an_operators_request_through_the_ca_tool` |
| EN-03 | The token is checked by introspection as this server's client. It must be active, from this issuer, from the enrolment client, for the enrolment audience, and its account must hold the `enroll` role (a verified email for `email:` rules). | `enrolment_refuses_tokens_that_are_not_an_owners_from_the_enrolment_client` |
| EN-04 | A refusal of an inactive or unknown token goes to the server log only; a real token that is refused is a journal line (`enroll_denied`). | `enrolment_refuses_tokens_that_are_not_an_owners_from_the_enrolment_client` |
| EN-05 | `node` takes `kd240-<16 lowercase hex>`. | `the_node_profile_takes_exactly_a_board_name` |
| EN-06 | `tool` takes `tool-<id>` and refuses every form the CA tool would. | `the_tool_profile_refuses_every_form_the_ca_tool_would` |
| EN-07 | An unknown profile is a 400; the profile is inferred from the CN when left out; `router` is never inferred; `dns` belongs to `router` only. | `an_unknown_profile_is_refused_and_the_router_profile_is_never_inferred` |
| EN-08 | `router` issues a server certificate for names in the allowlist only, the CN first; every name is checked as a DNS name before the allowlist; an empty allowlist refuses the profile. | `the_router_profile_issues_only_for_allowlisted_names_cn_first` |
| EN-09 | A malformed `dns` is a 400; a well-formed name outside the allowlist is a 403. | `the_router_profile_checks_every_name_as_a_dns_name_before_the_allowlist` |
| EN-10 | The CA tool is given `server --key <label> <ca> <csr> <out> <san>...` for a router. | `the_ca_tool_gets_client_or_server_arguments` |
| EN-11 | A name the CA refuses is a 422 that carries none of the tool's output; the failure is journalled with the CN and the profile. | `enrolment_checks_the_name_the_request_and_the_request_id` |
| EN-12 | A retry with the same `request_id`, account, CN, request and profile returns the stored answer without signing; the same id for anything else is a 409. | `a_retried_enrolment_returns_the_stored_certificate_without_signing_again` |
| EN-13 | Each client address gets a burst and then a steady rate; a limited attempt answers 429 with `Retry-After` and never reaches the issuer. | `each_address_gets_a_burst_then_a_steady_rate` |
| EN-14 | The client address is the TCP peer unless the peer is a trusted proxy; then it is the rightmost `X-Forwarded-For` entry. | `enrolment_is_rate_limited_per_client_address_and_forwarded_for_counts_only_from_the_proxy` |
| EN-15 | Enrolment answers 503 until the CA tool, its key label, the CA certificate and sign-in are all configured. | `enrolment_answers_503_until_the_ca_tool_and_sign_in_are_configured` |
| EN-16 | An enrolment that issues but cannot be saved to the request list is still journalled and returned. | `a_corrupt_request_list_fails_loudly_and_is_never_overwritten` |
| EN-17 | Against a live server, with the real CA tool and its key on a SoftHSM token: the certificate verifies against the CA and is for the requester's key; a token whose session ended is refused though its signature still verifies. | e2e: `a token whose session ended is refused, though its signature still verifies` |

### 3.3 Journal, metrics and the broker view

| id | requirement | test |
|---|---|---|
| JM-01 | Console events are appended to `audit.log` as `{at, who, action, ...}`; the file moves to `audit.log.1` at its size limit. | `the_journal_is_rotated_at_its_size_limit` |
| JM-02 | No token, code, PIN, client secret or provider description appears in the server log or the journal. | `no_token_pin_or_secret_appears_in_the_server_log_or_the_journal` |
| JM-03 | `/metrics` is Prometheus text for the scraper's token only: certificate requests by status, the broker's totals and per-identity counts, and the server's own counters. | `the_broker_view_and_the_metrics_come_from_the_monitoring_port` |
| JM-04 | The broker view is the monitoring port's `/varz` and `/connz`; a connection is named by its certificate's identity. | `the_broker_snapshot_names_each_connection_by_its_certificate` |
| JM-05 | An unreachable broker is a 503 on the view and `pubsub_up 0` in the metrics; everything else still works. | `an_unreachable_broker_is_reported_and_the_rest_still_works` |
| JM-06 | Each metric has one HELP and TYPE; label values are escaped. | `the_exposition_types_each_metric_once_and_escapes_labels` |

## 4. The fleet

Middleware nodes are found over the server's own Zenoh session, by the two
reads a tool makes: one wildcard query on `@mw/node/*/sys/info`, then
`sys/manifest` of each node that answered. Nothing else is sent to a node.
What a node reports decides its *specialization*: the hardware target
(in the model tool's per-target form, from `EQUUS_TARGETS_DIR`) whose
`chips` patterns match the node's board or chip.

| id | requirement | test |
|---|---|---|
| FL-01 | A node is what its `sys/info` and `sys/manifest` say: chip, firmware, ABI, payload store, payload state, capabilities, import groups, buses, sources, links, limits and board. Text from a node is cut to printable characters. | `a_node_is_what_its_sys_info_and_manifest_say` |
| FL-02 | Node ids are 16 lowercase hex digits; a reply is attributed by its key; labels are short lowercase names. | `node_ids_keys_and_labels_are_checked` |
| FL-03 | A target is read from the model tool's per-target TOML; keys this server does not use are ignored; `chips` defaults to the name. | `a_target_is_read_from_the_model_tools_form` |
| FL-04 | Targets are loaded from a directory at start; a file that does not parse, or a second target of one name, stops the server and is named. | `targets_are_loaded_from_a_directory_and_a_bad_file_is_named` |
| FL-05 | A node's specialization is the target matching its board, else its chip; where the node's payload store differs from the target's, that is noted; a node no target describes has none. | `a_node_is_classified_by_its_board_then_its_chip` |
| FL-06 | Of several matching patterns the most literal wins. | `the_more_literal_pattern_wins` |
| FL-07 | The registry keeps every node heard, with first and last seen and its labels, across scans and restarts; a node that stops answering is offline, not forgotten; a registry file that does not parse is never replaced. | `the_registry_tracks_nodes_across_scans_and_restarts` |
| FL-08 | A scan over a real Zenoh session hears every node that answers, reads each manifest, skips answers that do not decode, and journals nodes that appear and are lost. | `a_scan_hears_every_node_and_reads_each_manifest` |
| FL-09 | `GET /api/nodes`, `/api/nodes/<id>` and `/api/targets` show each node with its specialization, to the `fleet` role. | `the_listing_shows_each_node_with_its_specialization` |
| FL-10 | Every fleet route goes through the policy; anonymous, an unnamed person, a device and a machine token are refused; reading is not enough to change anything. | `every_fleet_route_goes_through_the_policy_and_default_deny_holds` |
| FL-11 | Labels are set by the owner from this server's own page only, and are checked. | `the_owner_labels_a_node_from_the_page_only` |
| FL-12 | A scan without the Zenoh session answers 503. | `a_scan_needs_the_zenoh_session` |
| FL-13 | `/metrics` counts nodes online and offline, and scans. | `the_metrics_count_nodes_online_and_offline` |
| FL-14 | Against a live server and zenohd, two nodes of different hardware are listed and classified differently. | e2e: `the Pico is the rp2040 target, by its board` |

## 5. Device API and sensors

| id | requirement | test |
|---|---|---|
| DV-01 | A device registers, reports and reads only its own records; a `device_id` that differs from the certificate's is refused. | `a_device_registers_reports_and_reads_only_its_own` |
| DV-02 | A SenML pack (JSON or CBOR) is resolved as RFC 8428 says; what cannot be understood is refused. | `what_cannot_be_understood_is_refused` |
| DV-03 | Readings go out as OTLP metrics named by the certificate's device, and the latest of each is kept. | `a_device_pushes_self_describing_readings_out_over_otlp` |
| DV-04 | SenML is for devices with the `device` role. | `senml_is_for_devices_and_must_be_readable` |

## 6. Keys

| id | requirement | test |
|---|---|---|
| KY-01 | Keys are made in the token, sign there and are never exported; signing needs `key_sign` on the key. | `the_subtle_api_signs_in_the_token_and_never_exports` |
| KY-02 | A certificate request is signed by the token key and verifies. | `a_csr_is_signed_by_the_token_key_and_verifies` |
| KY-03 | Only ECDSA P-256 with SHA-256 is offered. | `only_ecdsa_sha256_is_offered` |
| KY-04 | Against a real PKCS#11 module (SoftHSM in CI): a token is initialised once, makes, signs and lists keys. | `pkcs11_token_makes_signs_and_lists_keys` |

## 7. Terminated WebSockets

| id | requirement | test |
|---|---|---|
| WS-01 | Each Zenoh operation is checked before it reaches zenohd; a subscription wider than its grant is refused. | e2e: `nor subscribe wider than its grant` |
| WS-02 | Each rosbridge operation is checked before it reaches rosbridge; nothing refused gets there. | e2e: `nothing refused reached rosbridge` |
| WS-03 | ROS names map to key expressions; anything that is not a plain name is refused. | `ros_names_map_to_key_expressions` |

## 8. Trust boundaries

* **CA keys.** The server never holds one. Console requests are signed by
  a signer elsewhere (CR-03). Enrolment runs the CA tool, whose key is a
  `SecureChip` in a PKCS#11 token; the tool's PIN is in the tool's
  environment only (EN-02) and never in a log (JM-02).
* **The server's own keys** (`/api/subtle`) are made in its token and are
  not extractable (KY-01).
* **Tokens of machines** are compared in constant time, give a `service:`
  identity, and get nothing a rule does not name them for (ID-11, PO-05).
* **What a browser carries** is never trusted in a page or a log: the
  provider's error description (ID-05), a forwarded-for header from
  anyone but the proxy (EN-14).

## 9. Storage

| what | where | notes |
|---|---|---|
| device registry, telemetry, latest sensor values | `EQUUS_DB` (SQLite, WAL) | |
| certificate requests | `EQUUS_DATA_DIR/requests.json` | rewritten whole through a rename; never replaced when corrupt (CR-08) |
| journal | `EQUUS_DATA_DIR/audit.log`, `.1` | rotated by size (JM-01) |
| node registry | `EQUUS_DATA_DIR/nodes.json` | every node heard, with labels; never replaced when corrupt (FL-07) |
| sessions, pending logins, the decision audit | memory | a restart signs everyone out |
| keys | the PKCS#11 token | |

## 10. The admin console's requirements, and where each lives

The left column is the admin console's own documentation
(`admin/README.md` of the site repository), in its order. "Same" means the
request and the answer are unchanged.

| admin console | here | requirement |
|---|---|---|
| `/` shows channels, Grafana panels, certificate requests | `/admin`, tabs Channels and Certificates; `/` redirects there | JM-04, CR-01 |
| `/api/channels`: NATS `/varz` and `/connz` | same, from `EQUUS_NATS_MONITOR_URL` | JM-04, JM-05 |
| `POST /api/certs` `{identity, csr}`, same-origin JSON | same | CR-01, CR-02 |
| `GET /api/certs` | same | CR-01 |
| `GET /api/certs/<rid>/cert.pem` | same | CR-01 |
| `POST /api/certs/<rid>/cancel` | same | CR-05 |
| `POST /logout`, `GET` answers 405 | same; lands on `/auth/signed-out` rather than starting a new login at once | ID-10 |
| `GET /metrics`, bearer `METRICS_TOKEN` | same names and types; the token is `EQUUS_METRICS_TOKEN` and its holder needs the `metrics` role | JM-03 |
| `/api/signer/pending`, `claim`, `result`, bearer `SIGNER_TOKEN` | same; the token is `EQUUS_SIGNER_TOKEN` and its holder needs the `signer` role | CR-03, CR-04 |
| `POST /api/enroll` `{cn, csr, profile?, dns?, request_id?}` → `{certificate, ca, serial}` | same | EN-01 |
| token checked by introspection; active, this realm, client `mwctl`, audience `admin` | same; `EQUUS_ENROLL_CLIENT_ID`, `EQUUS_ENROLL_AUDIENCE` | EN-03 |
| token belongs to `OWNER_EMAIL` with a verified email | the account holds the `enroll` role; an `email:` rule matches only a verified address | EN-03, ID-06 |
| `mw-pki` sets every field and keeps only the public key; the server never touches the TPM | same; `EQUUS_MW_PKI_BIN`, `_KEY`, `_CA` | EN-01, EN-02 |
| profiles `node`, `tool`, `router`; exact CN rules; inference; `router` never inferred | same | EN-05 to EN-07 |
| `ROUTER_NAMES` allowlist, `dns` 1 to 8 names, 400 before 403 | same; `EQUUS_ROUTER_NAMES` | EN-08, EN-09 |
| `request_id` retries; 409 on reuse | same | EN-12 |
| burst and rate per address; `TRUSTED_PROXY`; 429 before the issuer is asked | same; `EQUUS_ENROLL_RATE_*`, `EQUUS_TRUSTED_PROXY` | EN-13, EN-14 |
| inactive tokens to the console log only; `enroll_denied`, `cert_enrolled`, `enroll_failed` audit lines | same | EN-04, EN-11 |
| `audit.log` rotation at `AUDIT_MAX_BYTES` | same; `EQUUS_AUDIT_MAX_BYTES` | JM-01 |
| only the token settings, `PATH` and `HOME` reach `mw-pki` | same | EN-02 |
| 503 until `MW_PKI_BIN`, `MW_PKI_KEY`, `MW_PKI_CA` are set | same | EN-15 |
| queue → claim → result; at most once; stuck `signing` is cancelled by the owner | same | CR-03 to CR-05 |
| an `issued` result may carry a note | same | CR-04 |
| corrupt `requests.json` is never replaced | same | CR-08 |
| every request, claim, cancel and result is audited | same | CR-01, CR-05 |
| login: PKCE S256 and a nonce; ID token `iss`, `aud`, `azp`, expiry, nonce | same, and the ID token's signature is verified too | ID-03, ID-04 |
| only `OWNER_EMAIL` gets in | the `admin` role, by policy | PO-08 |
| a refused authorization request names the code only | same | ID-05 |
| Grafana panels 1 to 4 embedded | same; the content security policy allows frames from `EQUUS_GRAFANA_URL` only | JM-03 |
| no token or secret reaches the log | same | JM-02 |
| non-object JSON bodies are 400 | same | CR-07 |
| the signer (`edge-ca-signer.py`) and its wrapper | unchanged and not part of this server: it needs only its `ADMIN_URL` pointed here | CR-10 |
| sessions survive a restart (signed cookie, 12 h) | not carried over: sessions are in memory (`EQUUS_SESSION_HOURS`, default 8) | — |
