//! Contract tests for the owner's console: each endpoint the admin console
//! had, with the requests its clients send (`mwctl enroll`, the certificate
//! signer, Prometheus, the page) and the answers they read.

use crate::testkit::{csr, Call, FakeIdp, FakePki, Kit, METRICS_TOKEN, ORIGIN, SIGNER_TOKEN};
use axum::http::StatusCode;
use serde_json::{json, Value};

const OWNER: &str = "owner@example.com";

pub const POLICY: &str = r#"
    [[grant]]
    who = ["email:owner@example.com"]
    roles = ["admin", "enroll"]

    [[grant]]
    who = ["service:signer"]
    roles = ["signer"]

    [[grant]]
    who = ["service:metrics"]
    roles = ["metrics"]

    [[grant]]
    who = ["device:sensor-*"]
    roles = ["device"]
"#;

/// The console with sign-in (sessions and introspection) and the CA tool.
async fn console(change: impl FnOnce(&mut crate::config::Config)) -> (Kit, FakeIdp, FakePki) {
    let idp = FakeIdp::start().await;
    let pki = FakePki::new();
    let kit = Kit::build(
        POLICY,
        |c| {
            pki.configure(c);
            c.console.router_names = vec!["mesh.example.com".into(), "router.example.com".into(), "tool-router".into()];
            // Out of the way of everything but the rate-limit test.
            c.console.enroll_burst = 1000;
            change(c);
        },
        Some(idp.oidc()),
        None,
    );
    (kit, idp, pki)
}

fn enroll_body(cn: &str) -> Value {
    json!({"cn": cn, "csr": csr(cn)})
}

async fn enroll(kit: &Kit, token: &str, body: Value) -> crate::testkit::Reply {
    Call::post("/api/enroll").bearer(token).json(body).send(kit).await
}

// --- certificate requests and the signer ---------------------------------------

#[tokio::test]
async fn a_request_is_queued_claimed_and_issued_once() {
    let (kit, _idp, _pki) = console(|_| {}).await;
    let owner = kit.session(OWNER, &[]);
    let request = csr("sensor-7");

    let r = Call::post("/api/certs").session(&owner).json(json!({"identity": "sensor-7", "csr": request})).send(&kit).await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.text());
    let queued = r.json();
    let rid = queued["rid"].as_str().unwrap().to_string();
    assert_eq!(
        (queued["status"].as_str(), queued["requested_by"].as_str(), queued["identity"].as_str()),
        (Some("pending"), Some(OWNER), Some("sensor-7"))
    );
    assert!(queued.get("csr").is_none(), "the list never carries the request's bytes");
    // A second request for the identity waits for the first.
    let dup = Call::post("/api/certs").session(&owner).json(json!({"identity": "sensor-7", "csr": request})).send(&kit).await;
    assert_eq!(
        (dup.status, dup.error().as_str()),
        (StatusCode::CONFLICT, "a request for this identity is already open (pending or signing)")
    );

    // The signer sees what is waiting, without the request itself.
    let pending = Call::get("/api/signer/pending").bearer(SIGNER_TOKEN).send(&kit).await;
    assert_eq!(pending.json(), json!([{"rid": rid, "identity": "sensor-7"}]));
    // A result before the claim is refused.
    let cert = FakePki::new().certificate;
    let early = Call::post("/api/signer/result")
        .bearer(SIGNER_TOKEN)
        .json(json!({"rid": rid, "status": "issued", "certificate": cert, "serial": "0A"}))
        .send(&kit)
        .await;
    assert_eq!(early.status, StatusCode::CONFLICT);
    assert!(early.error().contains("results are taken only for claimed (signing) requests"));

    // Only the claim hands out the request.
    let claim = Call::post("/api/signer/claim").bearer(SIGNER_TOKEN).json(json!({"rid": rid})).send(&kit).await;
    assert_eq!(claim.status, StatusCode::OK);
    assert_eq!(claim.json(), json!({"rid": rid, "identity": "sensor-7", "csr": format!("{}\n", request.trim())}));
    let again = Call::post("/api/signer/claim").bearer(SIGNER_TOKEN).json(json!({"rid": rid})).send(&kit).await;
    assert_eq!((again.status, again.error().as_str()), (StatusCode::CONFLICT, "the request is signing, not pending"));
    assert_eq!(Call::get("/api/signer/pending").bearer(SIGNER_TOKEN).send(&kit).await.json(), json!([]));
    let unknown =
        Call::post("/api/signer/claim").bearer(SIGNER_TOKEN).json(json!({"rid": "0123abcd-0123-4abc-8abc-0123456789ab"})).send(&kit).await;
    assert_eq!(unknown.status, StatusCode::NOT_FOUND);

    // Not downloadable until issued.
    let path = format!("/api/certs/{rid}/cert.pem");
    assert_eq!(Call::get(&path).session(&owner).send(&kit).await.status, StatusCode::NOT_FOUND);
    for bad in [
        json!({"rid": rid, "status": "issued"}),
        json!({"rid": rid, "status": "issued", "certificate": "nope", "serial": "0A"}),
        json!({"rid": rid, "status": "done"}),
    ] {
        assert_eq!(Call::post("/api/signer/result").bearer(SIGNER_TOKEN).json(bad).send(&kit).await.status, StatusCode::BAD_REQUEST);
    }
    let result = json!({"rid": rid, "status": "issued", "certificate": cert, "serial": "0A", "note": "issued; broker sync failed, check the signer"});
    let done = Call::post("/api/signer/result").bearer(SIGNER_TOKEN).json(result.clone()).send(&kit).await;
    assert_eq!(done.status, StatusCode::OK);
    assert_eq!((done.json()["status"].as_str(), done.json()["serial"].as_str()), (Some("issued"), Some("0A")));
    assert_eq!(done.json()["note"], "issued; broker sync failed, check the signer");
    // A repeat of the result this server already took is acknowledged; a different one is not.
    assert_eq!(Call::post("/api/signer/result").bearer(SIGNER_TOKEN).json(result).send(&kit).await.status, StatusCode::OK);
    let other = Call::post("/api/signer/result")
        .bearer(SIGNER_TOKEN)
        .json(json!({"rid": rid, "status": "issued", "certificate": cert, "serial": "0B"}))
        .send(&kit)
        .await;
    assert_eq!(other.status, StatusCode::CONFLICT);

    let pem = Call::get(&path).session(&owner).send(&kit).await;
    assert_eq!(pem.status, StatusCode::OK);
    assert_eq!(pem.header("content-type"), Some("application/x-pem-file"));
    assert_eq!(pem.header("content-disposition"), Some("attachment; filename=\"sensor-7.crt\""));
    assert_eq!(pem.text(), cert);
    let list = Call::get("/api/certs").session(&owner).send(&kit).await.json();
    assert_eq!(list.as_array().unwrap().len(), 1);
    assert_eq!(list[0]["note"], "issued; broker sync failed, check the signer");
    assert_eq!(kit.journal_actions(), ["cert_requested", "cert_claimed", "cert_issued"], "the repeat adds no line");
}

#[tokio::test]
async fn the_owner_can_cancel_a_request_stuck_in_signing_and_a_late_result_is_refused() {
    let (kit, _idp, _pki) = console(|_| {}).await;
    let owner = kit.session(OWNER, &[]);
    let queue = |id: &'static str| Call::post("/api/certs").session(&owner).json(json!({"identity": id, "csr": csr(id)}));
    let rid = queue("sensor-1").send(&kit).await.json()["rid"].as_str().unwrap().to_string();
    Call::post("/api/signer/claim").bearer(SIGNER_TOKEN).json(json!({"rid": rid})).send(&kit).await;

    // Cancelling is a same-origin JSON request.
    let path = format!("/api/certs/{rid}/cancel");
    assert_eq!(Call::post(&path).cookie_only(&owner).json(json!({})).send(&kit).await.status, StatusCode::FORBIDDEN);
    assert_eq!(Call::post(&path).session(&owner).raw("text/plain", b"{}").send(&kit).await.status, StatusCode::FORBIDDEN);
    let c = Call::post(&path).session(&owner).json(json!({})).send(&kit).await;
    assert_eq!(c.status, StatusCode::OK);
    assert_eq!((c.json()["status"].as_str(), c.json()["error"].as_str()), (Some("failed"), Some("cancelled by the owner while signing")));
    let twice = Call::post(&path).session(&owner).json(json!({})).send(&kit).await;
    assert_eq!((twice.status, twice.error().as_str()), (StatusCode::CONFLICT, "the request is already failed"));

    let late = Call::post("/api/signer/result")
        .bearer(SIGNER_TOKEN)
        .json(json!({"rid": rid, "status": "issued", "certificate": FakePki::new().certificate, "serial": "0A"}))
        .send(&kit)
        .await;
    assert_eq!(late.status, StatusCode::CONFLICT);
    // The identity is free again, and a pending request cancels with its own reason.
    let rid2 = queue("sensor-1").send(&kit).await.json()["rid"].as_str().unwrap().to_string();
    let c = Call::post(&format!("/api/certs/{rid2}/cancel")).session(&owner).json(json!({})).send(&kit).await;
    assert_eq!(c.json()["error"], "cancelled by the owner");
    assert_eq!(
        Call::post("/api/certs/0123abcd-0123-4abc-8abc-0123456789ab/cancel").session(&owner).json(json!({})).send(&kit).await.status,
        StatusCode::NOT_FOUND
    );
    let log = kit.audit_log();
    assert!(
        log.contains("\"action\":\"cert_cancelled\"") && log.contains("\"was\":\"signing\"") && log.contains("\"was\":\"pending\""),
        "{log}"
    );
}

#[tokio::test]
async fn a_failed_result_is_recorded_with_its_reason() {
    let (kit, _idp, _pki) = console(|_| {}).await;
    let owner = kit.session(OWNER, &[]);
    let rid =
        Call::post("/api/certs").session(&owner).json(json!({"identity": "sensor-2", "csr": csr("sensor-2")})).send(&kit).await.json()
            ["rid"]
            .as_str()
            .unwrap()
            .to_string();
    Call::post("/api/signer/claim").bearer(SIGNER_TOKEN).json(json!({"rid": rid})).send(&kit).await;
    let long = "x".repeat(400);
    let r =
        Call::post("/api/signer/result").bearer(SIGNER_TOKEN).json(json!({"rid": rid, "status": "failed", "error": long})).send(&kit).await;
    assert_eq!(r.status, StatusCode::OK);
    assert_eq!(r.json()["error"].as_str().unwrap().len(), 300, "the reason is cut, not refused");
    // A repeated failure is acknowledged whatever its text.
    assert_eq!(
        Call::post("/api/signer/result").bearer(SIGNER_TOKEN).json(json!({"rid": rid, "status": "failed"})).send(&kit).await.status,
        StatusCode::OK
    );
    assert_eq!(kit.journal_actions().last().map(String::as_str), Some("cert_failed"));
}

#[tokio::test]
async fn requests_are_checked_before_they_are_queued() {
    let (kit, _idp, _pki) = console(|_| {}).await;
    let owner = kit.session(OWNER, &[]);
    let post = |body: Value| Call::post("/api/certs").session(&owner).json(body);
    for (body, msg) in [
        (json!({"identity": "Sensor", "csr": csr("x")}), "identity must be lowercase letters, digits and dashes"),
        (json!({"identity": ["sensor-1"], "csr": csr("x")}), "identity must be lowercase letters, digits and dashes"),
        (json!({"identity": "sensor-1", "csr": "not a csr"}), "csr must be a PEM certificate request"),
        (json!({"identity": "sensor-1"}), "csr must be a PEM certificate request"),
    ] {
        let r = post(body).send(&kit).await;
        assert_eq!((r.status, r.error().as_str()), (StatusCode::BAD_REQUEST, msg));
    }
    // Same-origin JSON only.
    let body = json!({"identity": "sensor-1", "csr": csr("sensor-1")});
    assert_eq!(Call::post("/api/certs").cookie_only(&owner).json(body.clone()).send(&kit).await.status, StatusCode::FORBIDDEN);
    assert_eq!(
        Call::post("/api/certs")
            .cookie_only(&owner)
            .header("origin", "https://evil.example.com")
            .json(body.clone())
            .send(&kit)
            .await
            .status,
        StatusCode::FORBIDDEN
    );
    let form =
        Call::post("/api/certs").session(&owner).raw("application/x-www-form-urlencoded", body.to_string().as_bytes()).send(&kit).await;
    assert_eq!((form.status, form.error().as_str()), (StatusCode::FORBIDDEN, "bad origin or content type"));
    assert!(kit.audit_log().is_empty(), "nothing was queued");
}

#[tokio::test]
async fn bodies_that_are_not_a_json_object_get_400_everywhere() {
    let (kit, idp, _pki) = console(|_| {}).await;
    let owner = kit.session(OWNER, &[]);
    let token = idp.token("owner", OWNER, |_| {});
    for body in ["[]", "null", "7", "\"x\"", "{", ""] {
        let calls = [
            Call::post("/api/certs").session(&owner).raw("application/json", body.as_bytes()),
            Call::post("/api/signer/claim").bearer(SIGNER_TOKEN).raw("application/json", body.as_bytes()),
            Call::post("/api/signer/result").bearer(SIGNER_TOKEN).raw("application/json", body.as_bytes()),
            Call::post("/api/enroll").bearer(&token).raw("application/json", body.as_bytes()),
        ];
        for c in calls {
            let r = c.send(&kit).await;
            assert_eq!(r.status, StatusCode::BAD_REQUEST, "{body:?}: {}", r.text());
            assert!(["bad body", "the body must be a JSON object"].contains(&r.error().as_str()), "{}", r.text());
        }
    }
}

#[tokio::test]
async fn a_corrupt_request_list_fails_loudly_and_is_never_overwritten() {
    let (kit, idp, pki) = console(|_| {}).await;
    let owner = kit.session(OWNER, &[]);
    let file = kit.dir.path().join("requests.json");
    std::fs::write(&file, "{not json").unwrap();
    assert_eq!(Call::get("/api/certs").session(&owner).send(&kit).await.status, StatusCode::INTERNAL_SERVER_ERROR);
    assert_eq!(
        Call::post("/api/certs").session(&owner).json(json!({"identity": "sensor-1", "csr": csr("sensor-1")})).send(&kit).await.status,
        StatusCode::INTERNAL_SERVER_ERROR
    );
    assert_eq!(Call::get("/api/signer/pending").bearer(SIGNER_TOKEN).send(&kit).await.status, StatusCode::INTERNAL_SERVER_ERROR);
    assert_eq!(Call::get("/metrics").bearer(METRICS_TOKEN).send(&kit).await.status, StatusCode::INTERNAL_SERVER_ERROR);
    // An enrolment that issues but cannot be saved is still journalled and returned.
    let token = idp.token("owner", OWNER, |_| {});
    let r = enroll(&kit, &token, enroll_body("tool-laptop")).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    assert_eq!(r.json()["certificate"], pki.certificate);
    assert!(kit.audit_log().contains("\"action\":\"cert_enrolled\""));
    assert_eq!(std::fs::read_to_string(&file).unwrap(), "{not json");
}

// --- enrolment -----------------------------------------------------------------

#[tokio::test]
async fn enrolment_signs_an_operators_request_through_the_ca_tool() {
    std::env::set_var("MW_PKI_PIN", "pin-3344-for-the-ca-tool");
    std::env::set_var("EQUUS_TEST_NOT_FOR_THE_CA_TOOL", "session-secret-5566");
    let (kit, idp, pki) = console(|_| {}).await;
    let token = idp.token("owner", OWNER, |_| {});
    let body = enroll_body("kd240-0123456789abcdef");
    let r = enroll(&kit, &token, body.clone()).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    let answer = r.json();
    assert_eq!(answer["certificate"], pki.certificate);
    assert_eq!(answer["ca"], std::fs::read_to_string(&pki.ca).unwrap());
    let serial = answer["serial"].as_str().unwrap();
    assert!(!serial.is_empty() && serial.bytes().all(|b| b.is_ascii_hexdigit() && !b.is_ascii_lowercase()), "{serial}");
    assert_eq!(r.header("cache-control"), Some("no-store"));

    // The tool was run as `client --key <label> <ca> <csr> <cn> <out>`, in a private directory that is gone.
    let argv = pki.argv();
    assert_eq!(&argv[..4], ["client", "--key", "zenoh-ca", pki.ca.to_str().unwrap()]);
    assert_eq!(argv[5], "kd240-0123456789abcdef");
    assert!(!std::path::Path::new(&argv[4]).exists() && !std::path::Path::new(&argv[4]).parent().unwrap().exists());
    // Its environment holds the token settings and nothing else of ours.
    let env = pki.env();
    assert!(env.contains("MW_PKI_PIN") && env.contains("PATH") && env.contains("HOME"), "{env}");
    assert!(!env.contains("EQUUS_TEST_NOT_FOR_THE_CA_TOOL") && !env.contains("session-secret-5566"), "{env}");

    // The provider was asked as this server's client, about that token.
    let (auth, form) = idp.calls.lock().unwrap()[0].clone();
    use base64::Engine;
    assert_eq!(auth, format!("Basic {}", base64::engine::general_purpose::STANDARD.encode("admin:client-secret-77aa")));
    assert!(form.contains(&format!("token={token}")) && form.contains("token_type_hint=access_token"));

    // The journal names the CN, the profile and the serial; the list keeps the record.
    let line: Value = serde_json::from_str(kit.audit_log().lines().last().unwrap()).unwrap();
    assert_eq!(
        (line["action"].as_str(), line["who"].as_str(), line["identity"].as_str()),
        (Some("cert_enrolled"), Some(OWNER), Some("kd240-0123456789abcdef"))
    );
    assert_eq!((line["profile"].as_str(), line["serial"].as_str(), line["via"].as_str()), (Some("node"), Some(serial), Some("mwctl")));
    let saved = &kit.requests.load().unwrap()[0];
    assert_eq!((saved.status.as_str(), saved.via.as_deref(), saved.profile.as_deref()), ("issued", Some("mwctl"), Some("node")));
    assert!(saved.csr.is_none() && saved.csr_sha256.is_some());
}

#[tokio::test]
async fn enrolment_refuses_tokens_that_are_not_an_owners_from_the_enrolment_client() {
    let (kit, idp, pki) = console(|_| {}).await;
    let cases: Vec<(&str, String, &str, bool)> = vec![
        ("inactive", idp.token("inactive", OWNER, |c| c["active"] = json!(false)), "the token is not active", false),
        (
            "another issuer",
            idp.token("iss", OWNER, |c| c["iss"] = json!("https://evil.example.com/realms/test")),
            "the token is from another issuer",
            true,
        ),
        ("another client", idp.token("azp", OWNER, |c| c["azp"] = json!("admin")), "the token is not from client mwctl", true),
        ("another audience", idp.token("aud", OWNER, |c| c["aud"] = json!(["account"])), "the token is not meant for admin", true),
        ("another account", idp.token("other", "someone@example.com", |_| {}), "this account may not enrol boards", true),
        (
            "an unverified email",
            idp.token("unverified", OWNER, |c| c["email_verified"] = json!(false)),
            "this account may not enrol boards",
            true,
        ),
        (
            "no subject",
            idp.token("nosub", OWNER, |c| {
                c.as_object_mut().unwrap().remove("sub");
            }),
            "this account may not enrol boards",
            false,
        ),
        ("unknown to the provider", "made-up-token".to_string(), "the token is not active", false),
    ];
    for (name, token, why, journalled) in cases {
        let before = kit.audit_log().lines().count();
        let r = enroll(&kit, &token, enroll_body("tool-laptop")).await;
        assert_eq!((r.status, r.error().as_str()), (StatusCode::FORBIDDEN, why), "{name}");
        // Anyone can send a made-up token: only a real token that is refused grows the journal.
        let added = kit.audit_log().lines().count() - before;
        assert_eq!(added, usize::from(journalled), "{name}");
    }
    assert!(kit.audit_log().lines().all(|l| l.contains("\"action\":\"enroll_denied\"")));
    assert_eq!(pki.runs(), 0, "nothing was signed");

    let none = Call::post("/api/enroll").json(enroll_body("tool-laptop")).send(&kit).await;
    assert_eq!((none.status, none.error().as_str()), (StatusCode::UNAUTHORIZED, "a bearer token is required (mwctl auth token)"));
    let odd = Call::post("/api/enroll").header("authorization", "Bearer two words").json(enroll_body("tool-laptop")).send(&kit).await;
    assert_eq!(odd.status, StatusCode::UNAUTHORIZED);

    // The provider failing is a 502, and its words stay there.
    *idp.fail.lock().unwrap() = true;
    let token = idp.token("owner", OWNER, |_| {});
    let r = enroll(&kit, &token, enroll_body("tool-laptop")).await;
    assert_eq!((r.status, r.error().as_str()), (StatusCode::BAD_GATEWAY, "could not check the token with the sign-in provider"));
    assert!(!r.text().contains("secret detail"));
}

#[tokio::test]
async fn enrolment_checks_the_name_the_request_and_the_request_id() {
    let (kit, idp, pki) = console(|_| {}).await;
    let token = idp.token("owner", OWNER, |_| {});
    for (body, msg) in [
        (json!({"cn": "sensor-7", "csr": csr("sensor-7")}), "cn must be kd240-<16 hex digits> or tool-<id>, or profile must say which"),
        (json!({"cn": "kd240-xyz", "csr": csr("x")}), "cn must be kd240-<16 hex digits>"),
        (json!({"cn": "tool-a--b", "csr": csr("x")}), "cn must be tool-<id>: 1 to 63 of [a-z0-9-], no leading, trailing or doubled dash"),
        (json!({"cn": "tool-a", "csr": "-----BEGIN CERTIFICATE-----"}), "csr must be a PEM certificate request"),
        (json!({"cn": "tool-a"}), "csr must be a PEM certificate request"),
        (
            json!({"cn": "tool-a", "csr": csr("tool-a"), "request_id": "ABCDEF00-0000-4000-8000-000000000000"}),
            "request_id must be a lowercase UUID",
        ),
        (json!({"cn": "tool-a", "csr": csr("tool-a"), "request_id": 7}), "request_id must be a lowercase UUID"),
        (json!({"cn": "tool-a", "csr": csr("tool-a"), "profile": "root"}), "profile must be one of node, tool, router"),
        (
            json!({"cn": "mesh.example.com", "csr": csr("mesh.example.com")}),
            "cn must be kd240-<16 hex digits> or tool-<id>, or profile must say which",
        ),
        (
            json!({"cn": "mesh.example.com", "csr": csr("x"), "profile": "router", "dns": "mesh.example.com"}),
            "dns must be an array of 1 to 8 DNS names",
        ),
    ] {
        let r = enroll(&kit, &token, body).await;
        assert_eq!((r.status, r.error().as_str()), (StatusCode::BAD_REQUEST, msg));
    }
    let outside = enroll(&kit, &token, json!({"cn": "other.example.com", "csr": csr("x"), "profile": "router"})).await;
    assert_eq!(
        (outside.status, outside.error().as_str()),
        (StatusCode::FORBIDDEN, "other.example.com is not one of this server's router names")
    );
    assert_eq!(pki.runs(), 0);

    // The router profile: a server certificate for the allowlisted names, the CN first.
    let r = enroll(
        &kit,
        &token,
        json!({"cn": "mesh.example.com", "csr": csr("mesh.example.com"), "profile": "router", "dns": ["router.example.com"]}),
    )
    .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    let argv = pki.argv();
    assert_eq!(&argv[..3], ["server", "--key", "zenoh-ca"]);
    assert_eq!(&argv[6..], ["mesh.example.com", "router.example.com"]);
    assert!(kit.audit_log().contains("\"profile\":\"router\""));

    // A name the CA itself refuses answers 422, journalled with its profile, and the tool's words stay in the log.
    let r = enroll(&kit, &token, json!({"cn": "tool-refused", "csr": csr("tool-refused")})).await;
    assert_eq!((r.status, r.error().as_str()), (StatusCode::UNPROCESSABLE_ENTITY, "the CA did not issue a certificate for this request"));
    assert!(!r.text().contains("4411"));
    let line: Value = serde_json::from_str(kit.audit_log().lines().last().unwrap()).unwrap();
    assert_eq!(
        (line["action"].as_str(), line["identity"].as_str(), line["profile"].as_str()),
        (Some("enroll_failed"), Some("tool-refused"), Some("tool"))
    );
}

#[tokio::test]
async fn the_router_profile_is_refused_outright_without_a_name_list() {
    let (kit, idp, pki) = console(|c| c.console.router_names.clear()).await;
    let token = idp.token("owner", OWNER, |_| {});
    let r = enroll(&kit, &token, json!({"cn": "mesh.example.com", "csr": csr("x"), "profile": "router"})).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    assert!(r.error().starts_with("this server issues no router certificates"));
    assert_eq!(pki.runs(), 0);
}

#[tokio::test]
async fn a_retried_enrolment_returns_the_stored_certificate_without_signing_again() {
    let (kit, idp, pki) = console(|_| {}).await;
    let token = idp.token("owner", OWNER, |_| {});
    let id = "0123abcd-0123-4abc-8abc-0123456789ab";
    let body = json!({"cn": "tool-router", "csr": csr("tool-router"), "request_id": id});
    let first = enroll(&kit, &token, body.clone()).await;
    assert_eq!(first.status, StatusCode::OK, "{}", first.text());
    let again = enroll(&kit, &token, body.clone()).await;
    assert_eq!(again.status, StatusCode::OK);
    assert_eq!(again.json(), first.json());
    assert_eq!(pki.runs(), 1, "signed once");
    assert_eq!(kit.journal_actions(), ["cert_enrolled", "enroll_repeated"]);

    // The same id for another name, another request or another profile is a conflict.
    let mut other_cn = body.clone();
    other_cn["cn"] = json!("tool-other");
    let mut other_csr = body.clone();
    other_csr["csr"] = json!(csr("tool-router"));
    let mut other_profile = body.clone();
    other_profile["profile"] = json!("router");
    for b in [other_cn, other_csr, other_profile] {
        let r = enroll(&kit, &token, b).await;
        assert_eq!((r.status, r.error().as_str()), (StatusCode::CONFLICT, "request_id was already used for a different enrolment"));
    }
    assert_eq!(pki.runs(), 1);
    // Without an id a retry signs a second certificate.
    let mut no_id = body;
    no_id.as_object_mut().unwrap().remove("request_id");
    assert_eq!(enroll(&kit, &token, no_id).await.status, StatusCode::OK);
    assert_eq!(pki.runs(), 2);
}

#[tokio::test]
async fn enrolment_is_rate_limited_per_client_address_and_forwarded_for_counts_only_from_the_proxy() {
    let (kit, idp, _pki) = console(|c| {
        c.console.enroll_burst = 2;
        c.console.trusted_proxy = vec![crate::config::Cidr::parse("10.42.0.0/16").unwrap()];
    })
    .await;
    let token = idp.token("owner", OWNER, |_| {});
    let attempt = |peer: &'static str, xff: Option<&'static str>| {
        let mut c = Call::post("/api/enroll").bearer(&token).peer(peer).json(json!({"cn": "nope"}));
        if let Some(x) = xff {
            c = c.header("x-forwarded-for", x);
        }
        c
    };
    // Not from the proxy: the header is ignored, so changing it does not help.
    assert_eq!(attempt("203.0.113.5", Some("198.51.100.1")).send(&kit).await.status, StatusCode::BAD_REQUEST);
    assert_eq!(attempt("203.0.113.5", Some("198.51.100.2")).send(&kit).await.status, StatusCode::BAD_REQUEST);
    let limited = attempt("203.0.113.5", Some("198.51.100.3")).send(&kit).await;
    assert_eq!((limited.status, limited.error().as_str()), (StatusCode::TOO_MANY_REQUESTS, "too many enrolment attempts; wait a minute"));
    assert_eq!(limited.header("retry-after"), Some("60"));
    let asked = idp.calls.lock().unwrap().len();
    assert_eq!(asked, 2, "a limited attempt never reaches the provider");

    // From the proxy: the rightmost entry, the one the proxy added, is the client.
    for _ in 0..2 {
        assert_eq!(attempt("10.42.0.7", Some("198.51.100.9, 192.0.2.1")).send(&kit).await.status, StatusCode::BAD_REQUEST);
    }
    assert_eq!(attempt("10.42.0.7", Some("198.51.100.10, 192.0.2.1")).send(&kit).await.status, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(
        attempt("10.42.0.7", Some("192.0.2.1, 192.0.2.2")).send(&kit).await.status,
        StatusCode::BAD_REQUEST,
        "another client behind the proxy"
    );
    // The mTLS proxy (EQUUS_PROXY_CA) is trusted the same way, wherever it connects from.
    for _ in 0..2 {
        assert_eq!(attempt("172.16.0.2", Some("192.0.2.77")).via_mtls_proxy().send(&kit).await.status, StatusCode::BAD_REQUEST);
    }
    assert_eq!(attempt("172.16.0.2", Some("192.0.2.77")).via_mtls_proxy().send(&kit).await.status, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(
        attempt("172.16.0.2", Some("192.0.2.77")).send(&kit).await.status,
        StatusCode::BAD_REQUEST,
        "without its certificate the header is ignored"
    );
    // A proxy that sends no usable header is counted as itself.
    assert_eq!(attempt("10.42.0.8", Some("not-an-address")).send(&kit).await.status, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn enrolment_answers_503_until_the_ca_tool_and_sign_in_are_configured() {
    let idp = FakeIdp::start().await;
    let no_pki = Kit::build(POLICY, |_| {}, Some(idp.oidc()), None);
    let r = Call::post("/api/enroll").bearer("x").json(enroll_body("tool-a")).send(&no_pki).await;
    assert_eq!((r.status, r.error().as_str()), (StatusCode::SERVICE_UNAVAILABLE, "enrolment is not configured on this server"));
    let pki = FakePki::new();
    let no_oidc = Kit::build(POLICY, |c| pki.configure(c), None, None);
    assert_eq!(
        Call::post("/api/enroll").bearer("x").json(enroll_body("tool-a")).send(&no_oidc).await.status,
        StatusCode::SERVICE_UNAVAILABLE
    );
    let partial = Kit::build(
        POLICY,
        |c| {
            pki.configure(c);
            c.console.pki_key = None;
        },
        Some(idp.oidc()),
        None,
    );
    assert_eq!(
        Call::post("/api/enroll").bearer("x").json(enroll_body("tool-a")).send(&partial).await.status,
        StatusCode::SERVICE_UNAVAILABLE
    );
}

// --- the broker view and Prometheus ------------------------------------------

async fn fake_nats() -> String {
    let router = axum::Router::new()
        .route("/varz", axum::routing::get(|| async { axum::Json(json!({"connections": 1, "total_connections": 4, "in_msgs": 10, "out_msgs": 8, "in_bytes": 100, "out_bytes": 80, "subscriptions": 2, "slow_consumers": 0, "max_connections": 64})) }))
        .route("/connz", axum::routing::get(|| async { axum::Json(json!({"connections": [{"cid": 3, "authorized_user": "CN=sensor-7", "ip": "10.0.0.7", "in_msgs": 10, "out_msgs": 8}]})) }));
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", l.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(l, router).await.unwrap() });
    url
}

#[tokio::test]
async fn the_broker_view_and_the_metrics_come_from_the_monitoring_port() {
    let nats = fake_nats().await;
    let (kit, _idp, _pki) = console(|c| c.console.nats_monitor = Some(url::Url::parse(&nats).unwrap())).await;
    let owner = kit.session(OWNER, &[]);
    let ch = Call::get("/api/channels").session(&owner).send(&kit).await;
    assert_eq!(ch.status, StatusCode::OK, "{}", ch.text());
    assert_eq!((ch.json()["connections"].as_u64(), ch.json()["clients"][0]["identity"].as_str()), (Some(1), Some("CN=sensor-7")));

    Call::post("/api/certs").session(&owner).json(json!({"identity": "sensor-1", "csr": csr("sensor-1")})).send(&kit).await;
    let m = Call::get("/metrics").bearer(METRICS_TOKEN).send(&kit).await;
    assert_eq!(m.status, StatusCode::OK);
    assert_eq!(m.header("content-type"), Some("text/plain; version=0.0.4"));
    let text = m.text();
    for line in [
        "pubsub_up 1",
        "pubsub_connections 1",
        "pubsub_in_msgs_total 10",
        "pubsub_identity_connections{identity=\"CN=sensor-7\"} 1",
        "admin_cert_requests{status=\"pending\"} 1",
        "admin_cert_requests{status=\"issued\"} 0",
        "# TYPE admin_cert_requests gauge",
        "equus_policy_decisions_total{decision=\"allow\"}",
    ] {
        assert!(text.contains(line), "{line} in\n{text}");
    }
    // Metrics are for the scraper's token: no token, another token and a session all get nothing.
    assert_eq!(Call::get("/metrics").send(&kit).await.status, StatusCode::UNAUTHORIZED);
    assert_eq!(Call::get("/metrics").bearer("wrong").send(&kit).await.status, StatusCode::UNAUTHORIZED);
    assert_eq!(Call::get("/metrics").bearer(SIGNER_TOKEN).send(&kit).await.status, StatusCode::FORBIDDEN);
    assert_eq!(Call::get("/metrics").session(&owner).send(&kit).await.status, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn an_unreachable_broker_is_reported_and_the_rest_still_works() {
    let (kit, _idp, _pki) = console(|c| c.console.nats_monitor = Some(url::Url::parse("http://127.0.0.1:9").unwrap())).await;
    let owner = kit.session(OWNER, &[]);
    let ch = Call::get("/api/channels").session(&owner).send(&kit).await;
    assert_eq!(ch.status, StatusCode::SERVICE_UNAVAILABLE);
    assert!(ch.error().starts_with("NATS monitor unreachable: "), "{}", ch.text());
    let m = Call::get("/metrics").bearer(METRICS_TOKEN).send(&kit).await.text();
    assert!(m.contains("pubsub_up 0") && m.contains("admin_cert_requests{status=\"pending\"} 0"), "{m}");
    // With no broker configured there is no pubsub_up at all.
    let (plain, _i, _p) = console(|_| {}).await;
    assert!(!Call::get("/metrics").bearer(METRICS_TOKEN).send(&plain).await.text().contains("pubsub_up"));
    let cfg = Call::get("/api/config").session(&plain.session(OWNER, &[])).send(&plain).await.json();
    assert_eq!(cfg, json!({"grafana_url": null, "grafana_dashboard": null, "broker": false, "enrolment": true, "signer": true}));
}

// --- sign-in and sign-out -------------------------------------------------------

#[tokio::test]
async fn signing_out_is_a_same_origin_post() {
    let (kit, _idp, _pki) = console(|_| {}).await;
    let owner = kit.session(OWNER, &[]);
    for path in ["/logout", "/auth/logout"] {
        let get = Call::get(path).session(&owner).send(&kit).await;
        assert_eq!((get.status, get.header("allow")), (StatusCode::METHOD_NOT_ALLOWED, Some("POST")));
    }
    assert_eq!(Call::post("/logout").cookie_only(&owner).send(&kit).await.status, StatusCode::FORBIDDEN, "no Origin");
    assert_eq!(
        Call::post("/logout").cookie_only(&owner).header("origin", "https://evil.example.com").send(&kit).await.status,
        StatusCode::FORBIDDEN
    );
    assert_eq!(Call::get("/api/me").session(&owner).send(&kit).await.json(), json!({"email": OWNER}), "still signed in");

    let out = Call::post("/logout").session(&owner).send(&kit).await;
    assert_eq!((out.status, out.header("location")), (StatusCode::SEE_OTHER, Some("/auth/signed-out")));
    assert!(out.header("set-cookie").unwrap().starts_with("equus_session=; ") && out.header("set-cookie").unwrap().contains("Max-Age=0"));
    assert_eq!(
        Call::get("/api/me").session(&owner).send(&kit).await.status,
        StatusCode::UNAUTHORIZED,
        "the session is gone, not just the cookie"
    );
    let page = Call::get("/auth/signed-out").send(&kit).await;
    assert!(page.text().contains("href=\"/login\""));
}

#[tokio::test]
async fn a_refused_authorization_request_names_the_error_code_and_clears_the_login_cookie() {
    let (kit, _idp, _pki) = console(|_| {}).await;
    let r = Call::get("/auth/callback?error=invalid_scope&error_description=Invalid+scopes%3A+email&state=abc").send(&kit).await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
    assert_eq!(r.text(), "Sign-in was refused by the identity provider (invalid_scope). Start again at /login.\n");
    assert!(!r.text().contains("Invalid scopes"), "the provider's prose comes through the browser and is never repeated");
    let cleared = r.header("set-cookie").unwrap();
    assert!(cleared.starts_with("equus_login=; ") && cleared.contains("Max-Age=0"));

    let denied = Call::get("/auth/callback?error=access_denied").send(&kit).await;
    assert_eq!(denied.status, StatusCode::FORBIDDEN);
    assert!(denied.text().starts_with("Sign-in was cancelled or refused at the identity provider (access_denied)."));

    let hostile = Call::get("/auth/callback?error=%3Cscript%3Ealert(1)%3C/script%3E").send(&kit).await;
    assert_eq!(hostile.text(), "Sign-in was refused by the identity provider (error). Start again at /login.\n");

    // Without an error, a callback that belongs to no login is refused and the cookie cleared.
    for path in ["/auth/callback", "/auth/callback?code=c", "/auth/callback?code=c&state=forged"] {
        let r = Call::get(path).header("cookie", "equus_login=someone-elses").send(&kit).await;
        assert_eq!((r.status, r.text().as_str()), (StatusCode::BAD_REQUEST, "Invalid login state. Start again at /login.\n"), "{path}");
        assert!(r.header("set-cookie").unwrap().contains("Max-Age=0"));
    }
    assert!(kit.audit_log().is_empty(), "anyone can send these: none reaches the journal");
}

#[tokio::test]
async fn a_login_starts_with_pkce_a_nonce_and_a_cookie_bound_to_the_browser() {
    let (kit, _idp, _pki) = console(|_| {}).await;
    for path in ["/login", "/auth/login?next=/admin"] {
        let r = Call::get(path).send(&kit).await;
        assert_eq!(r.status, StatusCode::SEE_OTHER, "{path}");
        let to = url::Url::parse(r.header("location").unwrap()).unwrap();
        let q: std::collections::HashMap<_, _> = to.query_pairs().into_owned().collect();
        assert_eq!((q["response_type"].as_str(), q["client_id"].as_str(), q["code_challenge_method"].as_str()), ("code", "admin", "S256"));
        assert_eq!(q["redirect_uri"], "https://equus.example.com/auth/callback");
        assert!(q["code_challenge"].len() >= 43 && q["nonce"].len() >= 22 && q["state"].len() >= 22);
        let cookie = r.header("set-cookie").unwrap();
        assert!(
            cookie.starts_with("equus_login=")
                && cookie.contains("HttpOnly")
                && cookie.contains("Secure")
                && cookie.contains("SameSite=Lax")
        );
        // The callback of another browser (no cookie, or another's) is refused.
        let cb = Call::get(&format!("/auth/callback?code=c&state={}", q["state"])).send(&kit).await;
        assert_eq!(cb.status, StatusCode::BAD_REQUEST);
    }
    // The page sends an anonymous browser to sign in.
    let page = Call::get("/admin").send(&kit).await;
    assert_eq!((page.status, page.header("location")), (StatusCode::SEE_OTHER, Some("/login?next=/admin")));
}

// --- the policy ----------------------------------------------------------------

/// Every console route, and the role it needs.
const ROUTES: [(&str, &str, &str); 13] = [
    ("GET", "/api/me", "admin"),
    ("GET", "/api/config", "admin"),
    ("GET", "/api/channels", "admin"),
    ("GET", "/api/certs", "admin"),
    ("POST", "/api/certs", "admin"),
    ("GET", "/api/certs/0123abcd-0123-4abc-8abc-0123456789ab/cert.pem", "admin"),
    ("POST", "/api/certs/0123abcd-0123-4abc-8abc-0123456789ab/cancel", "admin"),
    ("GET", "/api/admin/journal", "admin"),
    ("GET", "/admin", "admin"),
    ("GET", "/api/signer/pending", "signer"),
    ("POST", "/api/signer/claim", "signer"),
    ("POST", "/api/signer/result", "signer"),
    ("GET", "/metrics", "metrics"),
];

#[tokio::test]
async fn every_console_route_goes_through_the_policy_and_default_deny_holds() {
    let (kit, _idp, _pki) = console(|_| {}).await;
    let stranger = kit.session("someone@example.com", &[]);
    let owner = kit.session(OWNER, &[]);
    for (method, path, role) in ROUTES {
        let call = || Call::method(method, path).json(json!({}));
        // Nobody: sent to sign in or told to.
        let anon = call().send(&kit).await;
        assert!(matches!(anon.status, StatusCode::UNAUTHORIZED | StatusCode::SEE_OTHER), "{method} {path}: {}", anon.status);
        // A signed-in person the policy does not name, a device, and the wrong service: refused.
        assert_eq!(call().session(&stranger).send(&kit).await.status, StatusCode::FORBIDDEN, "{method} {path} as a stranger");
        assert_eq!(call().device("sensor-7").send(&kit).await.status, StatusCode::FORBIDDEN, "{method} {path} as a device");
        let wrong = if role == "signer" { METRICS_TOKEN } else { SIGNER_TOKEN };
        assert_eq!(call().bearer(wrong).send(&kit).await.status, StatusCode::FORBIDDEN, "{method} {path} with another service's token");
        // The owner's session does not make them the signer or the scraper.
        if role != "admin" {
            assert_eq!(call().session(&owner).send(&kit).await.status, StatusCode::FORBIDDEN, "{method} {path} as the owner");
        }
        // The one the policy names gets past the policy (whatever the handler then says).
        let allowed = match role {
            "admin" => call().session(&owner),
            "signer" => call().bearer(SIGNER_TOKEN),
            _ => call().bearer(METRICS_TOKEN),
        };
        let r = allowed.send(&kit).await;
        assert!(!matches!(r.status, StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN), "{method} {path} as {role}: {}", r.status);
    }
    // Each refusal above is in the audit trail.
    let (entries, _, denied) = kit.audit.snapshot(1000);
    assert!(denied >= 3 * ROUTES.len() as u64);
    assert!(entries.iter().any(|e| !e.allowed && e.who == "service:signer" && e.resource == "metrics"));
}

#[tokio::test]
async fn with_an_empty_policy_nothing_in_the_console_is_reachable() {
    let idp = FakeIdp::start().await;
    let pki = FakePki::new();
    let kit = Kit::build("", |c| pki.configure(c), Some(idp.oidc()), None);
    let owner = kit.session(OWNER, &[]);
    for (method, path, _) in ROUTES {
        for call in [
            Call::method(method, path).json(json!({})).session(&owner),
            Call::method(method, path).json(json!({})).bearer(SIGNER_TOKEN),
            Call::method(method, path).json(json!({})).bearer(METRICS_TOKEN),
        ] {
            assert_eq!(call.send(&kit).await.status, StatusCode::FORBIDDEN, "{method} {path}");
        }
    }
    let token = idp.token("owner", OWNER, |_| {});
    let r = enroll(&kit, &token, enroll_body("tool-laptop")).await;
    assert_eq!((r.status, r.error().as_str()), (StatusCode::FORBIDDEN, "this account may not enrol boards"));
    assert_eq!(pki.runs(), 0);
}

#[tokio::test]
async fn a_token_that_is_not_configured_is_nobodys() {
    let kit = Kit::build(
        POLICY,
        |c| {
            c.console.signer_token = None;
            c.console.metrics_token = None;
        },
        None,
        None,
    );
    assert_eq!(Call::get("/api/signer/pending").bearer("").send(&kit).await.status, StatusCode::UNAUTHORIZED);
    assert_eq!(Call::get("/api/signer/pending").bearer(SIGNER_TOKEN).send(&kit).await.status, StatusCode::UNAUTHORIZED);
    assert_eq!(Call::get("/metrics").bearer(METRICS_TOKEN).send(&kit).await.status, StatusCode::UNAUTHORIZED);
}

// --- what never reaches a log --------------------------------------------------

#[derive(Clone, Default)]
struct Captured(std::sync::Arc<std::sync::Mutex<Vec<u8>>>);

impl std::io::Write for Captured {
    fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(b);
        Ok(b.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

#[tokio::test]
async fn no_token_pin_or_secret_appears_in_the_server_log_or_the_journal() {
    std::env::set_var("MW_PKI_PIN", "pin-3344-for-the-ca-tool");
    // The whole test binary's log from here on: other tests' lines land in
    // it too, and none of them may hold a secret either.
    static LOG: std::sync::OnceLock<Captured> = std::sync::OnceLock::new();
    let out = LOG.get_or_init(|| {
        let out = Captured::default();
        let writer = out.clone();
        let subscriber =
            tracing_subscriber::fmt().with_max_level(tracing::Level::TRACE).with_ansi(false).with_writer(move || writer.clone()).finish();
        tracing::subscriber::set_global_default(subscriber).expect("no other test installs a subscriber");
        out
    });

    let (kit, idp, _pki) = console(|_| {}).await;
    let owner = kit.session(OWNER, &[]);
    let good = idp.token("owner", OWNER, |_| {});
    let refused = idp.token("other", "someone@example.com", |_| {});
    enroll(&kit, &good, enroll_body("tool-laptop")).await;
    enroll(&kit, &good, enroll_body("tool-refused")).await;
    enroll(&kit, &refused, enroll_body("tool-laptop")).await;
    enroll(&kit, "made-up-token-1122", enroll_body("tool-laptop")).await;
    *idp.fail.lock().unwrap() = true;
    enroll(&kit, &good, enroll_body("tool-laptop")).await;
    Call::get("/api/signer/pending").bearer("wrong-signer-token-7788").send(&kit).await;
    Call::get("/api/signer/pending").bearer(SIGNER_TOKEN).send(&kit).await;
    Call::get("/metrics").bearer(METRICS_TOKEN).send(&kit).await;
    Call::get("/auth/callback?error=invalid_scope&error_description=secret-description-9900&state=state-value-2211").send(&kit).await;
    Call::get("/auth/callback?code=code-value-4455&state=state-value-2211")
        .header("cookie", "equus_login=binding-value-6677")
        .send(&kit)
        .await;
    Call::post("/logout").session(&owner).send(&kit).await;

    let log = String::from_utf8(out.0.lock().unwrap().clone()).unwrap();
    assert!(log.contains("enroll refused from") && log.contains("the CA tool failed"), "the log was captured:\n{log}");
    let journal = kit.audit_log();
    // Failures name a secret by its place in this list, never by its value.
    for (place, secret) in [
        good.as_str(),
        refused.as_str(),
        "made-up-token-1122",
        "wrong-signer-token-7788",
        SIGNER_TOKEN,
        METRICS_TOKEN,
        "client-secret-77aa",
        "pin-3344-for-the-ca-tool",
        "secret-description-9900",
        "state-value-2211",
        "code-value-4455",
        "binding-value-6677",
        owner.as_str(),
        "secret detail",
    ]
    .into_iter()
    .enumerate()
    {
        assert!(!log.contains(secret), "secret {place} of the list is in the server log");
        assert!(!journal.contains(secret), "secret {place} of the list is in the journal");
    }
    let _ = ORIGIN;
}
