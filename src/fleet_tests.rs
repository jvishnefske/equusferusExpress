//! The fleet API through the router and the policy, and a scan over a real
//! Zenoh session against nodes that answer as middleware nodes do.

use crate::fleet::testing::{info, manifest, node};
use crate::fleet::{scan, scan_now};
use crate::testkit::{Call, Kit, METRICS_TOKEN, SIGNER_TOKEN};
use axum::http::StatusCode;
use middleware::loader::PayloadStatus;
use serde_json::json;

const POLICY: &str = r#"
[[grant]]
who = ["email:owner@example.com"]
roles = ["admin", "fleet"]

[[grant]]
who = ["email:viewer@example.com"]
roles = ["fleet"]

[[grant]]
who = ["service:metrics"]
roles = ["metrics"]

[[grant]]
who = ["service:signer"]
roles = ["signer"]

[[grant]]
who = ["device:sensor-*"]
roles = ["device"]
"#;

const A: &str = "00000000000000a1";
const B: &str = "00000000000000b2";

async fn kit() -> Kit {
    let oidc = crate::oidc::Oidc::for_tests(crate::testkit::oidc_config(), None);
    Kit::build(POLICY, |_| {}, Some(oidc), None)
}

fn seed(kit: &Kit) {
    let a = node(A, "linux-x86_64", 10, 258_048, Some(&manifest(10, &["timers", "serve", "channels"], None, false, 16)));
    let b = node(B, "rp2040", 7, 32_768, Some(&manifest(7, &["gpio", "timers"], Some("pico"), true, 0)));
    kit.fleet.observe(vec![a, b], 100);
}

#[tokio::test]
async fn the_listing_shows_each_node_with_its_specialization() {
    let kit = kit().await;
    seed(&kit);
    let viewer = kit.session("viewer@example.com", &[]);
    let r = Call::get("/api/nodes").session(&viewer).send(&kit).await;
    assert_eq!(r.status, StatusCode::OK);
    let j = r.json();
    assert_eq!(j["connected"], json!(false));
    let nodes = j["nodes"].as_array().unwrap();
    assert_eq!(nodes.len(), 2);
    assert_eq!(
        (nodes[0]["id"].as_str(), nodes[0]["chip"].as_str(), nodes[0]["online"].as_bool()),
        (Some(A), Some("linux-x86_64"), Some(true))
    );
    assert_eq!(nodes[0]["specialization"]["target"], json!("posix-node"));
    assert_eq!(nodes[0]["offers"]["groups"], json!(["timers", "serve", "channels"]));
    assert_eq!(nodes[1]["specialization"]["target"], json!("rp2040"));
    assert_eq!(nodes[1]["offers"]["board"], json!("pico"));
    assert!(nodes[1]["offers"]["sources"]["imu"].is_object());

    let r = Call::get(&format!("/api/nodes/{B}")).session(&viewer).send(&kit).await;
    assert_eq!((r.status, r.json()["abi"].as_u64()), (StatusCode::OK, Some(7)));
    let r = Call::get("/api/nodes/00000000000000ff").session(&viewer).send(&kit).await;
    assert_eq!((r.status, r.error().as_str()), (StatusCode::NOT_FOUND, "no node with that id"));

    let j = Call::get("/api/targets").session(&viewer).send(&kit).await.json();
    let names: Vec<&str> = j["targets"].as_array().unwrap().iter().map(|t| t["name"].as_str().unwrap()).collect();
    assert_eq!(names, ["posix-node", "rp2040"]);
}

#[tokio::test]
async fn every_fleet_route_goes_through_the_policy_and_default_deny_holds() {
    let kit = kit().await;
    seed(&kit);
    let viewer = kit.session("viewer@example.com", &[]);
    let stranger = kit.session("stranger@example.com", &[]);
    let reads = ["/api/nodes", &format!("/api/nodes/{A}"), "/api/targets"];
    for path in reads {
        assert_eq!(Call::get(path).send(&kit).await.status, StatusCode::UNAUTHORIZED, "{path} anonymous");
        assert_eq!(Call::get(path).session(&stranger).send(&kit).await.status, StatusCode::FORBIDDEN, "{path} stranger");
        assert_eq!(Call::get(path).device("sensor-1").send(&kit).await.status, StatusCode::FORBIDDEN, "{path} device");
        for token in [SIGNER_TOKEN, METRICS_TOKEN] {
            assert_eq!(Call::get(path).bearer(token).send(&kit).await.status, StatusCode::FORBIDDEN, "{path} service");
        }
        assert_eq!(Call::get(path).session(&viewer).send(&kit).await.status, StatusCode::OK, "{path} viewer");
    }
    // Changing anything needs the admin role: a viewer may look only.
    let labels = || Call::method("PUT", &format!("/api/nodes/{A}/labels")).json(json!({"labels": ["line-2"]}));
    assert_eq!(labels().send(&kit).await.status, StatusCode::UNAUTHORIZED);
    assert_eq!(labels().session(&viewer).send(&kit).await.status, StatusCode::FORBIDDEN);
    assert_eq!(Call::post("/api/nodes/scan").session(&viewer).send(&kit).await.status, StatusCode::FORBIDDEN);
    assert_eq!(Call::post("/api/nodes/scan").send(&kit).await.status, StatusCode::UNAUTHORIZED);
    let (_, _, denied) = kit.audit.snapshot(0);
    assert!(denied >= 18, "each refusal is in the audit trail ({denied})");

    // With an empty policy nobody reads the fleet.
    let empty = Kit::build("", |_| {}, Some(crate::oidc::Oidc::for_tests(crate::testkit::oidc_config(), None)), None);
    let owner = empty.session("owner@example.com", &[]);
    assert_eq!(Call::get("/api/nodes").session(&owner).send(&empty).await.status, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn the_owner_labels_a_node_from_the_page_only() {
    let kit = kit().await;
    seed(&kit);
    let owner = kit.session("owner@example.com", &[]);
    let path = format!("/api/nodes/{A}/labels");
    let r = Call::method("PUT", &path).session(&owner).json(json!({"labels": ["line-2", "bench", "line-2"]})).send(&kit).await;
    assert_eq!(r.status, StatusCode::OK);
    assert_eq!(r.json()["labels"], json!(["bench", "line-2"]));
    assert_eq!(kit.fleet.get(A).unwrap().labels, ["bench", "line-2"]);
    assert_eq!(kit.journal_actions(), ["node_labelled"]);

    // Another site's page has the cookie and not the Origin.
    let r = Call::method("PUT", &path).cookie_only(&owner).json(json!({"labels": []})).send(&kit).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    // A form cannot send JSON.
    let r = Call::method("PUT", &path).session(&owner).raw("text/plain", b"{\"labels\":[]}").send(&kit).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    for bad in [
        json!({"labels": "bench"}),
        json!({"labels": ["Bench"]}),
        json!({"labels": [3]}),
        json!({}),
        json!({"labels": (0..17).map(|i| format!("l{i}")).collect::<Vec<_>>()}),
    ] {
        let r = Call::method("PUT", &path).session(&owner).json(bad.clone()).send(&kit).await;
        assert_eq!(r.status, StatusCode::BAD_REQUEST, "{bad}");
    }
    let r = Call::method("PUT", &path).session(&owner).raw("application/json", b"[1]").send(&kit).await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
    let r = Call::method("PUT", "/api/nodes/00000000000000ff/labels").session(&owner).json(json!({"labels": []})).send(&kit).await;
    assert_eq!(r.status, StatusCode::NOT_FOUND);
    assert_eq!(kit.fleet.get(A).unwrap().labels, ["bench", "line-2"]);
}

#[tokio::test]
async fn a_scan_needs_the_zenoh_session() {
    let kit = kit().await;
    let owner = kit.session("owner@example.com", &[]);
    let r = Call::post("/api/nodes/scan").session(&owner).send(&kit).await;
    assert_eq!((r.status, r.error().as_str()), (StatusCode::SERVICE_UNAVAILABLE, "the scan failed: not connected to zenohd"));
    assert_eq!(scan_now(&kit).await.unwrap_err(), "not connected to zenohd");
}

#[tokio::test]
async fn the_metrics_count_nodes_online_and_offline() {
    let kit = kit().await;
    seed(&kit);
    kit.fleet.observe(vec![node(A, "linux-x86_64", 10, 258_048, None)], 200);
    let text = Call::get("/metrics").bearer(METRICS_TOKEN).send(&kit).await.text();
    assert!(text.contains("equus_fleet_nodes{state=\"online\"} 1\n"), "{text}");
    assert!(text.contains("equus_fleet_nodes{state=\"offline\"} 1\n"), "{text}");
    assert!(text.contains("equus_fleet_scans_total{outcome=\"ok\"} 2\n"), "{text}");
}

/// Two Zenoh sessions joined over a local TCP port, with no router and no
/// multicast: the first listens (the nodes), the second connects (the server).
async fn sessions() -> (zenoh::Session, zenoh::Session) {
    let port = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
    let config = |side: &str| {
        let mut c = zenoh::Config::default();
        c.insert_json5("mode", "\"peer\"").unwrap();
        c.insert_json5("scouting/multicast/enabled", "false").unwrap();
        c.insert_json5(side, &format!("[\"tcp/127.0.0.1:{port}\"]")).unwrap();
        c
    };
    let nodes = zenoh::open(config("listen/endpoints")).await.unwrap();
    let server = zenoh::open(config("connect/endpoints")).await.unwrap();
    (nodes, server)
}

/// Answers `key` with `bytes`, as a node's queryable does, until dropped.
async fn answer(session: &zenoh::Session, key: String, bytes: Vec<u8>) -> tokio::task::JoinHandle<()> {
    let q = session.declare_queryable(&key).await.unwrap();
    tokio::spawn(async move {
        while let Ok(query) = q.recv_async().await {
            let _ = query.reply(key.clone(), bytes.clone()).await;
        }
    })
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_scan_hears_every_node_and_reads_each_manifest() {
    let (nodes, server) = sessions().await;
    let mut tasks = vec![
        answer(&nodes, format!("@mw/node/{A}/sys/info"), info(A, "linux-x86_64", 10, 258_048, PayloadStatus::Running)).await,
        answer(&nodes, format!("@mw/node/{A}/sys/manifest"), manifest(10, &["timers", "serve", "channels"], None, false, 16)).await,
        // This one answers sys/info and has no manifest to give.
        answer(&nodes, format!("@mw/node/{B}/sys/info"), info(B, "rp2040", 7, 32_768, PayloadStatus::Empty)).await,
        // Not a node: its answer does not decode.
        answer(&nodes, "@mw/node/00000000000000c3/sys/info".to_string(), vec![1]).await,
    ];
    // The joined sessions learn each other's queryables shortly after the link is up.
    let mut heard = Vec::new();
    for _ in 0..50 {
        heard = scan(&server, 500).await.unwrap();
        if heard.len() == 2 {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    assert_eq!(heard.iter().map(|n| n.id.as_str()).collect::<Vec<_>>(), [A, B]);
    assert_eq!((heard[0].payload.as_str(), heard[0].last_seen, heard[0].online), ("running", 500, true));
    assert_eq!(heard[0].offers.as_ref().unwrap().groups, ["timers", "serve", "channels"]);
    assert_eq!((heard[1].chip.as_str(), heard[1].abi, heard[1].offers.is_none()), ("rp2040", 7, true));

    // Through the server: the scan fills the registry and the journal; a node that stops answering is lost.
    let kit = kit().await;
    kit.zenoh.set(server).ok().unwrap();
    let owner = kit.session("owner@example.com", &[]);
    let r = Call::post("/api/nodes/scan").session(&owner).send(&kit).await;
    assert_eq!(r.status, StatusCode::OK);
    assert_eq!(r.json()["connected"], json!(true));
    assert_eq!(r.json()["nodes"].as_array().unwrap().len(), 2);
    tasks.remove(2).abort();
    let mut online = (0, 0);
    for _ in 0..50 {
        scan_now(&kit).await.unwrap();
        online = kit.fleet.counts();
        if online == (1, 1) {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    assert_eq!(online, (1, 1));
    let actions = kit.journal_actions();
    assert_eq!(actions.iter().filter(|a| *a == "node_appeared").count(), 2, "{actions:?}");
    assert!(actions.contains(&"node_lost".to_string()), "{actions:?}");
    for t in tasks {
        t.abort();
    }
    let _ = nodes.close().await;
}
