//! A simulated middleware node, for the end-to-end run: it answers
//! `sys/info` and `sys/manifest` on `@mw/node/<id>/...` as a node does,
//! with the hardware it is told to be. It runs no payload.
//!
//!   sim_node <zenoh endpoint> <id> <chip> <abi> <capacity> [board=NAME] [groups=a,b] [channels=N] [imu]

use middleware::loader::manifest::{BoardName, Groups, ImuSource, Limits, Manifest};
use middleware::loader::{Caps, DeviceInfo, PayloadStatus};
use middleware::transport::SenderId;

#[tokio::main]
async fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let [endpoint, id, chip, abi, capacity, rest @ ..] = args.as_slice() else {
        eprintln!("usage: sim_node <zenoh endpoint> <id> <chip> <abi> <capacity> [board=NAME] [groups=a,b] [channels=N] [imu]");
        std::process::exit(2);
    };
    let abi: u16 = abi.parse().expect("abi is a number");
    let capacity: u32 = capacity.parse().expect("capacity is a number");
    let mut node = [0u8; 8];
    for (i, b) in node.iter_mut().enumerate() {
        *b = u8::from_str_radix(&id[2 * i..2 * i + 2], 16).expect("id is 16 hex digits");
    }
    let node = SenderId(node);

    let mut manifest = Manifest::new(abi).with_node(node);
    let mut channels = 0;
    for a in rest {
        match a.split_once('=') {
            Some(("board", name)) => manifest = manifest.with_board(BoardName::new(name).expect("a board name")),
            Some(("groups", list)) => {
                let mut g = Groups::NONE;
                for name in list.split(',') {
                    g = g.with(Groups::NAMED.iter().find(|(_, n)| *n == name).unwrap_or_else(|| panic!("no group {name}")).0);
                }
                manifest = manifest.with_groups(g);
            }
            Some(("channels", n)) => channels = n.parse().expect("channels is a number"),
            None if a == "imu" => manifest = manifest.with_imu(ImuSource::ALL),
            _ => panic!("unknown argument {a}"),
        }
    }
    manifest = manifest.with_limits(Limits { routes: 4, subscriptions: 8, channels, max_message: 512 });
    let mut buf = [0u8; 384];
    let n = manifest.encode(&mut buf).expect("the manifest fits");
    let manifest = buf[..n].to_vec();
    let info =
        DeviceInfo { abi_version: abi, capacity, status: PayloadStatus::Empty, chip, firmware: "sim", node: Some(node), caps: Caps::NONE };
    let n = info.encode(&mut buf).expect("the info fits");
    let info = buf[..n].to_vec();

    let mut c = zenoh::Config::default();
    c.insert_json5("mode", "\"client\"").unwrap();
    c.insert_json5("scouting/multicast/enabled", "false").unwrap();
    c.insert_json5("connect/endpoints", &format!("[\"{endpoint}\"]")).unwrap();
    let session = zenoh::open(c).await.expect("the router is reachable");
    let mut tasks = Vec::new();
    for (key, bytes) in [("sys/info", info), ("sys/manifest", manifest)] {
        let key = format!("@mw/node/{id}/{key}");
        let q = session.declare_queryable(&key).await.expect("a queryable");
        tasks.push(tokio::spawn(async move {
            while let Ok(query) = q.recv_async().await {
                let _ = query.reply(key.clone(), bytes.clone()).await;
            }
        }));
    }
    println!("sim_node {id} ({chip}) up");
    for t in tasks {
        let _ = t.await;
    }
}
