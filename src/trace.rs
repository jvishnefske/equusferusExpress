//! Traceability: every requirement in design.md names a test, and the test
//! exists. A requirement row is `| XX-NN | text | test |`, where the test
//! is a Rust test function in backticks, or `e2e:` and the text of a check
//! in tests/e2e/client.py.

const DESIGN: &str = include_str!("../design.md");
const E2E: &str = include_str!("../tests/e2e/client.py");

/// (id, test) of each requirement row.
fn requirements() -> Vec<(String, String)> {
    DESIGN
        .lines()
        .filter_map(|l| {
            let cells: Vec<&str> = l.trim().trim_matches('|').split('|').map(str::trim).collect();
            let id = cells.first()?;
            let shaped = id.len() == 5
                && id.as_bytes()[2] == b'-'
                && id[..2].bytes().all(|b| b.is_ascii_uppercase())
                && id[3..].bytes().all(|b| b.is_ascii_digit());
            (shaped && cells.len() == 3).then(|| (id.to_string(), cells[2].to_string()))
        })
        .collect()
}

fn sources() -> String {
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut all = String::new();
    for e in std::fs::read_dir(dir).unwrap() {
        let p = e.unwrap().path();
        if p.extension().is_some_and(|x| x == "rs") {
            all.push_str(&std::fs::read_to_string(p).unwrap());
        }
    }
    all
}

#[test]
fn every_requirement_names_a_test_that_exists() {
    let src = sources();
    let reqs = requirements();
    assert!(reqs.len() >= 60, "design.md has its requirement tables ({} rows found)", reqs.len());
    let mut ids = std::collections::BTreeSet::new();
    for (id, test) in &reqs {
        assert!(ids.insert(id.clone()), "{id} is numbered twice");
        if let Some(check) = test.strip_prefix("e2e:") {
            let check = check.trim().trim_matches('`');
            assert!(!check.is_empty() && E2E.contains(&format!("\"{check}\"")), "{id}: no end-to-end check {check:?}");
        } else {
            let name = test.trim_matches('`');
            let named = !name.is_empty() && name.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_');
            assert!(named, "{id}: {test:?} is not a test name");
            assert!(src.contains(&format!("fn {name}()")), "{id}: no test named {name}");
        }
    }
}
