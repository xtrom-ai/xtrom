//! Parity: allowance matching reproduces every vector in `xtrom-engine/allowance_golden.json`.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use engine_bundle::allowances::{match_allowance, Allowance, Hold};
use serde::Deserialize;
use std::collections::BTreeSet;

#[derive(Deserialize)]
struct Vector {
    note: String,
    hold: Hold,
    allowances: Vec<Allowance>,
    #[serde(default)]
    spent: Vec<String>,
    want: Option<String>,
}

#[derive(Deserialize)]
struct Golden {
    now: f64,
    vectors: Vec<Vector>,
}

#[test]
fn allowance_golden_vectors() {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../../xtrom-engine/allowance_golden.json"
    );
    let g: Golden =
        serde_json::from_slice(&std::fs::read(path).expect("golden file")).expect("golden parse");
    assert!(!g.vectors.is_empty(), "parsed 0 vectors");
    for v in &g.vectors {
        let spent: BTreeSet<String> = v.spent.iter().cloned().collect();
        let got = match_allowance(&v.allowances, &v.hold, g.now, &spent).map(|a| a.id.clone());
        assert_eq!(got, v.want, "{}", v.note);
    }
}
