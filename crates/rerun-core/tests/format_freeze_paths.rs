//! The path parsers behind every recorded head (R5, ADR 0034, ADR 0019 "Format freeze").
//!
//! `RelPath::parse` and `RootPath::new` are one parser for every op kind of a plan or journal
//! head, the executable names of `CompatLayers` and `GpuPreference` slots included. They are not
//! frozen per format (ADR 0019, lead decision after review S1), so the corpus in
//! `tests/fixtures/paths/frozen-1/paths.json` pins both directions: an accepted case that is
//! refused later is a tightening, a refused case that is accepted later is a loosening, and
//! both are a format change. The same corpus is run through the plan decoder with the recorded
//! rules in `plan/format_freeze.rs`.

#![allow(
    clippy::unwrap_used,
    clippy::disallowed_methods,
    reason = "test code: a failure should abort the test; reads a repository fixture"
)]

use rerun_core::path::{RelPath, RootPath};
use serde_json::Value;

fn changed(what: &str) -> String {
    format!(
        "format change: {what}. A frozen format-1 fixture no longer reads; add a new format \
         version instead of changing format 1 (docs/adr/0034-format-freeze.md). Before the \
         first release (A6) a path rule may be changed on purpose only together with the \
         corpus (tests/fixtures/paths/frozen-1/paths.json) and a note in that ADR."
    )
}

fn corpus() -> Value {
    let p = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../tests/fixtures/paths/frozen-1/paths.json");
    serde_json::from_slice(&std::fs::read(p).unwrap()).unwrap()
}

fn strings(v: &Value, key: &str) -> Vec<String> {
    v[key]
        .as_array()
        .unwrap_or_else(|| panic!("{}", changed(&format!("{key} is missing"))))
        .iter()
        .map(|s| s.as_str().unwrap().to_owned())
        .collect()
}

#[test]
fn rel_paths_of_a_recorded_head_keep_their_verdict() {
    let c = corpus();
    for s in strings(&c, "rel_accepted") {
        let p = RelPath::parse(&s)
            .unwrap_or_else(|e| panic!("{}", changed(&format!("{s:?} was accepted, now: {e}"))));
        assert_eq!(p.as_str(), s.replace('/', "\\"), "{s:?} keeps its spelling");
    }
    for s in strings(&c, "rel_refused") {
        assert!(
            RelPath::parse(&s).is_err(),
            "{}",
            changed(&format!("{s:?} was refused, now it is accepted"))
        );
    }
    for g in c["rel_generated"].as_array().unwrap() {
        let s = g["unit"]
            .as_str()
            .unwrap()
            .repeat(usize::try_from(g["count"].as_u64().unwrap()).unwrap());
        let want = g["accepted"].as_bool().unwrap();
        assert_eq!(
            RelPath::parse(&s).is_ok(),
            want,
            "{}",
            changed(&format!(
                "a path of {} x {:?} was {}",
                g["count"],
                g["unit"],
                if want { "accepted" } else { "refused" }
            ))
        );
    }
}

#[test]
fn root_paths_of_a_recorded_head_keep_their_verdict() {
    let c = corpus();
    for a in c["root_accepted"].as_array().unwrap() {
        let (input, want) = (
            a["input"].as_str().unwrap(),
            a["normalized"].as_str().unwrap(),
        );
        let p = RootPath::new(input).unwrap_or_else(|e| {
            panic!("{}", changed(&format!("{input:?} was accepted, now: {e}")))
        });
        assert_eq!(
            p.path().to_str().unwrap(),
            want,
            "{}",
            changed(&format!("{input:?} is normalised differently"))
        );
    }
    for s in strings(&c, "root_refused") {
        assert!(
            RootPath::new(&s).is_err(),
            "{}",
            changed(&format!("{s:?} was refused, now it is accepted"))
        );
    }
    // The length limit counts the part below the drive, like the relative parser.
    let ok = format!(r"D:\{}", "a".repeat(RelPath::MAX_LEN));
    let long = format!(r"D:\{}", "a".repeat(RelPath::MAX_LEN + 1));
    assert!(
        RootPath::new(&ok).is_ok(),
        "{}",
        changed("240 characters below the drive")
    );
    assert!(
        RootPath::new(&long).is_err(),
        "{}",
        changed("241 characters below the drive")
    );
}

#[test]
fn executable_names_of_slots_keep_their_verdict() {
    // A `CompatLayers` or `GpuPreference` slot holds its executable as a `RelPath`: the same
    // parser, the same verdicts.
    let c = corpus();
    for s in strings(&c, "exe_slot_accepted") {
        assert!(
            RelPath::parse(&s).is_ok(),
            "{}",
            changed(&format!(
                "the executable {s:?} was accepted, now it is refused"
            ))
        );
    }
    for s in strings(&c, "exe_slot_refused") {
        assert!(
            RelPath::parse(&s).is_err(),
            "{}",
            changed(&format!(
                "the executable {s:?} was refused, now it is accepted"
            ))
        );
    }
}
