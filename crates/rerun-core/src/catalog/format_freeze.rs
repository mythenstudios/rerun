//! The signed index, frozen (R5, ADR 0034; ADR 0024 "Format history" and the amendment
//! "Forward compatibility").
//!
//! Two files are frozen here: the bundle `tests/fixtures/index/format-1.json` with its signature
//! `format-1.json.sig` (index format 1 holding entry format 1, Topos and packages), and the
//! pointer `tests/fixtures/index/frozen-1/current.json` that `store::import` writes next to the
//! stored copies.
//!
//! The bundle is built from the invented sources in `tests/fixtures/index/frozen-1/src/` and
//! signed with the published test key only (`rerun-workbench index build` and
//! `index sign-test`, see `tests/fixtures/index/frozen-1/README.md`); no release key is involved
//! or needed. It must hold every field of entry format 1 a released entry may have: the test
//! below reads the property names of the two schemas and asks for each one (`anti_cheat` is
//! draft-only until its review, ADR 0024, so no signed index may hold it).
//!
//! Not repeated here: that a newer entry format, an unknown field, an unreadable entry or a
//! broken head is set aside or refused cleanly is FX1 to FX9 (`catalog/tests/fx.rs`); that the
//! frozen bundle loads with nothing set aside is FX10 (same file); the strict schema of both
//! entry kinds is `tests/schema.rs`.

use std::collections::BTreeSet;
use std::path::Path;

use serde_json::Value;
use sha2::{Digest, Sha256};

use super::key::test_key;
use super::store::{self, Imported, StoreError};
use super::{Catalog, verify};
use crate::freeze::{self, changed};
use crate::policy::root::{AppDir, Create, INDEX_FOLDER};
use crate::sys::fake::FakeSystem;
use crate::sys::fs::Fs;

const LAD: &str = r"C:\Users\Player\AppData\Local";

/// Schema properties a signed index cannot hold yet (draft-only until reviewed, ADR 0024).
const NOT_IN_A_RELEASE: &[&str] = &["anti_cheat", "dead"];

fn repo() -> std::path::PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../")
}

#[expect(
    clippy::disallowed_methods,
    reason = "test: reads a repository fixture"
)]
fn read(rel: &str) -> Vec<u8> {
    let p = repo().join(rel);
    std::fs::read(&p)
        .unwrap_or_else(|e| panic!("{}", changed(format!("{} is missing ({e})", p.display()))))
}

fn bundle() -> (Vec<u8>, Vec<u8>) {
    (
        read("tests/fixtures/index/format-1.json"),
        read("tests/fixtures/index/format-1.json.sig"),
    )
}

fn load() -> Catalog {
    let (b, s) = bundle();
    let v = verify(&b, &s, &[test_key::public()]).unwrap_or_else(|e| {
        panic!(
            "{}",
            changed(format!("the frozen bundle no longer verifies: {e}"))
        )
    });
    Catalog::from_verified(&v).unwrap_or_else(|e| {
        panic!(
            "{}",
            changed(format!("the frozen bundle no longer loads: {e}"))
        )
    })
}

#[test]
fn the_frozen_bundle_loads_with_nothing_set_aside_and_is_in_the_workbench_form() {
    let c = load();
    assert!(
        c.aside().is_empty(),
        "{}",
        changed(format!("entries set aside: {:?}", c.aside()))
    );
    assert_eq!(
        (c.topos().len(), c.packages().len()),
        (3, 4),
        "{}",
        changed("the frozen bundle holds another number of entries")
    );
    // The bytes are what `rerun-workbench index build` writes: pretty JSON of the typed index.
    let mut again = serde_json::to_vec_pretty(c.index()).unwrap();
    again.push(b'\n');
    assert!(
        again == bundle().0,
        "{}",
        changed("the bundle does not read back as its own bytes")
    );
}

fn properties(node: &Value, out: &mut BTreeSet<String>) {
    match node {
        Value::Object(m) => {
            for (k, v) in m {
                if k == "properties"
                    && let Value::Object(props) = v
                {
                    out.extend(props.keys().cloned());
                }
                properties(v, out);
            }
        }
        Value::Array(a) => a.iter().for_each(|x| properties(x, out)),
        _ => {}
    }
}

/// Every string an `enum` or `const` of a schema names.
fn enum_values(node: &Value, out: &mut BTreeSet<String>) {
    match node {
        Value::Object(m) => {
            for (k, v) in m {
                match (k.as_str(), v) {
                    ("enum", Value::Array(a)) => {
                        out.extend(a.iter().filter_map(|x| x.as_str().map(str::to_owned)));
                    }
                    ("const", Value::String(s)) => {
                        out.insert(s.clone());
                    }
                    _ => {}
                }
                enum_values(v, out);
            }
        }
        Value::Array(a) => a.iter().for_each(|x| enum_values(x, out)),
        _ => {}
    }
}

/// Enum values of the schemas a signed index cannot hold: a draft, the placeholder, the
/// anti-cheat systems (draft-only until reviewed, ADR 0024) and the reserved words that are
/// not values of any entry (`unknown` is never a GPU architecture, `unchanged` is the absence
/// of an option value), and `game`, the default of `ini_set.root`, which the canonical bundle
/// leaves out (the source file `invented-arena.yaml` names it, the bundle cannot).
const NOT_IN_A_RELEASE_VALUES: &[&str] = &[
    "draft",
    "TODO",
    "unknown",
    "unchanged",
    "game",
    "easy-anti-cheat",
    "battleye",
    "punkbuster",
    "gameguard",
    "xigncode",
    "ea-anticheat",
];

#[test]
fn the_frozen_bundle_holds_every_field_and_value_of_entry_format_1() {
    let v: Value = serde_json::from_slice(&bundle().0).unwrap();
    let mut have = BTreeSet::new();
    freeze::words(&v, &mut have);
    let mut missing = Vec::new();
    for schema in ["schema/topo.schema.json", "schema/package.schema.json"] {
        let s: Value = serde_json::from_slice(&read(schema)).unwrap();
        let mut want = BTreeSet::new();
        properties(&s, &mut want);
        for p in want
            .iter()
            .filter(|p| !NOT_IN_A_RELEASE.contains(&p.as_str()))
        {
            if !have.contains(p) {
                missing.push(format!("{schema}: property `{p}`"));
            }
        }
        // Every value of every closed enum and constant, collected from the schema itself.
        let mut values = BTreeSet::new();
        enum_values(&s, &mut values);
        for w in values
            .iter()
            .filter(|w| !NOT_IN_A_RELEASE_VALUES.contains(&w.as_str()))
        {
            if !have.contains(&format!("={w}")) {
                missing.push(format!("{schema}: value `{w}`"));
            }
        }
    }
    assert!(
        missing.is_empty(),
        "{}",
        changed(format!(
            "the frozen bundle holds no entry with {missing:?}; a field or value added to format 1              before the first release means refreshed sources and a rebuilt bundle (README of              tests/fixtures/index/frozen-1)"
        ))
    );
}

// ---------- the pointer ----------

fn fixture_path(file: &str) -> String {
    format!(r"{LAD}\Rerun\{INDEX_FOLDER}\{file}")
}

fn bundle_hash() -> String {
    use std::fmt::Write;
    Sha256::digest(bundle().0)
        .iter()
        .fold(String::new(), |mut s, b| {
            let _ = write!(s, "{b:02x}");
            s
        })
}

#[test]
fn the_pointer_and_the_stored_names_keep_their_form() {
    // What `import` writes: the bytes of `current.json`, `<sha256>.json` and `<sha256>.sig`.
    let (b, s) = bundle();
    let sys = FakeSystem::builder().dir(LAD).build().unwrap();
    let app = AppDir::open(&sys, Create::IfMissing).unwrap().unwrap();
    let r = store::import(&app, &b, &s, &[test_key::public()]).unwrap();
    assert!(matches!(r, Imported::New { previous: None, .. }));
    let h = bundle_hash();
    #[expect(clippy::disallowed_methods, reason = "test: reads back from the fake")]
    let dir = sys
        .fake_fs()
        .open_dir(Path::new(&fixture_path("")))
        .unwrap();
    let get = |name: &str| {
        dir.read(&crate::path::RelPath::parse(name).unwrap())
            .unwrap()
    };
    let want = read("tests/fixtures/index/frozen-1/current.json");
    assert!(
        get("current.json") == want,
        "{}",
        changed("current.json is written differently")
    );
    assert!(
        get(&format!("{h}.json")) == b,
        "{}",
        changed("the stored index is not named <sha256>.json")
    );
    assert!(
        get(&format!("{h}.sig")) == s,
        "{}",
        changed("the stored signature is not named <sha256>.sig")
    );
    assert_eq!(
        String::from_utf8(want).unwrap(),
        format!(r#"{{"format":1,"seq":1,"sha256":"{h}"}}"#),
        "{}",
        changed("the pointer's form")
    );
}

#[test]
fn a_stored_pointer_of_format_1_reads_and_another_is_a_clean_damage() {
    let (b, s) = bundle();
    let h = bundle_hash();
    let put = |sys: &FakeSystem, file: &str, bytes: &[u8]| {
        sys.fake_fs()
            .put_file(Path::new(&fixture_path(file)), bytes)
            .unwrap();
    };
    let world = |pointer: &[u8]| {
        let sys = FakeSystem::builder().dir(LAD).build().unwrap();
        put(&sys, &format!("{h}.json"), &b);
        put(&sys, &format!("{h}.sig"), &s);
        put(&sys, "current.json", pointer);
        sys
    };
    let cur = |sys: &FakeSystem| {
        let app = AppDir::open(sys, Create::Never).unwrap().unwrap();
        store::current(&app, &[test_key::public()])
    };
    let sys = world(&read("tests/fixtures/index/frozen-1/current.json"));
    assert_eq!(
        cur(&sys).unwrap().unwrap().seq(),
        1,
        "{}",
        changed("a stored pointer no longer reads")
    );
    for bad in [
        format!(r#"{{"format":2,"seq":1,"sha256":"{h}"}}"#),
        format!(r#"{{"format":1,"seq":1,"sha256":"{h}","extra":1}}"#),
        r#"{"format":1,"seq":1}"#.to_owned(),
        String::from("[]"),
    ] {
        let sys = world(bad.as_bytes());
        assert!(
            matches!(cur(&sys), Err(StoreError::Damaged(_))),
            "{}",
            changed(format!(
                "{bad}: an unknown pointer is a clean damage, never read"
            ))
        );
    }
}
