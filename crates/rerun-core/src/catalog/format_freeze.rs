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
use crate::freeze::changed;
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
    assert_eq!((c.topos().len(), c.packages().len()), (3, 4));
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

fn keys(node: &Value, out: &mut BTreeSet<String>) {
    match node {
        Value::Object(m) => {
            for (k, v) in m {
                out.insert(k.clone());
                keys(v, out);
            }
        }
        Value::Array(a) => a.iter().for_each(|x| keys(x, out)),
        Value::String(s) => {
            out.insert(format!("={s}"));
        }
        _ => {}
    }
}

#[test]
fn the_frozen_bundle_holds_every_field_and_value_of_entry_format_1() {
    let v: Value = serde_json::from_slice(&bundle().0).unwrap();
    let mut have = BTreeSet::new();
    keys(&v, &mut have);
    for schema in ["schema/topo.schema.json", "schema/package.schema.json"] {
        let mut want = BTreeSet::new();
        properties(&serde_json::from_slice(&read(schema)).unwrap(), &mut want);
        for p in want
            .iter()
            .filter(|p| !NOT_IN_A_RELEASE.contains(&p.as_str()))
        {
            assert!(
                have.contains(p),
                "{}",
                changed(format!(
                    "the frozen bundle has no entry with `{p}` ({schema}); a field added to format 1 \
                     before the first release means a refreshed bundle (README of tests/fixtures/index/frozen-1)"
                ))
            );
        }
    }
    // Values of the closed enums a released entry may use.
    let mut missing: Vec<&str> = Vec::new();
    [
        "=active",
        "=needs-retest",
        "=retired",
        "=official",
        "=established",
        "=community",
        "=d3d9",
        "=d3d11",
        "=opengl",
        "=ddraw",
        "=x86",
        "=x64",
        "=arm64",
        "=vulkan",
        "=fix",
        "=enhancement",
        "=verified",
        "=reported",
        "=unverified",
        "=auto",
        "=inproc",
        "=watch",
        "=direct",
        "=hold",
        "=steam",
        "=upc",
        "=gog-galaxy",
        "=epic",
        "=out",
        "=high_performance",
        "=amd",
        "=rdna2",
        "=repo",
        "=pcgw",
        "=steam-guide",
        "=steam-thread",
        "=official",
        "=above_normal",
        "=high",
        "=performance",
        "=any",
        "=largest",
        "=hard",
        "=soft",
        "=thread",
        "=core",
        "=vcredist-x86",
        "=directx-jun2010",
        "=HIGHDPIAWARE",
        "=DISABLEDXMAXIMIZEDWINDOWEDMODE",
        "=enable",
    ]
    .iter()
    .filter(|w| !have.contains(**w))
    .for_each(|w| missing.push(*w));
    assert!(
        missing.is_empty(),
        "{}",
        changed(format!("no frozen entry uses {missing:?}"))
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
            "{bad}: an unknown pointer is a clean damage, never read"
        );
    }
}
