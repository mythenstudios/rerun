//! The layout fingerprint on every topology fixture (`rerun_proto::cpu::pick`, ADR 0033).
//!
//! Procedure v1 is part of launch profile format 3 (ADR 0022 amendment P5-CPUMAP): a profile
//! with a hand pick stores the fingerprint, and the shim compares it with the one it computes at
//! every start. These values are pinned by hand (computed independently from the fixture JSON);
//! a changed value means the procedure changed, which needs a new profile format, never an
//! update of this table.

#![expect(
    clippy::disallowed_methods,
    reason = "reads repository fixtures (tests/fixtures/cpu), never game folders"
)]
#![allow(
    clippy::unwrap_used,
    reason = "test code: a failure should abort the test"
)]

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

use rerun_proto::cpu::CpuTopology;
use rerun_proto::cpu::pick::{CpuPick, Layout, PickError, layout, resolve};
use rerun_proto::cpu::rule::{Bitness, Mode};

fn dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tests/fixtures/cpu")
}

/// Every parsed fixture (`*.json` without `.raw.json`), sorted by name, without `.json`.
fn fixtures() -> Vec<(String, CpuTopology)> {
    let mut out: Vec<(String, CpuTopology)> = fs::read_dir(dir())
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|p| p.extension().is_some_and(|e| e == "json"))
        .filter(|p| !p.to_string_lossy().ends_with(".raw.json"))
        .map(|p| {
            let name = p.file_stem().unwrap().to_string_lossy().into_owned();
            let t: CpuTopology = serde_json::from_str(&fs::read_to_string(&p).unwrap())
                .unwrap_or_else(|e| panic!("{name}: {e}"));
            (name, t)
        })
        .collect();
    out.sort_by(|a, b| a.0.cmp(&b.0));
    out
}

/// Fixture -> layout, procedure v1. Never edit a value: a difference is a format change.
const PINNED: &[(&str, &str)] = &[
    ("core-ultra-7-155h", "44ae2b3446be1ca9"),
    ("core-ultra-7-258v", "842cf46f5c1b50dc"),
    ("core-ultra-9-285k", "4c5881e16c6a8e80"),
    ("core-ultra-x9-388h", "1b580dee175fd879"),
    ("i5-6600", "a4f1675832f603c2"),
    ("i9-14900k", "23063369a422e730"),
    ("nova-lake-2tile", "7757ff2f2add02bf"),
    ("ryzen-ai-9-hx370", "578271630d0007be"),
    ("ryzen7-3700x", "6241efeabbe7c371"),
    ("ryzen9-5950x", "991dd876c95e1653"),
    ("ryzen9-5950x-smt-off", "90fcd27295bfd36b"),
    ("ryzen9-7950x3d", "9ee3dbb62c1633b7"),
    ("ryzen9-9950x3d2", "6c284f0c36d88a2b"),
    ("threadripper-7980x", "a791c0b223986a09"),
    ("zen6-12c", "7680dcf85a22ee09"),
];

fn topology(name: &str) -> CpuTopology {
    fixtures()
        .into_iter()
        .find(|(n, _)| n == name)
        .unwrap_or_else(|| panic!("no fixture {name}"))
        .1
}

#[test]
fn every_fixture_has_its_pinned_layout() {
    let fixtures = fixtures();
    let names: Vec<&str> = fixtures.iter().map(|(n, _)| n.as_str()).collect();
    let pinned: Vec<&str> = PINNED.iter().map(|(n, _)| *n).collect();
    assert_eq!(names, pinned, "a new fixture needs its pinned layout here");
    for ((name, t), (_, hex)) in fixtures.iter().zip(PINNED) {
        assert_eq!(layout(t).unwrap().to_hex(), *hex, "{name}");
        assert_eq!(Layout::from_hex(hex), Some(layout(t).unwrap()), "{name}");
    }
}

#[test]
fn every_fixture_has_another_layout() {
    let all: BTreeSet<Layout> = fixtures().iter().map(|(_, t)| layout(t).unwrap()).collect();
    assert_eq!(all.len(), fixtures().len());
}

#[test]
fn a_pick_made_with_smt_on_does_not_apply_with_smt_off() {
    // ADR 0033: CPU 0 to 15 are CCD 0 with both threads; with SMT off they are 16 cores on both
    // CCDs. The indices exist on both, the layouts differ.
    let on = topology("ryzen9-5950x");
    let off = topology("ryzen9-5950x-smt-off");
    let pick = CpuPick {
        group: 0,
        mask: 0xFFFF,
        mode: Mode::Hard,
        layout: layout(&on).unwrap(),
    };
    let s = resolve(&on, &pick, Bitness::X64).unwrap();
    assert_eq!((s.threads, s.of), (16, 32));
    assert_eq!(
        resolve(&off, &pick, Bitness::X64),
        Err(PickError::LayoutChanged)
    );
    // Picked on the 5950X, started on a 7950X3D of the same shape: refused as well.
    assert_eq!(
        resolve(&topology("ryzen9-7950x3d"), &pick, Bitness::X64),
        Err(PickError::LayoutChanged)
    );
}

#[test]
fn a_pick_resolves_on_every_fixture_it_was_made_on() {
    // Every logical processor of each group, one group at a time, both bitnesses.
    for (name, t) in fixtures() {
        let groups: BTreeSet<u16> = t.cpus.iter().map(|c| c.group).collect();
        for group in groups {
            let mask = t
                .cpus
                .iter()
                .filter(|c| c.group == group)
                .fold(0u64, |m, c| m | 1 << c.index);
            let pick = CpuPick {
                group,
                mask,
                mode: Mode::Soft,
                layout: layout(&t).unwrap(),
            };
            let s = resolve(&t, &pick, Bitness::X64).unwrap();
            assert_eq!((s.group, s.mask), (group, mask), "{name}");
            let ids: Vec<u32> = t
                .cpus
                .iter()
                .filter(|c| c.group == group)
                .map(|c| c.cpu_set_id)
                .collect();
            assert_eq!(s.cpu_set_ids, ids, "{name}");
            let x86 = resolve(&t, &pick, Bitness::X86);
            if mask >> 32 == 0 {
                assert_eq!(x86.unwrap(), s, "{name}");
            } else {
                assert_eq!(x86, Err(PickError::Bitness), "{name}");
            }
        }
    }
}
