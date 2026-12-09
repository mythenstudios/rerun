//! The names of the map's blocks (ADR 0010 amendment P5-CPUNAMES): the reviewed snapshot of every
//! CPU fixture with its sidecar and with the variants that must stay neutral or lose a level
//! (`tests/fixtures/cpu/names.golden`, like `select.golden`), the shapes built here that no fixture
//! has (Zen 2 with two CCDs, a Bergamo-like die with two L3s), the map with and without facts, and
//! properties on random topologies.
//!
//! A changed name fails `every_fixture_matches_the_golden_names` and writes the new snapshot to
//! `target/cpu-names.golden`; check it line by line, then copy it over the committed file.

#![expect(
    clippy::disallowed_methods,
    reason = "reads repository fixtures (tests/fixtures/cpu), writes only below target/"
)]

use std::collections::BTreeSet;
use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};

use rerun_proto::cpu::{CpuTopology, Llc, LogicalCpu};

use super::*;
use crate::flow;
use crate::sys::fake::facts_json;
use crate::sys::{CacheUnit, CpuFacts, CpuVendor, Virt};

fn dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tests/fixtures/cpu")
}

/// Every parsed fixture with its sidecar facts, sorted by name.
fn fixtures() -> Vec<(String, CpuTopology, CpuFacts)> {
    let mut out: Vec<(String, CpuTopology, CpuFacts)> = fs::read_dir(dir())
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|p| p.extension().is_some_and(|e| e == "json"))
        .filter(|p| !p.to_string_lossy().ends_with(".raw.json"))
        .map(|p| {
            let name = p.file_stem().unwrap().to_string_lossy().into_owned();
            let t: CpuTopology = serde_json::from_str(&fs::read_to_string(&p).unwrap()).unwrap();
            let side = dir().join("facts").join(format!("{name}.json"));
            let json = fs::read_to_string(&side)
                .unwrap_or_else(|e| panic!("{name}: every fixture has a sidecar: {e}"));
            let (f, _) = facts_json(&json).unwrap_or_else(|e| panic!("{name}: {e}"));
            (name, t, f)
        })
        .collect();
    out.sort_by(|a, b| a.0.cmp(&b.0));
    out
}

fn fixture(name: &str) -> (CpuTopology, CpuFacts) {
    let (_, t, f) = fixtures().into_iter().find(|(n, _, _)| n == name).unwrap();
    (t, f)
}

fn mib(bytes: u64) -> String {
    if bytes.is_multiple_of(1 << 20) {
        format!("{} MiB", bytes >> 20)
    } else {
        format!("{} KiB", bytes >> 10)
    }
}

fn name_text(n: BlockName) -> String {
    match n {
        BlockName::Ccx(n) => format!("CCX {n}"),
        BlockName::SharedL3 => "shared L3".to_owned(),
        BlockName::CacheGroup { level, n } => format!("L{level} group {n}"),
        BlockName::PowerSaving { level } => format!("power-saving cores (L{level}, no L3)"),
    }
}

fn ranges(v: &[u32]) -> String {
    let mut out: Vec<String> = Vec::new();
    let mut i = 0;
    while i < v.len() {
        let mut j = i;
        while j + 1 < v.len() && v[j + 1] == v[j] + 1 {
            j += 1;
        }
        out.push(if i == j {
            v[i].to_string()
        } else {
            format!("{}-{}", v[i], v[j])
        });
        i = j + 1;
    }
    out.join(",")
}

/// One line: the basis, then every block.
fn line(names: &CpuNames) -> String {
    let mut s = match names.basis {
        Basis::Amd => "amd".to_owned(),
        Basis::Intel => "intel".to_owned(),
        Basis::Neutral(NeutralWhy::Unreadable) => "neutral (unreadable)".to_owned(),
        Basis::Neutral(NeutralWhy::Virtual) => "neutral (virtual)".to_owned(),
        Basis::Neutral(NeutralWhy::NoRule) => "neutral (no rule)".to_owned(),
    };
    for (llc, b) in names.blocks.iter().enumerate() {
        write!(s, " | {llc}: {}", name_text(b.name)).unwrap();
        if let Some(d) = b.die {
            write!(s, " in CCD {d}").unwrap();
        }
        for m in &b.modules {
            write!(
                s,
                " [E-core module {}: cores {}, L2 {}]",
                m.n,
                ranges(&m.cores),
                mib(m.l2)
            )
            .unwrap();
        }
    }
    s
}

/// The variants every fixture is named under, besides its own facts.
fn variants(t: &CpuTopology, f: &CpuFacts) -> Vec<(&'static str, Option<CpuFacts>)> {
    let lps: Vec<(u16, u8)> = t.cpus.iter().map(|c| (c.group, c.index)).collect();
    // Dies that split the first L3: its last processor moves to a die of its own.
    let first_llc_last = t
        .cpus
        .iter()
        .rfind(|c| c.llc == 0)
        .map(|c| (c.group, c.index));
    let bad_dies: Vec<Vec<(u16, u8)>> = vec![
        lps.iter()
            .copied()
            .filter(|lp| Some(*lp) != first_llc_last)
            .collect(),
        first_llc_last.into_iter().collect(),
    ];
    // One L2 over the first processor of every last-level cache.
    let mut firsts: Vec<(u16, u8)> = Vec::new();
    let mut seen = BTreeSet::new();
    for c in &t.cpus {
        if seen.insert(c.llc) {
            firsts.push((c.group, c.index));
        }
    }
    let mut bad_l2 = f.l2.clone();
    bad_l2.push(CacheUnit {
        lps: firsts,
        size: 1 << 20,
    });
    vec![
        ("facts", Some(f.clone())),
        (
            "guest",
            Some(CpuFacts {
                virt: Virt::Guest,
                ..f.clone()
            }),
        ),
        ("unreadable", None),
        (
            "dies-null",
            Some(CpuFacts {
                dies: None,
                ..f.clone()
            }),
        ),
        (
            "dies-split-l3",
            Some(CpuFacts {
                dies: Some(bad_dies),
                ..f.clone()
            }),
        ),
        (
            "l2-across-llcs",
            Some(CpuFacts {
                l2: bad_l2,
                ..f.clone()
            }),
        ),
    ]
}

fn snapshot() -> String {
    let mut out = String::from(
        "# Names of the processor map's blocks per fixture and facts (crates/rerun-core/src/hw/cpu_names/tests.rs).\n\
         # fixture variant: basis | llc: name [in CCD d] [E-core modules]\n\
         # variants: facts = tests/fixtures/cpu/facts/<fixture>.json; guest; unreadable; dies-null;\n\
         # dies-split-l3 (the first L3's last processor in a die of its own); l2-across-llcs (an extra L2\n\
         # over the first processor of every last-level cache); vendor variants on two fixtures; two\n\
         # shapes built in the test (Zen 2 with two CCDs, Bergamo-like), whose dies hold two L3s.\n",
    );
    for (name, t, f) in fixtures() {
        for (v, facts) in variants(&t, &f) {
            writeln!(out, "{name} {v}: {}", line(&names(&t, facts.as_ref()))).unwrap();
        }
    }
    for name in ["ryzen9-5950x", "i9-14900k"] {
        let (t, f) = fixture(name);
        for (v, facts) in [
            (
                "root",
                CpuFacts {
                    virt: Virt::Root,
                    ..f.clone()
                },
            ),
            (
                "other-vendor",
                CpuFacts {
                    vendor: CpuVendor::Other,
                    ..f.clone()
                },
            ),
            (
                "amd-before-zen",
                CpuFacts {
                    vendor: CpuVendor::Amd,
                    family: Some(0x15),
                    ..f.clone()
                },
            ),
            (
                "amd-zen",
                CpuFacts {
                    vendor: CpuVendor::Amd,
                    family: Some(0x17),
                    ..f.clone()
                },
            ),
            (
                "intel",
                CpuFacts {
                    vendor: CpuVendor::Intel,
                    family: Some(6),
                    ..f.clone()
                },
            ),
            (
                "no-cpuid",
                CpuFacts {
                    vendor: CpuVendor::NoCpuid,
                    family: None,
                    ..f.clone()
                },
            ),
        ] {
            writeln!(out, "{name} {v}: {}", line(&names(&t, Some(&facts)))).unwrap();
        }
    }
    // Shapes no fixture has, built here (`amd_built`): their dies hold two L3s each.
    for (name, (t, f)) in [
        ("built-zen2-2ccd", amd_built(2, 2, 4, 2)),
        ("built-bergamo-like", amd_built(4, 2, 2, 1)),
    ] {
        for (v, facts) in variants(&t, &f) {
            writeln!(out, "{name} {v}: {}", line(&names(&t, facts.as_ref()))).unwrap();
        }
    }
    out
}

#[test]
fn every_fixture_matches_the_golden_names() {
    let actual = snapshot();
    let golden = fs::read_to_string(dir().join("names.golden")).unwrap_or_default();
    if actual != golden {
        let out = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../target/cpu-names.golden");
        fs::write(&out, &actual).unwrap();
        panic!(
            "the names changed; the new snapshot is in {}: check it, then copy it to \
             tests/fixtures/cpu/names.golden",
            out.display()
        );
    }
}

/// The expectations of the plan (§6, Q1 a), by hand and independent of the snapshot.
#[test]
fn the_documented_names() {
    let blocks = |name: &str| {
        let (t, f) = fixture(name);
        let n = names(&t, Some(&f));
        (n.basis, n.blocks)
    };
    // 5950X (measured, with VBS: the root partition): CCX 0, CCX 1, no CCD (one L3 per die).
    let (b, x) = blocks("ryzen9-5950x");
    assert_eq!(b, Basis::Amd);
    assert_eq!(
        x.iter().map(|b| (b.name, b.die)).collect::<Vec<_>>(),
        [(BlockName::Ccx(0), None), (BlockName::Ccx(1), None)]
    );
    // 3700X (one die, two CCX), HX 370 (one die), 7980X (eight dies of one L3): CCX only.
    for (name, n) in [
        ("ryzen7-3700x", 2),
        ("ryzen-ai-9-hx370", 2),
        ("threadripper-7980x", 8),
    ] {
        let (b, x) = blocks(name);
        assert_eq!(b, Basis::Amd, "{name}");
        assert_eq!(x.len(), n, "{name}");
        for (i, b) in (0u32..).zip(&x) {
            assert_eq!((b.name, b.die), (BlockName::Ccx(i), None), "{name}");
        }
    }
    // i9-14900K: the shared L3 with four E-core modules of four cores and 4 MiB.
    let (b, x) = blocks("i9-14900k");
    assert_eq!(b, Basis::Intel);
    assert_eq!(x[0].name, BlockName::SharedL3);
    assert_eq!(x[0].modules.len(), 4);
    assert_eq!(x[0].modules[0].cores, [8, 9, 10, 11]);
    assert!(x[0].modules.iter().all(|m| m.l2 == 4 << 20));
    // 155H: the shared L3 with two modules, then the power-saving cores (L2, no L3), no module.
    let (_, x) = blocks("core-ultra-7-155h");
    assert_eq!(x[0].name, BlockName::SharedL3);
    assert_eq!(x[0].modules.len(), 2);
    assert_eq!(x[1].name, BlockName::PowerSaving { level: 2 });
    assert!(x[1].modules.is_empty());
    // 258V: no E-cores on the ring, so no module; 388H: two modules (E and LP E in one class).
    let (_, x) = blocks("core-ultra-7-258v");
    assert_eq!(
        x.iter()
            .map(|b| (b.name, b.modules.len()))
            .collect::<Vec<_>>(),
        [
            (BlockName::SharedL3, 0),
            (BlockName::PowerSaving { level: 2 }, 0)
        ]
    );
    let (_, x) = blocks("core-ultra-x9-388h");
    assert_eq!(x[0].modules.len(), 2);
    assert_eq!(x[1].name, BlockName::PowerSaving { level: 2 });
    // Nova Lake: two L3s on top are neutral L3 groups, each with its modules, numbered over the PC.
    let (_, x) = blocks("nova-lake-2tile");
    assert_eq!(x[0].name, BlockName::CacheGroup { level: 3, n: 0 });
    assert_eq!(x[1].name, BlockName::CacheGroup { level: 3, n: 1 });
    assert_eq!(
        x[1].modules.iter().map(|m| m.n).collect::<Vec<_>>(),
        [4, 5, 6, 7]
    );
    assert_eq!(x[2].name, BlockName::PowerSaving { level: 2 });
    // i5-6600: the shared L3, no modules (not hybrid).
    let (_, x) = blocks("i5-6600");
    assert_eq!((x[0].name, x[0].modules.len()), (BlockName::SharedL3, 0));
    // Any fixture as a guest: neutral L<level> group n.
    for (name, t, f) in fixtures() {
        let guest = CpuFacts {
            virt: Virt::Guest,
            ..f
        };
        let n = names(&t, Some(&guest));
        assert_eq!(n.basis, Basis::Neutral(NeutralWhy::Virtual), "{name}");
        for (i, b) in (0u32..).zip(&n.blocks) {
            let level = t.llcs[usize::try_from(i).unwrap()].level;
            assert_eq!(b.name, BlockName::CacheGroup { level, n: i }, "{name}");
            assert!(b.die.is_none() && b.modules.is_empty(), "{name}");
        }
    }
}

/// A topology of `dies` dies, each of `l3` L3s of `cores` cores with `threads` threads, in group
/// 0, and its AMD facts (Windows' dies as given, an L2 per core).
fn amd_built(dies: usize, l3: usize, cores: usize, threads: usize) -> (CpuTopology, CpuFacts) {
    let mut cpus = Vec::new();
    let mut die_lps: Vec<Vec<(u16, u8)>> = vec![Vec::new(); dies];
    let mut l2 = Vec::new();
    let (mut index, mut core) = (0u8, 0u32);
    for (d, die) in die_lps.iter_mut().enumerate() {
        for x in 0..l3 {
            let llc = u32::try_from(d * l3 + x).unwrap();
            for _ in 0..cores {
                let mut lps = Vec::new();
                for _ in 0..threads {
                    cpus.push(LogicalCpu {
                        cpu_set_id: 0x100 + u32::from(index),
                        group: 0,
                        index,
                        core,
                        llc,
                        efficiency_class: 0,
                    });
                    die.push((0, index));
                    lps.push((0, index));
                    index += 1;
                }
                l2.push(CacheUnit {
                    lps,
                    size: 512 << 10,
                });
                core += 1;
            }
        }
    }
    let t = CpuTopology {
        cpus,
        llcs: vec![
            Llc {
                level: 3,
                size: 16 << 20
            };
            dies * l3
        ],
    };
    t.validate().unwrap();
    let f = CpuFacts {
        vendor: CpuVendor::Amd,
        family: Some(0x17),
        virt: Virt::BareMetal,
        dies: Some(die_lps),
        packages: vec![t.cpus.iter().map(|c| (c.group, c.index)).collect()],
        l2,
    };
    (t, f)
}

#[test]
fn a_die_with_two_l3s_shows_the_ccd_level() {
    // Zen 2 with two CCDs (a 3950X): CCD 0 {CCX 0, 1}, CCD 1 {CCX 2, 3}.
    let (t, f) = amd_built(2, 2, 4, 2);
    let n = names(&t, Some(&f));
    assert_eq!(
        n.blocks.iter().map(|b| (b.name, b.die)).collect::<Vec<_>>(),
        [
            (BlockName::Ccx(0), Some(0)),
            (BlockName::Ccx(1), Some(0)),
            (BlockName::Ccx(2), Some(1)),
            (BlockName::Ccx(3), Some(1)),
        ]
    );
    // Bergamo-like: four dies of two L3s each.
    let (t, f) = amd_built(4, 2, 2, 1);
    let dies: Vec<Option<u32>> = names(&t, Some(&f)).blocks.iter().map(|b| b.die).collect();
    assert_eq!(dies, [0, 0, 1, 1, 2, 2, 3, 3].map(Some).to_vec());
    // One L3 per die (Zen 3 to 5, Q1 a): CCX only.
    let (t, f) = amd_built(2, 1, 8, 2);
    assert!(names(&t, Some(&f)).blocks.iter().all(|b| b.die.is_none()));
    // One die with two L3s (a 3700X): no CCD level either (needs two dies).
    let (t, f) = amd_built(1, 2, 4, 2);
    assert!(names(&t, Some(&f)).blocks.iter().all(|b| b.die.is_none()));
    // Inconsistent dies: a processor in two dies, a die that comes back, an L3 split, a processor
    // in none; each only drops the CCD level, CCX stays.
    let (t, f) = amd_built(2, 2, 4, 2);
    let base = f.dies.clone().unwrap();
    let mut twice = base.clone();
    twice[1].push(base[0][0]);
    let back = vec![
        [&base[0][..8], &base[1][8..]].concat(),
        [&base[0][8..], &base[1][..8]].concat(),
    ];
    let mut split = base.clone();
    let moved = split[0].pop().unwrap();
    split[1].insert(0, moved);
    let mut missing = base.clone();
    missing[1].pop();
    for (what, dies) in [
        ("twice", twice),
        ("back", back),
        ("split", split),
        ("missing", missing),
    ] {
        let n = names(
            &t,
            Some(&CpuFacts {
                dies: Some(dies),
                ..f.clone()
            }),
        );
        assert!(n.blocks.iter().all(|b| b.die.is_none()), "{what}");
        assert_eq!(n.blocks[3].name, BlockName::Ccx(3), "{what}");
    }
    // Two sockets whose packages are Windows' dies: no CCD level, CCX stays.
    let n = names(
        &t,
        Some(&CpuFacts {
            packages: base.clone(),
            ..f.clone()
        }),
    );
    assert!(n.blocks.iter().all(|b| b.die.is_none()));
    assert_eq!(n.blocks[2].name, BlockName::Ccx(2));
    // More dies than processors can exist: no CCD level (the extra ones are empty).
    let mut many = base.clone();
    many.resize(rerun_proto::cpu::MAX_LOGICAL_CPUS + 1, Vec::new());
    let n = names(
        &t,
        Some(&CpuFacts {
            dies: Some(many),
            ..f.clone()
        }),
    );
    assert!(n.blocks.iter().all(|b| b.die.is_none()));
    // Processors outside the topology (a reserved CPU Set) are ignored.
    let mut extra = base;
    extra[1].push((0, 63));
    let n = names(
        &t,
        Some(&CpuFacts {
            dies: Some(extra),
            ..f
        }),
    );
    assert_eq!(n.blocks[3].die, Some(1));
}

#[test]
fn inconsistent_l2_facts_give_no_modules() {
    let (t, f) = fixture("i9-14900k");
    assert_eq!(names(&t, Some(&f)).blocks[0].modules.len(), 4);
    // A module that holds only one thread of a P-core, a processor in two L2s.
    let mut half = f.clone();
    half.l2[8].lps.push((0, 0));
    let mut twice = f.clone();
    twice.l2.push(f.l2[8].clone());
    // SMT siblings in different L2s.
    let mut siblings = f.clone();
    let lp = siblings.l2[0].lps.pop().unwrap();
    siblings.l2.push(CacheUnit {
        lps: vec![lp],
        size: 2 << 20,
    });
    for (what, facts) in [("half", half), ("twice", twice), ("siblings", siblings)] {
        let n = names(&t, Some(&facts));
        assert_eq!(n.blocks[0].name, BlockName::SharedL3, "{what}");
        assert!(n.blocks[0].modules.is_empty(), "{what}");
    }
    // No L2 facts: no modules, the shared L3 stays.
    let n = names(
        &t,
        Some(&CpuFacts {
            l2: Vec::new(),
            ..f
        }),
    );
    assert_eq!(
        (n.blocks[0].name, n.blocks[0].modules.len()),
        (BlockName::SharedL3, 0)
    );
}

/// The map with and without facts: the same layout, groups, blocks, cores, kinds and locks; only
/// the names, the die and the modules differ (ADR 0010 amendment P5-CPUNAMES: display only).
#[test]
fn the_map_with_names_is_the_map_without_them() {
    let mut cases: Vec<(String, CpuTopology, CpuFacts)> = fixtures();
    let (t, f) = amd_built(2, 2, 4, 2);
    cases.push(("zen2-2ccd".to_owned(), t, f));
    for (name, t, f) in cases {
        for bitness in [flow::Bitness::X86, flow::Bitness::X64] {
            let with = flow::cpu_map(&t, Some(&f), bitness).unwrap();
            let without = flow::cpu_map(&t, None, bitness).unwrap();
            assert_eq!(with.layout, without.layout, "{name}");
            assert_eq!(
                with.layout,
                rerun_proto::cpu::pick::layout(&t).unwrap(),
                "{name}"
            );
            assert_eq!(with.hybrid, without.hybrid, "{name}");
            assert_eq!(without.basis, Basis::Neutral(NeutralWhy::Unreadable));
            let strip = |m: &flow::CpuMapView| {
                m.groups
                    .iter()
                    .map(|g| {
                        let blocks: Vec<_> = g
                            .blocks
                            .iter()
                            .map(|b| (b.llc, b.level, b.size, b.largest, b.kind, b.cores.clone()))
                            .collect();
                        (g.group, blocks)
                    })
                    .collect::<Vec<_>>()
            };
            assert_eq!(strip(&with), strip(&without), "{name}");
            let n = names(&t, Some(&f));
            for b in with.groups.iter().flat_map(|g| &g.blocks) {
                let want = &n.blocks[usize::try_from(b.llc).unwrap()];
                assert_eq!(
                    (b.name, b.die, &b.modules),
                    (want.name, want.die, &want.modules),
                    "{name}"
                );
            }
            for b in without.groups.iter().flat_map(|g| &g.blocks) {
                assert_eq!(
                    (b.name, b.die, b.modules.len()),
                    (
                        BlockName::CacheGroup {
                            level: b.level,
                            n: b.llc
                        },
                        None,
                        0
                    ),
                    "{name}"
                );
            }
        }
    }
}

/// xorshift64*, so the loop is the same on every machine.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }

    fn below(&mut self, n: usize) -> usize {
        usize::try_from(self.next() % u64::try_from(n).unwrap()).unwrap()
    }
}

/// A random valid topology (1 or 2 groups, 1 to 3 last-level caches per group of level 2 or 3, 1
/// to 5 cores each, 1 or 2 threads, efficiency class 0 or 1) and random facts (AMD Zen or Intel;
/// dies by runs of caches, per processor at random, or none; L2 per core, per run of cores, or with
/// one across caches).
fn random(rng: &mut Rng) -> (CpuTopology, CpuFacts) {
    let mut cpus = Vec::new();
    let mut llcs = Vec::new();
    let (mut core, mut id) = (0u32, 0x100u32);
    let mut cores_lps: Vec<Vec<(u16, u8)>> = Vec::new();
    let mut llc_lps: Vec<Vec<(u16, u8)>> = Vec::new();
    for g in 0..=u16::try_from(rng.below(2)).unwrap() {
        let mut index = 0u8;
        for _ in 0..=rng.below(3) {
            let llc = u32::try_from(llcs.len()).unwrap();
            llcs.push(Llc {
                level: if rng.below(3) == 0 { 2 } else { 3 },
                size: (1 + u64::try_from(rng.below(4)).unwrap()) << 20,
            });
            let mut in_llc = Vec::new();
            for _ in 0..=rng.below(5) {
                let eff = u8::try_from(rng.below(2)).unwrap();
                let mut lps = Vec::new();
                for _ in 0..=rng.below(2) {
                    cpus.push(LogicalCpu {
                        cpu_set_id: id,
                        group: g,
                        index,
                        core,
                        llc,
                        efficiency_class: eff,
                    });
                    lps.push((g, index));
                    index += 1;
                    id += 1;
                }
                in_llc.extend(&lps);
                cores_lps.push(lps);
                core += 1;
            }
            llc_lps.push(in_llc);
        }
    }
    let t = CpuTopology { cpus, llcs };
    t.validate().unwrap();
    let all: Vec<(u16, u8)> = t.cpus.iter().map(|c| (c.group, c.index)).collect();
    let dies = match rng.below(3) {
        0 => None,
        1 => {
            let mut dies: Vec<Vec<(u16, u8)>> = vec![Vec::new()];
            for l in &llc_lps {
                if rng.below(2) == 0 && !dies.last().unwrap().is_empty() {
                    dies.push(Vec::new());
                }
                dies.last_mut().unwrap().extend(l);
            }
            Some(dies)
        }
        _ => {
            let mut dies: Vec<Vec<(u16, u8)>> = vec![Vec::new(); 1 + rng.below(3)];
            for lp in &all {
                let d = rng.below(dies.len());
                dies[d].push(*lp);
            }
            Some(dies)
        }
    };
    let mut l2: Vec<CacheUnit> = Vec::new();
    let mut run: Vec<(u16, u8)> = Vec::new();
    for c in &cores_lps {
        run.extend(c);
        if rng.below(3) != 0 {
            l2.push(CacheUnit {
                lps: std::mem::take(&mut run),
                size: 2 << 20,
            });
        }
    }
    if !run.is_empty() {
        l2.push(CacheUnit {
            lps: run,
            size: 2 << 20,
        });
    }
    if rng.below(4) == 0 {
        l2.push(CacheUnit {
            lps: vec![all[0], *all.last().unwrap()],
            size: 1 << 20,
        });
    }
    // Mostly one package; sometimes Windows' dies are the packages (several sockets).
    let packages = match (&dies, rng.below(4)) {
        (Some(d), 0) => d.clone(),
        _ => vec![all.clone()],
    };
    let intel = rng.below(2) == 0;
    let f = CpuFacts {
        vendor: if intel {
            CpuVendor::Intel
        } else {
            CpuVendor::Amd
        },
        family: Some(if intel { 6 } else { 0x19 }),
        virt: Virt::BareMetal,
        dies,
        packages,
        l2,
    };
    (t, f)
}

/// Properties: one name per last-level cache; numbers are `llc`; the same names with other CPU
/// Set IDs; a die only on a consistent die partition of AMD with a die of two L3s (naive
/// recomputation); modules only on Intel hybrid, inside a block on the group's top level, of cores
/// below the top class, each core in at most one module.
#[test]
fn random_topologies_keep_the_properties() {
    let mut rng = Rng(0xC0FF_EE12_3456_789B);
    let (mut with_die, mut with_modules) = (0, 0);
    for _ in 0..3_000 {
        let (t, f) = random(&mut rng);
        let n = names(&t, Some(&f));
        assert_eq!(n.blocks.len(), t.llcs.len());
        for (i, b) in (0u32..).zip(&n.blocks) {
            match b.name {
                BlockName::Ccx(x) | BlockName::CacheGroup { n: x, .. } => assert_eq!(x, i),
                BlockName::SharedL3 | BlockName::PowerSaving { .. } => {}
            }
        }
        let mut moved = t.clone();
        for c in &mut moved.cpus {
            c.cpu_set_id += 0x1000;
        }
        assert_eq!(names(&moved, Some(&f)), n);
        assert_eq!(
            names(&t, None).basis,
            Basis::Neutral(NeutralWhy::Unreadable)
        );
        // Naive R2.
        let naive_die = || -> Option<Vec<usize>> {
            if n.basis != Basis::Amd {
                return None;
            }
            let dies = f.dies.as_ref()?;
            let all: BTreeSet<(u16, u8)> = t.cpus.iter().map(|c| (c.group, c.index)).collect();
            let restricted = |d: &Vec<(u16, u8)>| -> Vec<(u16, u8)> {
                d.iter().copied().filter(|lp| all.contains(lp)).collect()
            };
            if dies.iter().any(|d| {
                let d = restricted(d);
                !d.is_empty() && f.packages.iter().any(|p| restricted(p) == d)
            }) {
                return None;
            }
            let mut die_of_llc: Vec<Option<usize>> = vec![None; t.llcs.len()];
            for c in &t.cpus {
                let holders: Vec<usize> = (0..dies.len())
                    .filter(|&d| dies[d].contains(&(c.group, c.index)))
                    .collect();
                let [d] = holders[..] else { return None };
                let slot = &mut die_of_llc[usize::try_from(c.llc).unwrap()];
                if slot.is_some_and(|x| x != d) {
                    return None;
                }
                *slot = Some(d);
            }
            let order: Vec<usize> = die_of_llc.into_iter().map(Option::unwrap).collect();
            let mut runs: Vec<usize> = order.clone();
            runs.dedup();
            let distinct: BTreeSet<usize> = runs.iter().copied().collect();
            if distinct.len() != runs.len() || distinct.len() < 2 {
                return None;
            }
            let two = distinct.iter().any(|d| {
                order
                    .iter()
                    .zip(&t.llcs)
                    .filter(|(x, l)| *x == d && l.level == 3)
                    .count()
                    >= 2
            });
            two.then_some(order)
        };
        match naive_die() {
            None => assert!(n.blocks.iter().all(|b| b.die.is_none())),
            Some(order) => {
                with_die += 1;
                // Dense in first appearance and the same partition.
                let got: Vec<u32> = n.blocks.iter().map(|b| b.die.unwrap()).collect();
                for i in 0..order.len() {
                    for j in 0..order.len() {
                        assert_eq!(order[i] == order[j], got[i] == got[j]);
                    }
                }
                assert_eq!(got[0], 0);
            }
        }
        let modules: Vec<&CoreModule> = n.blocks.iter().flat_map(|b| &b.modules).collect();
        if !modules.is_empty() {
            with_modules += 1;
            assert_eq!(n.basis, Basis::Intel);
            assert!(t.is_hybrid());
        }
        let mut in_module = BTreeSet::new();
        for (llc, b) in (0u32..).zip(&n.blocks) {
            for m in &b.modules {
                assert!(m.cores.len() >= 2);
                for core in &m.cores {
                    assert!(in_module.insert(*core));
                    let c = t.cpus.iter().find(|c| c.core == *core).unwrap();
                    assert_eq!(c.llc, llc);
                    let top = t
                        .cpus
                        .iter()
                        .filter(|x| x.group == c.group)
                        .map(|x| t.llcs[usize::try_from(x.llc).unwrap()].level)
                        .max()
                        .unwrap();
                    assert_eq!(t.llcs[usize::try_from(llc).unwrap()].level, top);
                    assert!(top >= 3);
                }
            }
        }
        assert_eq!(
            modules.iter().map(|m| m.n).collect::<Vec<_>>(),
            (0..u32::try_from(modules.len()).unwrap()).collect::<Vec<_>>()
        );
    }
    assert!(
        with_die > 0 && with_modules > 0,
        "{with_die} {with_modules}"
    );
}
