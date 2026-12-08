#![allow(
    clippy::unwrap_used,
    reason = "test code: a failure should abort the test"
)]

use std::collections::BTreeMap;

use super::*;
use crate::cpu::rule::{CpuRule, Prefer, select};
use crate::cpu::{Invariant, Llc, LogicalCpu};

const MIB: u64 = 1 << 20;

/// Builds valid topologies block by block: each block is one LLC in one group.
#[derive(Default)]
struct Builder {
    cpus: Vec<LogicalCpu>,
    llcs: Vec<Llc>,
    next_index: BTreeMap<u16, u8>,
    core: u32,
}

impl Builder {
    /// Adds an LLC in `group` with `cores` cores of `smt` threads each.
    fn llc(mut self, group: u16, level: u8, size: u64, class: u8, cores: u32, smt: u8) -> Self {
        let llc = u32::try_from(self.llcs.len()).unwrap();
        self.llcs.push(Llc { level, size });
        for _ in 0..cores {
            for _ in 0..smt {
                let index = self.next_index.entry(group).or_default();
                let id = 0x100 + u32::try_from(self.cpus.len()).unwrap();
                self.cpus.push(LogicalCpu {
                    cpu_set_id: id,
                    group,
                    index: *index,
                    core: self.core,
                    llc,
                    efficiency_class: class,
                });
                *index += 1;
            }
            self.core += 1;
        }
        self
    }

    fn build(self) -> CpuTopology {
        let t = CpuTopology {
            cpus: self.cpus,
            llcs: self.llcs,
        };
        t.validate().unwrap();
        t
    }
}

fn r5950x() -> CpuTopology {
    Builder::default()
        .llc(0, 3, 32 * MIB, 0, 8, 2)
        .llc(0, 3, 32 * MIB, 0, 8, 2)
        .build()
}

/// The 5950X with SMT off in the BIOS: indices 0..16 still exist, but mean 16 cores on both CCDs.
fn r5950x_smt_off() -> CpuTopology {
    Builder::default()
        .llc(0, 3, 32 * MIB, 0, 8, 1)
        .llc(0, 3, 32 * MIB, 0, 8, 1)
        .build()
}

fn r7950x3d() -> CpuTopology {
    Builder::default()
        .llc(0, 3, 96 * MIB, 0, 8, 2)
        .llc(0, 3, 32 * MIB, 0, 8, 2)
        .build()
}

/// Two groups of 64 (Threadripper 7980X shape).
fn threadripper() -> CpuTopology {
    let mut b = Builder::default();
    for group in [0, 0, 0, 0, 1, 1, 1, 1] {
        b = b.llc(group, 3, 32 * MIB, 0, 8, 2);
    }
    b.build()
}

/// Lunar Lake: 4 P-cores on an L3, 4 LP E-cores with their own L2.
fn lunar_lake() -> CpuTopology {
    Builder::default()
        .llc(0, 3, 12 * MIB, 1, 4, 1)
        .llc(0, 2, 4 * MIB, 0, 4, 1)
        .build()
}

/// One core, two threads, one 8 MiB L3.
fn tiny() -> CpuTopology {
    Builder::default().llc(0, 3, 8 * MIB, 0, 1, 2).build()
}

fn pick(t: &CpuTopology, group: u16, mask: u64, mode: Mode) -> CpuPick {
    CpuPick {
        group,
        mask,
        mode,
        layout: layout(t).unwrap(),
    }
}

// ---- the fingerprint ----

#[test]
fn fnv1a_64_matches_the_published_test_vectors() {
    // FNV test suite (Fowler, Noll, Vo): "", "a", "foobar".
    assert_eq!(fnv1a(b""), 0xcbf2_9ce4_8422_2325);
    assert_eq!(fnv1a(b"a"), 0xaf63_dc4c_8601_ec8c);
    assert_eq!(fnv1a(b"foobar"), 0x8594_4171_f739_67e8);
}

#[test]
fn the_v1_stream_is_pinned_byte_for_byte() {
    // Procedure v1 is part of profile format 3: these bytes never change.
    let mut want = b"rerun-layout\0".to_vec();
    want.push(1);
    want.extend_from_slice(&[2, 0, 0, 0]);
    // cpu 0: group 0, index 0, core 0, llc 0, class 0.
    want.extend_from_slice(&[0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
    // cpu 1: group 0, index 1, core 0, llc 0, class 0.
    want.extend_from_slice(&[0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
    // llc 0: level 3, size 8 MiB.
    want.extend_from_slice(&[3, 0, 0, 0x80, 0, 0, 0, 0, 0]);
    let t = tiny();
    assert_eq!(stream(&t), want);
    assert_eq!(layout(&t).unwrap(), Layout(fnv1a(&want)));
    assert_eq!(layout(&t).unwrap().to_hex(), "fa00a60595aeb01b");
}

/// A change of one field of a topology.
type Mutation = fn(&mut CpuTopology);

#[test]
fn every_field_of_the_stream_changes_the_layout() {
    // Each mutation keeps the topology valid, so `layout` hashes it.
    let base = Builder::default().llc(0, 3, 8 * MIB, 1, 4, 1).build();
    let before = layout(&base).unwrap();
    let mutations: [(&str, Mutation); 7] = [
        ("group", |t| {
            let last = t.cpus.last_mut().unwrap();
            last.group = 1;
            last.index = 0;
        }),
        ("index", |t| t.cpus.last_mut().unwrap().index = 5),
        ("core", |t| t.cpus.last_mut().unwrap().core = 2),
        ("llc", |t| {
            t.cpus.last_mut().unwrap().llc = 1;
            t.llcs.push(t.llcs[0]);
        }),
        ("efficiency_class", |t| {
            t.cpus.last_mut().unwrap().efficiency_class = 0;
        }),
        ("llc level", |t| t.llcs[0].level = 2),
        ("llc size", |t| t.llcs[0].size = 12 * MIB),
    ];
    let mut seen = vec![before];
    for (name, mutate) in mutations {
        let mut t = base.clone();
        mutate(&mut t);
        let after = layout(&t).unwrap_or_else(|e| panic!("{name}: {e}"));
        assert_ne!(after, before, "{name}");
        seen.push(after);
    }
    // All eight fingerprints differ from each other.
    let n = seen.len();
    seen.sort_unstable();
    seen.dedup();
    assert_eq!(seen.len(), n);
}

#[test]
fn every_single_byte_change_of_the_stream_changes_the_hash() {
    let s = stream(&r5950x());
    let h = fnv1a(&s);
    for i in 0..s.len() {
        for delta in [1u8, 0x80, 0xFF] {
            let mut m = s.clone();
            m[i] ^= delta;
            assert_ne!(fnv1a(&m), h, "byte {i} ^ {delta:#x}");
        }
    }
    // A longer or shorter stream too.
    assert_ne!(fnv1a(&s[..s.len() - 1]), h);
    let mut longer = s.clone();
    longer.push(0);
    assert_ne!(fnv1a(&longer), h);
}

#[test]
fn cpu_set_ids_never_enter_the_layout() {
    let t = r5950x();
    let mut moved = t.clone();
    for c in &mut moved.cpus {
        c.cpu_set_id += 0x1000;
    }
    assert_eq!(layout(&moved), layout(&t));
}

#[test]
fn smt_off_cpu_swap_and_group_size_change_the_layout() {
    let all = [
        r5950x(),
        r5950x_smt_off(),
        r7950x3d(),
        threadripper(),
        lunar_lake(),
        tiny(),
        // Threadripper with another group split (48 + 80 would not fit; 32 + 64 + 32).
        Builder::default()
            .llc(0, 3, 32 * MIB, 0, 8, 2)
            .llc(0, 3, 32 * MIB, 0, 8, 2)
            .llc(1, 3, 32 * MIB, 0, 8, 2)
            .llc(1, 3, 32 * MIB, 0, 8, 2)
            .llc(1, 3, 32 * MIB, 0, 8, 2)
            .llc(1, 3, 32 * MIB, 0, 8, 2)
            .llc(2, 3, 32 * MIB, 0, 8, 2)
            .llc(2, 3, 32 * MIB, 0, 8, 2)
            .build(),
    ];
    let mut layouts: Vec<Layout> = all.iter().map(|t| layout(t).unwrap()).collect();
    let n = layouts.len();
    layouts.sort_unstable();
    layouts.dedup();
    assert_eq!(layouts.len(), n, "two layouts collide");
}

#[test]
fn an_invalid_topology_has_no_layout() {
    let mut t = tiny();
    t.llcs[0].size = 0;
    assert_eq!(layout(&t), Err(TopologyError::Invalid(Invariant::LlcSize)));
    let mut t = tiny();
    t.cpus.clear();
    assert_eq!(layout(&t), Err(TopologyError::Invalid(Invariant::Empty)));
}

#[test]
fn layout_hex_is_exactly_16_lower_case_digits() {
    assert_eq!(Layout(0).to_hex(), "0000000000000000");
    assert_eq!(Layout(0xab).to_hex(), "00000000000000ab");
    assert_eq!(Layout(u64::MAX).to_hex(), "ffffffffffffffff");
    assert_eq!(
        Layout(0x0123_4567_89ab_cdef).to_string(),
        "0123456789abcdef"
    );
    for v in [0, 1, 0xab, 0x0123_4567_89ab_cdef, u64::MAX] {
        assert_eq!(Layout::from_hex(&Layout(v).to_hex()), Some(Layout(v)));
    }
    for bad in [
        "",
        "0",
        "123456789abcdef",
        "0123456789abcdef0",
        "0123456789ABCDEF",
        "0123456789abcdeF",
        "0123456789abcdeg",
        "+123456789abcdef",
        " 123456789abcdef",
        "0x23456789abcdef",
        "０123456789abcde",
    ] {
        assert_eq!(Layout::from_hex(bad), None, "{bad:?}");
    }
}

// ---- resolve ----

#[test]
fn a_pick_resolves_to_its_mask_in_index_order() {
    let t = r5950x();
    // CPU 2 to 15: CCD 0 without core 0 (ADR 0033 example).
    let p = pick(&t, 0, 0xFFFC, Mode::Hard);
    let s = resolve(&t, &p, Bitness::X64).unwrap();
    assert_eq!((s.group, s.mask, s.threads, s.of), (0, 0xFFFC, 14, 32));
    assert_eq!(
        s.cpu_set_ids,
        (2..16).map(|i| 0x100 + i).collect::<Vec<_>>()
    );
    // The mode does not change the selection.
    let soft = CpuPick {
        mode: Mode::Soft,
        ..p
    };
    assert_eq!(resolve(&t, &soft, Bitness::X64).unwrap(), s);
    // Scattered bits, CPU Set IDs in index order.
    let p = pick(&t, 0, 1 | 1 << 17 | 1 << 31, Mode::Hard);
    let s = resolve(&t, &p, Bitness::X86).unwrap();
    assert_eq!(s.cpu_set_ids, [0x100, 0x111, 0x11F]);
    assert_eq!(s.threads, 3);
}

#[test]
fn a_pick_equal_to_a_rule_resolves_to_the_rule_selection() {
    let t = r5950x();
    let rule = CpuRule {
        max_threads: Some(8),
        prefer: Prefer::Performance,
        single_l3: true,
        prefer_l3: None,
        smt: false,
        mode: Mode::Hard,
        exclude_first: None,
    };
    let by_rule = select(&t, &rule, Bitness::X64).unwrap();
    let p = pick(&t, by_rule.group, by_rule.mask, Mode::Hard);
    assert_eq!(resolve(&t, &p, Bitness::X64).unwrap(), by_rule);
}

#[test]
fn a_pick_in_group_1_resolves_there() {
    let t = threadripper();
    let p = pick(&t, 1, 0xFF00_0000_0000_0000, Mode::Hard);
    let s = resolve(&t, &p, Bitness::X64).unwrap();
    assert_eq!((s.group, s.threads, s.of), (1, 8, 128));
    assert_eq!(
        s.cpu_set_ids,
        (120..128).map(|i| 0x100 + i).collect::<Vec<_>>()
    );
}

#[test]
fn another_layout_is_layout_changed_never_mapped() {
    // Made on the 5950X with SMT: CPU 0 to 15 = CCD 0 with both threads.
    let p = pick(&r5950x(), 0, 0xFFFF, Mode::Hard);
    // SMT off: indices 0..16 exist, but mean 16 cores on both CCDs.
    assert_eq!(
        resolve(&r5950x_smt_off(), &p, Bitness::X64),
        Err(PickError::LayoutChanged)
    );
    // Another CPU of the same shape but other caches.
    assert_eq!(
        resolve(&r7950x3d(), &p, Bitness::X64),
        Err(PickError::LayoutChanged)
    );
    // The same model in another machine (other CPU Set IDs): still valid.
    let mut other = r5950x();
    for c in &mut other.cpus {
        c.cpu_set_id += 0x40;
    }
    let s = resolve(&other, &p, Bitness::X64).unwrap();
    assert_eq!(
        s.cpu_set_ids,
        (0..16).map(|i| 0x140 + i).collect::<Vec<_>>()
    );
}

#[test]
fn the_layout_is_compared_before_bitness_and_missing() {
    // CPU 16 to 31 exist on the 5950X with SMT, not with SMT off: another layout, never
    // `Missing` (a swapped order of the checks would say Missing).
    let p = pick(&r5950x(), 0, 0xFFFF_0000, Mode::Hard);
    assert_eq!(
        resolve(&r5950x_smt_off(), &p, Bitness::X64),
        Err(PickError::LayoutChanged)
    );
    // An x86 pick with bit 32 made on a group of 64, started on a machine of 32: another
    // layout, never `Bitness` (nor `Missing`).
    let p = pick(&threadripper(), 0, 1 << 32 | 1, Mode::Hard);
    assert_eq!(
        resolve(&r5950x(), &p, Bitness::X86),
        Err(PickError::LayoutChanged)
    );
}

#[test]
fn resolve_refuses_missing_processors_defensively() {
    let t = r5950x();
    // Index 40 does not exist in a group of 32.
    let p = pick(&t, 0, 1 | 1 << 40, Mode::Hard);
    assert_eq!(resolve(&t, &p, Bitness::X64), Err(PickError::Missing));
    // Group 1 does not exist.
    let p = pick(&t, 1, 0xF, Mode::Hard);
    assert_eq!(resolve(&t, &p, Bitness::X64), Err(PickError::Missing));
    // A mask of 0 (the codec refuses it).
    let p = pick(&t, 0, 0, Mode::Hard);
    assert_eq!(resolve(&t, &p, Bitness::X64), Err(PickError::Missing));
}

#[test]
fn resolve_refuses_bits_beyond_32_for_x86_defensively() {
    let t = threadripper();
    let p = pick(&t, 0, 1 << 32, Mode::Hard);
    assert_eq!(resolve(&t, &p, Bitness::X86), Err(PickError::Bitness));
    assert!(resolve(&t, &p, Bitness::X64).is_ok());
    // Below 32: fine for x86.
    let p = pick(&t, 0, 0xFFFF_FFFF, Mode::Hard);
    assert_eq!(resolve(&t, &p, Bitness::X86).unwrap().threads, 32);
}

#[test]
fn resolve_refuses_an_invalid_topology_first() {
    let t = tiny();
    let p = pick(&t, 0, 1, Mode::Hard);
    let mut bad = t.clone();
    bad.llcs[0].level = 5;
    assert_eq!(
        resolve(&bad, &p, Bitness::X64),
        Err(PickError::Invalid(TopologyError::Invalid(
            Invariant::LlcLevel
        )))
    );
}

#[test]
fn lp_e_cores_are_selectable_by_hand() {
    // ADR 0033, D2 b: a rule never selects them; a pick may.
    let t = lunar_lake();
    let p = pick(&t, 0, 0xF0, Mode::Soft);
    let s = resolve(&t, &p, Bitness::X64).unwrap();
    assert_eq!((s.mask, s.threads, s.of), (0xF0, 4, 8));
}

#[test]
fn pick_errors_are_worded() {
    assert!(PickError::LayoutChanged.to_string().contains("layout"));
    assert!(PickError::Missing.to_string().contains("does not have"));
    assert!(PickError::Bitness.to_string().contains("32-bit"));
    let e = PickError::Invalid(TopologyError::Invalid(Invariant::Empty));
    assert!(e.to_string().contains("non-empty"));
}

/// xorshift64*: deterministic, no dependency.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }

    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }
}

#[test]
fn random_topologies_and_picks_resolve_exactly_or_refuse() {
    let mut rng = Rng(0x5EED_C0DE_0033_0001);
    for _ in 0..500 {
        // Blocks of (group, level, size, class, cores, threads per core), then in group order
        // (the topology is sorted by (group, index)).
        let mut blocks = Vec::new();
        let mut used: BTreeMap<u16, u32> = BTreeMap::new();
        for _ in 0..=rng.below(4) {
            let group = u16::try_from(rng.below(3)).unwrap();
            let cores = u32::try_from(1 + rng.below(8)).unwrap();
            let smt = u8::try_from(1 + rng.below(2)).unwrap();
            let have = used.entry(group).or_default();
            if *have + cores * u32::from(smt) > 64 {
                continue;
            }
            *have += cores * u32::from(smt);
            let level = u8::try_from(2 + rng.below(2)).unwrap();
            let class = u8::try_from(rng.below(2)).unwrap();
            blocks.push((group, level, (1 + rng.below(96)) * MIB, class, cores, smt));
        }
        blocks.sort_by_key(|b| b.0);
        let t = blocks
            .into_iter()
            .fold(Builder::default(), |b, (g, l, size, class, cores, smt)| {
                b.llc(g, l, size, class, cores, smt)
            })
            .build();
        let groups: Vec<u16> = used.keys().copied().collect();
        let group = groups[usize::try_from(rng.below(groups.len() as u64)).unwrap()];
        let in_group: u64 = t
            .cpus
            .iter()
            .filter(|c| c.group == group)
            .fold(0, |m, c| m | 1 << c.index);
        let mask = rng.next() & in_group;
        let p = pick(&t, group, mask, Mode::Hard);
        match resolve(&t, &p, Bitness::X64) {
            Ok(s) => {
                assert_eq!((s.group, s.mask), (group, mask));
                assert_eq!(u32::from(s.threads), mask.count_ones());
                let ids: Vec<u32> = t
                    .cpus
                    .iter()
                    .filter(|c| c.group == group && mask & 1 << c.index != 0)
                    .map(|c| c.cpu_set_id)
                    .collect();
                assert_eq!(s.cpu_set_ids, ids);
                assert_eq!(usize::from(s.of), t.logical_count());
            }
            Err(e) => assert_eq!((e, mask), (PickError::Missing, 0)),
        }
        // A bit outside the group's processors is always Missing.
        if in_group != u64::MAX {
            let outside = (!in_group & rng.next()) | (1 << (!in_group).trailing_zeros());
            let p = pick(&t, group, mask | outside, Mode::Hard);
            assert_eq!(resolve(&t, &p, Bitness::X64), Err(PickError::Missing));
        }
    }
}
