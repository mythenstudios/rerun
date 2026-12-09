//! The names of the processor map's blocks (ADR 0010 amendment P5-CPUNAMES): derived from the
//! structure measured on this PC, never from a model list. Pure and display only: no name, basis
//! or fact enters a rule, a pick, the layout fingerprint, a plan, a profile, the journal or a
//! `when` key (every one of those paths takes [`CpuTopology`] only).
//!
//! The facts choose the vocabulary ([`Basis`]); the blocks, their sizes and borders always come
//! from the topology. Unreadable facts or a virtual machine give neutral names; AMD from family
//! `0x17` (Zen) and Intel have rules; every other vendor or generation is neutral.
//!
//! Per processor group, with `top` the group's highest last-level cache level:
//! - **R1** (AMD): a block of level 3 is a CCX ([`BlockName::Ccx`], AMD: the cores sharing one
//!   L3).
//! - **R2** (AMD): a CCD level ("CCD d" above its CCXs, [`BlockNaming::die`]) only when Windows
//!   reports at least two dies holding processors of the topology (at most `MAX_LOGICAL_CPUS`
//!   dies, none of them a whole package: that is a socket), every processor of the topology lies
//!   in exactly one die, every last-level cache lies in one die, the dies follow the cache order
//!   without coming back, and at least one die holds two or more L3s (user decision Q1 a: where
//!   each die holds exactly one L3, Windows' "die" cannot be told from a CCX). Known limit: on
//!   Zen and Zen+ parts with several dies (Threadripper 1000/2000, EPYC 7001) a die holds two
//!   CCXs and is shown as "CCD", although AMD uses the word from Zen 2 on.
//! - **R4** (Intel): the one L3 on `top` in a group is the shared L3 ([`BlockName::SharedL3`]);
//!   several are neutral L3 groups.
//! - **R5** (Intel, hybrid): an L2 shared by two or more cores, all below the group's top
//!   efficiency class, inside a block on `top` above level 2, is an E-core module
//!   ([`CoreModule`]); only when the L2 facts are consistent (every thread of a core in the same
//!   L2, each processor in at most one L2, every L2 inside one last-level cache).
//! - **R6** (Intel): a block of level 2 below a `top` of 3 is the power-saving cores, without L3
//!   ([`BlockName::PowerSaving`]).
//! - **F**: everything else is "L<level> group <n>" ([`BlockName::CacheGroup`]).
//!
//! The "largest cache" mark (R3) and the kinds of blocks and cores stay with the map
//! (`flow::cpu_map`, docs/03). Compact cores (Zen 5c, R7) get no name of their own until a
//! measurement shows Windows reports them in their own efficiency class. Numbers are dense in
//! Windows' order (`n` is the `llc` number, `d` and `m` count in order of first appearance), not
//! physical positions.

use std::collections::{BTreeMap, BTreeSet};

use rerun_proto::cpu::{CpuTopology, MAX_LOGICAL_CPUS};

use crate::sys::{CpuFacts, CpuVendor, Virt};

/// AMD's first Zen family (`0x17`): the CCX vocabulary holds from here on.
pub const ZEN_FAMILY: u16 = 0x17;

/// The names of the blocks of one PC's map.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CpuNames {
    /// Which vocabulary applies, or why the names are neutral.
    pub basis: Basis,
    /// One per last-level cache, indexed by `llc`.
    pub blocks: Vec<BlockNaming>,
}

/// The name of one block (last-level cache).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlockNaming {
    /// Its name.
    pub name: BlockName,
    /// The dense die number (first appearance) when the die level is shown (R2), else `None`.
    pub die: Option<u32>,
    /// The E-core modules inside this block (R5), in core order.
    pub modules: Vec<CoreModule>,
}

/// What a block is called.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum BlockName {
    /// AMD Zen: the cores sharing one L3 (AMD's CCX), numbered by `llc`.
    Ccx(u32),
    /// The one L3 of a processor group, shared by all its top-level cores (Intel).
    SharedL3,
    /// Neutral: "L<level> group <n>", `n` = `llc`.
    CacheGroup {
        /// The cache level.
        level: u8,
        /// The `llc` number.
        n: u32,
    },
    /// Cores whose last level is an L2 below the group's L3 (LP E-cores): "no L3".
    PowerSaving {
        /// The level of their last cache (2).
        level: u8,
    },
}

/// An E-core module: cores sharing one L2 inside a block (R5).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CoreModule {
    /// Dense number over the PC, in core order.
    pub n: u32,
    /// Its cores (`core` numbers), ascending.
    pub cores: Vec<u32>,
    /// The size of its L2 in bytes.
    pub l2: u64,
}

/// The vocabulary of the names.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Basis {
    /// AMD Zen: CCX (and CCD where the structure demands it).
    Amd,
    /// Intel: shared L3, E-core modules, power-saving cores.
    Intel,
    /// Neutral names, and why.
    Neutral(NeutralWhy),
}

/// Why the names are neutral.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum NeutralWhy {
    /// The facts could not be read.
    Unreadable,
    /// A virtual machine: its processors need not be the real ones.
    Virtual,
    /// A vendor or generation without a rule (not AMD or Intel, AMD before Zen, no `CPUID`).
    NoRule,
}

/// The basis of `facts` (in this order: unreadable, virtual, AMD Zen, Intel, no rule).
pub fn basis(facts: Option<&CpuFacts>) -> Basis {
    let Some(f) = facts else {
        return Basis::Neutral(NeutralWhy::Unreadable);
    };
    if f.virt == Virt::Guest {
        return Basis::Neutral(NeutralWhy::Virtual);
    }
    match f.vendor {
        CpuVendor::Amd if f.family.is_some_and(|fam| fam >= ZEN_FAMILY) => Basis::Amd,
        CpuVendor::Intel => Basis::Intel,
        _ => Basis::Neutral(NeutralWhy::NoRule),
    }
}

type Lp = (u16, u8);

/// The names of `topo`'s blocks from `facts` (`None`: the facts could not be read). Pure; never
/// fails: whatever the facts do not settle keeps a neutral name. `topo` is expected to be valid
/// (`CpuTopology::validate`); an `llc` without an entry in `llcs` counts as level 0.
pub fn names(topo: &CpuTopology, facts: Option<&CpuFacts>) -> CpuNames {
    let basis = basis(facts);
    let level_of = |llc: u32| {
        usize::try_from(llc)
            .ok()
            .and_then(|i| topo.llcs.get(i))
            .map_or(0, |l| l.level)
    };
    // The groups of every llc, and per group its llcs in order.
    let mut groups: BTreeMap<u16, Vec<u32>> = BTreeMap::new();
    for c in &topo.cpus {
        let g = groups.entry(c.group).or_default();
        if !g.contains(&c.llc) {
            g.push(c.llc);
        }
    }
    let count = topo
        .cpus
        .iter()
        .map(|c| c.llc)
        .max()
        .map_or(0, |m| usize::try_from(m).map_or(0, |m| m + 1))
        .max(topo.llcs.len());
    let mut blocks: Vec<Option<BlockNaming>> = vec![None; count];
    for llcs in groups.values() {
        let top = llcs.iter().map(|&l| level_of(l)).max().unwrap_or(0);
        let l3_on_top = llcs
            .iter()
            .filter(|&&l| level_of(l) == 3 && top == 3)
            .count();
        for &llc in llcs {
            let Some(slot) = usize::try_from(llc).ok().and_then(|i| blocks.get_mut(i)) else {
                continue;
            };
            if slot.is_some() {
                // An llc across two groups keeps the name of its first group.
                continue;
            }
            let level = level_of(llc);
            let name = match basis {
                Basis::Amd if level == 3 => BlockName::Ccx(llc),
                Basis::Intel if level == 3 && top == 3 && l3_on_top == 1 => BlockName::SharedL3,
                Basis::Intel if level == 2 && top == 3 => BlockName::PowerSaving { level },
                _ => BlockName::CacheGroup { level, n: llc },
            };
            *slot = Some(BlockNaming {
                name,
                die: None,
                modules: Vec::new(),
            });
        }
    }
    let mut blocks: Vec<BlockNaming> = blocks
        .into_iter()
        .enumerate()
        .map(|(i, b)| {
            b.unwrap_or_else(|| {
                let n = u32::try_from(i).unwrap_or(u32::MAX);
                BlockNaming {
                    name: BlockName::CacheGroup {
                        level: level_of(n),
                        n,
                    },
                    die: None,
                    modules: Vec::new(),
                }
            })
        })
        .collect();
    if let Some(f) = facts {
        match basis {
            Basis::Amd => {
                if let Some(die_of) = ccd_level(topo, f) {
                    for (b, d) in blocks.iter_mut().zip(die_of) {
                        b.die = Some(d);
                    }
                }
            }
            Basis::Intel => {
                for (llc, m) in e_core_modules(topo, f, &groups, level_of) {
                    if let Some(b) = usize::try_from(llc).ok().and_then(|i| blocks.get_mut(i)) {
                        b.modules.push(m);
                    }
                }
            }
            Basis::Neutral(_) => {}
        }
    }
    CpuNames { basis, blocks }
}

/// R2: the dense die of every llc (indexed by `llc`) when the CCD level is shown, else `None`.
fn ccd_level(topo: &CpuTopology, f: &CpuFacts) -> Option<Vec<u32>> {
    let dies = f.dies.as_ref()?;
    // More dies than processors is no structure Windows reports.
    if dies.len() > MAX_LOGICAL_CPUS {
        return None;
    }
    let lps: BTreeSet<Lp> = topo.cpus.iter().map(|c| (c.group, c.index)).collect();
    // A die that is a whole package is a socket, not a CCD (several sockets).
    let mine =
        |set: &[Lp]| -> Vec<Lp> { set.iter().copied().filter(|lp| lps.contains(lp)).collect() };
    let packages: Vec<Vec<Lp>> = f.packages.iter().map(|p| mine(p)).collect();
    if dies
        .iter()
        .map(|d| mine(d))
        .any(|d| !d.is_empty() && packages.contains(&d))
    {
        return None;
    }
    // Every processor of the topology in exactly one die (processors outside it are ignored).
    let mut die_of_lp: BTreeMap<Lp, usize> = BTreeMap::new();
    for (d, die) in dies.iter().enumerate() {
        for lp in die.iter().filter(|lp| lps.contains(lp)) {
            if die_of_lp.insert(*lp, d).is_some() {
                return None;
            }
        }
    }
    // Every llc in one die; the llcs in order.
    let mut llc_die: BTreeMap<u32, usize> = BTreeMap::new();
    for c in &topo.cpus {
        let d = *die_of_lp.get(&(c.group, c.index))?;
        if *llc_die.entry(c.llc).or_insert(d) != d {
            return None;
        }
    }
    // Dense in llc order (llcs are numbered in first appearance, so this is Windows' order);
    // a die that comes back after another is inconsistent.
    let mut dense: BTreeMap<usize, u32> = BTreeMap::new();
    let mut last: Option<usize> = None;
    let mut out = Vec::new();
    for (&llc, &d) in &llc_die {
        if usize::try_from(llc).ok() != Some(out.len()) {
            return None;
        }
        if last != Some(d) && dense.contains_key(&d) {
            return None;
        }
        last = Some(d);
        let next = u32::try_from(dense.len()).ok()?;
        out.push(*dense.entry(d).or_insert(next));
    }
    // At least two dies, and one with two or more L3s (Q1 a).
    if dense.len() < 2 {
        return None;
    }
    let mut l3_per_die: BTreeMap<u32, usize> = BTreeMap::new();
    for (llc, d) in out.iter().enumerate() {
        if topo.llcs.get(llc).is_some_and(|l| l.level == 3) {
            *l3_per_die.entry(*d).or_default() += 1;
        }
    }
    l3_per_die.values().any(|&n| n >= 2).then_some(out)
}

/// R5: the E-core modules as `(llc, module)`, in core order; none when the L2 facts are
/// inconsistent or the PC is not hybrid.
fn e_core_modules(
    topo: &CpuTopology,
    f: &CpuFacts,
    groups: &BTreeMap<u16, Vec<u32>>,
    level_of: impl Fn(u32) -> u8,
) -> Vec<(u32, CoreModule)> {
    if !topo.is_hybrid() {
        return Vec::new();
    }
    let cpu_of: BTreeMap<Lp, &rerun_proto::cpu::LogicalCpu> =
        topo.cpus.iter().map(|c| ((c.group, c.index), c)).collect();
    // Each processor of the topology in at most one L2; per L2 its cores (with every thread).
    let mut seen: BTreeSet<Lp> = BTreeSet::new();
    let mut l2s: Vec<(BTreeSet<u32>, u64)> = Vec::new();
    for cache in &f.l2 {
        let mine: Vec<&rerun_proto::cpu::LogicalCpu> = cache
            .lps
            .iter()
            .filter_map(|lp| cpu_of.get(lp).copied())
            .collect();
        if mine.is_empty() {
            continue;
        }
        for c in &mine {
            if !seen.insert((c.group, c.index)) {
                return Vec::new();
            }
        }
        // Inside one last-level cache.
        if mine.iter().any(|c| c.llc != mine[0].llc) {
            return Vec::new();
        }
        let cores: BTreeSet<u32> = mine.iter().map(|c| c.core).collect();
        // Every thread of each of its cores.
        let threads = topo.cpus.iter().filter(|c| cores.contains(&c.core)).count();
        if threads != mine.len() {
            return Vec::new();
        }
        l2s.push((cores, cache.size));
    }
    let mut found: Vec<(u32, BTreeSet<u32>, u64)> = Vec::new();
    for (group, llcs) in groups {
        let top = llcs.iter().map(|&l| level_of(l)).max().unwrap_or(0);
        if top <= 2 {
            continue;
        }
        let in_group = |c: &&rerun_proto::cpu::LogicalCpu| c.group == *group;
        let top_class = topo
            .cpus
            .iter()
            .filter(in_group)
            .filter(|c| level_of(c.llc) == top)
            .map(|c| c.efficiency_class)
            .max()
            .unwrap_or(0);
        for (cores, size) in &l2s {
            if cores.len() < 2 {
                continue;
            }
            let members: Vec<&rerun_proto::cpu::LogicalCpu> = topo
                .cpus
                .iter()
                .filter(in_group)
                .filter(|c| cores.contains(&c.core))
                .collect();
            let Some(first) = members.first() else {
                continue;
            };
            if level_of(first.llc) == top && members.iter().all(|c| c.efficiency_class < top_class)
            {
                found.push((first.llc, cores.clone(), *size));
            }
        }
    }
    found.sort_by_key(|(_, cores, _)| cores.first().copied());
    found
        .into_iter()
        .enumerate()
        .map(|(n, (llc, cores, l2))| {
            (
                llc,
                CoreModule {
                    n: u32::try_from(n).unwrap_or(u32::MAX),
                    cores: cores.into_iter().collect(),
                    l2,
                },
            )
        })
        .collect()
}

#[cfg(test)]
mod tests;
