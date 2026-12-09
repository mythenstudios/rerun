//! The data of the game page's "Advanced" section (ADR 0029, plan P5-OE "UI"): what the user may
//! set themselves for the game in front of them, and what the rule they would set selects on
//! this PC. Read only and presentational: nothing here plans or applies, and the rules (the form
//! check [`crate::plan::Manual::check`], the launcher case [`crate::prim::allowed`], the engine's
//! refusals) stay where they are. The front end draws these values and sends a
//! [`crate::plan::Manual`] with the picks; the engine checks it again.
//!
//! - [`AdvancedView`]: the Topo's launch as it bears on the form (Steam's launch entry, the
//!   default method, the main executable and its bitness), the anti-cheat rule, the add
//!   allowlist of compatibility flags, the own settings a live transaction applied, and what is
//!   known of the processor (logical processors, the steps a thread limit may take, a
//!   performance class).
//! - [`cpu_topology`] and [`rule_view`]: the live readout. The topology is read once by the
//!   caller (a session), the selection is pure and made again for every change of a field.
//! - [`cpu_map`], [`pick_view`] and [`pick_from_rule`] (ADR 0033, plan P5-CPUMAP): the map of
//!   this PC's processors a hand pick is made on (one block per cache group, cores with their
//!   logical processors and kinds), what a pick selects here, and a rule's selection as a pick.
//!   `rerun system --cpus` draws the map as text; the app draws it as the Advanced section's map
//!   (slice K-3). Its blocks carry the names `hw::cpu_names` derives from the structure facts
//!   (ADR 0010 amendment P5-CPUNAMES); the names never change the layout, the blocks or a lock.

/// The layout fingerprint of a processor layout (ADR 0033) and how it is computed (validates the
/// topology first), re-exported for the front ends.
pub use rerun_proto::cpu::pick::{Layout, layout as cpu_layout};
/// The bitness of a program, as the rule selection takes it (re-exported for the front ends).
pub use rerun_proto::cpu::rule::Bitness;
use rerun_proto::cpu::{CpuTopology, TopologyError};

use crate::catalog::model::Arch;
use crate::exec::{LiveError, LiveManual, LiveState};
use crate::fold::fold;
/// The names of the map's blocks (ADR 0010 amendment P5-CPUNAMES), re-exported for the front
/// ends.
pub use crate::hw::cpu_names::{Basis, BlockName, CoreModule, NeutralWhy};
use crate::journal::TxnId;
use crate::path::RelPath;
use crate::plan::ManualMethod;
use crate::policy::registry::layers::LAYER_TOKENS;
use crate::prim::{
    CpuPickSpec, CpuRuleSpec, MachineView, MethodSpec, pick_on_this_machine, rule_on_this_machine,
};
use crate::sys::CpuFacts;
use crate::topo::{GameFacts, LaunchProblem, method_without_start};

use super::Guarded;
use super::game::OwnedReport;

/// Steam's launch entry as the Advanced section meets it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AdvancedStart {
    /// The Topo names it: the user's own settings cannot change it.
    Topo(RelPath),
    /// The Topo names no method or no start: the user may choose the program Steam starts among
    /// the executables of the game that matched (each lies in a folder the anti-cheat scan
    /// covers).
    Choose(Vec<RelPath>),
    /// The Topo's launch method is for a later phase: no own launch settings.
    Unavailable(LaunchProblem),
}

/// What the Advanced section of one game page shows (module docs).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdvancedView {
    /// The executable that identifies the game (the flags go on it unless a kept `run` chose
    /// another one).
    pub main_exe: Option<RelPath>,
    /// Its bitness (a 32-bit program sees processors 0 to 31 of a group, ADR 0022 B6).
    pub bitness: Bitness,
    /// Steam's launch entry.
    pub start: AdvancedStart,
    /// The method without the user's choice: the Topo's.
    pub default_method: ManualMethod,
    /// The anti-cheat rule applies (`watch` and flags are refused, `direct` is warned).
    pub anti_cheat: bool,
    /// The live profile holds a `run` (an option value starts another program): `watch` is
    /// refused, and the started program is the effective main executable.
    pub kept_run: bool,
    /// The live change whose launch profile holds a CPU rule or a priority (an own rule or a
    /// fix): an own launch part replaces it (`Warning::ReplacesRule`).
    pub rule_txn: Option<TxnId>,
    /// The compatibility flags Rerun sets (`policy::registry::layers::LAYER_TOKENS`).
    pub tokens: &'static [&'static str],
    /// The own settings a live transaction applied.
    pub live: Option<LiveManual>,
    /// Logical processors of this PC (`None`: the topology is unknown).
    pub logical: Option<u16>,
    /// The values a thread limit steps through on this PC, ascending, each below the number of
    /// logical processors.
    pub steps: Vec<u16>,
    /// The PC has more than one efficiency class: `prefer: performance` selects less.
    pub hybrid: bool,
    /// The processor name of this PC (the brand string, escaped, display only: ADR 0015), the line
    /// above the map of a hand pick (`None`: the processor reports none).
    pub cpu_name: Option<String>,
    /// The hand pick a live change holds was made on another processor layout than this PC has
    /// now (ADR 0033): it is not applied at a start, and has to be picked again. `false` while
    /// the topology is unknown.
    pub live_pick_stale: bool,
}

impl AdvancedView {
    /// `exe` is the main executable (folded, as the engine compares): a fix's flags for it and
    /// the user's own flags would be two `compat_layer` steps for one executable.
    pub fn is_main(&self, exe: &RelPath) -> bool {
        self.main_exe
            .as_ref()
            .is_some_and(|m| fold(m.as_str()) == fold(exe.as_str()))
    }

    /// The program the shim starts under `direct` is the main executable: the chosen `start`
    /// (or the Topo's), compared folded as the planner does; a kept `run` is the effective main
    /// executable itself.
    pub fn started_is_main(&self, chosen: Option<&RelPath>) -> bool {
        if self.kept_run {
            return true;
        }
        let start = match (&self.start, chosen) {
            (AdvancedStart::Topo(s), _) => Some(s),
            (AdvancedStart::Choose(_), Some(c)) => Some(c),
            _ => None,
        };
        match (start, &self.main_exe) {
            (Some(s), Some(m)) => fold(s.as_str()) == fold(m.as_str()),
            _ => false,
        }
    }
}

/// The steps of a thread limit on a PC of `logical` logical processors with `cores` physical
/// cores: 1 to 4, then every even number to 16, every multiple of 4 above it, the core count and
/// one processor less than the PC has (the usual "leave one for the system"), each below
/// `logical`, ascending.
pub fn thread_steps(logical: u16, cores: u16) -> Vec<u16> {
    (1..logical)
        .filter(|n| {
            *n <= 4 || (*n <= 16 && n % 2 == 0) || n % 4 == 0 || *n == cores || *n + 1 == logical
        })
        .collect()
}

/// The steps for a PC whose topology is unknown: the usual small numbers.
const UNKNOWN_STEPS: &[u16] = &[1, 2, 4, 6, 8, 12, 16, 24];

/// Whether the hand pick of `live` was made on another layout than `cpu` has (ADR 0033): `false`
/// without a pick, without a readable topology or for a pick made on this layout.
pub(super) fn pick_is_stale(live: Option<&LiveManual>, cpu: Option<&CpuTopology>) -> bool {
    let pick = live
        .and_then(|l| l.manual.launch.as_ref())
        .and_then(|l| l.pick.as_ref());
    match (pick, cpu.map(rerun_proto::cpu::pick::layout)) {
        (Some(p), Some(Ok(now))) => p.layout.0 != now,
        _ => false,
    }
}

/// The processor name as a view carries it: escaped (the brand string is the processor's, or a
/// hypervisor's, own word).
pub(super) fn shown_name(name: Option<&str>) -> Option<String> {
    name.map(|n| crate::escape::text(n).to_string())
}

pub(super) fn topology_facts(cpu: Option<&CpuTopology>) -> (Option<u16>, Vec<u16>, bool) {
    let Some(t) = cpu else {
        return (None, UNKNOWN_STEPS.to_vec(), false);
    };
    let logical = u16::try_from(t.cpus.len()).unwrap_or(u16::MAX);
    let mut cores: Vec<u32> = t.cpus.iter().map(|c| c.core).collect();
    cores.sort_unstable();
    cores.dedup();
    let cores = u16::try_from(cores.len()).unwrap_or(u16::MAX);
    let hybrid = t
        .cpus
        .iter()
        .any(|c| c.efficiency_class != t.cpus[0].efficiency_class);
    (Some(logical), thread_steps(logical, cores), hybrid)
}

/// The Advanced section's view of a matched game (crate-internal behind [`super::game`]).
pub(crate) fn advanced(
    report: &OwnedReport,
    game: &GameFacts,
    cpu: Option<&CpuTopology>,
    cpu_name: Option<&str>,
    live: &Result<LiveState, LiveError>,
) -> AdvancedView {
    let manual_method = |m: MethodSpec| match m {
        MethodSpec::Watch => ManualMethod::Watch,
        _ => ManualMethod::Direct,
    };
    let (start, default_method) = match &report.launch {
        Ok(lp) => (
            AdvancedStart::Topo(lp.start.clone()),
            manual_method(lp.method),
        ),
        Err(p @ LaunchProblem::NotYet(_)) => (AdvancedStart::Unavailable(*p), ManualMethod::Direct),
        Err(LaunchProblem::NoMethod | LaunchProblem::NoStart) => {
            let mut exes: Vec<RelPath> = Vec::new();
            for e in game.matched_exes() {
                if !exes.contains(&e.path) {
                    exes.push(e.path.clone());
                }
            }
            (
                AdvancedStart::Choose(exes),
                manual_method(method_without_start(&report.topo)),
            )
        }
    };
    let state = live.as_ref().ok();
    let (logical, steps, hybrid) = topology_facts(cpu);
    AdvancedView {
        main_exe: report.main_exe.clone(),
        bitness: match game.main_arch() {
            Some(Arch::X86) => Bitness::X86,
            _ => Bitness::X64,
        },
        start,
        default_method,
        anti_cheat: report.anti_cheat.enforced(),
        kept_run: state
            .and_then(|s| s.profile.as_ref())
            .is_some_and(|p| p.profile.run.is_some()),
        rule_txn: state
            .and_then(|s| s.profile.as_ref())
            .filter(|p| p.profile.cpu.is_some() || p.profile.priority.is_some())
            .map(|p| p.txn),
        tokens: LAYER_TOKENS,
        live: state.and_then(|s| s.manual.clone()),
        logical,
        steps,
        hybrid,
        cpu_name: shown_name(cpu_name),
        live_pick_stale: pick_is_stale(state.and_then(|s| s.manual.as_ref()), cpu),
    }
}

/// The CPU topology of this PC, read for the live readout; the reason (raw text) when it cannot
/// be read. The caller reads it once per session.
pub fn cpu_topology(g: &Guarded<'_>) -> Result<CpuTopology, String> {
    g.env().sys.topology().read().map_err(|e| e.to_string())
}

/// The CPU structure facts of this PC, for the names of the map's blocks (display only, ADR 0010
/// amendment P5-CPUNAMES); the reason (raw text) when they cannot be read. Read with the topology.
pub fn cpu_facts(g: &Guarded<'_>) -> Result<CpuFacts, String> {
    g.env().sys.topology().facts().map_err(|e| e.to_string())
}

/// What the rule `rule` selects on this PC for a program of `bitness` (the readout, never part
/// of the plan): `topo` as [`cpu_topology`] read it.
pub fn rule_view(
    topo: &Result<CpuTopology, String>,
    rule: &CpuRuleSpec,
    bitness: Bitness,
) -> MachineView {
    rule_on_this_machine(topo.as_ref().map_err(String::as_str), rule, bitness)
}

/// What the hand pick `pick` selects on this PC for a program of `bitness` (ADR 0033; the
/// readout, never part of the plan): `topo` as [`cpu_topology`] read it. A pick made on another
/// layout is `MachineWhy::LayoutChanged`; LP E-cores are counted in `low_power` (D2 b: the
/// readout notes them).
pub fn pick_view(
    topo: &Result<CpuTopology, String>,
    pick: &CpuPickSpec,
    bitness: Bitness,
) -> MachineView {
    pick_on_this_machine(topo.as_ref().map_err(String::as_str), pick, bitness)
}

/// What the CPU rule `rule` selects on `topo` for a program of `bitness`, as a hand pick on this
/// layout ("start from the rule", ADR 0033): the map's starting point for an expert who wants to
/// change a rule's selection by a few processors. `None` when the rule cannot be built, selects
/// nothing here, or the topology is invalid. Pure.
pub fn pick_from_rule(
    topo: &CpuTopology,
    rule: &CpuRuleSpec,
    bitness: Bitness,
) -> Option<CpuPickSpec> {
    let r = rule.rule().ok()?;
    let sel = rerun_proto::cpu::rule::select(topo, &r, bitness).ok()?;
    let layout = rerun_proto::cpu::pick::layout(topo).ok()?;
    Some(CpuPickSpec::of_pick(&rerun_proto::cpu::pick::CpuPick {
        group: sel.group,
        mask: sel.mask,
        mode: r.mode,
        layout,
    }))
}

/// The map of this PC's processors a hand pick is made on (ADR 0033, plan P5-CPUMAP §5.8).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CpuMapView {
    /// The fingerprint of the layout: a pick made on this map holds only on it.
    pub layout: Layout,
    /// The processor groups with processors, ascending.
    pub groups: Vec<MapGroup>,
    /// More than one efficiency class (P-, E- and LP E-cores are told apart).
    pub hybrid: bool,
    /// The vocabulary of the blocks' names, or why they are neutral.
    pub basis: Basis,
}

/// One processor group of the map.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MapGroup {
    /// The group.
    pub group: u16,
    /// Its cache groups, in the order of the topology (`llc` ascending).
    pub blocks: Vec<MapBlock>,
}

/// One cache group (last-level cache) of a processor group.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MapBlock {
    /// The cache group's number (`llc`, dense from 0).
    pub llc: u32,
    /// Its cache level (3 for an L3).
    pub level: u8,
    /// Its size in bytes.
    pub size: u64,
    /// The largest last-level cache of the group while the others are smaller (the V-Cache CCD
    /// of an X3D part: "largest cache"; never "V-Cache", the topology knows no dies).
    pub largest: bool,
    /// LP E-cores (a level below the top level of the group) or not.
    pub kind: BlockKind,
    /// Its cores, in the order of their first logical processor.
    pub cores: Vec<MapCore>,
    /// Its name (`hw::cpu_names`): a CCX, the shared L3, the power-saving cores or a neutral
    /// cache group.
    pub name: BlockName,
    /// The die above it when the map shows a CCD level (the heading goes before the first block
    /// of its die), else `None`.
    pub die: Option<u32>,
    /// The E-core modules inside it, in core order.
    pub modules: Vec<CoreModule>,
}

/// What a cache group holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BlockKind {
    /// Cores games run on.
    Normal,
    /// LP E-cores ("power-saving cores"): no rule selects them; a hand pick may (D2 b), noted.
    LowPower,
}

/// One physical core of the map.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MapCore {
    /// The core's number (`core`, dense from 0).
    pub core: u32,
    /// Its kind.
    pub kind: CoreKind,
    /// Its logical processors, ascending.
    pub threads: Vec<MapThread>,
}

/// The kind of a core.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CoreKind {
    /// A PC with one efficiency class.
    Plain,
    /// The highest efficiency class of its group (a P-core).
    Performance,
    /// A lower class (an E-core).
    Efficient,
    /// On a cache group below the top level (an LP E-core).
    LowPower,
}

/// One logical processor of the map.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MapThread {
    /// Its index within the group (what `--cpus` and a pick name).
    pub index: u8,
    /// Why it cannot be picked for the program the map is drawn for, if so.
    pub locked: Option<ThreadLock>,
}

/// Why a logical processor cannot be picked.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ThreadLock {
    /// A 32-bit program uses processors 0 to 31 of a group only (ADR 0022 B6).
    X86Beyond32,
}

/// The map of `topo` for a program of `bitness` (pure; the topology is validated first, so the
/// map and its fingerprint are those of a valid layout). `facts` (`None`: unreadable) only name
/// the blocks (`hw::cpu_names`): the layout, the blocks, the cores and the locks come from
/// `topo` alone.
///
/// # Errors
/// [`TopologyError`]: the topology violates an invariant.
pub fn cpu_map(
    topo: &CpuTopology,
    facts: Option<&CpuFacts>,
    bitness: Bitness,
) -> Result<CpuMapView, TopologyError> {
    let layout = rerun_proto::cpu::pick::layout(topo)?;
    let names = crate::hw::cpu_names::names(topo, facts);
    let named = |llc: u32| {
        usize::try_from(llc)
            .ok()
            .and_then(|i| names.blocks.get(i))
            .cloned()
    };
    let hybrid = topo.is_hybrid();
    let level = |llc: u32| {
        usize::try_from(llc)
            .ok()
            .and_then(|i| topo.llcs.get(i))
            .map_or((0, 0), |l| (l.level, l.size))
    };
    let mut groups: Vec<MapGroup> = Vec::new();
    // `cpus` is sorted by (group, index): a group's processors are adjacent.
    for c in &topo.cpus {
        if groups.last().is_none_or(|g| g.group != c.group) {
            groups.push(MapGroup {
                group: c.group,
                blocks: Vec::new(),
            });
        }
        let Some(g) = groups.last_mut() else { continue };
        let b = match g.blocks.iter().position(|b| b.llc == c.llc) {
            Some(i) => i,
            None => {
                let (lv, size) = level(c.llc);
                let n = named(c.llc);
                g.blocks.push(MapBlock {
                    llc: c.llc,
                    level: lv,
                    size,
                    largest: false,
                    kind: BlockKind::Normal,
                    cores: Vec::new(),
                    name: n.as_ref().map_or(
                        BlockName::CacheGroup {
                            level: lv,
                            n: c.llc,
                        },
                        |b| b.name,
                    ),
                    die: n.as_ref().and_then(|b| b.die),
                    modules: n.map(|b| b.modules).unwrap_or_default(),
                });
                g.blocks.len() - 1
            }
        };
        let block = &mut g.blocks[b];
        let thread = MapThread {
            index: c.index,
            locked: (bitness == Bitness::X86 && c.index >= rerun_proto::cpu::rule::X86_INDEX_LIMIT)
                .then_some(ThreadLock::X86Beyond32),
        };
        match block.cores.iter_mut().find(|k| k.core == c.core) {
            Some(k) => k.threads.push(thread),
            None => block.cores.push(MapCore {
                core: c.core,
                kind: if hybrid {
                    CoreKind::Performance
                } else {
                    CoreKind::Plain
                },
                threads: vec![thread],
            }),
        }
    }
    for g in &mut groups {
        g.blocks.sort_by_key(|b| b.llc);
        let top = g.blocks.iter().map(|b| b.level).max().unwrap_or(0);
        // The highest efficiency class of the group's processors on the top level.
        let class_of = |core: u32| {
            topo.cpus
                .iter()
                .find(|c| c.group == g.group && c.core == core)
                .map_or(0, |c| c.efficiency_class)
        };
        let top_class = g
            .blocks
            .iter()
            .filter(|b| b.level == top)
            .flat_map(|b| b.cores.iter().map(|k| class_of(k.core)))
            .max()
            .unwrap_or(0);
        for b in &mut g.blocks {
            if b.level < top {
                b.kind = BlockKind::LowPower;
            }
            for k in &mut b.cores {
                k.kind = match (b.kind, hybrid) {
                    (BlockKind::LowPower, _) => CoreKind::LowPower,
                    (BlockKind::Normal, false) => CoreKind::Plain,
                    (BlockKind::Normal, true) if class_of(k.core) >= top_class => {
                        CoreKind::Performance
                    }
                    (BlockKind::Normal, true) => CoreKind::Efficient,
                };
            }
        }
        let sizes: Vec<u64> = g
            .blocks
            .iter()
            .filter(|b| b.kind == BlockKind::Normal)
            .map(|b| b.size)
            .collect();
        let max = sizes.iter().copied().max().unwrap_or(0);
        if sizes.iter().any(|s| *s < max) {
            for b in &mut g.blocks {
                b.largest = b.kind == BlockKind::Normal && b.size == max;
            }
        }
    }
    Ok(CpuMapView {
        layout,
        groups,
        hybrid,
        basis: names.basis,
    })
}
