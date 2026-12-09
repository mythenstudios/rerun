//! The "Advanced" section of the game page (ADR 0029, plan P5-OE "UI"): the user's own CPU rule,
//! launch method, priority and compatibility flags, collapsed at the foot of the page, below the
//! fixes and above the shared preview. Pure: typed `flow` values and a [`Lang`] in, plain structs
//! with every string localized out. Nothing here changes a system; the form is turned into one
//! [`Manual`] that joins the picks and the option values in one `flow::Selection`, one preview
//! and one Apply (rule 5), and the engine checks it again.
//!
//! The rules of the section, all from the core's data:
//! - the form's own check is [`Manual::check`] (what Rerun refuses is said inline before any
//!   plan: a method alone, a rule that limits nothing); the launcher case is the core's
//!   `prim::allowed`; the live readout of what the rule selects on this PC is the core's
//!   `flow::rule_view`, asked of the worker and shown as it answers (nothing is computed here);
//! - the live own settings (`AdvancedView::live`) fill the form: the launch part is shown and may
//!   be replaced (the preview warns), live flags are shown checked and cannot be unchecked (they
//!   are taken back by undoing their change);
//! - the launch part is exclusive with a chosen fix that sets a CPU rule, the flags with a chosen
//!   fix that sets flags for the same program, and both are locked with the reason while the
//!   anti-cheat rule applies; a locked part stays as it is in the form, is not part of the plan
//!   and comes back when the fix is unticked;
//! - the CPU limit is a rule or the user's own pick of processors (ADR 0033, slice K-3): a radio
//!   choice, the values of both sides kept for the session; the pick is made on the map
//!   ([`super::pickmap`]) with its quick picks, a pick is one processor group, and the readout of
//!   a pick is the core's pure `flow::pick_view` on the topology the window already has;
//! - what the launcher case or a kept `run` forbids (a soft rule, a priority, the method
//!   `watch`) is disabled with the reason, and dropped from the form when it becomes forbidden.
//!
//! A game without a matched Topo (slice E-1b, [`AdvancedVm::of_candidates`]) has the same section
//! with two more choices, the main program and the program Steam starts, both from the
//! candidates the core listed (never a free text field), and the hint of the last start
//! (`flow::SteamStart`: offered as a button only when the core offers it, else the honest limit).
//! The form's view of the game is then the core's candidates view as an [`AdvancedView`] whose
//! main program is the one the form chose; the same locks apply.

use std::borrow::Cow;
use std::collections::BTreeSet;

use rerun_core::escape::{self, Shown};
use rerun_core::flow::{
    AdvancedStart, AdvancedView, Bitness, BlockName, CandidatesView, CpuMapView, SteamStart,
    cpu_layout, cpu_map, pick_from_rule, pick_view,
};
use rerun_core::hw::CpuTopology;
use rerun_core::hw::cpu_names::{self, CpuNames};
use rerun_core::journal::TxnId;
use rerun_core::path::RelPath;
use rerun_core::plan::{Manual, ManualError, ManualExe, ManualLaunch, ManualMethod};
use rerun_core::policy::registry::TokenName;
use rerun_core::prim::{
    CpuPickSpec, CpuRuleSpec, ExcludeFirstSpec, LayoutText, MachineView, MachineWhy, ModeSpec,
    PreferL3Spec, PreferSpec, PrioritySpec, allowed,
};
use rerun_core::sys::CpuFacts;

use super::pickmap::{self, MapCtx, MapRender, PickAction, Sel};
use super::write::TextLine;
use crate::text::{Lang, Msg, t};

fn tx(lang: Lang, m: Msg) -> String {
    t(lang, m).into_owned()
}

/// The Advanced section of a game page: what the core said (`None`: no matched Topo, no section)
/// and the language its words are in.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdvancedVm {
    /// The core's view of the section (for a game without a Topo: made from [`Self::own`]).
    pub view: Option<AdvancedView>,
    /// A game without a matched Topo: what `flow::candidates` said (slice E-1b).
    pub own: Option<CandidatesView>,
    /// The page's language.
    pub lang: Lang,
    /// The processors of this PC as the worker read them once (`Event::Topology`; the window
    /// sets it on the page, never the page's builder): the map, its readout and the pick's
    /// checks are made from it. `None` until it has come.
    pub topology: Option<Result<CpuTopology, String>>,
    /// The structure facts that came with them (`None`: not read yet or unreadable, so the
    /// blocks have neutral names; display only, ADR 0010 amendment P5-CPUNAMES).
    pub facts: Option<CpuFacts>,
}

impl Default for AdvancedVm {
    fn default() -> Self {
        Self {
            view: None,
            own: None,
            lang: Lang::En,
            topology: None,
            facts: None,
        }
    }
}

/// The most programs one group of choices lists (the walk finds at most 64); a program that is
/// chosen is listed even beyond it.
const OWN_SHOWN: usize = 16;

impl AdvancedVm {
    /// The section of a game without a matched Topo, from the core's candidates view: the
    /// candidates are the choices of the start, the main program comes from the form.
    pub fn of_candidates(cv: &CandidatesView, lang: Lang) -> Self {
        let view = AdvancedView {
            main_exe: None,
            bitness: Bitness::X64,
            start: AdvancedStart::Choose(
                cv.candidates.exes.iter().map(|c| c.path.clone()).collect(),
            ),
            default_method: cv.default_method,
            anti_cheat: cv.anti_cheat,
            kept_run: cv.kept_run,
            rule_txn: cv.rule_txn,
            tokens: cv.tokens,
            live: cv.live.clone(),
            logical: cv.logical,
            steps: cv.steps.clone(),
            hybrid: cv.hybrid,
            cpu_name: cv.cpu_name.clone(),
            live_pick_stale: cv.live_pick_stale,
        };
        Self {
            view: Some(view),
            own: Some(cv.clone()),
            lang,
            topology: None,
            facts: None,
        }
    }

    /// The map of this PC's processors for a program of the view's bitness (`None` until the
    /// processors are known, or when they are unreadable or invalid).
    fn map_in(&self, v: &AdvancedView) -> Option<CpuMapView> {
        match &self.topology {
            Some(Ok(t)) => cpu_map(t, self.facts.as_ref(), v.bitness).ok(),
            _ => None,
        }
    }

    /// The core's view as the form sees it: for a game without a Topo with the main program and
    /// its bitness the form chose.
    fn seen(&self, form: &Form) -> Option<Cow<'_, AdvancedView>> {
        let v = self.view.as_ref()?;
        let Some(o) = &self.own else {
            return Some(Cow::Borrowed(v));
        };
        let mut v = v.clone();
        v.bitness = form
            .main
            .as_ref()
            .and_then(|m| o.bitness(m))
            .unwrap_or(Bitness::X64);
        v.main_exe = form.main.clone();
        Some(Cow::Owned(v))
    }

    /// The programs a group of choices lists: the first ones in rank order, and `chosen` when it
    /// is a candidate beyond them.
    fn listed(&self, chosen: Option<&RelPath>) -> Vec<RelPath> {
        let Some(o) = &self.own else {
            return Vec::new();
        };
        let mut out: Vec<RelPath> = o
            .candidates
            .exes
            .iter()
            .take(OWN_SHOWN)
            .map(|c| c.path.clone())
            .collect();
        if let Some(c) = chosen
            && !out.contains(c)
            && let Some(found) = o.candidates.find(c)
        {
            out.push(found.path.clone());
        }
        out
    }
}

// ---------- the form ----------

/// The fields of the form, by what a click on them means (the window sends a number pair, see
/// [`Field::from_ui`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Field {
    /// The thread limit one step down.
    ThreadsLess,
    /// The thread limit one step up (the last step is no limit).
    ThreadsMore,
    /// SMT on or off.
    Smt(bool),
    /// One cache group on or off.
    SingleL3(bool),
    /// Which cores to prefer: 0 any, 1 performance.
    Prefer(usize),
    /// What to leave out first: 0 nothing, 1 CPU 0, 2 core 0.
    Exclude(usize),
    /// 0 hard, 1 soft.
    Mode(usize),
    /// 0 like the Topo, 1 direct, 2 watch.
    Method(usize),
    /// 0 unchanged, 1 normal, 2 above normal, 3 high.
    Priority(usize),
    /// The flag at this position of the allowlist, flipped.
    Flag(usize),
    /// The program Steam starts, at this position of the choices.
    Start(usize),
    /// The main program of a game without a Topo, at this position of the choices.
    Main(usize),
    /// The program Steam started last time, offered by the core, as the start program.
    TakeSteamStart,
    /// How the CPU is limited: 0 the rule, 1 the user's own pick of processors.
    CpuMode(usize),
    /// One logical processor of the map, flipped.
    Thread {
        /// Its processor group.
        group: u16,
        /// Its index within the group.
        index: u8,
    },
    /// Quick pick: every processor of the group.
    PickAll,
    /// Quick pick: nothing.
    PickNone,
    /// Quick pick: the processors of one cache group only.
    PickBlock {
        /// Its processor group.
        group: u16,
        /// Its cache group.
        llc: u32,
    },
    /// Quick pick: one thread per core.
    PickOnePerCore,
    /// Quick pick: the performance cores only.
    PickPerformance,
    /// Quick pick: what the rule selects.
    PickFromRule,
}

impl Field {
    /// A callback of the window: `field` and `value` as `ui/advanced.slint` documents them.
    pub fn from_ui(field: i32, value: i32) -> Option<Self> {
        let i = usize::try_from(value).ok();
        Some(match field {
            0 => Self::ThreadsLess,
            1 => Self::ThreadsMore,
            2 => Self::Smt(value != 0),
            3 => Self::SingleL3(value != 0),
            4 => Self::Prefer(i?),
            5 => Self::Exclude(i?),
            6 => Self::Mode(i?),
            7 => Self::Method(i?),
            8 => Self::Priority(i?),
            9 => Self::Flag(i?),
            10 => Self::Start(i?),
            11 => Self::Main(i?),
            12 => Self::TakeSteamStart,
            13 => Self::CpuMode(i?),
            14 => Self::Thread {
                group: u16::try_from(value / 64).ok()?,
                index: u8::try_from(value % 64).ok()?,
            },
            15 => Self::PickAll,
            16 => Self::PickNone,
            17 => Self::PickBlock {
                group: u16::try_from(value / 4096).ok()?,
                llc: u32::try_from(value % 4096).ok()?,
            },
            18 => Self::PickOnePerCore,
            19 => Self::PickPerformance,
            20 => Self::PickFromRule,
            _ => return None,
        })
    }
}

/// What the selected fixes mean for the section: the first selected fix that sets a CPU rule, and
/// the first one that sets flags for the page's main program (their variant IDs).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FixSel {
    /// A selected fix sets the CPU rule.
    pub cpu: Option<String>,
    /// A selected fix sets compatibility flags for the main program.
    pub layer: Option<String>,
}

/// Why a part of the form cannot be set now.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LockWhy {
    /// A chosen fix sets the CPU rule (its ID).
    CpuFix(String),
    /// A chosen fix sets flags for the same program (its ID).
    LayerFix(String),
    /// The anti-cheat rule applies.
    AntiCheat,
    /// Steam starts a launcher: a soft rule and a priority would reach only it.
    Launcher,
    /// A live option value starts another program: `watch` does not work with it.
    Run,
    /// A game without a Topo has no program Rerun may name.
    NoProgram,
    /// The Topo's launch method has no own launch settings.
    Unavailable,
}

/// The locks of the form (module docs), from the core's pure rules.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Locks {
    /// The whole launch part (CPU rule, method, priority).
    pub launch: Option<LockWhy>,
    /// The compatibility flags.
    pub flags: Option<LockWhy>,
    /// The method `watch`.
    pub watch: Option<LockWhy>,
    /// The soft mode.
    pub soft: Option<LockWhy>,
    /// A priority.
    pub priority: Option<LockWhy>,
}

/// What the user typed into the section, and what they changed from what is live (module docs).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Form {
    /// The user changed a field since the form was filled from the live state.
    touched: bool,
    max_threads: Option<u16>,
    smt: bool,
    single_l3: bool,
    prefer_perf: bool,
    /// Carried from a live rule (the form has no control for it).
    prefer_l3: Option<PreferL3Spec>,
    exclude: Option<ExcludeFirstSpec>,
    soft: bool,
    method: Option<ManualMethod>,
    priority: Option<PrioritySpec>,
    start: Option<RelPath>,
    /// The main program of a game without a Topo (a candidate).
    main: Option<RelPath>,
    /// Flags chosen now (a flag that is live is not in here).
    flags: BTreeSet<String>,
    /// The CPU limit is the user's own pick (ADR 0033), not the rule. The values of both sides
    /// are kept while the other is chosen; only the chosen one is planned.
    pick_mode: bool,
    /// The user's own pick of processors: the live one, or what was picked on the map (`None`:
    /// nothing picked). Its layout is the one it was made on; a pick of another layout than this
    /// PC's is stale and shows nothing picked.
    pick: Option<CpuPickSpec>,
}

impl Default for Form {
    fn default() -> Self {
        Self {
            touched: false,
            max_threads: None,
            smt: true,
            single_l3: false,
            prefer_perf: false,
            prefer_l3: None,
            exclude: None,
            soft: false,
            method: None,
            priority: None,
            start: None,
            main: None,
            flags: BTreeSet::new(),
            pick_mode: false,
            pick: None,
        }
    }
}

/// What the form asks the worker to plan: the own settings, or what is wrong with them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Input {
    /// The settings to plan (`None`: nothing to plan, or a problem).
    pub manual: Option<Manual>,
    /// What Rerun refuses about the form, said inline before any plan.
    pub problem: Option<Problem>,
    /// The form was cleared although a launch part is live: that means undoing its change.
    pub clearing: Option<TxnId>,
}

/// A problem of the form.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Problem {
    /// A launch part without a rule or a priority.
    NoRule,
    /// The CPU rule limits nothing.
    NoRestriction,
    /// The pick names every logical processor of this PC: it limits nothing.
    PickAll,
    /// The program Steam starts is not chosen.
    NeedsStart,
    /// The main program of a game without a Topo is not chosen.
    NeedsMain,
    /// Another refusal of the form's check (the core's text).
    Other(String),
}

impl Form {
    /// The form filled from what is live (a new page of the game).
    pub fn prefilled(a: &AdvancedVm) -> Self {
        let Some(v) = &a.view else {
            return Self::default();
        };
        let mut f = Self::default();
        if let Some(l) = v.live.as_ref().and_then(|x| x.manual.launch.as_ref()) {
            f.method = l.method;
            f.priority = l.priority;
            f.start = l.start.clone();
            f.pick = l.pick.clone();
            f.pick_mode = l.pick.is_some();
            if let Some(p) = &l.pick {
                f.soft = p.mode == Some(ModeSpec::Soft);
            }
            if let Some(c) = &l.cpu {
                f.max_threads = c.max_threads;
                f.smt = c.smt.unwrap_or(true);
                f.single_l3 = c.single_l3.unwrap_or(false);
                f.prefer_perf = c.prefer == Some(PreferSpec::Performance);
                f.prefer_l3 = c.prefer_l3;
                f.exclude = c.exclude_first;
                f.soft = c.mode == Some(ModeSpec::Soft);
            }
        }
        if let Some(o) = &a.own {
            // The main program: the live own settings' one, else the one the scan ranks as the
            // game's main program when it is alone, else the only candidate; the start: the live
            // profile's (a new rule without a start keeps it, so the form shows it).
            let exes = &o.candidates.exes;
            let mains: Vec<_> = exes.iter().filter(|c| c.main).collect();
            let guess = match (mains.as_slice(), exes.as_slice()) {
                ([one], _) => Some(one.path.clone()),
                ([], [one]) => Some(one.path.clone()),
                _ => None,
            };
            f.main = v
                .live
                .as_ref()
                .and_then(|x| x.manual.exe.as_ref())
                .and_then(|e| o.candidates.find(&e.main_exe))
                .map(|c| c.path.clone())
                .or(guess);
            if f.start.is_none() {
                f.start = o.live_start.clone();
            }
        }
        f
    }

    /// Keeps what the user typed on a new page of the same game (after a refresh); a form nobody
    /// touched shows what is live now (after a write: the new live state).
    pub fn keep(&mut self, a: &AdvancedVm) {
        let Some(v) = &a.view else {
            *self = Self::default();
            return;
        };
        if !self.touched {
            *self = Self::prefilled(a);
            return;
        }
        if let AdvancedStart::Choose(list) = &v.start {
            if self.start.as_ref().is_some_and(|s| !list.contains(s)) {
                self.start = None;
            }
            if a.own.is_none() || self.main.as_ref().is_some_and(|m| !list.contains(m)) {
                self.main = None;
            }
        } else {
            self.start = None;
            self.main = None;
        }
        let live: Vec<&str> = v
            .live
            .iter()
            .flat_map(|l| l.flags.iter().map(|(t, _)| t.as_str()))
            .collect();
        self.flags
            .retain(|f| v.tokens.contains(&f.as_str()) && !live.contains(&f.as_str()));
    }

    /// The CPU rule the form plans: the fields' rule while the CPU limit is the rule (`None`: no
    /// field limits anything or is set, or the limit is the user's own pick).
    pub fn cpu(&self) -> Option<CpuRuleSpec> {
        if self.pick_mode {
            return None;
        }
        self.rule_fields()
    }

    /// The pick the form plans: the user's own pick while the CPU limit is the pick, in the
    /// form's mode.
    fn pick_part(&self) -> Option<CpuPickSpec> {
        if !self.pick_mode {
            return None;
        }
        self.pick.clone().map(|mut p| {
            p.mode = self.soft.then_some(ModeSpec::Soft);
            p
        })
    }

    /// The rule the fields describe, whichever side is chosen ("start from the rule").
    fn rule_fields(&self) -> Option<CpuRuleSpec> {
        let set = self.max_threads.is_some()
            || !self.smt
            || self.single_l3
            || self.prefer_perf
            || self.prefer_l3.is_some()
            || self.exclude.is_some()
            || self.soft;
        set.then(|| CpuRuleSpec {
            max_threads: self.max_threads,
            prefer: self.prefer_perf.then_some(PreferSpec::Performance),
            single_l3: self.single_l3.then_some(true),
            prefer_l3: self.prefer_l3,
            smt: (!self.smt).then_some(false),
            mode: self.soft.then_some(ModeSpec::Soft),
            exclude_first: self.exclude,
            report_cores: None,
        })
    }

    fn launch_part(&self, v: &AdvancedView) -> Option<ManualLaunch> {
        let cpu = self.cpu();
        let pick = self.pick_part();
        if cpu.is_none() && pick.is_none() && self.priority.is_none() && self.method.is_none() {
            return None;
        }
        Some(ManualLaunch {
            method: self.method,
            start: match v.start {
                AdvancedStart::Choose(_) => self.start.clone(),
                _ => None,
            },
            cpu,
            priority: self.priority,
            pick,
        })
    }

    /// The processors picked on `map`: the form's pick when it was made on this layout, else
    /// nothing (a stale pick shows nothing picked and is replaced by the first click).
    fn sel(&self, map: &CpuMapView) -> Sel {
        match &self.pick {
            Some(p) if p.layout.0 == map.layout => Sel {
                group: p.group,
                set: p.processors.iter().copied().collect(),
            },
            _ => Sel::default(),
        }
    }

    /// A click or a quick pick on the map of `a`.
    fn pick_act(&mut self, a: &AdvancedVm, v: &AdvancedView, action: PickAction) {
        let Some(map) = a.map_in(v) else {
            return;
        };
        let next = pickmap::act(&map, &self.sel(&map), action);
        self.pick = (!next.set.is_empty()).then(|| CpuPickSpec {
            group: next.group,
            processors: next.set.into_iter().collect(),
            mode: None,
            layout: LayoutText(map.layout),
        });
    }

    fn method_now(&self, v: &AdvancedView) -> ManualMethod {
        self.method.unwrap_or(v.default_method)
    }

    /// The program Steam starts as the form has it: the chosen one, for a game without a Topo
    /// else the main program (the core's default).
    fn start_now(&self, own: bool) -> Option<&RelPath> {
        self.start
            .as_ref()
            .or(if own { self.main.as_ref() } else { None })
    }

    /// The locks (module docs) for `fixes` selected.
    pub fn locks(&self, a: &AdvancedVm, fixes: &FixSel) -> Locks {
        match a.seen(self) {
            Some(v) => self.locks_in(a, &v, fixes),
            None => Locks::default(),
        }
    }

    fn locks_in(&self, a: &AdvancedVm, v: &AdvancedView, fixes: &FixSel) -> Locks {
        let own = a.own.is_some();
        let mut l = Locks::default();
        if matches!(v.start, AdvancedStart::Unavailable(_)) {
            l.launch = Some(LockWhy::Unavailable);
        } else if let Some(f) = &fixes.cpu {
            l.launch = Some(LockWhy::CpuFix(f.clone()));
        }
        if v.anti_cheat {
            l.flags = Some(LockWhy::AntiCheat);
            l.watch = Some(LockWhy::AntiCheat);
        } else if let Some(f) = &fixes.layer {
            l.flags = Some(LockWhy::LayerFix(f.clone()));
        }
        if own && matches!(&v.start, AdvancedStart::Choose(list) if list.is_empty()) {
            l.launch = Some(LockWhy::NoProgram);
            l.flags = Some(LockWhy::NoProgram);
        }
        if l.watch.is_none() && v.kept_run {
            l.watch = Some(LockWhy::Run);
        }
        let start_known =
            !matches!(v.start, AdvancedStart::Choose(_)) || self.start_now(own).is_some();
        if start_known {
            let ok = allowed(
                self.method_now(v),
                v.started_is_main(self.start_now(own)),
                v.kept_run,
            );
            if !ok.soft {
                l.soft = Some(LockWhy::Launcher);
            }
            if !ok.priority {
                l.priority = Some(LockWhy::Launcher);
            }
        }
        l
    }

    /// Drops what has become forbidden: the method `watch` under a lock, a soft rule or a priority
    /// the launcher case no longer allows.
    fn normalize(&mut self, a: &AdvancedVm, fixes: &FixSel) {
        let l = self.locks(a, fixes);
        if l.watch.is_some() && self.method == Some(ManualMethod::Watch) {
            self.method = None;
        }
        let l = self.locks(a, fixes);
        if l.soft.is_some() {
            self.soft = false;
        }
        if l.priority.is_some() {
            self.priority = None;
        }
    }

    /// The click on `field`: nothing when the field is locked or does not exist.
    pub fn edit(&mut self, a: &AdvancedVm, fixes: &FixSel, field: Field) {
        let Some(seen) = a.seen(self) else {
            return;
        };
        let v: &AdvancedView = &seen;
        let own = a.own.is_some();
        let l = self.locks_in(a, v, fixes);
        let launch_free = l.launch.is_none();
        // The rule's fields work while the CPU limit is the rule, the map while it is the pick.
        let rule_free = launch_free && !self.pick_mode;
        let pick_free = launch_free && self.pick_mode;
        let live_flags = |t: &str| {
            v.live
                .as_ref()
                .is_some_and(|x| x.flags.iter().any(|(f, _)| f.as_str() == t))
        };
        let before = self.clone();
        match field {
            Field::ThreadsLess if rule_free => {
                self.max_threads = match self.max_threads {
                    None => v.steps.last().copied(),
                    Some(n) => v.steps.iter().rev().find(|s| **s < n).copied().or(Some(n)),
                };
            }
            Field::ThreadsMore if rule_free => {
                self.max_threads = self
                    .max_threads
                    .and_then(|n| v.steps.iter().find(|s| **s > n).copied());
            }
            Field::Smt(on) if rule_free => self.smt = on,
            Field::SingleL3(on) if rule_free => self.single_l3 = on,
            Field::Prefer(i) if rule_free && (v.hybrid || self.prefer_perf) => {
                self.prefer_perf = i == 1;
            }
            Field::Exclude(i) if rule_free && i < 3 => {
                self.exclude = match i {
                    1 => Some(ExcludeFirstSpec::Thread),
                    2 => Some(ExcludeFirstSpec::Core),
                    _ => None,
                };
            }
            Field::Mode(i) if launch_free && (i == 0 || l.soft.is_none()) && i < 2 => {
                self.soft = i == 1;
            }
            Field::Method(i) if launch_free && i < 3 && (i != 2 || l.watch.is_none()) => {
                self.method = match i {
                    1 => Some(ManualMethod::Direct),
                    2 => Some(ManualMethod::Watch),
                    _ => None,
                };
            }
            Field::Priority(i) if launch_free && i < 4 && (i == 0 || l.priority.is_none()) => {
                self.priority = match i {
                    1 => Some(PrioritySpec::Normal),
                    2 => Some(PrioritySpec::AboveNormal),
                    3 => Some(PrioritySpec::High),
                    _ => None,
                };
            }
            Field::Flag(i) if l.flags.is_none() => {
                if let Some(tok) = v.tokens.get(i).copied()
                    && !live_flags(tok)
                    && !self.flags.remove(tok)
                {
                    self.flags.insert(tok.to_owned());
                }
            }
            Field::Start(i) if launch_free => {
                if let AdvancedStart::Choose(list) = &v.start {
                    if !own {
                        self.start = list.get(i).cloned();
                    } else if let Some(p) = a.listed(self.start_now(true)).get(i) {
                        // No position of the list changes nothing.
                        self.start = Some(p.clone());
                    }
                }
            }
            Field::Main(i) if own && l.launch != Some(LockWhy::NoProgram) => {
                if let Some(p) = a.listed(self.main.as_ref()).get(i) {
                    self.main = Some(p.clone());
                }
            }
            Field::CpuMode(i) if launch_free && i < 2 => {
                self.pick_mode = i == 1 && (self.pick.is_some() || a.map_in(v).is_some());
            }
            Field::Thread { group, index } if pick_free => {
                self.pick_act(a, v, PickAction::Toggle { group, index });
            }
            Field::PickAll if pick_free => self.pick_act(a, v, PickAction::All),
            Field::PickNone if pick_free => self.pick_act(a, v, PickAction::Clear),
            Field::PickBlock { group, llc } if pick_free => {
                self.pick_act(a, v, PickAction::Block { group, llc });
            }
            Field::PickOnePerCore if pick_free => self.pick_act(a, v, PickAction::OnePerCore),
            Field::PickPerformance if pick_free => {
                self.pick_act(a, v, PickAction::OnlyPerformance);
            }
            Field::PickFromRule if pick_free => {
                if let (Some(rule), Some(Ok(t))) = (self.rule_fields(), &a.topology)
                    && let Some(mut p) = pick_from_rule(t, &rule, v.bitness)
                {
                    // The mode is the form's one, shared with the rule.
                    p.mode = None;
                    self.pick = Some(p);
                }
            }
            Field::TakeSteamStart if launch_free => {
                if let Some(o) = &a.own
                    && let SteamStart::Candidate(p) = &o.steam_start
                {
                    self.start = Some(p.clone());
                }
            }
            _ => {}
        }
        drop(seen);
        self.normalize(a, fixes);
        if *self != before {
            self.touched = true;
        }
    }

    /// The settings to plan, or what stands in the way (module docs): the launch part only when
    /// it differs from what is live and is not locked, the flags that are not live yet and not
    /// locked.
    pub fn input(&self, a: &AdvancedVm, fixes: &FixSel) -> Input {
        let none = Input {
            manual: None,
            problem: None,
            clearing: None,
        };
        let Some(seen) = a.seen(self) else {
            return none;
        };
        let v: &AdvancedView = &seen;
        let l = self.locks_in(a, v, fixes);
        let live_launch = Self::prefilled(a).launch_part(v);
        let now = self.launch_part(v);
        let launch = if l.launch.is_none() && now != live_launch {
            now.clone()
        } else {
            None
        };
        let clearing = (l.launch.is_none() && now.is_none())
            .then(|| v.live.as_ref().and_then(|x| x.launch_txn))
            .flatten();
        let layers: Vec<TokenName> = if l.flags.is_none() {
            v.tokens
                .iter()
                .filter(|t| self.flags.contains(**t))
                .filter_map(|t| TokenName::parse(t).ok())
                .collect()
        } else {
            Vec::new()
        };
        if launch.is_none() && layers.is_empty() {
            return Input { clearing, ..none };
        }
        // A pick of every logical processor of this PC limits nothing (the planner says so too).
        if let Some(p) = launch.as_ref().and_then(|l| l.pick.as_ref())
            && let Some(Ok(t)) = &a.topology
            && cpu_layout(t).is_ok_and(|now| now == p.layout.0)
            && p.processors.len() == t.cpus.len()
        {
            return Input {
                problem: Some(Problem::PickAll),
                ..none
            };
        }
        let mut m = Manual {
            launch,
            layers,
            exe: None,
        };
        match m.check() {
            Ok(()) if a.own.is_some() => match &self.main {
                Some(main_exe) => {
                    m.exe = Some(ManualExe {
                        main_exe: main_exe.clone(),
                    });
                    Input {
                        manual: Some(m),
                        ..none
                    }
                }
                None => Input {
                    problem: Some(Problem::NeedsMain),
                    ..none
                },
            },
            Ok(())
                if matches!(v.start, AdvancedStart::Choose(_))
                    && m.launch.is_some()
                    && self.start.is_none() =>
            {
                Input {
                    problem: Some(Problem::NeedsStart),
                    ..none
                }
            }
            Ok(()) => Input {
                manual: Some(m),
                ..none
            },
            Err(e) => Input {
                problem: Some(match e {
                    ManualError::NoRule => Problem::NoRule,
                    ManualError::NoRestriction => Problem::NoRestriction,
                    other => Problem::Other(other.to_string()),
                }),
                ..none
            },
        }
    }

    /// What the live readout asks the worker: the rule and the program's bitness (`None`: no
    /// rule to show, or the launch part is locked).
    pub fn readout_rule(&self, a: &AdvancedVm, fixes: &FixSel) -> Option<(CpuRuleSpec, Bitness)> {
        let v = a.seen(self)?;
        if self.locks_in(a, &v, fixes).launch.is_some() {
            return None;
        }
        self.cpu().map(|c| (c, v.bitness))
    }
}

/// Whether the worker takes `m` with `picks` on page `g`: the locks of the section hold in the
/// worker too, whatever a caller sends (the core checks the plan again).
pub fn manual_offered(g: &super::GameVm, picks: &[rerun_core::plan::Pick], m: &Manual) -> bool {
    let Some(v) = &g.advanced.view else {
        return false;
    };
    let picked = || {
        g.fixes
            .iter()
            .filter(|f| picks.iter().any(|p| p.variant == f.key))
    };
    if m.check().is_err() {
        return false;
    }
    // A game without a Topo plans with its main program and a start, both candidates now; with a
    // Topo the plan names none (the core checks again).
    match (&g.advanced.own, &m.exe) {
        (None, None) => {}
        (Some(o), Some(e)) => {
            let start_ok = m
                .launch
                .as_ref()
                .and_then(|l| l.start.as_ref())
                .is_none_or(|s| o.candidates.find(s).is_some());
            if o.candidates.find(&e.main_exe).is_none() || !start_ok {
                return false;
            }
        }
        _ => return false,
    }
    if let Some(l) = &m.launch {
        let watch = l.method == Some(ManualMethod::Watch);
        if matches!(v.start, AdvancedStart::Unavailable(_))
            || picked().any(|f| f.sets_rule)
            || (watch && (v.anti_cheat || v.kept_run))
        {
            return false;
        }
    }
    if !m.layers.is_empty()
        && (v.anti_cheat
            || picked().any(|f| f.layer_exes.iter().any(|e| v.is_main(e)))
            || m.layers.iter().any(|t| !v.tokens.contains(&t.as_str())))
    {
        return false;
    }
    true
}

// ---------- the section as it is drawn ----------

/// One choice of a group of the section.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChoiceRender {
    /// The accessible name, "<group>: <value>".
    pub name: String,
    /// What the button says (a path of the game is escaped).
    pub label: Shown<'static>,
    /// It is the checked one.
    pub checked: bool,
    /// It can be chosen.
    pub enabled: bool,
}

/// A group of radio-style choices.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GroupRender {
    /// The group's name (a radio group for a screen reader).
    pub label: String,
    /// The choices.
    pub choices: Vec<ChoiceRender>,
    /// Why the group cannot be set, or what to know.
    pub note: Option<TextLine>,
}

/// A switch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SwitchRender {
    /// The accessible name and the label.
    pub label: String,
    /// What it does (the accessible description).
    pub desc: String,
    /// It is on.
    pub checked: bool,
    /// It can be switched.
    pub enabled: bool,
    /// Why it cannot (or that it is live).
    pub note: Option<TextLine>,
}

/// The thread limit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ThreadsRender {
    /// The accessible name of the group.
    pub label: String,
    /// "No limit" or "8 threads".
    pub value: String,
    /// The names of the two buttons.
    pub less: String,
    /// The more button's name.
    pub more: String,
    /// The buttons can be used.
    pub less_on: bool,
    /// The more button can be used.
    pub more_on: bool,
}

/// What the last start says about the program Steam starts (a game without a Topo): a label, the
/// program as its own element (untrusted, escaped), and either the button that takes it as the
/// start (only when the core offers it) or the honest limit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SteamRender {
    /// "Steam starts".
    pub prefix: String,
    /// The program's name or path (escaped; never part of a sentence).
    pub name: Shown<'static>,
    /// The button that takes it, when the core offers it and it is not the start already.
    pub take: Option<String>,
    /// "Rerun cannot tell which program Steam starts."
    pub limit: Option<String>,
}

/// The whole section as it is drawn now.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdvancedRender {
    /// The section is shown (a matched Topo).
    pub available: bool,
    /// The accessible name of the button that opens it.
    pub name: String,
    /// The heading.
    pub title: String,
    /// What the section is.
    pub intro: String,
    /// "Active: own rule (change No. 5)".
    pub active: Option<String>,
    /// The Topo's launch has no own launch settings.
    pub unavailable: Option<String>,
    /// The CPU limit's heading.
    pub cpu_heading: String,
    /// The CPU limit is the user's own pick: the map, not the rule's fields.
    pub pick_mode: bool,
    /// The choice between the rule and the own pick.
    pub cpu_mode: GroupRender,
    /// The map of the processors (the own pick is chosen and the processors are known).
    pub map: Option<MapRender>,
    /// Why the whole launch part is locked.
    pub launch_note: Option<TextLine>,
    /// The thread limit.
    pub threads: ThreadsRender,
    /// SMT.
    pub smt: SwitchRender,
    /// One cache group.
    pub l3: SwitchRender,
    /// Prefer performance cores: only on a PC that has them.
    pub prefer: Option<GroupRender>,
    /// What to leave out first.
    pub exclude: GroupRender,
    /// Hard or soft.
    pub mode: GroupRender,
    /// The launch method.
    pub method: GroupRender,
    /// The priority.
    pub priority: GroupRender,
    /// The heading of the flags.
    pub flags_label: String,
    /// The flags.
    pub flags: Vec<SwitchRender>,
    /// Why the flags are locked.
    pub flags_note: Option<TextLine>,
    /// The program Steam starts (a Topo that names none, or no Topo).
    pub start: Option<GroupRender>,
    /// Why the program is asked.
    pub start_desc: String,
    /// The main program (a game without a Topo).
    pub main: Option<GroupRender>,
    /// What the main program is for.
    pub main_desc: String,
    /// The choices of programs are cut at a number: how many are shown of how many.
    pub more: Option<String>,
    /// What the last start says about Steam's launch entry (a game without a Topo).
    pub steam: Option<SteamRender>,
    /// What is wrong with the form.
    pub problem: Option<TextLine>,
    /// The own rule replaces the rule of a live change.
    pub replaces: Option<String>,
    /// The form was cleared although a launch part is live: what that means, with the button.
    pub undo_hint: Option<(String, String, TxnId)>,
    /// The readout's heading.
    pub read_title: String,
}

fn lock_note(why: &LockWhy, lang: Lang) -> TextLine {
    match why {
        LockWhy::CpuFix(id) => TextLine::named(
            format!("{} ", tx(lang, Msg::AdvLockCpuFix)),
            escape::text(id).into_owned(),
            "",
        ),
        LockWhy::LayerFix(id) => TextLine::named(
            format!("{} ", tx(lang, Msg::AdvLockLayerFix)),
            escape::text(id).into_owned(),
            "",
        ),
        LockWhy::AntiCheat => TextLine::text(tx(lang, Msg::AdvLockAntiCheat)),
        LockWhy::Launcher => TextLine::text(tx(lang, Msg::AdvLockLauncher)),
        LockWhy::Run => TextLine::text(tx(lang, Msg::AdvLockRun)),
        LockWhy::Unavailable => TextLine::text(tx(lang, Msg::AdvUnavailable)),
        LockWhy::NoProgram => TextLine::text(tx(lang, Msg::AdvOwnNoExe)),
    }
}

fn group(
    lang: Lang,
    label: Msg,
    items: Vec<(String, bool, bool)>,
    note: Option<TextLine>,
) -> GroupRender {
    let label = tx(lang, label);
    GroupRender {
        choices: items
            .into_iter()
            .map(|(value, checked, enabled)| ChoiceRender {
                name: format!("{label}: {value}"),
                label: escape::text(&value).into_owned(),
                checked,
                enabled,
            })
            .collect(),
        label,
        note,
    }
}

/// The label and the description of a compatibility flag; a token this version has no words for
/// shows as itself (escaped).
fn flag_words(token: &str, lang: Lang) -> (String, String) {
    match token {
        "DISABLEDXMAXIMIZEDWINDOWEDMODE" => (tx(lang, Msg::AdvFlagFso), token.to_owned()),
        "HIGHDPIAWARE" => (tx(lang, Msg::AdvFlagDpi), token.to_owned()),
        other => (
            escape::text(other).to_string(),
            escape::text(other).to_string(),
        ),
    }
}

impl AdvancedVm {
    /// The section as it is drawn for `form` with `fixes` selected.
    pub fn render(&self, form: &Form, fixes: &FixSel) -> AdvancedRender {
        let lang = self.lang;
        let Some(seen) = self.seen(form) else {
            return AdvancedRender::empty(lang);
        };
        let v: &AdvancedView = &seen;
        let own = self.own.as_ref();
        let l = form.locks_in(self, v, fixes);
        let launch_free = l.launch.is_none();
        let input = form.input(self, fixes);
        let live_flag = |t: &str| {
            v.live
                .as_ref()
                .and_then(|x| x.flags.iter().find(|(f, _)| f.as_str() == t))
                .map(|(_, txn)| *txn)
        };
        let threads = {
            let less_on = launch_free
                && match form.max_threads {
                    None => !v.steps.is_empty(),
                    Some(n) => v.steps.iter().any(|s| *s < n),
                };
            ThreadsRender {
                label: tx(lang, Msg::AdvThreads),
                value: match form.max_threads {
                    None => tx(lang, Msg::AdvThreadsNone),
                    Some(n) => tx(lang, Msg::AdvThreadsValue { n: u32::from(n) }),
                },
                less: tx(lang, Msg::AdvThreadsLess),
                more: tx(lang, Msg::AdvThreadsMore),
                less_on,
                more_on: launch_free && form.max_threads.is_some(),
            }
        };
        let switch = |label: Msg, desc: Msg, checked: bool| SwitchRender {
            label: tx(lang, label),
            desc: tx(lang, desc),
            checked,
            enabled: launch_free,
            note: None,
        };
        let prefer = (v.hybrid || form.prefer_perf).then(|| {
            group(
                lang,
                Msg::AdvPrefer,
                vec![
                    (tx(lang, Msg::AdvPreferAny), !form.prefer_perf, launch_free),
                    (tx(lang, Msg::AdvPreferPerf), form.prefer_perf, launch_free),
                ],
                None,
            )
        });
        let map = form.pick_mode.then(|| self.map_in(v)).flatten().map(|m| {
            let sel = form.sel(&m);
            let from_rule = form
                .rule_fields()
                .zip(self.topology.as_ref().and_then(|t| t.as_ref().ok()))
                .and_then(|(r, t)| pick_from_rule(t, &r, v.bitness))
                .is_some();
            pickmap::render(
                &m,
                &MapCtx {
                    lang,
                    cpu_name: v.cpu_name.as_deref(),
                    free: launch_free,
                    sel: &sel,
                    from_rule,
                },
            )
        });
        let pick_possible = form.pick.is_some() || self.map_in(v).is_some();
        let cpu_mode = group(
            lang,
            Msg::AdvCpuMode,
            vec![
                (tx(lang, Msg::AdvCpuModeRule), !form.pick_mode, launch_free),
                (
                    tx(lang, Msg::AdvCpuModePick),
                    form.pick_mode,
                    launch_free && pick_possible,
                ),
            ],
            (!pick_possible && launch_free)
                .then(|| TextLine::text(tx(lang, Msg::AdvPickNoTopology))),
        );
        let exclude = group(
            lang,
            Msg::AdvExclude,
            vec![
                (
                    tx(lang, Msg::AdvExcludeNone),
                    form.exclude.is_none(),
                    launch_free,
                ),
                (
                    tx(lang, Msg::AdvExcludeThread),
                    form.exclude == Some(ExcludeFirstSpec::Thread),
                    launch_free,
                ),
                (
                    tx(lang, Msg::AdvExcludeCore),
                    form.exclude == Some(ExcludeFirstSpec::Core),
                    launch_free,
                ),
            ],
            None,
        );
        let mode = group(
            lang,
            Msg::AdvMode,
            vec![
                (tx(lang, Msg::AdvModeHard), !form.soft, launch_free),
                (
                    tx(lang, Msg::AdvModeSoft),
                    form.soft,
                    launch_free && l.soft.is_none(),
                ),
            ],
            l.soft
                .as_ref()
                .filter(|_| launch_free)
                .map(|w| lock_note(w, lang)),
        );
        let method = group(
            lang,
            Msg::AdvMethod,
            vec![
                (
                    tx(
                        lang,
                        Msg::AdvMethodTopo {
                            watch: v.default_method == ManualMethod::Watch,
                        },
                    ),
                    form.method.is_none(),
                    launch_free,
                ),
                (
                    tx(lang, Msg::AdvMethodDirect),
                    form.method == Some(ManualMethod::Direct),
                    launch_free,
                ),
                (
                    tx(lang, Msg::AdvMethodWatch),
                    form.method == Some(ManualMethod::Watch),
                    launch_free && l.watch.is_none(),
                ),
            ],
            l.watch
                .as_ref()
                .filter(|_| launch_free)
                .map(|w| lock_note(w, lang)),
        );
        let prio = |p: Option<PrioritySpec>| form.priority == p;
        let priority = group(
            lang,
            Msg::AdvPriority,
            vec![
                (tx(lang, Msg::AdvPrioNone), prio(None), launch_free),
                (
                    tx(lang, Msg::AdvPrioNormal),
                    prio(Some(PrioritySpec::Normal)),
                    launch_free && l.priority.is_none(),
                ),
                (
                    tx(lang, Msg::AdvPrioAbove),
                    prio(Some(PrioritySpec::AboveNormal)),
                    launch_free && l.priority.is_none(),
                ),
                (
                    tx(lang, Msg::AdvPrioHigh),
                    prio(Some(PrioritySpec::High)),
                    launch_free && l.priority.is_none(),
                ),
            ],
            l.priority
                .as_ref()
                .filter(|_| launch_free)
                .map(|w| lock_note(w, lang)),
        );
        let flags = v
            .tokens
            .iter()
            .map(|tok| {
                let (label, desc) = flag_words(tok, lang);
                let live = live_flag(tok);
                SwitchRender {
                    label,
                    desc,
                    checked: live.is_some() || form.flags.contains(*tok),
                    enabled: l.flags.is_none() && live.is_none(),
                    note: live
                        .map(|txn| TextLine::text(tx(lang, Msg::AdvFlagActive { n: txn.seq() }))),
                }
            })
            .collect();
        let start = match &v.start {
            AdvancedStart::Choose(list) => {
                // The path is the untrusted part: its own element, never in a sentence.
                let item = |p: &RelPath, checked: bool, on: bool| {
                    (escape::path(p.as_str()).to_string(), checked, on)
                };
                let items = if own.is_some() {
                    let now = form.start_now(true);
                    self.listed(now)
                        .iter()
                        .map(|p| item(p, now == Some(p), launch_free))
                        .collect()
                } else {
                    list.iter()
                        .map(|p| item(p, form.start.as_ref() == Some(p), launch_free))
                        .collect()
                };
                Some(group(lang, Msg::AdvStart, items, None))
            }
            _ => None,
        };
        let main = own.map(|_| {
            group(
                lang,
                Msg::AdvOwnMain,
                self.listed(form.main.as_ref())
                    .iter()
                    .map(|p| {
                        (
                            escape::path(p.as_str()).to_string(),
                            form.main.as_ref() == Some(p),
                            l.launch != Some(LockWhy::NoProgram),
                        )
                    })
                    .collect(),
                None,
            )
        });
        let more = own
            .map(|o| o.candidates.exes.len())
            .filter(|n| *n > OWN_SHOWN)
            .map(|n| {
                tx(
                    lang,
                    Msg::AdvOwnMore {
                        shown: u32::try_from(OWN_SHOWN).unwrap_or(u32::MAX),
                        n: u32::try_from(n).unwrap_or(u32::MAX),
                    },
                )
            });
        let steam = own.and_then(|o| match &o.steam_start {
            SteamStart::Unknown => None,
            SteamStart::Candidate(p) => Some(SteamRender {
                prefix: tx(lang, Msg::AdvOwnSteamStarts),
                name: escape::path(p.as_str()).into_owned(),
                take: (launch_free && form.start_now(true) != Some(p))
                    .then(|| tx(lang, Msg::AdvOwnTake)),
                limit: None,
            }),
            // The core's name is escaped already (escaping is idempotent).
            SteamStart::NotCandidate(name) => Some(SteamRender {
                prefix: tx(lang, Msg::AdvOwnSteamOther),
                name: escape::path(name).into_owned(),
                take: None,
                limit: Some(tx(lang, Msg::AdvOwnLimit)),
            }),
        });
        AdvancedRender {
            available: true,
            name: tx(lang, Msg::AdvName),
            title: tx(lang, Msg::AdvTitle),
            intro: tx(
                lang,
                if own.is_some() {
                    Msg::AdvOwnIntro
                } else {
                    Msg::AdvIntro
                },
            ),
            active: v.live.as_ref().map(|x| {
                tx(
                    lang,
                    Msg::AdvActive {
                        n: x.launch_txn.unwrap_or(x.txn).seq(),
                    },
                )
            }),
            unavailable: match (&v.start, &l.launch) {
                (AdvancedStart::Unavailable(_), _) => Some(tx(lang, Msg::AdvUnavailable)),
                (_, Some(LockWhy::NoProgram)) => Some(tx(lang, Msg::AdvOwnNoExe)),
                _ => None,
            },
            cpu_heading: tx(lang, Msg::AdvCpuHeading),
            pick_mode: form.pick_mode,
            cpu_mode,
            map,
            launch_note: l
                .launch
                .as_ref()
                .filter(|w| !matches!(w, LockWhy::Unavailable | LockWhy::NoProgram))
                .map(|w| lock_note(w, lang)),
            threads,
            smt: switch(Msg::AdvSmt, Msg::AdvSmtDesc, form.smt),
            l3: switch(Msg::AdvL3, Msg::AdvL3Desc, form.single_l3),
            prefer,
            exclude,
            mode,
            method,
            priority,
            flags_label: tx(lang, Msg::AdvFlags),
            flags,
            flags_note: l
                .flags
                .as_ref()
                .filter(|w| **w != LockWhy::NoProgram)
                .map(|w| lock_note(w, lang)),
            start,
            start_desc: tx(
                lang,
                if own.is_some() {
                    Msg::AdvOwnStartDesc
                } else {
                    Msg::AdvStartDesc
                },
            ),
            main,
            main_desc: tx(lang, Msg::AdvOwnMainDesc),
            more,
            steam,
            problem: input.problem.as_ref().map(|p| problem_line(p, lang)),
            replaces: input
                .manual
                .as_ref()
                .filter(|m| m.launch.is_some())
                .and(v.rule_txn)
                .map(|txn| tx(lang, Msg::AdvReplaces { n: txn.seq() })),
            undo_hint: input.clearing.map(|txn| {
                (
                    tx(lang, Msg::AdvUndoHint { n: txn.seq() }),
                    tx(lang, Msg::OptUndoBtn { n: txn.seq() }),
                    txn,
                )
            }),
            read_title: tx(lang, Msg::AdvReadTitle),
        }
    }

    /// The first thing the readout says when no rule is asked of the worker: nothing limited, or
    /// the launch part is a chosen fix's.
    pub fn readout_local(&self, form: &Form, fixes: &FixSel) -> Option<ReadoutVm> {
        let v = self.seen(form)?;
        let l = form.locks_in(self, &v, fixes);
        let m = if l.launch.is_some() {
            Msg::AdvReadLocked
        } else if form.pick_mode {
            return self.pick_readout(form, &v);
        } else if form.cpu().is_none() {
            Msg::AdvReadNoRule
        } else {
            return None;
        };
        Some(ReadoutVm {
            line: tx(self.lang, m),
            detail: None,
            note: None,
        })
    }
}

impl AdvancedVm {
    /// What the own pick selects on this PC, from the topology the window has (`None` until it
    /// has come, and then only the core's early word that the live pick no longer fits).
    fn pick_readout(&self, form: &Form, v: &AdvancedView) -> Option<ReadoutVm> {
        let word = |m: Msg| ReadoutVm {
            line: tx(self.lang, m),
            detail: None,
            note: None,
        };
        let Some(topo) = &self.topology else {
            return (v.live_pick_stale && form.pick.is_some()).then(|| word(Msg::AdvReadPickStale));
        };
        match (topo, form.pick_part()) {
            (Err(why), _) => Some(ReadoutVm {
                line: tx(self.lang, Msg::AdvReadTopology),
                detail: Some(escape::text(why).into_owned()),
                note: None,
            }),
            (Ok(_), None) => Some(word(Msg::AdvReadPickNone)),
            (Ok(_), Some(spec)) => Some(readout(
                &pick_view(topo, &spec, v.bitness),
                self.lang,
                names_of(topo, self.facts.as_ref()).as_ref(),
            )),
        }
    }
}

fn problem_line(p: &Problem, lang: Lang) -> TextLine {
    match p {
        Problem::NoRule => TextLine::text(tx(lang, Msg::AdvErrNoRule)),
        Problem::NoRestriction => TextLine::text(tx(lang, Msg::AdvErrNoRestriction)),
        Problem::PickAll => TextLine::text(tx(lang, Msg::AdvErrPickAll)),
        Problem::NeedsStart => TextLine::text(tx(lang, Msg::AdvNeedsStart)),
        Problem::NeedsMain => TextLine::text(tx(lang, Msg::AdvNeedsMain)),
        Problem::Other(s) => TextLine::named(
            format!("{} ", tx(lang, Msg::AdvErrOther)),
            escape::text(s).into_owned(),
            "",
        ),
    }
}

impl AdvancedRender {
    fn empty(lang: Lang) -> Self {
        let g = |label: Msg| GroupRender {
            label: tx(lang, label),
            choices: Vec::new(),
            note: None,
        };
        let sw = |label: Msg| SwitchRender {
            label: tx(lang, label),
            desc: String::new(),
            checked: false,
            enabled: false,
            note: None,
        };
        Self {
            available: false,
            name: tx(lang, Msg::AdvName),
            title: tx(lang, Msg::AdvTitle),
            intro: String::new(),
            active: None,
            unavailable: None,
            cpu_heading: String::new(),
            pick_mode: false,
            cpu_mode: g(Msg::AdvCpuMode),
            map: None,
            launch_note: None,
            threads: ThreadsRender {
                label: tx(lang, Msg::AdvThreads),
                value: String::new(),
                less: String::new(),
                more: String::new(),
                less_on: false,
                more_on: false,
            },
            smt: sw(Msg::AdvSmt),
            l3: sw(Msg::AdvL3),
            prefer: None,
            exclude: g(Msg::AdvExclude),
            mode: g(Msg::AdvMode),
            method: g(Msg::AdvMethod),
            priority: g(Msg::AdvPriority),
            flags_label: String::new(),
            flags: Vec::new(),
            flags_note: None,
            start: None,
            start_desc: String::new(),
            main: None,
            main_desc: String::new(),
            more: None,
            steam: None,
            problem: None,
            replaces: None,
            undo_hint: None,
            read_title: String::new(),
        }
    }
}

// ---------- the live readout ----------

/// What the rule selects on this PC, in words (the core's `MachineView`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReadoutVm {
    /// "8 of 32 logical processors: cache group 0 (L3, 32 MB), cores 0-7, without SMT".
    pub line: String,
    /// The core's reason (escaped), when the processors cannot be read.
    pub detail: Option<Shown<'static>>,
    /// A 32-bit program on a large group, the processor group of a PC with several.
    pub note: Option<String>,
}

/// The core numbers as ranges: `0, 1, 2, 3, 8` as "0\u{2013}3, 8".
fn ranges(cores: &[u32]) -> String {
    let mut out: Vec<String> = Vec::new();
    let mut i = 0;
    while i < cores.len() {
        let mut j = i;
        while j + 1 < cores.len() && cores[j + 1] == cores[j] + 1 {
            j += 1;
        }
        out.push(if j > i + 1 {
            format!("{}\u{2013}{}", cores[i], cores[j])
        } else if j == i + 1 {
            format!("{}, {}", cores[i], cores[j])
        } else {
            cores[i].to_string()
        });
        i = j + 1;
    }
    out.join(", ")
}

/// The names of the blocks of `topology` from `facts` (the core's pure `hw::cpu_names`); `None`
/// when the processors could not be read. Without facts every name is neutral.
pub fn names_of(
    topology: &Result<CpuTopology, String>,
    facts: Option<&CpuFacts>,
) -> Option<CpuNames> {
    topology.as_ref().ok().map(|t| cpu_names::names(t, facts))
}

/// The core's selection as a sentence (module docs); `names` says what the block of the
/// selection's cache is called (without it the neutral "L3 group n").
pub fn readout(v: &MachineView, lang: Lang, names: Option<&CpuNames>) -> ReadoutVm {
    match &v.selection {
        Ok(s) => {
            let mut parts = Vec::new();
            if let Some((n, level, bytes)) = s.llc {
                let named = names.and_then(|x| x.blocks.get(usize::try_from(n).ok()?));
                parts.push(tx(
                    lang,
                    Msg::AdvReadCache {
                        name: named.map_or(BlockName::CacheGroup { level, n }, |b| b.name),
                        die: named.and_then(|b| b.die),
                        size: bytes,
                    },
                ));
            }
            parts.push(format!(
                "{} {}",
                tx(
                    lang,
                    Msg::AdvReadCores {
                        one: s.cores.len() == 1
                    }
                ),
                ranges(&s.cores)
            ));
            parts.push(tx(
                lang,
                Msg::AdvReadSmt {
                    on: usize::from(s.threads) > s.cores.len(),
                },
            ));
            if v.groups > 1 {
                parts.push(tx(
                    lang,
                    Msg::AdvReadGroup {
                        n: u32::from(s.group),
                    },
                ));
            }
            let head = tx(
                lang,
                Msg::AdvReadSel {
                    threads: u32::from(s.threads),
                    of: u32::from(s.of),
                },
            );
            // LP E-cores in a hand pick (D2 b): allowed, said.
            let notes: Vec<String> = [
                v.x86_capped.then(|| tx(lang, Msg::AdvReadCap)),
                (v.low_power > 0).then(|| {
                    tx(
                        lang,
                        Msg::AdvReadPickLow {
                            n: u32::from(v.low_power),
                        },
                    )
                }),
            ]
            .into_iter()
            .flatten()
            .collect();
            ReadoutVm {
                line: format!("{head}: {}", parts.join(", ")),
                detail: None,
                note: (!notes.is_empty()).then(|| notes.join(" ")),
            }
        }
        Err(MachineWhy::NoRule) => ReadoutVm {
            line: tx(lang, Msg::AdvReadNoRule),
            detail: None,
            note: None,
        },
        // A pick that names a processor the group lacks (a hand-edited profile) selects nothing
        // here either; the map never offers one.
        Err(MachineWhy::Empty { .. } | MachineWhy::PickMissing) => ReadoutVm {
            line: tx(lang, Msg::AdvReadEmpty),
            detail: None,
            note: None,
        },
        Err(MachineWhy::LayoutChanged) => ReadoutVm {
            line: tx(lang, Msg::AdvReadPickStale),
            detail: None,
            note: None,
        },
        Err(MachineWhy::Topology(why)) => ReadoutVm {
            line: tx(lang, Msg::AdvReadTopology),
            detail: Some(escape::text(why).into_owned()),
            note: None,
        },
    }
}

// ---------- own settings as facts ----------

/// The own settings of a change as a card shows them: a heading and one line per part.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OwnVm {
    /// "Your own settings (Advanced, not checked)".
    pub title: String,
    /// "up to 8 threads, SMT off, priority above normal", "2 compatibility flags".
    pub lines: Vec<String>,
}

/// The own settings the head of a change recorded (`Plan::manual`), for its card and its history
/// entry; `None` for a change without any.
pub fn own_settings(m: Option<&Manual>, lang: Lang) -> Option<OwnVm> {
    let lines = manual_lines(m?, lang);
    (!lines.is_empty()).then(|| OwnVm {
        title: tx(lang, Msg::AdvSumTitle),
        lines,
    })
}

/// The own settings of a transaction in words, one entry per part (History cards, the card on the
/// game page): "up to 8 threads, SMT off", "priority above normal", "2 compatibility flags".
/// Rerun's words and numbers only.
pub fn manual_lines(m: &Manual, lang: Lang) -> Vec<String> {
    let mut out = Vec::new();
    if let Some(l) = &m.launch {
        let mut p = Vec::new();
        if let Some(c) = &l.cpu {
            if let Some(n) = c.max_threads {
                p.push(tx(lang, Msg::AdvSumThreads { n: u32::from(n) }));
            }
            if c.smt == Some(false) {
                p.push(tx(lang, Msg::AdvSumNoSmt));
            }
            if c.single_l3 == Some(true) {
                p.push(tx(lang, Msg::AdvSumL3));
            }
            if c.prefer == Some(PreferSpec::Performance) {
                p.push(tx(lang, Msg::AdvSumPerf));
            }
            if let Some(e) = c.exclude_first {
                p.push(tx(
                    lang,
                    Msg::AdvSumExclude {
                        core: e == ExcludeFirstSpec::Core,
                    },
                ));
            }
            if c.mode == Some(ModeSpec::Soft) {
                p.push(tx(lang, Msg::AdvSumSoft));
            }
        }
        // ADR 0033: a pick of processors (made on the map or in the CLI).
        if let Some(k) = &l.pick {
            p.push(tx(
                lang,
                Msg::AdvSumPick {
                    n: u32::try_from(k.processors.len()).unwrap_or(u32::MAX),
                },
            ));
            if k.mode == Some(ModeSpec::Soft) {
                p.push(tx(lang, Msg::AdvSumSoft));
            }
        }
        if let Some(pr) = l.priority {
            let word = match pr {
                PrioritySpec::Normal => Msg::AdvPrioNormal,
                PrioritySpec::AboveNormal => Msg::AdvPrioAbove,
                PrioritySpec::High => Msg::AdvPrioHigh,
            };
            p.push(format!(
                "{} {}",
                tx(lang, Msg::AdvSumPriority),
                tx(lang, word).to_lowercase()
            ));
        }
        if let Some(me) = l.method {
            p.push(tx(
                lang,
                Msg::AdvSumMethod {
                    watch: me == ManualMethod::Watch,
                },
            ));
        }
        if !p.is_empty() {
            out.push(p.join(", "));
        }
    }
    if !m.layers.is_empty() {
        out.push(tx(
            lang,
            Msg::AdvSumFlags {
                n: u32::try_from(m.layers.len()).unwrap_or(u32::MAX),
            },
        ));
    }
    out
}
