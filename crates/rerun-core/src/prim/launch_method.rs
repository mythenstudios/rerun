//! `launch_method` (P3-3c, ADR 0020 and ADR 0022 amendments P3-3): the launch profile of a Steam
//! game for `rerun-launch`, planned as one file op on Rerun's `<LocalAppData>\Rerun\profiles`.
//!
//! What the planner decides (plan `P3-3`, F1 to F12 with the user decisions E1 a, E2 a and the
//! review conditions):
//! - **Steam only, at the canonical path** (F4): the launch option exists only in Steam, and a
//!   game folder reached through a link or another name is refused (Steam's `argv[0]` would not
//!   be the planned start, `path_mismatch`).
//! - **`start`** is the program of Steam's launch entry, explicit in the step (E2 a: `appinfo.vdf`
//!   is not read), relative to the game folder, in the spelling stored on disk; a plain `.exe`
//!   below plain folders, none case-sensitive. The profile names it absolutely, at most
//!   [`MAX_EXE_PATH_UNITS`] UTF-16 units (F7).
//! - **`run` and `args`** (ADR 0022 and ADR 0032 amendments P5-OE, profile format 3; `direct`
//!   only): `run` is another plain `.exe` in **the same folder** as `start` (both in the spelling
//!   stored on disk, so the folders are byte for byte equal; not `start` itself), which the shim
//!   starts with the rule when Steam starts `start`; `args` are 1 to 8 arguments of the pattern
//!   `rerun_proto::profile::LaunchArg` ([`LaunchArgText`]), at most 512 bytes, appended to the
//!   command line the shim starts. A step needs at least one of `cpu`, `pick`, `priority`,
//!   `run`, `args`. Every profile is written as format 3.
//! - **The target** (P3-4 P1, P4): `direct` sets the rule on what it starts, so `target` is
//!   `run` if the step has one, else `start`. `watch` sets it on a new process of the main
//!   executable found after the start:
//!   `target` is `<game folder>\<main_exe>` in the spelling stored on disk (no field of its own:
//!   one identity, the program apply and revert ask, D4), at most [`MAX_EXE_PATH_UNITS`] units.
//! - **The launcher case** (F5, `direct` only, P3-4 P2): with the started program (`run`, else
//!   `start`) other than the main executable (folded) only a hard CPU rule is allowed: a soft
//!   rule (default CPU Sets) and a priority class reach only the started program, not the game
//!   it starts (ADR 0022 amendment P3-3, sources there). `watch` sets both on the game itself; `start` equal to the main
//!   executable is allowed there too (a stub that starts the game again; the preview says so).
//! - **Bitness** (F6, condition A8; P3-4 P3): `x86` if a program of the chain the rule reaches is
//!   i386, else `x64`: for `direct` `start` or the main executable, with `run` `run` or the
//!   main executable (`start` drops out: the shim never starts `start` under the rule then, a
//!   failed `run` falls back to Steam's command without it; `run` may still start the main
//!   executable), for `watch` the main executable alone (`start` runs
//!   unchanged; it must still be a plain `.exe`, its image is not read). A .NET "AnyCPU" image is i386 on disk and may run as x64: counted as x86,
//!   conservatively; the cost is only on a processor group of more than 32 logical processors
//!   (ADR 0022 B6). ARM64, another machine or no PE image is refused. Read through the bounded
//!   PE parser (ADR 0013).
//! - **The rule** (F8): every field of `cpu` optional, at least one given; missing fields do not
//!   restrict (`prefer: any`, `single_l3: false`, `prefer_l3` none, `smt: true`, no
//!   `max_threads`, `mode: hard`, no `exclude_first`); `max_threads` 1 to 1024; `report_cores`
//!   refused (`inproc`, phase 6); `method: auto` refused (the Topo engine chooses, phase 4).
//!   None of `cpu`, `priority`, `run` and `args` is refused (F9), and so is a second
//!   `launch_method` step.
//! - **A hand pick** (`pick`, ADR 0033; only the user's own settings): one processor group, the
//!   indices within it, the mode and the fingerprint of the layout it was made on, never with
//!   `cpu`. Planned only on the topology the front end read ([`PlanCtx::cpu`]): refused without a
//!   readable topology, on another layout, for a group this PC does not have or an index it
//!   lacks, with an index of 32 or above for an x86 chain (F6, ADR 0022 B6), and when it names
//!   every logical processor of the computer ("limits nothing"). LP E-cores are allowed (D2 b).
//!   F5 holds for a soft pick as for a soft rule. The profile holds `cpu=pick` (format 3).
//! - **`watch_timeout_s`** of every profile is [`WATCH_TIMEOUT_S`] (120, the format's largest
//!   value; the search time of `watch`, unread by the shim for `direct`; review N3, P3-4 P5), so
//!   equal rules give equal bytes, and `direct` and `watch` replace the same profile (one ID).
//! - **The profile file**: [`plan::profile_id`] of the Steam app (E1 a) below the profiles root
//!   (path from [`PlanCtx::app`] or [`PlanCtx::app_path`]); missing → `CreateFile`; the same bytes
//!   → nothing to do, and so is a file that decodes to the same profile (in practice an older
//!   format an earlier build wrote; the shim reads formats 1 to 3 alike); another plain file of at most 8 KiB
//!   with one link → `ReplaceFile` (a rest after `forget`; the revert restores it); a folder, a link, a reparse point or anything
//!   larger is refused (Rerun leaves what is not its own).
//!
//! [`on_this_machine`] is the preview's view of the rule or the pick on this computer: it reads
//! only the topology and is never part of the plan (CPU Set IDs are runtime values; the shim
//! selects at every start).

use rerun_proto::cpu::CpuTopology;
use rerun_proto::cpu::pick::{self, CpuPick, Layout, PickError};
use rerun_proto::cpu::rule::{
    Bitness, CpuRule, ExcludeFirst, Mode, Prefer, PreferL3, SelectError, Selection,
    X86_INDEX_LIMIT, select,
};
use rerun_proto::profile::{
    self as proto, LaunchArg, LaunchProfile, MAX_ARGS, MAX_ARGS_BYTES, MAX_WATCH_TIMEOUT_S, Method,
    Priority, ProfileId,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use super::compat_layer::stored_exe;
use super::{Builder, PlanCtx};
use crate::detect::pe::{Limits, Machine, open_game_exe};
use crate::escape::Shown;
use crate::fold::fold;
use crate::path::{RelPath, RootPath};
use crate::plan::{
    self, ContentRef, FileState, MAX_EXE_PATH_UNITS, MAX_INLINE_BYTES, MAX_PROFILE_OLD_BYTES, Op,
    PlanError, RootIx,
};
use crate::policy::root::GameOrigin;
use crate::sys::SysResult;
use crate::sys::fs::{Attrs, EntryKind};

/// The CPU limit of a decoded profile, a rule or a hand pick (ADR 0033), typed.
pub use rerun_proto::cpu::rule::CpuLimit;
/// The rule types a front end shows (`MachineView`).
pub use rerun_proto::cpu::rule::{Mode as RuleMode, SelectStep};
/// The method of a decoded profile, typed (`ProfileShown::decoded`; review N3).
pub use rerun_proto::profile::Method as ProfileMethod;

/// `watch_timeout_s` of every profile (review N3, P3-4 P5): the search time of `watch`, fixed
/// (no step field); the format keeps the key for `direct` too, where the shim does not read it.
/// One value, so equal rules give equal bytes.
pub const WATCH_TIMEOUT_S: u16 = MAX_WATCH_TIMEOUT_S;

/// Largest `max_threads` of a step (`docs/02-topo-format.md`).
pub const MAX_THREADS: u16 = 1024;

/// The `launch_method` step.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LaunchMethodSpec {
    /// How the game is started (`direct` or `watch`; `auto` is refused until phase 4).
    pub method: MethodSpec,
    /// The program of Steam's launch entry (what Steam starts on Play), relative to the game
    /// folder.
    pub start: RelPath,
    /// The CPU rule.
    #[serde(default)]
    pub cpu: Option<CpuRuleSpec>,
    /// The priority class.
    #[serde(default)]
    pub priority: Option<PrioritySpec>,
    /// A hand pick of logical processors instead of a rule (ADR 0033): only from the user's own
    /// settings (`ManualLaunch::pick`; a Topo cannot express it), never together with `cpu`.
    /// Not written when not given.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pick: Option<CpuPickSpec>,
    /// The program the shim starts instead of `start` (profile format 3, `direct` only): a
    /// plain `.exe` in the folder of `start`, relative to the game folder. Not written when not
    /// given.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub run: Option<RelPath>,
    /// Arguments the shim appends to the command line it starts (profile format 3, `direct`
    /// only). Not written when empty.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub args: Vec<LaunchArgText>,
}

/// One launch argument of a step (the pattern of `rerun_proto::profile::LaunchArg`, the one
/// place it lives), as text on the wire.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct LaunchArgText(LaunchArg);

impl LaunchArgText {
    /// The argument if `s` matches the pattern.
    pub fn parse(s: &str) -> Option<Self> {
        LaunchArg::parse(s).map(Self)
    }

    /// The argument.
    pub fn arg(&self) -> &LaunchArg {
        &self.0
    }

    /// The argument as text.
    pub fn as_str(&self) -> &str {
        self.0.as_str()
    }
}

impl From<LaunchArg> for LaunchArgText {
    fn from(a: LaunchArg) -> Self {
        Self(a)
    }
}

impl TryFrom<String> for LaunchArgText {
    type Error = String;

    fn try_from(s: String) -> Result<Self, Self::Error> {
        Self::parse(&s).ok_or_else(|| {
            "a launch argument starts with - or + followed by letters, digits and _ . = + -, at \
             most 64 characters"
                .to_owned()
        })
    }
}

impl From<LaunchArgText> for String {
    fn from(a: LaunchArgText) -> Self {
        a.0.as_str().to_owned()
    }
}

/// `launch_method.method`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MethodSpec {
    /// Start Steam's command in a job with the limit (ADR 0022).
    Direct,
    /// Start Steam's command unchanged, then set the rule on a new process of the main
    /// executable (ADR 0022 amendment P3-4).
    Watch,
    /// Chosen by the Topo engine (phase 4): refused.
    Auto,
}

/// A CPU rule of `docs/02-topo-format.md`: every field optional, at least one given. A field
/// that is not given is not written (the Topo bundle, ADR 0024).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CpuRuleSpec {
    /// At most this many logical processors, 1 to 1024.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_threads: Option<u16>,
    /// Default `any`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prefer: Option<PreferSpec>,
    /// Default `false`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub single_l3: Option<bool>,
    /// Default none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prefer_l3: Option<PreferL3Spec>,
    /// Default `true`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub smt: Option<bool>,
    /// Default `hard`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mode: Option<ModeSpec>,
    /// Default none (nothing excluded): keep the game off CPU 0 (`thread`) or off its whole
    /// core (`core`); ADR 0022 amendment P4-13. Not written when not given, so existing plans,
    /// Topos and index bundles keep their bytes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exclude_first: Option<ExcludeFirstSpec>,
    /// Only with `inproc` (phase 6): refused.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub report_cores: Option<u16>,
}

/// `cpu.prefer`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PreferSpec {
    /// The highest efficiency class only.
    Performance,
    /// Every class.
    Any,
}

/// `cpu.prefer_l3`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PreferL3Spec {
    /// The largest last-level cache.
    Largest,
}

/// `cpu.exclude_first`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExcludeFirstSpec {
    /// Logical processor 0 of group 0 ("CPU 0"); its SMT sibling stays.
    Thread,
    /// Every thread of the physical core that holds CPU 0.
    Core,
}

/// `cpu.mode`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ModeSpec {
    /// Job affinity.
    Hard,
    /// Default CPU Sets of the started program.
    Soft,
}

/// `priority`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PrioritySpec {
    /// `NORMAL_PRIORITY_CLASS`.
    Normal,
    /// `ABOVE_NORMAL_PRIORITY_CLASS`.
    AboveNormal,
    /// `HIGH_PRIORITY_CLASS`.
    High,
}

impl PrioritySpec {
    /// The step of a priority class a profile holds (carry-over).
    pub fn of_priority(p: Priority) -> Self {
        match p {
            Priority::Normal => Self::Normal,
            Priority::AboveNormal => Self::AboveNormal,
            Priority::High => Self::High,
        }
    }
}

impl MethodSpec {
    /// The step of a method a profile holds (carry-over).
    pub fn of_method(m: Method) -> Self {
        match m {
            Method::Direct => Self::Direct,
            Method::Watch => Self::Watch,
        }
    }
}

fn refuse(what: impl Into<String>) -> PlanError {
    PlanError::Step(format!("launch_method: {}", what.into()))
}

/// A path for messages (ADR 0016).
fn shown(s: &str) -> String {
    crate::escape::path(s).to_string()
}

impl CpuRuleSpec {
    /// The step of a rule a profile holds (ADR 0032 amendment P5-OE, carry-over): every field
    /// named, so [`Self::rule`] gives the same rule back and the profile the same bytes.
    pub fn of_rule(r: &CpuRule) -> Self {
        Self {
            max_threads: r.max_threads,
            prefer: Some(match r.prefer {
                Prefer::Performance => PreferSpec::Performance,
                Prefer::Any => PreferSpec::Any,
            }),
            single_l3: Some(r.single_l3),
            prefer_l3: r.prefer_l3.map(|PreferL3::Largest| PreferL3Spec::Largest),
            smt: Some(r.smt),
            mode: Some(match r.mode {
                Mode::Hard => ModeSpec::Hard,
                Mode::Soft => ModeSpec::Soft,
            }),
            exclude_first: r.exclude_first.map(|e| match e {
                ExcludeFirst::Thread => ExcludeFirstSpec::Thread,
                ExcludeFirst::Core => ExcludeFirstSpec::Core,
            }),
            report_cores: None,
        }
    }

    /// The rule with the defaults of F8, or why it is refused.
    pub fn rule(&self) -> Result<CpuRule, PlanError> {
        if self.report_cores.is_some() {
            return Err(refuse(
                "cpu.report_cores needs the in-process method (phase 6)",
            ));
        }
        if *self == Self::default() {
            return Err(refuse("cpu: {} restricts nothing; name at least one field"));
        }
        if let Some(n) = self.max_threads
            && !(1..=MAX_THREADS).contains(&n)
        {
            return Err(refuse("cpu.max_threads is 1 to 1024"));
        }
        Ok(CpuRule {
            max_threads: self.max_threads,
            prefer: match self.prefer {
                Some(PreferSpec::Performance) => Prefer::Performance,
                Some(PreferSpec::Any) | None => Prefer::Any,
            },
            single_l3: self.single_l3.unwrap_or(false),
            prefer_l3: self
                .prefer_l3
                .map(|PreferL3Spec::Largest| PreferL3::Largest),
            smt: self.smt.unwrap_or(true),
            mode: match self.mode {
                Some(ModeSpec::Soft) => Mode::Soft,
                Some(ModeSpec::Hard) | None => Mode::Hard,
            },
            exclude_first: self.exclude_first.map(|e| match e {
                ExcludeFirstSpec::Thread => ExcludeFirst::Thread,
                ExcludeFirstSpec::Core => ExcludeFirst::Core,
            }),
        })
    }
}

/// The fingerprint of a processor layout on the wire: exactly 16 lower-case hex digits
/// (`rerun_proto::cpu::pick::Layout`, procedure v1, ADR 0033).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct LayoutText(pub Layout);

impl TryFrom<String> for LayoutText {
    type Error = String;

    fn try_from(s: String) -> Result<Self, Self::Error> {
        Layout::from_hex(&s)
            .map(Self)
            .ok_or_else(|| "a processor layout is exactly 16 lower-case hex digits".to_owned())
    }
}

impl From<LayoutText> for String {
    fn from(l: LayoutText) -> Self {
        l.0.to_hex()
    }
}

/// A hand pick of logical processors (ADR 0033): one processor group, the indices within it,
/// hard or soft, and the fingerprint of the processor layout it was made on. Only the user's own
/// settings hold one (`ManualLaunch::pick`); the catalogue has no such field, so a Topo cannot
/// express it. The form ([`Self::form`]) is structure only; whether the processors exist, the
/// layout is this PC's and the pick limits anything is the planner's (it reads the topology).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CpuPickSpec {
    /// The processor group.
    pub group: u16,
    /// Indices within the group, ascending, each once, each below 64; 1 to 64 entries.
    pub processors: Vec<u8>,
    /// Default `hard`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mode: Option<ModeSpec>,
    /// The layout the user picked on.
    pub layout: LayoutText,
}

/// Why the form of a pick is refused (structure only, [`CpuPickSpec::form`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum PickForm {
    /// No processor.
    #[error("your own pick names no processor")]
    Empty,
    /// An index of 64 or above (a group has at most 64 logical processors).
    #[error("your own pick names a processor index of 64 or above (a group has at most 64)")]
    Index,
    /// Not ascending, or an index twice.
    #[error("your own pick does not name its processors in ascending order, each once")]
    Order,
}

impl CpuPickSpec {
    /// The step of a pick a profile holds (carry-over): every field named, so [`Self::pick`]
    /// gives the same pick back and the profile the same bytes.
    pub fn of_pick(p: &CpuPick) -> Self {
        Self {
            group: p.group,
            processors: (0..64u8).filter(|i| p.mask & (1u64 << i) != 0).collect(),
            mode: Some(match p.mode {
                Mode::Hard => ModeSpec::Hard,
                Mode::Soft => ModeSpec::Soft,
            }),
            layout: LayoutText(p.layout),
        }
    }

    /// The structure of the pick: 1 to 64 indices, ascending, each once, each below 64.
    ///
    /// # Errors
    /// [`PickForm`].
    pub fn form(&self) -> Result<(), PickForm> {
        if self.processors.is_empty() {
            return Err(PickForm::Empty);
        }
        if self.processors.iter().any(|i| *i >= 64) {
            return Err(PickForm::Index);
        }
        if self.processors.windows(2).any(|w| w[0] >= w[1]) {
            return Err(PickForm::Order);
        }
        Ok(())
    }

    /// Hard (the default) or soft.
    pub fn mode(&self) -> Mode {
        match self.mode {
            Some(ModeSpec::Soft) => Mode::Soft,
            Some(ModeSpec::Hard) | None => Mode::Hard,
        }
    }

    /// The pick as a profile holds it (group, mask, mode, layout), if its form holds.
    ///
    /// # Errors
    /// [`PickForm`].
    pub fn pick(&self) -> Result<CpuPick, PickForm> {
        self.form()?;
        Ok(CpuPick {
            group: self.group,
            mask: self.processors.iter().fold(0u64, |m, i| m | (1u64 << i)),
            mode: self.mode(),
            layout: self.layout.0,
        })
    }
}

/// The processor indices of `mask` as the CLI's `--cpus` takes them: ascending, runs of three or
/// more as `a-b`, separated by `,` (`2-15`, `0,2,4-7`).
pub fn processor_ranges(mask: u64) -> String {
    let mut out: Vec<(u8, u8)> = Vec::new();
    for i in (0..64u8).filter(|i| mask & (1u64 << i) != 0) {
        match out.last_mut() {
            Some((_, to)) if *to + 1 == i => *to = i,
            _ => out.push((i, i)),
        }
    }
    let mut words = Vec::new();
    for (a, b) in out {
        match b - a {
            0 => words.push(a.to_string()),
            1 => {
                words.push(a.to_string());
                words.push(b.to_string());
            }
            _ => words.push(format!("{a}-{b}")),
        }
    }
    words.join(",")
}

/// The logical processors of group `group` of `t` as a mask.
fn group_mask(t: &CpuTopology, group: u16) -> u64 {
    t.cpus
        .iter()
        .filter(|c| c.group == group)
        .fold(0u64, |m, c| m | (1u64 << c.index))
}

/// The planner's rules for a hand pick (ADR 0033, "Planner"), on the topology the front end read:
/// a readable topology, the same layout, a group that exists, only its processors, below index
/// 32 for an x86 chain, and not every logical processor of the computer ("limits nothing"). LP
/// E-cores are allowed (D2 b; the readout notes them).
fn check_pick(ctx: &PlanCtx<'_>, p: &CpuPick, bitness: Bitness) -> Result<(), PlanError> {
    let topo = match ctx.cpu {
        None => {
            return Err(refuse(
                "your own pick of processors needs the processors of this PC, which were not \
                 read",
            ));
        }
        Some(Err(e)) => {
            return Err(refuse(format!(
                "your own pick of processors needs the processors of this PC, which cannot be \
                 read: {}",
                crate::escape::text(e)
            )));
        }
        Some(Ok(t)) => t,
    };
    let now = pick::layout(topo).map_err(|e| {
        refuse(format!(
            "your own pick of processors needs the processors of this PC, which are not \
             valid: {e}"
        ))
    })?;
    if now != p.layout {
        return Err(refuse(format!(
            "your own pick of processors does not match the processor layout of this PC (made \
             on layout {}, this PC has {now}: another CPU, or SMT or cores switched in the \
             firmware); pick the processors again",
            p.layout
        )));
    }
    let in_group = group_mask(topo, p.group);
    if in_group == 0 {
        // `cpus` is sorted by (group, index): equal groups are adjacent.
        let mut groups: Vec<String> = topo.cpus.iter().map(|c| c.group.to_string()).collect();
        groups.dedup();
        return Err(refuse(format!(
            "processor group {} does not exist on this PC (its groups: {})",
            p.group,
            groups.join(", ")
        )));
    }
    let missing = p.mask & !in_group;
    if missing != 0 {
        return Err(refuse(format!(
            "processors {} of group {} do not exist on this PC (the group has {})",
            processor_ranges(missing),
            p.group,
            processor_ranges(in_group)
        )));
    }
    if bitness == Bitness::X86 && p.mask >> X86_INDEX_LIMIT != 0 {
        return Err(refuse(format!(
            "a 32-bit program (x86) can use processors 0 to 31 of a group only; your own pick \
             names {}",
            processor_ranges(p.mask >> X86_INDEX_LIMIT << X86_INDEX_LIMIT)
        )));
    }
    if usize::try_from(p.mask.count_ones()).ok() == Some(topo.cpus.len()) {
        return Err(refuse(
            "your own pick names every logical processor of this PC: it limits nothing (pick \
             fewer, or leave the CPU limit out)",
        ));
    }
    Ok(())
}

/// The shim's file name in Rerun's installation folder.
pub const SHIM: &str = "rerun-launch.exe";

/// The launch option for Steam, `"<install>\rerun-launch.exe" --profile <id> %command%`
/// (`install`: Rerun's installation folder, also a drive root), as text to show and copy (ADR
/// 0016). `None` if the path cannot be shown as it is (not Unicode, a quote, or a character
/// `escape::path` escapes): the escaped form would not be the path, so no option is offered. A
/// preview line; Rerun never writes it.
pub fn steam_option_text(install: &std::path::Path, id: ProfileId) -> Option<Shown<'static>> {
    let shim = install.join(SHIM);
    let shim = shim.to_str()?;
    if shim.contains('"') {
        return None;
    }
    let raw = format!("\"{shim}\" --profile {id} %command%");
    let shown = crate::escape::path(&raw).into_owned();
    (shown.as_str() == raw).then_some(shown)
}

/// The bitness of `exe` (F6): `x86` for i386, `x64` for AMD64, anything else refused.
fn bitness_of(
    game: &crate::policy::root::GameDir<'_>,
    exe: &RelPath,
) -> Result<Bitness, PlanError> {
    let pe = open_game_exe(game, exe, &Limits::DEFAULT).map_err(|e| {
        refuse(format!(
            "{}: no Windows executable ({e})",
            shown(exe.as_str())
        ))
    })?;
    match pe.headers().machine {
        Machine::X86 => Ok(Bitness::X86),
        Machine::X64 => Ok(Bitness::X64),
        Machine::Arm64 | Machine::Other(_) => Err(refuse(format!(
            "{}: neither x86 nor x64 (rerun-launch limits x86 and x64 games only)",
            shown(exe.as_str())
        ))),
    }
}

/// The path of `<LocalAppData>\Rerun` for the plan: [`PlanCtx::app`] or [`PlanCtx::app_path`].
fn app_path(ctx: &PlanCtx<'_>) -> Result<RootPath, PlanError> {
    match (ctx.app, ctx.app_path) {
        (Some(a), Some(p)) if a.path() != p => Err(refuse(
            "Rerun's folder changed while the plan was made; plan again",
        )),
        (Some(a), _) => Ok(a.path().clone()),
        (None, Some(p)) => Ok(p.clone()),
        (None, None) => Err(refuse("Rerun's folder is not known")),
    }
}

/// The op that puts `bytes` (the encoding of `profile`) at `name` below the profiles root, or
/// `None` if the file there holds them already or decodes to `profile` (module docs).
fn profile_op(
    ctx: &PlanCtx<'_>,
    name: &RelPath,
    bytes: Vec<u8>,
    profile: &LaunchProfile,
) -> Result<Option<Op>, PlanError> {
    let sha: [u8; 32] = Sha256::digest(&bytes).into();
    let content = ContentRef::Inline { bytes, sha256: sha };
    let create = |content| {
        Ok(Some(Op::CreateFile {
            root: RootIx(1),
            path: name.clone(),
            content,
            attrs: Attrs::default(),
        }))
    };
    let Some(app) = ctx.app else {
        return create(content);
    };
    let Some(dir) = app.profiles_read()? else {
        return create(content);
    };
    let Some(m) = dir.metadata(name)? else {
        return create(content);
    };
    let not_ours = |why: &str| {
        refuse(format!(
            "the profile {name} in Rerun's profiles folder {why}; Rerun leaves it as it is \
             (remove it to plan again)"
        ))
    };
    if m.kind != EntryKind::File || m.reparse.is_some() || m.restricted {
        return Err(not_ours("is a folder, a link or not readable"));
    }
    if !m.is_single_link() {
        return Err(not_ours("is hard-linked"));
    }
    if m.len > MAX_PROFILE_OLD_BYTES {
        return Err(not_ours("is larger than 8 KiB"));
    }
    let old = dir.read_limited(name, MAX_PROFILE_OLD_BYTES)?;
    let len = u64::try_from(old.len()).unwrap_or(u64::MAX);
    if len > MAX_PROFILE_OLD_BYTES {
        return Err(not_ours("is larger than 8 KiB"));
    }
    let old_sha: [u8; 32] = Sha256::digest(&old).into();
    if old_sha == sha {
        return Ok(None);
    }
    // Other bytes that decode to the same profile (in practice an older format an earlier build
    // wrote): the shim reads it alike, so it stays (no replace only for a format change).
    if proto::decode(&old).is_ok_and(|was| was == *profile) {
        return Ok(None);
    }
    Ok(Some(Op::ReplaceFile {
        root: RootIx(1),
        path: name.clone(),
        old: FileState {
            sha256: old_sha,
            len,
            attrs: m.attrs,
        },
        content,
        attrs: Attrs::default(),
    }))
}

/// Plans `spec` into `b` (module docs).
pub(crate) fn plan_into(
    spec: &LaunchMethodSpec,
    ctx: &PlanCtx<'_>,
    b: &mut Builder,
) -> Result<(), PlanError> {
    if b.launch_method {
        return Err(refuse(
            "a second launch_method step (Steam has one launch option per game)",
        ));
    }
    b.launch_method = true;
    if spec.method == MethodSpec::Auto {
        return Err(refuse(
            "method auto is chosen by the Topo engine (phase 4); name direct or watch",
        ));
    }
    if spec.cpu.is_some() && spec.pick.is_some() {
        return Err(refuse(
            "cpu and pick together: a CPU rule or your own pick of processors, not both",
        ));
    }
    if spec.cpu.is_none()
        && spec.pick.is_none()
        && spec.priority.is_none()
        && spec.run.is_none()
        && spec.args.is_empty()
    {
        return Err(refuse(
            "none of cpu, pick, priority, run and args: nothing to apply",
        ));
    }
    if (spec.run.is_some() || !spec.args.is_empty()) && spec.method != MethodSpec::Direct {
        return Err(refuse(
            "run and args need method direct (rerun-launch starts them in place of Steam's \
             program; watch starts Steam's program unchanged)",
        ));
    }
    let args: Vec<LaunchArg> = spec.args.iter().map(|a| a.arg().clone()).collect();
    if args.len() > MAX_ARGS {
        return Err(refuse(format!("more than {MAX_ARGS} args")));
    }
    if proto::args_value(&args).len() > MAX_ARGS_BYTES {
        return Err(refuse(format!(
            "the args are longer than {MAX_ARGS_BYTES} bytes together"
        )));
    }
    let rule = spec.cpu.as_ref().map(CpuRuleSpec::rule).transpose()?;
    let pick = spec
        .pick
        .as_ref()
        .map(|p| p.pick().map_err(|e| refuse(e.to_string())))
        .transpose()?;
    let mode = rule.map(|r| r.mode).or(pick.map(|p| p.mode));
    let game = ctx.game;
    let app_id = match (game.origin(), ctx.steam_app) {
        (GameOrigin::Store { .. }, Some(id)) => id,
        _ => {
            return Err(refuse(
                "only for a Steam game (the profile is used through Steam's launch option)",
            ));
        }
    };
    // F4: Steam starts the game by the library path it lists; through a link that is not the
    // canonical path the profile names.
    if game.launch_path() != Some(game.path()) {
        return Err(refuse(format!(
            "the game folder {} is reached through a link or another name; rerun-launch would \
             not recognise Steam's start path",
            shown(&game.path().to_string())
        )));
    }
    if game.info().case_sensitive {
        return Err(refuse("the game folder is case-sensitive"));
    }
    let Some(main) = ctx.main_exe else {
        return Err(refuse("needs the game's main executable"));
    };
    let start = stored_exe(game, &spec.start, "launch_method")?;
    let watch = spec.method == MethodSpec::Watch;
    // P5-OE (S2): `run` is another exe in the folder of `start`, both as stored on disk.
    let run = match &spec.run {
        None => None,
        Some(r) => {
            let run = stored_exe(game, r, "launch_method run")?;
            if fold(run.as_str()) == fold(start.as_str()) {
                return Err(refuse(format!(
                    "run {} is the program Steam starts; leave run out",
                    shown(run.as_str())
                )));
            }
            if folder_of(&run) != folder_of(&start) {
                return Err(refuse(format!(
                    "run {} is not in the folder of start {} (rerun-launch starts only a \
                     program next to Steam's)",
                    shown(run.as_str()),
                    shown(start.as_str())
                )));
            }
            Some(run)
        }
    };
    // What the shim starts with the rule.
    let started = run.as_ref().unwrap_or(&start);
    let who = if run.is_some() {
        "rerun-launch starts"
    } else {
        "Steam starts"
    };
    // F5 (`direct` only, P3-4 P2): soft rules and priority classes reach only the started
    // program; `watch` sets them on the game.
    if !watch && fold(started.as_str()) != fold(main.as_str()) {
        if mode == Some(Mode::Soft) {
            return Err(refuse(format!(
                "{who} {}, not the game {}: CPU Sets (mode soft) reach only the started \
                 program; use mode hard (the game inherits the job) or method watch",
                shown(started.as_str()),
                shown(main.as_str())
            )));
        }
        if spec.priority.is_some() {
            return Err(refuse(format!(
                "{who} {}, not the game {}: a priority class reaches only the started \
                 program; method watch sets it on the game",
                shown(started.as_str()),
                shown(main.as_str())
            )));
        }
    }
    // F6 (A8, P3-4 P3): x86 if a program of the chain the rule reaches is i386; with `watch`
    // the rule reaches the main executable (and what it starts) only; with `run` the rule
    // reaches `run` and what it starts, which may be the main executable (P5-OE review A-S2):
    // only `start` drops out.
    let bitness = {
        let main_bitness = bitness_of(game, main)?;
        let first = if watch {
            None
        } else if let Some(run) = &run {
            Some(bitness_of(game, run)?)
        } else {
            Some(bitness_of(game, &start)?)
        };
        match (first, main_bitness) {
            (None | Some(Bitness::X64), Bitness::X64) => Bitness::X64,
            _ => Bitness::X86,
        }
    };
    let start_abs = format!(r"{}\{}", game.path(), start);
    let run_abs = run.as_ref().map(|r| format!(r"{}\{}", game.path(), r));
    // P1: the target of `watch` is the main executable in the spelling stored on disk; of
    // `direct` the program the shim starts.
    let target_abs = if watch {
        let main = stored_exe(game, main, "launch_method main_exe")?;
        format!(r"{}\{}", game.path(), main)
    } else {
        run_abs.clone().unwrap_or_else(|| start_abs.clone())
    };
    // F7, P4: both paths as the shim compares them (no long paths yet).
    for (what, abs) in [("start", &start_abs), ("target", &target_abs)] {
        if abs.encode_utf16().count() > MAX_EXE_PATH_UNITS {
            return Err(refuse(format!(
                "the {what} path {} is longer than {MAX_EXE_PATH_UNITS} characters",
                shown(abs)
            )));
        }
    }
    let profile = LaunchProfile {
        method: if watch { Method::Watch } else { Method::Direct },
        start: start_abs,
        target: target_abs,
        bitness,
        priority: spec.priority.map(|p| match p {
            PrioritySpec::Normal => Priority::Normal,
            PrioritySpec::AboveNormal => Priority::AboveNormal,
            PrioritySpec::High => Priority::High,
        }),
        watch_timeout_s: WATCH_TIMEOUT_S,
        cpu: match (rule, pick) {
            (Some(r), _) => Some(CpuLimit::Rule(r)),
            (None, Some(p)) => {
                // ADR 0033: checked on this PC's topology, for the bitness of the chain (B6).
                check_pick(ctx, &p, bitness)?;
                Some(CpuLimit::Pick(p))
            }
            (None, None) => None,
        },
        run: run_abs,
        args,
    };
    let bytes = proto::encode(&profile).map_err(|e| refuse(format!("the profile: {e}")))?;
    if bytes.len() > MAX_INLINE_BYTES {
        return Err(refuse(format!(
            "the profile is larger than {} KiB (the paths of this game are too long for a \
             launch profile)",
            MAX_INLINE_BYTES >> 10
        )));
    }
    let profiles = app_path(ctx)?
        .child("profiles")
        .map_err(|e| refuse(e.to_string()))?;
    let name = plan::profile_file(plan::profile_id(app_id));
    if let Some(op) = profile_op(ctx, &name, bytes, &profile)? {
        b.profile = Some((op, profiles));
    }
    Ok(())
}

/// The folder of a path relative to the game folder: everything up to and including its last
/// `\`, empty for a file of the game folder itself.
fn folder_of(p: &RelPath) -> &str {
    let s = p.as_str();
    s.rfind('\\').map_or("", |i| &s[..=i])
}

/// What a rule or a hand pick selects on this computer now (preview only, never in the plan).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MachineView {
    /// The selection, or why there is none.
    pub selection: Result<SelectionShown, MachineWhy>,
    /// Processor groups of this computer (0 if the topology is unknown).
    pub groups: u16,
    /// A 32-bit game on a group of more than 32 logical processors (ADR 0022 B6): it gets
    /// processors 0 to 31 of that group only (a rule; a pick names them itself).
    pub x86_capped: bool,
    /// Logical processors of the selection on LP E-cores (a last-level cache below the top
    /// level of their group): only a hand pick holds them (ADR 0033, D2 b), and the readout
    /// notes it; a rule never selects them (0).
    pub low_power: u16,
}

/// A selection for display.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SelectionShown {
    /// Selected logical processors.
    pub threads: u16,
    /// Logical processors of the computer.
    pub of: u16,
    /// The processor group.
    pub group: u16,
    /// The affinity mask in that group.
    pub mask: u64,
    /// The physical cores, ascending.
    pub cores: Vec<u32>,
    /// The one last-level cache of the selection (number, level, bytes), if it is one.
    pub llc: Option<(u32, u8, u64)>,
    /// Hard (job affinity) or soft (CPU Sets of the started program).
    pub mode: Mode,
}

/// Why there is no selection to show.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MachineWhy {
    /// The profile has no CPU rule and no pick (priority only).
    NoRule,
    /// The topology cannot be read or is invalid (the reason, escaped); `rerun-launch` decides
    /// at every start.
    Topology(String),
    /// The rule selects nothing here; the game would start unchanged.
    Empty {
        /// The step that emptied the candidates.
        after: SelectStep,
    },
    /// The hand pick was made on another processor layout (ADR 0033): `rerun-launch` starts the
    /// game unchanged (`layout_changed`); the processors have to be picked again.
    LayoutChanged,
    /// The hand pick names a processor this computer's group does not have, or one a 32-bit
    /// game cannot use, on the same layout (only a hand-edited profile can): `rerun-launch`
    /// starts the game unchanged (`selection_empty`).
    PickMissing,
}

/// What the launcher case (F5) leaves open for the user's own launch settings (the Advanced
/// section's locks, ADR 0029): pure, the planner decides the same again.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LaunchAllowed {
    /// A soft CPU rule (CPU Sets of the started program).
    pub soft: bool,
    /// A priority class.
    pub priority: bool,
    /// The method `watch` (a `run` of a live profile needs `direct`).
    pub watch: bool,
}

/// What `method` allows: with `direct` and a started program (`run`, else `start`) other than
/// the main executable only a hard rule reaches the game (F5), `watch` and a started program
/// that is the main executable reach it with everything; `run` (kept from a live profile)
/// needs `direct`.
pub fn allowed(
    method: crate::plan::ManualMethod,
    started_is_main: bool,
    run: bool,
) -> LaunchAllowed {
    let reaches = method == crate::plan::ManualMethod::Watch || started_is_main;
    LaunchAllowed {
        soft: reaches,
        priority: reaches,
        watch: !run,
    }
}

/// The CPU limit of `p` on the topology `topo` (module docs): a rule's selection, or a hand
/// pick's (ADR 0033) when the layout is the one it was made on; never a pick mapped onto another
/// layout.
pub fn on_this_machine(topo: SysResult<CpuTopology>, p: &LaunchProfile) -> MachineView {
    let topo = topo.as_ref().map_err(ToString::to_string);
    match &p.cpu {
        Some(CpuLimit::Pick(pick)) => pick_view(topo, pick, p.bitness),
        Some(CpuLimit::Rule(r)) => view(topo, Some(r), p.bitness),
        None => view(topo, None, p.bitness),
    }
}

/// The rule `rule` of the user's own settings on the topology `topo` (the Advanced section's live
/// readout, ADR 0029): the same selection as [`on_this_machine`] makes for the profile the rule
/// would become, for a program of `bitness`. `Err` is the raw text of the reason the topology
/// is unknown (escaped here). A rule that cannot be built (`max_threads` 0, `report_cores`)
/// shows as no rule: the form's own check refuses it before any plan.
pub fn rule_on_this_machine(
    topo: Result<&CpuTopology, &str>,
    rule: &CpuRuleSpec,
    bitness: Bitness,
) -> MachineView {
    view(
        topo.map_err(str::to_owned),
        rule.rule().ok().as_ref(),
        bitness,
    )
}

/// The hand pick `pick` of the user's own settings on the topology `topo` (ADR 0033): the same
/// selection as [`on_this_machine`] makes for the profile the pick would become, for a program
/// of `bitness`; `LayoutChanged` when it was made on another layout. A pick whose form does not
/// hold (no processor, out of order) shows as no limit: the form's own check refuses it before
/// any plan.
pub fn pick_on_this_machine(
    topo: Result<&CpuTopology, &str>,
    pick: &CpuPickSpec,
    bitness: Bitness,
) -> MachineView {
    let topo = topo.map_err(str::to_owned);
    match pick.pick() {
        Ok(p) => pick_view(topo, &p, bitness),
        Err(_) => view(topo, None, bitness),
    }
}

/// The view of an unknown topology.
fn unknown(e: &str) -> MachineView {
    MachineView {
        selection: Err(MachineWhy::Topology(crate::escape::text(e).to_string())),
        groups: 0,
        x86_capped: false,
        low_power: 0,
    }
}

/// The number of processor groups of `topo`.
fn group_count(topo: &CpuTopology) -> u16 {
    let mut groups: Vec<u16> = topo.cpus.iter().map(|c| c.group).collect();
    groups.sort_unstable();
    groups.dedup();
    u16::try_from(groups.len()).unwrap_or(u16::MAX)
}

/// A view without a selection.
fn without(why: MachineWhy, groups: u16) -> MachineView {
    MachineView {
        selection: Err(why),
        groups,
        x86_capped: false,
        low_power: 0,
    }
}

fn pick_view(topo: Result<&CpuTopology, String>, pick: &CpuPick, bitness: Bitness) -> MachineView {
    let topo = match topo {
        Ok(t) => t,
        Err(e) => return unknown(&e),
    };
    let groups = group_count(topo);
    match pick::resolve(topo, pick, bitness) {
        Ok(sel) => selection_view(topo, &sel, pick.mode, groups, false),
        Err(PickError::Invalid(e)) => without(
            MachineWhy::Topology(crate::escape::text(&e.to_string()).to_string()),
            groups,
        ),
        Err(PickError::LayoutChanged) => without(MachineWhy::LayoutChanged, groups),
        Err(PickError::Missing | PickError::Bitness) => without(MachineWhy::PickMissing, groups),
    }
}

fn view(
    topo: Result<&CpuTopology, String>,
    cpu: Option<&CpuRule>,
    bitness: Bitness,
) -> MachineView {
    let topo = match topo {
        Ok(t) => t,
        Err(e) => return unknown(&e),
    };
    let groups = group_count(topo);
    let Some(rule) = cpu else {
        return without(MachineWhy::NoRule, groups);
    };
    let sel = match select(topo, rule, bitness) {
        Ok(s) => s,
        Err(SelectError::Empty { after }) => {
            return without(MachineWhy::Empty { after }, groups);
        }
        Err(e @ SelectError::Invalid(_)) => {
            return without(
                MachineWhy::Topology(crate::escape::text(&e.to_string()).to_string()),
                groups,
            );
        }
    };
    let in_group = topo.cpus.iter().filter(|c| c.group == sel.group).count();
    selection_view(
        topo,
        &sel,
        rule.mode,
        groups,
        bitness == Bitness::X86 && in_group > 32,
    )
}

/// The view of a selection on `topo`.
fn selection_view(
    topo: &CpuTopology,
    sel: &Selection,
    mode: Mode,
    groups: u16,
    x86_capped: bool,
) -> MachineView {
    let chosen: Vec<_> = topo
        .cpus
        .iter()
        .filter(|c| c.group == sel.group && sel.mask & (1u64 << c.index) != 0)
        .collect();
    let mut cores: Vec<u32> = chosen.iter().map(|c| c.core).collect();
    cores.sort_unstable();
    cores.dedup();
    let level = |llc: u32| {
        usize::try_from(llc)
            .ok()
            .and_then(|i| topo.llcs.get(i))
            .map(|l| l.level)
    };
    let llc = match chosen.first() {
        Some(f) if chosen.iter().all(|c| c.llc == f.llc) => usize::try_from(f.llc)
            .ok()
            .and_then(|i| topo.llcs.get(i))
            .map(|l| (f.llc, l.level, l.size)),
        _ => None,
    };
    // LP E-cores: a last-level cache below the top level of the group (docs/03, step 1).
    let top = topo
        .cpus
        .iter()
        .filter(|c| c.group == sel.group)
        .filter_map(|c| level(c.llc))
        .max();
    let low_power = chosen.iter().filter(|c| level(c.llc) < top).count();
    MachineView {
        selection: Ok(SelectionShown {
            threads: sel.threads,
            of: sel.of,
            group: sel.group,
            mask: sel.mask,
            cores,
            llc,
            mode,
        }),
        groups,
        x86_capped,
        low_power: u16::try_from(low_power).unwrap_or(u16::MAX),
    }
}
