//! Launch result, format 1 (ADR 0022, D5 and amendment P3-2): what `rerun-launch` records about
//! its last start of a profile in `<LocalAppData>\Rerun\launch\<id>.result`, and what
//! `rerun status` reads back.
//!
//! One grammar for the writer (`rerun-launch`, without serde, ADR 0006) and the reader
//! (`rerun-core`, untrusted input). UTF-8 text of at most [`MAX_RESULT_BYTES`], nine to
//! thirteen lines in a fixed order, each `key=value` ending in LF, the first nine always present:
//!
//! ```text
//! rerun-result 1
//! profile=0123456789abcdef0123456789abcdef   the profile ID (= the file name)
//! time=1762600000                            seconds since 1970-01-01 UTC
//! rule=applied                               applied | skipped:<reason>[:<code>]
//! cpu=hard:8:32                              none | hard:<threads>:<of> | soft:<threads>:<of>
//! priority=none                              none | normal | above_normal | high
//! check=ok                                   none | ok | narrowed | reset:<what> | exited_early | failed:<code>
//! start=created                              created | shell | shell_no_process | not_exe | failed:<code>
//! rule_child=none                            none | ended | failed:<code> | not_confirmed:<code>
//! method=watch                                optional: direct | watch (below)
//! run=yes                                     optional: the shim started the profile's `run`
//! steam_start=AssassinsCreed_Game.exe         optional, `path_mismatch` only (below)
//! priority_restore=failed:<code>              optional, last (below)
//! ```
//!
//! `rule=applied` carries `cpu`, `priority` and `check` and always `start=created`,
//! `rule_child=none`; `rule=skipped:…` carries `start` and `rule_child` (a child created with
//! the rule and ended before the unchanged start) and always `cpu=none`,
//! `priority=none`, `check=none`. The line `method=<direct|watch>` names the method of the
//! profile the shim decoded for this start (P3-4, senior-dev decision 1: `rerun status` words a
//! result by the method that produced it, never by a journal head that may be newer); it is
//! absent when no profile was decoded (`profile_missing`, `profile_invalid`, …) and in files of
//! shims before it, which read as "method unknown". `method=direct` never comes with a reason
//! only `watch` writes or with `priority_restore`. The line `priority_restore=failed:<code>` is
//! present only when `rerun-launch watch` set the priority class on the found game, the CPU step
//! after it failed (`skipped:job_failed:…`, `skipped:job_ineffective`,
//! `skipped:read_back_failed:…` or `skipped:cpu_sets_failed:…`) and putting the class back
//! failed too (P3-4 A4); absent otherwise, so a file of an earlier shim reads unchanged.
//!
//! Format 1, additive (ADR 0022 amendment P5-OE): the line `run=yes` says the program the shim
//! started was the profile's `run`, not Steam's `argv[0]`: with `rule=applied`, or with
//! `skipped:elevation_required` (`run` through `ShellExecuteExW`); always with `method=direct`.
//! The reason `run_failed:<code>` says `run` could not be started, and Steam's own command was
//! started instead, unchanged (never with `run=yes`). The line `steam_start=<name>` comes only
//! with `path_mismatch`: the last component of Steam's `argv[0]` (the rules of a profile path's
//! component, at most [`MAX_STEAM_START_UNITS`] UTF-16 units; never the folder), untrusted: a
//! reader offers it only after checking it against what it knows of the game. A shim before
//! P5-OE writes neither line. The reason `layout_changed` (additive, ADR 0022 amendment
//! P5-CPUMAP) says the profile's hand pick was made on another processor layout; an older reader
//! sets such a file aside as unreadable (harmless).
//! `<code>` is a Win32 error code (or an `HRESULT` as an unsigned number where Windows gave
//! one) in canonical decimal. The reader is strict like the profile reader: no other key,
//! order or spelling, no leading zero, no empty line, no CR, no control character; a file
//! decodes to one [`LaunchResult`] and encodes back to the same bytes. Errors name the line
//! and the key, never the content.

use std::fmt;

use crate::cpu::MAX_LOGICAL_CPUS;
use crate::cpu::rule::Mode;
use crate::profile::{Method, Priority, ProfileId};

/// The format this module reads and writes.
pub const RESULT_FORMAT: u32 = 1;

/// Largest result file in bytes (a valid one has fewer than 300, plus a `steam_start` name of
/// at most 765 bytes: 255 UTF-16 units of at most three UTF-8 bytes each, since a character of
/// four bytes takes two units).
pub const MAX_RESULT_BYTES: usize = 2048;

/// Most UTF-16 units of the `steam_start` name (a file name component on NTFS).
pub const MAX_STEAM_START_UNITS: usize = 255;

const HEADER: &str = "rerun-result ";

/// The record of one start.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct LaunchResult {
    /// The profile (the file is `<profile>.result`).
    pub profile: ProfileId,
    /// When the shim wrote it, seconds since 1970-01-01 UTC.
    pub unix_s: u64,
    /// What happened.
    pub outcome: Outcome,
    /// The method of the profile the shim decoded (`None`: no profile decoded, or a file of a
    /// shim before the `method=` line).
    pub method: Option<Method>,
    /// The shim started the profile's `run` instead of Steam's `argv[0]` (`run=yes`).
    pub run: bool,
    /// `path_mismatch` only: the file name of Steam's `argv[0]` ([`steam_start_name`]),
    /// untrusted.
    pub steam_start: Option<String>,
}

/// What became of the profile's rule.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Outcome {
    /// The rule was applied to the started process (always started with `CreateProcessW`).
    Applied {
        /// The CPU limit, if the profile has a rule.
        cpu: Option<AppliedCpu>,
        /// The priority class, if the profile sets one.
        priority: Option<Priority>,
        /// The post-launch check.
        check: Check,
    },
    /// The rule was not applied: Steam's command was started unchanged (or not at all).
    Skipped {
        /// Why.
        reason: SkipReason,
        /// How the command was started.
        start: Start,
        /// A child created with the rule that had to be ended first.
        ended: Option<Ended>,
        /// `watch` only: the priority class set on the found game could not be put back after
        /// the CPU step failed (Win32 error code). Only with `job_failed`, `job_ineffective`,
        /// `read_back_failed` or `cpu_sets_failed`.
        priority_restore: Option<u32>,
    },
}

/// A CPU limit as applied.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct AppliedCpu {
    /// Hard (job) or soft (CPU Sets).
    pub mode: Mode,
    /// Selected logical processors, `1..=of`.
    pub threads: u16,
    /// Logical processors of the machine, `1..=4096`.
    pub of: u16,
}

/// The post-launch check, about 5 s after the start (docs/04).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Check {
    /// Affinity (or CPU Sets) and priority class are as set.
    Ok,
    /// Hard limit only: the job still holds exactly the selected group affinity, and the
    /// process narrowed its own affinity to a non-empty proper subset of it (e.g. an old engine
    /// pinning itself to CPU 0). Not an error: the game stays within the rule. A priority
    /// reset takes precedence (then `Reset { cpu: false, priority: true }`).
    Narrowed,
    /// Something differs from what was set (no culprit is named: the shim cannot tell who
    /// changed it). At least one of the two is `true`.
    Reset {
        /// The affinity, the job's group affinity or the CPU Sets differ.
        cpu: bool,
        /// The priority class differs.
        priority: bool,
    },
    /// The started process ended before the check (a launcher stub that hands over, or a crash
    /// within the first seconds).
    ExitedEarly,
    /// The check itself failed with this code.
    Failed {
        /// Win32 error code.
        code: u32,
    },
}

/// Why the rule was not applied. The names are those of docs/04.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SkipReason {
    /// `profile_missing`: no profile file (or no `profiles` folder).
    ProfileMissing,
    /// `profile_unreadable:<code>`: the profile could not be read.
    ProfileUnreadable {
        /// Win32 error code or `HRESULT`.
        code: u32,
    },
    /// `profile_reparse_point`: the profile is a link (refused, D2).
    ProfileReparsePoint,
    /// `profile_not_a_file`.
    ProfileNotAFile,
    /// `profile_invalid`: too large, or it does not decode.
    ProfileInvalid,
    /// `method_unsupported`: written by shims before P3-4 for `watch`; read, never written again.
    MethodUnsupported,
    /// `path_mismatch`: Steam's first argument is not the profile's `start`.
    PathMismatch,
    /// `topology_unavailable`: the live topology could not be read.
    TopologyUnavailable,
    /// `topology_invalid`: the topology from Windows failed validation.
    TopologyInvalid,
    /// `selection_empty`: the rule selects nothing on this machine (also a hand pick that names
    /// a processor the machine does not have, or one a 32-bit game cannot use).
    SelectionEmpty,
    /// `layout_changed`: the profile's hand pick was made on another processor layout than this
    /// machine's (ADR 0033); Steam's command was started unchanged, the pick is never mapped.
    LayoutChanged,
    /// `mask_too_wide`: the selection does not fit this build's affinity mask.
    MaskTooWide,
    /// `spawn_failed:<code>`: the job or the suspended child could not be created (`direct`), or
    /// Steam's command could not be started at all (`watch`, then `start=failed:<code>`).
    SpawnFailed {
        /// Win32 error code.
        code: u32,
    },
    /// `job_failed:<code>`: the job's group affinity could not be set.
    JobFailed {
        /// Win32 error code.
        code: u32,
    },
    /// `read_back_failed:<code>`.
    ReadBackFailed {
        /// Win32 error code.
        code: u32,
    },
    /// `mismatch`: the read-back before the resume differed from the selection.
    Mismatch,
    /// `cpu_sets_failed:<code>`.
    CpuSetsFailed {
        /// Win32 error code.
        code: u32,
    },
    /// `resume_failed:<code>`.
    ResumeFailed {
        /// Win32 error code.
        code: u32,
    },
    /// `elevation_required`: error 740, started through `ShellExecuteExW` without a rule.
    ElevationRequired,
    /// `run_failed:<code>`: the profile's `run` could not be started (`CreateProcessW`, or the
    /// job around it, failed other than with 740); Steam's command was started unchanged.
    RunFailed {
        /// Win32 error code.
        code: u32,
    },
    /// `target_not_found` (`watch`): no new process of the target appeared before the timeout.
    TargetNotFound,
    /// `job_ineffective` (`watch`): the target joined the job, but right after it its process
    /// affinity was not the selection (a job it already was in keeps another limit). The
    /// membership cannot be undone; the priority class set before was put back.
    JobIneffective,
    /// `target_elevated` (`watch`): the target runs at a higher integrity level than the shim
    /// (M1); left untouched.
    TargetElevated,
    /// `target_denied:<code>` (`watch`): the target could not be opened with the rights to set
    /// the rule, or its facts could not be read (a protected or anti-cheat process, …); also
    /// the end of a search in which only such candidates were seen. Left untouched.
    TargetDenied {
        /// Win32 error code.
        code: u32,
    },
    /// `search_failed:<code>` (`watch`): no process snapshot could be taken during the whole
    /// search (or the shim could not read its own creation time or token before it).
    SearchFailed {
        /// Win32 error code.
        code: u32,
    },
    /// `priority_failed:<code>` (`watch`): the priority class of the target could not be read
    /// or set; nothing was set.
    PriorityFailed {
        /// Win32 error code.
        code: u32,
    },
}

/// How Steam's command was started on a skipped rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Start {
    /// `created`: `CreateProcessW`.
    Created,
    /// `shell`: `ShellExecuteExW` after 740.
    Shell,
    /// `shell_no_process`: `ShellExecuteExW` without a process handle.
    ShellNoProcess,
    /// `not_exe`: 740, but `argv[0]` is no `.exe`; nothing started.
    NotExe,
    /// `failed:<code>`: nothing started.
    Failed {
        /// Win32 error code.
        code: u32,
    },
}

/// How a child created with the rule was ended before the unchanged start.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Ended {
    /// `ended`.
    Ended,
    /// `failed:<code>`: `TerminateProcess` failed.
    Failed {
        /// Win32 error code.
        code: u32,
    },
    /// `not_confirmed:<code>`: terminated, but not seen ending.
    NotConfirmed {
        /// Win32 error code (258 for the timeout).
        code: u32,
    },
}

/// What is wrong with a result file.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ResultErrorKind {
    /// More than [`MAX_RESULT_BYTES`].
    TooLarge,
    /// Not UTF-8.
    NotUtf8,
    /// The last line has no LF (also an empty file).
    NoFinalNewline,
    /// A CR.
    CarriageReturn,
    /// A control character other than LF.
    ControlChar,
    /// An empty line.
    EmptyLine,
    /// The first line is not `rerun-result <n>`.
    BadHeader,
    /// `rerun-result <n>` with `n` other than [`RESULT_FORMAT`].
    UnsupportedFormat(u32),
    /// The line is not `<expected>=…`.
    UnexpectedKey {
        /// The key that belongs at this line.
        expected: &'static str,
    },
    /// The file ends before `expected`.
    Truncated {
        /// The first missing key.
        expected: &'static str,
    },
    /// A line after the last key.
    TrailingLine,
    /// The value of `key` is not one of its allowed values.
    BadValue {
        /// The key.
        key: &'static str,
    },
    /// The values contradict each other (e.g. `rule=skipped:…` with `cpu=hard:…`).
    Inconsistent,
}

/// A rejected result file: the 1-based line (0: the file as a whole) and why.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ResultError {
    /// 1-based line number, 0 for the whole file.
    pub line: usize,
    /// What is wrong.
    pub kind: ResultErrorKind,
}

impl fmt::Display for ResultError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        use ResultErrorKind as K;
        if self.line > 0 {
            write!(f, "launch result line {}: ", self.line)?;
        } else {
            write!(f, "launch result: ")?;
        }
        match self.kind {
            K::TooLarge => write!(f, "larger than {MAX_RESULT_BYTES} bytes"),
            K::NotUtf8 => write!(f, "not UTF-8"),
            K::NoFinalNewline => write!(f, "the last line does not end with LF"),
            K::CarriageReturn => write!(f, "carriage return"),
            K::ControlChar => write!(f, "control character"),
            K::EmptyLine => write!(f, "empty line"),
            K::BadHeader => write!(f, "not a launch result"),
            K::UnsupportedFormat(n) => write!(f, "format {n}, this version reads {RESULT_FORMAT}"),
            K::UnexpectedKey { expected } => write!(f, "expected key {expected}"),
            K::Truncated { expected } => write!(f, "ends before key {expected}"),
            K::TrailingLine => write!(f, "line after the last key"),
            K::BadValue { key } => write!(f, "invalid value of {key}"),
            K::Inconsistent => write!(f, "the values contradict each other"),
        }
    }
}

impl std::error::Error for ResultError {}

/// The optional key of the last line (P3-4 A4).
const RESTORE_KEY: &str = "priority_restore";

/// The optional key after `rule_child` (P3-4, senior-dev decision 1).
const METHOD_KEY: &str = "method";

/// The optional key after `method` (P5-OE).
const RUN_KEY: &str = "run";

/// The optional key after `run`, `path_mismatch` only (P5-OE, S5).
const STEAM_START_KEY: &str = "steam_start";

/// The `steam_start` name of Steam's `argv[0]`: its last component, if that is a valid file name
/// (a profile path's component rules, no control character, at most
/// [`MAX_STEAM_START_UNITS`] UTF-16 units); `None` otherwise, and then the line is left out.
pub fn steam_start_name(argv0: &str) -> Option<String> {
    file_name(argv0.rsplit('\\').next().unwrap_or(argv0))
}

/// `name` if it is a valid `steam_start` value as it is (never a `\`): the reader's check.
fn file_name(name: &str) -> Option<String> {
    let ok = crate::profile::component(name)
        && !name.chars().any(char::is_control)
        && name.encode_utf16().count() <= MAX_STEAM_START_UNITS;
    ok.then(|| name.to_owned())
}

impl SkipReason {
    /// A reason only `rerun-launch watch` writes.
    pub fn watch_only(self) -> bool {
        matches!(
            self,
            Self::TargetNotFound
                | Self::TargetElevated
                | Self::TargetDenied { .. }
                | Self::SearchFailed { .. }
                | Self::PriorityFailed { .. }
                | Self::JobIneffective
        )
    }
}

fn method_str(m: Method) -> &'static str {
    match m {
        Method::Direct => "direct",
        Method::Watch => "watch",
    }
}

fn parse_method(v: &str) -> Option<Method> {
    match v {
        "direct" => Some(Method::Direct),
        "watch" => Some(Method::Watch),
        _ => None,
    }
}

const KEYS: [&str; 8] = [
    "profile",
    "time",
    "rule",
    "cpu",
    "priority",
    "check",
    "start",
    "rule_child",
];

impl SkipReason {
    /// The name in the file and in `rerun status` (without the code).
    pub fn name(self) -> &'static str {
        match self {
            Self::ProfileMissing => "profile_missing",
            Self::ProfileUnreadable { .. } => "profile_unreadable",
            Self::ProfileReparsePoint => "profile_reparse_point",
            Self::ProfileNotAFile => "profile_not_a_file",
            Self::ProfileInvalid => "profile_invalid",
            Self::MethodUnsupported => "method_unsupported",
            Self::PathMismatch => "path_mismatch",
            Self::TopologyUnavailable => "topology_unavailable",
            Self::TopologyInvalid => "topology_invalid",
            Self::SelectionEmpty => "selection_empty",
            Self::LayoutChanged => "layout_changed",
            Self::MaskTooWide => "mask_too_wide",
            Self::SpawnFailed { .. } => "spawn_failed",
            Self::JobFailed { .. } => "job_failed",
            Self::ReadBackFailed { .. } => "read_back_failed",
            Self::Mismatch => "mismatch",
            Self::CpuSetsFailed { .. } => "cpu_sets_failed",
            Self::ResumeFailed { .. } => "resume_failed",
            Self::ElevationRequired => "elevation_required",
            Self::RunFailed { .. } => "run_failed",
            Self::TargetNotFound => "target_not_found",
            Self::TargetElevated => "target_elevated",
            Self::JobIneffective => "job_ineffective",
            Self::TargetDenied { .. } => "target_denied",
            Self::SearchFailed { .. } => "search_failed",
            Self::PriorityFailed { .. } => "priority_failed",
        }
    }

    /// The code of the reasons that carry one.
    pub fn code(self) -> Option<u32> {
        match self {
            Self::ProfileUnreadable { code }
            | Self::SpawnFailed { code }
            | Self::JobFailed { code }
            | Self::ReadBackFailed { code }
            | Self::CpuSetsFailed { code }
            | Self::ResumeFailed { code }
            | Self::TargetDenied { code }
            | Self::SearchFailed { code }
            | Self::PriorityFailed { code }
            | Self::RunFailed { code } => Some(code),
            _ => None,
        }
    }

    fn parse(name: &str, code: Option<u32>) -> Option<Self> {
        let plain = match name {
            "profile_missing" => Some(Self::ProfileMissing),
            "profile_reparse_point" => Some(Self::ProfileReparsePoint),
            "profile_not_a_file" => Some(Self::ProfileNotAFile),
            "profile_invalid" => Some(Self::ProfileInvalid),
            "method_unsupported" => Some(Self::MethodUnsupported),
            "path_mismatch" => Some(Self::PathMismatch),
            "topology_unavailable" => Some(Self::TopologyUnavailable),
            "topology_invalid" => Some(Self::TopologyInvalid),
            "selection_empty" => Some(Self::SelectionEmpty),
            "layout_changed" => Some(Self::LayoutChanged),
            "mask_too_wide" => Some(Self::MaskTooWide),
            "mismatch" => Some(Self::Mismatch),
            "elevation_required" => Some(Self::ElevationRequired),
            "target_not_found" => Some(Self::TargetNotFound),
            "target_elevated" => Some(Self::TargetElevated),
            "job_ineffective" => Some(Self::JobIneffective),
            _ => None,
        };
        if let Some(r) = plain {
            return code.is_none().then_some(r);
        }
        let code = code?;
        Some(match name {
            "profile_unreadable" => Self::ProfileUnreadable { code },
            "spawn_failed" => Self::SpawnFailed { code },
            "job_failed" => Self::JobFailed { code },
            "read_back_failed" => Self::ReadBackFailed { code },
            "cpu_sets_failed" => Self::CpuSetsFailed { code },
            "resume_failed" => Self::ResumeFailed { code },
            "target_denied" => Self::TargetDenied { code },
            "search_failed" => Self::SearchFailed { code },
            "priority_failed" => Self::PriorityFailed { code },
            "run_failed" => Self::RunFailed { code },
            _ => return None,
        })
    }
}

impl fmt::Display for SkipReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.code() {
            Some(c) => write!(f, "{}:{c}", self.name()),
            None => f.write_str(self.name()),
        }
    }
}

fn priority_str(p: Option<Priority>) -> &'static str {
    match p {
        None => "none",
        Some(Priority::Normal) => "normal",
        Some(Priority::AboveNormal) => "above_normal",
        Some(Priority::High) => "high",
    }
}

fn cpu_str(c: Option<AppliedCpu>) -> String {
    match c {
        None => "none".to_owned(),
        Some(c) => {
            let mode = match c.mode {
                Mode::Hard => "hard",
                Mode::Soft => "soft",
            };
            format!("{mode}:{}:{}", c.threads, c.of)
        }
    }
}

fn check_str(c: Option<Check>) -> String {
    match c {
        None => "none".to_owned(),
        Some(Check::Ok) => "ok".to_owned(),
        Some(Check::Reset { cpu, priority }) => match (cpu, priority) {
            (true, true) => "reset:cpu_priority".to_owned(),
            (true, false) => "reset:cpu".to_owned(),
            // `(false, false)` is refused by `valid` before it is written.
            (false, _) => "reset:priority".to_owned(),
        },
        Some(Check::Narrowed) => "narrowed".to_owned(),
        Some(Check::ExitedEarly) => "exited_early".to_owned(),
        Some(Check::Failed { code }) => format!("failed:{code}"),
    }
}

fn start_str(s: Start) -> String {
    match s {
        Start::Created => "created".to_owned(),
        Start::Shell => "shell".to_owned(),
        Start::ShellNoProcess => "shell_no_process".to_owned(),
        Start::NotExe => "not_exe".to_owned(),
        Start::Failed { code } => format!("failed:{code}"),
    }
}

fn ended_str(e: Option<Ended>) -> String {
    match e {
        None => "none".to_owned(),
        Some(Ended::Ended) => "ended".to_owned(),
        Some(Ended::Failed { code }) => format!("failed:{code}"),
        Some(Ended::NotConfirmed { code }) => format!("not_confirmed:{code}"),
    }
}

/// The values a file of `r` holds, in key order.
fn values(r: &LaunchResult) -> [String; 8] {
    let (rule, cpu, priority, check, start, ended) = match &r.outcome {
        Outcome::Applied {
            cpu,
            priority,
            check,
        } => (
            "applied".to_owned(),
            cpu_str(*cpu),
            priority_str(*priority),
            check_str(Some(*check)),
            start_str(Start::Created),
            ended_str(None),
        ),
        Outcome::Skipped {
            reason,
            start,
            ended,
            ..
        } => (
            format!("skipped:{reason}"),
            cpu_str(None),
            priority_str(None),
            check_str(None),
            start_str(*start),
            ended_str(*ended),
        ),
    };
    [
        r.profile.to_string(),
        r.unix_s.to_string(),
        rule,
        cpu,
        priority.to_owned(),
        check,
        start,
        ended,
    ]
}

/// The optional tenth line of `r`, without its LF.
fn restore_line(r: &LaunchResult) -> Option<String> {
    match &r.outcome {
        Outcome::Skipped {
            priority_restore: Some(code),
            ..
        } => Some(format!("{RESTORE_KEY}=failed:{code}")),
        _ => None,
    }
}

/// The invariants a value must meet: `1 <= threads <= of <= 4096`; a reset names at least one
/// thing and only things that were set; a failed priority restore only after a failed CPU step;
/// `method=direct` never with a reason only `watch` writes or a priority restore; `run=yes`
/// only with `method=direct` and an applied rule or `elevation_required`; `run_failed` only
/// with `method=direct`; `steam_start` only with `path_mismatch` and a valid name.
fn valid(r: &LaunchResult) -> bool {
    let direct = r.method == Some(Method::Direct);
    let reason = match &r.outcome {
        Outcome::Applied { .. } => None,
        Outcome::Skipped { reason, .. } => Some(*reason),
    };
    if r.run && (!direct || !matches!(reason, None | Some(SkipReason::ElevationRequired))) {
        return false;
    }
    if matches!(reason, Some(SkipReason::RunFailed { .. })) && !direct {
        return false;
    }
    if let Some(name) = &r.steam_start
        && (reason != Some(SkipReason::PathMismatch) || file_name(name).is_none())
    {
        return false;
    }
    if r.method == Some(Method::Direct)
        && let Outcome::Skipped {
            reason,
            priority_restore,
            ..
        } = &r.outcome
        && (reason.watch_only() || priority_restore.is_some())
    {
        return false;
    }
    match &r.outcome {
        Outcome::Applied {
            cpu,
            priority,
            check,
        } => {
            let cpu_ok = cpu.is_none_or(|c| {
                c.threads >= 1 && c.threads <= c.of && usize::from(c.of) <= MAX_LOGICAL_CPUS
            });
            let check_ok = match check {
                Check::Reset {
                    cpu: c,
                    priority: p,
                } => (*c || *p) && (!*c || cpu.is_some()) && (!*p || priority.is_some()),
                Check::Narrowed => cpu.is_some_and(|c| c.mode == Mode::Hard),
                _ => true,
            };
            cpu_ok && check_ok
        }
        Outcome::Skipped {
            reason,
            priority_restore,
            ..
        } => {
            priority_restore.is_none()
                || matches!(
                    reason,
                    SkipReason::JobFailed { .. }
                        | SkipReason::JobIneffective
                        | SkipReason::ReadBackFailed { .. }
                        | SkipReason::CpuSetsFailed { .. }
                )
        }
    }
}

/// Encodes `r`. Fails (`Inconsistent`) for a value no file may hold (threads 0 or above `of`,
/// a reset of nothing or of something not set, `narrowed` without a hard limit, a priority
/// restore after another reason), and checks its output with [`decode`].
pub fn encode(r: &LaunchResult) -> Result<Vec<u8>, ResultError> {
    if !valid(r) {
        return Err(ResultError {
            line: 0,
            kind: ResultErrorKind::Inconsistent,
        });
    }
    let mut s = format!("{HEADER}{RESULT_FORMAT}\n");
    for (k, v) in KEYS.iter().zip(values(r)) {
        s.push_str(k);
        s.push('=');
        s.push_str(&v);
        s.push('\n');
    }
    if let Some(m) = r.method {
        s.push_str(METHOD_KEY);
        s.push('=');
        s.push_str(method_str(m));
        s.push('\n');
    }
    if r.run {
        s.push_str(RUN_KEY);
        s.push_str("=yes\n");
    }
    if let Some(name) = &r.steam_start {
        s.push_str(STEAM_START_KEY);
        s.push('=');
        s.push_str(name);
        s.push('\n');
    }
    if let Some(line) = restore_line(r) {
        s.push_str(&line);
        s.push('\n');
    }
    let bytes = s.into_bytes();
    let back = decode(&bytes)?;
    if &back == r {
        Ok(bytes)
    } else {
        // Unreachable for a correct codec; never hand out bytes that read back differently.
        Err(ResultError {
            line: 0,
            kind: ResultErrorKind::Inconsistent,
        })
    }
}

/// Decodes a result file. Bounded and strict, see the module documentation.
pub fn decode(bytes: &[u8]) -> Result<LaunchResult, ResultError> {
    let whole = |kind| ResultError { line: 0, kind };
    if bytes.len() > MAX_RESULT_BYTES {
        return Err(whole(ResultErrorKind::TooLarge));
    }
    let text = std::str::from_utf8(bytes).map_err(|_| whole(ResultErrorKind::NotUtf8))?;
    let body = text
        .strip_suffix('\n')
        .ok_or(whole(ResultErrorKind::NoFinalNewline))?;
    let lines: Vec<&str> = body.split('\n').collect();
    for (n, l) in lines.iter().enumerate() {
        let at = |kind| ResultError { line: n + 1, kind };
        if l.contains('\r') {
            return Err(at(ResultErrorKind::CarriageReturn));
        }
        if l.chars().any(char::is_control) {
            return Err(at(ResultErrorKind::ControlChar));
        }
        if l.is_empty() {
            return Err(at(ResultErrorKind::EmptyLine));
        }
    }
    let header = lines.first().copied().unwrap_or_default();
    let version = header
        .strip_prefix(HEADER)
        .and_then(|v| number(v, 9))
        .ok_or(ResultError {
            line: 1,
            kind: ResultErrorKind::BadHeader,
        })?;
    if version != u64::from(RESULT_FORMAT) {
        return Err(ResultError {
            line: 1,
            kind: ResultErrorKind::UnsupportedFormat(u32::try_from(version).unwrap_or(u32::MAX)),
        });
    }
    let mut v: [&str; 8] = [""; 8];
    for (i, key) in KEYS.iter().enumerate() {
        let n = i + 2;
        let line = lines.get(i + 1).ok_or(ResultError {
            line: n,
            kind: ResultErrorKind::Truncated { expected: key },
        })?;
        v[i] = line
            .strip_prefix(key)
            .and_then(|r| r.strip_prefix('='))
            .ok_or(ResultError {
                line: n,
                kind: ResultErrorKind::UnexpectedKey { expected: key },
            })?;
    }
    // The optional lines, in this order: `method=…`, `run=…`, `steam_start=…`, then
    // `priority_restore=…`; anything else, or more, is trailing.
    let mut restore_at = KEYS.len() + 1;
    let method = optional(&lines, &mut restore_at, METHOD_KEY, parse_method)?;
    let run = optional(&lines, &mut restore_at, RUN_KEY, |v| {
        (v == "yes").then_some(())
    })?;
    let steam_start = optional(&lines, &mut restore_at, STEAM_START_KEY, file_name)?;
    let restore = match lines.get(restore_at) {
        None => None,
        Some(l) => {
            let Some(v) = l
                .strip_prefix(RESTORE_KEY)
                .and_then(|r| r.strip_prefix('='))
            else {
                return Err(ResultError {
                    line: restore_at + 1,
                    kind: ResultErrorKind::TrailingLine,
                });
            };
            Some(
                v.strip_prefix("failed:")
                    .and_then(code)
                    .ok_or(ResultError {
                        line: restore_at + 1,
                        kind: ResultErrorKind::BadValue { key: RESTORE_KEY },
                    })?,
            )
        }
    };
    if lines.len() > restore_at + 1 {
        return Err(ResultError {
            line: restore_at + 2,
            kind: ResultErrorKind::TrailingLine,
        });
    }
    let bad = |i: usize| ResultError {
        line: i + 2,
        kind: ResultErrorKind::BadValue { key: KEYS[i] },
    };
    let profile = ProfileId::from_hex(v[0]).ok_or(bad(0))?;
    let unix_s = number(v[1], 20).ok_or(bad(1))?;
    let rule = parse_rule(v[2]).ok_or(bad(2))?;
    let cpu = parse_cpu(v[3]).ok_or(bad(3))?;
    let priority = parse_priority(v[4]).ok_or(bad(4))?;
    let check = parse_check(v[5]).ok_or(bad(5))?;
    let start = parse_start(v[6]).ok_or(bad(6))?;
    let ended = parse_ended(v[7]).ok_or(bad(7))?;
    let outcome = match rule {
        None => Outcome::Applied {
            cpu,
            priority,
            check: check.ok_or(whole(ResultErrorKind::Inconsistent))?,
        },
        Some(reason) => Outcome::Skipped {
            reason,
            start,
            ended,
            priority_restore: restore,
        },
    };
    let r = LaunchResult {
        profile,
        unix_s,
        outcome,
        method,
        run: run.is_some(),
        steam_start,
    };
    // Every value parsed; the combination must be one a writer emits: the same bytes back.
    // A restore line on an applied rule is lost above: compare its presence too.
    if !valid(&r)
        || values(&r) != v.map(str::to_owned)
        || restore_line(&r).is_some() != restore.is_some()
    {
        return Err(whole(ResultErrorKind::Inconsistent));
    }
    Ok(r)
}

/// The optional line `key=…` at index `*at` of `lines`, parsed; moves `*at` past it. Absent (or
/// another key there): `None`. Present with a value `parse` refuses: `BadValue`.
fn optional<T>(
    lines: &[&str],
    at: &mut usize,
    key: &'static str,
    parse: impl FnOnce(&str) -> Option<T>,
) -> Result<Option<T>, ResultError> {
    let Some(v) = lines
        .get(*at)
        .and_then(|l| l.strip_prefix(key).and_then(|r| r.strip_prefix('=')))
    else {
        return Ok(None);
    };
    let parsed = parse(v).ok_or(ResultError {
        line: *at + 1,
        kind: ResultErrorKind::BadValue { key },
    })?;
    *at += 1;
    Ok(Some(parsed))
}

/// A canonical decimal number: digits only, no sign, no leading zero (`0` alone is allowed),
/// at most `max_digits` digits, fitting `u64`.
fn number(v: &str, max_digits: usize) -> Option<u64> {
    let b = v.as_bytes();
    if b.is_empty() || b.len() > max_digits || !b.iter().all(u8::is_ascii_digit) {
        return None;
    }
    if b.len() > 1 && b[0] == b'0' {
        return None;
    }
    v.parse().ok()
}

/// A Win32 code: a canonical `u32`.
fn code(v: &str) -> Option<u32> {
    number(v, 10).and_then(|n| u32::try_from(n).ok())
}

/// `applied` → `None`; `skipped:<reason>[:<code>]` → the reason.
fn parse_rule(v: &str) -> Option<Option<SkipReason>> {
    if v == "applied" {
        return Some(None);
    }
    let rest = v.strip_prefix("skipped:")?;
    let (name, c) = match rest.split_once(':') {
        Some((name, c)) => (name, Some(code(c)?)),
        None => (rest, None),
    };
    SkipReason::parse(name, c).map(Some)
}

fn parse_cpu(v: &str) -> Option<Option<AppliedCpu>> {
    if v == "none" {
        return Some(None);
    }
    let mut parts = v.split(':');
    let mode = match parts.next()? {
        "hard" => Mode::Hard,
        "soft" => Mode::Soft,
        _ => return None,
    };
    let threads = u16::try_from(number(parts.next()?, 4)?).ok()?;
    let of = u16::try_from(number(parts.next()?, 4)?).ok()?;
    if parts.next().is_some() {
        return None;
    }
    Some(Some(AppliedCpu { mode, threads, of }))
}

fn parse_priority(v: &str) -> Option<Option<Priority>> {
    match v {
        "none" => Some(None),
        "normal" => Some(Some(Priority::Normal)),
        "above_normal" => Some(Some(Priority::AboveNormal)),
        "high" => Some(Some(Priority::High)),
        _ => None,
    }
}

fn parse_check(v: &str) -> Option<Option<Check>> {
    Some(Some(match v {
        "none" => return Some(None),
        "ok" => Check::Ok,
        "reset:cpu" => Check::Reset {
            cpu: true,
            priority: false,
        },
        "reset:priority" => Check::Reset {
            cpu: false,
            priority: true,
        },
        "reset:cpu_priority" => Check::Reset {
            cpu: true,
            priority: true,
        },
        "narrowed" => Check::Narrowed,
        "exited_early" => Check::ExitedEarly,
        _ => Check::Failed {
            code: code(v.strip_prefix("failed:")?)?,
        },
    }))
}

fn parse_start(v: &str) -> Option<Start> {
    Some(match v {
        "created" => Start::Created,
        "shell" => Start::Shell,
        "shell_no_process" => Start::ShellNoProcess,
        "not_exe" => Start::NotExe,
        _ => Start::Failed {
            code: code(v.strip_prefix("failed:")?)?,
        },
    })
}

fn parse_ended(v: &str) -> Option<Option<Ended>> {
    Some(Some(match v {
        "none" => return Some(None),
        "ended" => Ended::Ended,
        _ => {
            if let Some(c) = v.strip_prefix("failed:") {
                Ended::Failed { code: code(c)? }
            } else {
                Ended::NotConfirmed {
                    code: code(v.strip_prefix("not_confirmed:")?)?,
                }
            }
        }
    }))
}

#[cfg(test)]
mod tests;
