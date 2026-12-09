//! Launch profile formats 1, 2 and 3 and the launch result file format 1, frozen (R5, ADR 0034;
//! ADR 0022 and its amendments P4-13, P5-OE and P5-CPUMAP).
//!
//! The fixtures are the text files in `tests/fixtures/profile/frozen-1/` and
//! `tests/fixtures/launch-result/frozen-1/`, byte-exact and readable by eye. Every one must
//! decode with today's code; the format-3 profiles and every result file must encode back to the
//! same bytes; a format-1 or format-2 profile (read only, so a revert can restore what an older
//! build wrote) must decode to the profile its format-3 form decodes to.
//!
//! `bless_frozen_text_formats` writes them once (`RERUN_BLESS_FROZEN=1`, `overwrite` before the
//! first release only); the normal run never writes a fixture.

#![allow(
    clippy::unwrap_used,
    clippy::disallowed_methods,
    reason = "test code: a failure should abort the test; reads and blesses repository fixtures"
)]

use std::collections::BTreeSet;
use std::path::PathBuf;

use rerun_proto::cpu::pick::{CpuPick, Layout};
use rerun_proto::cpu::rule::{Bitness, CpuLimit, CpuRule, ExcludeFirst, Mode, Prefer, PreferL3};
use rerun_proto::launch::{
    AppliedCpu, Check, Ended, LaunchResult, Outcome, ResultErrorKind, SkipReason, Start,
};
use rerun_proto::launch::{decode as decode_result, encode as encode_result};
use rerun_proto::profile::{
    LaunchArg, LaunchProfile, Method, Priority, ProfileErrorKind, ProfileId,
    decode as decode_profile, encode as encode_profile,
};

/// `true` from the first release on (the same constant as `rerun-core`'s `freeze`).
const FROZEN_1_RELEASED: bool = false;

fn changed(what: &str) -> String {
    format!(
        "format change: {what}. A frozen format-1 fixture no longer reads; add a new format \
         version instead of changing format 1 (docs/adr/0034-format-freeze.md). Before the first \
         release (A6) a frozen fixture may be changed on purpose: say so in the commit message \
         and re-bless it with RERUN_BLESS_FROZEN=overwrite."
    )
}

fn dir(format: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../tests/fixtures")
        .join(format)
        .join("frozen-1")
}

fn files(format: &str, ext: &str) -> Vec<(String, Vec<u8>)> {
    let mut v: Vec<(String, Vec<u8>)> = std::fs::read_dir(dir(format))
        .unwrap_or_else(|e| {
            panic!(
                "{}",
                changed(&format!("the {format} fixtures are missing ({e})"))
            )
        })
        .filter_map(Result::ok)
        .filter(|e| e.path().extension().is_some_and(|x| x == ext))
        .map(|e| {
            (
                e.file_name().to_string_lossy().into_owned(),
                std::fs::read(e.path()).unwrap(),
            )
        })
        .collect();
    v.sort();
    assert!(
        !v.is_empty(),
        "{}",
        changed(&format!("no *.{ext} fixture in {format}"))
    );
    v
}

fn bless(format: &str, name: &str, bytes: &[u8]) {
    let over = match std::env::var("RERUN_BLESS_FROZEN").ok().as_deref() {
        Some("1") => false,
        Some("overwrite") => {
            // Never in CI, and never once format 1 is released (ADR 0034 section 2).
            assert!(
                !FROZEN_1_RELEASED && std::env::var_os("CI").is_none(),
                "RERUN_BLESS_FROZEN=overwrite is refused: in CI, or after the first release, a                  frozen fixture is never replaced; add a new format version"
            );
            true
        }
        _ => return,
    };
    let p = dir(format).join(name);
    if p.exists() && !over {
        return;
    }
    std::fs::create_dir_all(p.parent().unwrap()).unwrap();
    std::fs::write(p, bytes).unwrap();
}

// ---------- authoring (once) ----------

const GAME: &str = r"C:\Games\Invented Arena";

fn rule(exclude: Option<ExcludeFirst>) -> CpuRule {
    CpuRule {
        max_threads: Some(8),
        prefer: Prefer::Performance,
        single_l3: true,
        prefer_l3: None,
        smt: false,
        mode: Mode::Hard,
        exclude_first: exclude,
    }
}

fn base(method: Method, bitness: Bitness, cpu: Option<CpuLimit>) -> LaunchProfile {
    let start = format!(r"{GAME}\launcher.exe");
    let target = match method {
        Method::Direct => start.clone(),
        Method::Watch => format!(r"{GAME}\bin\arena.exe"),
    };
    LaunchProfile {
        method,
        start,
        target,
        bitness,
        priority: None,
        watch_timeout_s: 120,
        cpu,
        run: None,
        args: Vec::new(),
    }
}

fn with_run(mut p: LaunchProfile, args: &[&str]) -> LaunchProfile {
    let run = format!(r"{GAME}\arena_dx9.exe");
    p.target = run.clone();
    p.run = Some(run);
    p.args = args.iter().map(|a| LaunchArg::parse(a).unwrap()).collect();
    p
}

fn pick(group: u16, mask: u64, mode: Mode, layout: u64) -> Option<CpuLimit> {
    Some(CpuLimit::Pick(CpuPick {
        group,
        mask,
        mode,
        layout: Layout(layout),
    }))
}

/// The format-3 profiles; the first four also give the format-1 and format-2 files.
fn profiles() -> Vec<(&'static str, LaunchProfile)> {
    let mut p3 = Vec::new();
    let mut a = base(Method::Direct, Bitness::X64, None);
    a.priority = Some(Priority::AboveNormal);
    p3.push(("f3-direct-cpu-none", a));
    let mut b = base(
        Method::Direct,
        Bitness::X86,
        Some(CpuLimit::Rule(CpuRule {
            max_threads: Some(8),
            prefer: Prefer::Performance,
            single_l3: true,
            prefer_l3: Some(PreferL3::Largest),
            smt: false,
            mode: Mode::Soft,
            exclude_first: Some(ExcludeFirst::Core),
        })),
    );
    b.priority = Some(Priority::High);
    b.watch_timeout_s = 1;
    p3.push(("f3-direct-rule-every-field", b));
    let mut c = base(
        Method::Watch,
        Bitness::X64,
        Some(CpuLimit::Rule(CpuRule {
            max_threads: None,
            prefer: Prefer::Any,
            single_l3: false,
            prefer_l3: None,
            smt: true,
            mode: Mode::Hard,
            exclude_first: Some(ExcludeFirst::Thread),
        })),
    );
    c.priority = Some(Priority::Normal);
    c.watch_timeout_s = 45;
    p3.push(("f3-watch-rule-defaults", c));
    p3.push(("f3-watch-cpu-none", base(Method::Watch, Bitness::X86, None)));
    p3.push((
        "f3-pick-x64",
        base(
            Method::Direct,
            Bitness::X64,
            pick(1, 0xfffc, Mode::Hard, 0x0123_4567_89ab_cdef),
        ),
    ));
    p3.push((
        "f3-pick-x86-soft",
        base(
            Method::Direct,
            Bitness::X86,
            pick(0, 0xff, Mode::Soft, 0x00ab_cdef_0123_4567),
        ),
    ));
    p3.push((
        "f3-pick-watch-group-max",
        base(
            Method::Watch,
            Bitness::X64,
            pick(65535, u64::MAX, Mode::Hard, 0xffff_ffff_ffff_ffff),
        ),
    ));
    p3.push((
        "f3-run-args",
        with_run(
            base(
                Method::Direct,
                Bitness::X86,
                Some(CpuLimit::Rule(rule(None))),
            ),
            &["-skipintro", "+fov=1.2"],
        ),
    ));
    p3.push((
        "f3-run-eight-args-cpu-none",
        with_run(
            base(Method::Direct, Bitness::X64, None),
            &["-a", "-b=1", "+c", "-d.e", "-f_g", "+h-i", "-j", "+k=2"],
        ),
    ));
    p3.push((
        "f3-run-and-pick",
        with_run(
            base(Method::Direct, Bitness::X64, pick(0, 0b1111, Mode::Hard, 1)),
            &["-dx9"],
        ),
    ));
    p3
}

/// Format 1 and 2 text of a format-3 profile of the right shape.
fn older(p: &LaunchProfile, format: u32) -> String {
    let text = String::from_utf8(encode_profile(p).unwrap()).unwrap();
    let mut out = format!("rerun-profile {format}\n");
    for l in text.lines().skip(1) {
        let drop = l.starts_with("run=")
            || l.starts_with("args=")
            || (format == 1 && l.starts_with("cpu.exclude_first="));
        if !drop {
            out.push_str(l);
            out.push('\n');
        }
    }
    out
}

fn older_profiles() -> Vec<(&'static str, u32, LaunchProfile)> {
    let mut f1 = base(
        Method::Direct,
        Bitness::X86,
        Some(CpuLimit::Rule(rule(None))),
    );
    f1.priority = Some(Priority::High);
    let f1_none = base(Method::Watch, Bitness::X64, None);
    let mut f2 = base(
        Method::Watch,
        Bitness::X86,
        Some(CpuLimit::Rule(rule(Some(ExcludeFirst::Thread)))),
    );
    f2.priority = Some(Priority::AboveNormal);
    f2.watch_timeout_s = 77;
    let f2_core = base(
        Method::Direct,
        Bitness::X64,
        Some(CpuLimit::Rule(rule(Some(ExcludeFirst::Core)))),
    );
    vec![
        ("f1-direct-rule", 1, f1),
        ("f1-watch-cpu-none", 1, f1_none),
        ("f2-watch-rule-exclude-thread", 2, f2),
        ("f2-direct-rule-exclude-core", 2, f2_core),
    ]
}

fn id() -> ProfileId {
    ProfileId::from_hex("0123456789abcdef0123456789abcdef").unwrap()
}

fn result(outcome: Outcome) -> LaunchResult {
    LaunchResult {
        profile: id(),
        unix_s: 1_762_600_000,
        outcome,
        method: None,
        run: false,
        steam_start: None,
    }
}

fn applied(cpu: Option<AppliedCpu>, priority: Option<Priority>, check: Check) -> Outcome {
    Outcome::Applied {
        cpu,
        priority,
        check,
    }
}

fn skipped(reason: SkipReason) -> Outcome {
    Outcome::Skipped {
        reason,
        start: Start::Created,
        ended: None,
        priority_restore: None,
    }
}

/// Every reason of the result file. Exhaustive on purpose: a new `SkipReason` does not compile
/// until `reason_ix` names it with the next number, and `every_reason_is_listed_once` fails until
/// `every_reason` holds it, so `frozen_results_cover_every_reason_and_every_line` asks for a
/// fixture of it.
const REASON_KINDS: usize = 26;

fn reason_ix(r: SkipReason) -> usize {
    match r {
        SkipReason::ProfileMissing => 0,
        SkipReason::ProfileUnreadable { .. } => 1,
        SkipReason::ProfileReparsePoint => 2,
        SkipReason::ProfileNotAFile => 3,
        SkipReason::ProfileInvalid => 4,
        SkipReason::MethodUnsupported => 5,
        SkipReason::PathMismatch => 6,
        SkipReason::TopologyUnavailable => 7,
        SkipReason::TopologyInvalid => 8,
        SkipReason::SelectionEmpty => 9,
        SkipReason::LayoutChanged => 10,
        SkipReason::MaskTooWide => 11,
        SkipReason::SpawnFailed { .. } => 12,
        SkipReason::JobFailed { .. } => 13,
        SkipReason::ReadBackFailed { .. } => 14,
        SkipReason::Mismatch => 15,
        SkipReason::CpuSetsFailed { .. } => 16,
        SkipReason::ResumeFailed { .. } => 17,
        SkipReason::ElevationRequired => 18,
        SkipReason::RunFailed { .. } => 19,
        SkipReason::TargetNotFound => 20,
        SkipReason::JobIneffective => 21,
        SkipReason::TargetElevated => 22,
        SkipReason::TargetDenied { .. } => 23,
        SkipReason::SearchFailed { .. } => 24,
        SkipReason::PriorityFailed { .. } => 25,
    }
}

fn every_reason() -> Vec<SkipReason> {
    let code = 87;
    vec![
        SkipReason::ProfileMissing,
        SkipReason::ProfileUnreadable { code },
        SkipReason::ProfileReparsePoint,
        SkipReason::ProfileNotAFile,
        SkipReason::ProfileInvalid,
        SkipReason::MethodUnsupported,
        SkipReason::PathMismatch,
        SkipReason::TopologyUnavailable,
        SkipReason::TopologyInvalid,
        SkipReason::SelectionEmpty,
        SkipReason::LayoutChanged,
        SkipReason::MaskTooWide,
        SkipReason::SpawnFailed { code },
        SkipReason::JobFailed { code },
        SkipReason::ReadBackFailed { code },
        SkipReason::Mismatch,
        SkipReason::CpuSetsFailed { code },
        SkipReason::ResumeFailed { code },
        SkipReason::ElevationRequired,
        SkipReason::RunFailed { code },
        SkipReason::TargetNotFound,
        SkipReason::JobIneffective,
        SkipReason::TargetElevated,
        SkipReason::TargetDenied { code },
        SkipReason::SearchFailed { code },
        SkipReason::PriorityFailed { code },
    ]
}

#[test]
fn every_reason_is_listed_once() {
    let mut seen = vec![0u32; REASON_KINDS];
    for r in every_reason() {
        seen[reason_ix(r)] += 1;
    }
    assert!(
        seen.iter().all(|n| *n == 1),
        "{}",
        changed(&format!("a result reason is not listed once ({seen:?})"))
    );
}

fn results() -> Vec<(String, LaunchResult)> {
    let hard = AppliedCpu {
        mode: Mode::Hard,
        threads: 8,
        of: 32,
    };
    let soft = AppliedCpu {
        mode: Mode::Soft,
        threads: 4096,
        of: 4096,
    };
    let mut v: Vec<(String, LaunchResult)> = Vec::new();
    let mut add = |n: &str, r: LaunchResult| v.push((n.to_owned(), r));
    add(
        "applied-hard-ok",
        result(applied(Some(hard), None, Check::Ok)),
    );
    add(
        "applied-no-limit-priority",
        result(applied(None, Some(Priority::High), Check::Ok)),
    );
    add(
        "applied-soft-reset-cpu",
        result(applied(
            Some(soft),
            Some(Priority::Normal),
            Check::Reset {
                cpu: true,
                priority: false,
            },
        )),
    );
    add(
        "applied-reset-priority",
        result(applied(
            Some(hard),
            Some(Priority::AboveNormal),
            Check::Reset {
                cpu: false,
                priority: true,
            },
        )),
    );
    add(
        "applied-reset-both",
        result(applied(
            Some(hard),
            Some(Priority::High),
            Check::Reset {
                cpu: true,
                priority: true,
            },
        )),
    );
    add(
        "applied-narrowed",
        result(applied(Some(hard), None, Check::Narrowed)),
    );
    add(
        "applied-exited-early",
        result(applied(Some(hard), None, Check::ExitedEarly)),
    );
    add(
        "applied-check-failed",
        result(applied(Some(hard), None, Check::Failed { code: 5 })),
    );
    let mut r = result(applied(Some(hard), None, Check::Ok));
    r.method = Some(Method::Direct);
    r.run = true;
    add("applied-direct-run", r);
    let mut r = result(applied(Some(hard), Some(Priority::Normal), Check::Ok));
    r.method = Some(Method::Watch);
    add("applied-watch", r);
    for reason in every_reason() {
        let name = reason.name();
        let mut r = result(skipped(reason));
        if reason.watch_only() {
            r.method = Some(Method::Watch);
        }
        if matches!(reason, SkipReason::RunFailed { .. }) {
            r.method = Some(Method::Direct);
        }
        add(&format!("skipped-{}", name.replace('_', "-")), r);
    }
    // Everything the other lines of a skipped result can say.
    let with = |reason, start, ended, restore| {
        result(Outcome::Skipped {
            reason,
            start,
            ended,
            priority_restore: restore,
        })
    };
    add(
        "skipped-start-shell",
        with(SkipReason::ElevationRequired, Start::Shell, None, None),
    );
    add(
        "skipped-start-shell-no-process",
        with(
            SkipReason::ElevationRequired,
            Start::ShellNoProcess,
            None,
            None,
        ),
    );
    add(
        "skipped-start-not-exe",
        with(SkipReason::ElevationRequired, Start::NotExe, None, None),
    );
    add(
        "skipped-start-failed",
        with(
            SkipReason::SpawnFailed { code: 2 },
            Start::Failed { code: 193 },
            None,
            None,
        ),
    );
    add(
        "skipped-child-ended",
        with(
            SkipReason::Mismatch,
            Start::Created,
            Some(Ended::Ended),
            None,
        ),
    );
    add(
        "skipped-child-failed",
        with(
            SkipReason::Mismatch,
            Start::Created,
            Some(Ended::Failed { code: 5 }),
            None,
        ),
    );
    add(
        "skipped-child-not-confirmed",
        with(
            SkipReason::JobFailed { code: 87 },
            Start::Created,
            Some(Ended::NotConfirmed { code: 258 }),
            None,
        ),
    );
    let mut r = with(
        SkipReason::CpuSetsFailed { code: 5 },
        Start::Created,
        None,
        Some(1314),
    );
    r.method = Some(Method::Watch);
    add("skipped-priority-restore-failed", r);
    let mut r = with(SkipReason::PathMismatch, Start::Created, None, None);
    r.steam_start = Some("AssassinsCreed_Game.exe".to_owned());
    add("skipped-path-mismatch-steam-start", r);
    let mut r = with(SkipReason::ElevationRequired, Start::Shell, None, None);
    r.method = Some(Method::Direct);
    r.run = true;
    add("skipped-elevation-run", r);
    v
}

#[test]
fn bless_frozen_text_formats() {
    if std::env::var_os("RERUN_BLESS_FROZEN").is_none() {
        return;
    }
    for (name, p) in profiles() {
        bless(
            "profile",
            &format!("{name}.profile"),
            &encode_profile(&p).unwrap(),
        );
    }
    for (name, f, p) in older_profiles() {
        bless(
            "profile",
            &format!("{name}.profile"),
            older(&p, f).as_bytes(),
        );
    }
    for (name, r) in results() {
        let b = encode_result(&r).unwrap_or_else(|e| panic!("{name}: {e}"));
        bless("launch-result", &format!("{name}.result"), &b);
    }
}

// ---------- the freeze: launch profile ----------

#[test]
fn frozen_profiles_decode_and_format_3_reads_back_byte_for_byte() {
    for (name, b) in files("profile", "profile") {
        let p = decode_profile(&b)
            .unwrap_or_else(|e| panic!("{}", changed(&format!("{name} no longer decodes: {e}"))));
        let header = std::str::from_utf8(&b)
            .unwrap()
            .lines()
            .next()
            .unwrap()
            .to_owned();
        if header == "rerun-profile 3" {
            assert!(
                encode_profile(&p).unwrap() == b,
                "{}",
                changed(&format!("{name} does not encode back to its bytes"))
            );
        } else {
            // Read only: the format-3 form of the same profile means the same.
            let n3 = encode_profile(&p).unwrap();
            assert_eq!(decode_profile(&n3).unwrap(), p, "{}", changed(&name));
        }
    }
}

/// `key=value` pairs of every frozen profile, as `key=value` words.
fn profile_words() -> (BTreeSet<String>, BTreeSet<u32>) {
    let (mut w, mut formats) = (BTreeSet::new(), BTreeSet::new());
    for (_, b) in files("profile", "profile") {
        let t = String::from_utf8(b).unwrap();
        let mut lines = t.lines();
        formats.insert(
            lines
                .next()
                .unwrap()
                .trim_start_matches("rerun-profile ")
                .parse()
                .unwrap(),
        );
        for l in lines {
            let (k, v) = l.split_once('=').unwrap();
            let v = match k {
                "start" | "target" => "<path>".to_owned(),
                "run" if v != "none" => "<path>".to_owned(),
                "args" if v != "none" => "<args>".to_owned(),
                "watch_timeout_s" | "cpu.max_threads" | "cpu.group" | "cpu.mask" | "cpu.layout" => {
                    if v == "none" {
                        "none".to_owned()
                    } else {
                        "<n>".to_owned()
                    }
                }
                _ => v.to_owned(),
            };
            w.insert(format!("{k}={v}"));
        }
    }
    (w, formats)
}

#[test]
fn frozen_profiles_cover_every_format_key_and_value() {
    let (w, formats) = profile_words();
    assert_eq!(
        formats,
        BTreeSet::from([1, 2, 3]),
        "{}",
        changed("a profile format has no fixture")
    );
    for want in [
        "method=direct",
        "method=watch",
        "bitness=x86",
        "bitness=x64",
        "priority=none",
        "priority=normal",
        "priority=above_normal",
        "priority=high",
        "watch_timeout_s=<n>",
        "cpu=none",
        "cpu=rule",
        "cpu=pick",
        "cpu.prefer=performance",
        "cpu.prefer=any",
        "cpu.single_l3=true",
        "cpu.single_l3=false",
        "cpu.prefer_l3=none",
        "cpu.prefer_l3=largest",
        "cpu.smt=true",
        "cpu.smt=false",
        "cpu.mode=hard",
        "cpu.mode=soft",
        "cpu.max_threads=none",
        "cpu.max_threads=<n>",
        "cpu.exclude_first=none",
        "cpu.exclude_first=thread",
        "cpu.exclude_first=core",
        "run=none",
        "run=<path>",
        "args=none",
        "args=<args>",
        "cpu.group=<n>",
        "cpu.mask=<n>",
        "cpu.layout=<n>",
    ] {
        assert!(
            w.contains(want),
            "{}",
            changed(&format!("no frozen profile has {want}"))
        );
    }
}

#[test]
fn unknown_profile_formats_keys_and_values_are_refused_cleanly() {
    let b = std::fs::read(dir("profile").join("f3-run-args.profile")).unwrap();
    let t = String::from_utf8(b).unwrap();
    let kind = |s: &str| decode_profile(s.as_bytes()).unwrap_err().kind;
    for n in ["0", "4", "99", "4294967296", "-1", "03", ""] {
        let k = kind(&t.replacen("rerun-profile 3", &format!("rerun-profile {n}"), 1));
        assert!(
            matches!(
                k,
                ProfileErrorKind::UnsupportedFormat(_) | ProfileErrorKind::BadHeader
            ),
            "format {n:?}: {k:?}"
        );
    }
    assert_eq!(
        kind(&t.replacen("rerun-profile 3", "rerun-profile 4", 1)),
        ProfileErrorKind::UnsupportedFormat(4)
    );
    assert_eq!(
        kind(&format!("{t}future=1\n")),
        ProfileErrorKind::UnknownKey
    );
    assert!(matches!(
        kind(&t.replacen("method=direct", "method=ifeo", 1)),
        ProfileErrorKind::BadValue { key: "method" }
    ));
    assert!(matches!(
        kind(&t.replacen("priority=none", "priority=realtime", 1)),
        ProfileErrorKind::BadValue { key: "priority" }
    ));
    assert!(matches!(
        kind(&t.replacen("cpu=rule", "cpu=auto", 1)),
        ProfileErrorKind::BadValue { key: "cpu" }
    ));
    assert!(matches!(
        kind(&t.replacen("cpu.mode=hard", "cpu.mode=medium", 1)),
        ProfileErrorKind::BadValue { key: "cpu.mode" }
    ));
    assert_eq!(
        kind(&t.replacen("bitness=x86\n", "bitness=x86\nnew_key=1\n", 1)),
        ProfileErrorKind::UnknownKey
    );
    assert_eq!(
        kind(&t.replacen(
            "bitness=x86
priority=none
",
            "priority=none
bitness=x86
",
            1
        )),
        ProfileErrorKind::UnexpectedKey {
            expected: "bitness"
        }
    );
    assert_eq!(
        kind(&t.replace('\n', "\r\n")),
        ProfileErrorKind::CarriageReturn
    );
    assert_eq!(kind(t.trim_end()), ProfileErrorKind::NoFinalNewline);
    // The pick branch belongs to format 3 only: formats 1 and 2 have never known it.
    let pick = std::fs::read_to_string(dir("profile").join("f3-pick-x64.profile")).unwrap();
    for older in ["1", "2"] {
        let k = kind(&pick.replacen("rerun-profile 3", &format!("rerun-profile {older}"), 1));
        assert!(
            matches!(k, ProfileErrorKind::BadValue { key: "cpu" }),
            "format {older}: {k:?}"
        );
    }
}

// ---------- the freeze: launch result ----------

#[test]
fn frozen_results_decode_and_read_back_byte_for_byte() {
    for (name, b) in files("launch-result", "result") {
        let r = decode_result(&b)
            .unwrap_or_else(|e| panic!("{}", changed(&format!("{name} no longer decodes: {e}"))));
        assert!(
            encode_result(&r).unwrap() == b,
            "{}",
            changed(&format!("{name} does not encode back to its bytes"))
        );
    }
}

#[test]
fn frozen_results_cover_every_reason_and_every_line() {
    let mut reasons = BTreeSet::new();
    let (mut checks, mut starts, mut ended, mut other) = (
        BTreeSet::new(),
        BTreeSet::new(),
        BTreeSet::new(),
        BTreeSet::new(),
    );
    for (_, b) in files("launch-result", "result") {
        let t = String::from_utf8(b).unwrap();
        for l in t.lines().skip(1) {
            let (k, v) = l.split_once('=').unwrap();
            match k {
                "rule" => {
                    if let Some(r) = v.strip_prefix("skipped:") {
                        reasons.insert(r.split(':').next().unwrap().to_owned());
                    } else {
                        other.insert("rule=applied".to_owned());
                    }
                }
                "check" => {
                    checks.insert(v.split(':').next().unwrap().to_owned());
                }
                "start" => {
                    starts.insert(v.split(':').next().unwrap().to_owned());
                }
                "rule_child" => {
                    ended.insert(v.split(':').next().unwrap().to_owned());
                }
                "cpu" => {
                    other.insert(format!("cpu={}", v.split(':').next().unwrap()));
                }
                "priority" => {
                    other.insert(format!("priority={v}"));
                }
                "method" | "run" | "steam_start" | "priority_restore" => {
                    other.insert(k.to_owned());
                }
                _ => {}
            }
        }
    }
    let want: BTreeSet<String> = every_reason().iter().map(|r| r.name().to_owned()).collect();
    assert_eq!(
        reasons,
        want,
        "{}",
        changed("the reasons the fixtures cover are not the reasons of the format")
    );
    for c in ["none", "ok", "narrowed", "reset", "exited_early", "failed"] {
        assert!(
            checks.contains(c),
            "{}",
            changed(&format!("no result with check={c}"))
        );
    }
    for c in ["created", "shell", "shell_no_process", "not_exe", "failed"] {
        assert!(
            starts.contains(c),
            "{}",
            changed(&format!("no result with start={c}"))
        );
    }
    for c in ["none", "ended", "failed", "not_confirmed"] {
        assert!(
            ended.contains(c),
            "{}",
            changed(&format!("no result with rule_child={c}"))
        );
    }
    for c in [
        "cpu=none",
        "cpu=hard",
        "cpu=soft",
        "priority=none",
        "priority=normal",
        "priority=above_normal",
        "priority=high",
        "method",
        "run",
        "steam_start",
        "priority_restore",
    ] {
        assert!(
            other.contains(c),
            "{}",
            changed(&format!("no result with {c}"))
        );
    }
}

#[test]
fn unknown_result_formats_keys_and_values_are_refused_cleanly() {
    let b = std::fs::read(dir("launch-result").join("applied-direct-run.result")).unwrap();
    let t = String::from_utf8(b).unwrap();
    let kind = |s: &str| decode_result(s.as_bytes()).unwrap_err().kind;
    assert!(matches!(
        kind(&t.replacen("rerun-result 1", "rerun-result 2", 1)),
        ResultErrorKind::UnsupportedFormat(2)
    ));
    assert!(matches!(
        kind(&t.replacen("rerun-result 1", "rerun-result 0", 1)),
        ResultErrorKind::UnsupportedFormat(0)
    ));
    assert!(matches!(
        kind(&t.replacen("rule=applied", "rule=resumed", 1)),
        ResultErrorKind::BadValue { .. }
    ));
    assert!(matches!(
        kind(&t.replacen("check=ok", "check=fine", 1)),
        ResultErrorKind::BadValue { .. }
    ));
    assert!(matches!(
        kind(&format!("{t}future=1\n")),
        ResultErrorKind::TrailingLine | ResultErrorKind::UnexpectedKey { .. }
    ));
    assert!(matches!(
        kind(&t.replacen("start=created", "start=detached", 1)),
        ResultErrorKind::BadValue { .. }
    ));
    // A reason a later version adds is not read as another one.
    let skipped =
        std::fs::read_to_string(dir("launch-result").join("skipped-mismatch.result")).unwrap();
    assert!(matches!(
        kind(&skipped.replacen("skipped:mismatch", "skipped:future_reason", 1)),
        ResultErrorKind::BadValue { .. }
    ));
}
