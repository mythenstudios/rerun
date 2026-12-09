//! Tests of `flow` against the fake system layer (P5-1). The CLI's tests run every read
//! command through `flow` with golden output (`rerun-cli`); `rerun-cli/src/flow_tests.rs` runs
//! `flow::game` on an index signed with the test key. Here:
//! - FG1 the guard order: an elevated process stops at the first gate and nothing is read; an
//!   unknown install folder stops before the forbidden roots; unresolvable forbidden roots stop
//!   before a Rerun folder that cannot be opened (control: that folder alone is
//!   `Gate::AppDir`); a passed guard never creates Rerun's folder.
//! - FF1 to FF4 the fixes of a report: one fix per variant ID with one `Solved` per issue that
//!   names it (`when` per issue), the refusal per variant kept apart from `when`, the copies
//!   of one fix (identical by the loader, P5-4) speak once.
//! - FL1 the library without Steam: the Steam event, no library, the requested app IDs missing
//!   once each in the order asked; a `Break` stops the stream and is returned.
//! - FL2 (moved from `rerun-cli`) the counts: a failed game candidate is an issue whatever
//!   the main executable, a failed installer is not.
//! - FS1 the status of an empty Rerun folder: no transaction, no launch folder, no holder.

use std::ops::ControlFlow;
use std::path::{Path, PathBuf};

use crate::catalog::Topo;
use crate::detect::steam::RootSource;
use crate::policy::root::{AppDir, Create};
use crate::sys::KnownFolder;
use crate::sys::fake::{FakeHttp, FakeSystem};
use crate::topo::{AntiCheatState, LaunchProblem, Refusal, StepKind, Tri};

use super::{
    Env, Gate, IssueView, LibraryEvent, OwnedReport, VariantView, fixes, guard, library, open_app,
    status,
};

const INSTALL: &str = r"C:\Users\Player\AppData\Local\Programs\Rerun";
const RERUN: &str = r"C:\Users\Player\AppData\Local\Rerun";

fn sys() -> FakeSystem {
    FakeSystem::builder()
        .windows_layout()
        .dir(INSTALL)
        .build()
        .unwrap()
}

fn install() -> Result<PathBuf, String> {
    Ok(PathBuf::from(INSTALL))
}

#[test]
fn fg1_the_guard_order() {
    let http = FakeHttp::default();
    let s = sys();
    let ok = install();
    // Elevated: the first gate, nothing of the file system read.
    s.fake_registry().set_elevated(true);
    s.fake_fs().record_calls(true);
    let g = guard(Env {
        sys: &s,
        http: &http,
        install: &ok,
    });
    assert!(matches!(g, Err(Gate::Elevated(_))));
    let calls = s.fake_fs().take_calls();
    assert!(calls.is_empty(), "{calls:?}");
    s.fake_registry().set_elevated(false);
    // The install folder unknown: before the forbidden roots, nothing read.
    let unknown = Err("no current exe".to_owned());
    let g = guard(Env {
        sys: &s,
        http: &http,
        install: &unknown,
    });
    assert!(matches!(g, Err(Gate::InstallUnknown(e)) if e == "no current exe"));
    let calls = s.fake_fs().take_calls();
    assert!(calls.is_empty(), "{calls:?}");
    // Forbidden roots that do not resolve (the Windows folder unknown) while Rerun's folder
    // cannot be opened either (a file at its name): the forbidden roots come first.
    let bare = FakeSystem::builder()
        .windows_layout()
        .dir(INSTALL)
        .file(RERUN, b"not a folder".to_vec())
        .without_known_folder(KnownFolder::Windows)
        .build()
        .unwrap();
    let g = guard(Env {
        sys: &bare,
        http: &http,
        install: &ok,
    });
    assert!(matches!(g, Err(Gate::Forbidden(_))));
    // Control: in that world Rerun's folder alone is refused, so a swapped order would give
    // `Gate::AppDir`.
    assert!(matches!(open_app(&bare), Err(Gate::AppDir(_))));
    // Passed: Rerun's folder is opened only if it exists, never created.
    let g = guard(Env {
        sys: &s,
        http: &http,
        install: &ok,
    })
    .map_err(|_| "guard")
    .unwrap();
    // Control: a guard that passes reads (the record above bites).
    assert!(!s.fake_fs().take_calls().is_empty());
    s.fake_fs().record_calls(false);
    assert!(g.app().is_none());
    drop(g);
    assert!(AppDir::open(&s, Create::Never).unwrap().is_none());
    assert!(open_app(&s).unwrap().is_none());
}

/// A Topo in the shape of Assassin's Creed (invented IDs and steps): one variant ID under two
/// issues, and a second variant under the second issue.
fn topo() -> Topo {
    let step = r#"{"compat_layer":{"exe":"game.exe","layers":["HIGHDPIAWARE"]}}"#;
    let src = r#"{"type":"repo","url":"https://github.com/example/patch"}"#;
    serde_json::from_str(&format!(
        r#"{{"format":1,"id":"invented-game","title":"Invented Game","status":"active","rev":1,
"match":{{"steam_appid":220,"exes":[{{"path":"game.exe","sha256":"{h}","api":"d3d9"}}]}},
"issues":[
 {{"id":"controller","title":"Controllers","variants":[{{"id":"patch","status":"unverified","kind":"fix","steps":[{step}],"sources":[{src}]}}]}},
 {{"id":"online","title":"Online","when":{{"gpu.vendor":"nvidia"}},"variants":[
   {{"id":"patch","status":"verified","kind":"fix","steps":[{step}],"sources":[{src},{src}]}},
   {{"id":"limit","status":"verified","kind":"fix","steps":[{{"cpu":{{"max_threads":8}}}}]}}]}}
]}}"#,
        h = "0".repeat(64)
    ))
    .unwrap()
}

/// The report of [`topo`] with `refused`/`warned` per (issue, variant).
fn report(when: [Tri; 2], per: &[(usize, usize, Option<Refusal>, Vec<StepKind>)]) -> OwnedReport {
    let t = topo();
    let issues = t
        .issues
        .iter()
        .enumerate()
        .map(|(i, issue)| IssueView {
            issue: issue.clone(),
            when: when[i],
            variants: issue
                .variants
                .iter()
                .enumerate()
                .map(|(v, variant)| {
                    let (refused, warned) = per
                        .iter()
                        .find(|(pi, pv, ..)| (*pi, *pv) == (i, v))
                        .map_or((None, Vec::new()), |(_, _, r, w)| (*r, w.clone()));
                    VariantView {
                        variant: variant.clone(),
                        refused,
                        warned,
                    }
                })
                .collect(),
        })
        .collect();
    OwnedReport {
        topo: t,
        main_exe: None,
        launch: Err(LaunchProblem::NoMethod),
        anti_cheat: AntiCheatState::Clear,
        options: vec![],
        issues,
        several_gpus: false,
    }
}

/// A need without an index: only the ID is real.
fn stub(id: &str) -> super::PackageNeed {
    super::PackageNeed {
        id: id.to_owned(),
        name: id.to_owned(),
        version: "1.0".to_owned(),
        license: "MIT".to_owned(),
        tier: crate::catalog::model::Tier::Established,
        repo: None,
        page: None,
        downloads: Vec::new(),
        state: super::NeedState::Missing,
    }
}

#[test]
fn ff1_one_fix_per_variant_id() {
    let f = fixes(&report([Tri::Yes, Tri::No], &[]), &stub);
    let ids: Vec<&str> = f.iter().map(|f| f.variant.as_str()).collect();
    assert_eq!(ids, ["patch", "limit"]);
    let patch = &f[0];
    let solved: Vec<(&str, Tri, usize)> = patch
        .solves
        .iter()
        .map(|s| (s.issue.as_str(), s.when, s.sources.len()))
        .collect();
    // `when` and the evidence stay per issue.
    assert_eq!(
        solved,
        [("controller", Tri::Yes, 1), ("online", Tri::No, 2)]
    );
    assert_eq!(patch.refused, None);
    assert_eq!(f[1].solves.len(), 1);
}

#[test]
fn ff2_the_refusal_per_variant_is_kept_apart_from_when() {
    let ac = Some(Refusal::AntiCheat(StepKind::CompatLayer));
    let f = fixes(
        &report(
            [Tri::Yes, Tri::Yes],
            &[(0, 0, ac, Vec::new()), (1, 0, ac, Vec::new())],
        ),
        &stub,
    );
    assert_eq!(f[0].refused, ac);
    assert!(f[0].solves.iter().all(|s| s.when == Tri::Yes));
    // The other variant of the second issue is not refused.
    assert_eq!(f[1].refused, None);
}

/// The loader makes every copy of an ID the same fix (P5-4), and the engine assesses a variant
/// by its steps only: the copies carry the same refusal and warnings, which the fix holds once.
#[test]
fn ff3_the_copies_of_one_fix_speak_once() {
    crate::catalog::check::topo(&topo(), crate::catalog::check::Rules::Release).unwrap();
    let ac = Some(Refusal::AntiCheat(StepKind::CompatLayer));
    let warned = vec![StepKind::IniSet, StepKind::RegistrySet];
    let f = fixes(
        &report(
            [Tri::Yes, Tri::Unknown],
            &[(0, 0, ac, warned.clone()), (1, 0, ac, warned.clone())],
        ),
        &stub,
    );
    assert_eq!(f[0].refused, ac);
    assert_eq!(f[0].warned, warned, "once, not per copy");
    let when: Vec<Tri> = f[0].solves.iter().map(|s| s.when).collect();
    assert_eq!(when, [Tri::Yes, Tri::Unknown], "when stays per issue");
}

/// FF4 (P5-2a review, rule 5): each `Solved` carries the tradeoffs its issue's copy names, so
/// a fix with two copies shows both issues' side effects before the apply.
#[test]
fn ff4_each_solved_carries_its_tradeoffs() {
    let mut r = report([Tri::Yes, Tri::Yes], &[]);
    r.issues[0].variants[0].variant.tradeoffs = vec!["the menu font is smaller".to_owned()];
    r.issues[1].variants[0].variant.tradeoffs = vec![
        "online play is off".to_owned(),
        "achievements are off".to_owned(),
    ];
    let f = fixes(&r, &stub);
    let patch = &f[0];
    assert_eq!(patch.variant, "patch");
    let t: Vec<(&str, Vec<&str>)> = patch
        .solves
        .iter()
        .map(|s| {
            (
                s.issue.as_str(),
                s.tradeoffs.iter().map(String::as_str).collect(),
            )
        })
        .collect();
    assert_eq!(
        t,
        [
            ("controller", vec!["the menu font is smaller"]),
            ("online", vec!["online play is off", "achievements are off"]),
        ]
    );
}

#[test]
fn fl1_the_library_without_steam() {
    let s = sys();
    let ok = install();
    let fr = super::forbidden_roots(&s, &ok).map_err(|_| "fr").unwrap();
    let mut seen = Vec::new();
    let facts = library::<()>(&s, &fr, &[7, 9, 7], false, &mut |ev| {
        seen.push(match ev {
            LibraryEvent::Steam(st) => format!("steam {:?}", st.root.map(RootSource::key)),
            LibraryEvent::Library { index, .. } => format!("library {index}"),
            LibraryEvent::Row { app, .. } => format!("app {}", app.app_id),
        });
        ControlFlow::Continue(())
    })
    .unwrap();
    assert_eq!(seen, ["steam None"]);
    assert_eq!(facts.missing, [7, 9]);
    assert_eq!(facts.counts.libraries, 0);
    assert_eq!(facts.counts.apps, 0);
    let stopped = library(&s, &fr, &[], false, &mut |_| ControlFlow::Break("closed"));
    assert_eq!(stopped, Err("closed"));
}

#[test]
fn fl2_a_failed_game_candidate_is_an_issue_whatever_the_main_executable() {
    use crate::detect::exe::{Candidate, ExeError, GameExes, Main, Role, WalkStats};
    use crate::detect::pe::{PeError, PeErrorKind, PeReadError};
    use crate::path::RelPath;
    let failed = |path: &str, role| Candidate {
        path: RelPath::parse(path).unwrap(),
        depth: 0,
        listed_len: 1 << 20,
        similarity: 0,
        role,
        facts: Err(ExeError::Pe(PeReadError::Parse {
            file: RelPath::parse(path).unwrap(),
            error: PeError {
                kind: PeErrorKind::Truncated,
                offset: Some(0x3c),
            },
        })),
    };
    let exes = GameExes {
        stats: WalkStats {
            complete: true,
            listed_dirs: 1,
            entries: 2,
            exes_found: 2,
            depth_cut: 0,
            skipped_dirs: Vec::new(),
        },
        candidates: vec![
            failed("game_dx12.exe", Role::Game),
            failed("setup.exe", Role::Installer),
        ],
        main: Main::One(0),
        issues: Vec::new(),
        anti_cheat: crate::detect::exe::AntiCheatScan::default(),
    };
    let mut counts = super::LibraryCounts::default();
    super::library::tally(&mut counts, &exes);
    // One main executable; the failed game candidate is an issue, the installer is not.
    assert_eq!((counts.one, counts.issues), (1, 1));
}

#[test]
fn fs1_the_status_of_an_empty_folder() {
    let s = sys();
    s.fake_fs().mkdir_all(Path::new(RERUN)).unwrap();
    s.fake_fs().sync_all();
    let app = open_app(&s).map_err(|_| "app").unwrap().unwrap();
    let v = status(&s, &app).unwrap();
    assert!(v.status.txns.is_empty());
    assert!(v.holders.is_empty());
    assert!(matches!(v.launch, Ok(None)));
}

/// FF5 (P5-5a): a fix says which packages its steps name and whether a step needs the helper,
/// so a front end that cannot download or elevate yet does not offer it.
#[test]
fn ff5_a_fix_names_its_packages_and_the_helper() {
    let mut r = report([Tri::Yes, Tri::Yes], &[]);
    r.issues[1].variants[1].variant.steps = serde_json::from_str(
        r#"[{"package":"fix-pack"},{"firewall_rule":{"exe":"game.exe","direction":"out"}}]"#,
    )
    .unwrap();
    let f = fixes(&r, &stub);
    assert!(f[0].packages.is_empty() && !f[0].needs_helper);
    let ids: Vec<&str> = f[1].packages.iter().map(|p| p.id.as_str()).collect();
    assert_eq!(ids, ["fix-pack"]);
    assert!(f[1].needs_helper);
}

/// FL3 (P5-6a, moved from the CLI's `launch_lines`): the typed note of each last start: the
/// option still set (no holder, a holder, a forgotten holder), the launcher a `direct` check
/// covered, the target of a `watch` start; the words of `watch`; the failed priority restore;
/// no note when nothing is wrong; the game's line by its profile ID.
#[test]
fn fl3_launch_lines_type_each_note() {
    use super::{Holder, LaunchNote, launch_lines, launch_of};
    use crate::escape;
    use crate::exec::launch_result::{Check, LaunchResult, Outcome, ProfileId, SkipReason, Start};
    use crate::exec::{LaunchEntry, LaunchResults};
    use crate::journal::TxnId;
    use crate::plan::profile_id;
    use crate::prim::launch_method::ProfileMethod;

    let result = |id: ProfileId, outcome, method| LaunchEntry {
        id,
        result: Ok(LaunchResult {
            profile: id,
            unix_s: 1_762_600_000,
            outcome,
            method,
            run: false,
            steam_start: None,
        }),
    };
    let skipped = |reason, restore| Outcome::Skipped {
        reason,
        start: Start::Created,
        ended: None,
        priority_restore: restore,
    };
    let applied = Outcome::Applied {
        cpu: None,
        priority: None,
        check: Check::Ok,
    };
    let ids: Vec<ProfileId> = (1..=9).map(profile_id).collect();
    let r = LaunchResults {
        entries: vec![
            // 1: profile missing, no holder.
            result(ids[0], skipped(SkipReason::ProfileMissing, None), None),
            // 2: profile missing, a holder.
            result(ids[1], skipped(SkipReason::ProfileMissing, None), None),
            // 3: profile missing, a forgotten holder.
            result(ids[2], skipped(SkipReason::ProfileMissing, None), None),
            // 4: direct check of a launcher.
            result(ids[3], applied.clone(), Some(ProfileMethod::Direct)),
            // 5: watch, applied.
            result(ids[4], applied.clone(), Some(ProfileMethod::Watch)),
            // 6: a watch-only reason with a failed priority restore.
            result(
                ids[5],
                skipped(SkipReason::JobFailed { code: 5 }, Some(5)),
                Some(ProfileMethod::Watch),
            ),
            // 7: nothing wrong, even with a launcher holder: the method is unknown.
            result(ids[6], applied, None),
            // 8: no method, a failed restore: the words of `watch` all the same.
            result(
                ids[7],
                skipped(SkipReason::JobFailed { code: 5 }, Some(7)),
                None,
            ),
            // 9: no method, a reason only `watch` writes.
            result(ids[8], skipped(SkipReason::TargetNotFound, None), None),
        ],
        other: 0,
    };
    let t = |n: u32| -> TxnId { format!("{n:08}-0123456789abcdef").parse().unwrap() };
    let holder = |i: usize, txn, forgotten, launcher: bool, watch: bool| Holder {
        id: ids[i],
        txn,
        forgotten,
        launcher: launcher.then(|| escape::path(r"D:\G\launcher.exe").into_owned()),
        watch: watch.then(|| escape::path(r"D:\G\game.exe").into_owned()),
    };
    let holders = [
        holder(1, t(2), false, false, false),
        holder(2, t(3), true, false, false),
        holder(3, t(4), false, true, false),
        holder(4, t(5), false, false, true),
        holder(5, t(6), false, false, true),
        holder(6, t(7), false, true, true),
    ];
    let lines = launch_lines(&r, &holders);
    let notes: Vec<Option<&LaunchNote>> = lines.iter().map(|l| l.note.as_ref()).collect();
    assert_eq!(notes[0], Some(&LaunchNote::OptionStillSet { held: None }));
    assert_eq!(
        notes[1],
        Some(&LaunchNote::OptionStillSet { held: Some(t(2)) })
    );
    assert_eq!(notes[2], Some(&LaunchNote::OptionStillSetForgotten));
    assert!(
        matches!(notes[3], Some(LaunchNote::CheckedLauncher(s)) if s.as_str().contains("launcher.exe"))
    );
    assert!(matches!(notes[4], Some(LaunchNote::Watched(s)) if s.as_str().contains("game.exe")));
    // A `watch` start that was skipped still concerns the game process: the target is named.
    assert!(matches!(notes[5], Some(LaunchNote::Watched(s)) if s.as_str().contains("game.exe")));
    assert_eq!(notes[6], None);
    // The words of `watch`: the result's own method, a reason only `watch` writes, a restore line.
    let watch: Vec<bool> = lines.iter().map(|l| l.watch).collect();
    assert_eq!(
        watch,
        [false, false, false, false, true, true, false, true, true]
    );
    assert_eq!(lines[7].restore_failed, Some(7));
    assert!(notes[7].is_none() && notes[8].is_none());
    assert_eq!(lines[5].restore_failed, Some(5));
    assert_eq!(lines[0].restore_failed, None);
    // The game's line by the profile ID of its app.
    assert_eq!(launch_of(&lines, 5).map(|l| l.id), Some(ids[4]));
    assert!(launch_of(&lines, 99).is_none());
}

/// FH1 (P5-6c, moved from the CLI's hints): `rebind_may_help` says no for a refusal that is not a
/// changed game folder and for a halt at a root whose head is not readable (not provably Steam's); the
/// positive cases are the CLI goldens and the app's AB1.
#[test]
fn fh1_a_rebind_is_not_suggested_without_a_changed_folder() {
    use super::{RebindCue, rebind_may_help};
    use crate::exec::{Halt, Refusal, SteamGone};
    let busy = Refusal::Busy(crate::escape::text("game.exe").into_owned());
    assert!(!rebind_may_help(RebindCue::Refused(&busy)));
    let halt = Halt {
        op: 0,
        root: 0,
        why: Box::new(Refusal::SteamGone {
            app_id: 220,
            gone: SteamGone::NoManifest,
        }),
    };
    // A halt at a root the head does not name as a Steam one (no head here): no.
    let st = crate::exec::TxnStatus {
        id: "00000001-0123456789abcdef".parse().unwrap(),
        state: crate::exec::TxnLine::Applied,
        forgotten: false,
        folder: crate::escape::path("x").into_owned(),
        preview: None,
        ops: Vec::new(),
        rebinds: Vec::new(),
        shares: Vec::new(),
        shares_error: None,
    };
    assert!(!rebind_may_help(RebindCue::Halted(&st, &halt)));
}

/// What the engine read of an invented game: `game.exe` (x86) matched, `other\launcher.exe` too.
fn facts(arch: crate::catalog::model::Arch) -> crate::topo::GameFacts {
    use crate::detect::exe::AntiCheatScan;
    use crate::path::RelPath;
    use crate::topo::{ExeCheck, ExeState, GameFacts};
    let exe = |p: &str, a| ExeCheck {
        path: RelPath::parse(p).unwrap(),
        state: ExeState::Match,
        arch: Some(a),
        api: None,
        sha1: None,
        patched_by: None,
        sha256: Some([1; 32]),
    };
    GameFacts {
        exes: vec![
            exe("game.exe", arch),
            exe(r"other\launcher.exe", crate::catalog::model::Arch::X64),
        ],
        anti_cheat: AntiCheatScan::default(),
    }
}

const R5950X: &str = include_str!("../../../../tests/fixtures/cpu/ryzen9-5950x.json");
const I9_14900K: &str = include_str!("../../../../tests/fixtures/cpu/i9-14900k.json");

/// FF6 a fix says whether it sets the CPU rule and for which executables it sets flags: the
/// Advanced section is exclusive with both (ADR 0029).
#[test]
fn ff6_a_fix_names_its_rule_and_its_flag_executables() {
    let f = fixes(&report([Tri::Yes, Tri::Yes], &[]), &stub);
    let (patch, limit) = (&f[0], &f[1]);
    assert!(!patch.sets_rule && limit.sets_rule);
    assert_eq!(
        patch
            .layer_exes
            .iter()
            .map(|e| e.as_str())
            .collect::<Vec<_>>(),
        ["game.exe"]
    );
    assert!(limit.layer_exes.is_empty());
}

/// FA1 the Advanced view: Steam's launch entry as the Topo names it, or the executables that
/// matched where it names none, or why there is no own launch; the default method, the anti-cheat
/// rule, the bitness, a kept `run`, the live own settings.
#[test]
fn fa1_the_advanced_view_follows_the_topo_launch() {
    use super::advanced::{AdvancedStart, advanced};
    use crate::catalog::model::Arch;
    use crate::exec::{LiveManual, LiveProfile, LiveState};
    use crate::path::RelPath;
    use crate::plan::{Manual, ManualMethod};
    use crate::prim::MethodSpec;
    use crate::topo::LaunchPlan;
    use rerun_proto::cpu::rule::Bitness;
    let rel = |p: &str| RelPath::parse(p).unwrap();
    let topology: crate::hw::CpuTopology = serde_json::from_str(R5950X).unwrap();
    let live = Ok(LiveState::default());
    let mut r = report([Tri::Yes, Tri::Yes], &[]);
    r.main_exe = Some(rel("game.exe"));
    // No method: the matched executables are the choices, the method is `direct`.
    let v = advanced(&r, &facts(Arch::X86), Some(&topology), None, &live);
    assert_eq!(
        v.start,
        AdvancedStart::Choose(vec![rel("game.exe"), rel(r"other\launcher.exe")])
    );
    assert_eq!(v.default_method, ManualMethod::Direct);
    assert_eq!(
        (v.bitness, v.anti_cheat, v.kept_run),
        (Bitness::X86, false, false)
    );
    assert_eq!(v.tokens, ["DISABLEDXMAXIMIZEDWINDOWEDMODE", "HIGHDPIAWARE"]);
    assert_eq!(v.logical, Some(32));
    assert!(!v.hybrid && v.live.is_none());
    // The start only counts as the main executable when it is (folded).
    assert!(!v.started_is_main(None));
    assert!(v.started_is_main(Some(&rel("GAME.EXE"))));
    assert!(!v.started_is_main(Some(&rel(r"other\launcher.exe"))));
    // The Topo names its launch: the start is its, the method too.
    r.launch = Ok(LaunchPlan {
        method: MethodSpec::Watch,
        start: rel(r"other\launcher.exe"),
        auto: false,
    });
    r.anti_cheat = AntiCheatState::Enforced {
        systems: vec![],
        unreadable: false,
    };
    let v = advanced(&r, &facts(Arch::X64), None, None, &live);
    assert_eq!(v.start, AdvancedStart::Topo(rel(r"other\launcher.exe")));
    assert_eq!(
        (v.default_method, v.bitness, v.anti_cheat),
        (ManualMethod::Watch, Bitness::X64, true)
    );
    assert!(!v.started_is_main(Some(&rel("game.exe"))));
    // Without a topology: the usual small steps, no processor count.
    assert_eq!(
        (v.logical, v.steps.first(), v.hybrid),
        (None, Some(&1), false)
    );
    // A later phase's method: no own launch settings.
    r.launch = Err(LaunchProblem::NotYet("hold"));
    let v = advanced(&r, &facts(Arch::X64), None, None, &live);
    assert_eq!(
        v.start,
        AdvancedStart::Unavailable(LaunchProblem::NotYet("hold"))
    );
    // A live profile with a `run`, and live own settings of a transaction.
    let txn: crate::journal::TxnId = "00000001-0000000000000001".parse().unwrap();
    let profile = rerun_proto::profile::LaunchProfile {
        method: rerun_proto::profile::Method::Direct,
        start: r"C:\G\game.exe".to_owned(),
        target: r"C:\G\run.exe".to_owned(),
        bitness: Bitness::X64,
        priority: None,
        watch_timeout_s: 120,
        cpu: None,
        run: Some(r"C:\G\run.exe".to_owned()),
        args: Vec::new(),
    };
    let manual = Manual {
        layers: vec![crate::policy::registry::TokenName::parse("HIGHDPIAWARE").unwrap()],
        ..Manual::default()
    };
    let state = LiveState {
        profile: Some(LiveProfile {
            txn,
            profile,
            sha256: [0; 32],
        }),
        manual: Some(LiveManual {
            txn,
            manual: manual.clone(),
            launch_txn: None,
            flags: vec![(manual.layers[0].clone(), txn)],
        }),
        ..LiveState::default()
    };
    let v = advanced(&r, &facts(Arch::X64), None, None, &Ok(state));
    assert_eq!(
        v.live.clone().map(|l| (l.txn, l.manual)),
        Some((txn, manual))
    );
    // The kept `run` is the effective main executable; the journal's error offers nothing live.
    assert!(v.kept_run && v.started_is_main(None));
    // Only a profile with a rule or a priority counts as a rule to replace.
    assert_eq!(v.rule_txn, None);
    let v = advanced(
        &r,
        &facts(Arch::X64),
        None,
        None,
        &Err(crate::exec::LiveError::Journal("x".into())),
    );
    assert!(v.live.is_none() && !v.kept_run);
    // A hybrid PC offers the performance class.
    let hybrid: crate::hw::CpuTopology = serde_json::from_str(I9_14900K).unwrap();
    assert!(advanced(&r, &facts(Arch::X64), Some(&hybrid), None, &live).hybrid);
}

/// FA3 the processor name of the view is escaped, and a live hand pick is stale exactly when it
/// was made on another layout (ADR 0033); an unreadable topology is not a stale pick.
#[test]
fn fa3_the_name_and_the_stale_pick() {
    use super::advanced::{pick_is_stale, shown_name};
    use crate::exec::LiveManual;
    use crate::plan::{Manual, ManualLaunch};
    use crate::prim::CpuPickSpec;
    use rerun_proto::cpu::pick::{CpuPick, layout};
    use rerun_proto::cpu::rule::Mode;
    assert_eq!(shown_name(None), None);
    assert_eq!(
        shown_name(Some("AMD Ryzen 9 5950X")).as_deref(),
        Some("AMD Ryzen 9 5950X")
    );
    let hostile = shown_name(Some("Evil\u{1b}]0;x\u{7}CPU")).unwrap();
    assert!(
        !hostile.contains('\u{1b}') && !hostile.contains('\u{7}'),
        "{hostile}"
    );
    let t: crate::hw::CpuTopology = serde_json::from_str(R5950X).unwrap();
    let other: crate::hw::CpuTopology = serde_json::from_str(I9_14900K).unwrap();
    let live_with = |l| LiveManual {
        txn: "00000001-0000000000000001".parse().unwrap(),
        manual: Manual {
            launch: Some(ManualLaunch {
                pick: Some(CpuPickSpec::of_pick(&CpuPick {
                    group: 0,
                    mask: 0xfffc,
                    mode: Mode::Hard,
                    layout: l,
                })),
                ..ManualLaunch::default()
            }),
            ..Manual::default()
        },
        launch_txn: None,
        flags: Vec::new(),
    };
    let here = live_with(layout(&t).unwrap());
    assert!(!pick_is_stale(Some(&here), Some(&t)));
    assert!(pick_is_stale(Some(&here), Some(&other)));
    assert!(!pick_is_stale(Some(&here), None), "unknown is not stale");
    assert!(!pick_is_stale(None, Some(&t)));
    let rule = LiveManual {
        manual: Manual::default(),
        ..here.clone()
    };
    assert!(
        !pick_is_stale(Some(&rule), Some(&other)),
        "a rule is never stale"
    );
}

/// FA4 "start from the rule": the rule's selection as a pick on this layout, the same processors
/// and mode `select` gives; nothing for a rule that cannot be built or selects nothing.
#[test]
fn fa4_a_pick_from_the_rule() {
    use super::pick_from_rule;
    use crate::prim::{CpuRuleSpec, ModeSpec};
    use rerun_proto::cpu::pick::layout;
    use rerun_proto::cpu::rule::Bitness;
    let t: crate::hw::CpuTopology = serde_json::from_str(R5950X).unwrap();
    let rule = CpuRuleSpec {
        max_threads: Some(8),
        single_l3: Some(true),
        smt: Some(false),
        mode: Some(ModeSpec::Soft),
        ..CpuRuleSpec::default()
    };
    let p = pick_from_rule(&t, &rule, Bitness::X64).unwrap();
    assert_eq!(p.group, 0);
    assert_eq!(p.processors.len(), 8);
    assert_eq!(p.mode, Some(ModeSpec::Soft));
    assert_eq!(p.layout.0, layout(&t).unwrap());
    assert!(p.form().is_ok());
    // The same mask the readout shows.
    let v = super::rule_view(&Ok(t.clone()), &rule, Bitness::X64);
    let sel = v.selection.unwrap();
    assert_eq!(
        p.pick().unwrap().mask,
        sel.mask,
        "the pick is what the rule selects"
    );
    // A rule that cannot be built, an empty rule: none.
    assert!(pick_from_rule(&t, &CpuRuleSpec::default(), Bitness::X64).is_none());
    let cores = CpuRuleSpec {
        report_cores: Some(4),
        ..CpuRuleSpec::default()
    };
    assert!(pick_from_rule(&t, &cores, Bitness::X64).is_none());
    // An invalid topology: none.
    let mut bad = t;
    bad.llcs.clear();
    assert!(pick_from_rule(&bad, &rule, Bitness::X64).is_none());
}

/// FA2 the steps of a thread limit on this PC: the usual numbers below the logical processors,
/// the core count and "all but one".
#[test]
fn fa2_the_thread_steps_fit_the_pc() {
    use super::thread_steps;
    // 5950X: 16 cores, 32 logical processors.
    assert_eq!(
        thread_steps(32, 16),
        [1, 2, 3, 4, 6, 8, 10, 12, 14, 16, 20, 24, 28, 31]
    );
    assert_eq!(thread_steps(8, 4), [1, 2, 3, 4, 6, 7]);
    assert!(thread_steps(1, 1).is_empty());
    for (l, c) in [(12, 6), (20, 14), (64, 32), (2, 1)] {
        let s = thread_steps(l, c);
        assert!(s.windows(2).all(|w| w[0] < w[1]), "{s:?}");
        assert!(s.iter().all(|n| *n >= 1 && *n < l), "{s:?}");
        assert!(l < 2 || s.contains(&(l - 1)), "{s:?}");
    }
}
