//! The user's own settings for a game without a matched Topo (ADR 0029, slice E-1b), against the
//! fake: the candidates, `plan_manual`, the binding, the anti-cheat rule and the round trips.
//! Every folder, hash and ID is invented ([`super::launch_tests`]: app 220 in `G` with the x86
//! `game.exe`, `game_dx9.exe` and `FFLauncher.exe`; here also the installer `setup.exe`).
//!
//! Scope of every snapshot: the game folder `G`, Rerun's `profiles` and `HKCU\Software`.
//! - N1 the candidates: game, launcher and helper programs in rank order, never an installer.
//! - N2 a candidate plans (folded name, the stored spelling planned); a name that is no
//!   candidate is refused as main executable and as start; no `Manual.exe` is refused; the plan
//!   has no source, `manual` with the resolved executables, `main_sha256` and `other_exes: []`.
//! - N3 `start` ≠ `main_exe`: a hard rule plans with the launcher as Steam's launch entry; a
//!   priority there is refused by the planner (F5).
//! - N4 a Steam update between preview and apply: `GameChanged`, nothing written.
//! - N5 the anti-cheat rule without a Topo: `watch` and flags refused, `direct` warned.
//! - N6 round trip of an own rule and own flags: identical after the revert; a later rule
//!   carries the live start; E4 b refuses another main executable while the flags are live.
//! - N7 `steam_start`: offered only when it names exactly one candidate; otherwise the limit.

use std::path::Path;

use super::launch_tests::{
    APP, abs, game_sys, main_exe, profile_of, put, reverted, same, snap, stored, x86,
};
use super::{Candidates, EngineError, StepKind, TopoPlan, Warning, plan_manual, read_candidates};
use crate::exec::tests::Env;
use crate::exec::{ApplyError, Refusal};
use crate::flow::{SteamStart, steam_start};
use crate::journal::Observed;
use crate::plan::{Manual, ManualExe, ManualLaunch, ManualMethod, Op, PlanError, RootKind};
use crate::policy::registry::{RegPolicy, TokenName};
use crate::policy::root::StoreDir;
use crate::prim::tests::{STEAM_GAME, STEAM_LIB, app, fr, rel};
use crate::prim::{CpuRuleSpec, ModeSpec, PlanCtx, PrioritySpec};
use crate::sys::fake::FakeSystem;
use rerun_proto::launch::{LaunchResult, Outcome, SkipReason, Start};
use rerun_proto::profile::Method;

/// [`game_sys`] with the installer `setup.exe`.
fn sys() -> FakeSystem {
    let sys = game_sys();
    put(&sys, "setup.exe", &x86());
    sys
}

fn cands(sys: &FakeSystem) -> Candidates {
    let fr = fr(sys);
    let store = StoreDir::open(sys, &fr, Path::new(STEAM_LIB)).unwrap();
    let g = store.game(&fr, "G").unwrap();
    read_candidates(&g, Some(&rel("G")))
}

/// Plans `m` as `flow::plan_own` does (the candidates and the journal read now).
fn plan_n(sys: &FakeSystem, m: &Manual) -> Result<TopoPlan, EngineError> {
    let fr = fr(sys);
    let store = StoreDir::open(sys, &fr, Path::new(STEAM_LIB)).unwrap();
    let g = store.game(&fr, "G").unwrap();
    let a = app(sys);
    let c = read_candidates(&g, Some(&rel("G")));
    let ctx = PlanCtx {
        game: &g,
        app: Some(&a),
        steam_app: Some(APP),
        main_exe: None,
        reg: RegPolicy.reader(sys),
        app_path: None,
        user_data: None,
    };
    let live = crate::exec::live_state(&a, Some(APP), g.id()).map_err(EngineError::Live)?;
    plan_manual(&c, m, &live, &ctx)
}

fn tok(s: &str) -> TokenName {
    TokenName::parse(s).unwrap()
}

/// A hard rule of `max` threads without SMT for `main`, Steam starting `start` (`None`: the
/// default), no priority.
fn own(main: &str, start: Option<&str>, max: u16) -> Manual {
    Manual {
        launch: Some(ManualLaunch {
            start: start.map(rel),
            cpu: Some(CpuRuleSpec {
                max_threads: Some(max),
                smt: Some(false),
                mode: Some(ModeSpec::Hard),
                ..CpuRuleSpec::default()
            }),
            ..ManualLaunch::default()
        }),
        layers: Vec::new(),
        exe: Some(ManualExe {
            main_exe: rel(main),
        }),
    }
}

/// Own flags only, for `main`.
fn flags(main: &str) -> Manual {
    Manual {
        launch: None,
        layers: vec![tok("ZZ_FLAG_A")],
        exe: Some(ManualExe {
            main_exe: rel(main),
        }),
    }
}

/// Plans own settings, applies and verifies.
fn apply_n(env: &Env, m: &Manual) -> crate::journal::TxnId {
    let tp = plan_n(&env.sys, m).unwrap_or_else(|e| panic!("{m:?}: {e}"));
    let txn = env.applied(&stored(&env.sys, &tp));
    assert!(env.verify(&txn).iter().all(|(_, o)| *o == Observed::After));
    txn
}

// ---------- N1 ----------

#[test]
fn n1_the_candidates() {
    let sys = sys();
    let c = cands(&sys);
    let names: Vec<&str> = c.exes.iter().map(|e| e.path.as_str()).collect();
    assert!(names.contains(&"game.exe"), "{names:?}");
    assert!(names.contains(&"game_dx9.exe"), "{names:?}");
    assert!(names.contains(&"FFLauncher.exe"), "{names:?}");
    assert!(
        !names.contains(&"setup.exe"),
        "an installer is no candidate: {names:?}"
    );
    assert!(c.complete);
    // The games first (rank order), the launcher after them; the scan's main ones marked.
    let launcher = names.iter().position(|n| *n == "FFLauncher.exe").unwrap();
    assert!(names[..launcher].contains(&"game.exe"), "{names:?}");
    assert!(c.find(&rel("GAME.EXE")).is_some_and(|e| e.main));
    assert!(!c.find(&rel("FFLauncher.exe")).unwrap().main);
}

// ---------- N2 ----------

#[test]
fn n2_a_candidate_plans_and_anything_else_is_refused() {
    let sys = sys();
    // The name folded; the stored spelling is planned and recorded.
    let tp = plan_n(&sys, &own("GAME.EXE", None, 8)).unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(main_exe(&tp), "game.exe");
    assert!(tp.plan.source.is_none(), "no Topo, no source");
    let m = tp.plan.manual.clone().unwrap();
    assert_eq!(m.exe.unwrap().main_exe.as_str(), "game.exe");
    assert_eq!(
        m.launch.unwrap().start.map(|s| s.to_string()).as_deref(),
        Some("game.exe"),
        "the start resolved to the main executable"
    );
    let root = tp
        .plan
        .roots
        .iter()
        .find(|r| r.kind == RootKind::Game)
        .unwrap();
    assert!(root.main_sha256.is_some());
    assert_eq!(root.other_exes.as_deref(), Some(&[][..]));
    let p = profile_of(&tp);
    assert_eq!(p.method, Method::Direct);
    assert_eq!(p.start, abs("game.exe"));
    assert_eq!(
        tp.parts.as_ref().unwrap().rule,
        Some(super::PartFrom::Manual)
    );
    // The bytes are a plan of the format (exactly one of source and Manual.exe).
    crate::plan::decode(tp.plan.encode().unwrap().bytes()).unwrap();
    // Not a candidate: missing, an installer, a path outside the scan; as main and as start.
    for (main, start) in [
        ("missing.exe", None),
        ("setup.exe", None),
        (r"sub\game.exe", None),
        ("game.exe", Some("setup.exe")),
        ("game.exe", Some("missing.exe")),
    ] {
        match plan_n(&sys, &own(main, start, 8)) {
            Err(EngineError::NotCandidate { exe }) => {
                assert_eq!(exe, start.unwrap_or(main));
            }
            other => panic!("{main} {start:?}: {other:?}"),
        }
    }
    // Own settings for a game without a Topo name the main executable.
    let mut no_exe = own("game.exe", None, 8);
    no_exe.exe = None;
    assert!(matches!(
        plan_n(&sys, &no_exe),
        Err(EngineError::ManualNoExe)
    ));
    // The form comes first: the executable alone is nothing chosen.
    let only_exe = Manual {
        launch: None,
        ..flags("game.exe")
    };
    let only_exe = Manual {
        layers: Vec::new(),
        ..only_exe
    };
    assert!(matches!(
        plan_n(&sys, &only_exe),
        Err(EngineError::Plan(PlanError::Manual(_)))
    ));
}

// ---------- N3 ----------

#[test]
fn n3_start_other_than_the_main_executable() {
    let env = Env::new(sys());
    let before = snap(&env.sys);
    let m = own("game.exe", Some("FFLauncher.exe"), 8);
    let tp = plan_n(&env.sys, &m).unwrap_or_else(|e| panic!("{e}"));
    let p = profile_of(&tp);
    assert_eq!(p.start, abs("FFLauncher.exe"));
    assert_eq!(main_exe(&tp), "game.exe");
    assert_eq!(tp.parts.as_ref().unwrap().start.as_str(), "FFLauncher.exe");
    let txn = env.applied(&stored(&env.sys, &tp));
    assert!(env.verify(&txn).iter().all(|(_, o)| *o == Observed::After));
    reverted(&env, &txn);
    same(&before, &snap(&env.sys));
    // F5 (the planner's launcher case): a priority does not reach the game through a launcher.
    let mut prio = m;
    if let Some(l) = &mut prio.launch {
        l.priority = Some(PrioritySpec::High);
    }
    assert!(
        matches!(plan_n(&env.sys, &prio), Err(EngineError::Plan(_))),
        "a priority with a launcher as start"
    );
}

// ---------- N4 ----------

#[test]
fn n4_a_steam_update_between_preview_and_apply_is_game_changed() {
    let env = Env::new(sys());
    let tp = plan_n(&env.sys, &own("game.exe", None, 8)).unwrap();
    let h = stored(&env.sys, &tp);
    // Steam replaces the executable with another build.
    put(&env.sys, "game.exe", &[x86(), vec![0x55]].concat());
    let before = snap(&env.sys);
    match env.apply(&h) {
        Err(ApplyError::Refused(Refusal::GameChanged(_))) => {}
        other => panic!("{other:?}"),
    }
    same(&before, &snap(&env.sys));
}

// ---------- N5 ----------

#[test]
fn n5_the_anti_cheat_rule_without_a_topo() {
    let env = Env::new(sys());
    env.sys
        .fake_fs()
        .mkdir_all(Path::new(&format!(r"{STEAM_GAME}\pb")))
        .unwrap();
    env.sys.sync_all();
    let mut watch = own("game.exe", None, 8);
    if let Some(l) = &mut watch.launch {
        l.method = Some(ManualMethod::Watch);
    }
    assert!(matches!(
        plan_n(&env.sys, &watch),
        Err(EngineError::ManualAntiCheat {
            step: StepKind::LaunchWatch,
            topo_method: false,
        })
    ));
    assert!(matches!(
        plan_n(&env.sys, &flags("game.exe")),
        Err(EngineError::ManualAntiCheat {
            step: StepKind::CompatLayer,
            ..
        })
    ));
    let tp = plan_n(&env.sys, &own("game.exe", None, 8)).unwrap();
    assert_eq!(
        tp.warnings,
        [Warning::ManualAntiCheat {
            step: StepKind::LaunchDirect
        }]
    );
}

// ---------- N6 ----------

#[test]
fn n6_round_trip_of_a_rule_and_flags_and_the_carried_start() {
    let env = Env::new(sys());
    let before = snap(&env.sys);
    let mut m = own("game.exe", Some("FFLauncher.exe"), 8);
    m.layers = vec![tok("ZZ_FLAG_A")];
    let tp = plan_n(&env.sys, &m).unwrap_or_else(|e| panic!("{e}"));
    let tokens: Vec<_> = tp
        .plan
        .ops
        .iter()
        .filter_map(|o| match o {
            Op::TokenList { add, .. } => Some(add.clone()),
            _ => None,
        })
        .collect();
    assert_eq!(tokens, [vec![tok("ZZ_FLAG_A")]]);
    let t1 = env.applied(&stored(&env.sys, &tp));
    assert!(env.verify(&t1).iter().all(|(_, o)| *o == Observed::After));
    let after_t1 = snap(&env.sys);
    // A later rule without a start keeps the live one (Steam's launch entry chosen before).
    let tp2 = plan_n(&env.sys, &own("game.exe", None, 4)).unwrap();
    assert_eq!(profile_of(&tp2).start, abs("FFLauncher.exe"));
    assert!(
        tp2.warnings
            .iter()
            .any(|w| matches!(w, Warning::ReplacesRule { txn } if *txn == t1)),
        "{:?}",
        tp2.warnings
    );
    let t2 = env.applied(&stored(&env.sys, &tp2));
    // E4 b: another main executable while the flags of T1 are live.
    assert!(matches!(
        plan_n(&env.sys, &own("game_dx9.exe", None, 4)),
        Err(EngineError::ExeSwitch { txn, .. }) if txn == t1
    ));
    reverted(&env, &t2);
    same(&after_t1, &snap(&env.sys));
    reverted(&env, &t1);
    same(&before, &snap(&env.sys));
    // Flags alone: no profile op, round trip identical.
    let t3 = apply_n(&env, &flags("game.exe"));
    reverted(&env, &t3);
    same(&before, &snap(&env.sys));
}

// ---------- N7 ----------

#[test]
fn n7_steam_start_is_offered_only_as_one_candidate() {
    let sys = sys();
    let c = cands(&sys);
    let result = |reason: SkipReason, name: Option<&str>| LaunchResult {
        profile: crate::plan::profile_id(APP),
        unix_s: 1,
        outcome: Outcome::Skipped {
            reason,
            start: Start::Created,
            ended: None,
            priority_restore: None,
        },
        method: Some(Method::Direct),
        run: false,
        steam_start: name.map(str::to_owned),
    };
    assert_eq!(steam_start(None, &c), SteamStart::Unknown);
    assert_eq!(
        steam_start(
            Some(&result(SkipReason::PathMismatch, Some("fflauncher.EXE"))),
            &c
        ),
        SteamStart::Candidate(rel("FFLauncher.exe"))
    );
    // Not a candidate (an installer, not in the folder): the limit, the name escaped.
    assert_eq!(
        steam_start(
            Some(&result(SkipReason::PathMismatch, Some("setup.exe"))),
            &c
        ),
        SteamStart::NotCandidate("setup.exe".to_owned())
    );
    assert_eq!(
        steam_start(
            Some(&result(SkipReason::PathMismatch, Some("Other\u{202e}.exe"))),
            &c
        ),
        SteamStart::NotCandidate(r#""Other\u{202e}.exe""#.to_owned()),
        "a deceptive character is shown escaped"
    );
    // Only with path_mismatch.
    assert_eq!(
        steam_start(
            Some(&result(SkipReason::ProfileMissing, Some("FFLauncher.exe"))),
            &c
        ),
        SteamStart::Unknown
    );
    // Two candidates of one name: no suggestion.
    put(&sys, r"bin\FFLauncher.exe", &x86());
    let c2 = cands(&sys);
    assert!(
        matches!(
            steam_start(
                Some(&result(SkipReason::PathMismatch, Some("FFLauncher.exe"))),
                &c2
            ),
            SteamStart::NotCandidate(_)
        ),
        "{c2:?}"
    );
}
