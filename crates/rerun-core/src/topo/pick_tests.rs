//! The user's own pick of processors (ADR 0033, plan P5-CPUMAP slice K-2) through the engine,
//! against the fake: the form of `ManualLaunch.pick`, the planner's rules on the topology the
//! front end read (`PlanCtx::cpu`), the profile `cpu=pick`, the carry-over of a live pick under
//! an options plan (checked against the layout as if new) and the replacements, with round
//! trips. Every Topo, folder, hash and ID is invented ([`super::launch_tests`]); the topologies
//! are the CPU fixtures (`tests/fixtures/cpu`).
//!
//! Scope of every snapshot: the game folder `G`, Rerun's `profiles` and `HKCU\Software`.
//! - K1 a pick alone: the profile bytes (`cpu=pick` with the live layout), the origin, the
//!   recorded selection; apply → verify → revert identical, and the verify and the revert after
//!   a topology swap (the fake world has no topology at all; nothing of exec reads one), while a
//!   plan on the swapped topology refuses to keep the pick.
//! - K2 the planner's refusals: no topology read, an unreadable one, another layout, a group
//!   that does not exist (`--cpus 1:0-63` on one group), a processor the group lacks, an index
//!   of 32 or above for an x86 chain, every logical processor ("limits nothing"), a soft pick
//!   with a launcher as start (F5); LP E-cores plan and are noted by the readout (D2 b).
//! - K3 the form: every bound of `Manual::check` for a pick (both rule sets: it is the wire
//!   form), the wire form of the plan field.
//! - K4 carry-over: an option value over a live pick keeps it on the same layout (round trip,
//!   B1 order); on another layout or without a topology the plan is refused naming the
//!   transaction.
//! - K5 replacements: a pick over a live rule (format 3 bytes back after the revert), a rule over
//!   a live pick, another pick over it, the same pick again (nothing to do).
//! - K6 anti-cheat: a `watch` pick refused, a `direct` pick warned.
//! - K7 the readout and the map: `on_this_machine` of a pick (here; another layout), `cpu_map`
//!   on the 5950X, the 7950X3D, the Core Ultra 7 155H and the Threadripper 7980X.

use std::path::Path;

use sha2::{Digest, Sha256};

use super::launch_tests::{
    APP, INDEX, apply, choices, game_sys, picks, profile_of, reverted, same, snap, stored, topo,
};
use super::{EngineError, EngineSelection, Facts, PartFrom, StepKind, TopoPlan, Warning};
use crate::catalog::check::{self, Rules};
use crate::catalog::model::Topo;
use crate::exec::tests::Env;
use crate::flow::{self, BlockKind, CoreKind, ThreadLock};
use crate::hw::{self, GpuArchTable};
use crate::journal::{Observed, TxnId};
use crate::plan::{Manual, ManualError, ManualLaunch, ManualMethod, Rules as PlanRules};
use crate::policy::registry::RegPolicy;
use crate::policy::root::StoreDir;
use crate::prim::tests::{STEAM_GAME, STEAM_LIB, app, fr};
use crate::prim::{
    CpuPickSpec, CpuRuleSpec, LayoutText, MachineWhy, ModeSpec, PickForm, PlanCtx, on_this_machine,
};
use crate::sys::System;
use crate::sys::fake::FakeSystem;
use rerun_proto::cpu::CpuTopology;
use rerun_proto::cpu::pick::{CpuPick, Layout};
use rerun_proto::cpu::rule::{Bitness, CpuLimit, Mode};

const R5950X: &str = include_str!("../../../../tests/fixtures/cpu/ryzen9-5950x.json");
const R7950X3D: &str = include_str!("../../../../tests/fixtures/cpu/ryzen9-7950x3d.json");
const U155H: &str = include_str!("../../../../tests/fixtures/cpu/core-ultra-7-155h.json");
const TR7980X: &str = include_str!("../../../../tests/fixtures/cpu/threadripper-7980x.json");

/// The pinned layouts (`tests/cpu_layout.rs`).
const L5950X: u64 = 0x991d_d876_c95e_1653;
const L155H: u64 = 0x44ae_2b34_46be_1ca9;
const LTR: u64 = 0xa791_c0b2_2398_6a09;

fn fixture(json: &str) -> CpuTopology {
    let t: CpuTopology = serde_json::from_str(json).unwrap();
    t.validate().unwrap();
    t
}

fn ok(json: &str) -> Result<CpuTopology, String> {
    Ok(fixture(json))
}

/// An own pick of `processors` in `group`, made on `layout`.
fn pick_spec(
    group: u16,
    processors: impl IntoIterator<Item = u8>,
    mode: Option<ModeSpec>,
    layout: u64,
) -> CpuPickSpec {
    CpuPickSpec {
        group,
        processors: processors.into_iter().collect(),
        mode,
        layout: LayoutText(Layout(layout)),
    }
}

/// Own settings of `pick` alone.
fn own(pick: CpuPickSpec) -> Manual {
    Manual {
        launch: Some(ManualLaunch {
            pick: Some(pick),
            ..ManualLaunch::default()
        }),
        ..Manual::default()
    }
}

/// CPU 2 to 15 of group 0 on the 5950X, hard by default.
fn own_2_15() -> Manual {
    own(pick_spec(0, 2..=15, None, L5950X))
}

/// The Topo of [`super::launch_tests`] with Steam starting `game.exe` itself (F5 lets a soft pick
/// and a priority reach the game).
fn self_starting() -> Topo {
    let mut v = serde_json::to_value(topo()).unwrap();
    v["launch"]["start"] = serde_json::json!("game.exe");
    let t: Topo = serde_json::from_value(v).unwrap();
    check::topo(&t, Rules::Source).unwrap_or_else(|e| panic!("{e}"));
    t
}

/// Plans picks `p`, choices `c` and the own settings `m` of `t`, with the topology `cpu` as the
/// front end read it (the journal read as the flow reads it).
fn plan_k(
    sys: &FakeSystem,
    t: &Topo,
    p: &[&str],
    c: &[&str],
    m: Option<&Manual>,
    cpu: Option<&Result<CpuTopology, String>>,
) -> Result<TopoPlan, EngineError> {
    let fr = fr(sys);
    let store = StoreDir::open(sys, &fr, Path::new(STEAM_LIB)).unwrap();
    let g = store.game(&fr, "G").unwrap();
    let gf = super::read_game(&g, t);
    let a = app(sys);
    let ctx = PlanCtx {
        game: &g,
        app: Some(&a),
        steam_app: Some(APP),
        main_exe: None,
        reg: RegPolicy.reader(sys),
        app_path: None,
        user_data: None,
        cpu,
    };
    let prof = hw::read(
        &FakeSystem::builder().build().unwrap(),
        Some(GpuArchTable::builtin().unwrap()),
    );
    let facts = Facts {
        profile: &prof,
        table: Some(GpuArchTable::builtin().unwrap()),
        game: &gf,
        packages: &[],
    };
    let (p, c) = (picks(p), choices(c));
    let live = crate::exec::live_state(&a, Some(APP), g.id()).map_err(EngineError::Live)?;
    super::plan(
        &INDEX,
        t,
        &facts,
        &EngineSelection {
            picks: &p,
            choices: &c,
            manual: m,
        },
        &ctx,
        &live,
    )
}

/// Applies a plan and checks that verify sees every op done.
fn applied(env: &Env, tp: &TopoPlan) -> TxnId {
    let txn = env.applied(&stored(&env.sys, tp));
    let v = env.verify(&txn);
    assert!(v.iter().all(|(_, o)| *o == Observed::After), "{v:?}");
    txn
}

/// Plans and applies the own pick `m` on the 5950X.
fn apply_pick(env: &Env, t: &Topo, m: &Manual) -> TxnId {
    let cpu = ok(R5950X);
    let tp = plan_k(&env.sys, t, &[], &[], Some(m), Some(&cpu)).unwrap_or_else(|e| panic!("{e}"));
    applied(env, &tp)
}

fn has_profile_op(tp: &TopoPlan) -> bool {
    tp.plan.ops.iter().any(|o| o.content().is_some())
}

/// The text of a refusal.
fn refused(r: Result<TopoPlan, EngineError>) -> String {
    match r {
        Err(e) => e.to_string(),
        Ok(tp) => panic!("planned: {:?}", tp.plan.ops),
    }
}

/// The live profile's bytes.
fn live_profile(sys: &FakeSystem) -> Vec<u8> {
    let p = app(sys).path().child("profiles").unwrap();
    let abs = format!(
        r"{p}\{}",
        crate::plan::profile_file(crate::plan::profile_id(APP))
    );
    crate::exec::tests::read_abs(sys, &abs)
}

// ---------- K1 ----------

#[test]
fn k1_a_pick_alone_writes_cpu_pick_and_round_trips_after_a_topology_swap() {
    let env = Env::new(game_sys());
    let t = topo();
    let before = snap(&env.sys);
    let cpu = ok(R5950X);
    let m = own_2_15();
    let tp = plan_k(&env.sys, &t, &[], &[], Some(&m), Some(&cpu)).unwrap();
    assert_eq!(
        profile_of(&tp).cpu,
        Some(CpuLimit::Pick(CpuPick {
            group: 0,
            mask: 0xFFFC,
            mode: Mode::Hard,
            layout: Layout(L5950X),
        }))
    );
    let bytes = match tp.plan.ops.iter().find_map(|o| o.content()) {
        Some(crate::plan::ContentRef::Inline { bytes, .. }) => bytes.clone(),
        other => panic!("{other:?}"),
    };
    let text = String::from_utf8(bytes).unwrap();
    assert!(text.starts_with("rerun-profile 3\n"), "{text}");
    assert!(
        text.contains(
            "\ncpu=pick\ncpu.group=0\ncpu.mask=fffc\ncpu.mode=hard\ncpu.layout=991dd876c95e1653\n"
        ),
        "{text}"
    );
    assert_eq!(tp.parts.as_ref().unwrap().rule, Some(PartFrom::Manual));
    assert_eq!(tp.plan.manual.as_ref(), Some(&m));
    assert!(tp.warnings.is_empty(), "{:?}", tp.warnings);
    let t1 = applied(&env, &tp);
    // The topology swapped: a plan on the 7950X3D cannot keep the pick, but verify and the revert
    // read no topology (the fake world has none at all) and restore the state before exactly.
    let other = ok(R7950X3D);
    match plan_k(&env.sys, &t, &[], &["api=dx9"], None, Some(&other)) {
        Err(EngineError::KeptPick { txn }) => assert_eq!(txn, t1),
        other => panic!("{other:?}"),
    }
    assert!(env.sys.topology().read().is_err());
    assert!(env.verify(&t1).iter().all(|(_, o)| *o == Observed::After));
    reverted(&env, &t1);
    same(&before, &snap(&env.sys));
}

// ---------- K2 ----------

#[test]
fn k2_the_planner_refuses_a_pick_it_cannot_bind() {
    let env = Env::new(game_sys());
    let t = topo();
    let r5950 = ok(R5950X);
    let plan = |m: &Manual, cpu: Option<&Result<CpuTopology, String>>| {
        plan_k(&env.sys, &t, &[], &[], Some(m), cpu)
    };
    // No topology read, or none readable.
    let e = refused(plan(&own_2_15(), None));
    assert!(
        e.contains("needs the processors of this PC, which were not read"),
        "{e}"
    );
    let unreadable: Result<CpuTopology, String> = Err("fake: \u{1b}[2J no topology".to_owned());
    let e = refused(plan(&own_2_15(), Some(&unreadable)));
    assert!(
        e.contains("which cannot be read: \"fake: ") && e.contains("no topology"),
        "{e}"
    );
    assert!(!e.contains('\u{1b}'), "escaped: {e}");
    // Another layout (another CPU; also the same CPU with SMT off, tests/cpu_layout.rs).
    let e = refused(plan(&own_2_15(), Some(&ok(R7950X3D))));
    assert!(
        e.contains(
            "does not match the processor layout of this PC (made on layout 991dd876c95e1653"
        ),
        "{e}"
    );
    // `--cpus 1:0-63` on a PC with one group.
    let e = refused(plan(&own(pick_spec(1, 0..=63, None, L5950X)), Some(&r5950)));
    assert!(
        e.contains("processor group 1 does not exist on this PC (its groups: 0)"),
        "{e}"
    );
    // A processor the group lacks.
    let e = refused(plan(
        &own(pick_spec(0, 30..=40, None, L5950X)),
        Some(&r5950),
    ));
    assert!(
        e.contains("processors 32-40 of group 0 do not exist on this PC (the group has 0-31)"),
        "{e}"
    );
    // Every logical processor: limits nothing.
    let e = refused(plan(&own(pick_spec(0, 0..=31, None, L5950X)), Some(&r5950)));
    assert!(e.contains("limits nothing"), "{e}");
    // An x86 chain (game.exe and FFLauncher.exe are i386 here) and an index of 32 or above.
    let tr = ok(TR7980X);
    let e = refused(plan(&own(pick_spec(0, 28..=40, None, LTR)), Some(&tr)));
    assert!(
        e.contains("a 32-bit program (x86) can use processors 0 to 31 of a group only; your own pick names 32-40"),
        "{e}"
    );
    // Below 32 in either group of the Threadripper: planned.
    for g in [0, 1] {
        let tp = plan(&own(pick_spec(g, 0..=15, None, LTR)), Some(&tr)).unwrap();
        assert!(
            matches!(profile_of(&tp).cpu, Some(CpuLimit::Pick(p)) if p.group == g && p.mask == 0xFFFF)
        );
    }
    // F5: a soft pick with a launcher as Steam's start reaches only the launcher.
    let e = refused(plan(
        &own(pick_spec(0, 2..=15, Some(ModeSpec::Soft), L5950X)),
        Some(&r5950),
    ));
    assert!(
        e.contains("CPU Sets (mode soft) reach only the started program"),
        "{e}"
    );
    // With Steam starting the game itself, soft plans.
    let tp = plan_k(
        &env.sys,
        &self_starting(),
        &[],
        &[],
        Some(&own(pick_spec(0, 2..=15, Some(ModeSpec::Soft), L5950X))),
        Some(&r5950),
    )
    .unwrap();
    assert!(matches!(profile_of(&tp).cpu, Some(CpuLimit::Pick(p)) if p.mode == Mode::Soft));
}

#[test]
fn k2_lp_e_cores_plan_and_the_readout_notes_them() {
    let env = Env::new(game_sys());
    let t = topo();
    let u155h = ok(U155H);
    // CPU 18 to 21 of the Core Ultra 7 155H: 20 and 21 are its LP E-cores (D2 b: no refusal).
    let tp = plan_k(
        &env.sys,
        &t,
        &[],
        &[],
        Some(&own(pick_spec(0, 18..=21, None, L155H))),
        Some(&u155h),
    )
    .unwrap();
    let p = profile_of(&tp);
    let v = on_this_machine(Ok(fixture(U155H)), &p);
    let s = v.selection.as_ref().unwrap();
    assert_eq!((s.threads, s.of, s.mask), (4, 22, 0x3C_0000));
    assert_eq!(v.low_power, 2);
    // A pick without them notes none.
    let tp = plan_k(
        &env.sys,
        &t,
        &[],
        &[],
        Some(&own(pick_spec(0, 0..=7, None, L155H))),
        Some(&u155h),
    )
    .unwrap();
    assert_eq!(
        on_this_machine(Ok(fixture(U155H)), &profile_of(&tp)).low_power,
        0
    );
}

// ---------- K3 ----------

#[test]
fn k3_the_form_of_a_pick() {
    let err = |m: &Manual| m.check().unwrap_err();
    let recorded = |m: &Manual| m.check_with(PlanRules::Recorded).unwrap_err();
    for (spec, why) in [
        (pick_spec(0, [], None, L5950X), PickForm::Empty),
        (pick_spec(0, [2, 64], None, L5950X), PickForm::Index),
        (pick_spec(0, [3, 2], None, L5950X), PickForm::Order),
        (pick_spec(0, [2, 2], None, L5950X), PickForm::Order),
    ] {
        let m = own(spec);
        assert_eq!(err(&m), ManualError::Pick(why), "{m:?}");
        // The wire form: also for a recorded head.
        assert_eq!(recorded(&m), ManualError::Pick(why), "{m:?}");
    }
    // A rule and a pick together.
    let mut both = own_2_15();
    if let Some(l) = &mut both.launch {
        l.cpu = Some(CpuRuleSpec {
            max_threads: Some(8),
            ..CpuRuleSpec::default()
        });
    }
    assert_eq!(err(&both), ManualError::RuleAndPick);
    assert_eq!(recorded(&both), ManualError::RuleAndPick);
    // The bounds: one processor, index 63, 64 processors.
    for spec in [
        pick_spec(0, [0], None, L5950X),
        pick_spec(65535, [63], Some(ModeSpec::Soft), 0),
        pick_spec(0, 0..=63, Some(ModeSpec::Hard), u64::MAX),
    ] {
        own(spec).check().unwrap();
    }
    // The wire form: the layout as 16 lower-case hex digits, no unknown field.
    let m = own(pick_spec(0, [2, 3], None, L5950X));
    let json = serde_json::to_string(&m).unwrap();
    assert_eq!(
        json,
        r#"{"launch":{"pick":{"group":0,"processors":[2,3],"layout":"991dd876c95e1653"}}}"#
    );
    assert_eq!(serde_json::from_str::<Manual>(&json).unwrap(), m);
    for bad in [
        r#"{"launch":{"pick":{"group":0,"processors":[2],"layout":"991DD876C95E1653"}}}"#,
        r#"{"launch":{"pick":{"group":0,"processors":[2],"layout":"991dd876c95e165"}}}"#,
        r#"{"launch":{"pick":{"group":0,"processors":[2],"layout":"991dd876c95e1653","mask":4}}}"#,
        r#"{"launch":{"pick":{"group":0,"processors":[256],"layout":"991dd876c95e1653"}}}"#,
        r#"{"launch":{"pick":{"group":-1,"processors":[2],"layout":"991dd876c95e1653"}}}"#,
    ] {
        assert!(serde_json::from_str::<Manual>(bad).is_err(), "{bad}");
    }
    // The planner's step refuses both too (a step file or a forged plan).
    let spec = crate::prim::LaunchMethodSpec {
        method: crate::prim::MethodSpec::Direct,
        start: crate::prim::tests::rel("game.exe"),
        cpu: Some(CpuRuleSpec {
            max_threads: Some(8),
            ..CpuRuleSpec::default()
        }),
        priority: None,
        pick: Some(pick_spec(0, [2], None, L5950X)),
        run: None,
        args: Vec::new(),
    };
    let env = Env::new(game_sys());
    let fr = fr(&env.sys);
    let store = StoreDir::open(&env.sys, &fr, Path::new(STEAM_LIB)).unwrap();
    let g = store.game(&fr, "G").unwrap();
    let a = app(&env.sys);
    let main = crate::prim::tests::rel("game.exe");
    let cpu = ok(R5950X);
    let ctx = PlanCtx {
        game: &g,
        app: Some(&a),
        steam_app: Some(APP),
        main_exe: Some(&main),
        reg: RegPolicy.reader(&env.sys),
        app_path: None,
        user_data: None,
        cpu: Some(&cpu),
    };
    let e = crate::prim::plan(&[crate::prim::Step::LaunchMethod(spec.clone())], &ctx).unwrap_err();
    assert!(e.to_string().contains("cpu and pick together"), "{e}");
    let empty = crate::prim::LaunchMethodSpec {
        cpu: None,
        pick: Some(pick_spec(0, [], None, L5950X)),
        ..spec
    };
    let e = crate::prim::plan(&[crate::prim::Step::LaunchMethod(empty)], &ctx).unwrap_err();
    assert!(e.to_string().contains("names no processor"), "{e}");
}

// ---------- K4 ----------

#[test]
fn k4_an_option_value_over_a_live_pick_keeps_it_on_the_same_layout() {
    let env = Env::new(game_sys());
    let t = topo();
    let before = snap(&env.sys);
    let t1 = apply_pick(&env, &t, &own_2_15());
    let with_pick = snap(&env.sys);
    let live = live_profile(&env.sys);
    // The same layout: the pick is kept (checked again as if new), the option value sets `run`.
    let cpu = ok(R5950X);
    let tp = plan_k(&env.sys, &t, &[], &["api=dx9"], None, Some(&cpu)).unwrap();
    let parts = tp.parts.as_ref().unwrap();
    assert_eq!(parts.rule, Some(PartFrom::Kept(t1)));
    assert!(parts.run.is_some());
    let p = profile_of(&tp);
    assert_eq!(
        p.cpu,
        Some(CpuLimit::Pick(CpuPick {
            group: 0,
            mask: 0xFFFC,
            mode: Mode::Hard,
            layout: Layout(L5950X),
        }))
    );
    assert!(p.run.as_deref().unwrap().ends_with(r"\game_dx9.exe"));
    assert!(
        !tp.warnings
            .iter()
            .any(|w| matches!(w, Warning::ReplacesRule { .. })),
        "{:?}",
        tp.warnings
    );
    let t2 = applied(&env, &tp);
    // LIFO: the option's transaction first, then the pick's: each state back exactly.
    reverted(&env, &t2);
    same(&with_pick, &snap(&env.sys));
    assert_eq!(live_profile(&env.sys), live);
    reverted(&env, &t1);
    same(&before, &snap(&env.sys));
}

#[test]
fn k4_a_stale_live_pick_is_refused_under_an_options_plan() {
    let env = Env::new(game_sys());
    let t = topo();
    let t1 = apply_pick(&env, &t, &own_2_15());
    let with_pick = snap(&env.sys);
    let unreadable: Result<CpuTopology, String> = Err("fake: no topology".to_owned());
    for cpu in [None, Some(&unreadable), Some(&ok(R7950X3D))] {
        match plan_k(&env.sys, &t, &[], &["api=dx9"], None, cpu) {
            Err(e @ EngineError::KeptPick { txn }) => {
                assert_eq!(txn, t1);
                let s = e.to_string();
                assert!(
                    s.contains("no longer matches the processor layout of this PC")
                        && s.contains(&format!("undo {t1} first")),
                    "{s}"
                );
            }
            other => panic!("{cpu:?}: {other:?}"),
        }
    }
    // A plan that writes no profile part keeps nothing and plans (an INI value).
    let tp = plan_k(&env.sys, &t, &["settings/ini"], &[], None, None).unwrap();
    assert!(!has_profile_op(&tp), "{:?}", tp.plan.ops);
    // A new pick on the new layout replaces it, said.
    let other = ok(R7950X3D);
    let tp = plan_k(
        &env.sys,
        &t,
        &[],
        &[],
        Some(&own(pick_spec(0, 0..=7, None, 0x9ee3_dbb6_2c16_33b7))),
        Some(&other),
    )
    .unwrap();
    assert!(tp.warnings.contains(&Warning::ReplacesRule { txn: t1 }));
    same(&with_pick, &snap(&env.sys));
}

/// Applies [`own_2_15`] with its profile rewritten by hand to `pick` (a profile the planner
/// would never write: the same layout, but refused).
fn apply_forged(env: &Env, t: &Topo, pick: CpuPick) -> TxnId {
    let cpu = ok(R5950X);
    let mut tp = plan_k(&env.sys, t, &[], &[], Some(&own_2_15()), Some(&cpu)).unwrap();
    let mut p = profile_of(&tp);
    p.cpu = Some(CpuLimit::Pick(pick));
    let bytes = rerun_proto::profile::encode(&p).unwrap();
    let sha256: [u8; 32] = Sha256::digest(&bytes).into();
    match tp.plan.ops.iter_mut().find(|o| o.content().is_some()) {
        Some(crate::plan::Op::CreateFile { content, .. }) => {
            *content = crate::plan::ContentRef::Inline { bytes, sha256 };
        }
        other => panic!("not a new profile: {other:?}"),
    }
    applied(env, &tp)
}

/// Review S2a: a hand-edited live pick on the same layout that the planner refuses is refused
/// under an options plan with the planner's own words (it is checked as if new), not as a
/// changed layout.
#[test]
fn k4_a_forged_live_pick_on_the_same_layout_is_refused_by_the_planner() {
    let t = topo();
    let cpu = ok(R5950X);
    for (pick, why) in [
        (
            CpuPick {
                group: 0,
                mask: 0xFFFF_FFFF,
                mode: Mode::Hard,
                layout: Layout(L5950X),
            },
            "limits nothing",
        ),
        (
            CpuPick {
                group: 1,
                mask: 0xFFFC,
                mode: Mode::Hard,
                layout: Layout(L5950X),
            },
            "processor group 1 does not exist on this PC",
        ),
    ] {
        let env = Env::new(game_sys());
        let before = snap(&env.sys);
        let t1 = apply_forged(&env, &t, pick);
        match plan_k(&env.sys, &t, &[], &["api=dx9"], None, Some(&cpu)) {
            Err(EngineError::KeptPick { .. }) => panic!("{why}: KeptPick"),
            Err(e) => assert!(e.to_string().contains(why), "{e}"),
            Ok(tp) => panic!("{why}: planned {:?}", tp.plan.ops),
        }
        reverted(&env, &t1);
        same(&before, &snap(&env.sys));
    }
}

// ---------- K5 ----------

#[test]
fn k5_a_pick_over_a_live_rule_and_back() {
    let env = Env::new(game_sys());
    let t = topo();
    let before = snap(&env.sys);
    let t1 = apply(&env, &t, &[], &["cores/limit"], &[]);
    let with_rule = snap(&env.sys);
    let rule_bytes = live_profile(&env.sys);
    let cpu = ok(R5950X);
    let tp = plan_k(&env.sys, &t, &[], &[], Some(&own_2_15()), Some(&cpu)).unwrap();
    assert!(
        tp.warnings.contains(&Warning::ReplacesRule { txn: t1 }),
        "{:?}",
        tp.warnings
    );
    let t2 = applied(&env, &tp);
    assert!(String::from_utf8_lossy(&live_profile(&env.sys)).contains("\ncpu=pick\n"));
    reverted(&env, &t2);
    // The rule's format 3 bytes, exactly.
    assert_eq!(live_profile(&env.sys), rule_bytes);
    same(&with_rule, &snap(&env.sys));
    reverted(&env, &t1);
    same(&before, &snap(&env.sys));
}

#[test]
fn k5_a_rule_or_another_pick_over_a_live_pick_and_the_same_pick_again() {
    let env = Env::new(game_sys());
    let t = topo();
    let before = snap(&env.sys);
    let t1 = apply_pick(&env, &t, &own_2_15());
    let with_pick = snap(&env.sys);
    let pick_bytes = live_profile(&env.sys);
    let cpu = ok(R5950X);
    let replaces = |tp: &TopoPlan| tp.warnings.contains(&Warning::ReplacesRule { txn: t1 });
    // The same pick again (also with the default mode named): nothing to do.
    for m in [
        own_2_15(),
        own(pick_spec(0, 2..=15, Some(ModeSpec::Hard), L5950X)),
    ] {
        let tp = plan_k(&env.sys, &t, &[], &[], Some(&m), Some(&cpu)).unwrap();
        assert!(!has_profile_op(&tp), "{:?}", tp.plan.ops);
        assert!(!replaces(&tp), "{:?}", tp.warnings);
    }
    // Another pick, a soft one on a self-starting game, an own rule, a Topo fix: replaced, said.
    let other = plan_k(
        &env.sys,
        &t,
        &[],
        &[],
        Some(&own(pick_spec(0, 4..=15, None, L5950X))),
        Some(&cpu),
    )
    .unwrap();
    assert!(replaces(&other), "{:?}", other.warnings);
    let rule = Manual {
        launch: Some(ManualLaunch {
            cpu: Some(CpuRuleSpec {
                max_threads: Some(8),
                ..CpuRuleSpec::default()
            }),
            ..ManualLaunch::default()
        }),
        ..Manual::default()
    };
    let tp = plan_k(&env.sys, &t, &[], &[], Some(&rule), Some(&cpu)).unwrap();
    assert!(replaces(&tp), "{:?}", tp.warnings);
    assert!(matches!(profile_of(&tp).cpu, Some(CpuLimit::Rule(_))));
    let tp = plan_k(&env.sys, &t, &["cores/limit"], &[], None, Some(&cpu)).unwrap();
    assert!(replaces(&tp), "{:?}", tp.warnings);
    // The rule applied over the pick and undone: the pick's bytes, exactly.
    let t2 = applied(&env, &tp);
    reverted(&env, &t2);
    assert_eq!(live_profile(&env.sys), pick_bytes);
    same(&with_pick, &snap(&env.sys));
    // The other pick applied and undone.
    let t3 = applied(&env, &other);
    assert_eq!(
        profile_of(&other).cpu,
        Some(CpuLimit::Pick(CpuPick {
            group: 0,
            mask: 0xFFF0,
            mode: Mode::Hard,
            layout: Layout(L5950X),
        }))
    );
    reverted(&env, &t3);
    same(&with_pick, &snap(&env.sys));
    reverted(&env, &t1);
    same(&before, &snap(&env.sys));
}

// ---------- K6 ----------

#[test]
fn k6_anti_cheat_refuses_a_watch_pick_and_warns_a_direct_one() {
    let env = Env::new(game_sys());
    let t = self_starting();
    env.sys
        .fake_fs()
        .mkdir_all(Path::new(&format!(r"{STEAM_GAME}\pb")))
        .unwrap();
    env.sys.sync_all();
    let cpu = ok(R5950X);
    let mut watch = own_2_15();
    if let Some(l) = &mut watch.launch {
        l.method = Some(ManualMethod::Watch);
    }
    assert!(matches!(
        plan_k(&env.sys, &t, &[], &[], Some(&watch), Some(&cpu)),
        Err(EngineError::ManualAntiCheat {
            step: StepKind::LaunchWatch,
            ..
        })
    ));
    let tp = plan_k(&env.sys, &t, &[], &[], Some(&own_2_15()), Some(&cpu)).unwrap();
    assert_eq!(
        tp.warnings,
        [Warning::ManualAntiCheat {
            step: StepKind::LaunchDirect
        }]
    );
}

// ---------- K7 ----------

#[test]
fn k7_the_readout_of_a_live_pick() {
    let env = Env::new(game_sys());
    let t = topo();
    let cpu = ok(R5950X);
    let tp = plan_k(&env.sys, &t, &[], &[], Some(&own_2_15()), Some(&cpu)).unwrap();
    let p = profile_of(&tp);
    // Here: CPU 2 to 15, cores 1 to 7 of cache group 0.
    let v = on_this_machine(Ok(fixture(R5950X)), &p);
    let s = v.selection.unwrap();
    assert_eq!((s.threads, s.of, s.group, s.mask), (14, 32, 0, 0xFFFC));
    assert_eq!(s.cores, (1..=7).collect::<Vec<u32>>());
    assert_eq!(s.llc.map(|l| l.0), Some(0));
    assert_eq!(s.mode, Mode::Hard);
    // Another layout: never mapped onto it.
    let v = on_this_machine(Ok(fixture(R7950X3D)), &p);
    assert_eq!(v.selection, Err(MachineWhy::LayoutChanged));
    // The same layout, a processor it lacks (a hand-edited profile).
    let mut forged = p.clone();
    forged.cpu = Some(CpuLimit::Pick(CpuPick {
        group: 1,
        mask: 1,
        mode: Mode::Hard,
        layout: Layout(L5950X),
    }));
    assert_eq!(
        on_this_machine(Ok(fixture(R5950X)), &forged).selection,
        Err(MachineWhy::PickMissing)
    );
    // The flow's readout of a spec equals the profile's.
    let spec = own_2_15().launch.unwrap().pick.unwrap();
    let topo_ok = ok(R5950X);
    assert_eq!(
        flow::pick_view(&topo_ok, &spec, Bitness::X86),
        on_this_machine(Ok(fixture(R5950X)), &p)
    );
    // The live own settings expose the pick.
    let t1 = applied(&env, &tp);
    let a = app(&env.sys);
    let fr = fr(&env.sys);
    let store = StoreDir::open(&env.sys, &fr, Path::new(STEAM_LIB)).unwrap();
    let g = store.game(&fr, "G").unwrap();
    let live = crate::exec::live_state(&a, Some(APP), g.id()).unwrap();
    let lm = live.manual.unwrap();
    assert_eq!(lm.launch_txn, Some(t1));
    assert_eq!(lm.pick(), Some(&spec));
}

#[test]
fn k7_the_map_of_the_processors() {
    // 5950X: one group, two cache groups of 8 cores with 2 threads, equal caches.
    let m = flow::cpu_map(&fixture(R5950X), None, Bitness::X64).unwrap();
    assert_eq!(m.layout, Layout(L5950X));
    assert!(!m.hybrid);
    assert_eq!(m.groups.len(), 1);
    let blocks = &m.groups[0].blocks;
    assert_eq!(blocks.len(), 2);
    for (i, b) in (0u32..).zip(blocks) {
        assert_eq!(
            (b.llc, b.level, b.largest, b.kind),
            (i, 3, false, BlockKind::Normal)
        );
        assert_eq!(b.cores.len(), 8);
        assert!(
            b.cores
                .iter()
                .all(|c| c.kind == CoreKind::Plain && c.threads.len() == 2)
        );
    }
    let first = &blocks[0].cores[0];
    assert_eq!(
        first.threads.iter().map(|t| t.index).collect::<Vec<_>>(),
        [0, 1]
    );
    // 7950X3D: the V-Cache CCD is the largest cache.
    let m = flow::cpu_map(&fixture(R7950X3D), None, Bitness::X64).unwrap();
    let largest: Vec<bool> = m.groups[0].blocks.iter().map(|b| b.largest).collect();
    assert_eq!(largest.iter().filter(|l| **l).count(), 1, "{largest:?}");
    // Core Ultra 7 155H: P-, E- and LP E-cores; the LP block is marked, not locked.
    let m = flow::cpu_map(&fixture(U155H), None, Bitness::X64).unwrap();
    assert!(m.hybrid);
    let blocks = &m.groups[0].blocks;
    assert_eq!(blocks.len(), 2);
    assert_eq!(blocks[1].kind, BlockKind::LowPower);
    assert!(blocks[1].cores.iter().all(|c| c.kind == CoreKind::LowPower));
    let kinds: Vec<CoreKind> = blocks[0].cores.iter().map(|c| c.kind).collect();
    assert!(kinds.contains(&CoreKind::Performance) && kinds.contains(&CoreKind::Efficient));
    assert!(
        blocks
            .iter()
            .flat_map(|b| &b.cores)
            .flat_map(|c| &c.threads)
            .all(|t| t.locked.is_none())
    );
    // Threadripper 7980X: two groups of 64; for an x86 program 32 to 63 are locked.
    let m = flow::cpu_map(&fixture(TR7980X), None, Bitness::X86).unwrap();
    assert_eq!(m.groups.iter().map(|g| g.group).collect::<Vec<_>>(), [0, 1]);
    for g in &m.groups {
        for t in g
            .blocks
            .iter()
            .flat_map(|b| &b.cores)
            .flat_map(|c| &c.threads)
        {
            assert_eq!(
                t.locked,
                (t.index >= 32).then_some(ThreadLock::X86Beyond32),
                "{t:?}"
            );
        }
    }
    // An invalid topology has no map.
    let mut bad = fixture(R5950X);
    bad.llcs.clear();
    assert!(flow::cpu_map(&bad, None, Bitness::X64).is_err());
}

#[test]
fn k7_the_flow_reads_the_topology_only_for_a_pick() {
    use crate::exec::{LiveProfile, LiveState};
    let sys = FakeSystem::builder().topology_json(R5950X).build().unwrap();
    let none = LiveState::default();
    assert!(flow::pick_topology(&sys, None, &none).is_none());
    let rule = Manual {
        launch: Some(ManualLaunch {
            cpu: Some(CpuRuleSpec {
                max_threads: Some(8),
                ..CpuRuleSpec::default()
            }),
            ..ManualLaunch::default()
        }),
        ..Manual::default()
    };
    assert!(flow::pick_topology(&sys, Some(&rule), &none).is_none());
    assert_eq!(
        flow::pick_topology(&sys, Some(&own_2_15()), &none),
        Some(Ok(fixture(R5950X)))
    );
    // A live pick: read for the carry-over.
    let p = rerun_proto::profile::decode(&live_pick_bytes()).unwrap();
    let live = LiveState {
        profile: Some(LiveProfile {
            txn: "00000001-00000000000000ab".parse().unwrap(),
            profile: p,
            sha256: Sha256::digest(live_pick_bytes()).into(),
        }),
        ..LiveState::default()
    };
    assert!(flow::pick_topology(&sys, None, &live).is_some());
}

/// A format 3 profile with a pick.
fn live_pick_bytes() -> Vec<u8> {
    format!(
        "rerun-profile 3\nmethod=direct\nstart={STEAM_GAME}\\game.exe\ntarget={STEAM_GAME}\\game.exe\n\
         bitness=x86\npriority=none\nwatch_timeout_s=120\ncpu=pick\ncpu.group=0\ncpu.mask=fffc\n\
         cpu.mode=hard\ncpu.layout=991dd876c95e1653\nrun=none\nargs=none\n"
    )
    .into_bytes()
}
