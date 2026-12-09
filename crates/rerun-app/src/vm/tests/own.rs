//! The Advanced section of a game without a matched Topo as view models (ADR 0029, slice E-1b),
//! on candidate views built by hand, in both languages.
//! - VO1 the form is filled from what is live (the main program, the start, the rule), else from
//!   the scan's main program when it is alone; a long list of programs is cut, the chosen one
//!   stays in it.
//! - VO2 a choice of a candidate becomes the plan's `Manual::exe`; no main program is said
//!   before any plan; a start other than the main program is the launcher case.
//! - VO3 the locks: anti-cheat (watch and flags, with the reason), a kept `run`, no program to
//!   name, the rule of a live change.
//! - VO4 what the last start says: the program Steam started is offered only when the core offers
//!   it; otherwise the honest limit; the name is escaped and never taken.
//! - VO5 what the worker takes: the main program and the start must be candidates.

use rerun_core::catalog::model::Arch;
use rerun_core::detect::exe::Role;
use rerun_core::escape;
use rerun_core::exec::LiveManual;
use rerun_core::flow::{CandidatesView, SteamStart};
use rerun_core::journal::TxnId;
use rerun_core::path::RelPath;
use rerun_core::plan::{Manual, ManualExe, ManualLaunch, ManualMethod};
use rerun_core::prim::{CpuRuleSpec, PrioritySpec};
use rerun_core::topo::{Candidates, ExeCandidate};

use crate::text::{Lang, Msg, t};
use crate::vm::{
    AdvancedVm, Field, FixSel, Form, GameVm, LockWhy, Problem, game_loading, manual_offered,
};

const TOKENS: &[&str] = &["DISABLEDXMAXIMIZEDWINDOWEDMODE", "HIGHDPIAWARE"];

fn txn(seq: u32) -> TxnId {
    format!("{seq:08}-0123456789abcdef").parse().unwrap()
}

fn rel(s: &str) -> RelPath {
    RelPath::parse(s).unwrap()
}

fn tx(lang: Lang, m: Msg) -> String {
    t(lang, m).into_owned()
}

fn cand(path: &str, role: Role, arch: Arch, main: bool) -> ExeCandidate {
    ExeCandidate {
        path: rel(path),
        role,
        arch,
        main,
    }
}

fn view_of(exes: Vec<ExeCandidate>) -> CandidatesView {
    CandidatesView {
        candidates: Candidates {
            exes,
            anti_cheat: Vec::new(),
            complete: true,
        },
        steam_start: SteamStart::Unknown,
        live_start: None,
        default_method: ManualMethod::Direct,
        anti_cheat: false,
        kept_run: false,
        rule_txn: None,
        tokens: TOKENS,
        live: None,
        live_error: None,
        logical: Some(32),
        steps: vec![1, 2, 4, 8, 16, 31],
        hybrid: false,
        cpu_name: None,
        live_pick_stale: false,
    }
}

/// `Game.exe` (the scan's main program, x64), `Launcher.exe` (x86), `Editor.exe` (a helper).
fn view() -> CandidatesView {
    view_of(vec![
        cand("Game.exe", Role::Game, Arch::X64, true),
        cand("Launcher.exe", Role::Launcher, Arch::X86, false),
        cand("Editor.exe", Role::Helper, Arch::X64, false),
    ])
}

/// Two programs the scan ranks as main ones: no guess.
fn ambiguous() -> CandidatesView {
    view_of(vec![
        cand("Game.exe", Role::Game, Arch::X64, true),
        cand("Alt.exe", Role::Game, Arch::X86, true),
        cand("Launcher.exe", Role::Launcher, Arch::X86, false),
    ])
}

fn vm(cv: &CandidatesView, lang: Lang) -> AdvancedVm {
    AdvancedVm::of_candidates(cv, lang)
}

fn press(f: &mut Form, a: &AdvancedVm, fields: &[Field]) {
    for x in fields {
        f.edit(a, &FixSel::default(), *x);
    }
}

fn live(exe: &str, launch: Option<ManualLaunch>, flags: &[&str]) -> LiveManual {
    LiveManual {
        txn: txn(9),
        manual: Manual {
            launch: launch.clone(),
            layers: flags
                .iter()
                .map(|f| rerun_core::policy::registry::TokenName::parse(f).unwrap())
                .collect(),
            exe: Some(ManualExe { main_exe: rel(exe) }),
        },
        launch_txn: launch.map(|_| txn(9)),
        flags: flags
            .iter()
            .map(|f| {
                (
                    rerun_core::policy::registry::TokenName::parse(f).unwrap(),
                    txn(9),
                )
            })
            .collect(),
    }
}

fn limit(n: u16) -> ManualLaunch {
    ManualLaunch {
        cpu: Some(CpuRuleSpec {
            max_threads: Some(n),
            ..CpuRuleSpec::default()
        }),
        ..ManualLaunch::default()
    }
}

fn names(g: &crate::vm::GroupRender) -> Vec<String> {
    g.choices
        .iter()
        .map(|c| c.label.as_str().to_owned())
        .collect()
}

fn checked(g: &crate::vm::GroupRender) -> Vec<usize> {
    g.choices
        .iter()
        .enumerate()
        .filter(|(_, c)| c.checked)
        .map(|(i, _)| i)
        .collect()
}

#[test]
fn vo1_the_form_is_filled_from_what_is_live_else_from_the_alone_main_program() {
    let none = FixSel::default();
    for lang in Lang::ALL {
        // Nothing live: the scan's one main program, and Steam starts it by default.
        let a = vm(&view(), lang);
        let f = Form::prefilled(&a);
        let r = a.render(&f, &none);
        assert!(r.available);
        assert_eq!(r.intro, tx(lang, Msg::AdvOwnIntro));
        let main = r.main.as_ref().expect("the main program's choices");
        assert_eq!(names(main), ["Game.exe", "Launcher.exe", "Editor.exe"]);
        assert_eq!(checked(main), [0]);
        assert_eq!(main.label, tx(lang, Msg::AdvOwnMain));
        assert_eq!(
            main.choices[1].name,
            format!("{}: Launcher.exe", main.label)
        );
        assert_eq!(checked(r.start.as_ref().unwrap()), [0]);
        assert!(r.steam.is_none() && r.more.is_none() && r.problem.is_none());
        assert!(
            f.input(&a, &none).manual.is_none(),
            "nothing changed, nothing to plan"
        );

        // Two main programs: no guess, the choice is the user's.
        let a = vm(&ambiguous(), lang);
        let r = a.render(&Form::prefilled(&a), &none);
        assert!(checked(r.main.as_ref().unwrap()).is_empty());

        // What is live: its main program, its start and its rule fill the form, and plan nothing.
        let mut cv = view();
        let mut l = limit(6);
        l.start = Some(rel("Game.exe"));
        cv.live = Some(live("Launcher.exe", Some(l), &["HIGHDPIAWARE"]));
        cv.live_start = Some(rel("Game.exe"));
        cv.rule_txn = Some(txn(9));
        let a = vm(&cv, lang);
        let f = Form::prefilled(&a);
        let r = a.render(&f, &none);
        assert_eq!(checked(r.main.as_ref().unwrap()), [1]);
        assert_eq!(checked(r.start.as_ref().unwrap()), [0]);
        assert_eq!(r.threads.value, tx(lang, Msg::AdvThreadsValue { n: 6 }));
        assert!(
            r.flags[1].checked && !r.flags[1].enabled,
            "a live flag stays on"
        );
        assert!(r.active.is_some());
        assert!(f.input(&a, &none).manual.is_none());

        // The live profile's start fills a form of a game without own settings.
        let mut cv = view();
        cv.live_start = Some(rel("Launcher.exe"));
        let a = vm(&cv, lang);
        let r = a.render(&Form::prefilled(&a), &none);
        assert_eq!(checked(r.start.as_ref().unwrap()), [1]);

        // A long list is cut; a chosen program beyond the cut stays in it.
        let many: Vec<ExeCandidate> = (0..20)
            .map(|i| cand(&format!("p{i:02}.exe"), Role::Game, Arch::X64, false))
            .collect();
        let mut cv = view_of(many);
        let a = vm(&cv, lang);
        let r = a.render(&Form::prefilled(&a), &none);
        assert_eq!(r.main.as_ref().unwrap().choices.len(), 16);
        assert_eq!(r.more, Some(tx(lang, Msg::AdvOwnMore { shown: 16, n: 20 })));
        cv.live = Some(live("p18.exe", None, &[]));
        let a = vm(&cv, lang);
        let r = a.render(&Form::prefilled(&a), &none);
        let main = r.main.unwrap();
        assert_eq!(main.choices.len(), 17);
        assert_eq!(checked(&main), [16]);
        assert_eq!(main.choices[16].label.as_str(), "p18.exe");
    }
}

#[test]
fn vo2_a_chosen_candidate_is_the_plans_main_program() {
    let none = FixSel::default();
    for lang in Lang::ALL {
        let a = vm(&ambiguous(), lang);
        let mut f = Form::prefilled(&a);
        // A rule without a main program: said before any plan.
        press(&mut f, &a, &[Field::ThreadsLess]);
        let i = f.input(&a, &none);
        assert_eq!((i.manual, i.problem), (None, Some(Problem::NeedsMain)));
        assert_eq!(
            a.render(&f, &none).problem.unwrap().flat(),
            tx(lang, Msg::AdvNeedsMain)
        );
        // The choice: the candidate in its stored spelling, the start left to the core.
        press(&mut f, &a, &[Field::Main(1)]);
        let m = f.input(&a, &none).manual.expect("a plan");
        assert_eq!(
            m.exe,
            Some(ManualExe {
                main_exe: rel("Alt.exe")
            })
        );
        let l = m.launch.unwrap();
        assert_eq!((l.start, l.cpu.unwrap().max_threads), (None, Some(31)));
        // A choice that is no position of the list changes nothing.
        press(&mut f, &a, &[Field::Main(99), Field::Start(99)]);
        let m2 = f.input(&a, &none).manual.unwrap();
        assert_eq!(
            m2.exe,
            Some(ManualExe {
                main_exe: rel("Alt.exe")
            })
        );
        assert_eq!(m2.launch.unwrap().start, None);

        // Flags alone go on the main program.
        let a = vm(&view(), lang);
        let mut f = Form::prefilled(&a);
        press(&mut f, &a, &[Field::Flag(1)]);
        let m = f.input(&a, &none).manual.unwrap();
        assert!(m.launch.is_none() && m.layers.len() == 1);
        assert_eq!(
            m.exe,
            Some(ManualExe {
                main_exe: rel("Game.exe")
            })
        );

        // The launcher case: Steam starts the launcher while the game is the main program, so
        // a soft rule and a priority are off with `direct`; the start back on the main program
        // frees them.
        let mut f = Form::prefilled(&a);
        press(&mut f, &a, &[Field::Start(1)]);
        let r = a.render(&f, &none);
        assert_eq!(checked(r.start.as_ref().unwrap()), [1]);
        assert!(!r.priority.choices[2].enabled && !r.mode.choices[1].enabled);
        assert_eq!(r.mode.note.unwrap().flat(), tx(lang, Msg::AdvLockLauncher));
        press(&mut f, &a, &[Field::Priority(2), Field::Smt(false)]);
        let l = f.input(&a, &none).manual.unwrap().launch.unwrap();
        assert_eq!((l.priority, l.start), (None, Some(rel("Launcher.exe"))));
        press(&mut f, &a, &[Field::Start(0), Field::Priority(2)]);
        let l = f.input(&a, &none).manual.unwrap().launch.unwrap();
        assert_eq!(l.priority, Some(PrioritySpec::AboveNormal));
        // The bitness of the readout follows the main program.
        press(&mut f, &a, &[Field::Main(1)]);
        let (_, bits) = f.readout_rule(&a, &none).expect("a rule to read out");
        assert_eq!(bits, rerun_core::flow::Bitness::X86);
    }
}

#[test]
fn vo3_the_locks_with_their_reasons() {
    let none = FixSel::default();
    for lang in Lang::ALL {
        // Anti-cheat: watch and flags are locked, the reason stands next to them.
        let mut cv = view();
        cv.anti_cheat = true;
        let a = vm(&cv, lang);
        let mut f = Form::prefilled(&a);
        let l = f.locks(&a, &none);
        assert_eq!(
            (&l.watch, &l.flags),
            (&Some(LockWhy::AntiCheat), &Some(LockWhy::AntiCheat))
        );
        press(
            &mut f,
            &a,
            &[Field::Flag(0), Field::Method(2), Field::Smt(false)],
        );
        let m = f.input(&a, &none).manual.unwrap();
        assert!(m.layers.is_empty());
        assert_eq!(m.launch.unwrap().method, None);
        let r = a.render(&f, &none);
        assert!(r.flags.iter().all(|x| !x.enabled) && !r.method.choices[2].enabled);
        assert_eq!(
            r.flags_note.unwrap().flat(),
            tx(lang, Msg::AdvLockAntiCheat)
        );
        assert_eq!(
            r.method.note.unwrap().flat(),
            tx(lang, Msg::AdvLockAntiCheat)
        );

        // A kept `run`: no watch, the rest is free.
        let mut cv = view();
        cv.kept_run = true;
        let a = vm(&cv, lang);
        let l = Form::prefilled(&a).locks(&a, &none);
        assert_eq!((l.watch, l.flags, l.soft), (Some(LockWhy::Run), None, None));

        // No program Rerun may name: nothing can be set, and it says why once.
        let a = vm(&view_of(Vec::new()), lang);
        let mut f = Form::prefilled(&a);
        let r = a.render(&f, &none);
        assert!(r.available);
        assert_eq!(r.unavailable, Some(tx(lang, Msg::AdvOwnNoExe)));
        assert!(r.launch_note.is_none() && r.flags_note.is_none());
        assert!(r.main.unwrap().choices.is_empty());
        assert!(r.flags.iter().all(|x| !x.enabled));
        press(
            &mut f,
            &a,
            &[Field::Smt(false), Field::Flag(0), Field::Main(0)],
        );
        assert_eq!(f.input(&a, &none).manual, None);

        // The rule of a live change: said before the plan.
        let mut cv = view();
        cv.rule_txn = Some(txn(4));
        let a = vm(&cv, lang);
        let mut f = Form::prefilled(&a);
        assert!(a.render(&f, &none).replaces.is_none());
        press(&mut f, &a, &[Field::Smt(false)]);
        let r = a.render(&f, &none);
        assert_eq!(r.replaces, Some(tx(lang, Msg::AdvReplaces { n: 4 })));
    }
}

#[test]
fn vo4_the_program_steam_started_is_offered_only_when_the_core_offers_it() {
    let none = FixSel::default();
    for lang in Lang::ALL {
        // The core offers a candidate: a button, and the button takes it as the start.
        let mut cv = view();
        cv.steam_start = SteamStart::Candidate(rel("Launcher.exe"));
        let a = vm(&cv, lang);
        let mut f = Form::prefilled(&a);
        let s = a.render(&f, &none).steam.expect("the hint");
        assert_eq!(s.prefix, tx(lang, Msg::AdvOwnSteamStarts));
        assert_eq!(s.name.as_str(), "Launcher.exe");
        assert_eq!(s.take, Some(tx(lang, Msg::AdvOwnTake)));
        assert!(s.limit.is_none());
        press(&mut f, &a, &[Field::TakeSteamStart]);
        let r = a.render(&f, &none);
        assert_eq!(checked(r.start.as_ref().unwrap()), [1]);
        let s = r.steam.expect("the hint stays");
        assert!(s.take.is_none(), "taken: no button");

        // The core offers nothing (the name is no single candidate): the limit, the name
        // escaped, and the click takes nothing.
        let mut cv = view();
        let evil = escape::path("Evil\u{1b}[31m\u{202e}.exe").to_string();
        cv.steam_start = SteamStart::NotCandidate(evil);
        let a = vm(&cv, lang);
        let mut f = Form::prefilled(&a);
        let s = a.render(&f, &none).steam.expect("the limit");
        assert_eq!(s.prefix, tx(lang, Msg::AdvOwnSteamOther));
        assert!(!s.name.as_str().contains('\u{1b}') && !s.name.as_str().contains('\u{202e}'));
        assert_eq!(s.limit, Some(tx(lang, Msg::AdvOwnLimit)));
        assert!(s.take.is_none());
        press(&mut f, &a, &[Field::TakeSteamStart]);
        assert_eq!(checked(a.render(&f, &none).start.as_ref().unwrap()), [0]);

        // Nothing said: nothing shown (no limit sentence without a path mismatch).
        let a = vm(&view(), lang);
        assert!(a.render(&Form::prefilled(&a), &none).steam.is_none());
        let en = tx(Lang::En, Msg::AdvOwnLimit);
        assert_eq!(en, "Rerun cannot tell which program Steam starts.");
    }
}

fn page(cv: &CandidatesView) -> GameVm {
    let mut g = game_loading(220, None, None, Lang::En);
    *g.advanced = AdvancedVm::of_candidates(cv, Lang::En);
    g
}

#[test]
fn vo5_the_worker_takes_only_candidates() {
    let g = page(&view());
    let rule = |exe: Option<&str>, start: Option<&str>| Manual {
        launch: Some(ManualLaunch {
            start: start.map(rel),
            ..limit(8)
        }),
        layers: Vec::new(),
        exe: exe.map(|e| ManualExe { main_exe: rel(e) }),
    };
    assert!(manual_offered(&g, &[], &rule(Some("Game.exe"), None)));
    assert!(manual_offered(
        &g,
        &[],
        &rule(Some("Game.exe"), Some("Launcher.exe"))
    ));
    assert!(
        !manual_offered(&g, &[], &rule(None, None)),
        "a game without a Topo names its program"
    );
    assert!(!manual_offered(&g, &[], &rule(Some("Other.exe"), None)));
    assert!(!manual_offered(
        &g,
        &[],
        &rule(Some("Game.exe"), Some("Other.exe"))
    ));
    // The folded spelling of a candidate is still one (the core plans the stored spelling).
    assert!(manual_offered(&g, &[], &rule(Some("game.EXE"), None)));
    // The locks hold in the worker too.
    let mut cv = view();
    cv.anti_cheat = true;
    let g = page(&cv);
    let mut m = rule(Some("Game.exe"), None);
    m.launch.as_mut().unwrap().method = Some(ManualMethod::Watch);
    assert!(!manual_offered(&g, &[], &m));
    // A page with a Topo takes no program of its own.
    let mut g = page(&view());
    g.advanced.own = None;
    assert!(g.advanced.view.is_some());
    assert!(!manual_offered(&g, &[], &rule(Some("Game.exe"), None)));
    assert!(
        manual_offered(&g, &[], &rule(None, None)),
        "as before without a program"
    );
}
