//! The Advanced section of a game without a matched Topo through the worker (ADR 0029, slice
//! E-1b), in the fake world (no index: the game has no Topo). Every ID and hash is invented.
//! - AO1 the page lists the programs of the game folder, the own settings are planned with the
//!   main program the user chose, applied, shown as live (the form is prefilled from it and plans
//!   nothing again), and an undo is bit for bit.
//! - AO2 the worker takes only what the page offers: no main program, a program that is no
//!   candidate, and a start that is none plan nothing.

use super::write::{Rig, applied_of, dialog_of, game_in, result_of};
use super::*;
use crate::text::{Msg, t};
use crate::vm::{Field, GameVm, Selection, Tone};
use rerun_core::plan::{Manual, ManualExe, ManualLaunch};
use rerun_core::prim::CpuRuleSpec;

fn own_rig(lang: Lang) -> Rig {
    let sys = steam_world_gpu("Invented W", None);
    // The compatibility flags are written under this key, which Windows has.
    sys.fake_registry()
        .put_key_all(&rerun_core::sys::registry::RegKey::new(
            rerun_core::sys::registry::Hive::CurrentUser,
            rerun_core::sys::registry::RegView::Native,
            r"Software\Microsoft\Windows NT\CurrentVersion",
        ))
        .unwrap();
    Rig {
        sys,
        session: Session::default(),
        lang,
        nonce: 0,
    }
}

fn plan(rig: &mut Rig, page: &GameVm, sel: &Selection) -> Vec<Event> {
    rig.run(Job::Plan {
        app_id: 220,
        picks: sel.picks(page),
        choices: sel.choices(page),
        manual: sel.manual(page),
    })
}

fn position(page: &GameVm, sel: &Selection, name: &str) -> usize {
    sel.advanced(page)
        .main
        .expect("the main program's choices")
        .choices
        .iter()
        .position(|c| c.label.as_str() == name)
        .unwrap_or_else(|| panic!("{name} is no candidate"))
}

#[test]
fn ao1_own_settings_for_a_game_without_a_topo_are_planned_applied_live_and_undone() {
    for lang in Lang::ALL {
        let mut rig = own_rig(lang);
        let before = rig.snap();
        let page = rig.page();
        assert!(page.fixes.is_empty() && page.topo.is_none());
        let a = page.advanced.own.as_ref().expect("the candidates");
        let found: Vec<&str> = a.candidates.exes.iter().map(|c| c.path.as_str()).collect();
        assert!(
            found.contains(&"game.exe") && found.contains(&"FFLauncher.exe"),
            "{found:?}"
        );
        assert!(page.advanced.view.is_some(), "the section is shown");

        // Choose the main program and a limit; the plan names the program.
        let mut sel = Selection::preselected(&page);
        let i = position(&page, &sel, "game.exe");
        sel.edit(&page, Field::Main(i));
        for _ in 0..40 {
            if sel.advanced(&page).threads.value == t(lang, Msg::AdvThreadsValue { n: 8 }) {
                break;
            }
            sel.edit(&page, Field::ThreadsLess);
        }
        sel.edit(&page, Field::Flag(1));
        let m = sel.manual(&page).expect("own settings to plan");
        assert_eq!(
            m.exe.as_ref().map(|e| e.main_exe.as_str()),
            Some("game.exe")
        );
        let ev = plan(&mut rig, &page, &sel);
        let [Event::Preview { vm: pv, .. }] = ev.as_slice() else {
            panic!("{ev:?}")
        };
        let pv = (**pv).clone();
        assert!(pv.parts.is_some(), "the parts of the launch profile");
        rig.run(Job::PreviewShown {
            hash: pv.hash.clone(),
        });
        let done = rig.run(Job::Apply {
            hash: pv.hash.clone(),
        });
        assert_eq!(result_of(&done).tone, Tone::Done, "{done:?}");

        // The page after the write: live, the form shows it and plans nothing again.
        let page2 = game_in(&done).clone();
        let txn = applied_of(&done).cards[0].txn;
        let live = page2
            .advanced
            .view
            .as_ref()
            .unwrap()
            .live
            .clone()
            .expect("live");
        assert_eq!(live.launch_txn, Some(txn));
        assert_eq!(
            live.manual.exe.as_ref().map(|e| e.main_exe.as_str()),
            Some("game.exe")
        );
        let mut sel2 = Selection::default();
        sel2.keep(&page2);
        assert!(sel2.manual(&page2).is_none());
        let r = sel2.advanced(&page2);
        assert!(r.active.is_some());
        assert!(r.flags[1].checked && !r.flags[1].enabled);
        let main = r.main.unwrap();
        assert_eq!(
            main.choices.iter().position(|c| c.checked),
            Some(position(&page2, &sel2, "game.exe"))
        );

        // Undo: bit for bit.
        let ev = rig.run(Job::RevertPreview { txn });
        assert!(dialog_of(&ev).can_confirm);
        let ev = rig.revert(txn);
        assert_eq!(result_of(&ev).tone, Tone::Done);
        assert!(game_in(&ev).advanced.view.as_ref().unwrap().live.is_none());
        assert!(rig.snap() == before, "{:#?}", before.diff(&rig.snap()));
    }
}

#[test]
fn ao2_the_worker_takes_only_what_the_page_offers() {
    let mut rig = own_rig(Lang::En);
    let page = rig.page();
    let limit = |exe: Option<&str>, start: Option<&str>| Manual {
        launch: Some(ManualLaunch {
            start: start.map(|s| rerun_core::path::RelPath::parse(s).unwrap()),
            cpu: Some(CpuRuleSpec {
                max_threads: Some(8),
                ..CpuRuleSpec::default()
            }),
            ..ManualLaunch::default()
        }),
        layers: Vec::new(),
        exe: exe.map(|e| ManualExe {
            main_exe: rerun_core::path::RelPath::parse(e).unwrap(),
        }),
    };
    let refused = |rig: &mut Rig, m: Manual| {
        let ev = rig.run(Job::Plan {
            app_id: 220,
            picks: Vec::new(),
            choices: Vec::new(),
            manual: Some(m),
        });
        matches!(ev.as_slice(), [Event::PreviewRefused { .. }])
    };
    let _ = &page;
    assert!(refused(&mut rig, limit(None, None)), "no main program");
    assert!(refused(&mut rig, limit(Some("nowhere.exe"), None)));
    assert!(refused(
        &mut rig,
        limit(Some("game.exe"), Some("nowhere.exe"))
    ));
    // The offered one plans (the rule limits, the program is a candidate).
    let ev = rig.run(Job::Plan {
        app_id: 220,
        picks: Vec::new(),
        choices: Vec::new(),
        manual: Some(limit(Some("game.exe"), Some("FFLauncher.exe"))),
    });
    assert!(matches!(ev.as_slice(), [Event::Preview { .. }]), "{ev:?}");
}
