//! The user's own pick of processors in the Advanced section (ADR 0033, plan P5-CPUMAP slice K-3)
//! as view models, on the CPU fixtures of the core, in both languages.
//! - PM1 the choice between the rule and the own pick keeps both sides for the session; only
//!   the chosen one is planned; the rule's fields do nothing while the pick is chosen.
//! - PM2 the quick picks and the clicks on a 5950X-like PC (two cache groups of 8 cores with 2
//!   threads), a 7950X3D (largest cache), an i9-14900K (P- and E-cores), a Core Ultra 7 155H
//!   (power-saving cores, selectable, said) and a Threadripper (two processor groups, 128
//!   threads, an x86 program).
//! - PM3 the live pick fills the form; a pick of another layout is stale and shows nothing
//!   picked; the first click replaces it.
//! - PM4 the locks: a chosen CPU fix locks the map with its reason, the launcher case a soft
//!   pick, an x86 program the processors from 32 on, another group the processors of a pick's.
//! - PM5 what Rerun refuses before any plan: a pick of every processor limits nothing.
//! - PM6 the accessible names, the arrow keys' model and the readout of a pick.

use rerun_core::exec::LiveManual;
use rerun_core::flow::{AdvancedStart, AdvancedView, Bitness, BlockName, Layout, cpu_layout};
use rerun_core::hw::CpuTopology;
use rerun_core::journal::TxnId;
use rerun_core::path::RelPath;
use rerun_core::plan::{Manual, ManualLaunch, ManualMethod};
use rerun_core::prim::{CpuPickSpec, LayoutText, ModeSpec};

use crate::text::{KindWord, Lang, Msg, t};
use crate::vm::{
    AdvancedVm, Field, FixSel, Form, LockWhy, MapRender, Problem, ThreadRender, readout,
};

const R5950X: &str = include_str!("../../../../../tests/fixtures/cpu/ryzen9-5950x.json");
const R7950X3D: &str = include_str!("../../../../../tests/fixtures/cpu/ryzen9-7950x3d.json");
const I9: &str = include_str!("../../../../../tests/fixtures/cpu/i9-14900k.json");
const U155H: &str = include_str!("../../../../../tests/fixtures/cpu/core-ultra-7-155h.json");
const TR7980X: &str = include_str!("../../../../../tests/fixtures/cpu/threadripper-7980x.json");
const R5950X_FACTS: &str =
    include_str!("../../../../../tests/fixtures/cpu/facts/ryzen9-5950x.json");
const I9_FACTS: &str = include_str!("../../../../../tests/fixtures/cpu/facts/i9-14900k.json");
const U155H_FACTS: &str =
    include_str!("../../../../../tests/fixtures/cpu/facts/core-ultra-7-155h.json");

fn txn(seq: u32) -> TxnId {
    format!("{seq:08}-0123456789abcdef").parse().unwrap()
}

fn rel(s: &str) -> RelPath {
    RelPath::parse(s).unwrap()
}

fn topo(json: &str) -> CpuTopology {
    serde_json::from_str(json).unwrap()
}

fn tx(lang: Lang, m: Msg) -> String {
    t(lang, m).into_owned()
}

fn view(bitness: Bitness, hybrid: bool) -> AdvancedView {
    AdvancedView {
        main_exe: Some(rel("game.exe")),
        bitness,
        // Steam starts the game itself: a soft pick and a priority reach it.
        start: AdvancedStart::Topo(rel("game.exe")),
        default_method: ManualMethod::Direct,
        anti_cheat: false,
        kept_run: false,
        rule_txn: None,
        tokens: &["HIGHDPIAWARE"],
        live: None,
        logical: Some(32),
        steps: vec![1, 2, 4, 8, 16, 31],
        hybrid,
        cpu_name: Some("AMD Ryzen 9 5950X 16-Core Processor".to_owned()),
        live_pick_stale: false,
    }
}

/// The section of a game on the PC of `json`.
fn on(json: &str, bitness: Bitness, lang: Lang) -> AdvancedVm {
    let t = topo(json);
    let hybrid = t.is_hybrid();
    AdvancedVm {
        view: Some(view(bitness, hybrid)),
        own: None,
        lang,
        topology: Some(Ok(t)),
        facts: None,
    }
}

/// The section on the PC of `json` whose structure facts are `facts` (a sidecar of the CPU
/// fixtures): the blocks have the names the core gives them.
fn named(json: &str, facts: &str, bitness: Bitness, lang: Lang) -> AdvancedVm {
    let (f, _) = rerun_core::sys::fake::facts_json(facts).unwrap();
    AdvancedVm {
        facts: Some(f),
        ..on(json, bitness, lang)
    }
}

fn press(f: &mut Form, a: &AdvancedVm, fixes: &FixSel, fields: &[Field]) {
    for x in fields {
        f.edit(a, fixes, *x);
    }
}

fn map(a: &AdvancedVm, f: &Form) -> MapRender {
    a.render(f, &FixSel::default())
        .map
        .expect("the map is shown")
}

fn flat(m: &MapRender) -> Vec<&ThreadRender> {
    m.blocks
        .iter()
        .flat_map(|b| &b.cores)
        .flat_map(|c| &c.threads)
        .collect()
}

/// The indices picked on the map, in reading order.
fn picked(m: &MapRender) -> Vec<u32> {
    flat(m)
        .iter()
        .filter(|t| t.selected)
        .map(|t| t.label.parse().unwrap())
        .collect()
}

/// The pick the form would plan.
fn plan_pick(a: &AdvancedVm, f: &Form) -> Option<CpuPickSpec> {
    f.input(a, &FixSel::default())
        .manual
        .and_then(|m| m.launch)
        .and_then(|l| l.pick)
}

fn pick_mode(a: &AdvancedVm, f: &Form) -> Form {
    let mut f = f.clone();
    f.edit(a, &FixSel::default(), Field::CpuMode(1));
    f
}

fn layout_of(json: &str) -> Layout {
    cpu_layout(&topo(json)).unwrap()
}

fn spec(json: &str, group: u16, processors: &[u8]) -> CpuPickSpec {
    CpuPickSpec {
        group,
        processors: processors.to_vec(),
        mode: None,
        layout: LayoutText(layout_of(json)),
    }
}

fn live_pick(p: CpuPickSpec) -> LiveManual {
    LiveManual {
        txn: txn(9),
        manual: Manual {
            launch: Some(ManualLaunch {
                pick: Some(p),
                ..ManualLaunch::default()
            }),
            ..Manual::default()
        },
        launch_txn: Some(txn(5)),
        flags: Vec::new(),
    }
}

#[test]
fn pm1_the_rule_and_the_pick_keep_their_values_and_only_one_is_planned() {
    for lang in Lang::ALL {
        let a = on(R5950X, Bitness::X64, lang);
        let fixes = FixSel::default();
        let mut f = Form::prefilled(&a);
        // A rule first: 8 threads, planned as a rule.
        press(&mut f, &a, &fixes, &[Field::ThreadsLess]);
        press(&mut f, &a, &fixes, &[Field::ThreadsLess]);
        let l = f.input(&a, &fixes).manual.unwrap().launch.unwrap();
        assert!(l.cpu.is_some() && l.pick.is_none());
        let rule = l.cpu.unwrap();
        // The pick is chosen: nothing is picked, the rule is not planned, its fields are
        // hidden and do nothing.
        press(&mut f, &a, &fixes, &[Field::CpuMode(1)]);
        let r = a.render(&f, &fixes);
        assert!(r.pick_mode && r.map.is_some());
        assert!(r.cpu_mode.choices[1].checked && !r.cpu_mode.choices[0].checked);
        assert_eq!(f.input(&a, &fixes).manual, None);
        let before = f.clone();
        press(&mut f, &a, &fixes, &[Field::Smt(false), Field::ThreadsMore]);
        assert_eq!(
            f, before,
            "a rule field does nothing while the pick is chosen"
        );
        // A pick: planned as a pick, never together with the rule.
        press(&mut f, &a, &fixes, &[Field::PickBlock { group: 0, llc: 0 }]);
        let l = f.input(&a, &fixes).manual.unwrap().launch.unwrap();
        assert!(l.cpu.is_none());
        let p = l.pick.unwrap();
        assert_eq!(p.processors, (0..16).collect::<Vec<u8>>());
        assert_eq!(p.layout.0, layout_of(R5950X));
        // Back to the rule: the rule is as it was, the pick is not planned.
        press(&mut f, &a, &fixes, &[Field::CpuMode(0)]);
        let l = f.input(&a, &fixes).manual.unwrap().launch.unwrap();
        assert_eq!((l.cpu.as_ref(), l.pick.as_ref()), (Some(&rule), None));
        // And the pick is still there.
        press(&mut f, &a, &fixes, &[Field::CpuMode(1)]);
        assert_eq!(map(&a, &f).blocks.len(), 2);
        assert_eq!(picked(&map(&a, &f)).len(), 16);
        assert_eq!(plan_pick(&a, &f).unwrap().processors.len(), 16);
        // The hard or soft choice is shared by the rule and the pick.
        press(&mut f, &a, &fixes, &[Field::Mode(1)]);
        assert_eq!(plan_pick(&a, &f).unwrap().mode, Some(ModeSpec::Soft));
        // No processors known: the pick cannot be chosen, with the reason.
        let mut none = a.clone();
        none.topology = None;
        let r = none.render(&Form::prefilled(&none), &fixes);
        assert!(!r.cpu_mode.choices[1].enabled);
        assert_eq!(
            r.cpu_mode.note.map(|n| n.before),
            Some(tx(lang, Msg::AdvPickNoTopology))
        );
        let mut g = Form::prefilled(&none);
        g.edit(&none, &fixes, Field::CpuMode(1));
        assert!(!a.render(&g, &fixes).pick_mode);
    }
}

#[test]
fn pm2_the_quick_picks_on_a_5950x() {
    for lang in Lang::ALL {
        let a = on(R5950X, Bitness::X64, lang);
        let fixes = FixSel::default();
        let mut f = pick_mode(&a, &Form::prefilled(&a));
        let m = map(&a, &f);
        // Two cache groups of 8 cores with 2 threads; the processor's name above the map.
        assert_eq!(m.blocks.len(), 2);
        assert!(
            m.blocks
                .iter()
                .all(|b| b.cores.len() == 8 && b.group_title.is_none())
        );
        assert_eq!(
            m.name.as_deref(),
            Some("AMD Ryzen 9 5950X 16-Core Processor")
        );
        assert_eq!(flat(&m).len(), 32);
        assert!(m.only_p.is_none() && m.legend.is_none(), "one kind of core");
        assert!(m.blocks.iter().all(|b| b.tag.is_none()));
        assert!(
            m.blocks
                .iter()
                .flat_map(|b| &b.cores)
                .all(|c| c.kind.is_empty())
        );
        assert_eq!(
            m.blocks[1].title,
            tx(
                lang,
                Msg::MapBlock {
                    name: BlockName::CacheGroup { level: 3, n: 1 },
                    size: 32 << 20
                }
            )
        );
        // Without the facts of this PC the names are neutral, and the map says nothing more.
        assert!(m.names_note.is_none() && m.blocks.iter().all(|b| b.die_title.is_none()));
        assert_eq!(picked(&m), Vec::<u32>::new());
        // One thread per core with nothing picked: the first thread of each of the 16 cores.
        press(&mut f, &a, &fixes, &[Field::PickOnePerCore]);
        assert_eq!(
            picked(&map(&a, &f)),
            (0..32).step_by(2).collect::<Vec<u32>>()
        );
        // Only this cache group: the 16 threads of cache group 1 (8 cores).
        press(&mut f, &a, &fixes, &[Field::PickBlock { group: 0, llc: 1 }]);
        assert_eq!(picked(&map(&a, &f)), (16..32).collect::<Vec<u32>>());
        // One thread per core thins the pick.
        press(&mut f, &a, &fixes, &[Field::PickOnePerCore]);
        assert_eq!(
            picked(&map(&a, &f)),
            (16..32).step_by(2).collect::<Vec<u32>>()
        );
        // A click clears one, a click picks one.
        press(
            &mut f,
            &a,
            &fixes,
            &[Field::Thread {
                group: 0,
                index: 16,
            }],
        );
        press(&mut f, &a, &fixes, &[Field::Thread { group: 0, index: 1 }]);
        let mut want: Vec<u32> = (18..32).step_by(2).collect();
        want.insert(0, 1);
        assert_eq!(picked(&map(&a, &f)), want);
        // The planned pick is exactly the map's.
        let p = plan_pick(&a, &f).unwrap();
        assert_eq!(
            p.processors
                .iter()
                .map(|i| u32::from(*i))
                .collect::<Vec<_>>(),
            want
        );
        // None.
        press(&mut f, &a, &fixes, &[Field::PickNone]);
        assert!(picked(&map(&a, &f)).is_empty());
        assert_eq!(plan_pick(&a, &f), None);
        // All: every processor, which limits nothing, said before any plan.
        press(&mut f, &a, &fixes, &[Field::PickAll]);
        assert_eq!(picked(&map(&a, &f)).len(), 32);
        let i = f.input(&a, &fixes);
        assert_eq!(
            (i.manual, i.problem.clone()),
            (None, Some(Problem::PickAll))
        );
        assert_eq!(
            a.render(&f, &fixes).problem.unwrap().before,
            tx(lang, Msg::AdvErrPickAll)
        );
        // One processor fewer is a pick again.
        press(
            &mut f,
            &a,
            &fixes,
            &[Field::Thread {
                group: 0,
                index: 31,
            }],
        );
        assert_eq!(plan_pick(&a, &f).unwrap().processors.len(), 31);
        // "Start from the rule": the processors the form's rule selects here (8 threads, one
        // cache group, SMT off), which the readout of the rule shows too.
        press(&mut f, &a, &fixes, &[Field::PickNone, Field::CpuMode(0)]);
        press(
            &mut f,
            &a,
            &fixes,
            &[Field::Smt(false), Field::SingleL3(true), Field::ThreadsLess],
        );
        let rule = f.cpu().unwrap();
        press(&mut f, &a, &fixes, &[Field::CpuMode(1)]);
        let m = map(&a, &f);
        assert!(m.from_rule.enabled);
        press(&mut f, &a, &fixes, &[Field::PickFromRule]);
        let want = rerun_core::flow::rule_view(&Ok(topo(R5950X)), &rule, Bitness::X64)
            .selection
            .unwrap();
        let got: u64 = picked(&map(&a, &f)).iter().fold(0, |m, i| m | (1u64 << i));
        assert_eq!(got, want.mask);
        // Without any rule field the button has nothing to take.
        let mut g = pick_mode(&a, &Form::prefilled(&a));
        assert!(!map(&a, &g).from_rule.enabled);
        press(&mut g, &a, &fixes, &[Field::PickFromRule]);
        assert!(picked(&map(&a, &g)).is_empty());
    }
}

#[test]
fn pm2b_a_7950x3d_marks_the_largest_cache() {
    for lang in Lang::ALL {
        let a = on(R7950X3D, Bitness::X64, lang);
        let fixes = FixSel::default();
        let mut f = pick_mode(&a, &Form::prefilled(&a));
        let m = map(&a, &f);
        let tagged: Vec<usize> = (0..m.blocks.len())
            .filter(|i| m.blocks[*i].tag.is_some())
            .collect();
        assert_eq!(tagged.len(), 1);
        assert_eq!(m.blocks[tagged[0]].tag, Some(tx(lang, Msg::MapLargest)));
        // The big-cache group's button picks exactly its 16 threads.
        let b = &m.blocks[tagged[0]];
        let only: i32 = b.only_value;
        press(
            &mut f,
            &a,
            &fixes,
            &[Field::PickBlock {
                group: u16::try_from(only / 4096).unwrap(),
                llc: u32::try_from(only % 4096).unwrap(),
            }],
        );
        let want: Vec<u32> = b
            .cores
            .iter()
            .flat_map(|c| &c.threads)
            .map(|t| t.label.parse().unwrap())
            .collect();
        assert_eq!(picked(&map(&a, &f)), want);
        assert_eq!(want.len(), 16);
        let llc = u32::try_from(only % 4096).unwrap();
        assert_eq!(
            b.only.name,
            tx(
                lang,
                Msg::MapOnlyBlockName {
                    name: BlockName::CacheGroup { level: 3, n: llc }
                }
            )
        );
        assert_eq!(b.only.label, tx(lang, Msg::MapOnlyBlock));
    }
}

#[test]
fn pm2c_a_hybrid_pc_tells_its_cores_apart_and_picks_the_performance_cores() {
    for lang in Lang::ALL {
        let a = on(I9, Bitness::X64, lang);
        let fixes = FixSel::default();
        let mut f = pick_mode(&a, &Form::prefilled(&a));
        let m = map(&a, &f);
        assert_eq!(m.blocks.len(), 1);
        assert_eq!(m.blocks[0].cores.len(), 24, "8 P-cores and 16 E-cores");
        assert!(m.legend.is_some() && m.only_p.is_some());
        let kinds: Vec<&str> = m.blocks[0].cores.iter().map(|c| c.kind.as_str()).collect();
        assert_eq!(kinds.iter().filter(|k| **k == "P").count(), 8, "{kinds:?}");
        assert_eq!(kinds.iter().filter(|k| **k == "E").count(), 16, "{kinds:?}");
        // The names say the kind in words (not by colour or label alone).
        let names: Vec<&str> = flat(&m).iter().map(|t| t.name.as_str()).collect();
        assert!(names.iter().any(|n| n.contains(&tx(
            lang,
            Msg::MapKindName {
                kind: KindWord::Performance
            }
        ))));
        assert!(names.iter().any(|n| n.contains(&tx(
            lang,
            Msg::MapKindName {
                kind: KindWord::Efficient
            }
        ))));
        // Only P-cores: both threads of the 8 P-cores.
        press(&mut f, &a, &fixes, &[Field::PickPerformance]);
        assert_eq!(picked(&map(&a, &f)), (0..16).collect::<Vec<u32>>());
        // One thread per core with nothing picked: every core's first thread (24 of 32).
        press(
            &mut f,
            &a,
            &fixes,
            &[Field::PickNone, Field::PickOnePerCore],
        );
        assert_eq!(picked(&map(&a, &f)).len(), 24);
        // On a PC with one kind of core the button is not there (PM2).
        assert!(
            map(
                &on(R5950X, Bitness::X64, lang),
                &pick_mode(
                    &on(R5950X, Bitness::X64, lang),
                    &Form::prefilled(&on(R5950X, Bitness::X64, lang))
                )
            )
            .only_p
            .is_none()
        );
    }
}

#[test]
fn pm2d_power_saving_cores_can_be_picked_and_the_readout_says_so() {
    for lang in Lang::ALL {
        let a = on(U155H, Bitness::X64, lang);
        let fixes = FixSel::default();
        let mut f = pick_mode(&a, &Form::prefilled(&a));
        let m = map(&a, &f);
        let low: Vec<&crate::vm::BlockRender> = m
            .blocks
            .iter()
            .filter(|b| b.tag.as_deref() == Some(tx(lang, Msg::MapLowPower).as_str()))
            .collect();
        assert_eq!(low.len(), 1, "one block of power-saving cores");
        assert!(low[0].cores.iter().all(|c| c.kind == "LP"));
        // Selectable, never locked.
        assert!(
            low[0]
                .cores
                .iter()
                .flat_map(|c| &c.threads)
                .all(|t| t.enabled && !t.locked)
        );
        let first = &low[0].cores[0].threads[0];
        let value = first.value;
        press(
            &mut f,
            &a,
            &fixes,
            &[Field::Thread {
                group: u16::try_from(value / 64).unwrap(),
                index: u8::try_from(value % 64).unwrap(),
            }],
        );
        assert_eq!(picked(&map(&a, &f)).len(), 1);
        // The readout counts it and notes it.
        let r = a.readout_local(&f, &fixes).unwrap();
        assert_eq!(
            r.note,
            Some(tx(lang, Msg::AdvReadPickLow { n: 1 })),
            "{r:?}"
        );
        // "Only this cache group" on the other block does not include them, and one thread
        // per core from nothing leaves them out.
        press(
            &mut f,
            &a,
            &fixes,
            &[Field::PickNone, Field::PickOnePerCore],
        );
        let n = picked(&map(&a, &f)).len();
        let cores_normal: usize = m
            .blocks
            .iter()
            .filter(|b| {
                b.tag.is_none() || b.tag.as_deref() != Some(tx(lang, Msg::MapLowPower).as_str())
            })
            .map(|b| b.cores.len())
            .sum();
        assert_eq!(n, cores_normal);
        let r = a.readout_local(&f, &fixes).unwrap();
        assert!(r.note.is_none(), "{r:?}");
    }
}

#[test]
fn pm2e_two_processor_groups_128_threads_and_a_32_bit_program() {
    for lang in Lang::ALL {
        // x64: 128 threads in two groups of 64; a pick has one group.
        let a = on(TR7980X, Bitness::X64, lang);
        let fixes = FixSel::default();
        let mut f = pick_mode(&a, &Form::prefilled(&a));
        let m = map(&a, &f);
        assert_eq!(flat(&m).len(), 128);
        let titles: Vec<&str> = m
            .blocks
            .iter()
            .filter_map(|b| b.group_title.as_deref())
            .collect();
        assert_eq!(
            titles,
            [
                tx(lang, Msg::MapGroup { n: 0 }).as_str(),
                tx(lang, Msg::MapGroup { n: 1 }).as_str()
            ]
        );
        assert!(flat(&m).iter().all(|t| t.enabled));
        // A click in group 1 picks there; group 0 is then locked with the reason.
        press(&mut f, &a, &fixes, &[Field::Thread { group: 1, index: 5 }]);
        let m = map(&a, &f);
        assert_eq!(picked(&m), [5]);
        let (g0, g1): (Vec<_>, Vec<_>) =
            flat(&m).into_iter().enumerate().partition(|(i, _)| *i < 64);
        assert!(g0.iter().all(|(_, t)| !t.enabled
            && t.locked
            && t.desc.ends_with(&tx(lang, Msg::MapLockGroup))));
        assert!(g1.iter().all(|(_, t)| t.enabled));
        assert!(m.notes.contains(&tx(lang, Msg::MapLockGroup)));
        let before = f.clone();
        press(&mut f, &a, &fixes, &[Field::Thread { group: 0, index: 3 }]);
        assert_eq!(f, before, "another group's processor is locked");
        // The quick picks work on the pick's group.
        press(&mut f, &a, &fixes, &[Field::PickAll]);
        assert_eq!(picked(&map(&a, &f)).len(), 64);
        assert_eq!(plan_pick(&a, &f).map(|p| p.group), Some(1));
        // "All" on a PC with several groups is not "every processor": it is allowed.
        assert!(f.input(&a, &fixes).problem.is_none());
        // Clearing unlocks.
        press(&mut f, &a, &fixes, &[Field::PickNone]);
        assert!(flat(&map(&a, &f)).iter().all(|t| t.enabled));
        // With nothing picked the quick picks work on the first group.
        press(&mut f, &a, &fixes, &[Field::PickAll]);
        assert_eq!(plan_pick(&a, &f).map(|p| p.group), Some(0));

        // An x86 program: the processors from 32 on are locked with the reason, in both groups.
        let a = on(TR7980X, Bitness::X86, lang);
        let mut f = pick_mode(&a, &Form::prefilled(&a));
        let m = map(&a, &f);
        for t in flat(&m) {
            let idx: u32 = t.label.parse().unwrap();
            assert_eq!(t.locked, idx >= 32, "{}", t.name);
            assert_eq!(t.enabled, idx < 32);
            if idx >= 32 {
                assert!(t.desc.ends_with(&tx(lang, Msg::AdvReadCap)), "{}", t.desc);
            }
        }
        assert!(m.notes.contains(&tx(lang, Msg::AdvReadCap)));
        let before = f.clone();
        press(
            &mut f,
            &a,
            &fixes,
            &[Field::Thread {
                group: 0,
                index: 40,
            }],
        );
        assert_eq!(f, before);
        press(&mut f, &a, &fixes, &[Field::PickAll]);
        assert_eq!(picked(&map(&a, &f)).len(), 32, "all but the locked ones");
        assert_eq!(
            plan_pick(&a, &f).unwrap().processors,
            (0..32).collect::<Vec<u8>>()
        );
        assert!(map(&a, &f).only_p.is_none(), "no performance cores to pick");
    }
}

#[test]
fn pm3_a_live_pick_fills_the_form_and_a_stale_one_shows_nothing_picked() {
    for lang in Lang::ALL {
        let fixes = FixSel::default();
        let mut a = on(R5950X, Bitness::X64, lang);
        a.view.as_mut().unwrap().live = Some(live_pick(spec(R5950X, 0, &[2, 3, 4, 5, 6, 7])));
        a.view.as_mut().unwrap().rule_txn = Some(txn(5));
        let mut f = Form::prefilled(&a);
        // Pick mode, the live processors on the map, nothing to plan.
        let r = a.render(&f, &fixes);
        assert!(r.pick_mode);
        assert_eq!(picked(&r.map.unwrap()), [2, 3, 4, 5, 6, 7]);
        let i = f.input(&a, &fixes);
        assert_eq!((i.manual, i.clearing), (None, None));
        let r = a.readout_local(&f, &fixes).unwrap();
        assert!(
            r.line.contains(if lang == Lang::En {
                "6 of 32"
            } else {
                "6 von 32"
            }),
            "{r:?}"
        );
        // A click changes it and replaces the live pick (with the note).
        press(&mut f, &a, &fixes, &[Field::Thread { group: 0, index: 8 }]);
        assert_eq!(plan_pick(&a, &f).unwrap().processors.len(), 7);
        assert_eq!(
            a.render(&f, &fixes).replaces,
            Some(tx(lang, Msg::AdvReplaces { n: 5 }))
        );
        // A soft live pick: the form's mode follows it.
        let mut soft = spec(R5950X, 0, &[0, 1]);
        soft.mode = Some(ModeSpec::Soft);
        let mut b = a.clone();
        b.view.as_mut().unwrap().live = Some(live_pick(soft));
        let g = Form::prefilled(&b);
        assert!(b.render(&g, &fixes).mode.choices[1].checked);

        // A pick of another layout (the 7950X3D's): stale, shown as such, nothing picked.
        let mut s = a.clone();
        s.view.as_mut().unwrap().live = Some(live_pick(spec(R7950X3D, 0, &[2, 3, 4])));
        s.view.as_mut().unwrap().live_pick_stale = true;
        let mut f = Form::prefilled(&s);
        let r = s.render(&f, &fixes);
        assert!(r.pick_mode);
        assert!(picked(&r.map.unwrap()).is_empty());
        let r = s.readout_local(&f, &fixes).unwrap();
        assert_eq!(r.line, tx(lang, Msg::AdvReadPickStale));
        // Nothing to plan, nothing cleared, the stale pick stays what is live.
        let i = f.input(&s, &fixes);
        assert_eq!((i.manual, i.clearing), (None, None));
        // Before the processors have come the core's own flag says it.
        let mut early = s.clone();
        early.topology = None;
        let f2 = Form::prefilled(&early);
        assert_eq!(
            early.readout_local(&f2, &fixes).unwrap().line,
            tx(lang, Msg::AdvReadPickStale)
        );
        // The first click picks again on this layout.
        press(&mut f, &s, &fixes, &[Field::Thread { group: 0, index: 4 }]);
        let p = plan_pick(&s, &f).unwrap();
        assert_eq!((p.processors, p.layout.0), (vec![4], layout_of(R5950X)));
        // "None" on a stale pick takes it out of the form: that means undoing the change.
        let mut f = Form::prefilled(&s);
        press(&mut f, &s, &fixes, &[Field::PickNone]);
        let i = f.input(&s, &fixes);
        assert_eq!((i.manual.is_none(), i.clearing), (true, Some(txn(5))));
    }
}

#[test]
fn pm4_the_locks_hold_for_a_pick_as_for_a_rule() {
    for lang in Lang::ALL {
        let a = on(R5950X, Bitness::X64, lang);
        let mut f = pick_mode(&a, &Form::prefilled(&a));
        press(
            &mut f,
            &a,
            &FixSel::default(),
            &[Field::PickBlock { group: 0, llc: 0 }],
        );
        // A chosen fix with a CPU rule: the map and the quick picks are disabled with the
        // reason, the pick is not part of the plan and comes back when the fix goes.
        let fix = FixSel {
            cpu: Some("limit".to_owned()),
            layer: None,
        };
        let r = a.render(&f, &fix);
        let m = r.map.unwrap();
        assert!(flat(&m).iter().all(|t| !t.enabled));
        assert!(!m.all.enabled && !m.none.enabled && !m.one_per_core.enabled);
        assert!(m.blocks.iter().all(|b| !b.only.enabled));
        assert!(r.launch_note.is_some());
        assert!(r.cpu_mode.choices.iter().all(|c| !c.enabled));
        assert_eq!(
            f.locks(&a, &fix).launch,
            Some(LockWhy::CpuFix("limit".to_owned()))
        );
        assert_eq!(f.input(&a, &fix).manual, None);
        assert_eq!(
            a.readout_local(&f, &fix).unwrap().line,
            tx(lang, Msg::AdvReadLocked)
        );
        let before = f.clone();
        f.edit(
            &a,
            &fix,
            Field::Thread {
                group: 0,
                index: 20,
            },
        );
        f.edit(&a, &fix, Field::PickNone);
        f.edit(&a, &fix, Field::CpuMode(0));
        assert_eq!(f, before);
        assert!(
            plan_pick(&a, &f).is_some(),
            "it comes back with the fix gone"
        );

        // The launcher case (Steam starts a program other than the main one): a soft pick is
        // locked with the reason, as a soft rule is.
        let mut v = a.clone();
        v.view.as_mut().unwrap().start = AdvancedStart::Topo(rel("FFLauncher.exe"));
        let mut g = pick_mode(&v, &Form::prefilled(&v));
        press(
            &mut g,
            &v,
            &FixSel::default(),
            &[Field::PickBlock { group: 0, llc: 0 }],
        );
        let r = v.render(&g, &FixSel::default());
        assert!(!r.mode.choices[1].enabled && r.mode.note.is_some());
        press(&mut g, &v, &FixSel::default(), &[Field::Mode(1)]);
        assert_eq!(plan_pick(&v, &g).unwrap().mode, None, "still hard");
        // The anti-cheat rule locks the watcher, not the pick.
        let mut ac = a.clone();
        ac.view.as_mut().unwrap().anti_cheat = true;
        let mut g = pick_mode(&ac, &Form::prefilled(&ac));
        press(
            &mut g,
            &ac,
            &FixSel::default(),
            &[Field::PickBlock { group: 0, llc: 0 }],
        );
        assert!(plan_pick(&ac, &g).is_some());
        assert_eq!(
            g.locks(&ac, &FixSel::default()).watch,
            Some(LockWhy::AntiCheat)
        );
    }
}

#[test]
fn pm5_what_rerun_refuses_before_any_plan_is_said_inline() {
    for lang in Lang::ALL {
        let fixes = FixSel::default();
        let a = on(I9, Bitness::X64, lang);
        let mut f = pick_mode(&a, &Form::prefilled(&a));
        // Nothing picked: nothing to plan, no problem, the readout says nothing is limited.
        assert_eq!(f.input(&a, &fixes).problem, None);
        assert_eq!(
            a.readout_local(&f, &fixes).unwrap().line,
            tx(lang, Msg::AdvReadPickNone)
        );
        // Every processor: a problem, no manual.
        press(&mut f, &a, &fixes, &[Field::PickAll]);
        let i = f.input(&a, &fixes);
        assert_eq!((i.manual, i.problem), (None, Some(Problem::PickAll)));
        assert!(a.render(&f, &fixes).problem.is_some());
        // The problem goes with one processor.
        press(&mut f, &a, &fixes, &[Field::Thread { group: 0, index: 0 }]);
        assert!(f.input(&a, &fixes).problem.is_none());
        // The topology cannot be read: no map, the reason as the readout.
        let mut bad = a.clone();
        bad.topology = Some(Err("no topology \u{1b}[31m".to_owned()));
        let g = Form::prefilled(&bad);
        assert!(bad.render(&g, &fixes).map.is_none());
        assert!(!bad.render(&g, &fixes).cpu_mode.choices[1].enabled);
        let mut g = g;
        g.edit(&bad, &fixes, Field::CpuMode(1));
        assert!(!g.clone().cpu().is_some() && !bad.render(&g, &fixes).pick_mode);
    }
}

#[test]
fn pm6_names_the_arrow_keys_and_the_readout() {
    for lang in Lang::ALL {
        let en = lang == Lang::En;
        let fixes = FixSel::default();
        let a = on(R5950X, Bitness::X64, lang);
        let mut f = pick_mode(&a, &Form::prefilled(&a));
        let m = map(&a, &f);
        // "Core 3, thread 2 (logical processor 7), not selected": the 5950X's core 3 holds
        // logical processors 6 and 7.
        let t7 = flat(&m).into_iter().find(|t| t.label == "7").unwrap();
        assert_eq!(
            t7.name,
            if en {
                "Core 3, thread 2 (logical processor 7), not selected"
            } else {
                "Kern 3, Thread 2 (logischer Prozessor 7), nicht gewählt"
            }
        );
        press(&mut f, &a, &fixes, &[Field::Thread { group: 0, index: 7 }]);
        let m = map(&a, &f);
        let t7 = flat(&m).into_iter().find(|t| t.label == "7").unwrap();
        assert!(
            t7.name.ends_with(if en { "selected" } else { "gewählt" })
                && !t7.name.contains("not ")
                && !t7.name.contains("nicht")
        );
        assert_eq!(t7.value, 7);
        // Every processor has a name and a unique position in reading order.
        let all = flat(&m);
        let mut names: Vec<&str> = all.iter().map(|t| t.name.as_str()).collect();
        names.sort_unstable();
        names.dedup();
        assert_eq!(names.len(), 32);
        assert!(
            all.iter()
                .enumerate()
                .all(|(i, t)| usize::try_from(t.pos) == Ok(i))
        );
        // Tab enters at the first processor; Home and End; left and right walk the reading
        // order; up and down walk the rows of cores (8 cores per row, one row per cache group).
        assert_eq!((m.tab_stop, m.first, m.last), (0, 0, 31));
        assert_eq!(all[0].nav, [-1, 1, -1, 16]);
        assert_eq!(all[1].nav, [0, 2, -1, 17]);
        assert_eq!(all[16].nav, [15, 17, 0, -1]);
        assert_eq!(all[31].nav, [30, -1, 15, -1]);
        // A 128-thread PC: the same model, every processor reachable by the right arrow.
        let a = on(TR7980X, Bitness::X64, lang);
        let f = pick_mode(&a, &Form::prefilled(&a));
        let m = map(&a, &f);
        let all = flat(&m);
        let mut at = m.first;
        let mut seen = 1;
        while let Some(next) = usize::try_from(at)
            .ok()
            .map(|p| all[p].nav[1])
            .filter(|n| *n >= 0)
        {
            at = next;
            seen += 1;
        }
        assert_eq!((seen, at), (128, m.last));
        // A cache group is a row of up to 8 cores: the first core of the second group has the
        // first core of the first one above it.
        let row2 = &m.blocks[1].cores[0].threads[0];
        let above = &m.blocks[0].cores[0].threads[0];
        assert_eq!(row2.nav[2], above.pos);
        assert_eq!(above.nav[3], row2.pos);
        // What the window sends back for a processor and a cache group is what the form reads.
        for b in &m.blocks {
            let v = b.only_value;
            assert!(matches!(
                Field::from_ui(17, v),
                Some(Field::PickBlock { .. })
            ));
            for t in b.cores.iter().flat_map(|c| &c.threads) {
                let idx: u8 = t.label.parse().unwrap();
                let group = u16::try_from(t.value / 64).unwrap();
                assert_eq!(
                    Field::from_ui(14, t.value),
                    Some(Field::Thread { group, index: idx })
                );
            }
        }
        // Locked ones are skipped by the arrows (an x86 program on it).
        let a = on(TR7980X, Bitness::X86, lang);
        let f = pick_mode(&a, &Form::prefilled(&a));
        let m = map(&a, &f);
        let all = flat(&m);
        let last_free = all.iter().rfind(|t| t.enabled).unwrap();
        assert_eq!(m.last, last_free.pos);
        assert_eq!(last_free.nav[1], -1);
        // Nothing can be used (a fix locks it): no stop at all.
        let fix = FixSel {
            cpu: Some("limit".to_owned()),
            layer: None,
        };
        let m = a.render(&f, &fix).map.unwrap();
        assert_eq!((m.tab_stop, m.first, m.last), (-1, -1, -1));

        // The readout of a pick, in words, by the core's selection.
        let a = on(R5950X, Bitness::X64, lang);
        let mut f = pick_mode(&a, &Form::prefilled(&a));
        press(&mut f, &a, &fixes, &[Field::PickBlock { group: 0, llc: 0 }]);
        let r = a.readout_local(&f, &fixes).unwrap();
        assert_eq!(
            r.line,
            readout(
                &rerun_core::flow::pick_view(
                    &Ok(topo(R5950X)),
                    &plan_pick(&a, &f).unwrap(),
                    Bitness::X64
                ),
                lang,
                None
            )
            .line
        );
        assert!(
            r.line.contains("16") && r.line.contains("32") && r.line.contains("0\u{2013}7"),
            "{}",
            r.line
        );
        // The plan only reads it: no job is needed for a click (the readout is the form's own).
        assert!(a.readout_local(&f, &fixes).is_some());
        assert_eq!(f.clone().cpu(), None);
    }
}

// ---------- CN-2: the names of the blocks (ADR 0010 amendment P5-CPUNAMES) ----------

fn mb(name: BlockName, size: u64) -> Msg {
    Msg::MapBlock { name, size }
}

/// The map of `a` as the form shows it with the pick mode chosen.
fn map_of(a: &AdvancedVm) -> MapRender {
    let f = pick_mode(a, &Form::prefilled(a));
    map(a, &f)
}

#[test]
fn pm7a_a_5950x_shows_two_ccx_and_no_ccd() {
    for lang in Lang::ALL {
        let a = named(R5950X, R5950X_FACTS, Bitness::X64, lang);
        let m = map_of(&a);
        let sizes = 32 << 20;
        for (i, b) in m.blocks.iter().enumerate() {
            let name = BlockName::Ccx(u32::try_from(i).unwrap());
            assert_eq!(b.title, tx(lang, mb(name, sizes)));
            assert_eq!(b.title, format!("CCX {i} \u{b7} L3 32 MB"));
            // Windows' dies are the L3s: no CCD level (user decision Q1 a).
            assert!(b.die_title.is_none() && b.tag.is_none());
            assert_eq!(b.label, tx(lang, Msg::MapBlockSpoken { name, size: sizes }));
            assert_eq!(b.only.name, tx(lang, Msg::MapOnlyBlockName { name }));
            assert_eq!(b.only.label, tx(lang, Msg::MapOnlyBlock));
            // A cell per core, eight to a row; no frame.
            assert_eq!(b.items.len(), 8);
            assert!(b.items.iter().enumerate().all(|(c, it)| {
                (it.row, it.col, it.span, it.cores) == (0, c, 1, 1)
                    && it.title.is_empty()
                    && it.label.is_empty()
            }));
            // The block is named in the description of its threads (and the group's label).
            assert!(
                b.cores
                    .iter()
                    .flat_map(|c| &c.threads)
                    .all(|t| t.desc == b.label)
            );
        }
        assert_eq!(
            m.names_note,
            Some(tx(lang, Msg::MapNamesAmd { ccd: false }))
        );
        // "CCX n" in the readout of a pick, too.
        let fixes = FixSel::default();
        let mut f = pick_mode(&a, &Form::prefilled(&a));
        press(&mut f, &a, &fixes, &[Field::PickBlock { group: 0, llc: 1 }]);
        let r = a.readout_local(&f, &fixes).unwrap();
        assert!(r.line.contains("CCX 1 (L3, 32 MB)"), "{}", r.line);
        assert!(!r.line.to_lowercase().contains("cache group"), "{}", r.line);
    }
}

#[test]
fn pm7b_an_intel_pc_shows_the_shared_l3_with_its_e_core_modules_in_frames() {
    for lang in Lang::ALL {
        let a = named(I9, I9_FACTS, Bitness::X64, lang);
        let m = map_of(&a);
        assert_eq!(m.blocks.len(), 1);
        let b = &m.blocks[0];
        let l3 = topo(I9).llcs[0].size;
        assert_eq!(b.title, tx(lang, mb(BlockName::SharedL3, l3)));
        assert!(m.names_note.is_none(), "no note on Intel");
        assert!(b.die_title.is_none());
        // 8 P-cores as single cells, then 4 modules of 4 E-cores: 2 frames to a row.
        assert_eq!(b.cores.len(), 24);
        assert_eq!(b.items.len(), 12);
        assert!(
            b.items[..8]
                .iter()
                .enumerate()
                .all(|(c, it)| (it.row, it.col, it.span) == (0, c, 1))
        );
        let frames: Vec<(usize, usize, usize, usize)> = b.items[8..]
            .iter()
            .map(|it| (it.row, it.col, it.span, it.cores))
            .collect();
        assert_eq!(
            frames,
            [(1, 0, 4, 4), (1, 4, 4, 4), (2, 0, 4, 4), (2, 4, 4, 4)]
        );
        for (n, it) in b.items[8..].iter().enumerate() {
            let n = u32::try_from(n).unwrap();
            assert_eq!(it.title, tx(lang, Msg::MapModule { n, l2: 4 << 20 }));
            assert_eq!(it.label, tx(lang, Msg::MapModuleSpoken { n, l2: 4 << 20 }));
        }
        assert_eq!(b.items[8].title, {
            if lang == Lang::En {
                "E-core module 0 \u{b7} L2 4 MB"
            } else {
                "E-Kern-Modul 0 \u{b7} L2 4 MB"
            }
        });
        // A thread of a module says its block and its module; one of a P-core only the block.
        let e = &b.cores[8].threads[0];
        assert_eq!(e.desc, format!("{}, {}", b.label, b.items[8].label));
        assert_eq!(b.cores[0].threads[0].desc, b.label);
        // The arrow keys follow the frames: down from the first E-core of the first row of
        // frames leads to the first of the next, up to the P-core above it; the second frame's
        // first core is above the fourth frame's.
        let pos = |ci: usize| b.cores[ci].threads[0].pos;
        let nav = |ci: usize| b.cores[ci].threads[0].nav;
        assert_eq!(nav(8)[3], pos(16), "down: the module row below");
        assert_eq!(nav(12)[3], pos(20));
        assert_eq!(nav(16)[2], pos(8), "up: the module row above");
        assert_eq!(
            nav(8)[2],
            pos(0),
            "up from the first frame: the P-core above"
        );
        assert_eq!(nav(12)[2], pos(4));
        // Left and right still walk the reading order.
        assert_eq!(nav(11)[1], pos(12));
        assert_eq!(nav(12)[0], pos(11));
        // The pick still works on the cores in frames: only P-cores, one thread per core.
        let fixes = FixSel::default();
        let mut f = pick_mode(&a, &Form::prefilled(&a));
        press(&mut f, &a, &fixes, &[Field::PickPerformance]);
        assert_eq!(picked(&map(&a, &f)), (0..16).collect::<Vec<u32>>());
        let r = a.readout_local(&f, &fixes).unwrap();
        assert!(
            r.line.contains(if lang == Lang::En {
                "the shared L3 (36 MB)"
            } else {
                "der gemeinsame L3 (36 MB)"
            }),
            "{}",
            r.line
        );
    }
}

#[test]
fn pm7c_a_155h_has_power_saving_cores_without_l3() {
    for lang in Lang::ALL {
        let a = named(U155H, U155H_FACTS, Bitness::X64, lang);
        let m = map_of(&a);
        assert_eq!(m.blocks.len(), 2);
        let t = topo(U155H);
        let (l3, l2) = (t.llcs[0].size, t.llcs[1].size);
        assert_eq!(m.blocks[0].title, tx(lang, mb(BlockName::SharedL3, l3)));
        let low = &m.blocks[1];
        let name = BlockName::PowerSaving { level: 2 };
        assert_eq!(low.title, tx(lang, mb(name, l2)));
        assert_eq!(
            low.title,
            if lang == Lang::En {
                "Power-saving cores \u{b7} L2 2 MB, no L3"
            } else {
                "Stromsparkerne \u{b7} L2 2 MB, ohne L3"
            }
        );
        // The name says it: no second tag. Their cores are still LP.
        assert!(low.tag.is_none());
        assert!(low.cores.iter().all(|c| c.kind == "LP"));
        assert_eq!(low.only.name, tx(lang, Msg::MapOnlyBlockName { name }));
        // Modules in the first block; the power-saving cores have none.
        assert_eq!(
            m.blocks[0]
                .items
                .iter()
                .filter(|i| !i.title.is_empty())
                .count(),
            2
        );
        assert!(low.items.iter().all(|i| i.title.is_empty()));
        // Picking them says it in the readout, with the name.
        let fixes = FixSel::default();
        let mut f = pick_mode(&a, &Form::prefilled(&a));
        press(&mut f, &a, &fixes, &[Field::PickBlock { group: 0, llc: 1 }]);
        let r = a.readout_local(&f, &fixes).unwrap();
        assert!(
            r.line.contains(if lang == Lang::En {
                "the power-saving cores (L2, 2 MB, no L3)"
            } else {
                "die Stromsparkerne (L2, 2 MB, ohne L3)"
            }),
            "{}",
            r.line
        );
    }
}

/// A Zen 2 PC with two CCDs of two CCXs (4 cores with 2 threads each): Windows' dies hold two L3s
/// each, so the map shows the CCD level.
fn zen2_two_ccd() -> (String, rerun_core::sys::CpuFacts) {
    use rerun_core::sys::{CacheUnit, CpuFacts, CpuVendor, Virt};
    let mut cpus = Vec::new();
    let mut dies: Vec<Vec<(u16, u8)>> = vec![Vec::new(); 2];
    let mut l2 = Vec::new();
    let (mut index, mut core) = (0u8, 0u32);
    for llc in 0..4u32 {
        for _ in 0..4 {
            let mut lps = Vec::new();
            for _ in 0..2 {
                cpus.push(serde_json::json!({
                    "cpu_set_id": 0x100 + u32::from(index),
                    "group": 0,
                    "index": index,
                    "core": core,
                    "llc": llc,
                    "efficiency_class": 0,
                }));
                dies[usize::try_from(llc / 2).unwrap()].push((0, index));
                lps.push((0u16, index));
                index += 1;
            }
            l2.push(CacheUnit {
                lps,
                size: 512 << 10,
            });
            core += 1;
        }
    }
    let all: Vec<(u16, u8)> = dies.iter().flatten().copied().collect();
    let json = serde_json::json!({
        "cpus": cpus,
        "llcs": (0..4).map(|_| serde_json::json!({"level": 3, "size": 16u64 << 20})).collect::<Vec<_>>(),
    });
    let facts = CpuFacts {
        vendor: CpuVendor::Amd,
        family: Some(0x17),
        virt: Virt::BareMetal,
        dies: Some(dies),
        packages: vec![all],
        l2,
    };
    (json.to_string(), facts)
}

#[test]
fn pm7d_a_ccd_heading_goes_above_its_ccx_where_the_structure_has_it() {
    for lang in Lang::ALL {
        let (json, facts) = zen2_two_ccd();
        let a = AdvancedVm {
            facts: Some(facts),
            ..on(&json, Bitness::X64, lang)
        };
        let m = map_of(&a);
        assert_eq!(m.blocks.len(), 4);
        // The heading stands on the first block of each die only.
        let heads: Vec<Option<&str>> = m.blocks.iter().map(|b| b.die_title.as_deref()).collect();
        let die = |n| tx(lang, Msg::MapDie { n });
        assert_eq!(
            heads,
            [Some(die(0).as_str()), None, Some(die(1).as_str()), None]
        );
        for (i, b) in m.blocks.iter().enumerate() {
            let name = BlockName::Ccx(u32::try_from(i).unwrap());
            assert_eq!(b.title, tx(lang, mb(name, 16 << 20)));
            // The screen reader hears the CCD with the block.
            let want = format!(
                "{}, {}",
                die(u32::try_from(i / 2).unwrap()),
                tx(
                    lang,
                    Msg::MapBlockSpoken {
                        name,
                        size: 16 << 20
                    }
                )
            );
            assert_eq!(b.label, want);
            assert!(
                b.cores
                    .iter()
                    .flat_map(|c| &c.threads)
                    .all(|t| t.desc == want)
            );
        }
        assert_eq!(m.names_note, Some(tx(lang, Msg::MapNamesAmd { ccd: true })));
        // The readout of a block names its CCD.
        let fixes = FixSel::default();
        let mut f = pick_mode(&a, &Form::prefilled(&a));
        press(&mut f, &a, &fixes, &[Field::PickBlock { group: 0, llc: 2 }]);
        let r = a.readout_local(&f, &fixes).unwrap();
        assert!(r.line.contains("CCX 2 in CCD 1 (L3, 16 MB)"), "{}", r.line);
    }
}

#[test]
fn pm7e_a_guest_or_unreadable_facts_give_neutral_names_and_say_why() {
    use rerun_core::sys::Virt;
    for lang in Lang::ALL {
        // A virtual machine: neutral names and the note.
        let (mut f, _) = rerun_core::sys::fake::facts_json(R5950X_FACTS).unwrap();
        f.virt = Virt::Guest;
        let a = AdvancedVm {
            facts: Some(f),
            ..on(R5950X, Bitness::X64, lang)
        };
        let m = map_of(&a);
        let n = BlockName::CacheGroup { level: 3, n: 0 };
        assert_eq!(m.blocks[0].title, tx(lang, mb(n, 32 << 20)));
        assert_eq!(
            m.blocks[0].title,
            if lang == Lang::En {
                "L3 group 0 \u{b7} 32 MB"
            } else {
                "L3-Gruppe 0 \u{b7} 32 MB"
            }
        );
        assert_eq!(m.names_note, Some(tx(lang, Msg::MapNamesVirtual)));
        // Facts that could not be read: the same names, no note (nothing is claimed).
        let a = on(R5950X, Bitness::X64, lang);
        let m = map_of(&a);
        assert_eq!(m.blocks[0].title, tx(lang, mb(n, 32 << 20)));
        assert!(m.names_note.is_none());
        // Neutral is no loss: the quick pick of a block and the pick itself work as before.
        let fixes = FixSel::default();
        let mut f = pick_mode(&a, &Form::prefilled(&a));
        press(&mut f, &a, &fixes, &[Field::PickBlock { group: 0, llc: 0 }]);
        assert_eq!(picked(&map(&a, &f)).len(), 16);
        assert!(
            a.readout_local(&f, &fixes)
                .unwrap()
                .line
                .contains(if lang == Lang::En {
                    "L3 group 0 (32 MB)"
                } else {
                    "L3-Gruppe 0 (32 MB)"
                })
        );
    }
}

#[test]
fn pm7f_the_names_change_nothing_but_the_words() {
    // The same PC with and without the facts: the same processors, positions and locks, and the
    // same pick (names are display only, ADR 0010 amendment P5-CPUNAMES). The arrow keys differ
    // only where the facts frame E-core modules (rows of frames, not of single cores).
    let key = |t: &&ThreadRender| {
        (
            t.pos,
            t.label.clone(),
            t.name.clone(),
            t.enabled,
            t.locked,
            t.value,
        )
    };
    for lang in Lang::ALL {
        for (json, facts) in [(R5950X, R5950X_FACTS), (I9, I9_FACTS), (U155H, U155H_FACTS)] {
            let neutral = on(json, Bitness::X64, lang);
            let named = named(json, facts, Bitness::X64, lang);
            let (a, b) = (map_of(&neutral), map_of(&named));
            let ka: Vec<_> = flat(&a).iter().map(key).collect();
            let kb: Vec<_> = flat(&b).iter().map(key).collect();
            assert_eq!(ka, kb);
            let framed = b
                .blocks
                .iter()
                .any(|x| x.items.iter().any(|i| !i.title.is_empty()));
            if !framed {
                let na: Vec<_> = flat(&a).iter().map(|t| t.nav).collect();
                let nb: Vec<_> = flat(&b).iter().map(|t| t.nav).collect();
                assert_eq!(na, nb);
            }
            assert_eq!(
                (a.tab_stop, a.first, a.last, a.blocks.len()),
                (b.tab_stop, b.first, b.last, b.blocks.len())
            );
            // The same quick pick picks the same processors.
            let fixes = FixSel::default();
            let (mut fa, mut fb) = (
                pick_mode(&neutral, &Form::prefilled(&neutral)),
                pick_mode(&named, &Form::prefilled(&named)),
            );
            press(&mut fa, &neutral, &fixes, &[Field::PickOnePerCore]);
            press(&mut fb, &named, &fixes, &[Field::PickOnePerCore]);
            assert_eq!(plan_pick(&neutral, &fa), plan_pick(&named, &fb));
        }
    }
}
