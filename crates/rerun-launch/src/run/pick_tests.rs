//! [F] P5-CPUMAP (K-1): a hand pick in the profile against `FakeOs` (ADR 0033, ADR 0022
//! amendment P5-CPUMAP): applied like a rule on the layout it was made on, `layout_changed` and
//! Steam's command unchanged on any other, the defensive refusals as `selection_empty`.

use rerun_proto::cpu::pick::{CpuPick, Layout, PickError, layout};
use rerun_proto::cpu::rule::{Bitness, CpuLimit, Mode};
use rerun_proto::cpu::{CpuTopology, Llc, LogicalCpu};
use rerun_proto::launch::{self as result, AppliedCpu, Check, Outcome, SkipReason};
use rerun_proto::profile::{LaunchArg, LaunchProfile, Method, Priority};

use super::tests::{GAME, ID, fake, id, line_with, profile, tail, zen3};
use super::*;
use crate::cmdline;
use crate::fake::{Call, FakeOs};
use crate::os::{GroupAffinity, OsError, Spawn};

/// CPU 2 to 15 of group 0: CCD 0 without core 0 (the ADR 0033 example).
const CCD0_NOT_CORE0: u64 = 0xFFFC;

fn pick_on(t: &CpuTopology, group: u16, mask: u64, mode: Mode) -> CpuLimit {
    CpuLimit::Pick(CpuPick {
        group,
        mask,
        mode,
        layout: layout(t).unwrap(),
    })
}

/// `GAME`'s profile with a pick made on the zen3 topology of [`fake`].
fn pick_profile(mask: u64, mode: Mode, priority: Option<Priority>) -> LaunchProfile {
    LaunchProfile {
        cpu: Some(pick_on(&zen3(), 0, mask, mode)),
        ..profile(None, priority)
    }
}

/// The zen3 machine with SMT off in the firmware: indices 0..16 exist, on both L3s.
fn zen3_smt_off() -> CpuTopology {
    let cpus = (0u8..16)
        .map(|i| LogicalCpu {
            cpu_set_id: 0x100 + u32::from(i),
            group: 0,
            index: i,
            core: u32::from(i),
            llc: u32::from(i / 8),
            efficiency_class: 0,
        })
        .collect();
    let l3 = Llc {
        level: 3,
        size: 32 << 20,
    };
    CpuTopology {
        cpus,
        llcs: vec![l3, l3],
    }
}

/// Two groups of 64 (Threadripper 7980X shape): 8 L3 x 8 cores x 2 threads.
fn two_groups() -> CpuTopology {
    let cpus = (0u32..128)
        .map(|n| LogicalCpu {
            cpu_set_id: 0x100 + n,
            group: u16::try_from(n / 64).unwrap(),
            index: u8::try_from(n % 64).unwrap(),
            core: n / 2,
            llc: n / 16,
            efficiency_class: 0,
        })
        .collect();
    let l3 = Llc {
        level: 3,
        size: 32 << 20,
    };
    CpuTopology {
        cpus,
        llcs: vec![l3; 8],
    }
}

fn spawn_call(app: &str, line: &str, spawn: Spawn) -> Call {
    Call::Spawn {
        app: app.to_owned(),
        line: line.to_owned(),
        spawn,
    }
}

fn unchanged_spawn() -> Call {
    spawn_call(GAME, &tail(), Spawn::UNCHANGED)
}

fn rule_of(r: &Report) -> Rule {
    match r {
        Report::Ran { rule, .. } => rule.clone(),
        Report::Usage(u) => panic!("usage: {u:?}"),
    }
}

/// The one result file, decoded.
fn written_one(os: &FakeOs) -> result::LaunchResult {
    let w = os.written.borrow();
    assert_eq!(w.len(), 1, "{} result files", w.len());
    let r = result::decode(&w[0]).unwrap();
    assert_eq!(r.profile, id());
    r
}

#[test]
fn a_hard_pick_follows_the_b2_order_of_a_rule() {
    let os = fake(&pick_profile(
        CCD0_NOT_CORE0,
        Mode::Hard,
        Some(Priority::High),
    ));
    let r = run(&os);
    assert_eq!(
        rule_of(&r),
        Rule::Applied {
            cpu: Some(Applied {
                mode: Mode::Hard,
                threads: 14,
                of: 32,
            }),
            priority: Some(Priority::High),
        }
    );
    assert_eq!(r.exit_code(), 42);
    let ga = GroupAffinity {
        group: 0,
        mask: CCD0_NOT_CORE0,
    };
    let spawn = Spawn {
        in_job: true,
        suspended: true,
        priority: Some(Priority::High),
    };
    assert_eq!(
        os.calls(),
        [
            Call::ReadProfile(id()),
            Call::Topology,
            spawn_call(GAME, &tail(), spawn),
            Call::LimitJob(1, ga),
            Call::ReadBack(1),
            Call::Resume(1),
            Call::WaitFor(1, CHECK_DELAY_MS),
            Call::JobAffinity(1),
            Call::ProcessAffinity(1),
            Call::PriorityClass(1),
            Call::WriteResult(id()),
            Call::Wait(1),
        ]
    );
    let res = written_one(&os);
    assert_eq!(res.method, Some(Method::Direct));
    assert_eq!(
        res.outcome,
        Outcome::Applied {
            cpu: Some(AppliedCpu {
                mode: Mode::Hard,
                threads: 14,
                of: 32,
            }),
            priority: Some(Priority::High),
            check: Check::Ok,
        }
    );
}

#[test]
fn a_soft_pick_sets_its_cpu_sets_in_index_order() {
    // Scattered: CPU 1, 4 and 31 (the CPU Set IDs follow the index, not the bit order of input).
    let mask = 1 << 31 | 1 << 4 | 1 << 1;
    let os = fake(&pick_profile(mask, Mode::Soft, None));
    let r = run(&os);
    assert_eq!(
        rule_of(&r),
        Rule::Applied {
            cpu: Some(Applied {
                mode: Mode::Soft,
                threads: 3,
                of: 32,
            }),
            priority: None,
        }
    );
    let spawn = Spawn {
        in_job: false,
        suspended: true,
        priority: None,
    };
    assert_eq!(
        os.calls(),
        [
            Call::ReadProfile(id()),
            Call::Topology,
            spawn_call(GAME, &tail(), spawn),
            Call::CpuSets(1, vec![0x101, 0x104, 0x11F]),
            Call::Resume(1),
            Call::WaitFor(1, CHECK_DELAY_MS),
            Call::ReadCpuSets(1),
            Call::WriteResult(id()),
            Call::Wait(1),
        ]
    );
}

#[test]
fn a_pick_in_group_1_limits_the_job_to_group_1() {
    let t = two_groups();
    let p = LaunchProfile {
        cpu: Some(pick_on(&t, 1, 0xFF00, Mode::Hard)),
        ..profile(None, None)
    };
    let mut os = fake(&p);
    os.topology = Ok(t);
    let r = run(&os);
    assert_eq!(
        rule_of(&r),
        Rule::Applied {
            cpu: Some(Applied {
                mode: Mode::Hard,
                threads: 8,
                of: 128,
            }),
            priority: None,
        }
    );
    assert!(os.calls().contains(&Call::LimitJob(
        1,
        GroupAffinity {
            group: 1,
            mask: 0xFF00
        }
    )));
}

#[test]
fn an_x86_pick_below_32_applies() {
    let mut p = pick_profile(0xFFFF_FFFF, Mode::Hard, None);
    p.bitness = Bitness::X86;
    let os = fake(&p);
    assert_eq!(
        rule_of(&run(&os)),
        Rule::Applied {
            cpu: Some(Applied {
                mode: Mode::Hard,
                threads: 32,
                of: 32,
            }),
            priority: None,
        }
    );
}

#[test]
fn another_layout_starts_steams_command_unchanged_and_says_layout_changed() {
    // Made on the zen3 machine; started after SMT was switched off: indices 0..16 still exist.
    // The profile has `run` and `args`: neither is used on the fallback (D3).
    let run_exe = r"C:\Games\My Game\game_dx9.exe";
    let p = LaunchProfile {
        target: run_exe.to_owned(),
        run: Some(run_exe.to_owned()),
        args: vec![LaunchArg::parse("-dx9").unwrap()],
        ..pick_profile(CCD0_NOT_CORE0, Mode::Hard, Some(Priority::High))
    };
    for other in [zen3_smt_off(), two_groups()] {
        let mut os = fake(&p);
        os.topology = Ok(other);
        let r = run(&os);
        assert_eq!(rule_of(&r), Rule::Skipped(Skip::LayoutChanged));
        assert_eq!(r.exit_code(), 42);
        assert_eq!(
            os.calls(),
            [
                Call::ReadProfile(id()),
                Call::Topology,
                unchanged_spawn(),
                Call::WriteResult(id()),
                Call::Wait(1),
            ]
        );
        let res = written_one(&os);
        assert_eq!(res.method, Some(Method::Direct));
        assert!(!res.run);
        assert!(matches!(
            res.outcome,
            Outcome::Skipped {
                reason: SkipReason::LayoutChanged,
                start: result::Start::Created,
                ended: None,
                priority_restore: None,
            }
        ));
    }
    // The same machine with other CPU Set IDs (they never enter the layout): applied.
    let mut moved = zen3();
    for c in &mut moved.cpus {
        c.cpu_set_id += 0x40;
    }
    let mut os = fake(&pick_profile(CCD0_NOT_CORE0, Mode::Soft, None));
    os.topology = Ok(moved);
    assert!(matches!(rule_of(&run(&os)), Rule::Applied { .. }));
    let ids: Vec<u32> = (2..16).map(|i| 0x140 + i).collect();
    assert!(os.calls().contains(&Call::CpuSets(1, ids)));
}

#[test]
fn a_pick_beyond_the_new_layout_is_layout_changed_not_selection_empty() {
    // CPU 16 to 31 of the zen3 machine; with SMT off only indices 0..16 exist. The layout is
    // compared first: `layout_changed`, never `selection_empty`.
    let mut os = fake(&pick_profile(0xFFFF_0000, Mode::Hard, None));
    os.topology = Ok(zen3_smt_off());
    assert_eq!(rule_of(&run(&os)), Rule::Skipped(Skip::LayoutChanged));
    assert!(matches!(
        written_one(&os).outcome,
        Outcome::Skipped {
            reason: SkipReason::LayoutChanged,
            ..
        }
    ));
    assert_eq!(os.calls()[2], unchanged_spawn());
}

#[test]
fn the_skip_reasons_of_a_pick() {
    assert_eq!(
        Skip::LayoutChanged.reason(),
        Some(SkipReason::LayoutChanged)
    );
    for e in [PickError::Missing, PickError::Bitness] {
        assert_eq!(
            Skip::PickEmpty(e).reason(),
            Some(SkipReason::SelectionEmpty)
        );
    }
}

#[test]
fn a_missing_processor_or_an_invalid_topology_starts_unchanged() {
    // Index 40 in a group of 32 (only a hand-edited profile can say so): selection_empty.
    let os = fake(&pick_profile(1 | 1 << 40, Mode::Hard, None));
    assert_eq!(
        rule_of(&run(&os)),
        Rule::Skipped(Skip::PickEmpty(PickError::Missing))
    );
    assert_eq!(os.calls()[2], unchanged_spawn());
    assert!(matches!(
        written_one(&os).outcome,
        Outcome::Skipped {
            reason: SkipReason::SelectionEmpty,
            ..
        }
    ));
    // A group the machine does not have.
    let p = LaunchProfile {
        cpu: Some(pick_on(&zen3(), 1, 0xF, Mode::Hard)),
        ..profile(None, None)
    };
    let os = fake(&p);
    assert_eq!(
        rule_of(&run(&os)),
        Rule::Skipped(Skip::PickEmpty(PickError::Missing))
    );
    // An invalid topology: topology_invalid, before the layout is compared.
    let mut os = fake(&pick_profile(CCD0_NOT_CORE0, Mode::Hard, None));
    os.topology = Ok(CpuTopology {
        cpus: vec![],
        llcs: vec![],
    });
    assert!(matches!(
        rule_of(&run(&os)),
        Rule::Skipped(Skip::Select(SelectError::Invalid(_)))
    ));
    assert!(matches!(
        written_one(&os).outcome,
        Outcome::Skipped {
            reason: SkipReason::TopologyInvalid,
            ..
        }
    ));
    // No topology at all.
    let mut os = fake(&pick_profile(CCD0_NOT_CORE0, Mode::Hard, None));
    os.topology = Err(OsError::Win32(5));
    assert_eq!(
        rule_of(&run(&os)),
        Rule::Skipped(Skip::Topology(OsError::Win32(5)))
    );
}

#[test]
fn decide_refuses_an_x86_pick_beyond_31_defensively() {
    // The codec refuses such a profile (`PickBeyondX86`); `decide` refuses it on its own too.
    let mut p = LaunchProfile {
        bitness: Bitness::X86,
        cpu: Some(pick_on(&two_groups(), 0, 1 << 32 | 1, Mode::Hard)),
        ..profile(None, None)
    };
    let mut os = FakeOs::new(&line_with(ID, &tail()));
    os.topology = Ok(two_groups());
    let line: Vec<u16> = line_with(ID, &tail()).encode_utf16().collect();
    let cmd = cmdline::parse(&line).unwrap();
    assert!(matches!(
        decide(&os, &cmd, &p),
        Plan::Unchanged(Skip::PickEmpty(PickError::Bitness))
    ));
    // The same pick for x64 applies.
    p.bitness = Bitness::X64;
    assert!(matches!(decide(&os, &cmd, &p), Plan::Rule { .. }));
    // A layout of another machine is refused before anything else is looked at.
    p.cpu = Some(CpuLimit::Pick(CpuPick {
        group: 0,
        mask: 1,
        mode: Mode::Hard,
        layout: Layout(0),
    }));
    assert!(matches!(
        decide(&os, &cmd, &p),
        Plan::Unchanged(Skip::LayoutChanged)
    ));
}
