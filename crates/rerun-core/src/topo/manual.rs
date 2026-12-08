//! The user's own settings for a game without a matched Topo (ADR 0029, slice E-1b): the
//! executables the user may name ([`read_candidates`]) and the plan of a launch part and
//! compatibility flags for them ([`plan_manual`]).
//!
//! - **Candidates** are the executables of the game folder the bounded exe scan finds
//!   (`detect::exe::scan_game`, the walk and ranking of `rerun scan`, within
//!   [`ExeLimits::DEFAULT`]): parsed as a PE application (not a DLL, not a legacy format) for
//!   x86 or x64, with the role `game`, `launcher` or `helper` (never a crash reporter, an
//!   anti-cheat program or an installer), in rank order, each in the spelling stored on disk.
//!   Nothing else is ever a path of such a plan: a name the user gives is looked up among them
//!   (folded) and the candidate's own spelling is planned. The scan's programs with the role
//!   `anti-cheat` are kept apart ([`Candidates::anti_cheat`]): each counts as a find of the
//!   anti-cheat rule (review F1 of E-1b, fail closed).
//! - **The anti-cheat rule** ([`anti_cheat_of`]): the markers are looked for in the game folder
//!   and the folder of every candidate and every anti-cheat program (as a Topo's scan covers the
//!   folders of all of `match.exes`, review F1); nothing releases one (no Topo).
//! - **The plan** (pure but for the reads of the main executable and the anti-cheat markers
//!   through the game folder's handle): `Manual.exe.main_exe` and the launch part's `start` must
//!   be candidates now; `start` absent is the start of the live launch profile (the S6 source of
//!   `exec::live_state`, [`live_start`]) when that is a candidate now, else `main_exe`. The main
//!   executable is hashed on the handle it was parsed on and bound as `main_sha256`,
//!   `other_exes` is `[]` (an apply after a Steam update is `GameChanged`, as for a Topo). The
//!   rule of ADR 0020 amendment P4-4 follow-up 1 applies per step kind. The launch part is the
//!   rule part of the one launch profile, composed with what the live profile keeps exactly as
//!   for a Topo (`compose_launch`, S1); a kept `run` must be a candidate and the main
//!   executable. The flags go on the main executable. The switch rule (E4 b) holds. The plan has
//!   no `source`; `manual` (the main executable in its stored spelling, the launch part as
//!   given) and `main_sha256` bind it (ADR 0029).

use super::{
    AntiCheatState, Composing, EngineError, ExeCheck, ExeState, GameFacts, LaunchPlan,
    LaunchProblem, Part, PartFrom, RulePart, StepKind, TopoPlan, Warning, ac_state, compose_launch,
    manual_anti_cheat,
};
use crate::catalog::model::Arch;
use crate::detect::exe::{
    AntiCheatScan, ExeLimits, HashLimits, HashOutcome, Main, Options, Role, anti_cheat,
    inspect_exe, scan_game,
};
use crate::detect::pe::{self, Machine};
use crate::exec::LiveState;
use crate::fold::fold;
use crate::path::RelPath;
use crate::plan::{Manual, ManualExe, ManualLaunch, PlanError, RootKind};
use crate::policy::root::GameDir;
use crate::prim::{self, CompatLayerSpec, MethodSpec, PlanCtx, Step};

/// One executable of the game folder the user may name as the main executable or as Steam's
/// launch entry (module docs).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExeCandidate {
    /// The file, relative to the game folder, in the spelling stored on disk.
    pub path: RelPath,
    /// Its role (`game`, `launcher` or `helper`; a hint for the display).
    pub role: Role,
    /// Its architecture from the PE header (the bitness of a rule for it).
    pub arch: Arch,
    /// The scan ranks it as (one of) the game's main executable(s).
    pub main: bool,
}

/// The candidates of one game folder.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Candidates {
    /// In rank order.
    pub exes: Vec<ExeCandidate>,
    /// The programs the scan gives the role `anti-cheat` (never candidates): each counts as a
    /// find of the anti-cheat rule (review F1 of E-1b).
    pub anti_cheat: Vec<RelPath>,
    /// The walk saw the whole folder within its bounds (`false`: a limit cut it short, a
    /// program further down is not a candidate).
    pub complete: bool,
}

impl Candidates {
    /// The candidate `p` names (folded: the file system compares names case-insensitively).
    pub fn find(&self, p: &RelPath) -> Option<&ExeCandidate> {
        let f = fold(p.as_str());
        self.exes.iter().find(|c| fold(c.path.as_str()) == f)
    }

    /// The candidate whose folded path is `folded`.
    fn find_folded(&self, folded: &str) -> Option<&ExeCandidate> {
        self.exes.iter().find(|c| fold(c.path.as_str()) == folded)
    }

    /// The one candidate whose file name is `name` (folded), `None` if none or several have it:
    /// a launch result's `steam_start` is a file name only (ADR 0029, S5).
    pub fn by_file_name(&self, name: &str) -> Option<&ExeCandidate> {
        let f = fold(name);
        let mut it = self.exes.iter().filter(|c| fold(c.path.file_name()) == f);
        match (it.next(), it.next()) {
            (Some(c), None) => Some(c),
            _ => None,
        }
    }

    /// The folders the anti-cheat markers are looked for in besides the game folder: those of
    /// every candidate and every anti-cheat program (review F1 of E-1b).
    fn dirs(&self) -> Vec<RelPath> {
        let mut dirs: Vec<RelPath> = Vec::new();
        for p in self
            .exes
            .iter()
            .map(|c| &c.path)
            .chain(self.anti_cheat.iter())
            .filter_map(RelPath::parent)
        {
            if !dirs.iter().any(|d| fold(d.as_str()) == fold(p.as_str())) {
                dirs.push(p);
            }
        }
        dirs
    }
}

/// The candidates of `game` (module docs). `hint` is the install folder name (Steam's
/// `installdir`), for the roles and the ranking. Reads only, within [`ExeLimits::DEFAULT`].
pub fn read_candidates(game: &GameDir<'_>, hint: Option<&RelPath>) -> Candidates {
    let scan = scan_game(
        game,
        &Options {
            name_hint: hint.cloned(),
            hashes: false,
            limits: ExeLimits::DEFAULT,
        },
    );
    let mains: Vec<usize> = match &scan.main {
        Main::One(i) => vec![*i],
        Main::Tied(v) => v.clone(),
        Main::None => Vec::new(),
    };
    // Review F1: an anti-cheat program by its name counts, parsed or not.
    let anti_cheat = scan
        .candidates
        .iter()
        .filter(|c| c.role == Role::AntiCheat)
        .map(|c| c.path.clone())
        .collect();
    let exes = scan
        .candidates
        .iter()
        .enumerate()
        .filter(|(_, c)| matches!(c.role, Role::Game | Role::Launcher | Role::Helper))
        .filter_map(|(i, c)| {
            let f = c.facts.as_ref().ok()?;
            if f.info.headers.is_dll() {
                return None;
            }
            let arch = match f.info.headers.machine {
                Machine::X86 => Arch::X86,
                Machine::X64 => Arch::X64,
                _ => return None,
            };
            Some(ExeCandidate {
                path: c.path.clone(),
                role: c.role,
                arch,
                main: mains.contains(&i),
            })
        })
        .collect();
    Candidates {
        exes,
        anti_cheat,
        complete: scan.stats.complete,
    }
}

/// The anti-cheat rule for a game without a Topo (module docs): the markers in the game folder
/// and the folders of every candidate and anti-cheat program, and the anti-cheat programs
/// themselves as finds (fail closed). Nothing is released.
pub fn anti_cheat_of(game: &GameDir<'_>, cands: &Candidates) -> (AntiCheatScan, AntiCheatState) {
    let scan = anti_cheat::find(game, &cands.dirs());
    let state = match ac_state(&[], &scan) {
        AntiCheatState::Clear if !cands.anti_cheat.is_empty() => AntiCheatState::Enforced {
            systems: scan.systems(),
            unreadable: !scan.unreadable.is_empty(),
        },
        s => s,
    };
    (scan, state)
}

/// The start of the live launch profile (the S6 source: the newest holder, live; nothing when it
/// is forgotten), relative to the game folder, if it is a candidate now (review S1 of E-1b): a
/// new rule without `--start` keeps Steam's launch entry of the profile it replaces, and the
/// `steam_start` hint is not offered for it.
pub fn live_start(live: &LiveState, game: &GameDir<'_>, cands: &Candidates) -> Option<RelPath> {
    let start = &live.profile.as_ref()?.profile.start;
    let rel = crate::exec::path_below(&game.path().to_string(), start)?;
    cands.find_folded(&rel).map(|c| c.path.clone())
}

/// Plans the user's own settings `m` for a game without a matched Topo (module docs): `cands`
/// are the game's candidates as read now ([`read_candidates`]), `live` what the journal says is
/// live for it (`exec::live_state`), `ctx` the planners' context without a main executable.
///
/// # Errors
/// [`EngineError`]: the form ([`Manual::check`]), no `Manual.exe`, a name that is not a
/// candidate, an unreadable main executable, the anti-cheat rule, the switch rule, a kept `run`,
/// the planners.
pub fn plan_manual(
    cands: &Candidates,
    m: &Manual,
    live: &LiveState,
    ctx: &PlanCtx<'_>,
) -> Result<TopoPlan, EngineError> {
    m.check()
        .map_err(|e| EngineError::Plan(PlanError::Manual(e)))?;
    let exe = m.exe.as_ref().ok_or(EngineError::ManualNoExe)?;
    let not_candidate = |p: &RelPath| EngineError::NotCandidate {
        exe: crate::escape::path(p.as_str()).to_string(),
    };
    let main = cands
        .find(&exe.main_exe)
        .ok_or_else(|| not_candidate(&exe.main_exe))?;
    let main_exe = main.path.clone();
    // The start as given, in its stored spelling (recorded so), and as planned.
    let given_start = match m.launch.as_ref().and_then(|l| l.start.as_ref()) {
        Some(s) => Some(cands.find(s).ok_or_else(|| not_candidate(s))?.path.clone()),
        None => None,
    };
    let start = m.launch.as_ref().map(|_| {
        given_start
            .clone()
            .or_else(|| live_start(live, ctx.game, cands))
            .unwrap_or_else(|| main_exe.clone())
    });
    // The build the plan is for, hashed on the handle it was parsed on (P5-2a).
    let unreadable = |why: String| EngineError::ManualExeUnreadable {
        exe: crate::escape::path(main_exe.as_str()).to_string(),
        why,
    };
    let f = inspect_exe(
        ctx.game,
        &main_exe,
        &pe::Limits::DEFAULT,
        Some(&HashLimits::DEFAULT),
    )
    .map_err(|e| unreadable(e.to_string()))?;
    let main_sha256 = match f.hashes {
        HashOutcome::Done(h) => crate::wire::hex32::from_str(&h.sha256.to_ascii_lowercase())
            .ok_or_else(|| unreadable("its SHA-256 (internal)".to_owned()))?,
        other => return Err(unreadable(other.to_string())),
    };
    let (scan, ac) = anti_cheat_of(ctx.game, cands);
    // The candidates as the engine's facts, for `compose_launch` only: it reads an entry's
    // `path` (the `run` a kept part names, by index) and nothing else of it, so `Match` for
    // every candidate grants nothing (review N4 of E-1b). Only the main executable carries its
    // hash; the plan's binding is set below from `main_sha256`.
    let game = GameFacts {
        exes: cands
            .exes
            .iter()
            .map(|c| ExeCheck {
                path: c.path.clone(),
                state: ExeState::Match,
                arch: Some(c.arch),
                api: None,
                sha1: None,
                patched_by: None,
                sha256: (c.path == main_exe).then_some(main_sha256),
            })
            .collect(),
        anti_cheat: scan,
    };
    // E4 b: no switch while package files or flags are live for another executable.
    let folded_main = fold(main_exe.as_str());
    if let Some(e) = live
        .exes
        .iter()
        .find(|e| fold(e.exe.as_str()) != folded_main)
    {
        return Err(EngineError::ExeSwitch {
            txn: e.txn,
            from: crate::escape::path(e.exe.as_str()).to_string(),
            to: crate::escape::path(main_exe.as_str()).to_string(),
        });
    }
    // The live profile's `run` (from an option value of a Topo that matched before): kept only
    // if it is a candidate and the main executable the user names (the game runs it).
    let kept = live.profile.as_ref();
    let kept_run = match kept {
        Some(k) => match &k.profile.run {
            None => None,
            Some(r) => {
                let shown = || crate::escape::path(r).to_string();
                let ix = crate::exec::path_below(&ctx.game.path().to_string(), r)
                    .and_then(|rel| game.exes.iter().position(|c| fold(c.path.as_str()) == rel))
                    .ok_or_else(|| EngineError::RunNotCandidate {
                        txn: k.txn,
                        exe: shown(),
                    })?;
                if fold(game.exes[ix].path.as_str()) != folded_main {
                    return Err(EngineError::ManualRunMain {
                        txn: k.txn,
                        exe: shown(),
                    });
                }
                Some(Part {
                    value: ix,
                    from: PartFrom::Kept(k.txn),
                })
            }
        },
        None => None,
    };
    let mut warnings = Vec::new();
    let mut steps = Vec::new();
    let mut planned_launch = None;
    let mut new_rule = None;
    let mut launch = Err(LaunchProblem::NoStart);
    if let (Some(ml), Some(s)) = (&m.launch, &start) {
        let method = ml
            .method
            .map_or(MethodSpec::Direct, crate::plan::ManualMethod::spec);
        let kind = match method {
            MethodSpec::Direct => StepKind::LaunchDirect,
            _ => StepKind::LaunchWatch,
        };
        manual_anti_cheat(&ac, kind, false, &mut warnings)?;
        let lp = LaunchPlan {
            method,
            start: s.clone(),
            auto: false,
        };
        launch = Ok(lp.clone());
        planned_launch = Some(lp);
        new_rule = Some(Part {
            value: RulePart {
                method,
                cpu: ml.cpu,
                priority: ml.priority,
                pick: ml.pick.clone(),
            },
            from: PartFrom::Manual,
        });
    }
    if !m.layers.is_empty() {
        manual_anti_cheat(&ac, StepKind::CompatLayer, false, &mut warnings)?;
        steps.push(Step::CompatLayer(CompatLayerSpec {
            exe: main_exe.clone(),
            layers: m.layers.iter().map(|t| t.as_str().to_owned()).collect(),
        }));
    }
    let main_kept = kept_run.as_ref().and_then(|r| match r.from {
        PartFrom::Kept(t) => Some(t),
        _ => None,
    });
    let parts = compose_launch(
        &launch,
        &ac,
        Composing {
            rule: new_rule,
            run: None,
            args: None,
            kept,
            kept_run,
            cpu: ctx.cpu,
        },
        &game,
        &mut warnings,
    )?;
    if let Some((spec, _)) = &parts {
        steps.push(Step::LaunchMethod(spec.clone()));
    }
    let parts = parts.map(|(_, p)| p);
    if parts.is_none()
        && let AntiCheatState::Enforced { .. } = ac
        && let Some(txn) = main_kept
    {
        warnings.push(Warning::KeptAntiCheat {
            txn,
            step: StepKind::Start,
        });
    }
    let ctx = PlanCtx {
        main_exe: Some(&main_exe),
        ..*ctx
    };
    let mut plan = prim::plan(&steps, &ctx)?;
    for r in &mut plan.roots {
        if r.kind == RootKind::Game {
            r.main_sha256 = Some(main_sha256);
            r.other_exes = Some(Vec::new());
        }
    }
    // ADR 0029: no source; the selection as given (review S1 of E-1b: `start` only when the
    // user named one), the executables in their stored spelling; the profile's start is in the
    // ops and the parts.
    plan.manual = Some(Manual {
        launch: m.launch.as_ref().map(|l| ManualLaunch {
            start: given_start,
            ..l.clone()
        }),
        layers: m.layers.clone(),
        exe: Some(ManualExe {
            main_exe: main_exe.clone(),
        }),
    });
    plan.encode()?;
    Ok(TopoPlan {
        plan,
        steps,
        launch: planned_launch,
        parts,
        warnings,
    })
}
