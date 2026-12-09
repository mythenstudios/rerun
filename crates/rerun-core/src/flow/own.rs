//! The user's own settings for a Steam game without a matched Topo (ADR 0029, slice E-1b): the
//! executables the user may name and what the Advanced section needs around them
//! ([`candidates`]), and the plan ([`plan_own`]). Reads only; nothing is stored, nothing created.
//!
//! - [`candidates`]: the game folder (exactly one installed app in the Steam libraries, as for a
//!   Topo), its candidates (`topo::read_candidates`: the bounded exe scan, inside the game
//!   folder, parsed as the engine parses executables), what the last start of the game's launch
//!   profile says about Steam's launch entry ([`steam_start`]), and the facts the form needs
//!   before any plan, the same as [`super::AdvancedView`] has for a game with a Topo (review S4
//!   of E-1b): the anti-cheat rule, the live own settings, the change whose profile holds a rule,
//!   a kept `run`, the add allowlist, the PC's processors.
//! - [`plan_own`]: the lookup of a Topo first (a matched Topo names the executables, several are
//!   a damaged index: both refused, [`OwnLookup`]; a refused index refuses too, nothing is
//!   guessed), then the game folder, its candidates read again, the live state, and
//!   `topo::plan_manual`, the encoding and the preview of the encoded bytes.
//!
//! **`steam_start` is untrusted** (a file name the shim took from Steam's command line): it is
//! only compared (folded) with the file names of the candidates, and offered as the candidate's
//! own path only if exactly one candidate has that name; it is never a path, and shown escaped.
//! Otherwise the honest limit of ADR 0029: Rerun cannot tell which program Steam starts.

use crate::exec::{self, LiveError, LiveManual, LiveState};
use crate::journal::TxnId;
use crate::path::RelPath;
use crate::plan::{Manual, ManualMethod, profile_id};
use crate::policy::registry::RegPolicy;
use crate::policy::registry::layers::LAYER_TOKENS;
use crate::policy::root::{AppDir, GameDir};
use crate::prim::{GameRef, PlanCtx};
use crate::topo::{self, Candidates, EngineError};
use rerun_proto::launch::{LaunchResult, Outcome, SkipReason};

use super::advanced::{Bitness, pick_is_stale, shown_name, topology_facts};
use super::write::{PlanRefusal, Planned};
use super::{Found, GameRefusal, Guarded, Lookup, cpu_topology, with_game, with_topo};

/// What the last start of the game's launch profile says about Steam's launch entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SteamStart {
    /// Nothing: no result, the last start was not a `path_mismatch` with a name, or it names the
    /// start of the live profile (review N3 of E-1b: nothing to offer).
    Unknown,
    /// Steam started this candidate, not the profile's start: offer it as the start.
    Candidate(RelPath),
    /// Steam started a program of this name (escaped), which is no single candidate now (a
    /// launcher outside the scan, another folder, or several of that name): Rerun cannot tell
    /// which program Steam starts.
    NotCandidate(String),
}

/// The candidates of a game without a matched Topo, with what the Advanced section needs
/// before any plan (module docs; the fields shared with [`super::AdvancedView`] mean the same).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CandidatesView {
    /// The executables the user may name (each with its architecture, the bitness of a rule for
    /// it: [`Self::bitness`]).
    pub candidates: Candidates,
    /// What the last start says about Steam's launch entry.
    pub steam_start: SteamStart,
    /// The start of the live launch profile, if it is a candidate (a new rule without a start
    /// keeps it).
    pub live_start: Option<RelPath>,
    /// The method without the user's choice: `direct`.
    pub default_method: ManualMethod,
    /// The anti-cheat rule applies (`watch` and flags are refused, `direct` is warned): markers
    /// in the folders of the game and of every candidate, or an anti-cheat program.
    pub anti_cheat: bool,
    /// The live profile holds a `run`: `watch` is refused, and the main executable must be it.
    pub kept_run: bool,
    /// The live change whose launch profile holds a CPU rule or a priority: an own launch part
    /// replaces it (`Warning::ReplacesRule`).
    pub rule_txn: Option<TxnId>,
    /// The compatibility flags Rerun sets.
    pub tokens: &'static [&'static str],
    /// The own settings live transactions applied (with `Manual.exe`, the launch part's and
    /// each flag's change), for the form's prefill.
    pub live: Option<LiveManual>,
    /// Why the live state could not be read (a plan is refused with it).
    pub live_error: Option<LiveError>,
    /// Logical processors of this PC (`None`: the topology is unknown).
    pub logical: Option<u16>,
    /// The values a thread limit steps through on this PC.
    pub steps: Vec<u16>,
    /// The PC has more than one efficiency class.
    pub hybrid: bool,
    /// The processor name of this PC (see [`super::AdvancedView::cpu_name`]).
    pub cpu_name: Option<String>,
    /// The live hand pick was made on another layout (see
    /// [`super::AdvancedView::live_pick_stale`]).
    pub live_pick_stale: bool,
}

impl CandidatesView {
    /// The bitness of a rule for candidate `exe` (`None`: not a candidate).
    pub fn bitness(&self, exe: &RelPath) -> Option<Bitness> {
        self.candidates.find(exe).map(|c| match c.arch {
            crate::catalog::model::Arch::X86 => Bitness::X86,
            crate::catalog::model::Arch::X64 => Bitness::X64,
        })
    }
}

/// The suggestion of `result` (the last start of the game's profile) among `cands` (module
/// docs: the name is untrusted, only compared); `live_start` is the start of the live profile
/// (a name equal to it offers nothing, review N3 of E-1b).
pub fn steam_start(
    result: Option<&LaunchResult>,
    cands: &Candidates,
    live_start: Option<&RelPath>,
) -> SteamStart {
    let Some(r) = result else {
        return SteamStart::Unknown;
    };
    let mismatch = matches!(
        r.outcome,
        Outcome::Skipped {
            reason: SkipReason::PathMismatch,
            ..
        }
    );
    match (&r.steam_start, mismatch) {
        (Some(name), true) => match cands.by_file_name(name) {
            Some(c) if live_start.is_some_and(|s| *s == c.path) => SteamStart::Unknown,
            Some(c) => SteamStart::Candidate(c.path.clone()),
            None => SteamStart::NotCandidate(crate::escape::path(name).into_owned().to_string()),
        },
        _ => SteamStart::Unknown,
    }
}

/// The last start of app `app_id`'s profile, if Rerun's folder holds a readable one.
fn last_start(app: Option<&AppDir<'_>>, app_id: u32) -> Option<LaunchResult> {
    let id = profile_id(app_id);
    exec::launch_results(app?)
        .ok()
        .flatten()?
        .entries
        .into_iter()
        .find(|e| e.id == id)
        .and_then(|e| e.result.ok())
}

/// The install folder's name, the hint of the exe scan.
fn hint(game: &GameDir<'_>) -> Option<RelPath> {
    game.path()
        .path()
        .file_name()
        .and_then(|n| n.to_str())
        .and_then(|n| RelPath::from_segment(n).ok())
}

/// The live state of `game` (nothing without Rerun's folder).
fn live_of(
    g: &Guarded<'_>,
    game: &GameDir<'_>,
    steam_app: Option<u32>,
) -> Result<LiveState, LiveError> {
    match g.app() {
        Some(a) => exec::live_state(a, steam_app, game.id()),
        None => Ok(LiveState::default()),
    }
}

/// The candidates of Steam app `app_id` (module docs). Does not look for a Topo.
///
/// # Errors
/// [`GameRefusal::Game`]: the game folder did not open.
pub fn candidates(g: &Guarded<'_>, app_id: u32) -> Result<CandidatesView, GameRefusal> {
    let sys = g.env().sys;
    let (candidates, anti_cheat, live, live_start) =
        with_game(sys, g.fr(), &GameRef::Steam(app_id), |game, steam_app| {
            let c = topo::read_candidates(game, hint(game).as_ref());
            let (_, ac) = topo::anti_cheat_of(game, &c);
            let live = live_of(g, game, steam_app);
            let start = live
                .as_ref()
                .ok()
                .and_then(|l| topo::live_start(l, game, &c));
            (c, ac.enforced(), live, start)
        })
        .map_err(GameRefusal::Game)?;
    let steam_start = steam_start(
        last_start(g.app(), app_id).as_ref(),
        &candidates,
        live_start.as_ref(),
    );
    let state = live.as_ref().ok();
    let profile = state.and_then(|s| s.profile.as_ref());
    let cpu = cpu_topology(g).ok();
    let (logical, steps, hybrid) = topology_facts(cpu.as_ref());
    let live_pick_stale = pick_is_stale(state.and_then(|s| s.manual.as_ref()), cpu.as_ref());
    Ok(CandidatesView {
        candidates,
        steam_start,
        live_start,
        default_method: ManualMethod::Direct,
        anti_cheat,
        kept_run: profile.is_some_and(|p| p.profile.run.is_some()),
        rule_txn: profile
            .filter(|p| p.profile.cpu.is_some() || p.profile.priority.is_some())
            .map(|p| p.txn),
        tokens: LAYER_TOKENS,
        live: state.and_then(|s| s.manual.clone()),
        live_error: live.err(),
        logical,
        steps,
        hybrid,
        cpu_name: shown_name(cpu_name(g).as_deref()),
        live_pick_stale,
    })
}

/// The processor name of this PC, read the way the system profile reads it (the brand string,
/// parsed); `None` when it cannot be read or the processor reports none.
fn cpu_name(g: &Guarded<'_>) -> Option<String> {
    let raw = g.env().sys.topology().brand().ok()??;
    crate::hw::cpu_name::parse(&raw).ok()?
}

/// What [`plan_own`] planned on a game without a matched Topo.
#[derive(Debug)]
pub struct OwnPicked {
    /// The candidates as read for the plan.
    pub candidates: Candidates,
    /// What the last start says about Steam's launch entry.
    pub steam_start: SteamStart,
    /// The plan, or why not.
    pub planned: Result<Planned, PlanRefusal>,
}

/// What [`plan_own`] found.
#[derive(Debug)]
pub enum OwnLookup {
    /// A Topo matches: it names the executables (refused, `EngineError::ManualExe`).
    Topo,
    /// Several Topos match (a damaged or foreign index): their IDs; nothing planned.
    Several(Vec<String>),
    /// No Topo matches (no index, none for the app, none matching): the plan.
    Own(Box<OwnPicked>),
}

/// Plans the user's own settings `m` for Steam app `app_id` without a matched Topo (module
/// docs; `rerun plan <app-id> --exe <path> …`). Stores nothing, creates nothing.
///
/// # Errors
/// [`GameRefusal`]: the index is refused, or the game folder did not open.
pub fn plan_own(g: &Guarded<'_>, app_id: u32, m: &Manual) -> Result<OwnLookup, GameRefusal> {
    let sys = g.env().sys;
    // A matched Topo names the executables (ADR 0029): only NoIndex, NoTopo and NoMatch plan.
    match with_topo(g, app_id, None, |_| ())? {
        Lookup::NoIndex | Lookup::NoTopo { .. } => {}
        Lookup::Read { found, .. } => match found {
            Found::NoMatch(_) => {}
            Found::One(()) => return Ok(OwnLookup::Topo),
            Found::Several(ids) => return Ok(OwnLookup::Several(ids)),
        },
    }
    let app_path = AppDir::path_of(sys).ok();
    with_game(sys, g.fr(), &GameRef::Steam(app_id), |game, steam_app| {
        let candidates = topo::read_candidates(game, hint(game).as_ref());
        let live = live_of(g, game, steam_app);
        let live_start = live
            .as_ref()
            .ok()
            .and_then(|l| topo::live_start(l, game, &candidates));
        let steam_start = steam_start(
            last_start(g.app(), app_id).as_ref(),
            &candidates,
            live_start.as_ref(),
        );
        let planned = (|| {
            let live = live.map_err(|e| PlanRefusal::Engine(Box::new(EngineError::Live(e))))?;
            // ADR 0033: the processors only when a hand pick is planned or kept.
            let cpu = super::write::pick_topology(sys, Some(m), &live);
            let ctx = PlanCtx {
                game,
                app: g.app(),
                steam_app,
                main_exe: None,
                reg: RegPolicy.reader(sys),
                app_path: app_path.as_ref(),
                user_data: None,
                cpu: cpu.as_ref(),
            };
            let tp = topo::plan_manual(&candidates, m, &live, &ctx)
                .map_err(|e| PlanRefusal::Engine(Box::new(e)))?;
            let bytes = tp
                .plan
                .encode()
                .map_err(|e| PlanRefusal::Plan(Box::new(e)))?;
            Planned::of_own(sys, bytes, app_path.clone(), tp.warnings, tp.parts)
                .map_err(|e| PlanRefusal::Plan(Box::new(e)))
        })();
        OwnLookup::Own(Box::new(OwnPicked {
            candidates,
            steam_start,
            planned,
        }))
    })
    .map_err(GameRefusal::Game)
}
