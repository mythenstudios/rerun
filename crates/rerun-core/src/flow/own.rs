//! The user's own settings for a Steam game without a matched Topo (ADR 0029, slice E-1b): the
//! executables the user may name ([`candidates`]) and the plan ([`plan_own`]). Reads only;
//! nothing is stored, nothing created.
//!
//! - [`candidates`]: the game folder (exactly one installed app in the Steam libraries, as for a
//!   Topo), its candidates (`topo::read_candidates`: the bounded exe scan, inside the game
//!   folder, parsed as the engine parses executables) and what the last start of the game's
//!   launch profile says about Steam's launch entry ([`steam_start`]).
//! - [`plan_own`]: the lookup of a Topo first (a matched Topo names the executables: refused,
//!   `EngineError::ManualExe`; a refused index refuses too, nothing is guessed), then the game
//!   folder, its candidates read again, the live state, and `topo::plan_manual`, the encoding
//!   and the preview of the encoded bytes.
//!
//! **`steam_start` is untrusted** (a file name the shim took from Steam's command line): it is
//! only compared (folded) with the file names of the candidates, and offered as the candidate's
//! own path only if exactly one candidate has that name; it is never a path, and shown escaped.
//! Otherwise the honest limit of ADR 0029: Rerun cannot tell which program Steam starts.

use crate::exec::{self, LiveState};
use crate::path::RelPath;
use crate::plan::{Manual, profile_id};
use crate::policy::registry::RegPolicy;
use crate::policy::root::{AppDir, GameDir};
use crate::prim::{GameRef, PlanCtx};
use crate::topo::{self, Candidates, EngineError};
use rerun_proto::launch::{LaunchResult, Outcome, SkipReason};

use super::write::{PlanRefusal, Planned};
use super::{Found, GameRefusal, Guarded, Lookup, with_game, with_topo};

/// What the last start of the game's launch profile says about Steam's launch entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SteamStart {
    /// Nothing: no result, or the last start was not a `path_mismatch` with a name.
    Unknown,
    /// Steam started this candidate, not the profile's start: offer it as the start.
    Candidate(RelPath),
    /// Steam started a program of this name (escaped), which is no single candidate now (a
    /// launcher outside the scan, another folder, or several of that name): Rerun cannot tell
    /// which program Steam starts.
    NotCandidate(String),
}

/// The candidates of a game without a matched Topo, with the hint of its last start.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CandidatesView {
    /// The executables the user may name.
    pub candidates: Candidates,
    /// What the last start says about Steam's launch entry.
    pub steam_start: SteamStart,
}

/// The suggestion of `result` (the last start of the game's profile) among `cands` (module
/// docs: the name is untrusted, only compared).
pub fn steam_start(result: Option<&LaunchResult>, cands: &Candidates) -> SteamStart {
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

/// The candidates of Steam app `app_id` (module docs). Does not look for a Topo.
///
/// # Errors
/// [`GameRefusal::Game`]: the game folder did not open.
pub fn candidates(g: &Guarded<'_>, app_id: u32) -> Result<CandidatesView, GameRefusal> {
    let sys = g.env().sys;
    let candidates = with_game(sys, g.fr(), &GameRef::Steam(app_id), |game, _| {
        topo::read_candidates(game, hint(game).as_ref())
    })
    .map_err(GameRefusal::Game)?;
    let steam_start = steam_start(last_start(g.app(), app_id).as_ref(), &candidates);
    Ok(CandidatesView {
        candidates,
        steam_start,
    })
}

/// What [`plan_own`] gave.
#[derive(Debug)]
pub struct OwnPicked {
    /// The candidates as read for the plan (empty when a Topo matched).
    pub candidates: Candidates,
    /// What the last start says about Steam's launch entry ([`SteamStart::Unknown`] when a
    /// Topo matched).
    pub steam_start: SteamStart,
    /// The plan, or why not.
    pub planned: Result<Planned, PlanRefusal>,
}

/// Plans the user's own settings `m` for Steam app `app_id` without a matched Topo (module
/// docs; `rerun plan <app-id> --exe <path> …`). Stores nothing, creates nothing.
///
/// # Errors
/// [`GameRefusal`]: the index is refused, or the game folder did not open.
pub fn plan_own(g: &Guarded<'_>, app_id: u32, m: &Manual) -> Result<OwnPicked, GameRefusal> {
    let sys = g.env().sys;
    // A matched Topo names the executables (ADR 0029): only NoIndex, NoTopo and NoMatch plan.
    let matched = match with_topo(g, app_id, None, |_| ())? {
        Lookup::NoIndex | Lookup::NoTopo { .. } => false,
        Lookup::Read { found, .. } => !matches!(found, Found::NoMatch(_)),
    };
    if matched {
        return Ok(OwnPicked {
            candidates: Candidates::default(),
            steam_start: SteamStart::Unknown,
            planned: Err(PlanRefusal::Engine(Box::new(EngineError::ManualExe))),
        });
    }
    let app_path = AppDir::path_of(sys).ok();
    with_game(sys, g.fr(), &GameRef::Steam(app_id), |game, steam_app| {
        let candidates = topo::read_candidates(game, hint(game).as_ref());
        let steam_start = steam_start(last_start(g.app(), app_id).as_ref(), &candidates);
        let planned = (|| {
            let live = match g.app() {
                Some(a) => exec::live_state(a, steam_app, game.id())
                    .map_err(|e| PlanRefusal::Engine(Box::new(EngineError::Live(e))))?,
                None => LiveState::default(),
            };
            let ctx = PlanCtx {
                game,
                app: g.app(),
                steam_app,
                main_exe: None,
                reg: RegPolicy.reader(sys),
                app_path: app_path.as_ref(),
                user_data: None,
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
        OwnPicked {
            candidates,
            steam_start,
            planned,
        }
    })
    .map_err(GameRefusal::Game)
}
