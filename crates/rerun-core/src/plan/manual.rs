//! Manual steps ("Advanced", ADR 0029): what the user chose for a game themselves, recorded in
//! [`super::Plan::manual`] for display ("your own setting") and for filling the form again.
//!
//! The type is the allowlist: a launch part (`method` `direct` or `watch`, a CPU rule or a hand
//! pick of processors bound to this PC's processor layout (ADR 0033), a priority, and Steam's
//! launch entry where the Topo names none, review S1 of E-1a),
//! compatibility flags (tokens of the add allowlist, on the plan's main executable) and, for a
//! game without a matched Topo (slice E-1b), the main executable. The one path, `start`, is a
//! plain `.exe` of the game folder the engine and the `launch_method` planner fence (a folder
//! the anti-cheat scan covers, the stored spelling, no link). There is no field through which a
//! download, a script, a registry or INI value, a firewall rule, a `run` executable or game
//! arguments could enter. Like `PlanSource`, nothing
//! of it authorises anything when read back: the ops are the truth.
//!
//! [`Manual::check`] is the one form check: the CLI flags and the app's fields are parsed into
//! a `Manual` and checked by it before any system access, and the plan format checks it again
//! on encode and decode (the token allowlist only with the rules in force now, so a recorded
//! head keeps decoding if the list shrinks, ADR 0018 open point P2-10b).

use serde::{Deserialize, Serialize};

use super::Rules;
use crate::path::RelPath;
use crate::policy::registry::TokenName;
use crate::policy::registry::layers::{self, MAX_ADD};
use crate::prim::{CpuPickSpec, CpuRuleSpec, MethodSpec, PickForm, PrioritySpec};
use rerun_proto::cpu::rule::Prefer;

/// The user's own launch settings and compatibility flags for one game (module docs).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Manual {
    /// The rule part of the launch profile: method, CPU rule, priority.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub launch: Option<ManualLaunch>,
    /// Compatibility flags for the plan's main executable, 0 to 8 tokens of the add allowlist
    /// (`policy::registry::layers::LAYER_TOKENS`), each once.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub layers: Vec<TokenName>,
    /// The main executable of a game without a matched Topo (ADR 0029, slice E-1b): one of the
    /// game's candidates (its game, launcher and helper programs the exe scan finds); always
    /// refused with a matched Topo.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exe: Option<ManualExe>,
}

/// The rule part of the launch profile the user chose.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ManualLaunch {
    /// `direct` or `watch`; absent: the Topo's resolved method (`direct` when it names none,
    /// and without a Topo).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub method: Option<ManualMethod>,
    /// Steam's launch entry (the program the shim is started for), relative to the game folder:
    /// only where the Topo's launch names none (no `launch.method` or no `launch.start`; review
    /// S1 of slice E-1a), and for a game without a Topo (slice E-1b, one of its candidates).
    /// Absent: the Topo's; without a Topo the start of the live launch profile if it is a
    /// candidate, else the main executable (the plan records it absent then, as given).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub start: Option<RelPath>,
    /// The CPU rule (every field of `docs/02-topo-format.md` but `report_cores`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cpu: Option<CpuRuleSpec>,
    /// The priority class.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub priority: Option<PrioritySpec>,
    /// A hand pick of logical processors instead of the CPU rule (ADR 0033): one group, the
    /// indices within it, the mode and the fingerprint of the processor layout it was made on;
    /// never together with `cpu`. The planner checks it on this PC's topology.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pick: Option<CpuPickSpec>,
}

/// The launch methods a manual rule may use: never `auto`, `hold`, `ifeo` or `inproc`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ManualMethod {
    /// The shim starts the program in a job with the rule (ADR 0022).
    Direct,
    /// The shim starts Steam's command unchanged and sets the rule on the main executable
    /// (ADR 0022 amendment P3-4).
    Watch,
}

impl ManualMethod {
    /// The method of the `launch_method` step.
    pub fn spec(self) -> MethodSpec {
        match self {
            Self::Direct => MethodSpec::Direct,
            Self::Watch => MethodSpec::Watch,
        }
    }
}

/// The executable of a game without a matched Topo (slice E-1b): one of the game's candidates
/// (the x86 and x64 game, launcher and helper programs the bounded exe scan finds in its
/// folder), never a free path; recorded in its stored spelling. Steam's launch entry is
/// [`ManualLaunch::start`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ManualExe {
    /// The executable that identifies the game (asked before apply and revert, D4).
    pub main_exe: RelPath,
}

/// Why a manual selection is refused by its form.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum ManualError {
    /// Nothing chosen.
    #[error("your own settings name nothing: set a CPU rule, a priority or a compatibility flag")]
    Empty,
    /// A launch part without a rule, a pick and a priority.
    #[error(
        "your own launch settings need a CPU rule, a pick of processors or a priority (the \
         method alone changes nothing)"
    )]
    NoRule,
    /// A CPU rule and a pick of processors together (ADR 0033).
    #[error("your own settings name a CPU rule and a pick of processors: choose one")]
    RuleAndPick,
    /// The form of the pick (no processor, an index of 64 or above, not ascending or twice).
    #[error("{0}")]
    Pick(PickForm),
    /// The CPU rule is refused (`report_cores`, nothing restricted, `max_threads` out of range).
    #[error("your own CPU rule: {0}")]
    Cpu(String),
    /// The CPU rule restricts nothing once its defaults are filled in (review S2 of E-1a).
    #[error(
        "your own CPU rule restricts nothing (every processor, SMT on): set max_threads, \
         smt=false, single_l3, prefer, prefer_l3 or exclude_first"
    )]
    NoRestriction,
    /// More than [`MAX_ADD`] flags.
    #[error("at most {MAX_ADD} compatibility flags")]
    TooManyLayers,
    /// A flag twice.
    #[error("the compatibility flag {0} is named twice")]
    LayerTwice(String),
    /// A flag that is not on the add allowlist.
    #[error(
        "{0} is not a compatibility flag Rerun sets (DISABLEDXMAXIMIZEDWINDOWEDMODE: disable \
         fullscreen optimisations; HIGHDPIAWARE: DPI scaling by the application)"
    )]
    LayerNotAllowed(String),
}

impl Manual {
    /// The form rules (module docs), with the rules in force now.
    ///
    /// # Errors
    /// [`ManualError`].
    pub fn check(&self) -> Result<(), ManualError> {
        self.check_with(Rules::Current)
    }

    /// The form rules with `rules`. [`Rules::Recorded`] (a recorded head: revert, `verify`,
    /// stacking) keeps only the structure (something chosen, a launch part with a rule, a pick or
    /// a priority, never a rule and a pick together (`RuleAndPick`), the form of a pick
    /// (`CpuPickSpec::form`: the wire form), no flag twice), never a value rule (the CPU rule's bounds, the number of flags,
    /// the allowlist; security F1 of E-1a): a value rule tightened later never blocks a revert.
    pub(crate) fn check_with(&self, rules: Rules) -> Result<(), ManualError> {
        if self.launch.is_none() && self.layers.is_empty() {
            return Err(ManualError::Empty);
        }
        if let Some(l) = &self.launch {
            if l.cpu.is_none() && l.pick.is_none() && l.priority.is_none() {
                return Err(ManualError::NoRule);
            }
            // ADR 0033: the structure of a pick, with every rule set (it is the wire form; what
            // the processors mean is the planner's, on this PC's topology).
            if l.cpu.is_some() && l.pick.is_some() {
                return Err(ManualError::RuleAndPick);
            }
            if let Some(p) = &l.pick {
                p.form().map_err(ManualError::Pick)?;
            }
        }
        for (i, t) in self.layers.iter().enumerate() {
            if self.layers[..i].contains(t) {
                return Err(ManualError::LayerTwice(t.to_string()));
            }
        }
        if rules == Rules::Recorded {
            return Ok(());
        }
        if let Some(c) = self.launch.as_ref().and_then(|l| l.cpu.as_ref()) {
            let r = c.rule().map_err(|e| {
                ManualError::Cpu(
                    e.to_string()
                        .trim_start_matches("launch_method: ")
                        .to_owned(),
                )
            })?;
            // Review S2: the defaults filled in, a rule must restrict something (`mode` alone
            // changes how, not what).
            if r.max_threads.is_none()
                && r.prefer == Prefer::Any
                && !r.single_l3
                && r.prefer_l3.is_none()
                && r.smt
                && r.exclude_first.is_none()
            {
                return Err(ManualError::NoRestriction);
            }
        }
        if self.layers.len() > MAX_ADD {
            return Err(ManualError::TooManyLayers);
        }
        if let Some(t) = self.layers.iter().find(|t| !layers::allowed(t)) {
            return Err(ManualError::LayerNotAllowed(t.to_string()));
        }
        Ok(())
    }
}
