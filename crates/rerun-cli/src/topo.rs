//! `rerun plan <app-id> [--pick <issue>/<variant>]… [--set <option>=<value>]… [--dry-run]`
//! (P4-4, ADR 0032): the Topo engine on the current signed index.
//!
//! Order: the elevated guard, the forbidden roots, Rerun's folder without creating it, the
//! current index (`catalog::store::current`: signature and form checked again), the Topos that
//! name the app, the game folder (exactly one installed app in the Steam libraries, as for a
//! step file), per Topo the executables hashed on their parsed handles and the anti-cheat
//! markers, the system profile (`hw::read` with the built-in architecture table, the table
//! the Topo is checked against). Exactly one Topo must match.
//!
//! A Topo of the app this build sets aside (ADR 0024 amendment "Forward compatibility") is
//! named with its reason and never planned; an app whose only Topos are set aside offers
//! nothing, and a `--pick` for it is refused (exit 3).
//!
//! Without `--pick`, `--set` and the user's own settings: the report (options and their values,
//! issues, `when` here, variants and what the engine says); nothing is stored, nothing created.
//! With `--pick`, `--set` or own settings (`--method`, `--cpu`, `--priority`, `--layer`, ADR
//! 0029): the engine's plan, then the same preview and storage as every plan
//! (`plan::show_and_store`), with the plan's origin, the options and own settings it sets, the
//! warnings and the launch profile part by part before the preview. `appinfo.vdf` is never read
//! (L9).
//!
//! The guards, the lookup, the report and the plan come from `rerun_core::flow` (`guard`,
//! `game`, `plan`, ADR 0027 and its amendment P5-2a); this module renders them.

use std::io::Write;

use rerun_core::catalog::model::Arch;
use rerun_core::catalog::model::{GpuRequirement, Kind, Status, VariantStatus};
use rerun_core::catalog::{Aside, Topo};
use rerun_core::escape;
use rerun_core::flow::{self, Found, GameRefusal, Lookup, OwnedReport, Selection, SteamStart};
use rerun_core::path::RelPath;
use rerun_core::plan::{Manual, ManualMethod};
use rerun_core::prim::{
    CpuRuleSpec, ExcludeFirstSpec, MethodSpec, ModeSpec, PreferL3Spec, PreferSpec, PrioritySpec,
};
use rerun_core::topo::{
    AntiCheatState, Candidates, EngineError, ExeState, GameFacts, LaunchParts, PartFrom, Warning,
};

use crate::cli::Exit;
use crate::host::{Host, fail, gate, shown};
use crate::messages::{IndexMsg, Message, TopoMsg, TxnMsg};
use crate::out::Out;
use crate::plan::{game_open, show_and_store};

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn status(s: Status) -> &'static str {
    match s {
        Status::Draft => "draft",
        Status::Active => "active",
        Status::NeedsRetest => "needs-retest",
        Status::Retired => "retired",
    }
}

fn method(m: MethodSpec) -> &'static str {
    match m {
        MethodSpec::Direct => "direct",
        MethodSpec::Watch => "watch",
        MethodSpec::Auto => "auto",
    }
}

fn exe_lines(g: &GameFacts) -> Vec<Message<'static>> {
    g.exes
        .iter()
        .map(|e| {
            let path = e.path.as_str();
            let (state, what) = match &e.state {
                ExeState::Match if e.patched_by.is_some() => (
                    "matches (as patched by Rerun's laa_patch)",
                    escape::path(path).into_owned(),
                ),
                ExeState::Match => ("matches", escape::path(path).into_owned()),
                ExeState::Mismatch => (
                    "has another content (no match)",
                    escape::path(path).into_owned(),
                ),
                ExeState::Missing => ("is missing", escape::path(path).into_owned()),
                ExeState::Unreadable(why) => (
                    "cannot be checked",
                    escape::text(&format!("{path}: {why}")).into_owned(),
                ),
            };
            Message::Topo(TopoMsg::Exe { state, what })
        })
        .collect()
}

fn list<T: std::fmt::Display>(v: &[T]) -> String {
    v.iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join(", ")
}

/// The report's lines.
fn report_lines(r: &OwnedReport, g: &GameFacts) -> Vec<Message<'static>> {
    let t = &r.topo;
    let mut m = vec![Message::Topo(TopoMsg::Heading {
        id: t.id.to_string(),
        rev: t.rev,
        status: status(t.status),
        title: escape::text(&t.title).into_owned(),
    })];
    m.extend(exe_lines(g));
    m.push(Message::Topo(match &r.launch {
        Ok(lp) => TopoMsg::Launch {
            method: method(lp.method),
            auto: lp.auto,
            start: escape::path(lp.start.as_str()).into_owned(),
        },
        Err(p) => TopoMsg::LaunchProblem { why: p.to_string() },
    }));
    if t.launch.as_ref().is_some_and(|l| l.cpu.is_some()) {
        m.push(Message::Topo(TopoMsg::LaunchCpuNotPlanned));
    }
    match &r.anti_cheat {
        AntiCheatState::Clear => {}
        AntiCheatState::Enforced {
            systems,
            unreadable,
        } => m.push(Message::Topo(TopoMsg::AntiCheat {
            systems: list(systems),
            unreadable: *unreadable,
        })),
        AntiCheatState::Released { systems } => {
            m.push(Message::Topo(TopoMsg::AntiCheatReleased {
                systems: list(systems),
            }));
        }
    }
    if r.several_gpus {
        m.push(Message::Topo(TopoMsg::SeveralGpus));
    }
    for o in &r.options {
        m.push(Message::Topo(TopoMsg::Option {
            id: o.option.id.to_string(),
            title: escape::text(&o.option.title).into_owned(),
        }));
        for v in &o.values {
            let mut notes = Vec::new();
            if let Some(why) = &v.refused {
                notes.push(why.to_string());
            }
            if !v.warned.is_empty() {
                let kinds: Vec<&str> = v.warned.iter().map(|k| k.as_str()).collect();
                notes.push(format!("warning: anti-cheat found ({})", kinds.join(", ")));
            }
            m.push(Message::Topo(TopoMsg::OptionValue {
                set: format!("{}={}", o.option.id, v.value.id),
                status: variant_status(v.value.status),
                title: escape::text(&v.value.title).into_owned(),
                note: (!notes.is_empty()).then(|| notes.join("; ")),
            }));
        }
    }
    for i in &r.issues {
        m.push(Message::Topo(TopoMsg::Issue {
            id: i.issue.id.to_string(),
            applies: i.when.as_str(),
            title: escape::text(&i.issue.title).into_owned(),
        }));
        if i.variants.is_empty() {
            m.push(Message::Topo(TopoMsg::NoKnownFix));
        }
        for v in &i.variants {
            let mut notes = Vec::new();
            if let Some(why) = &v.refused {
                notes.push(why.to_string());
            }
            if !v.warned.is_empty() {
                let kinds: Vec<&str> = v.warned.iter().map(|k| k.as_str()).collect();
                notes.push(format!("warning: anti-cheat found ({})", kinds.join(", ")));
            }
            m.push(Message::Topo(TopoMsg::Variant {
                pick: format!("{}/{}", i.issue.id, v.variant.id),
                status: variant_status(v.variant.status),
                kind: match v.variant.kind {
                    Kind::Fix => "fix",
                    Kind::Enhancement => "enhancement",
                },
                note: (!notes.is_empty()).then(|| notes.join("; ")),
            }));
        }
    }
    m
}

fn variant_status(s: VariantStatus) -> &'static str {
    match s {
        VariantStatus::Verified => "verified",
        VariantStatus::Reported => "reported",
        VariantStatus::Unverified => "unverified",
    }
}

/// The user's own settings in Rerun's words (ADR 0029): every value is of a closed set, every
/// flag of the token form `[A-Z0-9_]`.
fn manual_text(m: &Manual, resolved: Option<MethodSpec>) -> String {
    let mut parts: Vec<String> = Vec::new();
    // Slice E-1b: without a Topo the default method is `direct`, and the plan names the main
    // executable.
    let default = if m.exe.is_some() {
        "the default"
    } else {
        "the Topo's"
    };
    if let Some(e) = &m.exe {
        parts.push(format!(
            "main executable {}",
            escape::path(e.main_exe.as_str())
        ));
    }
    if let Some(l) = &m.launch {
        // Security F5 of E-1a: the method as resolved, also when it is the Topo's.
        parts.push(match (l.method, resolved) {
            (Some(ManualMethod::Direct), _) => "method direct".to_owned(),
            (Some(ManualMethod::Watch), _) => "method watch".to_owned(),
            (None, Some(r)) => format!("method {} ({default})", method(r)),
            (None, None) => format!("{default} launch method"),
        });
        if let Some(s) = &l.start {
            parts.push(format!("start {}", escape::path(s.as_str())));
        }
        if let Some(c) = &l.cpu {
            parts.push(format!("cpu {}", cpu_text(c)));
        }
        // ADR 0033: the pick as `--cpus` takes it, and the layout it is bound to.
        if let Some(k) = &l.pick {
            let list = rerun_core::prim::launch_method::processor_ranges(
                k.processors
                    .iter()
                    .fold(0u64, |m, i| m | (1u64 << (i & 63))),
            );
            parts.push(format!(
                "cpus {}{list} (mode {}, only on processor layout {})",
                if k.group == 0 {
                    String::new()
                } else {
                    format!("{}:", k.group)
                },
                match k.mode {
                    Some(ModeSpec::Soft) => "soft",
                    Some(ModeSpec::Hard) | None => "hard",
                },
                k.layout.0
            ));
        }
        if let Some(p) = l.priority {
            parts.push(format!(
                "priority {}",
                match p {
                    PrioritySpec::Normal => "normal",
                    PrioritySpec::AboveNormal => "above_normal",
                    PrioritySpec::High => "high",
                }
            ));
        }
    }
    if !m.layers.is_empty() {
        let t: Vec<&str> = m.layers.iter().map(|t| t.as_str()).collect();
        parts.push(format!("compatibility flags {}", t.join(" ")));
    }
    parts.join(", ")
}

/// A CPU rule as `<field>=<value>` pairs, in the order of `--cpu`.
fn cpu_text(c: &CpuRuleSpec) -> String {
    let mut f: Vec<String> = Vec::new();
    if let Some(n) = c.max_threads {
        f.push(format!("max_threads={n}"));
    }
    if let Some(b) = c.smt {
        f.push(format!("smt={b}"));
    }
    if let Some(b) = c.single_l3 {
        f.push(format!("single_l3={b}"));
    }
    if let Some(p) = c.prefer {
        f.push(
            match p {
                PreferSpec::Performance => "prefer=performance",
                PreferSpec::Any => "prefer=any",
            }
            .to_owned(),
        );
    }
    if let Some(PreferL3Spec::Largest) = c.prefer_l3 {
        f.push("prefer_l3=largest".to_owned());
    }
    if let Some(e) = c.exclude_first {
        f.push(
            match e {
                ExcludeFirstSpec::Thread => "exclude_first=thread",
                ExcludeFirstSpec::Core => "exclude_first=core",
            }
            .to_owned(),
        );
    }
    if let Some(m) = c.mode {
        f.push(
            match m {
                ModeSpec::Hard => "mode=hard",
                ModeSpec::Soft => "mode=soft",
            }
            .to_owned(),
        );
    }
    f.join(",")
}

/// Where a part of the launch profile comes from, in Rerun's words.
fn from_text(f: &PartFrom) -> String {
    match f {
        PartFrom::Fix(p) => format!("from fix {}/{}", p.issue, p.variant),
        PartFrom::Option(c) => format!("from option {}={}", c.option, c.value),
        PartFrom::Manual => "from Advanced (your own setting, not checked)".to_owned(),
        PartFrom::Kept(t) => format!("kept from transaction {t} (undo that one after this one)"),
    }
}

/// The parts of the launch profile a Topo plan writes, each with where it comes from, and what
/// every fallback of `rerun-launch` starts (ADR 0032 amendment P5-OE, "Preview text").
fn parts_lines(p: &LaunchParts) -> Vec<Message<'static>> {
    let mut m = vec![Message::Topo(TopoMsg::ProfileParts)];
    if let Some(f) = &p.rule {
        m.push(Message::Topo(TopoMsg::ProfilePart {
            part: "cpu limit and priority".to_owned(),
            from: from_text(f),
            path: None,
        }));
    }
    if let Some((exe, f)) = &p.run {
        m.push(Message::Topo(TopoMsg::ProfilePart {
            part: "run (rerun-launch starts it instead of Steam's program)".to_owned(),
            from: from_text(f),
            path: Some(escape::path(exe.as_str()).into_owned()),
        }));
    }
    if let Some((args, f)) = &p.args {
        m.push(Message::Topo(TopoMsg::ProfilePart {
            // The arguments hold only `- + _ . =`, letters and digits (`LaunchArg`).
            part: format!("args {}", args.join(" ")),
            from: from_text(f),
            path: None,
        }));
    }
    m.push(Message::Topo(TopoMsg::ProfileFallback {
        run: p.run.is_some(),
        rule: p.rule.is_some(),
        args: p.args.is_some(),
        start: escape::path(p.start.as_str()).into_owned(),
    }));
    m
}

fn warning_text(w: &Warning) -> String {
    match w {
        Warning::KeptAntiCheat { txn, step } => format!(
            "warning: anti-cheat found; the launch profile keeps the {} part of transaction \
             {txn}, at your own risk",
            step.as_str()
        ),
        Warning::ReplacesRule { txn } => format!(
            "warning: this plan's cpu limit and priority would replace those of transaction \
             {txn}; undoing this plan brings them back"
        ),
        Warning::ManualAntiCheat { step } => format!(
            "warning: anti-cheat found; {} of your own settings is planned, at your own risk",
            step.as_str()
        ),
        Warning::OptionAntiCheat {
            option,
            value,
            step,
        } => format!(
            "warning: {option}={value}: anti-cheat found; {} is planned, at your own risk",
            step.as_str()
        ),
        Warning::NeedsRetest => "warning: this Topo is marked to be tested again".to_owned(),
        Warning::WhenUnknown { issue } => format!(
            "warning: issue {issue}: a condition could not be checked on this system; planned \
             because you picked it"
        ),
        Warning::AntiCheat {
            issue,
            variant,
            step,
        } => format!(
            "warning: {issue}/{variant}: anti-cheat found; {} is planned, at your own risk",
            step.as_str()
        ),
        Warning::SteamInput { issue } => format!(
            "hint: issue {issue}: turn on Steam Input for this game in Steam (Rerun changes \
             nothing)"
        ),
        Warning::RequiresGpu { package, needs } => format!(
            "warning: package {package} needs {}; Rerun does not check it, the game may not \
             start without it",
            match needs {
                GpuRequirement::Vulkan => "a Vulkan driver for the graphics card",
            }
        ),
        Warning::SmartAppControl { state } => format!(
            "warning: Smart App Control {}decides per file whether the patched executable may \
             run. If the game then does not start (error 0x11c7 / 4551, \"An Application \
             Control policy has blocked this file\"), undo it with rerun revert <txn>, which \
             restores the original file bit for bit",
            match state {
                rerun_core::hw::SacState::Enforce => "is on and ",
                rerun_core::hw::SacState::Evaluation => {
                    "is in evaluation mode; once Windows turns it on, it "
                }
                _ => "is in a state Rerun cannot read; if it is on, it ",
            }
        ),
        Warning::SteamPerUserExe { exe } => format!(
            "warning: {} carries a Valve header: Steam likely built it for your account, so a \
             patched copy is a file no one else has. Smart App Control does not know it and is \
             likely to block it sooner or later, even if the game starts now; rerun revert \
             <txn> then restores the original file bit for bit",
            rerun_core::escape::path(exe.as_str())
        ),
        Warning::GpuPreferenceSet { exe, by } => match by {
            Some(t) => format!(
                "hint: the graphics preference of {} is High performance already, set by Rerun \
                 transaction {t}; nothing to do (reverting that transaction takes it back)",
                rerun_core::escape::path(exe.as_str())
            ),
            None => format!(
                "hint: the graphics preference of {} is High performance already; nothing to do",
                rerun_core::escape::path(exe.as_str())
            ),
        },
        Warning::SignedExe { exe } => format!(
            "warning: {} is digitally signed; the patch makes the signature invalid (the revert \
             restores it)",
            rerun_core::escape::path(exe.as_str())
        ),
    }
}

/// A Topo heading.
fn heading(t: &Topo) -> Message<'static> {
    Message::Topo(TopoMsg::Heading {
        id: t.id.to_string(),
        rev: t.rev,
        status: status(t.status),
        title: escape::text(&t.title).into_owned(),
    })
}

/// The retired Topos of the app, listed before anything else.
fn retired_lines(retired: &[Topo]) -> Vec<Message<'static>> {
    retired
        .iter()
        .map(|t| {
            Message::Topo(TopoMsg::Retired {
                id: t.id.to_string(),
                rev: t.rev,
                title: escape::text(&t.title).into_owned(),
            })
        })
        .collect()
}

/// The set-aside Topos of the app (ADR 0024 amendment "Forward compatibility" §10): ID and
/// reason escaped, they come from the signed entry.
fn aside_lines(aside: &[Aside]) -> Vec<Message<'static>> {
    aside
        .iter()
        .map(|a| {
            Message::Topo(TopoMsg::Aside {
                id: escape::text(a.id.as_str()).into_owned(),
                newer: a.why.needs_newer(),
                why: crate::index::aside_why(a),
            })
        })
        .collect()
}

/// The lines of the retired Topos and what one Topo gave; a lookup that found no single Topo
/// is written to stdout here and ends with `exit`.
fn one<R, W: Write, E: Write>(
    lookup: Lookup<R>,
    app_id: u32,
    exit: Exit,
    out: &mut Out<W>,
    err: &mut Out<E>,
) -> Result<(Vec<Message<'static>>, R), Exit> {
    let (retired, aside, found) = match lookup {
        Lookup::NoIndex => {
            let _ = out.line(&Message::Topo(TopoMsg::NoIndex));
            return Err(exit);
        }
        Lookup::NoTopo { seq, aside } if aside.is_empty() => {
            let _ = out.line(&Message::Topo(TopoMsg::NoTopo { app_id, seq }));
            return Err(exit);
        }
        // Only set-aside Topos: named with why; a `--pick` is refused (exit 3).
        Lookup::NoTopo { seq, aside } => {
            let mut lines = vec![Message::Topo(TopoMsg::NoUsableTopo {
                app_id,
                seq: Some(seq),
            })];
            lines.extend(aside_lines(&aside));
            return Err(print(out, err, &lines, exit));
        }
        Lookup::Read {
            retired,
            aside,
            found,
        } => (retired, aside, found),
    };
    let mut lead = retired_lines(&retired);
    lead.extend(aside_lines(&aside));
    match found {
        Found::One(r) => return Ok((lead, r)),
        // Only retired and set-aside Topos: nothing to match, as for only set-aside ones.
        Found::NoMatch(live) if live.is_empty() && !aside.is_empty() => {
            lead.push(Message::Topo(TopoMsg::NoUsableTopo { app_id, seq: None }));
        }
        Found::NoMatch(live) => {
            for (t, g) in &live {
                lead.push(heading(t));
                lead.extend(exe_lines(g));
            }
            lead.push(Message::Topo(TopoMsg::NoMatch));
        }
        Found::Several(ids) => lead.push(Message::Topo(TopoMsg::Several {
            ids: ids.join(", "),
        })),
    }
    Err(print(out, err, &lead, exit))
}

/// `lines` on stdout, then `exit`; a write error other than a closed pipe is fatal.
fn print<W: Write, E: Write>(
    out: &mut Out<W>,
    err: &mut Out<E>,
    lines: &[Message<'_>],
    exit: Exit,
) -> Exit {
    out.lines(lines)
        .and_then(|()| out.flush())
        .map_or_else(|e| crate::out::failed(err, e), |()| exit)
}

/// A lookup that stopped, on stderr: exit 3.
fn refusal<W: Write, E: Write>(out: &mut Out<W>, err: &mut Out<E>, r: GameRefusal) -> Exit {
    match r {
        GameRefusal::Index(e) => {
            let _ = err.line(&Message::Index(IndexMsg::Refused { error: shown(&e) }));
            Exit::Refused
        }
        GameRefusal::Game(e) => game_open(err, e),
        GameRefusal::Engine(e) => failed(out, err, &[], &e.to_string()),
    }
}

/// The engine or a planner refused: `lines` on stdout, the reason on stderr, exit 3.
fn failed<W: Write, E: Write>(
    out: &mut Out<W>,
    err: &mut Out<E>,
    lines: &[Message<'_>],
    why: &str,
) -> Exit {
    let _ = out.lines(lines).and_then(|()| out.flush());
    fail(
        err,
        TxnMsg::PlanFailed {
            error: escape::text(why).into_owned(),
        },
        Exit::Refused,
    )
}

/// `rerun plan <app-id>` (module docs).
/// `sel` with its own pick of processors bound to the layout of this PC (`None`: no pick);
/// `Err`: why the layout cannot be read (raw).
fn bind_pick(host: &Host<'_>, sel: &Selection) -> Result<Option<Selection>, String> {
    let Some(m) = &sel.manual else {
        return Ok(None);
    };
    if m.launch.as_ref().is_none_or(|l| l.pick.is_none()) {
        return Ok(None);
    }
    let t = host.sys.topology().read().map_err(|e| e.to_string())?;
    let layout = flow::cpu_layout(&t).map_err(|e| e.to_string())?;
    let mut s = sel.clone();
    if let Some(p) = s
        .manual
        .as_mut()
        .and_then(|m| m.launch.as_mut())
        .and_then(|l| l.pick.as_mut())
    {
        p.layout = rerun_core::prim::LayoutText(layout);
    }
    Ok(Some(s))
}

pub fn plan<W: Write, E: Write>(
    host: &Host<'_>,
    app_id: u32,
    sel: &Selection,
    dry_run: bool,
    out: &mut Out<W>,
    err: &mut Out<E>,
) -> Exit {
    match run(host, app_id, sel, dry_run, out, err) {
        Ok(e) | Err(e) => e,
    }
}

fn run<W: Write, E: Write>(
    host: &Host<'_>,
    app_id: u32,
    sel: &Selection,
    dry_run: bool,
    out: &mut Out<W>,
    err: &mut Out<E>,
) -> Result<Exit, Exit> {
    let g = flow::guard(host.env()).map_err(|x| gate(err, x))?;
    // ADR 0033 (security L1): `--cpus` is bound to the processor layout read now, after the
    // form, the app ID and the guard.
    let bound;
    let sel = match bind_pick(host, sel) {
        Ok(None) => sel,
        Ok(Some(s)) => {
            bound = s;
            &bound
        }
        Err(why) => {
            let _ = err.lines(&[Message::PickNoLayout {
                why: escape::text(&why).into_owned(),
            }]);
            return Ok(Exit::Refused);
        }
    };
    if sel.picks.is_empty() && sel.choices.is_empty() && sel.manual.is_none() {
        // The report: nothing is stored, nothing created.
        let v = flow::game(&g, app_id).map_err(|r| refusal(out, err, r))?;
        let (mut m, mv) = match one(v.lookup, app_id, Exit::Report, out, err) {
            Ok(x) => x,
            Err(exit) => return Ok(exit),
        };
        m.extend(report_lines(&mv.report, &mv.read));
        m.push(Message::Blank);
        m.push(Message::Topo(TopoMsg::PickHint));
        if !mv.report.options.is_empty() {
            m.push(Message::Topo(TopoMsg::SetHint));
        }
        return Ok(print(out, err, &m, Exit::Report));
    }
    // ADR 0029 slice E-1b: own settings that name the executable are for a game without a
    // matched Topo.
    if let Some(m) = sel.manual.as_ref().filter(|m| m.exe.is_some()) {
        return own(host, g, app_id, m, dry_run, out, err);
    }
    let lookup = flow::plan(&g, app_id, sel).map_err(|r| refusal(out, err, r))?;
    // ADR 0029 slice E-1b: own settings for a game without a matched Topo need `--exe`; the
    // executables to choose from are listed.
    let no_topo = matches!(
        &lookup,
        Lookup::NoIndex
            | Lookup::NoTopo { .. }
            | Lookup::Read {
                found: Found::NoMatch(_),
                ..
            }
    );
    let (lead, picked) = match one(lookup, app_id, Exit::Refused, out, err) {
        Ok(x) => x,
        Err(exit) => {
            if no_topo && sel.manual.is_some() {
                let mut m = vec![Message::Topo(TopoMsg::ManualNeedsExe)];
                // The game folder may not open (not installed): the line above stands alone.
                if let Ok(v) = flow::candidates(&g, app_id) {
                    m.extend(candidate_lines(&v.candidates));
                    m.extend(steam_start_line(&v.steam_start, None));
                }
                return Ok(print(out, err, &m, exit));
            }
            return Ok(exit);
        }
    };
    let t = &picked.topo;
    let mut before = vec![heading(t)];
    match picked.planned {
        // The lines of the retired Topos are not shown with a refusal.
        Err(e) => Err(failed(out, err, &before, &e.to_string())),
        Ok(p) => {
            before.push(Message::Topo(TopoMsg::Source {
                id: t.id.to_string(),
                rev: t.rev,
                index: hex(&picked.index),
            }));
            if !sel.choices.is_empty() {
                let set: Vec<String> = sel
                    .choices
                    .iter()
                    .map(|c| format!("{}={}", c.option, c.value))
                    .collect();
                before.push(Message::Topo(TopoMsg::Choices {
                    set: set.join(", "),
                }));
            }
            if let Some(m) = &sel.manual {
                before.push(Message::Topo(TopoMsg::Manual {
                    set: manual_text(m, p.parts().map(|x| x.method)),
                }));
            }
            before.extend(p.warnings().iter().map(|w| {
                Message::Topo(TopoMsg::Warning {
                    text: warning_text(w),
                })
            }));
            if let Some(parts) = p.parts() {
                before.extend(parts_lines(parts));
            }
            before.push(Message::Blank);
            let mut all = lead;
            all.extend(before);
            show_and_store(host, g, p, &all, dry_run, out, err)
        }
    }
}

/// The executables a user may name for a game without a matched Topo (slice E-1b).
fn candidate_lines(c: &Candidates) -> Vec<Message<'static>> {
    let mut m = vec![Message::Topo(TopoMsg::Candidates {
        complete: c.complete,
        none: c.exes.is_empty(),
    })];
    m.extend(c.exes.iter().map(|e| {
        Message::Topo(TopoMsg::Candidate {
            role: e.role.to_string(),
            arch: match e.arch {
                Arch::X86 => "x86",
                Arch::X64 => "x64",
            },
            main: e.main,
            path: escape::path(e.path.as_str()).into_owned().to_string(),
        })
    }));
    m
}

/// What the last start says about Steam's launch entry (ADR 0029, S5), unless it names the
/// start of this plan (`planned`).
fn steam_start_line(s: &SteamStart, planned: Option<&RelPath>) -> Option<Message<'static>> {
    match s {
        SteamStart::Unknown => None,
        SteamStart::Candidate(p) if planned.is_some_and(|x| x == p) => None,
        SteamStart::Candidate(p) => Some(Message::Topo(TopoMsg::SteamStartCandidate {
            path: escape::path(p.as_str()).into_owned().to_string(),
        })),
        // Escaped by the core already (untrusted).
        SteamStart::NotCandidate(name) => Some(Message::Topo(TopoMsg::SteamStartUnknown {
            name: name.clone(),
        })),
    }
}

/// `rerun plan <app-id> --exe <path> …`: own settings for a game without a matched Topo (ADR
/// 0029, slice E-1b), then the same preview and storage as every plan.
fn own<W: Write, E: Write>(
    host: &Host<'_>,
    g: flow::Guarded<'_>,
    app_id: u32,
    m: &Manual,
    dry_run: bool,
    out: &mut Out<W>,
    err: &mut Out<E>,
) -> Result<Exit, Exit> {
    let o = match flow::plan_own(&g, app_id, m).map_err(|r| refusal(out, err, r))? {
        flow::OwnLookup::Own(o) => *o,
        // A matched Topo names the executables: the engine's words, no heading.
        flow::OwnLookup::Topo => {
            return Err(failed(out, err, &[], &EngineError::ManualExe.to_string()));
        }
        // Review N2 of E-1b: a damaged index is said as such.
        flow::OwnLookup::Several(ids) => {
            let m = [Message::Topo(TopoMsg::Several {
                ids: ids.join(", "),
            })];
            return Err(print(out, err, &m, Exit::Refused));
        }
    };
    let mut before = Vec::new();
    match o.planned {
        Err(e) => {
            // A name that is not a candidate: the heading and the ones to choose from.
            if matches!(
                &e,
                flow::PlanRefusal::Engine(x) if matches!(**x, EngineError::NotCandidate { .. })
            ) {
                before.push(Message::Topo(TopoMsg::OwnHeading { app_id }));
                before.extend(candidate_lines(&o.candidates));
            }
            before.extend(steam_start_line(&o.steam_start, None));
            Err(failed(out, err, &before, &e.to_string()))
        }
        Ok(p) => {
            before.push(Message::Topo(TopoMsg::OwnHeading { app_id }));
            // The selection as recorded (the executables in their stored spelling), with the
            // start the profile gets when none was given (the live profile's, else --exe).
            let mut shown = p.preview().manual.clone().unwrap_or_else(|| m.clone());
            let planned = p.parts().map(|x| x.start.clone());
            if let (Some(l), Some(s)) = (shown.launch.as_mut(), &planned)
                && l.start.is_none()
            {
                l.start = Some(s.clone());
            }
            before.push(Message::Topo(TopoMsg::Manual {
                set: manual_text(&shown, p.parts().map(|x| x.method)),
            }));
            before.extend(steam_start_line(&o.steam_start, planned.as_ref()));
            before.extend(p.warnings().iter().map(|w| {
                Message::Topo(TopoMsg::Warning {
                    text: warning_text(w),
                })
            }));
            if let Some(parts) = p.parts() {
                before.extend(parts_lines(parts));
            }
            before.push(Message::Blank);
            show_and_store(host, g, p, &before, dry_run, out, err)
        }
    }
}

#[cfg(test)]
mod warning_tests {
    use rerun_core::hw::SacState;
    use rerun_core::path::RelPath;
    use rerun_core::topo::Warning;

    use super::warning_text;

    /// P4-13: every Smart App Control warning names the block and the way back; the Valve
    /// header warning names the executable and the way back.
    #[test]
    fn smart_app_control_warnings_name_the_way_back() {
        let back = "rerun revert <txn>, which restores the original file bit for bit";
        for (state, lead) in [
            (
                SacState::Enforce,
                "Smart App Control is on and decides per file",
            ),
            (
                SacState::Evaluation,
                "is in evaluation mode; once Windows turns it on",
            ),
            (SacState::Unknown, "a state Rerun cannot read; if it is on"),
        ] {
            let t = warning_text(&Warning::SmartAppControl { state });
            assert!(t.starts_with("warning: "), "{t}");
            assert!(t.contains(lead), "{t}");
            assert!(t.contains("0x11c7 / 4551"), "{t}");
            assert!(t.contains(back), "{t}");
        }
        let t = warning_text(&Warning::SteamPerUserExe {
            exe: RelPath::parse(r"pc\mafia2.exe").unwrap(),
        });
        assert!(t.contains(r"pc\mafia2.exe carries a Valve header"), "{t}");
        assert!(t.contains("likely to block it sooner or later"), "{t}");
        assert!(t.contains("restores the original file bit for bit"), "{t}");
    }
}

#[cfg(test)]
mod parts_tests {
    use rerun_core::journal::TxnId;
    use rerun_core::path::RelPath;
    use rerun_core::plan::{Choice, Pick};
    use rerun_core::topo::{LaunchParts, PartFrom};

    use super::parts_lines;

    fn lines(p: &LaunchParts) -> Vec<String> {
        parts_lines(p).iter().map(ToString::to_string).collect()
    }

    /// ADR 0032 amendment P5-OE (O-2b, review N1): each part with its origin, the path last;
    /// the fallback line says only what the profile has.
    #[test]
    fn the_parts_and_the_fallback_follow_the_profile() {
        let t: TxnId = "00000007-0000000000000001".parse().unwrap();
        let rel = |s: &str| RelPath::parse(s).unwrap();
        let all = LaunchParts {
            method: rerun_core::prim::MethodSpec::Direct,
            start: rel("FFLauncher.exe"),
            rule: Some(PartFrom::Kept(t)),
            run: Some((
                rel("game_dx9.exe"),
                PartFrom::Option(Choice {
                    option: "graphics-api".into(),
                    value: "dx9".into(),
                }),
            )),
            args: Some((
                vec!["-skipintro".into(), "+fov=1.2".into()],
                PartFrom::Fix(Pick {
                    issue: "intro".into(),
                    variant: "skip".into(),
                }),
            )),
        };
        assert_eq!(
            lines(&all),
            [
                "the launch profile, part by part:".to_owned(),
                format!(
                    "  cpu limit and priority, kept from transaction {t} (undo that one after \
                     this one)"
                ),
                "  run (rerun-launch starts it instead of Steam's program), from option \
                 graphics-api=dx9: game_dx9.exe"
                    .to_owned(),
                "  args -skipintro +fov=1.2, from fix intro/skip".to_owned(),
                "  whenever rerun-launch cannot use the profile (it is missing or invalid, \
                 Steam's path differs, Steam runs as administrator, or run cannot be started), \
                 it starts Steam's own command unchanged, without the rule and the arguments: \
                 FFLauncher.exe"
                    .to_owned(),
            ]
        );
        // Only `run`: nothing to be without.
        let run_only = LaunchParts {
            rule: None,
            args: None,
            ..all
        };
        assert_eq!(
            lines(&run_only).last().unwrap(),
            "  whenever rerun-launch cannot use the profile (it is missing or invalid, Steam's \
             path differs, Steam runs as administrator, or run cannot be started), it starts \
             Steam's own command unchanged: FFLauncher.exe"
        );
    }
}
