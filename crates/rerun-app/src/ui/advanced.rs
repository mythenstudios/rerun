//! The Advanced section of the game page in the window (ADR 0029, plan P5-OE "UI"): draws what
//! `vm::AdvancedVm` says and sends what the user did. The rules (what a field means, which one is
//! locked and why, what the form asks the worker to plan) are `vm::Form`'s; what the rule selects
//! on this PC is the core's, asked of the worker (`Job::Readout`) and shown as it answers. The
//! window computes nothing of it.
//!
//! The section is updated in place (rows of the models are set, never replaced), so the control
//! the user is on keeps the keyboard focus while the form redraws.

use super::generated::{
    AdvChoiceData, AdvGroupData, AdvSwitchData, AdvancedData, MapActionData, MapBlockData,
    MapCoreData, MapData, MapItemData, MapThreadData,
};
use super::write::parts;
use super::*;
use crate::vm::{
    ActionRender, AdvancedRender, BlockRender, CoreRender, Field, GroupRender, MapRender,
    ReadoutVm, SwitchRender, ThreadRender,
};
use rerun_core::prim::CpuRuleSpec;

fn switch(r: &SwitchRender) -> AdvSwitchData {
    AdvSwitchData {
        label: s(&r.label),
        desc: s(&r.desc),
        checked: r.checked,
        enabled: r.enabled,
        has_note: r.note.is_some(),
        note: r.note.as_ref().map(parts).unwrap_or_default(),
    }
}

fn choices(r: &GroupRender) -> Vec<AdvChoiceData> {
    r.choices
        .iter()
        .map(|c| AdvChoiceData {
            name: s(&c.name),
            label: shown(&c.label),
            checked: c.checked,
            enabled: c.enabled,
        })
        .collect()
}

/// Sets the rows of `old` that differ and keeps the model (so the elements stay); a model of
/// another length is replaced.
fn sync_rows<T: Clone + PartialEq + 'static>(old: &ModelRc<T>, new: Vec<T>) -> ModelRc<T> {
    if old.row_count() == new.len() {
        for (i, n) in new.into_iter().enumerate() {
            if old.row_data(i).as_ref() != Some(&n) {
                old.set_row_data(i, n);
            }
        }
        old.clone()
    } else {
        model(new)
    }
}

fn group(old: &AdvGroupData, r: &GroupRender) -> AdvGroupData {
    AdvGroupData {
        label: s(&r.label),
        choices: sync_rows(&old.choices, choices(r)),
        has_note: r.note.is_some(),
        note: r.note.as_ref().map(parts).unwrap_or_default(),
    }
}

fn action(a: &ActionRender) -> MapActionData {
    MapActionData {
        label: s(&a.label),
        name: s(&a.name),
        enabled: a.enabled,
    }
}

fn thread(t: &ThreadRender) -> MapThreadData {
    MapThreadData {
        pos: t.pos,
        label: s(&t.label),
        name: s(&t.name),
        desc: s(&t.desc),
        selected: t.selected,
        enabled: t.enabled,
        locked: t.locked,
        value: t.value,
        left: t.nav[0],
        right: t.nav[1],
        up: t.nav[2],
        down: t.nav[3],
    }
}

fn cores(old: &ModelRc<MapCoreData>, r: &[CoreRender]) -> ModelRc<MapCoreData> {
    let new = r
        .iter()
        .enumerate()
        .map(|(i, c)| MapCoreData {
            title: s(&c.title),
            kind: s(&c.kind),
            // The threads' model is kept when the core is (a click changes one row in place).
            threads: sync_rows(
                &old.row_data(i).map(|o| o.threads).unwrap_or_default(),
                c.threads.iter().map(thread).collect(),
            ),
        })
        .collect();
    sync_rows(old, new)
}

/// The cells of a block's grid: the block's cores, in reading order, handed to the cell that
/// holds them (the models of `old` are kept, so a click changes one row in place).
fn items(old: &ModelRc<MapItemData>, b: &BlockRender) -> ModelRc<MapItemData> {
    let mut from = 0usize;
    let new = b
        .items
        .iter()
        .enumerate()
        .map(|(i, it)| {
            let mine = &b.cores[from..from + it.cores];
            from += it.cores;
            MapItemData {
                row: i32::try_from(it.row).unwrap_or(0),
                col: i32::try_from(it.col).unwrap_or(0),
                span: i32::try_from(it.span).unwrap_or(1),
                title: s(&it.title),
                label: s(&it.label),
                cores: cores(&old.row_data(i).map(|o| o.cores).unwrap_or_default(), mine),
            }
        })
        .collect();
    sync_rows(old, new)
}

/// The map as the window shows it: the models of `old` are kept at every level, so the processor
/// the user is on keeps the keyboard focus while the map redraws.
fn map(old: &MapData, r: &MapRender) -> MapData {
    let blocks = r
        .blocks
        .iter()
        .enumerate()
        .map(|(i, b)| MapBlockData {
            group_title: b.group_title.as_deref().map(s).unwrap_or_default(),
            die_title: b.die_title.as_deref().map(s).unwrap_or_default(),
            title: s(&b.title),
            label: s(&b.label),
            tag: b.tag.as_deref().map(s).unwrap_or_default(),
            only: action(&b.only),
            only_value: b.only_value,
            items: items(
                &old.blocks.row_data(i).map(|o| o.items).unwrap_or_default(),
                b,
            ),
        })
        .collect();
    MapData {
        heading: s(&r.heading),
        intro: s(&r.intro),
        name: r.name.as_deref().map(s).unwrap_or_default(),
        legend: r.legend.as_deref().map(s).unwrap_or_default(),
        names_note: r.names_note.as_deref().map(s).unwrap_or_default(),
        notes: s(r.notes.join(" ")),
        actions_label: s(&r.actions_label),
        all: action(&r.all),
        none: action(&r.none),
        one_per_core: action(&r.one_per_core),
        has_only_p: r.only_p.is_some(),
        only_p: r.only_p.as_ref().map(action).unwrap_or_default(),
        from_rule: action(&r.from_rule),
        blocks: sync_rows(&old.blocks, blocks),
        tab_stop: r.tab_stop,
        first: r.first,
        last: r.last,
    }
}

/// The section as the window shows it: `old` is the data it has (its models are kept),
/// `readout` what the rule selects on this PC (or a local word), `undo_card` the card of the
/// change a cleared form would mean taking back (-1: none).
pub(super) fn data(
    old: &AdvancedData,
    r: &AdvancedRender,
    readout: Option<&ReadoutVm>,
    undo_card: i32,
) -> AdvancedData {
    let start = r.start.as_ref();
    AdvancedData {
        available: r.available,
        name: s(&r.name),
        title: s(&r.title),
        intro: s(&r.intro),
        active: r.active.as_deref().map(s).unwrap_or_default(),
        unavailable: r.unavailable.as_deref().map(s).unwrap_or_default(),
        cpu_heading: s(&r.cpu_heading),
        pick_mode: r.pick_mode,
        cpu_mode: group(&old.cpu_mode, &r.cpu_mode),
        has_map: r.map.is_some(),
        map: r.map.as_ref().map(|m| map(&old.map, m)).unwrap_or_default(),
        has_launch_note: r.launch_note.is_some(),
        launch_note: r.launch_note.as_ref().map(parts).unwrap_or_default(),
        threads_label: s(&r.threads.label),
        threads_value: s(&r.threads.value),
        threads_less: s(&r.threads.less),
        threads_more: s(&r.threads.more),
        threads_less_on: r.threads.less_on,
        threads_more_on: r.threads.more_on,
        smt: switch(&r.smt),
        l3: switch(&r.l3),
        has_prefer: r.prefer.is_some(),
        prefer: r
            .prefer
            .as_ref()
            .map(|g| group(&old.prefer, g))
            .unwrap_or_default(),
        exclude: group(&old.exclude, &r.exclude),
        mode: group(&old.mode, &r.mode),
        method: group(&old.method, &r.method),
        priority: group(&old.priority, &r.priority),
        flags_label: s(&r.flags_label),
        flags: sync_rows(&old.flags, r.flags.iter().map(switch).collect()),
        has_flags_note: r.flags_note.is_some(),
        flags_note: r.flags_note.as_ref().map(parts).unwrap_or_default(),
        has_start: start.is_some(),
        start: start.map(|g| group(&old.start, g)).unwrap_or_default(),
        start_desc: s(&r.start_desc),
        has_main: r.main.is_some(),
        main: r
            .main
            .as_ref()
            .map(|g| group(&old.main, g))
            .unwrap_or_default(),
        main_desc: s(&r.main_desc),
        more: r.more.as_deref().map(s).unwrap_or_default(),
        has_steam: r.steam.is_some(),
        steam_prefix: r.steam.as_ref().map(|x| s(&x.prefix)).unwrap_or_default(),
        steam_name: r.steam.as_ref().map(|x| shown(&x.name)).unwrap_or_default(),
        steam_take: r
            .steam
            .as_ref()
            .and_then(|x| x.take.as_deref())
            .map(s)
            .unwrap_or_default(),
        steam_limit: r
            .steam
            .as_ref()
            .and_then(|x| x.limit.as_deref())
            .map(s)
            .unwrap_or_default(),
        has_problem: r.problem.is_some(),
        problem: r.problem.as_ref().map(parts).unwrap_or_default(),
        replaces: r.replaces.as_deref().map(s).unwrap_or_default(),
        undo_hint: r
            .undo_hint
            .as_ref()
            .map(|(h, _, _)| s(h))
            .unwrap_or_default(),
        undo_label: r
            .undo_hint
            .as_ref()
            .map(|(_, b, _)| s(b))
            .unwrap_or_default(),
        undo_card,
        read_title: s(&r.read_title),
        readout: readout.map(|x| s(&x.line)).unwrap_or_default(),
        readout_detail: readout
            .and_then(|x| x.detail.as_ref())
            .map(shown)
            .unwrap_or_default(),
        readout_note: readout
            .and_then(|x| x.note.as_deref())
            .map(s)
            .unwrap_or_default(),
    }
}

/// What the readout shows now: the worker's answer for the current rule, else the local word
/// (no rule, or a fix's rule instead), else nothing yet.
fn readout_now(st: &State, page: &GameVm) -> Option<ReadoutVm> {
    match st.selection.readout_rule(page) {
        Some((rule, _)) => st
            .readout
            .as_ref()
            .filter(|(r, _)| *r == rule)
            .map(|(_, v)| v.clone()),
        None => st.selection.readout_local(page),
    }
}

/// Draws the section for the current selection; when the rule changed, words what it selects
/// here from the topology the worker sent (the core's pure `flow::rule_view`), or asks the worker
/// while none has come yet. Called after every change of the selection.
pub(super) fn refresh(ui: &AppWindow, st: &mut State) {
    let Some(page) = st.page.clone() else {
        return;
    };
    match st.selection.readout_rule(&page) {
        Some((rule, bitness)) => {
            let fresh = st.readout.as_ref().is_some_and(|(r, _)| *r == rule);
            if fresh {
                // Worded already.
            } else if let Some(topo) = &st.topology {
                let view = rerun_core::flow::rule_view(topo, &rule, bitness);
                let names = crate::vm::names_of(topo, st.facts.as_ref());
                st.readout = Some((rule, crate::vm::readout(&view, st.lang, names.as_ref())));
                st.readout_asked = None;
            } else if st.readout_asked != Some(rule) {
                st.readout_asked = Some(rule);
                st.worker.send(Job::Readout { rule, bitness });
            }
        }
        None => {
            st.readout = None;
            st.readout_asked = None;
        }
    }
    show(ui, st);
}

/// Draws the section from the state (no job).
pub(super) fn show(ui: &AppWindow, st: &State) {
    let Some(page) = &st.page else {
        return;
    };
    let render = st.selection.advanced(page);
    let readout = readout_now(st, page);
    let undo = render.undo_hint.as_ref().map(|(_, _, t)| *t);
    let mut g = ui.get_game();
    g.advanced = data(
        &g.advanced,
        &render,
        readout.as_ref(),
        super::write::undo_card(page, undo),
    );
    ui.set_game(g);
}

/// The answer of the worker: kept only for the rule the section asks about now.
pub(super) fn answered(ui: &AppWindow, st: &mut State, rule: CpuRuleSpec, v: ReadoutVm) {
    if st.readout_asked == Some(rule) {
        st.readout_asked = None;
    }
    st.readout = Some((rule, v));
    show(ui, st);
}

/// A click on a field of the section: the rules are `vm::Form`'s, the window only asks; the one
/// selection is planned again.
pub(super) fn edited(ui: &AppWindow, st: &mut State, field: i32, value: i32) {
    let (Some(page), Some(f)) = (st.page.clone(), Field::from_ui(field, value)) else {
        return;
    };
    st.selection.edit(&page, f);
    super::write::show_selection(ui, st);
    super::write::plan_selection(ui, st);
}
