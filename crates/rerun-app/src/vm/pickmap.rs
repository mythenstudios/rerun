//! The map of the processors of the Advanced section (ADR 0033, plan P5-CPUMAP slice K-3), pure:
//! what a click or a quick pick does to a pick ([`act`]) and what the map shows ([`render`]).
//! The core's [`CpuMapView`] says what this PC has (cache groups, cores with their logical
//! processors, kinds, what a 32-bit program cannot use); nothing here reads a system.
//!
//! A pick is one processor group and a set of indices within it ([`Sel`]). While a pick holds
//! processors of one group, the processors of the other groups are locked (a pick has one group;
//! clearing it unlocks them), and a 32-bit program's processors from 32 on are locked with the
//! reason. LP E-cores can be picked (user decision D2 b), marked "power-saving cores".
//!
//! The keyboard model is computed here too: every logical processor has a flat position in
//! reading order (cache group, core, thread) and the position the arrow keys lead to, so the
//! window only forwards the key and the model is tested without a window. A core row of a cache
//! group has at most [`MAP_COLS`] cores, which is the grid the window draws.

use std::collections::BTreeSet;

use rerun_core::flow::{BlockKind, CoreKind, CpuMapView, MapBlock, MapCore, MapGroup, ThreadLock};

use crate::text::{KindWord, Lang, Msg, t};

/// Cores per row of a cache group in the window's grid (and in the arrow keys' model).
pub const MAP_COLS: usize = 8;

/// The processors of a pick: one processor group and the indices within it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Sel {
    /// The processor group (0 while nothing is picked).
    pub group: u16,
    /// The indices within the group; empty: nothing is picked.
    pub set: BTreeSet<u8>,
}

/// What a click or a quick pick does.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PickAction {
    /// One logical processor, flipped.
    Toggle {
        /// Its processor group.
        group: u16,
        /// Its index within the group.
        index: u8,
    },
    /// Every logical processor of the group.
    All,
    /// Nothing.
    Clear,
    /// Only the logical processors of one cache group.
    Block {
        /// Its processor group.
        group: u16,
        /// Its cache group.
        llc: u32,
    },
    /// One logical processor per core.
    OnePerCore,
    /// Only the performance cores (both threads).
    OnlyPerformance,
}

fn groups_of(map: &CpuMapView) -> impl Iterator<Item = &MapGroup> {
    map.groups.iter()
}

/// The group a quick pick works on: the group of the pick, else the first group of the PC.
fn target(map: &CpuMapView, cur: &Sel) -> Option<u16> {
    if cur.set.is_empty() {
        map.groups.first().map(|g| g.group)
    } else {
        Some(cur.group)
    }
}

fn pickable(map: &CpuMapView, group: u16, f: impl Fn(&MapBlock, &MapCore) -> bool) -> Sel {
    let mut set = BTreeSet::new();
    for g in groups_of(map).filter(|g| g.group == group) {
        for b in &g.blocks {
            for c in b.cores.iter().filter(|c| f(b, c)) {
                set.extend(
                    c.threads
                        .iter()
                        .filter(|t| t.locked.is_none())
                        .map(|t| t.index),
                );
            }
        }
    }
    norm(group, set)
}

fn norm(group: u16, set: BTreeSet<u8>) -> Sel {
    Sel {
        group: if set.is_empty() { 0 } else { group },
        set,
    }
}

/// The pick after `action` on `cur` (module docs); `cur` itself when the action does nothing (a
/// locked processor, a processor of another group, a group that is not there).
pub fn act(map: &CpuMapView, cur: &Sel, action: PickAction) -> Sel {
    match action {
        PickAction::Toggle { group, index } => {
            let thread = groups_of(map)
                .filter(|g| g.group == group)
                .flat_map(|g| &g.blocks)
                .flat_map(|b| &b.cores)
                .flat_map(|c| &c.threads)
                .find(|t| t.index == index);
            match thread {
                Some(t) if t.locked.is_none() && (cur.set.is_empty() || cur.group == group) => {
                    let mut set = cur.set.clone();
                    if !set.remove(&index) {
                        set.insert(index);
                    }
                    norm(group, set)
                }
                _ => cur.clone(),
            }
        }
        PickAction::Clear => Sel::default(),
        PickAction::All => {
            target(map, cur).map_or_else(|| cur.clone(), |g| pickable(map, g, |_, _| true))
        }
        PickAction::Block { group, llc } => {
            if !cur.set.is_empty() && cur.group != group {
                return cur.clone();
            }
            pickable(map, group, |b, _| b.llc == llc)
        }
        PickAction::OnlyPerformance => target(map, cur).map_or_else(
            || cur.clone(),
            |g| {
                pickable(map, g, |b, c| {
                    b.kind == BlockKind::Normal && c.kind == CoreKind::Performance
                })
            },
        ),
        PickAction::OnePerCore => {
            let Some(group) = target(map, cur) else {
                return cur.clone();
            };
            // A pick is thinned to one thread per core; with nothing picked, every core except
            // the power-saving ones gets its first thread.
            let thin = !cur.set.is_empty();
            let mut set = BTreeSet::new();
            for g in groups_of(map).filter(|g| g.group == group) {
                for b in &g.blocks {
                    if !thin && b.kind == BlockKind::LowPower {
                        continue;
                    }
                    for c in &b.cores {
                        let first = c
                            .threads
                            .iter()
                            .filter(|t| t.locked.is_none() && (!thin || cur.set.contains(&t.index)))
                            .map(|t| t.index)
                            .min();
                        set.extend(first);
                    }
                }
            }
            norm(group, set)
        }
    }
}

/// The word of a core kind.
fn word(k: CoreKind) -> KindWord {
    match k {
        CoreKind::Plain => KindWord::Plain,
        CoreKind::Performance => KindWord::Performance,
        CoreKind::Efficient => KindWord::Efficient,
        CoreKind::LowPower => KindWord::LowPower,
    }
}

// ---------- what the map shows ----------

/// A button: what it says, its accessible name, whether it can be used.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActionRender {
    /// The words on the button.
    pub label: String,
    /// The accessible name.
    pub name: String,
    /// It can be used.
    pub enabled: bool,
}

/// One logical processor.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ThreadRender {
    /// The position in reading order over the whole map (what the arrow keys lead between).
    pub pos: i32,
    /// What the toggle shows: the index within the group.
    pub label: String,
    /// "Core 3, thread 2 (logical processor 7), performance core, selected".
    pub name: String,
    /// Why it cannot be picked (the accessible description), else empty.
    pub desc: String,
    /// It is picked.
    pub selected: bool,
    /// It can be picked or cleared.
    pub enabled: bool,
    /// It is locked (drawn quiet).
    pub locked: bool,
    /// What a click sends back (`group * 64 + index`).
    pub value: i32,
    /// The position the arrow keys lead to: left, right, up, down (-1: none).
    pub nav: [i32; 4],
}

/// One core: a tile with its threads.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CoreRender {
    /// "Core 3".
    pub title: String,
    /// The short label of its kind ("P", "E", "LP"), empty on a PC with one kind of core.
    pub kind: String,
    /// Its threads.
    pub threads: Vec<ThreadRender>,
}

/// One cache group.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlockRender {
    /// "Processor group 1": on the first cache group of a group, only on a PC with several.
    pub group_title: Option<String>,
    /// "Cache group 0, L3, 32 MB".
    pub title: String,
    /// "largest cache" or "power-saving cores".
    pub tag: Option<String>,
    /// "Only this cache group".
    pub only: ActionRender,
    /// What its button sends back (`group * 4096 + llc`).
    pub only_value: i32,
    /// Its cores.
    pub cores: Vec<CoreRender>,
}

/// The map as it is drawn.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MapRender {
    /// The heading.
    pub heading: String,
    /// How to use it.
    pub intro: String,
    /// The processor's name (escaped, its own element), when it reports one.
    pub name: Option<String>,
    /// What P, E and LP mean, on a PC with several kinds of core.
    pub legend: Option<String>,
    /// Why some processors cannot be picked (the 32-bit limit, the one group of a pick).
    pub notes: Vec<String>,
    /// The label of the quick picks.
    pub actions_label: String,
    /// Quick pick: all.
    pub all: ActionRender,
    /// Quick pick: none.
    pub none: ActionRender,
    /// Quick pick: one thread per core.
    pub one_per_core: ActionRender,
    /// Quick pick: only the performance cores, on a PC that has them.
    pub only_p: Option<ActionRender>,
    /// Quick pick: start from the rule.
    pub from_rule: ActionRender,
    /// The cache groups, in the order of the map.
    pub blocks: Vec<BlockRender>,
    /// The position Tab enters the map at (the first processor that can be used; -1: none).
    pub tab_stop: i32,
    /// The first processor that can be used (Home), -1: none.
    pub first: i32,
    /// The last one (End), -1: none.
    pub last: i32,
}

/// What the map needs from the form.
pub struct MapCtx<'a> {
    /// The page's language.
    pub lang: Lang,
    /// The processor's name (escaped).
    pub cpu_name: Option<&'a str>,
    /// The launch part is not locked.
    pub free: bool,
    /// The pick the form has on this layout.
    pub sel: &'a Sel,
    /// The form's CPU rule selects something here ("start from the rule" has something to take).
    pub from_rule: bool,
}

fn to_i32(n: usize) -> i32 {
    i32::try_from(n).unwrap_or(i32::MAX)
}

/// One position's place in the grid: the core's cell and the slot in it.
struct Place {
    row: usize,
    col: usize,
    slot: usize,
}

/// The map of `map` for `ctx` (module docs).
pub fn render(map: &CpuMapView, ctx: &MapCtx<'_>) -> MapRender {
    let lang = ctx.lang;
    let tx = |m: Msg| t(lang, m).into_owned();
    let multi = map.groups.len() > 1;
    let cur = ctx.sel;
    let group_locks = !cur.set.is_empty() && multi;
    let mut any_x86 = false;
    let mut any_group = false;
    let mut pos = 0usize;
    // The visual rows over all cache groups: per row, per core, the positions of its threads.
    let mut rows: Vec<Vec<Vec<usize>>> = Vec::new();
    let mut places: Vec<Place> = Vec::new();
    let mut enabled: Vec<bool> = Vec::new();
    let mut blocks: Vec<BlockRender> = Vec::new();
    for g in &map.groups {
        for (bi, b) in g.blocks.iter().enumerate() {
            let size = b.size;
            let title = tx(Msg::MapBlock {
                n: b.llc,
                level: u32::from(b.level),
                size,
            });
            let tag = match (b.kind, b.largest) {
                (BlockKind::LowPower, _) => Some(tx(Msg::MapLowPower)),
                (_, true) => Some(tx(Msg::MapLargest)),
                _ => None,
            };
            let only_ok = ctx.free
                && b.llc < 4096
                && (cur.set.is_empty() || cur.group == g.group)
                && b.cores
                    .iter()
                    .flat_map(|c| &c.threads)
                    .any(|t| t.locked.is_none());
            let mut cores = Vec::new();
            for (ci, c) in b.cores.iter().enumerate() {
                if ci % MAP_COLS == 0 {
                    rows.push(Vec::new());
                }
                let row = rows.len() - 1;
                let col = ci % MAP_COLS;
                let mut slots = Vec::new();
                let mut threads = Vec::new();
                for (si, th) in c.threads.iter().enumerate() {
                    let selected = cur.group == g.group && cur.set.contains(&th.index);
                    let other_group = group_locks && cur.group != g.group;
                    let x86 = th.locked == Some(ThreadLock::X86Beyond32);
                    any_x86 |= x86;
                    any_group |= other_group && !x86;
                    let usable = ctx.free && !x86 && !other_group;
                    let kind = word(c.kind);
                    threads.push(ThreadRender {
                        pos: to_i32(pos),
                        label: th.index.to_string(),
                        name: tx(Msg::MapThreadName {
                            core: c.core,
                            thread: u32::try_from(si + 1).unwrap_or(u32::MAX),
                            index: u32::from(th.index),
                            kind,
                            selected,
                        }),
                        desc: if x86 {
                            tx(Msg::AdvReadCap)
                        } else if other_group {
                            tx(Msg::MapLockGroup)
                        } else {
                            String::new()
                        },
                        selected,
                        enabled: usable,
                        locked: x86 || other_group,
                        value: i32::from(th.index) + 64 * i32::from(g.group),
                        nav: [-1; 4],
                    });
                    slots.push(pos);
                    places.push(Place { row, col, slot: si });
                    enabled.push(usable);
                    pos += 1;
                }
                rows[row].push(slots);
                cores.push(CoreRender {
                    title: tx(Msg::MapCore { n: c.core }),
                    kind: if map.hybrid {
                        tx(Msg::MapKindShort { kind: word(c.kind) })
                    } else {
                        String::new()
                    },
                    threads,
                });
            }
            let only_label = tx(Msg::MapOnlyBlock);
            blocks.push(BlockRender {
                group_title: (multi && bi == 0).then(|| {
                    tx(Msg::MapGroup {
                        n: u32::from(g.group),
                    })
                }),
                only: ActionRender {
                    name: format!("{only_label}: {title}"),
                    label: only_label,
                    enabled: only_ok,
                },
                title,
                tag,
                only_value: i32::from(g.group) * 4096 + i32::try_from(b.llc).unwrap_or(0),
                cores,
            });
        }
    }
    // The arrow keys.
    let usable: Vec<usize> = (0..pos).filter(|p| enabled[*p]).collect();
    let mut nav = vec![[-1i32; 4]; pos];
    for (i, p) in usable.iter().enumerate() {
        let left = i.checked_sub(1).map(|j| usable[j]);
        let right = usable.get(i + 1).copied();
        nav[*p][0] = left.map_or(-1, to_i32);
        nav[*p][1] = right.map_or(-1, to_i32);
    }
    for p in 0..pos {
        let Place { row, col, slot } = places[p];
        let vertical = |step: isize| -> i32 {
            let mut r = to_isize(row) + step;
            while let Some(cells) = usize::try_from(r).ok().and_then(|r| rows.get(r)) {
                let cell = &cells[col.min(cells.len() - 1)];
                // The slot that is above (below), else the nearest one that can be used.
                let mut best: Option<(usize, usize)> = None;
                for (s, q) in cell.iter().enumerate() {
                    let d = s.abs_diff(slot);
                    if enabled[*q] && best.is_none_or(|(bd, _)| d < bd) {
                        best = Some((d, *q));
                    }
                }
                if let Some((_, q)) = best {
                    return to_i32(q);
                }
                r += step;
            }
            -1
        };
        nav[p][2] = vertical(-1);
        nav[p][3] = vertical(1);
    }
    for b in &mut blocks {
        for c in &mut b.cores {
            for th in &mut c.threads {
                if let Ok(p) = usize::try_from(th.pos) {
                    th.nav = nav[p];
                }
            }
        }
    }
    let first = usable.first().map_or(-1, |p| to_i32(*p));
    let last = usable.last().map_or(-1, |p| to_i32(*p));
    let mut notes = Vec::new();
    if any_x86 {
        notes.push(tx(Msg::AdvReadCap));
    }
    if any_group {
        notes.push(tx(Msg::MapLockGroup));
    }
    let action = |m: Msg, on: bool| ActionRender {
        label: tx(m),
        name: tx(m),
        enabled: ctx.free && on,
    };
    MapRender {
        heading: tx(Msg::MapHeading),
        intro: tx(Msg::MapIntro),
        name: ctx.cpu_name.map(str::to_owned),
        legend: map.hybrid.then(|| tx(Msg::MapLegend)),
        notes,
        actions_label: tx(Msg::MapActions),
        all: action(Msg::MapAll, !usable.is_empty()),
        none: action(Msg::MapNone, !cur.set.is_empty()),
        one_per_core: action(Msg::MapOnePerCore, !usable.is_empty()),
        only_p: map
            .groups
            .iter()
            .flat_map(|g| &g.blocks)
            .flat_map(|b| &b.cores)
            .any(|c| c.kind == CoreKind::Performance)
            .then(|| action(Msg::MapOnlyP, !usable.is_empty())),
        from_rule: action(Msg::MapFromRule, ctx.from_rule),
        blocks,
        tab_stop: first,
        first,
        last,
    }
}

fn to_isize(n: usize) -> isize {
    isize::try_from(n).unwrap_or(isize::MAX)
}
