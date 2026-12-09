//! Plan format 1, frozen (R5, ADR 0034; ADR 0019 "Format freeze", ADR 0020).
//!
//! A stored plan and a journal `head.json` are the same bytes. The fixtures in
//! `tests/fixtures/plan/frozen-1/` are byte-exact plans that cover every op kind, every content
//! kind, every root kind and origin and every part of a `PlanSource` and of `manual`. Each one
//! must
//!
//! - decode with [`Rules::Recorded`] forever (this is what revert, `verify` and stacking use),
//! - decode with [`Rules::Current`] unless it is listed in [`RECORDED_ONLY`] (a rule for new
//!   values may be tightened later without a format change, ADR 0018 amendment P2-11),
//! - encode back to exactly the same bytes, and hash to the value in its `.sha256`.
//!
//! `bless_frozen_plans` writes the files once (`RERUN_BLESS_FROZEN=1`, `docs/09-testing.md`); the
//! normal run never writes them.

use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use super::{
    ContentRef, MachineLayers, Manual, ManualLaunch, NewValue, Op, Plan, PlanError, PlanHash,
    PlanOrigin, PlanRoot, PlanSource, RootKind, Rules, ValueState, decode, decode_recorded,
    decode_with,
};
use crate::freeze::{self, changed};
use crate::policy::firewall::Direction;
use crate::policy::ini::{IniEdit, Old};
use crate::policy::registry::RegSlot;
use crate::prim::{CpuPickSpec, CpuRuleSpec};

const FORMAT: &str = "plan";

/// Frozen plans a tightened rule for new values may refuse under [`Rules::Current`] (none yet).
/// Adding a name here is a deliberate decision recorded in ADR 0034, never a way to quiet a
/// failure.
const RECORDED_ONLY: &[&str] = &[];

// Exhaustive on purpose (no `_` arm): a new variant of any of these enums does not compile
// until it is named here with the next number. The count beside each function is then raised,
// and `every_variant_and_optional_field_is_covered` fails until a frozen plan holds the variant.
const OP_KINDS: usize = 10;
const CONTENT_KINDS: usize = 3;
const ROOT_KINDS: usize = 3;
const ORIGINS: usize = 4;
const NEW_VALUES: usize = 3;
const SLOTS: usize = 3;

fn op_ix(op: &Op) -> usize {
    match op {
        Op::CreateDir { .. } => 0,
        Op::CreateFile { .. } => 1,
        Op::ReplaceFile { .. } => 2,
        Op::CreateKey { .. } => 3,
        Op::SetValue { .. } => 4,
        Op::TokenList { .. } => 5,
        Op::GpuPref { .. } => 6,
        Op::IniValue { .. } => 7,
        Op::Hold { .. } => 8,
        Op::FirewallRule { .. } => 9,
    }
}

fn content_ix(c: &ContentRef) -> usize {
    match c {
        ContentRef::Package { .. } => 0,
        ContentRef::Inline { .. } => 1,
        ContentRef::Patch { .. } => 2,
    }
}

fn root_ix(k: RootKind) -> usize {
    match k {
        RootKind::Game => 0,
        RootKind::Profiles => 1,
        RootKind::UserData => 2,
    }
}

fn origin_ix(o: &PlanOrigin) -> usize {
    match o {
        PlanOrigin::Steam { .. } => 0,
        PlanOrigin::Manual => 1,
        PlanOrigin::AppDir => 2,
        PlanOrigin::UserFolder { .. } => 3,
    }
}

fn new_value_ix(v: &NewValue) -> usize {
    match v {
        NewValue::Dword(_) => 0,
        NewValue::Qword(_) => 1,
        NewValue::Sz(_) => 2,
    }
}

fn slot_ix(s: &RegSlot) -> usize {
    match s {
        RegSlot::CompatLayers { .. } => 0,
        RegSlot::GameValue { .. } => 1,
        RegSlot::GpuPreference { .. } => 2,
    }
}

/// What the frozen plans hold, as typed values: one flag per variant and one fact per optional
/// field. Every struct is destructured without `..`, so a new field does not compile until it
/// is listed (and then asked for by the required facts of the coverage test).
#[derive(Default)]
struct Held {
    ops: [bool; OP_KINDS],
    contents: [bool; CONTENT_KINDS],
    roots: [bool; ROOT_KINDS],
    origins: [bool; ORIGINS],
    values: [bool; NEW_VALUES],
    slots: [bool; SLOTS],
    facts: std::collections::BTreeSet<String>,
}

impl Held {
    fn fact(&mut self, f: impl Into<String>) {
        self.facts.insert(f.into());
    }

    fn opt(&mut self, name: &str, set: bool) {
        self.fact(format!("{name}.{}", if set { "some" } else { "none" }));
    }

    fn plan(&mut self, p: &Plan) {
        let Plan {
            format: _,
            roots,
            ops,
            source,
            manual,
        } = p;
        self.opt("plan.source", source.is_some());
        self.opt("plan.manual", manual.is_some());
        for r in roots {
            let PlanRoot {
                kind,
                path: _,
                id: _,
                origin,
                main_exe,
                main_sha256,
                other_exes,
            } = r;
            self.roots[root_ix(*kind)] = true;
            self.origins[origin_ix(origin)] = true;
            if let PlanOrigin::Steam {
                store: _,
                store_id: _,
                app_id: _,
                installdir: _,
            } = origin
            {
                self.fact("origin.steam");
            }
            self.opt("root.main_exe", main_exe.is_some());
            self.opt("root.main_sha256", main_sha256.is_some());
            self.opt(
                "root.other_exes",
                other_exes.as_ref().is_some_and(|o| !o.is_empty()),
            );
        }
        for op in ops {
            self.op(op);
        }
        if let Some(s) = source {
            let PlanSource {
                index: _,
                topo: _,
                rev: _,
                picks,
                choices,
                kept_profile,
            } = s;
            self.opt("source.picks", !picks.is_empty());
            self.opt("source.choices", !choices.is_empty());
            self.opt("source.kept_profile", kept_profile.is_some());
        }
        if let Some(m) = manual {
            let Manual {
                launch,
                layers,
                exe,
            } = m;
            self.opt("manual.launch", launch.is_some());
            self.opt("manual.layers", !layers.is_empty());
            self.opt("manual.exe", exe.is_some());
            if let Some(l) = launch {
                let ManualLaunch {
                    method,
                    start,
                    cpu,
                    priority,
                    pick,
                } = l;
                self.fact(format!("manual.launch.method.{method:?}"));
                self.opt("manual.launch.method", method.is_some());
                self.opt("manual.launch.start", start.is_some());
                self.opt("manual.launch.cpu", cpu.is_some());
                self.opt("manual.launch.pick", pick.is_some());
                self.opt("manual.launch.priority", priority.is_some());
                self.fact(format!("manual.launch.priority.{priority:?}"));
                if let Some(c) = cpu {
                    let CpuRuleSpec {
                        max_threads,
                        prefer,
                        single_l3,
                        prefer_l3,
                        smt,
                        mode,
                        exclude_first,
                        report_cores,
                    } = c;
                    self.opt("cpu.max_threads", max_threads.is_some());
                    self.fact(format!("cpu.prefer.{prefer:?}"));
                    self.fact(format!("cpu.single_l3.{single_l3:?}"));
                    self.fact(format!("cpu.prefer_l3.{prefer_l3:?}"));
                    self.fact(format!("cpu.smt.{smt:?}"));
                    self.fact(format!("cpu.mode.{mode:?}"));
                    self.fact(format!("cpu.exclude_first.{exclude_first:?}"));
                    self.opt("cpu.report_cores", report_cores.is_some());
                }
                if let Some(k) = pick {
                    let CpuPickSpec {
                        group: _,
                        processors: _,
                        mode,
                        layout: _,
                    } = k;
                    self.fact(format!("pick.mode.{mode:?}"));
                }
            }
        }
    }

    fn content(&mut self, c: &ContentRef) {
        self.contents[content_ix(c)] = true;
        match c {
            ContentRef::Package {
                id: _,
                version: _,
                file: _,
                sha256: _,
                len: _,
                config,
            } => self.fact(format!("package.config.{config}")),
            ContentRef::Inline {
                bytes: _,
                sha256: _,
            } => {}
            ContentRef::Patch {
                base: _,
                edits,
                sha256: _,
            } => self.fact(format!("patch.edits.{}", edits.len())),
        }
    }

    fn state(&mut self, name: &str, s: &ValueState) {
        let ValueState {
            kind: _,
            len: _,
            sha256: _,
            data,
        } = s;
        self.opt(&format!("{name}.data"), data.is_some());
    }

    fn slot(&mut self, s: &RegSlot) {
        self.slots[slot_ix(s)] = true;
    }

    fn op(&mut self, op: &Op) {
        self.ops[op_ix(op)] = true;
        match op {
            Op::CreateDir { .. } => {}
            Op::CreateFile { content, .. } | Op::Hold { content, .. } => self.content(content),
            Op::ReplaceFile { content, .. } => self.content(content),
            Op::CreateKey { slot, segs: _ } => self.slot(slot),
            Op::SetValue { slot, old, new } => {
                self.slot(slot);
                self.values[new_value_ix(new)] = true;
                self.opt("set_value.old", old.is_some());
                if let Some(o) = old {
                    self.state("set_value.old", o);
                }
            }
            Op::TokenList {
                slot,
                old,
                add: _,
                new: _,
                machine,
            } => {
                self.slot(slot);
                self.opt("token_list.old", old.is_some());
                for MachineLayers { view, value: _ } in machine {
                    self.fact(format!("machine.{view:?}"));
                }
            }
            Op::GpuPref {
                slot,
                old,
                pref,
                new: _,
            } => {
                self.slot(slot);
                self.opt("gpu_pref.old", old.is_some());
                self.fact(format!("gpu_pref.{pref:?}"));
            }
            Op::IniValue {
                root: _,
                path: _,
                old: _,
                new: _,
                edits,
            } => {
                for IniEdit {
                    section: _,
                    key: _,
                    old,
                    new: _,
                } in edits
                {
                    match old {
                        Old::Value(_) => self.fact("ini.old.value"),
                        Old::NoKey => self.fact("ini.old.no_key"),
                        Old::NoSection => self.fact("ini.old.no_section"),
                    }
                }
            }
            Op::FirewallRule {
                root: _,
                program: _,
                direction,
            } => match direction {
                Direction::Out => self.fact("firewall.out"),
            },
        }
    }
}

// ---------- the fixtures (authoring, once) ----------

fn h(label: &str) -> String {
    hex(&Sha256::digest(label.as_bytes()))
}

fn hex(b: &[u8]) -> String {
    use std::fmt::Write;
    b.iter().fold(String::new(), |mut s, x| {
        let _ = write!(s, "{x:02x}");
        s
    })
}

fn attrs(r: bool, hd: bool, s: bool) -> Value {
    json!({"readonly": r, "hidden": hd, "system": s})
}

fn state(label: &str, len: u64, a: Value) -> Value {
    json!({"sha256": h(label), "len": len, "attrs": a})
}

fn pkg(id: &str, version: &str, file: &str, label: &str, config: bool) -> Value {
    json!({"package": {"id": id, "version": version, "file": file, "sha256": h(label),
        "len": label.len(), "config": config}})
}

/// A `REG_SZ` value state: UTF-16LE with its NUL, inline.
fn sz_state(text: &str) -> Value {
    let mut data: Vec<u8> = text.encode_utf16().flat_map(u16::to_le_bytes).collect();
    data.extend([0, 0]);
    json!({"kind": 1, "len": data.len(), "sha256": hex(&Sha256::digest(&data)), "data": hex(&data)})
}

fn steam_root(n: u32, main: Option<&str>, other: Option<Vec<&str>>) -> Value {
    let mut r = json!({
        "kind": "game",
        "path": r"D:\SteamLibrary\steamapps\common\G",
        "id": format!("000000005eed0044-{n:032x}"),
        "origin": {"steam": {"store": r"D:\SteamLibrary",
            "store_id": format!("000000005eed0044-{:032x}", 0x1d),
            "app_id": 220, "installdir": "G"}},
        "main_exe": main,
    });
    if main.is_some() {
        r["main_sha256"] = json!(h("main"));
    }
    if let Some(o) = other {
        r["other_exes"] = json!(o);
    }
    r
}

fn profiles_root() -> Value {
    json!({"kind": "profiles", "path": r"C:\Users\Player\AppData\Local\Rerun\profiles",
        "id": "0000000000000000-00000000000000000000000000000000",
        "origin": "app_dir", "main_exe": null})
}

fn user_root() -> Value {
    json!({"kind": "user_data", "path": r"C:\Users\Player\Documents\My Games\Invented",
        "id": format!("000000005eed0043-{:032x}", 0x3b),
        "origin": {"user_folder": {"base": "documents", "sub": r"My Games\Invented"}},
        "main_exe": null})
}

fn golden(name: &str) -> Value {
    let p = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../tests/fixtures/plan")
        .join(format!("{name}.json"));
    #[expect(
        clippy::disallowed_methods,
        reason = "bless helper: reads a repository fixture"
    )]
    let bytes = std::fs::read(p).unwrap();
    serde_json::from_slice(&bytes).unwrap()
}

fn game_slot(rest: &[&str], vendor: &str, product: &str, name: &str) -> Value {
    json!({"game_value": {"vendor": vendor, "product": product, "rest": rest, "name": name}})
}

fn ini_op(root: u32, path: &str, edits: Value) -> Value {
    json!({"ini_value": {"root": root, "path": path,
        "old": state(&format!("{path} old"), 120, attrs(false, false, false)),
        "new": {"sha256": h(&format!("{path} new")), "len": 121},
        "edits": edits}})
}

fn edits_all_old_forms() -> Value {
    json!([
        {"section": "Display", "key": "Height", "old": {"value": "720"}, "new": "1080"},
        {"section": "Display", "key": "Width", "old": "no_key", "new": "1920"},
        {"section": "Engine", "key": "MaxFps", "old": {"value": "30"}, "new": "60"},
        {"section": "Sound", "key": "Music", "old": "no_section", "new": "70"},
        {"section": "Sound", "key": "Volume", "old": "no_section", "new": "80"},
    ])
}

fn compat_slot(exe: &str) -> Value {
    json!({"compat_layers": {"root": 0, "exe": exe}})
}

fn plan_files_and_holds() -> Value {
    let a = attrs(false, false, false);
    json!({
        "format": 1,
        "roots": [
            {"kind": "game", "path": r"E:\Games\Manual", "id": format!("000000000000000d-{:032x}", 7),
             "origin": "manual", "main_exe": "game.exe"},
            steam_root(0x22, Some("game.exe"), Some(vec![r"bin\other.exe"])),
        ],
        "ops": [
            {"create_dir": {"root": 0, "path": "mods"}},
            {"create_file": {"root": 0, "path": r"mods\a.dll",
                "content": pkg("fix-pack", "1.0.2", r"bin\a.dll", "a", false), "attrs": a}},
            {"create_file": {"root": 0, "path": r"mods\a.ini",
                "content": pkg("fix-pack", "1.0.2", "a.ini", "ini", true),
                "attrs": attrs(true, true, true)}},
            {"replace_file": {"root": 0, "path": "d3d9.dll",
                "old": state("old d3d9", 3, attrs(true, true, false)),
                "content": pkg("fix-pack", "1.0.2", r"bin\d3d9.dll", "new d3d9", false),
                "attrs": a}},
            {"replace_file": {"root": 1, "path": "game.exe",
                "old": state("old game.exe", 4096, a.clone()),
                "content": {"patch": {
                    "base": state("old game.exe", 4096, a.clone()),
                    "edits": [{"offset": 150, "old": 2, "new": 34}, {"offset": 3000, "old": 7, "new": 9}],
                    "sha256": h("patched game.exe")}},
                "attrs": a}},
            {"hold": {"root": 1, "path": r"scripts\x.asi",
                "content": pkg("fix-pack", "1.0.2", "x.asi", "asi", false)}},
        ],
    })
}

fn plan_registry() -> Value {
    json!({
        "format": 1,
        "roots": [steam_root(0x22, Some("game.exe"), Some(vec![r"bin\other.exe"]))],
        "ops": [
            ini_op(0, r"Config\game.ini", edits_all_old_forms()),
            {"create_key": {"slot": game_slot(&["Video"], "Invented Studio", "Arena", "Windowed"), "segs": 2}},
            {"create_key": {"slot": game_slot(&["Video"], "Invented Studio", "Arena", "Windowed"), "segs": 3}},
            {"create_key": {"slot": game_slot(&["Video"], "Invented Studio", "Arena", "Windowed"), "segs": 4}},
            {"set_value": {"slot": game_slot(&["Video"], "Invented Studio", "Arena", "Windowed"),
                "old": null, "new": {"dword": 1}}},
            {"set_value": {"slot": game_slot(&["Video"], "Invented Studio", "Arena", "Seed"),
                "old": null, "new": {"qword": "18446744073709551615"}}},
            {"set_value": {"slot": game_slot(&["Video"], "Invented Studio", "Arena", "Lang"),
                "old": null, "new": {"sz": "en"}}},
            {"set_value": {"slot": game_slot(&[], "Other Vendor", "Product", "Level"),
                "old": sz_state("hard"), "new": {"dword": 3}}},
            {"set_value": {"slot": game_slot(&[], "Other Vendor", "Product", "Big"),
                "old": {"kind": 3, "len": 2000, "sha256": h("big"), "data": null},
                "new": {"sz": "x"}}},
            {"token_list": {"slot": compat_slot("game.exe"), "old": sz_state("~ 16BITCOLOR"),
                "add": ["HIGHDPIAWARE"], "new": "~ 16BITCOLOR HIGHDPIAWARE",
                "machine": [{"view": "native", "value": "~ 16BITCOLOR"},
                            {"view": "wow32", "value": "~ WIN7RTM"}]}},
            {"gpu_pref": {"slot": {"gpu_preference": {"root": 0, "exe": r"bin\other.exe"}},
                "old": sz_state("SwapEffectUpgradeEnable=1;"), "pref": "high_performance",
                "new": "SwapEffectUpgradeEnable=1;GpuPreference=2;"}},
        ],
    })
}

fn source(picks: Value, choices: Option<Value>, kept: Option<&str>) -> Value {
    let mut s = json!({"index": h("index"), "topo": "invented-arena", "rev": 2, "picks": picks});
    if let Some(c) = choices {
        s["choices"] = c;
    }
    if let Some(k) = kept {
        s["kept_profile"] = json!(h(k));
    }
    s
}

fn plan_topo_everything() -> Value {
    let g = golden("topo-220-start");
    let a = attrs(false, false, false);
    json!({
        "format": 1,
        "roots": [steam_root(0x22, Some("game.exe"), Some(vec![r"bin\other.exe"])),
                  profiles_root(), user_root()],
        "ops": [
            g["ops"][0],
            ini_op(2, "settings.ini", json!([
                {"section": "Display", "key": "Width", "old": {"value": "1280"}, "new": "1920"}])),
            ini_op(0, r"Config\game.ini", edits_all_old_forms()),
            {"create_dir": {"root": 0, "path": "mods"}},
            {"create_file": {"root": 0, "path": r"mods\a.dll",
                "content": pkg("fix-pack", "1.0", r"bin\a.dll", "a", false), "attrs": a}},
            {"hold": {"root": 0, "path": "dinput8.dll",
                "content": pkg("loader", "10.0.2", "dinput8.dll", "loader", false)}},
            {"create_key": {"slot": compat_slot("game.exe"), "segs": 5}},
            {"create_key": {"slot": compat_slot("game.exe"), "segs": 6}},
            {"token_list": {"slot": compat_slot("game.exe"), "old": null, "add": ["HIGHDPIAWARE"],
                "new": "~ HIGHDPIAWARE"}},
            {"firewall_rule": {"root": 0, "program": r"bin\other.exe", "direction": "out"}},
        ],
        "source": source(
            json!([{"issue": "cores", "variant": "limit"}, {"issue": "display", "variant": "layer"}]),
            Some(json!([{"option": "frame-cap", "value": "sixty"}, {"option": "api", "value": "dx9"}])),
            None,
        ),
    })
}

fn plan_topo_manual_kept() -> Value {
    json!({
        "format": 1,
        "roots": [steam_root(0x22, Some("game.exe"), Some(vec![]))],
        "ops": [ini_op(0, "settings.ini", json!([
            {"section": "Engine", "key": "MaxFps", "old": {"value": "30"}, "new": "60"}]))],
        "source": source(json!([]), Some(json!([{"option": "frame-cap", "value": "sixty"}])), Some("live profile")),
        "manual": {
            "launch": {
                "method": "watch",
                "start": "launcher.exe",
                "cpu": {"max_threads": 8, "prefer": "performance", "single_l3": true,
                        "prefer_l3": "largest", "smt": false, "mode": "soft", "exclude_first": "core"},
                "priority": "above_normal"
            },
            "layers": ["DISABLEDXMAXIMIZEDWINDOWEDMODE", "HIGHDPIAWARE"]
        },
    })
}

/// The `create_file` op of the launch profile of game 220 (op 0 of an own-settings plan), with
/// `p` as its inline content.
fn profile_create_op(p: &rerun_proto::profile::LaunchProfile) -> Value {
    let bytes = rerun_proto::profile::encode(p).unwrap();
    json!({"create_file": {"root": 1,
        "path": super::profile_file(super::profile_id(220)).as_str(),
        "content": {"inline": {"bytes": hex(&bytes), "sha256": hex(&Sha256::digest(&bytes))}},
        "attrs": attrs(false, false, false)}})
}

fn profile_of(
    method: rerun_proto::profile::Method,
    start: &str,
    target: &str,
    priority: rerun_proto::profile::Priority,
    cpu: rerun_proto::cpu::rule::CpuLimit,
) -> rerun_proto::profile::LaunchProfile {
    let dir = r"D:\SteamLibrary\steamapps\common\G";
    rerun_proto::profile::LaunchProfile {
        method,
        start: format!(r"{dir}\{start}"),
        target: format!(r"{dir}\{target}"),
        bitness: rerun_proto::cpu::rule::Bitness::X64,
        priority: Some(priority),
        watch_timeout_s: 120,
        cpu: Some(cpu),
        run: None,
        args: Vec::new(),
    }
}

fn pick_limit(
    group: u16,
    mask: u64,
    mode: rerun_proto::cpu::rule::Mode,
) -> rerun_proto::cpu::rule::CpuLimit {
    rerun_proto::cpu::rule::CpuLimit::Pick(rerun_proto::cpu::pick::CpuPick {
        group,
        mask,
        mode,
        layout: rerun_proto::cpu::pick::Layout(0x0123_4567_89ab_cdef),
    })
}

/// Own settings without a Topo: a hand pick (hard), `direct`, priority high, flags. The profile
/// in op 0 says what the settings say.
fn plan_manual_own() -> Value {
    use rerun_proto::cpu::rule::Mode;
    use rerun_proto::profile::{Method, Priority};
    let profile = profile_of(
        Method::Direct,
        "game.exe",
        "game.exe",
        Priority::High,
        pick_limit(1, 0b1111, Mode::Hard),
    );
    json!({
        "format": 1,
        "roots": [steam_root(0x22, Some("game.exe"), Some(vec![])), profiles_root()],
        "ops": [
            profile_create_op(&profile),
            {"create_key": {"slot": compat_slot("game.exe"), "segs": 5}},
            {"create_key": {"slot": compat_slot("game.exe"), "segs": 6}},
            {"token_list": {"slot": compat_slot("game.exe"), "old": null, "add": ["HIGHDPIAWARE"],
                "new": "~ HIGHDPIAWARE"}},
        ],
        "manual": {
            "launch": {"method": "direct",
                "pick": {"group": 1, "processors": [0, 1, 2, 3], "mode": "hard",
                         "layout": "0123456789abcdef"},
                "priority": "high"},
            "layers": ["HIGHDPIAWARE"],
            "exe": {"main_exe": "game.exe"}
        },
    })
}

/// Own settings without a Topo, the other values: `watch` with Steam's entry named, a soft pick
/// in group 0, priority normal, no flags. Only the profile op.
fn plan_manual_exe_soft() -> Value {
    use rerun_proto::cpu::rule::Mode;
    use rerun_proto::profile::{Method, Priority};
    let profile = profile_of(
        Method::Watch,
        "launcher.exe",
        "game.exe",
        Priority::Normal,
        pick_limit(0, 0xff, Mode::Soft),
    );
    json!({
        "format": 1,
        "roots": [steam_root(0x22, Some("game.exe"), Some(vec![r"bin\other.exe"])), profiles_root()],
        "ops": [profile_create_op(&profile)],
        "manual": {
            "launch": {"method": "watch", "start": "launcher.exe",
                "pick": {"group": 0, "processors": [0, 1, 2, 3, 4, 5, 6, 7], "mode": "soft",
                         "layout": "0123456789abcdef"},
                "priority": "normal"},
            "exe": {"main_exe": "game.exe"}
        },
    })
}

/// A Topo plan with own settings that leave the method to the Topo, a CPU rule of the other
/// values (`any`, `thread`, no L3 preference) and priority normal.
fn plan_topo_manual_defaults() -> Value {
    json!({
        "format": 1,
        "roots": [steam_root(0x22, Some("game.exe"), Some(vec![]))],
        "ops": [ini_op(0, "settings.ini", json!([
            {"section": "Engine", "key": "MaxFps", "old": {"value": "30"}, "new": "60"}]))],
        "source": source(json!([{"issue": "crash", "variant": "limit"}]), None, None),
        "manual": {
            "launch": {
                "cpu": {"prefer": "any", "single_l3": false, "smt": true, "mode": "hard",
                        "exclude_first": "thread"},
                "priority": "normal"
            }
        },
    })
}

/// A plan at every limit of the format: 16 roots, 128 ops, 16 other executables, 32 picks, 8
/// choices, a patch of 8 bytes.
fn plan_limits_max() -> Value {
    let roots: Vec<Value> = (0..16u32)
        .map(|i| {
            let others: Vec<String> = if i == 0 {
                (0..16).map(|n| format!("x{n:02}.exe")).collect()
            } else {
                Vec::new()
            };
            json!({"kind": "game", "path": format!(r"E:\Limits\R{i:02}"),
                "id": format!("000000000000000d-{:032x}", i + 1),
                "origin": "manual", "main_exe": "game.exe", "main_sha256": h("main"),
                "other_exes": others})
        })
        .collect();
    let a = attrs(false, false, false);
    let edits: Vec<Value> = (0..8u32)
        .map(|i| json!({"offset": 100 + i * 10, "old": 1, "new": 2}))
        .collect();
    let mut ops = vec![json!({"replace_file": {"root": 0, "path": "game.exe",
        "old": state("old game.exe", 4096, a.clone()),
        "content": {"patch": {"base": state("old game.exe", 4096, a.clone()),
            "edits": edits, "sha256": h("patched")}},
        "attrs": a}})];
    for i in 0..127u32 {
        ops.push(json!({"create_dir": {"root": i % 16, "path": format!("d{i:03}")}}));
    }
    let picks: Vec<Value> = (0..32)
        .map(|n| json!({"issue": format!("i{n:02}"), "variant": "v"}))
        .collect();
    let choices: Vec<Value> = (0..8)
        .map(|n| json!({"option": format!("o{n}"), "value": "v"}))
        .collect();
    json!({"format": 1, "roots": roots, "ops": ops,
        "source": source(json!(picks), Some(json!(choices)), Some("live"))})
}

/// A plan that holds the accepted path corpus in every place a path stands (R5, step 3).
fn plan_recorded_paths() -> Value {
    let c: Value = serde_json::from_slice(&freeze::read("paths", "paths.json")).unwrap();
    let rel: Vec<String> = c["rel_accepted"]
        .as_array()
        .unwrap()
        .iter()
        .map(|s| s.as_str().unwrap().replace('/', "\\"))
        .collect();
    let exes: Vec<String> = c["exe_slot_accepted"]
        .as_array()
        .unwrap()
        .iter()
        .map(|s| s.as_str().unwrap().replace('/', "\\"))
        .collect();
    let long = format!("{}.dat", "ü".repeat(236));
    let mut ops: Vec<Value> = rel
        .iter()
        .map(|p| json!({"create_dir": {"root": 0, "path": p}}))
        .collect();
    ops.push(json!({"create_dir": {"root": 0, "path": "ü".repeat(240)}}));
    ops.push(json!({"create_file": {"root": 0, "path": long,
        "content": pkg("fix-pack", "1.0", r"bin\ü.dat", "long", false),
        "attrs": attrs(false, false, false)}}));
    ops.push(json!({"hold": {"root": 0, "path": r"über\Straße\x.dll",
        "content": pkg("fix-pack", "1.0", r"dxvk\x64\d3d11.dll", "dxvk", false)}}));
    ops.push(
        json!({"replace_file": {"root": 0, "path": r"日本語\Ελληνικά.dat",
        "old": state("old", 3, attrs(false, false, false)),
        "content": pkg("fix-pack", "1.0", "a b\\c d.dll", "new", false),
        "attrs": attrs(false, false, false)}}),
    );
    ops.push(ini_op(
        0,
        r"Straße\ß2.ini",
        json!([
        {"section": "A", "key": "B", "old": {"value": "1"}, "new": "2"}]),
    ));
    ops.push(json!({"create_key": {"slot": compat_slot("game.exe"), "segs": 5}}));
    ops.push(json!({"create_key": {"slot": compat_slot("game.exe"), "segs": 6}}));
    for e in &exes {
        ops.push(json!({"token_list": {"slot": compat_slot(e), "old": null,
            "add": ["HIGHDPIAWARE"], "new": "~ HIGHDPIAWARE"}}));
    }
    for e in &exes {
        ops.push(
            json!({"gpu_pref": {"slot": {"gpu_preference": {"root": 0, "exe": e}},
            "old": sz_state("SwapEffectUpgradeEnable=1;"), "pref": "high_performance",
            "new": "SwapEffectUpgradeEnable=1;GpuPreference=2;"}}),
        );
    }
    let mut others = vec!["a b\\c d.exe".to_owned(), "日本語.exe".to_owned()];
    others.extend(exes.iter().filter(|e| *e != "game.exe").cloned());
    json!({
        "format": 1,
        "roots": [
            {"kind": "game", "path": r"D:\Games\a..b\ü ß", "id": format!("000000000000000d-{:032x}", 9),
             "origin": "manual", "main_exe": "game.exe", "other_exes": others},
            {"kind": "game", "path": r"D:\SteamLibrary\steamapps\common\Ελληνικά",
             "id": format!("000000005eed0044-{:032x}", 10),
             "origin": {"steam": {"store": r"D:\SteamLibrary",
                 "store_id": format!("000000005eed0044-{:032x}", 0x1d),
                 "app_id": 220, "installdir": "Ελληνικά"}},
             "main_exe": "über.exe"},
        ],
        "ops": ops,
    })
}

fn cases() -> Vec<(&'static str, Value)> {
    vec![
        ("files-and-holds", plan_files_and_holds()),
        ("registry", plan_registry()),
        ("topo-everything", plan_topo_everything()),
        ("topo-manual-kept-profile", plan_topo_manual_kept()),
        ("manual-own-exe", plan_manual_own()),
        ("manual-own-exe-watch-soft", plan_manual_exe_soft()),
        ("topo-manual-defaults", plan_topo_manual_defaults()),
        ("limits-max", plan_limits_max()),
        ("recorded-paths", plan_recorded_paths()),
    ]
}

/// Writes the frozen plans (`RERUN_BLESS_FROZEN=1`; `overwrite` replaces existing files, before
/// the first release only). The authoring above is loose JSON; the bytes written are the ones
/// `Plan::encode` makes, so what is frozen is the format, not this code.
#[test]
fn bless_frozen_plans() {
    if !freeze::blessing() {
        return;
    }
    let _p = freeze::Production::on();
    for (name, v) in cases() {
        let plan: Plan = serde_json::from_value(v).unwrap_or_else(|e| panic!("{name}: {e}"));
        let b = plan.encode().unwrap_or_else(|e| panic!("{name}: {e}"));
        freeze::bless(FORMAT, &format!("{name}.json"), b.bytes());
        freeze::bless(
            FORMAT,
            &format!("{name}.sha256"),
            format!("{}\n", b.hash()).as_bytes(),
        );
    }
    // The launch option the user pastes into Steam and the profile ID it names (game 220).
    let option = crate::prim::steam_option_text(
        std::path::Path::new(LAUNCH_INSTALL),
        super::profile_id(220),
    )
    .unwrap();
    freeze::bless(
        "launch-option",
        "option.txt",
        format!("{option}\n").as_bytes(),
    );
    freeze::bless(
        "launch-option",
        "profile-id-220.txt",
        format!("{}\n", super::profile_id(220)).as_bytes(),
    );
}

/// Rerun's installation folder of the frozen launch option.
const LAUNCH_INSTALL: &str = r"C:\Program Files\Rerun";

/// The Steam launch option is the longest-lived format: the user pastes it once and it stays in
/// Steam's settings across every update. Its text and the profile ID it names (derived from the
/// Steam app ID, ADR 0022) must not change.
#[test]
fn the_steam_launch_option_and_the_profile_id_keep_their_form() {
    let option = String::from_utf8(freeze::read("launch-option", "option.txt")).unwrap();
    let id = String::from_utf8(freeze::read("launch-option", "profile-id-220.txt")).unwrap();
    let id = id.trim_end();
    assert_eq!(
        super::profile_id(220).to_string(),
        id,
        "{}",
        changed("the profile ID of game 220")
    );
    let now = crate::prim::steam_option_text(
        std::path::Path::new(LAUNCH_INSTALL),
        super::profile_id(220),
    )
    .unwrap();
    assert_eq!(
        format!("{now}\n"),
        option,
        "{}",
        changed("the Steam launch option is written differently")
    );
    // The file name of the profile follows from the ID.
    assert_eq!(
        super::profile_file(super::profile_id(220)).as_str(),
        format!("{id}.profile"),
        "{}",
        changed("the file name of a profile")
    );
}

// ---------- the freeze ----------

fn frozen() -> Vec<(String, Vec<u8>)> {
    freeze::files(FORMAT, ".", "json")
}

#[test]
fn frozen_plans_decode_with_the_recorded_rules_and_read_back_byte_for_byte() {
    let _p = freeze::Production::on();
    for (name, b) in frozen() {
        let p = decode_recorded(&b).unwrap_or_else(|e| {
            panic!(
                "{}",
                changed(format!("{name} no longer decodes as recorded: {e}"))
            )
        });
        let back = serde_json::to_vec(&p).unwrap();
        assert!(
            back == b,
            "{}",
            changed(format!("{name} does not encode back to its bytes"))
        );
        let want =
            String::from_utf8(freeze::read(FORMAT, &name.replace(".json", ".sha256"))).unwrap();
        let got = PlanHash(Sha256::digest(&b).into()).to_string();
        assert_eq!(
            want.trim(),
            got,
            "{}",
            changed(format!("the hash of {name}"))
        );
    }
}

#[test]
fn frozen_plans_also_pass_the_rules_in_force_now() {
    let _p = freeze::Production::on();
    for (name, b) in frozen() {
        if RECORDED_ONLY.iter().any(|r| name == format!("{r}.json")) {
            continue;
        }
        let p = decode(&b).unwrap_or_else(|e| {
            panic!(
                "{}",
                changed(format!(
                    "{name} no longer decodes with the current rules: {e} (a tightened rule for \
                     new values is no format change: list the fixture in RECORDED_ONLY and say \
                     so in ADR 0034)"
                ))
            )
        });
        // The encoder meets both rule sets too: a plan Rerun writes today is these bytes.
        let enc = p.encode().unwrap();
        assert!(
            enc.bytes() == b,
            "{}",
            changed(format!("{name}: encode differs"))
        );
    }
}

#[test]
fn every_variant_and_optional_field_is_covered() {
    let _p = freeze::Production::on();
    let mut held = Held::default();
    for (_, b) in frozen() {
        held.plan(&decode_recorded(&b).unwrap());
    }
    for (what, set) in [
        ("op kind", &held.ops[..]),
        ("content kind", &held.contents[..]),
        ("root kind", &held.roots[..]),
        ("plan origin", &held.origins[..]),
        ("new value kind", &held.values[..]),
        ("registry slot kind", &held.slots[..]),
    ] {
        assert!(
            set.iter().all(|x| *x),
            "{}",
            changed(format!("a {what} has no frozen plan ({set:?}); add one"))
        );
    }
    let mut missing = Vec::new();
    for f in [
        "plan.source.some",
        "plan.source.none",
        "plan.manual.some",
        "plan.manual.none",
        "origin.steam",
        "root.main_exe.some",
        "root.main_exe.none",
        "root.main_sha256.some",
        "root.main_sha256.none",
        "root.other_exes.some",
        "root.other_exes.none",
        "package.config.true",
        "package.config.false",
        "patch.edits.2",
        "patch.edits.8",
        "set_value.old.some",
        "set_value.old.none",
        "set_value.old.data.some",
        "set_value.old.data.none",
        "token_list.old.some",
        "token_list.old.none",
        "machine.Native",
        "machine.Wow32",
        "gpu_pref.HighPerformance",
        "gpu_pref.old.some",
        "ini.old.value",
        "ini.old.no_key",
        "ini.old.no_section",
        "firewall.out",
        "source.picks.some",
        "source.picks.none",
        "source.choices.some",
        "source.choices.none",
        "source.kept_profile.some",
        "source.kept_profile.none",
        "manual.launch.some",
        "manual.layers.some",
        "manual.layers.none",
        "manual.exe.some",
        "manual.exe.none",
        "manual.launch.method.Some(Direct)",
        "manual.launch.method.Some(Watch)",
        "manual.launch.method.None",
        "manual.launch.start.some",
        "manual.launch.start.none",
        "manual.launch.cpu.some",
        "manual.launch.cpu.none",
        "manual.launch.pick.some",
        "manual.launch.pick.none",
        "manual.launch.priority.Some(Normal)",
        "manual.launch.priority.Some(AboveNormal)",
        "manual.launch.priority.Some(High)",
        "cpu.max_threads.some",
        "cpu.max_threads.none",
        "cpu.prefer.Some(Performance)",
        "cpu.prefer.Some(Any)",
        "cpu.single_l3.Some(true)",
        "cpu.single_l3.Some(false)",
        "cpu.prefer_l3.Some(Largest)",
        "cpu.smt.Some(true)",
        "cpu.smt.Some(false)",
        "cpu.mode.Some(Hard)",
        "cpu.mode.Some(Soft)",
        "cpu.exclude_first.Some(Thread)",
        "cpu.exclude_first.Some(Core)",
        "pick.mode.Some(Hard)",
        "pick.mode.Some(Soft)",
    ] {
        if !held.facts.contains(f) {
            missing.push(f);
        }
    }
    assert!(
        missing.is_empty(),
        "{}",
        changed(format!("no frozen plan has {missing:?}; add one"))
    );
}

/// The limits a plan is read with (`Rules::Recorded` reads with the same ones): lowering one
/// makes a recorded head unreadable, so each is pinned. A higher limit is a new format version
/// (an older Rerun could not read what the newer writes).
#[test]
fn the_limits_a_recorded_head_is_read_with_are_pinned() {
    use super::{
        MAX_BACKUP_BYTES, MAX_CHOICES, MAX_FILE_LEN, MAX_INLINE_BYTES, MAX_OP_BYTES, MAX_OPS,
        MAX_OTHER_EXES, MAX_PATCH_EDITS, MAX_PICKS, MAX_PLAN_BYTES, MAX_ROOTS,
    };
    use crate::policy::registry::layers::{MAX_ADD, MAX_TOKEN};
    let pinned: [(&str, u64, u64); 14] = [
        ("MAX_OPS", MAX_OPS as u64, 128),
        ("MAX_ROOTS", MAX_ROOTS as u64, 16),
        ("MAX_PICKS", MAX_PICKS as u64, 32),
        ("MAX_CHOICES", MAX_CHOICES as u64, 8),
        ("MAX_OTHER_EXES", MAX_OTHER_EXES as u64, 16),
        ("MAX_PATCH_EDITS", MAX_PATCH_EDITS as u64, 8),
        ("MAX_INLINE_BYTES", MAX_INLINE_BYTES as u64, 4 << 10),
        ("MAX_OP_BYTES", MAX_OP_BYTES as u64, 12 << 10),
        ("MAX_PLAN_BYTES", MAX_PLAN_BYTES as u64, 1 << 20),
        ("MAX_FILE_LEN", MAX_FILE_LEN, 2 << 30),
        ("MAX_BACKUP_BYTES", MAX_BACKUP_BYTES, 4 << 30),
        ("MAX_ADD", MAX_ADD as u64, 8),
        ("MAX_TOKEN", MAX_TOKEN as u64, 40),
        (
            "RelPath::MAX_LEN",
            crate::path::RelPath::MAX_LEN as u64,
            240,
        ),
    ];
    for (name, now, frozen) in pinned {
        assert_eq!(
            now,
            frozen,
            "{}",
            changed(format!(
                "the limit {name} is {now}, format 1 reads up to {frozen}"
            ))
        );
    }
}

// ---------- unknown is refused cleanly ----------

/// The verdict of both rule sets (they must agree on form errors).
fn refused(bytes: &[u8]) -> &'static str {
    let verdict = |rules| match decode_with(bytes, &super::Limits::default(), rules) {
        Err(PlanError::Format(_)) => "format",
        Err(PlanError::Unparsable) => "unparsable",
        Err(PlanError::NotOneForm) => "not one form",
        Err(_) => "rule",
        Ok(_) => "ACCEPTED",
    };
    let (a, b) = (verdict(Rules::Recorded), verdict(Rules::Current));
    assert_eq!(a, b, "recorded and current rules disagree on a form error");
    a
}

/// Edits the canonical bytes of a frozen plan (as JSON), writes them back compactly (so the
/// only difference is the edit), and returns the verdict of the decoder.
fn mutate(name: &str, f: impl FnOnce(&mut Value)) -> &'static str {
    let b = freeze::read(FORMAT, name);
    let mut v: Value = serde_json::from_slice(&b).unwrap();
    f(&mut v);
    refused(&serde_json::to_vec(&v).unwrap())
}

#[test]
fn an_unknown_format_op_key_or_enum_value_is_refused_never_misread() {
    let _p = freeze::Production::on();
    let n = "topo-everything.json";
    assert_eq!(mutate(n, |v| v["format"] = json!(2)), "format");
    assert_eq!(mutate(n, |v| v["format"] = json!(0)), "format");
    assert_eq!(mutate(n, |v| v["format"] = json!("1")), "unparsable");
    assert_eq!(
        mutate(n, |v| {
            v.as_object_mut().unwrap().remove("format");
        }),
        "unparsable"
    );
    // A future op kind, a key where none is known, a variant of every closed enum.
    assert_eq!(
        mutate(n, |v| v["ops"][3] =
            json!({"byte_patch": {"root": 0, "path": "x"}})),
        "unparsable"
    );
    assert_eq!(mutate(n, |v| v["extra"] = json!(1)), "unparsable");
    assert_eq!(
        mutate(n, |v| v["ops"][3]["create_dir"]["extra"] = json!(1)),
        "unparsable"
    );
    assert_eq!(
        mutate(n, |v| v["roots"][0]["extra"] = json!(1)),
        "unparsable"
    );
    assert_eq!(mutate(n, |v| v["source"]["extra"] = json!(1)), "unparsable");
    assert_eq!(
        mutate(n, |v| v["source"]["picks"][0]["extra"] = json!(1)),
        "unparsable"
    );
    assert_eq!(
        mutate(n, |v| v["roots"][0]["kind"] = json!("network")),
        "unparsable"
    );
    assert_eq!(
        mutate(n, |v| v["roots"][0]["origin"] = json!({"store": {"id": 1}})),
        "unparsable"
    );
    assert_eq!(
        mutate(n, |v| v["roots"][2]["origin"]["user_folder"]["base"] =
            json!("downloads")),
        "unparsable"
    );
    assert_eq!(
        mutate(n, |v| v["ops"][9]["firewall_rule"]["direction"] =
            json!("in")),
        "unparsable"
    );
    assert_eq!(
        mutate(n, |v| v["ops"][4]["create_file"]["content"] =
            json!({"url": {"u": "x"}})),
        "unparsable"
    );
    let r = "registry.json";
    assert_eq!(
        mutate(r, |v| v["ops"][10]["gpu_pref"]["pref"] =
            json!("power_saving")),
        "unparsable"
    );
    assert_eq!(
        mutate(r, |v| v["ops"][4]["set_value"]["new"] =
            json!({"binary": "00"})),
        "unparsable"
    );
    assert_eq!(
        mutate(r, |v| v["ops"][9]["token_list"]["machine"][0]["view"] =
            json!("arm64")),
        "unparsable"
    );
    assert_eq!(
        mutate(r, |v| v["ops"][1]["create_key"]["slot"] =
            json!({"hklm_value": {"key": "x"}})),
        "unparsable"
    );
    let m = "topo-manual-kept-profile.json";
    assert_eq!(
        mutate(m, |v| v["manual"]["launch"]["method"] = json!("ifeo")),
        "unparsable"
    );
    assert_eq!(
        mutate(m, |v| v["manual"]["launch"]["priority"] = json!("realtime")),
        "unparsable"
    );
    assert_eq!(
        mutate(m, |v| v["manual"]["launch"]["cpu"]["mode"] =
            json!("medium")),
        "unparsable"
    );
    assert_eq!(
        mutate(m, |v| v["manual"]["script"] = json!("x")),
        "unparsable"
    );
}

#[test]
fn a_rewritten_spelling_is_not_the_one_form() {
    let _p = freeze::Production::on();
    // Pretty-printed or with reordered fields: a valid plan, but not the bytes `encode` writes.
    let b = freeze::read(FORMAT, "registry.json");
    let v: Value = serde_json::from_slice(&b).unwrap();
    assert_eq!(
        refused(&serde_json::to_vec_pretty(&v).unwrap()),
        "not one form"
    );
    let mut sp = b.clone();
    sp.push(b'\n');
    assert_eq!(refused(&sp), "not one form");
}

// ---------- the path corpus through the plan decoder ----------

/// Canonical bytes of a small plan with `root` as the root path and `rel` as a created folder.
fn tiny(root: &str, rel: &str) -> Vec<u8> {
    let lit = |s: &str| serde_json::to_string(s).unwrap();
    format!(
        r#"{{"format":1,"roots":[{{"kind":"game","path":{},"id":"000000000000000d-00000000000000000000000000000007","origin":"manual","main_exe":null}}],"ops":[{{"create_dir":{{"root":0,"path":{}}}}}]}}"#,
        lit(root),
        lit(rel)
    )
    .into_bytes()
}

fn corpus() -> Value {
    serde_json::from_slice(&freeze::read("paths", "paths.json")).unwrap()
}

#[test]
fn the_path_corpus_decides_the_same_through_the_recorded_plan_decoder() {
    let _p = freeze::Production::on();
    let c = corpus();
    for s in c["rel_accepted"].as_array().unwrap() {
        let rel = s.as_str().unwrap().replace('/', "\\");
        let b = tiny(r"D:\Games\G", &rel);
        for rules in [Rules::Recorded, Rules::Current] {
            let r = decode_with(&b, &super::Limits::default(), rules);
            assert!(
                r.is_ok(),
                "{}",
                changed(format!("{rel:?} was accepted in a recorded head: {r:?}"))
            );
        }
    }
    for s in c["rel_refused"].as_array().unwrap() {
        let b = tiny(r"D:\Games\G", s.as_str().unwrap());
        for rules in [Rules::Recorded, Rules::Current] {
            let r = decode_with(&b, &super::Limits::default(), rules);
            assert!(
                matches!(r, Err(PlanError::Unparsable)),
                "{}",
                changed(format!("{s} was refused in a recorded head, now: {r:?}"))
            );
        }
    }
    for a in c["root_accepted"].as_array().unwrap() {
        // The wire holds the normalised spelling only.
        let n = a["normalized"].as_str().unwrap();
        for rules in [Rules::Recorded, Rules::Current] {
            let r = decode_with(&tiny(n, "a"), &super::Limits::default(), rules);
            assert!(
                r.is_ok(),
                "{}",
                changed(format!("the root {n:?} was accepted: {r:?}"))
            );
        }
    }
    for s in c["root_refused"].as_array().unwrap() {
        let r = decode_recorded(&tiny(s.as_str().unwrap(), "a"));
        assert!(
            matches!(r, Err(PlanError::Unparsable)),
            "{}",
            changed(format!("the root {s} was refused, now: {r:?}"))
        );
    }
}

#[test]
fn the_executable_names_of_slots_keep_their_verdict_in_the_wire_parser() {
    let _p = freeze::Production::on();
    use crate::policy::registry::RegSlot;
    let c = corpus();
    for kind in ["compat_layers", "gpu_preference"] {
        let slot =
            |exe: &str| serde_json::from_value::<RegSlot>(json!({kind: {"root": 0, "exe": exe}}));
        for e in c["exe_slot_accepted"].as_array().unwrap() {
            let r = slot(e.as_str().unwrap());
            assert!(
                r.is_ok(),
                "{}",
                changed(format!("{kind} exe {e} was accepted: {r:?}"))
            );
        }
        for e in c["exe_slot_refused"].as_array().unwrap() {
            assert!(
                slot(e.as_str().unwrap()).is_err(),
                "{}",
                changed(format!("{kind} exe {e} was refused, now it is accepted"))
            );
        }
    }
}
