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

use super::{Op, Plan, PlanError, PlanHash, Rules, decode, decode_recorded, decode_with};
use crate::freeze::{self, changed};
use crate::policy::registry::layers::knob as layers_knob;

const FORMAT: &str = "plan";

/// The production token tables for this thread (the core's tests use synthetic ones by
/// default): the frozen plans hold the real spellings.
struct Production;

impl Production {
    fn on() -> Self {
        layers_knob::production(true);
        Self
    }
}

impl Drop for Production {
    fn drop(&mut self) {
        layers_knob::production(false);
    }
}

/// Frozen plans a tightened rule for new values may refuse under [`Rules::Current`] (none yet).
/// Adding a name here is a deliberate decision recorded in ADR 0034, never a way to quiet a
/// failure.
const RECORDED_ONLY: &[&str] = &[];

/// Every op kind of the plan format, by its wire name. `kind` is exhaustive on purpose: a new
/// op kind does not compile until it is listed here, and `every_op_kind_is_covered` then asks
/// for a frozen fixture that holds it.
const OP_KINDS: &[&str] = &[
    "create_dir",
    "create_file",
    "replace_file",
    "create_key",
    "set_value",
    "token_list",
    "gpu_pref",
    "ini_value",
    "hold",
    "firewall_rule",
];

fn kind(op: &Op) -> &'static str {
    match op {
        Op::CreateDir { .. } => "create_dir",
        Op::CreateFile { .. } => "create_file",
        Op::ReplaceFile { .. } => "replace_file",
        Op::CreateKey { .. } => "create_key",
        Op::SetValue { .. } => "set_value",
        Op::TokenList { .. } => "token_list",
        Op::GpuPref { .. } => "gpu_pref",
        Op::IniValue { .. } => "ini_value",
        Op::Hold { .. } => "hold",
        Op::FirewallRule { .. } => "firewall_rule",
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

fn plan_manual_own() -> Value {
    let g = golden("topo-220");
    json!({
        "format": 1,
        "roots": [steam_root(0x22, Some("game.exe"), Some(vec![])), profiles_root()],
        "ops": [
            g["ops"][0],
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
    let _p = Production::on();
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
}

// ---------- the freeze ----------

fn frozen() -> Vec<(String, Vec<u8>)> {
    freeze::files(FORMAT, ".", "json")
}

#[test]
fn frozen_plans_decode_with_the_recorded_rules_and_read_back_byte_for_byte() {
    let _p = Production::on();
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
    let _p = Production::on();
    for (name, b) in frozen() {
        if RECORDED_ONLY.iter().any(|r| name == format!("{r}.json")) {
            continue;
        }
        let p = decode(&b).unwrap_or_else(|e| {
            panic!(
                "{}",
                changed(format!(
                    "{name} no longer decodes with the current rules: {e}"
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
fn every_op_kind_is_covered() {
    let _p = Production::on();
    let mut seen = std::collections::BTreeSet::new();
    for (name, b) in frozen() {
        for op in &decode_recorded(&b).unwrap().ops {
            seen.insert(kind(op));
        }
        let _ = name;
    }
    for k in OP_KINDS {
        assert!(
            seen.contains(k),
            "{}",
            changed(format!("no frozen plan holds an op of kind {k}; add one"))
        );
    }
}

#[test]
fn every_variant_and_optional_field_is_covered() {
    let _p = Production::on();
    let mut words = std::collections::BTreeSet::new();
    for (_, b) in frozen() {
        freeze::words(&serde_json::from_slice(&b).unwrap(), &mut words);
    }
    // Content kinds, root kinds and origins, value forms, INI old forms, sources, manual parts.
    for w in [
        "package",
        "inline",
        "patch",
        "config",
        "=game",
        "=profiles",
        "=user_data",
        "=manual",
        "=app_dir",
        "steam",
        "user_folder",
        "=documents",
        "main_sha256",
        "other_exes",
        "dword",
        "qword",
        "sz",
        "game_value",
        "compat_layers",
        "gpu_preference",
        "=high_performance",
        "=native",
        "=wow32",
        "machine",
        "value",
        "=no_key",
        "=no_section",
        "source",
        "picks",
        "choices",
        "kept_profile",
        "manual",
        "launch",
        "layers",
        "exe",
        "=direct",
        "=watch",
        "cpu",
        "pick",
        "priority",
        "start",
        "=soft",
        "=hard",
        "=core",
        "=largest",
        "=above_normal",
        "=high",
        "=out",
        "program",
        "data",
        "edits",
    ] {
        assert!(
            words.contains(w),
            "{}",
            changed(format!("no frozen plan uses {w}; add one"))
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
    let _p = Production::on();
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
    let _p = Production::on();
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
    let _p = Production::on();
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
        let r = decode_recorded(&tiny(n, "a"));
        assert!(
            r.is_ok(),
            "{}",
            changed(format!("the root {n:?} was accepted: {r:?}"))
        );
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
    let _p = Production::on();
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
