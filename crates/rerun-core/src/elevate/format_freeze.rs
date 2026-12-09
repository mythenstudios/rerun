//! The helper's wire formats, frozen (R5, ADR 0034; ADR 0023 §4, §7, §12).
//!
//! No helper ships in the first release (ADR 0023, decision of 2026-11-25), but the formats exist
//! in the CLI and in the journal (`HelperBatch` and `RevertBatch` records name the request by
//! digest), so they are frozen with the rest: the request file (`request-format 1`: add and
//! remove), its command line, and the helper's exit code (the response, one `u32`).
//!
//! `tests/fixtures/helper/frozen-1/` holds `add.json`, `remove.json`, `command-line.txt` and
//! `exit-codes.json` (valid codes with their decoding, and codes that must stay refused).
//! `bless_frozen_helper` writes them once (`RERUN_BLESS_FROZEN=1`).

use std::ffi::OsString;

use serde_json::{Value, json};

use super::MAX_BATCH_OPS;
use super::exit::HelperExit;
use super::request::{self, RequestError, RequestRef};
use crate::freeze::{self, changed};

const FORMAT: &str = "helper";
/// The build ID the frozen requests carry (the helper refuses another, ADR 0023 §2).
const BUILD: &str = "0.1.0+frozen";

fn hexd(c: char, n: usize) -> String {
    std::iter::repeat_n(c, n).collect()
}

// ---------- the fixtures (authoring, once) ----------

fn add_loose() -> Value {
    json!({
        "format": 1, "build": BUILD, "txn": "00000007-00000000000000ab",
        "body": {"add": {
            "source": {"index": hexd('a', 64), "topo": "invented-arena", "rev": 2,
                "picks": [{"issue": "network", "variant": "block"}],
                "choices": [{"option": "frame-cap", "value": "sixty"}],
                "kept_profile": hexd('b', 64)},
            "index_dir": {"volume": "{11111111-2222-3333-4444-555555555555}", "file_id": hexd('c', 32)},
            "root": {"volume": "{11111111-2222-3333-4444-555555555555}",
                "id": "000000005eed0044-00000000000000000000000000000022",
                "path": r"D:\SteamLibrary\steamapps\common\G"},
            "ops": [{"op": 2, "program": "arena.exe", "direction": "out"},
                    {"op": 3, "program": r"bin\arena_gl.exe", "direction": "out"}]
        }}
    })
}

fn remove_loose() -> Value {
    json!({
        "format": 1, "build": BUILD, "txn": "00000007-00000000000000ab",
        "body": {"remove": {
            "topo": "invented-arena",
            "ops": [{"op": 0, "program": r"D:\SteamLibrary\steamapps\common\G\arena.exe", "direction": "out"}]
        }}
    })
}

fn canonical(v: &Value) -> Vec<u8> {
    let loose = serde_json::to_vec(v).unwrap();
    let r = request::decode(&loose, BUILD).unwrap_or_else(|e| panic!("{e}"));
    request::encode(&r).unwrap()
}

/// Every valid code the enumeration finds, with its decoding; the bytes of `exit-codes.json`.
fn exit_codes() -> Value {
    let mut valid = Vec::new();
    let patterns: [&dyn Fn(usize) -> u32; 3] = [
        &|_| 0,
        &|n| (0..n).fold(0, |a, i| a | (2 << (2 * i))),
        &|n| {
            (0..n).fold(0, |a, i| {
                a | (((u32::try_from(i).unwrap() % 3) + 1) << (2 * i))
            })
        },
    ];
    for batch in [1, MAX_BATCH_OPS] {
        for class in 0..16u32 {
            for reason in 0..16u32 {
                for p in &patterns {
                    let code = (0x52 << 24) | (class << 20) | (reason << 16) | p(batch);
                    if let Some(x) = HelperExit::from_code(code, batch) {
                        valid.push(json!({
                            "code": format!("{code:#010x}"), "batch": batch,
                            "class": format!("{:?}", x.class),
                            "reason": x.reason.map(|r| format!("{r:?}")),
                            "ops": x.ops.iter().take(batch).map(|o| format!("{o:?}")).collect::<Vec<_>>(),
                        }));
                    }
                }
            }
        }
    }
    let refused: Vec<Value> = [
        (0x0000_0000u32, 1usize),
        (0x5100_0000, 1),
        (0x5300_0000, 1),
        (0x52f0_0000, 1),
        (0xc000_0005, 1),
        (0x0000_0103, 1),
        (0x5200_0000, 1),
        (0x5210_0000, 1),
        (0x5201_0001, 1),
        (0x5210_0003, 1),
        (0x5220_0001, 9),
        (0x5200_000a, 1),
        (0x5200_0006, 1),
        (0x5220_0100, 1),
    ]
    .iter()
    .map(|(c, b)| json!({"code": format!("{c:#010x}"), "batch": b}))
    .collect();
    json!({"valid": valid, "refused": refused})
}

#[test]
fn bless_frozen_helper() {
    if !freeze::blessing() {
        return;
    }
    freeze::bless(FORMAT, "add.json", &canonical(&add_loose()));
    freeze::bless(FORMAT, "remove.json", &canonical(&remove_loose()));
    let line = RequestRef {
        dir: request::DirRef {
            volume: crate::sys::VolumeGuid::parse("{11111111-2222-3333-4444-555555555555}")
                .unwrap(),
            file_id: 0x0123_4567_89ab_cdef_0123_4567_89ab_cdef,
        },
        name: request::RequestName::parse("00000007-00000000000000ab-1.req").unwrap(),
    }
    .to_args(&[0xa5; 32]);
    freeze::bless(
        FORMAT,
        "command-line.txt",
        format!("{}\n", line.join("\n")).as_bytes(),
    );
    let mut b = serde_json::to_vec_pretty(&exit_codes()).unwrap();
    b.push(b'\n');
    freeze::bless(FORMAT, "exit-codes.json", &b);
}

// ---------- the freeze ----------

#[test]
fn frozen_requests_decode_and_read_back_byte_for_byte() {
    for name in ["add.json", "remove.json"] {
        let b = freeze::read(FORMAT, name);
        let r = request::decode(&b, BUILD)
            .unwrap_or_else(|e| panic!("{}", changed(format!("{name} no longer decodes: {e}"))));
        assert!(
            request::encode(&r).unwrap() == b,
            "{}",
            changed(format!("{name} does not encode back to its bytes"))
        );
    }
    let mut words = std::collections::BTreeSet::new();
    for name in ["add.json", "remove.json"] {
        freeze::words(
            &serde_json::from_slice(&freeze::read(FORMAT, name)).unwrap(),
            &mut words,
        );
    }
    for w in [
        "add",
        "remove",
        "source",
        "choices",
        "kept_profile",
        "index_dir",
        "volume",
        "file_id",
        "root",
        "ops",
        "program",
        "=out",
        "topo",
    ] {
        assert!(
            words.contains(w),
            "{}",
            changed(format!("no frozen request uses {w}"))
        );
    }
}

#[test]
fn the_command_line_keeps_its_form() {
    let text = String::from_utf8(freeze::read(FORMAT, "command-line.txt")).unwrap();
    let args: Vec<OsString> = text.lines().map(OsString::from).collect();
    let (r, sha) = RequestRef::parse_args(&args)
        .unwrap_or_else(|| panic!("{}", changed("the helper command line no longer parses")));
    let back = r.to_args(&sha);
    assert_eq!(
        back.join("\n") + "\n",
        text,
        "{}",
        changed("the command line is written differently")
    );
}

#[test]
fn frozen_exit_codes_decode_to_their_meaning_and_back() {
    let v: Value = serde_json::from_slice(&freeze::read(FORMAT, "exit-codes.json")).unwrap();
    let code =
        |s: &Value| u32::from_str_radix(s.as_str().unwrap().trim_start_matches("0x"), 16).unwrap();
    let valid = v["valid"].as_array().unwrap();
    assert!(
        valid.len() > 50,
        "{}",
        changed("the exit-code table shrank")
    );
    let (mut classes, mut reasons) = (
        std::collections::BTreeSet::new(),
        std::collections::BTreeSet::new(),
    );
    for e in valid {
        let (c, batch) = (
            code(&e["code"]),
            usize::try_from(e["batch"].as_u64().unwrap()).unwrap(),
        );
        let x = HelperExit::from_code(c, batch).unwrap_or_else(|| {
            panic!("{}", changed(format!("exit code {c:#x} no longer decodes")))
        });
        assert_eq!(
            format!("{:?}", x.class),
            e["class"].as_str().unwrap(),
            "{}",
            changed(format!("class of {c:#x}"))
        );
        assert_eq!(
            x.reason.map(|r| format!("{r:?}")),
            e["reason"].as_str().map(str::to_owned),
            "{}",
            changed(format!("reason of {c:#x}"))
        );
        let ops: Vec<String> = x.ops.iter().take(batch).map(|o| format!("{o:?}")).collect();
        let want: Vec<String> = e["ops"]
            .as_array()
            .unwrap()
            .iter()
            .map(|o| o.as_str().unwrap().to_owned())
            .collect();
        assert_eq!(ops, want, "{}", changed(format!("ops of {c:#x}")));
        assert_eq!(
            x.to_code(),
            c,
            "{}",
            changed(format!("{c:#x} encodes to another code"))
        );
        classes.insert(format!("{:?}", x.class));
        if let Some(r) = x.reason {
            reasons.insert(format!("{r:?}"));
        }
    }
    assert_eq!(
        classes.len(),
        4,
        "{}",
        changed("a class of the exit code is not covered")
    );
    assert_eq!(
        reasons.len(),
        15,
        "{}",
        changed("a reason of the exit code is not covered")
    );
    for e in v["refused"].as_array().unwrap() {
        let (c, batch) = (
            code(&e["code"]),
            usize::try_from(e["batch"].as_u64().unwrap()).unwrap(),
        );
        assert!(
            HelperExit::from_code(c, batch).is_none(),
            "{}",
            changed(format!("exit code {c:#x} was refused and is now read"))
        );
    }
}

// ---------- unknown is refused cleanly ----------

fn verdict(v: &Value) -> RequestError {
    request::decode(&serde_json::to_vec(v).unwrap(), BUILD).unwrap_err()
}

#[test]
fn an_unknown_format_key_body_or_value_is_refused_cleanly() {
    let add: Value = serde_json::from_slice(&freeze::read(FORMAT, "add.json")).unwrap();
    let mut x = add.clone();
    x["format"] = json!(2);
    assert_eq!(verdict(&x), RequestError::Format);
    x["format"] = json!(0);
    assert_eq!(verdict(&x), RequestError::Format);
    let mut x = add.clone();
    x.as_object_mut().unwrap().remove("format");
    assert_eq!(verdict(&x), RequestError::Format);
    let mut x = add.clone();
    x["build"] = json!("0.1.0+other");
    assert_eq!(verdict(&x), RequestError::Build);
    let form = |x: &Value| matches!(verdict(x), RequestError::Form(_));
    let mut x = add.clone();
    x["extra"] = json!(1);
    assert!(form(&x));
    let mut x = add.clone();
    x["body"] = json!({"run": {"command": "x"}});
    assert!(form(&x));
    let mut x = add.clone();
    x["body"]["add"]["ops"][0]["direction"] = json!("in");
    assert!(form(&x));
    let mut x = add.clone();
    x["body"]["add"]["source"]["extra"] = json!(1);
    assert!(form(&x));
    let mut x = add;
    x["body"]["add"]["ops"] = json!([]);
    assert!(form(&x));
}
