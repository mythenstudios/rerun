//! Journal format 1, frozen (R5, ADR 0034; ADR 0019 "Format freeze").
//!
//! `tests/fixtures/journal/frozen-1/` holds five transaction folders exactly as the journal
//! writes them (`head.json`, `NNNN.json`, `op-NNNN.bin`) and `expect.json`, the state each one
//! reads as. Together they hold every record kind and every value of `Observed`, `Closing` and
//! `Before`. Each folder must
//!
//! - load with [`Journal::load`] (hashes of the backups verified) to the state in `expect.json`
//!   with no anomaly, through the real reader and its grammar,
//! - have a `head.json` that decodes with `Rules::Recorded` (what a revert reads),
//! - have records that encode back to their own bytes (the one written form).
//!
//! The forget marker `<txn>.forgotten` is pinned as bytes too. `bless_frozen_journal` writes the
//! folders once (`RERUN_BLESS_FROZEN=1`); the normal run never writes them.

use std::path::Path;

use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};

use super::record::{self, Before, Digest, Record};
use super::{Closing, DirProof, InstanceTag, Journal, Observed, TxnId, VerifyBackups};
use crate::freeze::{self, changed};
use crate::path::RootPath;
use crate::plan::{self, Plan};
use crate::policy::root::{AppDir, Create, RootId};
use crate::sys::fake::FakeSystem;
use crate::sys::fs::{Fs, TmpName};

const FORMAT: &str = "journal";
const LAD: &str = r"C:\Users\Player\AppData\Local";
const JDIR: &str = r"C:\Users\Player\AppData\Local\Rerun\journal";

fn sha(b: &[u8]) -> [u8; 32] {
    Sha256::digest(b).into()
}

fn hex(b: &[u8]) -> String {
    use std::fmt::Write;
    b.iter().fold(String::new(), |mut s, x| {
        let _ = write!(s, "{x:02x}");
        s
    })
}

fn dg(b: &[u8]) -> Digest {
    Digest {
        sha256: sha(b),
        len: b.len() as u64,
    }
}

fn rid(serial: u64, file: u128) -> RootId {
    RootId {
        volume_serial: serial,
        file_id: file,
    }
}

// ---------- the fixtures (authoring, once) ----------

struct Txn {
    id: &'static str,
    /// The plan, as loose JSON; the head is what `Plan::encode` makes of it.
    head: Value,
    records: Vec<Record>,
    bins: Vec<(u16, Vec<u8>)>,
}

fn manual_root() -> Value {
    json!({"kind": "game", "path": r"E:\Games\Manual",
        "id": format!("000000000000000d-{:032x}", 7), "origin": "manual", "main_exe": "game.exe"})
}

fn steam_root() -> Value {
    json!({"kind": "game", "path": r"D:\SteamLibrary\steamapps\common\G",
        "id": format!("000000005eed0044-{:032x}", 0x22),
        "origin": {"steam": {"store": r"D:\SteamLibrary",
            "store_id": format!("000000005eed0044-{:032x}", 0x1d), "app_id": 220, "installdir": "G"}},
        "main_exe": "game.exe", "main_sha256": hex(&sha(b"main")), "other_exes": [r"bin\other.exe"]})
}

fn sz(text: &str) -> Vec<u8> {
    let mut d: Vec<u8> = text.encode_utf16().flat_map(u16::to_le_bytes).collect();
    d.extend([0, 0]);
    d
}

fn state_json(d: &[u8], inline: bool) -> Value {
    json!({"kind": if inline { 1 } else { 3 }, "len": d.len(), "sha256": hex(&sha(d)),
        "data": if inline { json!(hex(d)) } else { Value::Null }})
}

fn slot(name: &str) -> Value {
    json!({"game_value": {"vendor": "Other Vendor", "product": "Product", "rest": [], "name": name}})
}

fn txns() -> Vec<Txn> {
    let old_d3d9 = b"old d3d9 content".to_vec();
    let old_ini = b"[Display]\r\nWidth=1280\r\n".to_vec();
    let big: Vec<u8> = (0..2000u32).map(|i| (i % 251) as u8).collect();
    let hard = sz("hard");
    let t = |n: u64| TmpName::new(0xab, n);
    let req = Digest {
        sha256: sha(b"request"),
        len: 412,
    };
    let state = |d: &[u8]| {
        json!({"sha256": hex(&sha(d)), "len": d.len(),
        "attrs": {"readonly": false, "hidden": false, "system": false}})
    };
    let pk = |file: &str, label: &str| {
        json!({"package": {"id": "fix-pack", "version": "1.0",
        "file": file, "sha256": hex(&sha(label.as_bytes())), "len": label.len(), "config": false}})
    };
    let a = json!({"readonly": false, "hidden": false, "system": false});
    vec![
        // Applied and reverted: a folder, a replaced file with a backup and a left `.old`.
        Txn {
            id: "00000001-00000000000000ab",
            head: json!({"format": 1, "roots": [manual_root()], "ops": [
                {"create_dir": {"root": 0, "path": "mods"}},
                {"replace_file": {"root": 0, "path": "d3d9.dll", "old": state(&old_d3d9),
                    "content": pk(r"bin\d3d9.dll", "new d3d9"), "attrs": a}},
            ]}),
            records: vec![
                Record::Intent {
                    op: 0,
                    tmp: None,
                    before: None,
                },
                Record::Done {
                    op: 0,
                    file_id: Some(0x10),
                    old_left: false,
                },
                Record::Intent {
                    op: 1,
                    tmp: Some(t(1)),
                    before: Some(Before::Bin(dg(&old_d3d9))),
                },
                Record::Done {
                    op: 1,
                    file_id: Some(u128::MAX),
                    old_left: true,
                },
                Record::Applied { ops: 2 },
                Record::RevertIntent {
                    op: 1,
                    tmp: Some(t(2)),
                    from: None,
                    to: None,
                },
                Record::RevertDone {
                    op: 1,
                    observed: Observed::After,
                    old_left: vec![0],
                },
                Record::RevertIntent {
                    op: 0,
                    tmp: None,
                    from: None,
                    to: None,
                },
                Record::RevertDone {
                    op: 0,
                    observed: Observed::After,
                    old_left: vec![],
                },
                Record::Closed {
                    how: Closing::Reverted,
                },
            ],
            bins: vec![(1, old_d3d9.clone())],
        },
        // Registry values: an inline and a large old value; one found foreign; forgotten.
        Txn {
            id: "00000002-00000000000000ab",
            head: json!({"format": 1, "roots": [steam_root()], "ops": [
                {"set_value": {"slot": slot("Level"), "old": state_json(&hard, true), "new": {"dword": 3}}},
                {"set_value": {"slot": slot("Big"), "old": state_json(&big, false), "new": {"sz": "x"}}},
            ]}),
            records: vec![
                Record::Intent {
                    op: 0,
                    tmp: None,
                    before: Some(Before::Inline(hard.clone())),
                },
                Record::Done {
                    op: 0,
                    file_id: None,
                    old_left: false,
                },
                Record::Intent {
                    op: 1,
                    tmp: None,
                    before: Some(Before::Bin(dg(&big))),
                },
                Record::Done {
                    op: 1,
                    file_id: None,
                    old_left: false,
                },
                Record::Applied { ops: 2 },
                Record::RevertIntent {
                    op: 1,
                    tmp: None,
                    from: None,
                    to: None,
                },
                Record::RevertDone {
                    op: 1,
                    observed: Observed::Foreign,
                    old_left: vec![],
                },
                Record::Closed {
                    how: Closing::Forgotten,
                },
            ],
            bins: vec![(1, big.clone())],
        },
        // An apply that stopped in op 1: rolled back, with a semantic revert (`from` and `to`).
        Txn {
            id: "00000003-00000000000000ab",
            head: json!({"format": 1, "roots": [manual_root()], "ops": [
                {"create_dir": {"root": 0, "path": "mods"}},
                {"ini_value": {"root": 0, "path": r"Config\game.ini", "old": state(&old_ini),
                    "new": {"sha256": hex(&sha(b"new ini")), "len": 22},
                    "edits": [{"section": "Display", "key": "Width", "old": {"value": "1280"}, "new": "1920"}]}},
            ]}),
            records: vec![
                Record::Intent {
                    op: 0,
                    tmp: None,
                    before: None,
                },
                Record::Done {
                    op: 0,
                    file_id: Some(1),
                    old_left: false,
                },
                Record::Intent {
                    op: 1,
                    tmp: Some(t(3)),
                    before: Some(Before::Bin(dg(&old_ini))),
                },
                Record::RevertIntent {
                    op: 1,
                    tmp: Some(t(4)),
                    from: Some(dg(b"half written")),
                    to: Some(dg(&old_ini)),
                },
                Record::RevertDone {
                    op: 1,
                    observed: Observed::Drifted,
                    old_left: vec![],
                },
                Record::RevertIntent {
                    op: 0,
                    tmp: None,
                    from: None,
                    to: None,
                },
                Record::RevertDone {
                    op: 0,
                    observed: Observed::Before,
                    old_left: vec![],
                },
                Record::Closed {
                    how: Closing::RolledBack,
                },
            ],
            bins: vec![(1, old_ini.clone())],
        },
        // The helper batch (ADR 0023): a firewall rule as the last op.
        Txn {
            id: "00000004-00000000000000ab",
            head: json!({"format": 1, "roots": [steam_root()], "ops": [
                {"create_dir": {"root": 0, "path": "mods"}},
                {"firewall_rule": {"root": 0, "program": r"bin\other.exe", "direction": "out"}},
            ], "source": {"index": hex(&sha(b"index")), "topo": "invented-arena", "rev": 2,
                "picks": [{"issue": "network", "variant": "block"}]}}),
            records: vec![
                Record::Intent {
                    op: 0,
                    tmp: None,
                    before: None,
                },
                Record::Done {
                    op: 0,
                    file_id: Some(2),
                    old_left: false,
                },
                Record::HelperBatch {
                    first: 1,
                    last: 1,
                    request: req,
                },
                Record::Done {
                    op: 1,
                    file_id: None,
                    old_left: false,
                },
                Record::Applied { ops: 2 },
                Record::RevertBatch {
                    first: 1,
                    last: 1,
                    request: Some(req),
                },
                Record::RevertBatch {
                    first: 1,
                    last: 1,
                    request: None,
                },
                Record::RevertDone {
                    op: 1,
                    observed: Observed::After,
                    old_left: vec![],
                },
                Record::RevertIntent {
                    op: 0,
                    tmp: None,
                    from: None,
                    to: None,
                },
                Record::RevertDone {
                    op: 0,
                    observed: Observed::Before,
                    old_left: vec![],
                },
                Record::Closed {
                    how: Closing::Reverted,
                },
            ],
            bins: vec![],
        },
        // A moved Steam library (`Rebind`) and folders left to a later transaction (`Kept`).
        Txn {
            id: "00000005-00000000000000ab",
            head: json!({"format": 1, "roots": [steam_root()], "ops": [
                {"create_dir": {"root": 0, "path": "mods"}},
                {"create_dir": {"root": 0, "path": "saves"}},
            ]}),
            records: vec![
                Record::Intent {
                    op: 0,
                    tmp: None,
                    before: None,
                },
                Record::Done {
                    op: 0,
                    file_id: Some(5),
                    old_left: false,
                },
                Record::Intent {
                    op: 1,
                    tmp: None,
                    before: None,
                },
                Record::Done {
                    op: 1,
                    file_id: Some(6),
                    old_left: false,
                },
                Record::Applied { ops: 2 },
                Record::Rebind {
                    root: 0,
                    old: rid(0x5eed_0044, 0x22),
                    store: RootPath::new(r"F:\Games\Steam").unwrap(),
                    store_id: rid(0x5eed_0045, 1),
                    id: rid(0x5eed_0045, 9),
                    dirs: vec![
                        DirProof { op: 0, file_id: 5 },
                        DirProof {
                            op: 1,
                            file_id: u128::MAX,
                        },
                    ],
                },
                Record::RevertIntent {
                    op: 1,
                    tmp: None,
                    from: None,
                    to: None,
                },
                Record::RevertDone {
                    op: 1,
                    observed: Observed::Kept,
                    old_left: vec![],
                },
                Record::RevertIntent {
                    op: 0,
                    tmp: None,
                    from: None,
                    to: None,
                },
                Record::RevertDone {
                    op: 0,
                    observed: Observed::Kept,
                    old_left: vec![],
                },
                Record::Closed {
                    how: Closing::Reverted,
                },
            ],
            bins: vec![],
        },
    ]
}

/// The expected states, by transaction.
const EXPECT: &[(&str, &str)] = &[
    ("00000001-00000000000000ab", "Closed(Reverted)"),
    ("00000002-00000000000000ab", "Closed(Forgotten)"),
    ("00000003-00000000000000ab", "Closed(RolledBack)"),
    ("00000004-00000000000000ab", "Closed(Reverted)"),
    ("00000005-00000000000000ab", "Closed(Reverted)"),
];

#[test]
fn bless_frozen_journal() {
    if !freeze::blessing() {
        return;
    }
    let _p = Production::on();
    for t in txns() {
        let plan: Plan = serde_json::from_value(t.head).unwrap_or_else(|e| panic!("{}: {e}", t.id));
        let head = plan.encode().unwrap_or_else(|e| panic!("{}: {e}", t.id));
        freeze::bless(FORMAT, &format!("{}/head.json", t.id), head.bytes());
        let h = sha(head.bytes());
        for (i, r) in t.records.iter().enumerate() {
            let n = u16::try_from(i + 1).unwrap();
            let bytes = record::encode(n, &h, r).unwrap();
            freeze::bless(FORMAT, &format!("{}/{n:04}.json", t.id), &bytes);
        }
        for (op, data) in &t.bins {
            freeze::bless(FORMAT, &format!("{}/op-{op:04}.bin", t.id), data);
        }
    }
    let expect: serde_json::Map<String, Value> = EXPECT
        .iter()
        .map(|(k, v)| ((*k).to_owned(), json!(v)))
        .collect();
    let mut b = serde_json::to_vec_pretty(&expect).unwrap();
    b.push(b'\n');
    freeze::bless(FORMAT, "expect.json", &b);
    // The forget marker of a damaged transaction holds the hex of its head hash.
    let head = freeze::dir(FORMAT).join("00000002-00000000000000ab/head.json");
    #[expect(
        clippy::disallowed_methods,
        reason = "bless helper: reads its own fixture"
    )]
    let head = std::fs::read(head).unwrap();
    freeze::bless(
        FORMAT,
        "markers/00000002-00000000000000ab.forgotten",
        hex(&sha(&head)).as_bytes(),
    );
    freeze::bless(FORMAT, "markers/00000003-00000000000000ab.forgotten", b"");
}

// ---------- the freeze ----------

struct Production;

impl Production {
    fn on() -> Self {
        crate::policy::registry::layers::knob::production(true);
        Self
    }
}

impl Drop for Production {
    fn drop(&mut self) {
        crate::policy::registry::layers::knob::production(false);
    }
}

#[expect(
    clippy::disallowed_methods,
    reason = "test: lists a repository fixture folder"
)]
fn folders() -> Vec<String> {
    let mut v: Vec<String> = std::fs::read_dir(freeze::dir(FORMAT))
        .unwrap_or_else(|e| {
            panic!(
                "{}",
                changed(format!("the journal fixtures are missing ({e})"))
            )
        })
        .filter_map(Result::ok)
        .filter(|e| e.path().is_dir())
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .filter(|n| n.parse::<TxnId>().is_ok())
        .collect();
    v.sort();
    v
}

fn expect() -> Value {
    serde_json::from_slice(&freeze::read(FORMAT, "expect.json")).unwrap()
}

/// The folder's files, by name.
fn contents(txn: &str) -> Vec<(String, Vec<u8>)> {
    let mut v = freeze::files(FORMAT, txn, "json");
    v.extend(freeze::files_any(FORMAT, txn, "bin"));
    v
}

#[test]
fn frozen_transactions_load_to_their_state_through_the_real_reader() {
    let _p = Production::on();
    let names = folders();
    assert_eq!(
        names.len(),
        EXPECT.len(),
        "{}",
        changed("a frozen transaction folder is missing")
    );
    let sys = FakeSystem::builder().dir(LAD).build().unwrap();
    for n in &names {
        for (file, bytes) in contents(n) {
            sys.fake_fs()
                .put_file(Path::new(&format!(r"{JDIR}\{n}\{file}")), &bytes)
                .unwrap();
        }
    }
    let app = AppDir::open(&sys, Create::IfMissing).unwrap().unwrap();
    let j = Journal::new(&app, InstanceTag::fixed(1));
    let want = expect();
    for n in &names {
        let id: TxnId = n.parse().unwrap();
        let v = j
            .load(&id, VerifyBackups::Hash)
            .unwrap_or_else(|e| panic!("{}", changed(format!("{n} no longer loads: {e}"))));
        assert_eq!(
            format!("{:?}", v.state),
            want[n.as_str()].as_str().unwrap(),
            "{}",
            changed(format!("{n} reads as another state"))
        );
        assert!(
            v.anomaly.is_none(),
            "{}",
            changed(format!("{n} has an anomaly: {:?}", v.anomaly))
        );
        assert!(
            v.head_usable(),
            "{}",
            changed(format!("the head of {n} is no longer usable"))
        );
        // What a revert reads: the head as recorded.
        let head = v.head.as_deref().unwrap();
        plan::decode_recorded(head).unwrap_or_else(|e| {
            panic!(
                "{}",
                changed(format!(
                    "the head of {n} no longer decodes as recorded: {e}"
                ))
            )
        });
    }
    // The listing agrees (every folder is a transaction, nothing is foreign or purging).
    let l = j.list().unwrap();
    assert_eq!((l.txns.len(), l.foreign, l.purging), (names.len(), 0, 0));
    assert!(
        l.txns.iter().all(|t| t.view.is_ok()),
        "{}",
        changed("a listed transaction is an error")
    );
}

#[test]
fn frozen_records_read_back_byte_for_byte() {
    for n in folders() {
        let head = sha(&freeze::read(FORMAT, &format!("{n}/head.json")));
        for (file, bytes) in freeze::files(FORMAT, &n, "json") {
            let Some(num) = file
                .strip_suffix(".json")
                .and_then(|s| s.parse::<u16>().ok())
            else {
                continue;
            };
            let r = record::decode(&bytes, num, &head).unwrap_or_else(|e| {
                panic!("{}", changed(format!("{n}/{file} no longer decodes: {e}")))
            });
            assert!(
                record::encode(num, &head, &r).unwrap() == bytes,
                "{}",
                changed(format!("{n}/{file} does not encode back to its bytes"))
            );
        }
    }
}

#[test]
fn every_record_kind_and_value_is_covered() {
    let mut words = std::collections::BTreeSet::new();
    for n in folders() {
        for (file, bytes) in freeze::files(FORMAT, &n, "json") {
            if file
                .strip_suffix(".json")
                .is_some_and(|s| s.parse::<u16>().is_ok())
            {
                freeze::words(&serde_json::from_slice(&bytes).unwrap(), &mut words);
            }
        }
    }
    for w in [
        "intent",
        "done",
        "helper_batch",
        "applied",
        "revert_intent",
        "revert_batch",
        "revert_done",
        "rebind",
        "closed",
        "bin",
        "inline",
        "from",
        "to",
        "dirs",
        "request",
        "old_left",
        "=before",
        "=after",
        "=drifted",
        "=foreign",
        "=kept",
        "=rolled_back",
        "=reverted",
        "=forgotten",
    ] {
        assert!(
            words.contains(w),
            "{}",
            changed(format!("no frozen record uses {w}; add one"))
        );
    }
}

#[test]
fn the_forget_marker_is_the_hex_of_the_head_hash() {
    let sys = FakeSystem::builder().dir(LAD).build().unwrap();
    let app = AppDir::open(&sys, Create::IfMissing).unwrap().unwrap();
    let j = Journal::new(&app, InstanceTag::fixed(1));
    let lock = j.lock().unwrap();
    for (n, with_head) in [
        ("00000002-00000000000000ab", true),
        ("00000003-00000000000000ab", false),
    ] {
        let id: TxnId = n.parse().unwrap();
        let head = sha(&freeze::read(FORMAT, &format!("{n}/head.json")));
        lock.forget_marker(&id, with_head.then_some(&head)).unwrap();
        #[expect(clippy::disallowed_methods, reason = "test: reads back from the fake")]
        let d = sys.fake_fs().open_dir(Path::new(JDIR)).unwrap();
        let got = d
            .read(&crate::path::RelPath::parse(&format!("{n}.forgotten")).unwrap())
            .unwrap();
        let want = freeze::read(FORMAT, &format!("markers/{n}.forgotten"));
        assert!(
            got == want,
            "{}",
            changed(format!("the forget marker of {n} is written differently"))
        );
    }
}

// ---------- unknown is refused cleanly ----------

fn record_file(txn: &str, n: u16) -> (Vec<u8>, [u8; 32]) {
    let head = sha(&freeze::read(FORMAT, &format!("{txn}/head.json")));
    (freeze::read(FORMAT, &format!("{txn}/{n:04}.json")), head)
}

#[test]
fn an_unknown_format_kind_key_or_value_is_a_clean_damage_never_a_misread() {
    use super::Damage;
    let t = "00000001-00000000000000ab";
    let (b, head) = record_file(t, 7);
    let v: Value = serde_json::from_slice(&b).unwrap();
    let verdict =
        |v: &Value| record::decode(&serde_json::to_vec(v).unwrap(), 7, &head).unwrap_err();
    let mut x = v.clone();
    x["format"] = json!(2);
    assert_eq!(verdict(&x), Damage::Format { n: 7 });
    let mut x = v.clone();
    x["format"] = json!(0);
    assert_eq!(verdict(&x), Damage::Format { n: 7 });
    let mut x = v.clone();
    x["record"] = json!({"checkpoint": {"op": 1}});
    assert_eq!(verdict(&x), Damage::Unparsable { n: 7 });
    let mut x = v.clone();
    x["record"]["revert_done"]["observed"] = json!("moved");
    assert_eq!(verdict(&x), Damage::Unparsable { n: 7 });
    let mut x = v.clone();
    x["record"]["revert_done"]["extra"] = json!(1);
    assert_eq!(verdict(&x), Damage::Unparsable { n: 7 });
    let mut x = v.clone();
    x["extra"] = json!(1);
    assert_eq!(verdict(&x), Damage::Unparsable { n: 7 });
    let (b10, head) = record_file(t, 10);
    let mut x: Value = serde_json::from_slice(&b10).unwrap();
    x["record"]["closed"]["how"] = json!("abandoned");
    assert_eq!(
        record::decode(&serde_json::to_vec(&x).unwrap(), 10, &head).unwrap_err(),
        Damage::Unparsable { n: 10 }
    );
    // The wrong number and the wrong head are named, not misread.
    assert_eq!(
        record::decode(&b, 8, &head).unwrap_err(),
        Damage::Numbering { n: 8 }
    );
    assert_eq!(
        record::decode(&b, 7, &[0; 32]).unwrap_err(),
        Damage::HeadHash { n: 7 }
    );
    // One written form: pretty-printed or with a trailing newline is not that form.
    assert_eq!(
        record::decode(
            &serde_json::to_vec_pretty(&v).unwrap(),
            7,
            &sha(&freeze::read(FORMAT, &format!("{t}/head.json")))
        )
        .unwrap_err(),
        Damage::Unparsable { n: 7 }
    );
}
