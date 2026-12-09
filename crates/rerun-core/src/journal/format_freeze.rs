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

/// The transactions of the fixtures, in order.
const TXNS: &[&str] = &[
    "00000001-00000000000000ab",
    "00000002-00000000000000ab",
    "00000003-00000000000000ab",
    "00000004-00000000000000ab",
    "00000005-00000000000000ab",
];

/// The folder names the read side of the forget marker and the purge tombstone is pinned with.
const MARKED: &str = "00000006-00000000000000ab";
const PURGED: &str = "00000007-00000000000000ab";
const PURGED_OTHER_HEAD: &str = "00000008-00000000000000ab";

/// A fake system with `files` (name, bytes) below `journal\<txn>` for every entry.
/// The files of one folder, by name.
type Files = Vec<(String, Vec<u8>)>;

fn world(files: &[(&str, Files)]) -> FakeSystem {
    let sys = FakeSystem::builder().dir(LAD).build().unwrap();
    for (txn, fs) in files {
        for (file, bytes) in fs {
            sys.fake_fs()
                .put_file(Path::new(&format!(r"{JDIR}\{txn}\{file}")), bytes)
                .unwrap();
        }
    }
    sys
}

/// The files of the first `k` records of `txn` (the prefix a crash leaves): the head, records
/// `0001..k` and the backups of the ops that have an intent among them.
fn prefix(txn: &str, k: usize) -> Vec<(String, Vec<u8>)> {
    let head = freeze::read(FORMAT, &format!("{txn}/head.json"));
    let h = sha(&head);
    let mut out = vec![("head.json".to_owned(), head)];
    let mut intents = Vec::new();
    for n in 1..=k {
        let name = format!("{n:04}.json");
        let bytes = freeze::read(FORMAT, &format!("{txn}/{name}"));
        let n16 = u16::try_from(n).unwrap();
        if let Record::Intent { op, .. } = record::decode(&bytes, n16, &h).unwrap() {
            intents.push(op);
        }
        out.push((name, bytes));
    }
    for (file, bytes) in freeze::files_any(FORMAT, txn, "bin") {
        let op: u16 = file
            .trim_start_matches("op-")
            .trim_end_matches(".bin")
            .parse()
            .unwrap();
        if intents.contains(&op) {
            out.push((file, bytes));
        }
    }
    out
}

fn record_count(txn: &str) -> usize {
    freeze::files(FORMAT, txn, "json")
        .iter()
        .filter(|(f, _)| {
            f.strip_suffix(".json")
                .is_some_and(|s| s.parse::<u16>().is_ok())
        })
        .count()
}

/// The state the real reader gives the first `k` records, and whether `resume` takes it.
fn state_of_prefix(txn: &str, k: usize) -> (String, bool) {
    let sys = world(&[(txn, prefix(txn, k))]);
    let app = AppDir::open(&sys, Create::IfMissing).unwrap().unwrap();
    let j = Journal::new(&app, InstanceTag::fixed(1));
    let id: TxnId = txn.parse().unwrap();
    let v = j.load(&id, VerifyBackups::Hash).unwrap();
    assert!(
        v.anomaly.is_none(),
        "{}",
        changed(format!("{txn} with {k} records has an anomaly"))
    );
    let resumable = j.lock().unwrap().resume(&id).is_ok();
    (format!("{:?}", v.state), resumable)
}

#[test]
fn bless_frozen_journal() {
    if !freeze::blessing() {
        return;
    }
    let _p = freeze::Production::on();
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
    // The state of every prefix, as the reader gives it today.
    let mut expect = serde_json::Map::new();
    for txn in TXNS {
        let states: Vec<String> = (0..=record_count(txn))
            .map(|k| state_of_prefix(txn, k).0)
            .collect();
        expect.insert(
            (*txn).to_owned(),
            json!({"final": states.last().unwrap(), "prefixes": states}),
        );
    }
    let mut b = serde_json::to_vec_pretty(&expect).unwrap();
    b.push(b'\n');
    freeze::bless(FORMAT, "expect.json", &b);
    // The forget marker holds the hex of the head hash it covers (empty: a folder without a
    // head); the purge tombstone follows the same rule.
    let hash_of = |txn: &str| hex(&sha(&freeze::read(FORMAT, &format!("{txn}/head.json"))));
    freeze::bless(
        FORMAT,
        &format!("markers/{}.forgotten", TXNS[1]),
        hash_of(TXNS[1]).as_bytes(),
    );
    freeze::bless(FORMAT, &format!("markers/{}.forgotten", TXNS[2]), b"");
    freeze::bless(FORMAT, &format!("markers/{MARKED}.forgotten"), b"");
    freeze::bless(
        FORMAT,
        &format!("tombstones/{PURGED}.purge"),
        hash_of(TXNS[0]).as_bytes(),
    );
    freeze::bless(
        FORMAT,
        &format!("tombstones/{PURGED_OTHER_HEAD}.purge"),
        hex(&[0u8; 32]).as_bytes(),
    );
    // The names of a temp file and of its `.old` (ADR 0017): a later build finds the leftover
    // `.old` of an interrupted or mapped replace by the tmp name the record holds.
    freeze::bless(
        FORMAT,
        "tmp-names.txt",
        format!(
            "tmp={}\nold={}\n",
            TmpName::new(0xab, 1),
            TmpName::new(0xab, 1).old().as_str()
        )
        .as_bytes(),
    );
}

// ---------- the freeze ----------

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
    let _p = freeze::Production::on();
    let names = folders();
    assert_eq!(
        names,
        TXNS,
        "{}",
        changed("a frozen transaction folder is missing or new")
    );
    let all: Vec<(&str, Files)> = names.iter().map(|n| (n.as_str(), contents(n))).collect();
    let sys = world(&all);
    let app = AppDir::open(&sys, Create::IfMissing).unwrap().unwrap();
    let j = Journal::new(&app, InstanceTag::fixed(1));
    let want = expect();
    for n in &names {
        let id: TxnId = n.parse().unwrap();
        let v = j
            .load(&id, VerifyBackups::Hash)
            .unwrap_or_else(|e| panic!("{}", changed(format!("{n} no longer loads: {e}"))));
        let fin = want[n.as_str()]["final"]
            .as_str()
            .unwrap_or_else(|| panic!("{}", changed(format!("expect.json has no entry for {n}"))));
        assert_eq!(
            format!("{:?}", v.state),
            fin,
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
    assert_eq!(
        (l.txns.len(), l.foreign, l.purging),
        (names.len(), 0, 0),
        "{}",
        changed("the listing of the frozen transactions differs")
    );
    assert!(
        l.txns.iter().all(|t| t.view.is_ok() && !t.forgotten),
        "{}",
        changed("a listed transaction is an error or forgotten")
    );
}

/// What a crash leaves: every prefix of every frozen transaction (the head, records `0001..k`,
/// the backups whose intent is among them) reads as it did, and one that is not closed is still
/// taken by `resume`, so a transaction applied by format 1 stays revertable by a later build.
#[test]
fn every_prefix_of_a_frozen_transaction_reads_as_frozen_and_open_ones_stay_revertable() {
    let want = expect();
    for txn in TXNS {
        let states: Vec<&str> = want[*txn]["prefixes"]
            .as_array()
            .unwrap_or_else(|| {
                panic!(
                    "{}",
                    changed(format!("expect.json has no prefixes of {txn}"))
                )
            })
            .iter()
            .map(|s| s.as_str().unwrap())
            .collect();
        assert_eq!(
            states.len(),
            record_count(txn) + 1,
            "{}",
            changed(format!("{txn}: a prefix has no expected state"))
        );
        for (k, state) in states.iter().enumerate() {
            let (got, resumable) = state_of_prefix(txn, k);
            assert_eq!(
                &got,
                state,
                "{}",
                changed(format!("{txn} with {k} records reads as another state"))
            );
            assert_eq!(
                resumable,
                matches!(got.as_str(), "Empty" | "Open" | "Applied"),
                "{}",
                changed(format!(
                    "{txn} with {k} records: resume differs from its state"
                ))
            );
        }
    }
    // The first transaction goes through every state a transaction has before it closes.
    let t1: Vec<&str> = want[TXNS[0]]["prefixes"]
        .as_array()
        .unwrap()
        .iter()
        .map(|s| s.as_str().unwrap())
        .collect();
    for s in ["Empty", "Open", "Applied", "Closed(Reverted)"] {
        assert!(
            t1.contains(&s),
            "{}",
            changed(format!("no prefix of the first transaction is {s}"))
        );
    }
    // The helper batch is open between its batch record and `Applied`.
    let t4: Vec<&str> = want[TXNS[3]]["prefixes"]
        .as_array()
        .unwrap()
        .iter()
        .map(|s| s.as_str().unwrap())
        .collect();
    assert_eq!(
        t4[3],
        "Open",
        "{}",
        changed("a half-done helper batch is open")
    );
}

/// A leftover `.old` of a replace stays findable by a later build: the record holds the temp
/// name, and the name of its `.old` follows from it (ADR 0017, `TmpName::old`).
#[test]
fn the_temp_name_of_a_record_and_its_old_file_keep_their_names() {
    let text = String::from_utf8(freeze::read(FORMAT, "tmp-names.txt")).unwrap();
    let (tmp, old) = (
        text.lines().next().unwrap().trim_start_matches("tmp="),
        text.lines().nth(1).unwrap().trim_start_matches("old="),
    );
    let t = TmpName::new(0xab, 1);
    assert_eq!(
        t.to_string(),
        tmp,
        "{}",
        changed("a temp name is spelled differently")
    );
    assert_eq!(
        t.old().as_str(),
        old,
        "{}",
        changed("the name of a `.old` file differs")
    );
    // Transaction 1 records that temp name for op 1 and a `.old` left behind.
    let h = sha(&freeze::read(FORMAT, &format!("{}/head.json", TXNS[0])));
    let r = record::decode(
        &freeze::read(FORMAT, &format!("{}/0003.json", TXNS[0])),
        3,
        &h,
    )
    .unwrap();
    let Record::Intent { tmp: Some(got), .. } = r else {
        panic!(
            "{}",
            changed("record 3 of transaction 1 is no intent with a temp name")
        );
    };
    assert_eq!(
        got.to_string(),
        tmp,
        "{}",
        changed("the recorded temp name differs")
    );
    let d = record::decode(
        &freeze::read(FORMAT, &format!("{}/0004.json", TXNS[0])),
        4,
        &h,
    )
    .unwrap();
    assert!(
        matches!(d, Record::Done { old_left: true, .. }),
        "{}",
        changed("record 4 of transaction 1 no longer says a `.old` was left")
    );
}

/// The read side of the forget marker and of the purge tombstone (user decisions D2 and P5-6d):
/// a marker covers the head it names (an empty one: a folder without a head), a tombstone that
/// applies hides the transaction.
#[test]
fn a_frozen_marker_and_tombstone_are_read_by_the_listing() {
    let m = |n: &str| freeze::read(FORMAT, &format!("markers/{n}.forgotten"));
    let t = |n: &str| freeze::read(FORMAT, &format!("tombstones/{n}.purge"));
    let put = |sys: &FakeSystem, file: String, bytes: &[u8]| {
        sys.fake_fs()
            .put_file(Path::new(&format!(r"{JDIR}\{file}")), bytes)
            .unwrap();
    };
    let list = |sys: &FakeSystem| {
        let app = AppDir::open(sys, Create::Never).unwrap().unwrap();
        Journal::new(&app, InstanceTag::fixed(1)).list().unwrap()
    };
    // A marker with the hash of the head: forgotten. An empty one on a folder with a head: not.
    let sys = world(&[(TXNS[1], contents(TXNS[1])), (TXNS[2], contents(TXNS[2]))]);
    put(&sys, format!("{}.forgotten", TXNS[1]), &m(TXNS[1]));
    put(&sys, format!("{}.forgotten", TXNS[2]), &m(TXNS[2]));
    let l = list(&sys);
    let flags: Vec<bool> = l.txns.iter().map(|x| x.forgotten).collect();
    assert_eq!(
        flags,
        [true, false],
        "{}",
        changed("a forget marker is read differently")
    );
    // An empty marker covers a folder that has no head (a record alone is damaged).
    let first = freeze::read(FORMAT, &format!("{}/0001.json", TXNS[0]));
    let sys = world(&[(MARKED, vec![("0001.json".to_owned(), first.clone())])]);
    put(&sys, format!("{MARKED}.forgotten"), &m(MARKED));
    let l = list(&sys);
    assert!(
        l.txns.len() == 1
            && l.txns[0].forgotten
            && l.txns[0]
                .view
                .as_ref()
                .is_ok_and(|v| { format!("{:?}", v.state).starts_with("Damaged") }),
        "{}",
        changed("an empty marker no longer covers a folder without a head")
    );
    // A tombstone with the hash of the head hides the transaction (a purge is under way); one
    // with another hash hides nothing.
    let sys = world(&[(PURGED, contents(TXNS[0]))]);
    put(&sys, format!("{PURGED}.purge"), &t(PURGED));
    let l = list(&sys);
    assert_eq!(
        (l.txns.len(), l.purging),
        (0, 1),
        "{}",
        changed("a purge tombstone no longer hides its transaction")
    );
    let sys = world(&[(PURGED_OTHER_HEAD, contents(TXNS[0]))]);
    put(
        &sys,
        format!("{PURGED_OTHER_HEAD}.purge"),
        &t(PURGED_OTHER_HEAD),
    );
    let l = list(&sys);
    assert_eq!(
        (l.txns.len(), l.purging),
        (1, 0),
        "{}",
        changed("a tombstone of another head hides a transaction")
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

// Exhaustive on purpose: a new record kind or value of `Observed`, `Closing` or `Before` does
// not compile until it is named here; its number is then one more than the count below, and
// `every_record_kind_and_value_is_covered` fails until a frozen fixture holds it.
const RECORD_KINDS: usize = 9;
const OBSERVED_VALUES: usize = 5;
const CLOSING_VALUES: usize = 3;
const BEFORE_KINDS: usize = 2;

fn record_ix(r: &Record) -> usize {
    match r {
        Record::Intent { .. } => 0,
        Record::Done { .. } => 1,
        Record::HelperBatch { .. } => 2,
        Record::Applied { .. } => 3,
        Record::RevertIntent { .. } => 4,
        Record::RevertBatch { .. } => 5,
        Record::RevertDone { .. } => 6,
        Record::Rebind { .. } => 7,
        Record::Closed { .. } => 8,
    }
}

fn observed_ix(o: Observed) -> usize {
    match o {
        Observed::Before => 0,
        Observed::After => 1,
        Observed::Drifted => 2,
        Observed::Foreign => 3,
        Observed::Kept => 4,
    }
}

fn closing_ix(c: Closing) -> usize {
    match c {
        Closing::RolledBack => 0,
        Closing::Reverted => 1,
        Closing::Forgotten => 2,
    }
}

fn before_ix(b: &Before) -> usize {
    match b {
        Before::Bin(_) => 0,
        Before::Inline(_) => 1,
    }
}

/// The optional fields of a record that are set or empty, named. No `..`: a new field does not
/// compile until it is listed here and in the required facts of the test.
fn facts(r: &Record) -> Vec<String> {
    let some = |name: &str, set: bool| format!("{name}.{}", if set { "some" } else { "none" });
    match r {
        Record::Intent { op: _, tmp, before } => {
            vec![
                some("intent.tmp", tmp.is_some()),
                some("intent.before", before.is_some()),
            ]
        }
        Record::Done {
            op: _,
            file_id,
            old_left,
        } => {
            vec![
                some("done.file_id", file_id.is_some()),
                format!("done.old_left.{old_left}"),
            ]
        }
        Record::HelperBatch {
            first: _,
            last: _,
            request: _,
        } => vec![],
        Record::Applied { ops: _ } => vec![],
        Record::RevertIntent {
            op: _,
            tmp,
            from,
            to,
        } => vec![
            some("revert_intent.tmp", tmp.is_some()),
            some("revert_intent.from", from.is_some()),
            some("revert_intent.to", to.is_some()),
        ],
        Record::RevertBatch {
            first: _,
            last: _,
            request,
        } => {
            vec![some("revert_batch.request", request.is_some())]
        }
        Record::RevertDone {
            op: _,
            observed: _,
            old_left,
        } => {
            vec![some("revert_done.old_left", !old_left.is_empty())]
        }
        Record::Rebind {
            root: _,
            old: _,
            store: _,
            store_id: _,
            id: _,
            dirs,
        } => {
            vec![some("rebind.dirs", !dirs.is_empty())]
        }
        Record::Closed { how: _ } => vec![],
    }
}

#[test]
fn every_record_kind_and_value_is_covered() {
    let mut kinds = [false; RECORD_KINDS];
    let mut observed = [false; OBSERVED_VALUES];
    let mut closing = [false; CLOSING_VALUES];
    let mut before = [false; BEFORE_KINDS];
    let mut have = std::collections::BTreeSet::new();
    for n in folders() {
        let head = sha(&freeze::read(FORMAT, &format!("{n}/head.json")));
        for (file, bytes) in freeze::files(FORMAT, &n, "json") {
            let Some(num) = file
                .strip_suffix(".json")
                .and_then(|s| s.parse::<u16>().ok())
            else {
                continue;
            };
            let r = record::decode(&bytes, num, &head).unwrap();
            kinds[record_ix(&r)] = true;
            have.extend(facts(&r));
            match &r {
                Record::RevertDone { observed: o, .. } => observed[observed_ix(*o)] = true,
                Record::Closed { how } => closing[closing_ix(*how)] = true,
                Record::Intent {
                    before: Some(b), ..
                } => before[before_ix(b)] = true,
                _ => {}
            }
        }
    }
    for (what, set) in [
        ("record kind", &kinds[..]),
        ("Observed value", &observed[..]),
        ("Closing value", &closing[..]),
        ("Before kind", &before[..]),
    ] {
        assert!(
            set.iter().all(|x| *x),
            "{}",
            changed(format!("a {what} has no frozen record ({set:?}); add one"))
        );
    }
    for f in [
        "intent.tmp.some",
        "intent.tmp.none",
        "intent.before.some",
        "intent.before.none",
        "done.file_id.some",
        "done.file_id.none",
        "done.old_left.true",
        "done.old_left.false",
        "revert_intent.tmp.some",
        "revert_intent.tmp.none",
        "revert_intent.from.some",
        "revert_intent.from.none",
        "revert_intent.to.some",
        "revert_intent.to.none",
        "revert_batch.request.some",
        "revert_batch.request.none",
        "revert_done.old_left.some",
        "revert_done.old_left.none",
        "rebind.dirs.some",
    ] {
        assert!(
            have.contains(f),
            "{}",
            changed(format!("no frozen record has {f}; add one"))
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
