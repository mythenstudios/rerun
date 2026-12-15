//! `CpuDump` (slice CN-3): the developer machine's committed dump is rebuilt byte for byte from
//! its own bytes, the CPU Set scrub is an allowlist, and malformed bytes give no dump.

use rerun_proto::cpu::CpuTopology;
use rerun_proto::cpu::parse::layout::CPU_SET_MIN_SIZE;
use serde_json::Value;

use super::{CpuDump, scrub_cpu_sets};
use crate::sys::fake::dump_json;

const RYZEN_5950X_RAW: &str =
    include_str!("../../../../../../tests/fixtures/cpu/ryzen9-5950x.raw.json");
const RYZEN_5950X: &str = include_str!("../../../../../../tests/fixtures/cpu/ryzen9-5950x.json");

/// The committed 5950X dump's parts and its description.
fn fixture() -> (CpuDump, String) {
    let v: Value = serde_json::from_str(RYZEN_5950X_RAW).unwrap();
    let dump = dump_json(RYZEN_5950X_RAW).unwrap();
    assert!(dump.cpuid.is_some() && dump.dies.is_some() && dump.modules.is_some());
    (dump, v["description"].as_str().unwrap().to_owned())
}

/// The CPU Set records of a buffer, as `(offset, size)`.
fn records(sets: &[u8]) -> Vec<(usize, usize)> {
    let mut out = Vec::new();
    let mut at = 0;
    while at < sets.len() {
        let size = u32::from_le_bytes(sets[at..at + 4].try_into().unwrap()) as usize;
        out.push((at, size));
        at += size;
    }
    out
}

/// The committed dump of the developer machine, checked and written again, is the same file
/// byte for byte: `rerun system --cpu-dump` and the `#[ignore]` test write the fixture format.
#[test]
fn the_5950x_dump_is_rebuilt_byte_for_byte() {
    let (raw, description) = fixture();
    let dump = CpuDump::from_windows(
        &raw.cpu_sets,
        &raw.processor_info,
        raw.dies.clone(),
        raw.modules.clone(),
        raw.cpuid,
    )
    .unwrap();
    assert_eq!(dump, raw);
    assert_eq!(dump.to_json(&description), RYZEN_5950X_RAW);
    let parsed: CpuTopology = serde_json::from_str(RYZEN_5950X).unwrap();
    assert_eq!(
        CpuTopology::from_windows(&dump.cpu_sets, &dump.processor_info),
        Ok(parsed)
    );
}

/// The scrub zeroes exactly bytes `CPU_SET_MIN_SIZE..Size` of every record (planted
/// `SchedulingClass`-like bytes), keeps the bytes the parser reads, and the dump carries the
/// scrubbed bytes.
#[test]
fn the_scrub_zeroes_exactly_the_unread_cpu_set_bytes() {
    let (raw, _) = fixture();
    let mut planted = raw.cpu_sets.clone();
    let recs = records(&planted);
    assert_eq!(recs.len(), 32);
    for (n, &(at, size)) in recs.iter().enumerate() {
        assert!(size > CPU_SET_MIN_SIZE);
        for (i, b) in planted[at + CPU_SET_MIN_SIZE..at + size]
            .iter_mut()
            .enumerate()
        {
            *b = u8::try_from((n * 7 + i) % 251 + 1).unwrap();
        }
    }
    let scrubbed = scrub_cpu_sets(&planted).unwrap();
    assert_eq!(scrubbed, raw.cpu_sets);
    for &(at, size) in &recs {
        assert_eq!(
            scrubbed[at..at + CPU_SET_MIN_SIZE],
            planted[at..at + CPU_SET_MIN_SIZE]
        );
        assert!(
            scrubbed[at + CPU_SET_MIN_SIZE..at + size]
                .iter()
                .all(|b| *b == 0)
        );
    }
    let dump = CpuDump::from_windows(&planted, &raw.processor_info, None, None, None).unwrap();
    assert_eq!(dump.cpu_sets, raw.cpu_sets);
    assert_eq!(scrub_cpu_sets(&[]), Some(Vec::new()));
}

/// A record the parser would refuse cannot be scrubbed: `Size` below the minimum, zero, past
/// the end, a header cut short.
#[test]
fn the_scrub_refuses_malformed_records() {
    let (raw, _) = fixture();
    let set_size = |sets: &mut Vec<u8>, at: usize, size: u32| {
        sets[at..at + 4].copy_from_slice(&size.to_le_bytes());
    };
    let last = *records(&raw.cpu_sets).last().unwrap();
    for size in [
        0,
        4,
        u32::try_from(CPU_SET_MIN_SIZE).unwrap() - 1,
        4096,
        u32::MAX,
    ] {
        let mut sets = raw.cpu_sets.clone();
        set_size(&mut sets, last.0, size);
        assert_eq!(scrub_cpu_sets(&sets), None, "size {size}");
    }
    let mut cut = raw.cpu_sets.clone();
    cut.extend_from_slice(&[32, 0]);
    assert_eq!(scrub_cpu_sets(&cut), None);
}

/// Bytes that do not parse give no dump, with the reason: a truncated CPU Set buffer, a
/// malformed `RelationAll`, buffers that disagree. A refused or malformed die buffer is still a
/// dump (it is the measurement; the facts then have no dies).
#[test]
fn malformed_bytes_give_no_dump() {
    let (raw, _) = fixture();
    let short = &raw.cpu_sets[..raw.cpu_sets.len() - 3];
    let e = CpuDump::from_windows(short, &raw.processor_info, None, None, None).unwrap_err();
    assert!(e.starts_with("cpu topology: "), "{e}");
    let e = CpuDump::from_windows(&raw.cpu_sets, &raw.processor_info[..10], None, None, None)
        .unwrap_err();
    assert!(e.starts_with("cpu topology: "), "{e}");
    let one_set = &raw.cpu_sets[..records(&raw.cpu_sets)[1].0];
    assert!(CpuDump::from_windows(one_set, &raw.processor_info, None, None, None).is_err());
    let d = CpuDump::from_windows(
        &raw.cpu_sets,
        &raw.processor_info,
        Some(vec![1, 2, 3]),
        None,
        raw.cpuid,
    )
    .unwrap();
    assert_eq!(d.dies, Some(vec![1, 2, 3]));
}

/// The JSON of the parts: `null` for a refused relation and without `CPUID`, `[]` for an empty
/// buffer, a description with quotes, a backslash and a control character escaped as JSON, and
/// the whole parses as JSON with the seven fields of format 2.
#[test]
fn the_json_escapes_the_description_and_writes_null_for_what_is_missing() {
    let (raw, _) = fixture();
    let d = CpuDump {
        dies: None,
        modules: Some(Vec::new()),
        cpuid: None,
        ..raw
    };
    let json = d.to_json("A \"quoted\" \\ name\u{7}");
    assert!(json.contains("  \"description\": \"A \\\"quoted\\\" \\\\ name\\u0007\",\n"));
    assert!(json.contains("  \"dies\": null,\n  \"modules\": [],\n  \"cpuid\": null\n}\n"));
    let v: Value = serde_json::from_str(&json).unwrap();
    let mut keys: Vec<&str> = v.as_object().unwrap().keys().map(String::as_str).collect();
    keys.sort_unstable();
    assert_eq!(
        keys,
        [
            "cpu_sets",
            "cpuid",
            "description",
            "dies",
            "format",
            "modules",
            "processor_info"
        ]
    );
    assert_eq!(v["description"], "A \"quoted\" \\ name\u{7}");
}
