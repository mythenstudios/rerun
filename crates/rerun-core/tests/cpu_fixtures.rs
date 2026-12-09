//! CPU fixtures (ADR 0010, `tests/fixtures/cpu/README.md`): every raw dump parses to its
//! expected JSON, every fixture validates, and mutated dumps never panic the parser. A dump of
//! format 2 also holds the die and module buffers and the allowlisted `CPUID` words (ADR 0010
//! amendment P5-CPUNAMES): they give the facts of its sidecar `facts/<cpu>.json` exactly.

#![expect(
    clippy::disallowed_methods,
    reason = "reads repository fixtures (tests/fixtures/cpu), never game folders"
)]
#![allow(
    clippy::unwrap_used,
    reason = "test code: a failure should abort the test"
)]

use std::fs;
use std::path::{Path, PathBuf};

use rerun_core::sys::{CacheUnit, CpuFacts, CpuVendor, CpuidWords, Virt};
use rerun_proto::cpu::CpuTopology;
use rerun_proto::cpu::parse::units::{self, UnitKind};
use serde_json::Value;

fn dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tests/fixtures/cpu")
}

/// All `*.json` fixtures, sorted, as `(file name, content)`.
fn fixtures() -> Vec<(String, String)> {
    let mut out: Vec<(String, String)> = fs::read_dir(dir())
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|p| p.extension().is_some_and(|e| e == "json"))
        .map(|p| {
            let name = p.file_name().unwrap().to_string_lossy().into_owned();
            (name, fs::read_to_string(&p).unwrap())
        })
        .collect();
    out.sort();
    out
}

/// A raw dump: the bytes of both calls; with format 2 also the die and module buffers (`None`:
/// refused by Windows) and the `CPUID` words.
struct Raw {
    cpu_sets: Vec<u8>,
    processor_info: Vec<u8>,
    v2: Option<V2>,
}

struct V2 {
    dies: Option<Vec<u8>>,
    modules: Option<Vec<u8>>,
    cpuid: Option<CpuidWords>,
}

/// 8 lower-case hex digits.
fn word(name: &str, v: &Value) -> u32 {
    let s = v
        .as_str()
        .unwrap_or_else(|| panic!("{name}: a cpuid word is not a string"));
    assert!(
        s.len() == 8 && s == s.to_ascii_lowercase(),
        "{name}: cpuid word {s}"
    );
    u32::from_str_radix(s, 16).unwrap_or_else(|e| panic!("{name}: {e}"))
}

/// The dump's `cpuid` object: exactly the allowlisted words (ADR 0010 amendment P5-CPUNAMES).
fn cpuid(name: &str, v: &Value) -> Option<CpuidWords> {
    if v.is_null() {
        return None;
    }
    let obj = v.as_object().unwrap();
    let mut keys: Vec<&str> = obj.keys().map(String::as_str).collect();
    keys.sort_unstable();
    assert_eq!(
        keys,
        ["hv_ebx3", "hv_vendor", "hypervisor", "leaf0", "leaf1_eax"],
        "{name}: cpuid fields"
    );
    let words = |v: &Value, n: usize| -> Vec<u32> {
        let a = v.as_array().unwrap();
        assert_eq!(a.len(), n, "{name}: cpuid words");
        a.iter().map(|w| word(name, w)).collect()
    };
    let leaf0 = words(&v["leaf0"], 4);
    Some(CpuidWords {
        leaf0: [leaf0[0], leaf0[1], leaf0[2], leaf0[3]],
        leaf1_eax: word(name, &v["leaf1_eax"]),
        hypervisor: v["hypervisor"].as_bool().unwrap(),
        hv_vendor: (!v["hv_vendor"].is_null()).then(|| {
            let w = words(&v["hv_vendor"], 3);
            [w[0], w[1], w[2]]
        }),
        hv_ebx3: (!v["hv_ebx3"].is_null()).then(|| word(name, &v["hv_ebx3"])),
    })
}

fn hex(name: &str, field: &str, lines: &Value) -> Vec<u8> {
    let lines = lines
        .as_array()
        .unwrap_or_else(|| panic!("{name}: {field} is not an array"));
    let mut out = Vec::new();
    for (n, line) in lines.iter().enumerate() {
        let s = line
            .as_str()
            .unwrap_or_else(|| panic!("{name}: {field}[{n}] is not a string"));
        let last = n + 1 == lines.len();
        assert!(
            s.len() == 64 || (last && !s.is_empty() && s.len() < 64 && s.len() % 2 == 0),
            "{name}: {field}[{n}] must be 32 bytes (the last line 1 to 32)"
        );
        for k in (0..s.len()).step_by(2) {
            let byte = u8::from_str_radix(&s[k..k + 2], 16)
                .unwrap_or_else(|e| panic!("{name}: {field}[{n}]: {e}"));
            out.push(byte);
        }
        assert_eq!(s, s.to_ascii_lowercase(), "{name}: {field}[{n}] lower case");
    }
    out
}

fn raw(name: &str, json: &str) -> Raw {
    let v: Value = serde_json::from_str(json).unwrap_or_else(|e| panic!("{name}: {e}"));
    let obj = v.as_object().unwrap();
    let mut keys: Vec<&str> = obj.keys().map(String::as_str).collect();
    keys.sort_unstable();
    let format = v["format"].as_u64();
    let v2 = match format {
        Some(1) => {
            assert_eq!(
                keys,
                ["cpu_sets", "description", "format", "processor_info"],
                "{name}: fields"
            );
            None
        }
        Some(2) => {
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
                ],
                "{name}: fields"
            );
            let optional = |f: &str| (!v[f].is_null()).then(|| hex(name, f, &v[f]));
            Some(V2 {
                dies: optional("dies"),
                modules: optional("modules"),
                cpuid: cpuid(name, &v["cpuid"]),
            })
        }
        other => panic!("{name}: format {other:?}"),
    };
    let description = v["description"].as_str().unwrap_or_default();
    assert!(
        !description.is_empty() && !description.contains("TODO"),
        "{name}: description (CPU model, Windows build)"
    );
    Raw {
        cpu_sets: hex(name, "cpu_sets", &v["cpu_sets"]),
        processor_info: hex(name, "processor_info", &v["processor_info"]),
        v2,
    }
}

fn raws() -> Vec<(String, Raw)> {
    fixtures()
        .into_iter()
        .filter(|(n, _)| n.ends_with(".raw.json"))
        .map(|(n, j)| {
            let r = raw(&n, &j);
            (n, r)
        })
        .collect()
}

#[test]
fn every_raw_dump_parses_to_its_expected_topology() {
    let raws = raws();
    assert!(!raws.is_empty(), "no raw dump in {}", dir().display());
    for (name, r) in raws {
        let parsed = CpuTopology::from_windows(&r.cpu_sets, &r.processor_info)
            .unwrap_or_else(|e| panic!("{name}: {e}"));
        let expected_name = name.replace(".raw.json", ".json");
        let expected = fs::read_to_string(dir().join(&expected_name))
            .unwrap_or_else(|e| panic!("{expected_name}: {e}"));
        let expected: CpuTopology = serde_json::from_str(&expected).unwrap();
        assert_eq!(parsed, expected, "{name} → {expected_name}");
    }
}

/// Every sidecar `facts/<cpu>.json` belongs to a parsed fixture `<cpu>.json`, and the folder
/// holds nothing else (an orphan would never be named).
#[test]
fn every_sidecar_has_its_fixture() {
    let mut n = 0;
    for e in fs::read_dir(dir().join("facts")).unwrap() {
        let p = e.unwrap().path();
        let name = p.file_name().unwrap().to_string_lossy().into_owned();
        assert!(
            p.is_file() && name.ends_with(".json") && !name.ends_with(".raw.json"),
            "facts/{name}: only sidecars <cpu>.json"
        );
        assert!(
            dir().join(&name).is_file(),
            "facts/{name} has no fixture {name}"
        );
        n += 1;
    }
    assert!(n >= 1, "no sidecar");
}

#[test]
fn every_parsed_fixture_validates() {
    let mut n = 0;
    for (name, json) in fixtures() {
        if name.ends_with(".raw.json") {
            continue;
        }
        let t: CpuTopology = serde_json::from_str(&json).unwrap_or_else(|e| panic!("{name}: {e}"));
        t.validate().unwrap_or_else(|e| panic!("{name}: {e}"));
        n += 1;
    }
    assert!(n >= 2, "only {n} parsed fixtures");
}

#[test]
fn the_ryzen_9_5950x_dump_is_2_l3_by_8_cores_by_2_threads() {
    let r = raw(
        "ryzen9-5950x.raw.json",
        &fs::read_to_string(dir().join("ryzen9-5950x.raw.json")).unwrap(),
    );
    let t = CpuTopology::from_windows(&r.cpu_sets, &r.processor_info).unwrap();
    assert_eq!(t.logical_count(), 32);
    assert_eq!(t.core_count(), 16);
    assert_eq!(t.llc_count(), 2);
    assert!(t.llcs.iter().all(|l| l.level == 3 && l.size == 32 << 20));
    for c in &t.cpus {
        assert_eq!(c.group, 0);
        assert_eq!(c.efficiency_class, 0);
        assert_eq!(c.core, u32::from(c.index / 2));
        assert_eq!(c.llc, u32::from(c.index / 16));
    }
}

/// The processors of a sidecar's `[{"group", "mask"}]`, sorted.
fn sidecar_lps(v: &Value) -> Vec<(u16, u8)> {
    let mut out = Vec::new();
    for m in v.as_array().unwrap() {
        let group = u16::try_from(m["group"].as_u64().unwrap()).unwrap();
        let mask = u64::from_str_radix(m["mask"].as_str().unwrap(), 16).unwrap();
        out.extend((0..64u8).filter(|i| mask & 1 << i != 0).map(|i| (group, i)));
    }
    out.sort_unstable();
    out
}

/// A sidecar (`facts/<cpu>.json`, format 1) read independently of the fake's loader.
fn sidecar(name: &str) -> (CpuFacts, String) {
    let v: Value =
        serde_json::from_str(&fs::read_to_string(dir().join("facts").join(name)).unwrap()).unwrap();
    let facts = CpuFacts {
        vendor: match v["vendor"].as_str().unwrap() {
            "amd" => CpuVendor::Amd,
            "intel" => CpuVendor::Intel,
            "other" => CpuVendor::Other,
            "no_cpuid" => CpuVendor::NoCpuid,
            o => panic!("{name}: vendor {o}"),
        },
        family: v["family"].as_u64().map(|f| u16::try_from(f).unwrap()),
        virt: match v["virt"].as_str().unwrap() {
            "bare_metal" => Virt::BareMetal,
            "root" => Virt::Root,
            "guest" => Virt::Guest,
            o => panic!("{name}: virt {o}"),
        },
        dies: v["dies"]
            .as_array()
            .map(|d| d.iter().map(sidecar_lps).collect()),
        packages: v["packages"]
            .as_array()
            .unwrap()
            .iter()
            .map(sidecar_lps)
            .collect(),
        l2: v["l2"]
            .as_array()
            .unwrap()
            .iter()
            .map(|c| CacheUnit {
                lps: sidecar_lps(&c["cpus"]),
                size: c["size"].as_u64().unwrap(),
            })
            .collect(),
    };
    (facts, v["source"].as_str().unwrap().to_owned())
}

/// Every dump of format 2 gives the facts of its sidecar exactly, through the same path as
/// `WinTopology::facts` (`CpuFacts::from_windows` over `parse::units`), and the sidecar of a
/// dumped machine is marked measured. Its module buffer lists only processor records.
#[test]
fn every_format_2_dump_gives_the_facts_of_its_sidecar() {
    let mut n = 0;
    for (name, r) in raws() {
        let Some(v2) = &r.v2 else { continue };
        let facts =
            CpuFacts::from_windows(&r.processor_info, v2.dies.as_deref(), v2.cpuid.as_ref())
                .unwrap_or_else(|e| panic!("{name}: {e}"));
        let (expected, source) = sidecar(&name.replace(".raw.json", ".json"));
        assert_eq!(facts, expected, "{name}");
        assert_eq!(source, "measured", "{name}");
        if let Some(m) = &v2.modules {
            let u = units::units(m).unwrap_or_else(|e| panic!("{name}: modules: {e}"));
            assert!(u.iter().all(|x| x.kind == UnitKind::Module), "{name}");
        }
        n += 1;
    }
    assert!(n >= 1, "no dump of format 2");
}

/// The 5950X's buffers through `parse::units`: Windows' two dies are the two L3s (`0xffff`,
/// `0xffff0000`), `RelationAll` has no die, and 16 L2s of 512 KiB each cover one SMT pair.
#[test]
fn the_ryzen_9_5950x_dump_has_two_dies_and_sixteen_l2() {
    let r = raw(
        "ryzen9-5950x.raw.json",
        &fs::read_to_string(dir().join("ryzen9-5950x.raw.json")).unwrap(),
    );
    let v2 = r.v2.unwrap();
    let dies = units::units(&v2.dies.unwrap()).unwrap();
    let mask = |lps: &[(u16, u8)]| lps.iter().fold(0u64, |m, (_, i)| m | 1 << i);
    assert_eq!(
        dies.iter()
            .map(|d| (d.kind, mask(&d.lps)))
            .collect::<Vec<_>>(),
        [(UnitKind::Die, 0xffff), (UnitKind::Die, 0xffff_0000)]
    );
    let all = units::units(&r.processor_info).unwrap();
    assert!(all.iter().all(|u| u.kind != UnitKind::Die));
    let l2: Vec<_> = all
        .iter()
        .filter(|u| u.kind == UnitKind::Cache && u.level == 2)
        .collect();
    assert_eq!(l2.len(), 16);
    for (k, c) in l2.iter().enumerate() {
        assert_eq!((mask(&c.lps), c.size), (0b11 << (2 * k), 512 << 10));
    }
    let l3: Vec<u64> = all
        .iter()
        .filter(|u| u.kind == UnitKind::Cache && u.level == 3)
        .map(|u| mask(&u.lps))
        .collect();
    assert_eq!(l3, [0xffff, 0xffff_0000]);
}

/// The dump scrubber zeroes every CPU Set byte the parser does not read (`20..Size`), so a
/// committed dump carries no per-chip values such as `SchedulingClass` (ADR 0010).
#[test]
fn committed_dumps_carry_only_the_cpu_set_bytes_the_parser_reads() {
    use rerun_proto::cpu::parse::layout::{CPU_SET_MIN_SIZE, CPU_SET_SIZE};
    for (name, r) in raws() {
        let mut at = 0;
        let mut records = 0;
        while at < r.cpu_sets.len() {
            let s = &r.cpu_sets[at + CPU_SET_SIZE..at + CPU_SET_SIZE + 4];
            let size = usize::try_from(u32::from_le_bytes([s[0], s[1], s[2], s[3]])).unwrap();
            assert!(size >= CPU_SET_MIN_SIZE, "{name}: record at {at}");
            let unread = &r.cpu_sets[at + CPU_SET_MIN_SIZE..at + size];
            assert!(
                unread.iter().all(|&b| b == 0),
                "{name}: record at {at} has non-zero unread bytes {unread:02x?}"
            );
            at += size;
            records += 1;
        }
        assert!(records > 0, "{name}: no cpu set records");
    }
}

/// xorshift64*, so the loop is the same on every machine (no proptest dependency).
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }

    fn below(&mut self, n: usize) -> usize {
        usize::try_from(self.next() % u64::try_from(n).unwrap()).unwrap()
    }

    fn byte(&mut self) -> u8 {
        self.next().to_le_bytes()[0]
    }
}

#[test]
fn mutated_real_dumps_never_panic() {
    let mut rng = Rng(0x0123_4567_89AB_CDEF);
    for (name, r) in raws() {
        let mut parsed = 0;
        for _ in 0..5_000 {
            let mut s = r.cpu_sets.clone();
            let mut i = r.processor_info.clone();
            for _ in 0..=rng.below(3) {
                let buf = if rng.below(2) == 0 { &mut s } else { &mut i };
                if buf.is_empty() {
                    continue;
                }
                match rng.below(3) {
                    0 => {
                        let at = rng.below(buf.len());
                        buf[at] = rng.byte();
                    }
                    1 => {
                        let at = rng.below(buf.len());
                        buf[at] = u8::try_from(rng.below(4)).unwrap();
                    }
                    _ => {
                        let at = rng.below(buf.len() + 1);
                        buf.truncate(at);
                    }
                }
            }
            if let Ok(t) = CpuTopology::from_windows(&s, &i) {
                assert_eq!(t.validate(), Ok(()), "{name}");
                parsed += 1;
            }
        }
        assert!(parsed > 0, "{name}: no mutation parsed");
    }
}
