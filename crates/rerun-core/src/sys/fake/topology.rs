//! Fake topology from fixtures.
//!
//! Every topology the fake hands out has passed [`CpuTopology::validate`], like the output of
//! the real parser (ADR 0010). A fake without a configured topology fails `read` instead of
//! returning an empty one, which no real machine reports.
//!
//! The brand string is configured on its own (raw bytes, as `CPUID` returns them, unchecked
//! like the real ones): without one, `brand` reports none (a processor without the brand
//! leaves), so a fake never claims a processor name its topology fixture does not have.
//!
//! The structure facts (ADR 0010 amendment P5-CPUNAMES) are configured on their own as well,
//! directly or from a fixture's sidecar (`tests/fixtures/cpu/facts/<cpu>.json`, [`facts_json`]):
//! without them `facts` fails (`Unsupported`), so the map's blocks keep neutral names, as on a PC
//! whose facts cannot be read.

use rerun_proto::cpu::CpuTopology;
use serde::Deserialize;

use crate::sys::{
    CacheUnit, CpuDump, CpuFacts, CpuVendor, CpuidWords, SysError, SysErrorKind, SysResult,
    Topology, Virt,
};

/// The developer machine's Ryzen 9 5950X as `CPUID` returns it: the name, 12 spaces of right
/// padding, one NUL (read on that machine, P5-CPUMAP N-1).
pub const RYZEN_5950X_BRAND: [u8; 48] = *b"AMD Ryzen 9 5950X 16-Core Processor            \0";

/// Returns a fixed, validated topology and fixed brand bytes (or a fixed error).
#[derive(Debug, Clone)]
pub struct FakeTopology {
    topology: Option<CpuTopology>,
    /// Without a topology: the error `read` returns (`None`: "none configured").
    fail: Option<(SysErrorKind, String)>,
    brand: Result<Option<[u8; 48]>, SysErrorKind>,
    /// `None`: none configured (`Unsupported`).
    facts: Option<Result<CpuFacts, SysErrorKind>>,
    /// `None`: none configured (`Unsupported`).
    dump: Option<Result<CpuDump, SysErrorKind>>,
}

impl Default for FakeTopology {
    fn default() -> Self {
        Self {
            topology: None,
            fail: None,
            brand: Ok(None),
            facts: None,
            dump: None,
        }
    }
}

impl FakeTopology {
    /// Fixed topology; `Other` if it violates an invariant.
    pub fn new(topology: CpuTopology) -> SysResult<Self> {
        topology
            .validate()
            .map_err(|e| SysError::new(SysErrorKind::Other, format!("cpu fixture: {e}")))?;
        Ok(Self {
            topology: Some(topology),
            ..Self::default()
        })
    }

    /// From a JSON fixture (serialized [`CpuTopology`]); `Other` if it does not parse or
    /// violates an invariant.
    pub fn from_json(json: &str) -> SysResult<Self> {
        let topology = serde_json::from_str(json)
            .map_err(|e| SysError::new(SysErrorKind::Other, format!("cpu fixture: {e}")))?;
        Self::new(topology)
    }

    /// From now on [`Topology::brand`] returns `raw` (`None`: no brand leaves).
    pub fn set_brand(&mut self, raw: Option<[u8; 48]>) {
        self.brand = Ok(raw);
    }

    /// From now on [`Topology::brand`] fails with `kind`.
    pub fn fail_brand_with(&mut self, kind: SysErrorKind) {
        self.brand = Err(kind);
    }

    /// No topology: [`Topology::read`] fails with `kind` and `target` (raw, as a system error
    /// carries it; a test of the escaping may put control characters in it).
    pub fn failing(kind: SysErrorKind, target: &str) -> Self {
        Self {
            fail: Some((kind, target.to_owned())),
            ..Self::default()
        }
    }

    /// From now on [`Topology::facts`] returns `facts`.
    pub fn set_facts(&mut self, facts: CpuFacts) {
        self.facts = Some(Ok(facts));
    }

    /// From now on [`Topology::facts`] fails with `kind`.
    pub fn fail_facts_with(&mut self, kind: SysErrorKind) {
        self.facts = Some(Err(kind));
    }

    /// From now on [`Topology::dump`] returns `dump`.
    pub fn set_dump(&mut self, dump: CpuDump) {
        self.dump = Some(Ok(dump));
    }

    /// From now on [`Topology::dump`] fails with `kind`.
    pub fn fail_dump_with(&mut self, kind: SysErrorKind) {
        self.dump = Some(Err(kind));
    }

    /// `self` with the brand, the facts and the dump of `other` (a new topology fixture keeps
    /// them).
    pub(super) fn with_brand_of(mut self, other: &Self) -> Self {
        self.brand = other.brand;
        self.facts.clone_from(&other.facts);
        self.dump.clone_from(&other.dump);
        self
    }
}

/// A fixture's sidecar of structure facts, format 1 (`tests/fixtures/cpu/README.md`): test
/// input, never shipped, never written by Rerun.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Sidecar {
    format: u32,
    source: SidecarSource,
    note: String,
    vendor: SidecarVendor,
    family: Option<u16>,
    virt: SidecarVirt,
    dies: Option<Vec<Vec<SidecarMask>>>,
    packages: Vec<Vec<SidecarMask>>,
    l2: Vec<SidecarCache>,
}

/// Where a sidecar's facts come from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
enum SidecarSource {
    /// Read on the machine (a dump of format 2).
    Measured,
    /// Built from the vendor's documents.
    Datasheet,
    /// Invented for a shape (unreleased parts, variants).
    Synthetic,
}

#[derive(Debug, Clone, Copy, Deserialize)]
#[serde(rename_all = "snake_case")]
enum SidecarVendor {
    Amd,
    Intel,
    Other,
    NoCpuid,
}

#[derive(Debug, Clone, Copy, Deserialize)]
#[serde(rename_all = "snake_case")]
enum SidecarVirt {
    BareMetal,
    Root,
    Guest,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct SidecarMask {
    group: u16,
    /// 16 lower-case hex digits.
    mask: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct SidecarCache {
    cpus: Vec<SidecarMask>,
    size: u64,
}

fn sidecar_error(what: &str) -> SysError {
    SysError::new(SysErrorKind::Other, format!("cpu facts fixture: {what}"))
}

/// The processors of `masks`, sorted, each once.
fn sidecar_lps(masks: &[SidecarMask]) -> SysResult<Vec<(u16, u8)>> {
    let mut out = Vec::new();
    for m in masks {
        let ok = m.mask.len() == 16
            && m.mask
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b));
        let mask = u64::from_str_radix(&m.mask, 16)
            .ok()
            .filter(|_| ok)
            .ok_or_else(|| sidecar_error("a mask is not 16 lower-case hex digits"))?;
        out.extend(
            (0..64u8)
                .filter(|i| mask & 1 << i != 0)
                .map(|i| (m.group, i)),
        );
    }
    out.sort_unstable();
    out.dedup();
    Ok(out)
}

/// The facts of a sidecar (`tests/fixtures/cpu/facts/<cpu>.json`, format 1) and its source
/// (`"measured"`, `"datasheet"` or `"synthetic"`); `Other` when it does not parse, has another
/// format, an empty note or a malformed mask.
pub fn facts_json(json: &str) -> SysResult<(CpuFacts, &'static str)> {
    let s: Sidecar = serde_json::from_str(json).map_err(|e| sidecar_error(&e.to_string()))?;
    if s.format != 1 {
        return Err(sidecar_error("format is not 1"));
    }
    if s.note.trim().is_empty() {
        return Err(sidecar_error("the note is empty"));
    }
    let dies = match &s.dies {
        None => None,
        Some(d) => Some(
            d.iter()
                .map(|m| sidecar_lps(m))
                .collect::<SysResult<Vec<_>>>()?,
        ),
    };
    let packages = s
        .packages
        .iter()
        .map(|m| sidecar_lps(m))
        .collect::<SysResult<Vec<_>>>()?;
    let l2 =
        s.l2.iter()
            .map(|c| {
                Ok(CacheUnit {
                    lps: sidecar_lps(&c.cpus)?,
                    size: c.size,
                })
            })
            .collect::<SysResult<Vec<_>>>()?;
    let facts = CpuFacts {
        vendor: match s.vendor {
            SidecarVendor::Amd => CpuVendor::Amd,
            SidecarVendor::Intel => CpuVendor::Intel,
            SidecarVendor::Other => CpuVendor::Other,
            SidecarVendor::NoCpuid => CpuVendor::NoCpuid,
        },
        family: s.family,
        virt: match s.virt {
            SidecarVirt::BareMetal => Virt::BareMetal,
            SidecarVirt::Root => Virt::Root,
            SidecarVirt::Guest => Virt::Guest,
        },
        dies,
        packages,
        l2,
    };
    let source = match s.source {
        SidecarSource::Measured => "measured",
        SidecarSource::Datasheet => "datasheet",
        SidecarSource::Synthetic => "synthetic",
    };
    Ok((facts, source))
}

/// A raw dump of format 2 (`tests/fixtures/cpu/<cpu>.raw.json`) as the [`CpuDump`] it was
/// written from, unchecked (test input): the hex lines decoded, `null` as `None`, the `CPUID`
/// words; `Other` for another format, a missing field or malformed hex.
pub fn dump_json(json: &str) -> SysResult<CpuDump> {
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Raw {
        format: u32,
        #[serde(rename = "description")]
        _description: String,
        cpu_sets: Vec<String>,
        processor_info: Vec<String>,
        dies: Option<Vec<String>>,
        modules: Option<Vec<String>>,
        cpuid: Option<RawCpuid>,
    }
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct RawCpuid {
        leaf0: [String; 4],
        leaf1_eax: String,
        hypervisor: bool,
        hv_vendor: Option<[String; 3]>,
        hv_ebx3: Option<String>,
    }
    let error =
        |what: &str| SysError::new(SysErrorKind::Other, format!("cpu dump fixture: {what}"));
    let bytes = |lines: &[String]| -> SysResult<Vec<u8>> {
        let hex: String = lines.concat();
        if !hex.len().is_multiple_of(2)
            || !hex.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
        {
            return Err(error("a buffer is not lower-case hex"));
        }
        Ok((0..hex.len())
            .step_by(2)
            .filter_map(|i| u8::from_str_radix(&hex[i..i + 2], 16).ok())
            .collect())
    };
    let word = |s: &String| {
        (s.len() == 8)
            .then(|| u32::from_str_radix(s, 16).ok())
            .flatten()
            .ok_or_else(|| error("a cpuid word is not 8 hex digits"))
    };
    let r: Raw = serde_json::from_str(json).map_err(|e| error(&e.to_string()))?;
    if r.format != 2 {
        return Err(error("format is not 2"));
    }
    let cpuid = match &r.cpuid {
        None => None,
        Some(c) => Some(CpuidWords {
            leaf0: [
                word(&c.leaf0[0])?,
                word(&c.leaf0[1])?,
                word(&c.leaf0[2])?,
                word(&c.leaf0[3])?,
            ],
            leaf1_eax: word(&c.leaf1_eax)?,
            hypervisor: c.hypervisor,
            hv_vendor: match &c.hv_vendor {
                None => None,
                Some(v) => Some([word(&v[0])?, word(&v[1])?, word(&v[2])?]),
            },
            hv_ebx3: c.hv_ebx3.as_ref().map(word).transpose()?,
        }),
    };
    Ok(CpuDump {
        cpu_sets: bytes(&r.cpu_sets)?,
        processor_info: bytes(&r.processor_info)?,
        dies: r.dies.as_deref().map(bytes).transpose()?,
        modules: r.modules.as_deref().map(bytes).transpose()?,
        cpuid,
    })
}

impl Topology for FakeTopology {
    fn read(&self) -> SysResult<CpuTopology> {
        self.topology.clone().ok_or_else(|| match &self.fail {
            Some((kind, target)) => SysError::new(*kind, target.as_str()),
            None => SysError::new(
                SysErrorKind::Unsupported,
                "fake topology: none configured (FakeSystemBuilder::topology)",
            ),
        })
    }

    fn brand(&self) -> SysResult<Option<[u8; 48]>> {
        self.brand
            .map_err(|kind| SysError::new(kind, "fake topology: brand string"))
    }

    fn facts(&self) -> SysResult<CpuFacts> {
        match &self.facts {
            Some(Ok(f)) => Ok(f.clone()),
            Some(Err(kind)) => Err(SysError::new(*kind, "fake topology: cpu structure")),
            None => Err(SysError::new(
                SysErrorKind::Unsupported,
                "fake topology: no cpu structure configured (FakeSystemBuilder::cpu_facts)",
            )),
        }
    }

    fn dump(&self) -> SysResult<CpuDump> {
        match &self.dump {
            Some(Ok(d)) => Ok(d.clone()),
            Some(Err(kind)) => Err(SysError::new(*kind, "fake topology: cpu dump")),
            None => Err(SysError::new(
                SysErrorKind::Unsupported,
                "fake topology: no cpu dump configured (FakeSystemBuilder::cpu_dump)",
            )),
        }
    }
}
