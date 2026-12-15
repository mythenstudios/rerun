//! [`CpuDump`]: the raw bytes of the topology calls as the fixture dump, format 2
//! (`tests/fixtures/cpu/README.md`; ADR 0010 amendment P5-CPUNAMES, slice CN-3). Pure: the
//! bytes come from [`super::Topology::dump`], the checks and the JSON are here, so the `#[ignore]`
//! fixture test and `rerun system --cpu-dump` write the same thing.

use std::fmt::Write as _;

use rerun_proto::cpu::CpuTopology;
use rerun_proto::cpu::parse::layout::{CPU_SET_MIN_SIZE, CPU_SET_SIZE};

use super::{CpuFacts, CpuidWords};

/// The raw bytes a fixture of this PC's processors is made from, checked and scrubbed: nothing
/// in it identifies the machine (indices, masks, cache geometry, flags, the allowlisted `CPUID`
/// words).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CpuDump {
    /// `GetSystemCpuSetInformation(Process = NULL)` with every byte the parser does not read
    /// zeroed ([`scrub_cpu_sets`]).
    pub cpu_sets: Vec<u8>,
    /// `GetLogicalProcessorInformationEx(RelationAll)`, exactly the returned length.
    pub processor_info: Vec<u8>,
    /// `RelationProcessorDie`, asked explicitly; `None` when Windows refused the relation.
    pub dies: Option<Vec<u8>>,
    /// `RelationProcessorModule` (research only, no rule reads it); `None` when refused.
    pub modules: Option<Vec<u8>>,
    /// The allowlisted `CPUID` words; `None` without `CPUID`.
    pub cpuid: Option<CpuidWords>,
}

impl CpuDump {
    /// The dump of the bytes read: checks that they parse to a topology and to the structure
    /// facts, scrubs the CPU Set bytes and checks that the scrubbed bytes parse to the same
    /// topology (so the dump stands for what Rerun read here).
    ///
    /// # Errors
    /// Why the bytes cannot be a dump (raw, for the caller to escape).
    pub fn from_windows(
        cpu_sets: &[u8],
        processor_info: &[u8],
        dies: Option<Vec<u8>>,
        modules: Option<Vec<u8>>,
        cpuid: Option<CpuidWords>,
    ) -> Result<Self, String> {
        let parsed = CpuTopology::from_windows(cpu_sets, processor_info)
            .map_err(|e| format!("cpu topology: {e}"))?;
        CpuFacts::from_windows(processor_info, dies.as_deref(), cpuid.as_ref())
            .map_err(|e| format!("cpu structure (RelationAll): {e}"))?;
        let scrubbed = scrub_cpu_sets(cpu_sets)
            .ok_or_else(|| "cpu sets: a record cannot be scrubbed".to_owned())?;
        if CpuTopology::from_windows(&scrubbed, processor_info).as_ref() != Ok(&parsed) {
            return Err("cpu sets: the scrubbed bytes parse to another topology".to_owned());
        }
        Ok(Self {
            cpu_sets: scrubbed,
            processor_info: processor_info.to_vec(),
            dies,
            modules,
            cpuid,
        })
    }

    /// The dump as fixture JSON, format 2, with `description` (escaped as a JSON string): the
    /// buffers as lower-case hex in lines of 32 bytes, a refused relation as `null`, the
    /// `CPUID` words as 8 hex digits each. Ends with a line end.
    pub fn to_json(&self, description: &str) -> String {
        let description = serde_json::to_string(description).unwrap_or_else(|_| "\"\"".into());
        [
            "{".to_owned(),
            "  \"format\": 2,".to_owned(),
            format!("  \"description\": {description},"),
            "  \"cpu_sets\": [".to_owned(),
            hex_lines(&self.cpu_sets),
            "  ],".to_owned(),
            "  \"processor_info\": [".to_owned(),
            hex_lines(&self.processor_info),
            "  ],".to_owned(),
            format!("  \"dies\": {},", hex_or_null(self.dies.as_deref())),
            format!("  \"modules\": {},", hex_or_null(self.modules.as_deref())),
            format!("  \"cpuid\": {}", cpuid_json(self.cpuid.as_ref())),
            "}".to_owned(),
            String::new(),
        ]
        .join("\n")
    }
}

/// The CPU Set bytes with every byte the parser does not read zeroed (an allowlist: bytes
/// `CPU_SET_MIN_SIZE..Size` of each record). Found on the 5950X: `SchedulingClass` holds the
/// firmware's preferred-core ranking (CPPC), which differs from one chip sample to the next, so
/// it is a fingerprint; `AllocationTag` and future fields could be one too (ADR 0010). `None`
/// for a record whose `Size` is below the minimum or past the end (the parser refuses those).
pub fn scrub_cpu_sets(sets: &[u8]) -> Option<Vec<u8>> {
    let mut out = sets.to_vec();
    let mut at = 0;
    while at < out.len() {
        let head = out.get(at + CPU_SET_SIZE..at + CPU_SET_SIZE + 4)?;
        let size =
            usize::try_from(u32::from_le_bytes([head[0], head[1], head[2], head[3]])).ok()?;
        let end = at.checked_add(size)?;
        if size < CPU_SET_MIN_SIZE || end > out.len() {
            return None;
        }
        out[at + CPU_SET_MIN_SIZE..end].fill(0);
        at = end;
    }
    Some(out)
}

/// `bytes` as JSON strings of 32 bytes (64 hex digits) each, one per line.
fn hex_lines(bytes: &[u8]) -> String {
    let lines: Vec<String> = bytes
        .chunks(32)
        .map(|c| {
            let mut line = String::with_capacity(70);
            line.push_str("    \"");
            for b in c {
                let _ = write!(line, "{b:02x}");
            }
            line.push('"');
            line
        })
        .collect();
    lines.join(",\n")
}

/// A buffer of an optional relation as a JSON value: its hex lines, or `null` when Windows
/// refused the relation.
fn hex_or_null(bytes: Option<&[u8]>) -> String {
    match bytes {
        None => "null".to_owned(),
        Some([]) => "[]".to_owned(),
        Some(b) => format!("[\n{}\n  ]", hex_lines(b)),
    }
}

/// The allowlisted `CPUID` words as the dump's `cpuid` object: words as 8 lower-case hex
/// digits, `null` where not read.
fn cpuid_json(w: Option<&CpuidWords>) -> String {
    let Some(w) = w else {
        return "null".to_owned();
    };
    let hex = |v: u32| format!("\"{v:08x}\"");
    let list = |v: &[u32]| v.iter().map(|x| hex(*x)).collect::<Vec<_>>().join(", ");
    format!(
        "{{ \"leaf0\": [{}], \"leaf1_eax\": {}, \"hypervisor\": {}, \"hv_vendor\": {}, \"hv_ebx3\": {} }}",
        list(&w.leaf0),
        hex(w.leaf1_eax),
        w.hypervisor,
        w.hv_vendor
            .map_or("null".to_owned(), |v| format!("[{}]", list(&v))),
        w.hv_ebx3.map_or("null".to_owned(), hex),
    )
}

#[cfg(test)]
mod tests;
