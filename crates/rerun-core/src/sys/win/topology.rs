//! [`WinTopology`]: the real CPU topology (ADR 0010), brand string and display facts (ADR 0010
//! amendment P5-CPUNAMES). No `unsafe`: the calls are in `cpu`, the parsers in `rerun-proto`,
//! `sys::topology` and `hw::cpu_name`.

use rerun_proto::cpu::CpuTopology;

use super::cpu::{
    self, CallError, MAX_BUFFER, RelationAll, RelationProcessorDie, RelationProcessorModule,
};
use super::status::kind_of_win32;
use crate::sys::{CpuDump, CpuFacts, SysError, SysErrorKind, SysResult, Topology};

/// winerror.h `ERROR_INSUFFICIENT_BUFFER`.
const ERROR_INSUFFICIENT_BUFFER: u32 = 122;

/// Reads the topology from `GetSystemCpuSetInformation` and
/// `GetLogicalProcessorInformationEx` on every call (CPU Set IDs are runtime values; nothing is
/// cached). A machine whose two sources disagree gets an error naming the failed check, never a
/// best-effort topology.
#[derive(Debug, Default)]
pub struct WinTopology(());

impl WinTopology {
    /// The real topology source.
    pub fn new() -> Self {
        Self(())
    }
}

impl Topology for WinTopology {
    fn read(&self) -> SysResult<CpuTopology> {
        let sets =
            cpu::system_cpu_sets().map_err(|e| call_error("GetSystemCpuSetInformation", e))?;
        let info = cpu::processor_information(RelationAll)
            .map_err(|e| call_error("GetLogicalProcessorInformationEx", e))?;
        CpuTopology::from_windows(&sets, &info)
            .map_err(|e| SysError::new(SysErrorKind::Other, format!("cpu topology: {e}")))
    }

    /// `CPUID` cannot fail; read on every call like the topology.
    fn brand(&self) -> SysResult<Option<[u8; 48]>> {
        Ok(cpu::brand())
    }

    /// `RelationAll` (the L2 caches, the packages), `RelationProcessorDie` asked explicitly and
    /// the allowlisted `CPUID` words; read on every call, nothing cached. Any failure of the die
    /// call (an older build refuses the relation) means no dies, never an error: the map then
    /// shows no CCD level, its other names stay.
    fn facts(&self) -> SysResult<CpuFacts> {
        let all = cpu::processor_information(RelationAll)
            .map_err(|e| call_error("GetLogicalProcessorInformationEx", e))?;
        let dies = cpu::processor_information(RelationProcessorDie).ok();
        CpuFacts::from_windows(&all, dies.as_deref(), cpu::cpuid_words().as_ref()).map_err(|e| {
            SysError::new(
                SysErrorKind::Other,
                format!("cpu structure (RelationAll): {e}"),
            )
        })
    }

    /// Both topology calls, `RelationProcessorDie` and `RelationProcessorModule` (`None` when the
    /// build refuses the relation, any other failure an error) and the allowlisted `CPUID`
    /// words, read once; [`CpuDump::from_windows`] checks and scrubs them.
    fn dump(&self) -> SysResult<CpuDump> {
        const API: &str = "GetLogicalProcessorInformationEx";
        let sets =
            cpu::system_cpu_sets().map_err(|e| call_error("GetSystemCpuSetInformation", e))?;
        let info = cpu::processor_information(RelationAll).map_err(|e| call_error(API, e))?;
        let optional = |relation| match cpu::processor_information(relation) {
            Ok(b) => Ok(Some(b)),
            Err(CallError::Win32(code)) if REFUSED_RELATION.contains(&code) => Ok(None),
            Err(e) => Err(call_error(API, e)),
        };
        let dies = optional(RelationProcessorDie)?;
        let modules = optional(RelationProcessorModule)?;
        CpuDump::from_windows(&sets, &info, dies, modules, cpu::cpuid_words())
            .map_err(|e| SysError::new(SysErrorKind::Other, format!("cpu dump: {e}")))
    }
}

/// winerror.h `ERROR_NOT_SUPPORTED` and `ERROR_INVALID_PARAMETER`: how a build refuses a
/// relation it does not know.
const REFUSED_RELATION: [u32; 2] = [50, 87];

/// A failed call as a [`SysError`] with the Win32 code.
fn call_error(api: &str, e: CallError) -> SysError {
    match e {
        CallError::Win32(code) => SysError::new(kind_of_win32(code), api).with_win32(code),
        CallError::TooLarge(len) => SysError::new(
            SysErrorKind::Unsupported,
            format!("{api}: needs {len} bytes, more than {MAX_BUFFER}"),
        )
        .with_win32(ERROR_INSUFFICIENT_BUFFER),
        CallError::Unstable => SysError::new(
            SysErrorKind::Other,
            format!("{api}: the buffer size kept changing"),
        )
        .with_win32(ERROR_INSUFFICIENT_BUFFER),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn call_errors_keep_the_win32_code() {
        let e = call_error("X", CallError::Win32(5));
        assert_eq!((e.kind, e.win32), (SysErrorKind::AccessDenied, Some(5)));
        let e = call_error("X", CallError::TooLarge(MAX_BUFFER + 1));
        assert_eq!(
            (e.kind, e.win32),
            (SysErrorKind::Unsupported, Some(ERROR_INSUFFICIENT_BUFFER))
        );
        let e = call_error("X", CallError::Unstable);
        assert_eq!(
            (e.kind, e.win32),
            (SysErrorKind::Other, Some(ERROR_INSUFFICIENT_BUFFER))
        );
    }

    /// Read-only on the real machine: the facts read, the same twice, and every processor of the
    /// topology is in exactly one die and one package (a die may hold processors the topology
    /// leaves out: CPU Sets with `RealTime` or `Allocated`).
    #[test]
    fn the_real_facts_fit_the_real_topology() {
        let t = WinTopology::new();
        let topo = t.read().unwrap();
        let f = t.facts().unwrap();
        assert_eq!(t.facts().unwrap(), f);
        let lps: Vec<(u16, u8)> = topo.cpus.iter().map(|c| (c.group, c.index)).collect();
        for lp in &lps {
            assert_eq!(
                f.packages.iter().filter(|p| p.contains(lp)).count(),
                1,
                "{lp:?}"
            );
        }
        if let Some(dies) = &f.dies {
            for lp in &lps {
                assert_eq!(dies.iter().filter(|d| d.contains(lp)).count(), 1, "{lp:?}");
            }
        }
        assert!(f.l2.iter().all(|c| c.size > 0 && !c.lps.is_empty()));
    }

    /// Read-only on the real machine (slice CN-3): the dump reads, its scrubbed CPU Set bytes
    /// parse to the topology `read` gives, and its bytes give the facts `facts` gives.
    #[test]
    fn the_real_dump_stands_for_the_real_topology_and_facts() {
        let t = WinTopology::new();
        let d = t.dump().unwrap();
        assert_eq!(
            CpuTopology::from_windows(&d.cpu_sets, &d.processor_info),
            Ok(t.read().unwrap())
        );
        assert_eq!(
            CpuFacts::from_windows(&d.processor_info, d.dies.as_deref(), d.cpuid.as_ref()),
            Ok(t.facts().unwrap())
        );
        assert_eq!(
            crate::sys::topology::scrub_cpu_sets(&d.cpu_sets),
            Some(d.cpu_sets.clone())
        );
    }
}
