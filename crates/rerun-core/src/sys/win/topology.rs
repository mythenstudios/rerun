//! [`WinTopology`]: the real CPU topology (ADR 0010), brand string and display facts (ADR 0010
//! amendment P5-CPUNAMES). No `unsafe`: the calls are in `cpu`, the parsers in `rerun-proto`,
//! `sys::topology` and `hw::cpu_name`.

use rerun_proto::cpu::CpuTopology;

use super::cpu::{self, CallError, MAX_BUFFER, RelationAll, RelationProcessorDie};
use super::status::kind_of_win32;
use crate::sys::{CpuFacts, SysError, SysErrorKind, SysResult, Topology};

/// winerror.h `ERROR_INSUFFICIENT_BUFFER`.
const ERROR_INSUFFICIENT_BUFFER: u32 = 122;
/// winerror.h `ERROR_INVALID_PARAMETER`: a build that does not know the relation.
const ERROR_INVALID_PARAMETER: u32 = 87;
/// winerror.h `ERROR_NOT_SUPPORTED`.
const ERROR_NOT_SUPPORTED: u32 = 50;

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

    /// `RelationAll` (the L2 caches), `RelationProcessorDie` asked explicitly (`None` when this
    /// build refuses it) and the allowlisted `CPUID` words; read on every call, nothing cached.
    fn facts(&self) -> SysResult<CpuFacts> {
        let all = cpu::processor_information(RelationAll)
            .map_err(|e| call_error("GetLogicalProcessorInformationEx", e))?;
        let dies = match cpu::processor_information(RelationProcessorDie) {
            Ok(b) => Some(b),
            Err(e) if refused(e) => None,
            Err(e) => {
                return Err(call_error(
                    "GetLogicalProcessorInformationEx(RelationProcessorDie)",
                    e,
                ));
            }
        };
        CpuFacts::from_windows(&all, dies.as_deref(), cpu::cpuid_words().as_ref())
            .map_err(|e| SysError::new(SysErrorKind::Other, format!("cpu structure: {e}")))
    }
}

/// Windows does not know the relation (an older build): no dies, not an error.
fn refused(e: CallError) -> bool {
    matches!(
        e,
        CallError::Win32(ERROR_INVALID_PARAMETER | ERROR_NOT_SUPPORTED)
    )
}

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

    #[test]
    fn only_an_unknown_relation_means_no_dies() {
        assert!(refused(CallError::Win32(ERROR_INVALID_PARAMETER)));
        assert!(refused(CallError::Win32(ERROR_NOT_SUPPORTED)));
        assert!(!refused(CallError::Win32(5)));
        assert!(!refused(CallError::Unstable));
        assert!(!refused(CallError::TooLarge(MAX_BUFFER + 1)));
    }

    /// Read-only on the real machine: the facts read, the same twice, and every die holds only
    /// processors of the topology, which every processor of the topology is in exactly one of.
    #[test]
    fn the_real_facts_fit_the_real_topology() {
        let t = WinTopology::new();
        let topo = t.read().unwrap();
        let f = t.facts().unwrap();
        assert_eq!(t.facts().unwrap(), f);
        let lps: Vec<(u16, u8)> = topo.cpus.iter().map(|c| (c.group, c.index)).collect();
        if let Some(dies) = &f.dies {
            assert!(dies.iter().flatten().all(|lp| lps.contains(lp)), "{dies:?}");
            for lp in &lps {
                assert_eq!(dies.iter().filter(|d| d.contains(lp)).count(), 1, "{lp:?}");
            }
        }
        assert!(f.l2.iter().all(|c| c.size > 0 && !c.lps.is_empty()));
    }
}
