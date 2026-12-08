//! CPU topology trait.

use rerun_proto::cpu::CpuTopology;

use super::SysResult;

/// Reads the CPU topology (real: `GetSystemCpuSetInformation`, fake: fixture) and the
/// processor's brand string (real: `CPUID`, fake: configured bytes).
pub trait Topology: Send + Sync {
    /// Current topology.
    fn read(&self) -> SysResult<CpuTopology>;

    /// The 48 raw bytes of the processor brand string (`CPUID` leaves
    /// `0x8000_0002..=0x8000_0004`); `None` when the highest extended leaf is below
    /// `0x8000_0004` or the target is not x86/x86_64. Untrusted (a hypervisor sets anything)
    /// and display only: `hw::cpu_name` checks the bytes, nothing matches on them (ADR 0015).
    fn brand(&self) -> SysResult<Option<[u8; 48]>>;
}
