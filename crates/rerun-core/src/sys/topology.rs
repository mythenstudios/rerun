//! CPU topology trait, the display-only structure facts of the processor map (ADR 0010
//! amendment P5-CPUNAMES) and the raw dump of a fixture ([`CpuDump`]).

use rerun_proto::cpu::parse::{self, units::UnitKind};
use rerun_proto::cpu::{CpuTopology, TopologyError};

use super::{SysError, SysErrorKind, SysResult};

mod dump;
pub use dump::{CpuDump, scrub_cpu_sets};

/// Reads the CPU topology (real: `GetSystemCpuSetInformation`, fake: fixture), the processor's
/// brand string (real: `CPUID`, fake: configured bytes) and the structure facts that name the
/// blocks of the processor map (real: `GetLogicalProcessorInformationEx` and `CPUID`, fake:
/// configured facts).
pub trait Topology: Send + Sync {
    /// Current topology.
    fn read(&self) -> SysResult<CpuTopology>;

    /// The 48 raw bytes of the processor brand string (`CPUID` leaves
    /// `0x8000_0002..=0x8000_0004`); `None` when the highest extended leaf is below
    /// `0x8000_0004` or the target is not x86/x86_64. Untrusted (a hypervisor sets anything)
    /// and display only: `hw::cpu_name` checks the bytes, nothing matches on them (ADR 0015).
    fn brand(&self) -> SysResult<Option<[u8; 48]>>;

    /// Display-only facts for the names of the map's blocks (ADR 0010 amendment P5-CPUNAMES).
    /// Never an input of a rule, a pick, the layout fingerprint, the planner or `rerun-launch`;
    /// `hw::cpu_names` reads them, nothing else decides on them.
    fn facts(&self) -> SysResult<CpuFacts>;

    /// The raw bytes of the topology calls, checked and scrubbed, for a fixture of this PC
    /// (`rerun system --cpu-dump`, ADR 0010 amendment P5-CPUNAMES, slice CN-3). Read only,
    /// display only like the facts: nothing decides on it. `Unsupported` unless the source has
    /// bytes (the real one, a fake given a dump).
    fn dump(&self) -> SysResult<CpuDump> {
        Err(SysError::new(
            SysErrorKind::Unsupported,
            "cpu dump: this topology source has no raw bytes",
        ))
    }
}

/// The structure facts of this PC's processors (display only, ADR 0010 amendment P5-CPUNAMES).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CpuFacts {
    /// `CPUID` leaf 0's vendor string, compared with two constants, never shown.
    pub vendor: CpuVendor,
    /// `CPUID` leaf 1's display family (the base family, plus the extended one when the base is
    /// `0xF`); `None` without `CPUID` or without leaf 1.
    pub family: Option<u16>,
    /// Whether the processors are a virtual machine's.
    pub virt: Virt,
    /// Windows' dies (`RelationProcessorDie`, asked explicitly), each as its logical processors
    /// `(group, index)`, sorted; `None` when Windows refuses the relation, reports none or
    /// answers with bytes that do not parse (the map then shows no CCD level, nothing else
    /// changes).
    pub dies: Option<Vec<Vec<(u16, u8)>>>,
    /// Windows' packages (sockets, `RelationProcessorPackage` in `RelationAll`), each as its
    /// logical processors, sorted: a die equal to a package is not a CCD (several sockets).
    pub packages: Vec<Vec<(u16, u8)>>,
    /// Every unified or data cache of level 2 (from `RelationAll`), in Windows' order.
    pub l2: Vec<CacheUnit>,
}

/// A cache and its logical processors.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CacheUnit {
    /// `(group, index)`, sorted.
    pub lps: Vec<(u16, u8)>,
    /// Bytes.
    pub size: u64,
}

/// The vendor `CPUID` leaf 0 names: only the two with rules are told apart.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CpuVendor {
    /// `AuthenticAMD`.
    Amd,
    /// `GenuineIntel`.
    Intel,
    /// Any other string (Hygon, Zhaoxin, VIA, a hypervisor's own).
    Other,
    /// No `CPUID` (not x86).
    NoCpuid,
}

/// Whether the processors are real (ADR 0010 amendment P5-CPUNAMES).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Virt {
    /// `CPUID.1:ECX[31]` clear: no hypervisor (or no `CPUID`).
    BareMetal,
    /// Hyper-V's root partition (vendor "Microsoft Hv" with the `CreatePartitions` privilege):
    /// Windows with virtualization-based security on real hardware; the topology is the
    /// machine's.
    Root,
    /// Any other hypervisor answer: a virtual machine (Windows Sandbox, a guest).
    Guest,
}

/// The `CPUID` words the facts are decoded from, and nothing else (the allowlist of the topology
/// dump, format 2): leaf 0 whole (highest basic leaf and vendor), leaf 1 `EAX` (family, model,
/// stepping) and `ECX[31]` (hypervisor present), and with a hypervisor the vendor words of leaf
/// `0x4000_0000` and `EBX` of leaf `0x4000_0003` (Hyper-V's partition privileges; `None` when
/// the hypervisor's highest leaf is below it).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CpuidWords {
    /// Leaf 0: `EAX`, `EBX`, `ECX`, `EDX`.
    pub leaf0: [u32; 4],
    /// Leaf 1 `EAX`; 0 when leaf 0 reports no leaf 1.
    pub leaf1_eax: u32,
    /// Leaf 1 `ECX[31]`; `false` when leaf 0 reports no leaf 1.
    pub hypervisor: bool,
    /// Leaf `0x4000_0000` `EBX`, `ECX`, `EDX` (the hypervisor's vendor), with a hypervisor only.
    pub hv_vendor: Option<[u32; 3]>,
    /// Leaf `0x4000_0003` `EBX`, when a hypervisor reports that leaf.
    pub hv_ebx3: Option<u32>,
}

/// The hypervisor vendor leaf.
const HV_VENDOR_LEAF: u32 = 0x4000_0000;
/// Hyper-V's feature leaf (Hyper-V TLFS: `EBX` holds the partition privilege flags, high half).
const HV_FEATURES_LEAF: u32 = 0x4000_0003;
/// `CreatePartitions` (bit 0) and `CpuManagement` (bit 12) of `EBX` of [`HV_FEATURES_LEAF`]: the
/// root partition holds both (the bits Linux' `mshyperv` checks for the root partition); a guest
/// that runs Hyper-V itself may hold `CreatePartitions` alone.
const HV_ROOT_PRIVILEGES: u32 = 1 | 1 << 12;

/// `words` as the 12 bytes of a vendor string.
fn vendor_bytes(words: [u32; 3]) -> [u8; 12] {
    let mut out = [0u8; 12];
    for (chunk, w) in out.as_chunks_mut::<4>().0.iter_mut().zip(words) {
        *chunk = w.to_le_bytes();
    }
    out
}

impl CpuidWords {
    /// Reads the allowlisted words through `cpuid` (`EAX`, `EBX`, `ECX`, `EDX` of a leaf,
    /// sub-leaf 0): leaf 1 only when leaf 0 reports it, the hypervisor leaves only with the
    /// hypervisor bit, `0x4000_0003` only when `0x4000_0000` reports it (a leaf above the highest
    /// answers other data on Intel).
    pub fn read(cpuid: impl Fn(u32) -> [u32; 4]) -> Self {
        let leaf0 = cpuid(0);
        let (leaf1_eax, hypervisor) = if leaf0[0] >= 1 {
            let l1 = cpuid(1);
            (l1[0], l1[2] >> 31 != 0)
        } else {
            (0, false)
        };
        let (hv_vendor, hv_ebx3) = if hypervisor {
            let h0 = cpuid(HV_VENDOR_LEAF);
            let ebx3 = (HV_FEATURES_LEAF..=0x4000_00FF)
                .contains(&h0[0])
                .then(|| cpuid(HV_FEATURES_LEAF)[1]);
            (Some([h0[1], h0[2], h0[3]]), ebx3)
        } else {
            (None, None)
        };
        Self {
            leaf0,
            leaf1_eax,
            hypervisor,
            hv_vendor,
            hv_ebx3,
        }
    }

    /// The vendor of leaf 0 (`EBX`, `EDX`, `ECX`).
    pub fn vendor(&self) -> CpuVendor {
        match &vendor_bytes([self.leaf0[1], self.leaf0[3], self.leaf0[2]]) {
            b"AuthenticAMD" => CpuVendor::Amd,
            b"GenuineIntel" => CpuVendor::Intel,
            _ => CpuVendor::Other,
        }
    }

    /// The display family of leaf 1 (`None` when leaf 0 reports no leaf 1).
    pub fn family(&self) -> Option<u16> {
        if self.leaf0[0] < 1 {
            return None;
        }
        let base = (self.leaf1_eax >> 8) & 0xF;
        let ext = (self.leaf1_eax >> 20) & 0xFF;
        let family = if base == 0xF { base + ext } else { base };
        u16::try_from(family).ok()
    }

    /// Bare metal without the hypervisor bit; the Hyper-V root partition with vendor
    /// "Microsoft Hv", `CreatePartitions` and `CpuManagement`; a guest otherwise.
    pub fn virt(&self) -> Virt {
        if !self.hypervisor {
            return Virt::BareMetal;
        }
        let hyper_v = self
            .hv_vendor
            .is_some_and(|v| &vendor_bytes(v) == b"Microsoft Hv");
        if hyper_v
            && self
                .hv_ebx3
                .is_some_and(|b| b & HV_ROOT_PRIVILEGES == HV_ROOT_PRIVILEGES)
        {
            Virt::Root
        } else {
            Virt::Guest
        }
    }
}

impl CpuFacts {
    /// The facts from the bytes of `GetLogicalProcessorInformationEx(RelationAll)` (`all`, for
    /// the L2 caches and the packages), of `RelationProcessorDie` (`dies`, `None` when the call
    /// failed) and the `CPUID` words (`None` without `CPUID`). Pure; the buffers go through the
    /// bounded [`parse::units`]. A die buffer that does not parse or lists no die counts as none:
    /// the careful fallback (no CCD level), never an error of all the facts.
    ///
    /// # Errors
    /// [`TopologyError`]: a malformed `all` buffer.
    pub fn from_windows(
        all: &[u8],
        dies: Option<&[u8]>,
        words: Option<&CpuidWords>,
    ) -> Result<Self, TopologyError> {
        let units = parse::units(all)?;
        let packages = units
            .iter()
            .filter(|u| u.kind == UnitKind::Package)
            .map(|u| u.lps.clone())
            .collect();
        let l2 = units
            .into_iter()
            .filter(|u| u.kind == UnitKind::Cache && u.level == 2)
            .map(|u| CacheUnit {
                lps: u.lps,
                size: u.size,
            })
            .collect();
        let dies = dies
            .and_then(|buf| parse::units(buf).ok())
            .map(|units| -> Vec<Vec<(u16, u8)>> {
                units
                    .into_iter()
                    .filter(|u| u.kind == UnitKind::Die)
                    .map(|u| u.lps)
                    .collect()
            })
            .filter(|d| !d.is_empty());
        Ok(match words {
            Some(w) => Self {
                vendor: w.vendor(),
                family: w.family(),
                virt: w.virt(),
                dies,
                packages,
                l2,
            },
            None => Self {
                vendor: CpuVendor::NoCpuid,
                family: None,
                virt: Virt::BareMetal,
                dies,
                packages,
                l2,
            },
        })
    }
}

#[cfg(test)]
mod tests;
