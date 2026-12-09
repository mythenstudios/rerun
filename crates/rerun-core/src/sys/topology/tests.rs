//! The `CPUID` decoders and [`CpuFacts::from_windows`] on scripted words and built buffers (ADR
//! 0010 amendment P5-CPUNAMES).

use std::cell::RefCell;

use super::*;

/// `text` (12 bytes) as the three little-endian words of a vendor string.
fn words(text: &[u8; 12]) -> [u32; 3] {
    let w = |i: usize| u32::from_le_bytes([text[i], text[i + 1], text[i + 2], text[i + 3]]);
    [w(0), w(4), w(8)]
}

/// A scripted `CPUID`: leaf 0 with `max` and `vendor`, leaf 1 with `eax` and the hypervisor bit,
/// `0x4000_0000` with `hv_max` and `hv`, `0x4000_0003` with `ebx3`; every leaf it is asked for is
/// recorded.
struct Script {
    max: u32,
    vendor: [u8; 12],
    eax1: u32,
    hypervisor: bool,
    hv_max: u32,
    hv: [u8; 12],
    ebx3: u32,
    asked: RefCell<Vec<u32>>,
}

impl Script {
    fn new(vendor: &[u8; 12], eax1: u32) -> Self {
        Self {
            max: 0x10,
            vendor: *vendor,
            eax1,
            hypervisor: false,
            hv_max: 0,
            hv: [0; 12],
            ebx3: 0,
            asked: RefCell::new(Vec::new()),
        }
    }

    fn hv(mut self, hv: &[u8; 12], hv_max: u32, ebx3: u32) -> Self {
        self.hypervisor = true;
        self.hv = *hv;
        self.hv_max = hv_max;
        self.ebx3 = ebx3;
        self
    }

    fn cpuid(&self, leaf: u32) -> [u32; 4] {
        self.asked.borrow_mut().push(leaf);
        match leaf {
            0 => {
                let [b, d, c] = words(&self.vendor);
                [self.max, b, c, d]
            }
            1 => [self.eax1, 0, u32::from(self.hypervisor) << 31, 0],
            0x4000_0000 => {
                let [b, c, d] = words(&self.hv);
                [self.hv_max, b, c, d]
            }
            0x4000_0003 => [0x3fff, self.ebx3, 0, 0],
            // What Intel answers above the highest leaf: the highest basic leaf's data.
            _ => [0x0000_0001, 0x0000_0002, 0x0000_0003, 0x0000_0004],
        }
    }

    fn read(&self) -> CpuidWords {
        CpuidWords::read(|leaf| self.cpuid(leaf))
    }
}

/// The developer machine's leaf 1 `EAX` (Zen 3, family 19h, model 21h).
const ZEN3_EAX: u32 = 0x00a2_0f10;
/// An Intel family 6 part (Raptor Lake, model B7h).
const INTEL_EAX: u32 = 0x000b_0671;

#[test]
fn vendor_and_family_of_amd_intel_and_others() {
    let w = Script::new(b"AuthenticAMD", ZEN3_EAX).read();
    assert_eq!((w.vendor(), w.family()), (CpuVendor::Amd, Some(0x19)));
    let w = Script::new(b"GenuineIntel", INTEL_EAX).read();
    assert_eq!((w.vendor(), w.family()), (CpuVendor::Intel, Some(6)));
    // Zen 1 / Zen 2: 0xF + 0x8 = 0x17. K10: 0xF + 0x1.
    assert_eq!(
        Script::new(b"AuthenticAMD", 0x0087_0f10).read().family(),
        Some(0x17)
    );
    assert_eq!(
        Script::new(b"AuthenticAMD", 0x0010_0f22).read().family(),
        Some(0x10)
    );
    // A base family below 0xF ignores the extended field.
    assert_eq!(
        Script::new(b"GenuineIntel", 0x0ff0_0600).read().family(),
        Some(6)
    );
    for other in [
        b"HygonGenuine",
        b"CentaurHauls",
        b"  Shanghai  ",
        b"KVMKVMKVM\0\0\0",
    ] {
        assert_eq!(
            Script::new(other, ZEN3_EAX).read().vendor(),
            CpuVendor::Other
        );
    }
    // No leaf 1: no family, no hypervisor, and leaf 1 is never asked.
    let mut s = Script::new(b"GenuineIntel", INTEL_EAX);
    s.max = 0;
    let w = s.read();
    assert_eq!((w.family(), w.virt()), (None, Virt::BareMetal));
    assert_eq!(*s.asked.borrow(), [0]);
}

#[test]
fn virt_tells_the_hyper_v_root_from_a_guest() {
    // No hypervisor bit: bare metal, the hypervisor leaves never asked.
    let s = Script::new(b"AuthenticAMD", ZEN3_EAX);
    assert_eq!(s.read().virt(), Virt::BareMetal);
    assert_eq!(*s.asked.borrow(), [0, 1]);
    // The developer machine (CN-0, 2026-12-09): "Microsoft Hv", highest leaf 0x4000_000C,
    // EBX of 0x4000_0003 = 0x002B_B9FF (CreatePartitions and CpuManagement set): the root
    // partition.
    let s = Script::new(b"AuthenticAMD", ZEN3_EAX).hv(b"Microsoft Hv", 0x4000_000c, 0x002b_b9ff);
    let w = s.read();
    assert_eq!(w.virt(), Virt::Root);
    assert_eq!(w.hv_ebx3, Some(0x002b_b9ff));
    assert_eq!(*s.asked.borrow(), [0, 1, 0x4000_0000, 0x4000_0003]);
    // Hyper-V without CreatePartitions, or without CpuManagement (a nested guest that runs
    // Hyper-V itself), or neither: a guest (Windows Sandbox, a Hyper-V VM).
    for ebx3 in [0x002b_b9fe, 0x002b_a9ff, 0x0000_0001, 0x0000_1000, 0] {
        let w = Script::new(b"AuthenticAMD", ZEN3_EAX)
            .hv(b"Microsoft Hv", 0x4000_000c, ebx3)
            .read();
        assert_eq!(w.virt(), Virt::Guest, "{ebx3:#x}");
    }
    // Both bits alone are enough.
    let w = Script::new(b"AuthenticAMD", ZEN3_EAX)
        .hv(b"Microsoft Hv", 0x4000_000c, 0x0000_1001)
        .read();
    assert_eq!(w.virt(), Virt::Root);
    // Another hypervisor, even with bit 0 of the same leaf set.
    for hv in [
        b"KVMKVMKVM\0\0\0",
        b"VMwareVMware",
        b"VBoxVBoxVBox",
        b"XenVMMXenVMM",
    ] {
        let w = Script::new(b"GenuineIntel", INTEL_EAX)
            .hv(hv, 0x4000_0010, 0xffff_ffff)
            .read();
        assert_eq!(w.virt(), Virt::Guest, "{hv:?}");
    }
    // The hypervisor bit without a usable 0x4000_0000 answer (highest leaf below 3, or an
    // Intel-style answer above the highest leaf): a guest, and 0x4000_0003 is never asked.
    for hv_max in [0, 0x4000_0002, 0x0000_0001, 0x4000_0100] {
        let s = Script::new(b"GenuineIntel", INTEL_EAX).hv(b"Microsoft Hv", hv_max, 1);
        let w = s.read();
        assert_eq!((w.virt(), w.hv_ebx3), (Virt::Guest, None), "{hv_max:#x}");
        assert!(!s.asked.borrow().contains(&0x4000_0003));
    }
}

/// A `PROCESSOR_RELATIONSHIP` record (core, die) or a cache record, 64-bit layout.
fn record(relation: u32, level: u8, kind: u32, size: u32, mask: u64) -> Vec<u8> {
    use rerun_proto::cpu::parse::layout as l;
    let cache = relation == parse::RELATION_CACHE;
    let at = if cache {
        l::CACHE_GROUP_MASK
    } else {
        l::PROCESSOR_GROUP_MASK
    };
    let len = at + l::GROUP_AFFINITY_SIZE;
    let mut r = vec![0u8; len];
    r[0..4].copy_from_slice(&relation.to_le_bytes());
    r[4..8].copy_from_slice(&u32::try_from(len).unwrap().to_le_bytes());
    if cache {
        r[l::CACHE_LEVEL] = level;
        r[l::CACHE_SIZE..l::CACHE_SIZE + 4].copy_from_slice(&size.to_le_bytes());
        r[l::CACHE_TYPE..l::CACHE_TYPE + 4].copy_from_slice(&kind.to_le_bytes());
        r[l::CACHE_GROUP_COUNT] = 1;
    } else {
        r[l::PROCESSOR_GROUP_COUNT] = 1;
    }
    r[at..at + 8].copy_from_slice(&mask.to_le_bytes());
    r
}

#[test]
fn facts_from_windows_take_the_l2_caches_and_the_dies() {
    let c = parse::RELATION_CACHE;
    let all = [
        record(parse::RELATION_PROCESSOR_PACKAGE, 0, 0, 0, 0xf),
        record(parse::RELATION_PROCESSOR_CORE, 0, 0, 0, 0x3),
        record(c, 1, parse::CACHE_DATA, 32 << 10, 0x3),
        record(c, 2, parse::CACHE_UNIFIED, 512 << 10, 0x3),
        record(c, 2, 1, 512 << 10, 0x3), // an instruction L2: not a data cache
        record(c, 3, parse::CACHE_UNIFIED, 32 << 20, 0xf),
        record(c, 2, parse::CACHE_UNIFIED, 512 << 10, 0xc),
    ]
    .concat();
    let dies = [
        record(parse::RELATION_PROCESSOR_DIE, 0, 0, 0, 0x3),
        record(parse::RELATION_PROCESSOR_DIE, 0, 0, 0, 0xc),
    ]
    .concat();
    let w = Script::new(b"AuthenticAMD", ZEN3_EAX).read();
    let f = CpuFacts::from_windows(&all, Some(&dies), Some(&w)).unwrap();
    assert_eq!(
        f,
        CpuFacts {
            vendor: CpuVendor::Amd,
            family: Some(0x19),
            virt: Virt::BareMetal,
            dies: Some(vec![vec![(0, 0), (0, 1)], vec![(0, 2), (0, 3)]]),
            packages: vec![vec![(0, 0), (0, 1), (0, 2), (0, 3)]],
            l2: vec![
                CacheUnit {
                    lps: vec![(0, 0), (0, 1)],
                    size: 512 << 10
                },
                CacheUnit {
                    lps: vec![(0, 2), (0, 3)],
                    size: 512 << 10
                },
            ],
        }
    );
    // Refused or empty die relation: none. No CPUID: NoCpuid, no family, bare metal.
    let f = CpuFacts::from_windows(&all, None, None).unwrap();
    assert_eq!(
        (f.vendor, f.family, f.virt, f.dies),
        (CpuVendor::NoCpuid, None, Virt::BareMetal, None)
    );
    assert_eq!(
        CpuFacts::from_windows(&all, Some(&[]), None).unwrap().dies,
        None
    );
    // A malformed RelationAll buffer is an error, never partial facts.
    assert!(CpuFacts::from_windows(&all[..all.len() - 1], None, None).is_err());
    // A malformed die buffer (truncated, Size 0, a buffer of another relation) means no dies,
    // and everything else stays (the careful fallback: no CCD level, the CCX names remain).
    let complete = CpuFacts::from_windows(&all, Some(&dies), Some(&w)).unwrap();
    let mut zero = dies.clone();
    zero[4..8].fill(0);
    for broken in [&dies[..9], &dies[..dies.len() - 1], &zero[..], &all[..]] {
        let f = CpuFacts::from_windows(&all, Some(broken), Some(&w)).unwrap();
        assert_eq!(
            f,
            CpuFacts {
                dies: None,
                ..complete.clone()
            }
        );
    }
}
