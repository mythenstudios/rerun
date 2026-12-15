//! `rerun system` (ADR 0016): the system profile (ADR 0015) in four blocks, GPU, CPU, OS and
//! Conditions. Read-only; rendering is pure. The CPU block starts with the processor name
//! (P5-CPUMAP N-1): untrusted, escaped, display only (no condition). `--cpus` draws the map of
//! the processors with the names of its blocks (ADR 0010 amendment P5-CPUNAMES): CCX, CCD, the
//! shared L3, E-core modules, the power-saving cores, or neutral cache groups. `--cpu-dump`
//! prints the raw bytes of the topology calls as a fixture dump (slice CN-3), read only.

use std::collections::{BTreeMap, BTreeSet};
use std::io::Write;

use rerun_core::escape;
use rerun_core::flow::{self, Basis, BlockKind, CoreKind, NeutralWhy};
use rerun_core::hw::arch::TableError;
use rerun_core::hw::{
    self, ArchFact, CpuTopology, Fact, GpuArch, GpuArchTable, GpuFacts, GpuProfile, IntegratedFact,
    ProfileError, SystemProfile, VendorFact,
};
use rerun_core::prim::launch_method::processor_ranges;
use rerun_core::sys::{CpuFacts, System};

use crate::cli::Exit;
use crate::messages::{ArchText, CacheLevel, FactText, Heading, MapNames, Message, NotUniform};
use crate::out::{Out, failed};

/// What `rerun system` prints.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum View {
    /// The system profile.
    Profile,
    /// The map of the processors (`--cpus`).
    Cpus,
    /// The raw dump of the processor topology (`--cpu-dump`).
    CpuDump,
}

/// Reads the profile with the built-in architecture table and prints it; with `Cpus` only the
/// map of the processors (ADR 0033), from the topology, named from the structure facts; with
/// `CpuDump` the dump of the topology calls (fixture JSON, slice CN-3). Exit 0 also when a part
/// of the profile or the map could not be read; 1 when the dump cannot be read (stdout stays
/// empty, the reason on `err`) and for a write error other than a closed pipe.
pub fn system<W: Write, E: Write>(
    sys: &dyn System,
    view: View,
    out: &mut Out<W>,
    err: &mut Out<E>,
) -> Exit {
    let written = match view {
        View::Cpus => {
            let topo = sys.topology().read().map_err(|e| e.to_string());
            let facts = sys.topology().facts().map_err(|e| e.to_string());
            out.lines(&cpu_map_lines(&topo, &facts))
        }
        View::CpuDump => match hw::cpu_dump_json(sys) {
            Ok(json) => json.lines().try_for_each(|line| {
                out.line(&Message::CpuDumpLine {
                    line: escape::text(line),
                })
            }),
            Err(e) => {
                let _ = err.line(&Message::CpuDumpUnreadable {
                    error: owned(&e.to_string()),
                });
                return Exit::Fatal;
            }
        },
        View::Profile => {
            let table = GpuArchTable::builtin();
            let profile = hw::read(sys, table.as_ref().ok().copied());
            out.lines(&render(&profile, table.as_ref().err()))
        }
    };
    match written.and_then(|()| out.flush()) {
        Ok(()) => Exit::Report,
        Err(e) => failed(err, e),
    }
}

/// The map of the processors as lines (`rerun system --cpus`, ADR 0033): the layout, which names
/// the blocks carry, then per processor group its blocks (with a CCD heading where the map shows
/// one, E-core modules inside) and their cores with their logical processors, the numbers
/// `rerun plan <app-id> --cpus` takes. `topo`: the topology, or why it cannot be read (raw);
/// `facts`: the structure facts, or why they cannot be read (raw), only for the names.
pub fn cpu_map_lines(
    topo: &Result<CpuTopology, String>,
    facts: &Result<CpuFacts, String>,
) -> Vec<Message<'static>> {
    let mut m = vec![Message::CpuMapHeading];
    let map = match topo {
        Ok(t) => {
            flow::cpu_map(t, facts.as_ref().ok(), flow::Bitness::X64).map_err(|e| e.to_string())
        }
        Err(e) => Err(e.clone()),
    };
    let map = match map {
        Ok(map) => map,
        Err(e) => {
            m.push(Message::CpuUnreadable { error: owned(&e) });
            return m;
        }
    };
    m.push(Message::CpuMapLayout {
        layout: map.layout.to_hex(),
    });
    m.push(match (map.basis, facts) {
        (Basis::Neutral(NeutralWhy::Unreadable), Err(e)) => {
            Message::CpuMapNamesUnreadable { error: owned(e) }
        }
        (b, _) => Message::CpuMapNames {
            names: match b {
                Basis::Amd => MapNames::Amd,
                Basis::Intel => MapNames::Intel,
                Basis::Neutral(NeutralWhy::Virtual) => MapNames::Virtual,
                Basis::Neutral(_) => MapNames::NoRule,
            },
        },
    });
    let mut wide = false;
    for g in &map.groups {
        let all: u64 = g
            .blocks
            .iter()
            .flat_map(|b| &b.cores)
            .flat_map(|c| &c.threads)
            .fold(0, |acc, t| acc | (1u64 << t.index));
        wide |= all >> 32 != 0;
        m.push(Message::CpuMapGroup {
            group: g.group,
            processors: processor_ranges(all),
        });
        let mut last_die = None;
        for b in &g.blocks {
            // The CCD heading goes before the first block of its die.
            if b.die.is_some() && b.die != last_die {
                m.push(Message::CpuMapDie {
                    die: b.die.unwrap_or_default(),
                });
            }
            last_die = b.die;
            let deep = b.die.is_some();
            m.push(Message::CpuMapBlock {
                name: b.name,
                level: b.level,
                size: b.size,
                largest: b.largest,
                low_power: b.kind == BlockKind::LowPower,
                deep,
            });
            let mut shown = Vec::new();
            for c in &b.cores {
                let module = b.modules.iter().find(|x| x.cores.contains(&c.core));
                if let Some(x) = module
                    && !shown.contains(&x.n)
                {
                    shown.push(x.n);
                    m.push(Message::CpuMapModule {
                        n: x.n,
                        l2: x.l2,
                        deep,
                    });
                }
                m.push(Message::CpuMapCore {
                    core: c.core,
                    kind: match c.kind {
                        CoreKind::Plain => None,
                        CoreKind::Performance => Some("P-core"),
                        CoreKind::Efficient => Some("E-core"),
                        CoreKind::LowPower => Some("LP E-core"),
                    },
                    threads: processor_ranges(
                        c.threads.iter().fold(0, |acc, t| acc | (1u64 << t.index)),
                    ),
                    depth: u8::from(deep) + u8::from(module.is_some()),
                });
            }
        }
    }
    if wide {
        m.push(Message::CpuMapX86);
    }
    m
}

/// The profile as lines. `table_error`: the built-in table failed validation (every
/// architecture is then unavailable).
pub fn render<'a>(p: &'a SystemProfile, table_error: Option<&TableError>) -> Vec<Message<'a>> {
    let mut m = vec![Message::Heading(Heading::Gpu)];
    gpu(&mut m, &p.gpu, table_error);
    m.push(Message::Blank);
    m.push(Message::Heading(Heading::Cpu));
    m.push(match &p.cpu_name {
        Ok(Some(name)) => Message::CpuName {
            name: escape::text(name),
        },
        Ok(None) => Message::CpuNameNone,
        Err(e) => Message::CpuNameUnreadable { error: error(e) },
    });
    match &p.cpu {
        Ok(t) => cpu(&mut m, t),
        Err(e) => m.push(Message::CpuUnreadable { error: error(e) }),
    }
    m.push(Message::Blank);
    m.push(Message::Heading(Heading::Os));
    m.push(match &p.os {
        Ok(b) => Message::OsBuild {
            build: b.build,
            ubr: b.ubr,
        },
        Err(e) => Message::OsUnreadable { error: error(e) },
    });
    m.push(Message::Blank);
    m.push(Message::Heading(Heading::Conditions));
    conditions(&mut m, p);
    m
}

/// A profile error for display (source and kind; a system error's target is already escaped,
/// `text` is the second line of defence).
fn error(e: &ProfileError) -> escape::Shown<'static> {
    owned(&e.to_string())
}

/// `escape::text` of a computed string, owned.
fn owned(s: &str) -> escape::Shown<'static> {
    escape::text(s).into_owned()
}

fn gpu<'a>(
    m: &mut Vec<Message<'a>>,
    gpu: &'a Result<GpuProfile, ProfileError>,
    table_error: Option<&TableError>,
) {
    if let Some(e) = table_error {
        m.push(Message::ArchTableInvalid {
            error: owned(&e.to_string()),
        });
    }
    let g = match gpu {
        Err(e) => {
            m.push(Message::GpuUnreadable { error: error(e) });
            return;
        }
        Ok(g) => g,
    };
    if g.adapters.is_empty() {
        m.push(Message::NoHardwareAdapter);
        return;
    }
    for (i, a) in g.adapters.iter().enumerate() {
        m.push(Message::Adapter {
            number: i,
            name: escape::text(&a.adapter.name),
        });
        let arch = match (&a.arch, table_error) {
            (_, Some(_)) => ArchText::Unavailable,
            (GpuArch::Known(id), None) => ArchText::Known(escape::text(id.as_str())),
            (GpuArch::Unknown, None) => ArchText::Unknown {
                vendor_id: a.adapter.vendor_id,
                device_id: a.adapter.device_id,
            },
        };
        m.push(Message::AdapterFacts {
            vendor: a.vendor,
            vendor_id: a.adapter.vendor_id,
            device_id: a.adapter.device_id,
            vram_mb: a.vram_mb(),
            integrated: a.integrated,
            arch,
        });
    }
    if g.adapters.len() > 1 {
        m.push(Message::SeveralAdapters);
    }
}

/// One last-level cache group: core → threads.
struct Group {
    level: Option<u8>,
    size: u64,
    cores: BTreeMap<u32, usize>,
}

impl Group {
    fn threads(&self) -> usize {
        self.cores.values().sum()
    }

    /// Threads per core if every core has the same number.
    fn per_core(&self) -> Option<usize> {
        let mut v = self.cores.values();
        let first = *v.next()?;
        v.all(|t| *t == first).then_some(first)
    }
}

/// Sorted numbers as inclusive ranges.
pub(crate) fn ranges(nums: impl IntoIterator<Item = u32>) -> Vec<(u32, u32)> {
    let mut out: Vec<(u32, u32)> = Vec::new();
    for n in nums {
        match out.last_mut() {
            Some((_, to)) if to.checked_add(1) == Some(n) => *to = n,
            _ => out.push((n, n)),
        }
    }
    out
}

fn cpu(m: &mut Vec<Message<'_>>, t: &CpuTopology) {
    let mut groups: BTreeMap<u32, Group> = BTreeMap::new();
    let mut classes: BTreeMap<u8, (BTreeSet<u32>, usize)> = BTreeMap::new();
    for c in &t.cpus {
        let llc = t.llcs.get(usize::try_from(c.llc).unwrap_or(usize::MAX));
        let g = groups.entry(c.llc).or_insert_with(|| Group {
            level: llc.map(|l| l.level),
            size: llc.map_or(0, |l| l.size),
            cores: BTreeMap::new(),
        });
        *g.cores.entry(c.core).or_default() += 1;
        let class = classes.entry(c.efficiency_class).or_default();
        class.0.insert(c.core);
        class.1 += 1;
    }
    let levels: BTreeSet<Option<u8>> = groups.values().map(|g| g.level).collect();
    let level = CacheLevel(match levels.into_iter().collect::<Vec<_>>().as_slice() {
        [one] => *one,
        _ => None,
    });
    let shapes: BTreeSet<(usize, Option<usize>)> = groups
        .values()
        .map(|g| (g.cores.len(), g.per_core()))
        .collect();
    let (total_cores, total_threads) = (t.core_count(), t.logical_count());
    m.push(match shapes.into_iter().collect::<Vec<_>>().as_slice() {
        [(cores, Some(threads))] => Message::CpuUniform {
            level,
            groups: groups.len(),
            cores: *cores,
            threads: *threads,
            total_cores,
            total_threads,
        },
        _ => Message::CpuMixed {
            why: if groups
                .values()
                .map(|g| g.cores.len())
                .collect::<BTreeSet<_>>()
                .len()
                > 1
            {
                NotUniform::GroupSizes
            } else {
                NotUniform::ThreadsPerCore
            },
            level,
            groups: groups.len(),
            total_cores,
            total_threads,
        },
    });
    for (index, g) in &groups {
        m.push(Message::CacheGroup {
            level: CacheLevel(g.level),
            index: *index,
            size: g.size,
            cores: g.cores.len(),
            per_core: g.per_core(),
            threads: g.threads(),
            core_ranges: ranges(g.cores.keys().copied()),
        });
    }
    for (class, (cores, threads)) in &classes {
        m.push(Message::EfficiencyClass {
            class: *class,
            cores: cores.len(),
            threads: *threads,
        });
    }
    m.push(Message::Hybrid {
        hybrid: t.is_hybrid(),
        classes: classes.len(),
    });
}

fn vendor_text<'a>(v: VendorFact) -> FactText<'a> {
    match v {
        VendorFact::Known(v) => FactText::Vendor(v),
        VendorFact::NoAdapter => FactText::NoAdapter,
        VendorFact::Unavailable => FactText::Unavailable,
    }
}

fn arch_text<'a>(a: &ArchFact) -> FactText<'a> {
    match a {
        ArchFact::Known(id) => FactText::Arch(owned(id.as_str())),
        ArchFact::Unknown => FactText::Unknown,
        ArchFact::NoAdapter => FactText::NoAdapter,
        ArchFact::Unavailable => FactText::Unavailable,
    }
}

fn integrated_text<'a>(i: IntegratedFact) -> FactText<'a> {
    match i {
        IntegratedFact::Known(b) => FactText::Bool(b),
        IntegratedFact::Unknown => FactText::Unknown,
        IntegratedFact::NoAdapter => FactText::NoAdapter,
        IntegratedFact::Unavailable => FactText::Unavailable,
    }
}

/// One value, or one per hardware adapter (P4-11, E-G2 d).
fn per_adapter<'a>(facts: &[GpuFacts], f: impl Fn(&GpuFacts) -> FactText<'a>) -> FactText<'a> {
    match facts {
        [one] => f(one),
        many => FactText::PerAdapter(many.iter().map(f).collect()),
    }
}

fn conditions<'a>(m: &mut Vec<Message<'a>>, p: &'a SystemProfile) {
    let gpus = p.gpu_facts();
    let flag = |f: Fact<bool>| match f {
        Fact::Known(b) => FactText::Bool(b),
        Fact::Unavailable => FactText::Unavailable,
    };
    let number = |f: Fact<u32>| match f {
        Fact::Known(n) => FactText::Number(n),
        Fact::Unavailable => FactText::Unavailable,
    };
    for (key, value) in [
        ("gpu.vendor", per_adapter(&gpus, |g| vendor_text(g.vendor))),
        ("gpu.arch", per_adapter(&gpus, |g| arch_text(&g.arch))),
        (
            "gpu.integrated",
            per_adapter(&gpus, |g| integrated_text(g.integrated)),
        ),
        ("gpu.hybrid", flag(p.gpu_hybrid())),
        ("cpu.threads", number(p.cpu_threads())),
        ("cpu.hybrid", flag(p.cpu_hybrid())),
        ("os.build", number(p.os_build())),
    ] {
        m.push(Message::Condition { key, value });
    }
}

#[cfg(test)]
mod tests;
