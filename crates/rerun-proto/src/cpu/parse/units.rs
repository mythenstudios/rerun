//! The records of one `GetLogicalProcessorInformationEx` buffer of any relation, for the display
//! facts of the processor map (ADR 0010 amendment P5-CPUNAMES): cores, dies, modules, packages and
//! the unified or data caches, each with its logical processors.
//!
//! The one function of `rerun-proto` that `rerun-launch` never calls: it reuses the bounded
//! record walker of [`CpuTopology::from_windows`](super::super::CpuTopology::from_windows) (the
//! same header, `Size` and per-type minimum checks, the same buffer cap) instead of a second parser
//! of the same untrusted bytes. Nothing it returns enters `CpuTopology`, its validation, the layout
//! fingerprint or a rule.

use super::super::{MAX_LOGICAL_CPUS, TopologyError};
use super::{
    CACHE_DATA, CACHE_UNIFIED, MAX_BUFFER, RELATION_CACHE, RELATION_PROCESSOR_CORE,
    RELATION_PROCESSOR_DIE, RELATION_PROCESSOR_MODULE, RELATION_PROCESSOR_PACKAGE, Rec, Source, l,
    masks, need, records,
};

/// One record of a `GetLogicalProcessorInformationEx` buffer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Unit {
    /// What the record describes.
    pub kind: UnitKind,
    /// Every set bit of every group mask as `(group, index)`, sorted, without duplicates; at most
    /// [`MAX_LOGICAL_CPUS`]. Bits of inactive processors are kept (the caller compares with the
    /// topology).
    pub lps: Vec<(u16, u8)>,
    /// Caches: the level (1 to 255); 0 otherwise.
    pub level: u8,
    /// Caches: the size in bytes; 0 otherwise.
    pub size: u64,
}

/// The relation a [`Unit`] comes from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum UnitKind {
    /// `RelationProcessorCore`.
    Core,
    /// `RelationProcessorDie` (meaning undocumented; asked explicitly).
    Die,
    /// `RelationProcessorModule` (meaning undocumented; research only, no rule reads it).
    Module,
    /// `RelationProcessorPackage`.
    Package,
    /// `RelationCache`, unified or data (instruction and trace caches are skipped).
    Cache,
}

/// Lists the records of one GLPI buffer of any relation (64-bit layout, like
/// [`CpuTopology::from_windows`](super::super::CpuTopology::from_windows)), with its bounds: a
/// buffer of at most [`MAX_BUFFER`], every header fits, `Size` non-zero, at least the header and
/// the minimum of its type including its group masks, and fits in the buffer; `GroupCount` of a
/// processor record above 0 (a cache's 0 counts as 1, as before Windows 11); a cache level above
/// 0; at most [`MAX_LOGICAL_CPUS`] processors in one record. Groups, NUMA nodes, instruction and
/// trace caches and unknown record types are skipped by `Size`.
///
/// Display facts only (ADR 0010 amendment P5-CPUNAMES): `rerun-launch` never calls it, and
/// nothing it returns enters `CpuTopology`.
///
/// # Errors
/// [`TopologyError`] with [`Source::ProcessorInfo`]: a malformed record or buffer.
pub fn units(buf: &[u8]) -> Result<Vec<Unit>, TopologyError> {
    let source = Source::ProcessorInfo;
    if buf.len() > MAX_BUFFER {
        return Err(TopologyError::TooLarge {
            source,
            len: buf.len(),
        });
    }
    let mut out = Vec::new();
    for (offset, relation, bytes) in records(buf, source, l::INFO_RELATIONSHIP, l::INFO_SIZE)? {
        let r = Rec(bytes);
        let bad = |field| TopologyError::BadField {
            source,
            offset,
            field,
        };
        let (kind, count, at, level, size) = match relation {
            RELATION_PROCESSOR_CORE
            | RELATION_PROCESSOR_DIE
            | RELATION_PROCESSOR_MODULE
            | RELATION_PROCESSOR_PACKAGE => {
                need(source, offset, bytes, l::PROCESSOR_GROUP_COUNT + 2)?;
                let count = usize::from(r.u16(l::PROCESSOR_GROUP_COUNT));
                if count == 0 {
                    return Err(bad("Processor.GroupCount"));
                }
                let kind = match relation {
                    RELATION_PROCESSOR_CORE => UnitKind::Core,
                    RELATION_PROCESSOR_DIE => UnitKind::Die,
                    RELATION_PROCESSOR_MODULE => UnitKind::Module,
                    _ => UnitKind::Package,
                };
                (kind, count, l::PROCESSOR_GROUP_MASK, 0, 0)
            }
            RELATION_CACHE => {
                need(source, offset, bytes, l::CACHE_GROUP_COUNT + 2)?;
                let count = usize::from(r.u16(l::CACHE_GROUP_COUNT)).max(1);
                need(
                    source,
                    offset,
                    bytes,
                    l::CACHE_GROUP_MASK + count * l::GROUP_AFFINITY_SIZE,
                )?;
                let kind = r.u32(l::CACHE_TYPE);
                if kind != CACHE_UNIFIED && kind != CACHE_DATA {
                    continue;
                }
                let level = r.u8(l::CACHE_LEVEL);
                if level == 0 {
                    return Err(bad("Cache.Level"));
                }
                (
                    UnitKind::Cache,
                    count,
                    l::CACHE_GROUP_MASK,
                    level,
                    u64::from(r.u32(l::CACHE_SIZE)),
                )
            }
            // Groups, NUMA nodes and anything newer: skipped by `Size`.
            _ => continue,
        };
        need(source, offset, bytes, at + count * l::GROUP_AFFINITY_SIZE)?;
        // Counted before the list is built, so a record cannot make it large.
        let bits: usize = (0..count)
            .map(|k| {
                let mask = r.u64(at + k * l::GROUP_AFFINITY_SIZE + l::GROUP_AFFINITY_MASK);
                usize::try_from(mask.count_ones()).unwrap_or(usize::MAX)
            })
            .fold(0, usize::saturating_add);
        if bits > MAX_LOGICAL_CPUS {
            return Err(TopologyError::TooManyCpus { source });
        }
        let mut lps = masks(&r, at, count);
        lps.sort_unstable();
        lps.dedup();
        out.push(Unit {
            kind,
            lps,
            level,
            size,
        });
    }
    Ok(out)
}
