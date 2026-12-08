//! A hand pick of logical processors (ADR 0033, ADR 0022 amendment P5-CPUMAP).
//!
//! A pick is one processor group and a mask within it, its mode, and the fingerprint of the
//! processor layout it was made on ([`Layout`]). A thread number means something else on every
//! machine (docs/03, "never thread numbers" for Topos), so a pick is bound to its layout:
//! [`resolve`] applies it only when the live layout is the one it was made on and never maps it
//! onto another layout. It is pure: `rerun-launch` runs it at every start (CPU Set IDs are
//! runtime values), `rerun-core` for the preview.
//!
//! # Layout fingerprint, procedure v1
//!
//! FNV-1a 64 over this byte stream (all integers little-endian):
//!
//! ```text
//! b"rerun-layout\0"                     tag
//! 1u8                                   procedure version
//! count u32                             number of logical processors
//! per logical processor, in (group, index) order:
//!   group u16, index u8, core u32, llc u32, efficiency_class u8
//! per last-level cache, in llc order:
//!   level u8, size u64
//! ```
//!
//! CPU Set IDs never enter it (they are runtime values). The topology is validated first, so the
//! stream is unambiguous (the LLC part is `llcs.len()` entries, one per dense `llc` number).
//! **Procedure v1 is part of profile format 3**: a profile stores the fingerprint as 16 hex
//! digits, and the shim compares it with the one it computes at every start. Changing the
//! procedure (another field, another order, another hash) means a new profile format; the
//! goldens in `crates/rerun-core/tests/cpu_layout.rs` pin it.
//!
//! The fingerprint is a change detector, not a security boundary: the profile is user-writable
//! (ADR 0022 D2), and whoever can write it can write any pick for any layout.

use std::fmt;

use super::rule::{Bitness, Mode, Selection, X86_INDEX_LIMIT};
use super::{CpuTopology, TopologyError};

/// The tag that starts the byte stream of procedure v1.
const TAG: &[u8] = b"rerun-layout\0";

/// The version byte of the procedure after [`TAG`].
const VERSION: u8 = 1;

/// FNV-1a 64 offset basis.
const FNV_OFFSET: u64 = 0xcbf2_9ce4_8422_2325;

/// FNV-1a 64 prime.
const FNV_PRIME: u64 = 0x0000_0100_0000_01b3;

/// Fingerprint of a processor layout: FNV-1a 64 over the topology without CPU Set IDs
/// (procedure v1, module documentation).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Layout(pub u64);

impl Layout {
    /// Exactly 16 lower-case hex digits (leading zeros kept).
    pub fn to_hex(self) -> String {
        format!("{:016x}", self.0)
    }

    /// Parses exactly 16 lower-case hex digits.
    pub fn from_hex(s: &str) -> Option<Self> {
        let b = s.as_bytes();
        if b.len() != 16 || !b.iter().all(|c| matches!(c, b'0'..=b'9' | b'a'..=b'f')) {
            return None;
        }
        u64::from_str_radix(s, 16).ok().map(Self)
    }
}

impl fmt::Display for Layout {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:016x}", self.0)
    }
}

/// The byte stream of procedure v1 for a topology that passed [`CpuTopology::validate`].
fn stream(t: &CpuTopology) -> Vec<u8> {
    let mut out = Vec::with_capacity(TAG.len() + 5 + t.cpus.len() * 12 + t.llcs.len() * 9);
    out.extend_from_slice(TAG);
    out.push(VERSION);
    // `validate` bounds the count by MAX_LOGICAL_CPUS (4096).
    let count = u32::try_from(t.cpus.len()).unwrap_or(u32::MAX);
    out.extend_from_slice(&count.to_le_bytes());
    for c in &t.cpus {
        out.extend_from_slice(&c.group.to_le_bytes());
        out.push(c.index);
        out.extend_from_slice(&c.core.to_le_bytes());
        out.extend_from_slice(&c.llc.to_le_bytes());
        out.push(c.efficiency_class);
    }
    for l in &t.llcs {
        out.push(l.level);
        out.extend_from_slice(&l.size.to_le_bytes());
    }
    out
}

/// FNV-1a 64 of `bytes`.
fn fnv1a(bytes: &[u8]) -> u64 {
    bytes.iter().fold(FNV_OFFSET, |h, b| {
        (h ^ u64::from(*b)).wrapping_mul(FNV_PRIME)
    })
}

/// The fingerprint of `t` (procedure v1). Validates first: an invalid topology has none.
pub fn layout(t: &CpuTopology) -> Result<Layout, TopologyError> {
    t.validate()?;
    Ok(Layout(fnv1a(&stream(t))))
}

/// Logical processors chosen by hand: one group, a mask within it, how, and on which layout.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct CpuPick {
    /// The processor group.
    pub group: u16,
    /// Affinity mask within the group (bit = `index`), never 0.
    pub mask: u64,
    /// Hard (job affinity) or soft (default CPU Sets).
    pub mode: Mode,
    /// The layout the pick was made on.
    pub layout: Layout,
}

/// Why [`resolve`] has no selection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PickError {
    /// The topology violates an invariant (never resolve on an unchecked topology).
    Invalid(TopologyError),
    /// The live layout differs from the pick's: never guess (ADR 0033, D1 a).
    LayoutChanged,
    /// The mask is 0, or a bit of it is not a processor of the group (or the group does not
    /// exist). The planner never writes such a pick and the codec refuses a mask of 0, but the
    /// codec cannot know the topology: a hand-edited profile with the right layout can name an
    /// index the group lacks.
    Missing,
    /// A 32-bit game and a bit at index 32 or above (the codec refuses it already; defensive).
    Bitness,
}

impl fmt::Display for PickError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Invalid(e) => write!(f, "cannot resolve the processor pick: {e}"),
            Self::LayoutChanged => f.write_str(
                "the processor pick does not match the processor layout of this machine",
            ),
            Self::Missing => {
                f.write_str("the processor pick names a processor this machine does not have")
            }
            Self::Bitness => f.write_str(
                "the processor pick names a processor a 32-bit game cannot use (index 32 or above)",
            ),
        }
    }
}

impl std::error::Error for PickError {}

/// The selection of `pick` on `t` for a game of `bitness`: the same [`Selection`] as
/// [`super::rule::select`] (group, mask, CPU Set IDs in index order, threads, of), so the
/// shim's limit and check code stay as they are.
///
/// Validates the topology, then compares its layout with the pick's (D1 a). LP E-cores are
/// selectable (ADR 0033, D2 b): a pick is the user's own choice.
pub fn resolve(t: &CpuTopology, pick: &CpuPick, bitness: Bitness) -> Result<Selection, PickError> {
    let now = layout(t).map_err(PickError::Invalid)?;
    if now != pick.layout {
        return Err(PickError::LayoutChanged);
    }
    if bitness == Bitness::X86 && pick.mask >> X86_INDEX_LIMIT != 0 {
        return Err(PickError::Bitness);
    }
    let chosen: Vec<_> = t
        .cpus
        .iter()
        .filter(|c| c.group == pick.group && pick.mask & (1u64 << c.index) != 0)
        .collect();
    if pick.mask == 0 || u32::try_from(chosen.len()).ok() != Some(pick.mask.count_ones()) {
        return Err(PickError::Missing);
    }
    Ok(Selection {
        group: pick.group,
        mask: pick.mask,
        cpu_set_ids: chosen.iter().map(|c| c.cpu_set_id).collect(),
        threads: u16::try_from(chosen.len()).unwrap_or(u16::MAX),
        of: u16::try_from(t.logical_count()).unwrap_or(u16::MAX),
    })
}

#[cfg(test)]
mod tests;
