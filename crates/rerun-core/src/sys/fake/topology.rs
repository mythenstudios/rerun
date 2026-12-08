//! Fake topology from fixtures.
//!
//! Every topology the fake hands out has passed [`CpuTopology::validate`], like the output of
//! the real parser (ADR 0010). A fake without a configured topology fails `read` instead of
//! returning an empty one, which no real machine reports.
//!
//! The brand string is configured on its own (raw bytes, as `CPUID` returns them, unchecked
//! like the real ones): without one, `brand` reports none (a processor without the brand
//! leaves), so a fake never claims a processor name its topology fixture does not have.

use rerun_proto::cpu::CpuTopology;

use crate::sys::{SysError, SysErrorKind, SysResult, Topology};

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
}

impl Default for FakeTopology {
    fn default() -> Self {
        Self {
            topology: None,
            fail: None,
            brand: Ok(None),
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

    /// `self` with the brand of `other` (a new topology fixture keeps the configured brand).
    pub(super) fn with_brand_of(mut self, other: &Self) -> Self {
        self.brand = other.brand;
        self
    }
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
}
