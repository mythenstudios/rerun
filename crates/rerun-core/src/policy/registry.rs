//! `policy::registry`: which registry values Rerun may write (ADR 0018, amendment P2-9).
//!
//! `sys` executes, this module decides (ADR 0004). A write names a [`RegSlot`]; [`RegPolicy::check`]
//! turns it into an [`AllowedValue`] (the exact key, the anchor below which keys may be
//! created, the value name), [`RegPolicy::check_new`] decides whether a new value may be
//! written there, and [`RegWriter`] is the only way to reach [`RegistryWrite`]
//! (`System::registry_write` is a `clippy.toml` ban everywhere else).
//!
//! - `HKCU` only, native view; `HKLM` is `NeedsHelper` (the GUI never writes it, core rule 6).
//!   The one `HKLM` read is the "all users" compatibility-layer value of an executable, both
//!   views, read only ([`RegReader::machine_layers`], P3-6).
//! - `CompatLayers`: `HKCU\Software\Microsoft\Windows NT\CurrentVersion\AppCompatFlags\Layers`,
//!   the value name the canonical path of an executable in a plan root, built from the root's
//!   path (parsed again) and a [`RelPath`] (M2). No value is set there: [`RegWriter::add_tokens`]
//!   appends allowlisted tokens ([`layers`], P2-11) to the old value, [`RegWriter::remove_tokens`]
//!   removes them again; [`RegPolicy::check_new`] refuses every `CompatLayers` value, so `exec`
//!   cannot write a free string there. The keys `AppCompatFlags` and `Layers` are shared Windows
//!   keys ([`AllowedValue::shared_keys`], user decisions E6 and E7).
//! - `GameValue`: `HKCU\Software\<Vendor>\<Product>` plus at most 4 segments, printable ASCII,
//!   `<Vendor>` not on the deny list (folded); value names printable ASCII without `\ / : %`;
//!   new values `REG_DWORD`, `REG_QWORD` or a `REG_SZ` of printable ASCII (review M1: no best-fit
//!   or bidi characters) without `\ / : %` (G1: no paths, no variables), at most 1,024 units.
//!   The location part (deny list, segment and name rules) is a `LocationRules`: the set in
//!   force now for planning and apply, the set frozen with wire format 1 for reading a slot
//!   from the wire, so a recorded head stays revertable when a later version tightens the
//!   current set (ADR 0018 amendment S1).
//! - `GpuPreference` (P4-11): `HKCU\Software\Microsoft\DirectX\UserGpuPreferences`, the value
//!   name the canonical path of an executable in a plan root, built like a `CompatLayers` name.
//!   No value is set there either: [`RegWriter::set_pref`] changes only the `GpuPreference`
//!   pair of the old value ([`gpu_pref`]), [`RegWriter::unset_pref`] takes it back;
//!   [`RegPolicy::check_new`] refuses every `GpuPreference` value. The keys `DirectX` and
//!   `UserGpuPreferences` are shared Windows keys ([`AllowedValue::shared_keys`]).
//!
//! The rules guard what a Topo may ask for (phase 4); they are never loosened for a caller.
//! Old values are restored exactly whatever they are ([`RegWriter::restore`] does not apply
//! [`RegPolicy::check_new`]).

pub mod gpu_pref;
pub mod layers;

use std::fmt;

pub use gpu_pref::{GpuPref, Unset};
pub use layers::{Group, TokenName, Unmerged};

use crate::fold::fold;
use crate::path::{RelPath, RootPath};
use crate::plan::RootIx;
use crate::sys::registry::{
    Hive, KeyState, MAX_VALUE_NAME_UTF16, RegKey, RegValue, RegView, RegistryWrite,
};
use crate::sys::{SysError, SysErrorKind, SysResult, System};

/// The fixed key of `AppCompatFlags\Layers` below `HKCU` (and, read only, below `HKLM`:
/// [`RegReader::machine_layers`], P3-6).
const LAYERS: &str = r"Software\Microsoft\Windows NT\CurrentVersion\AppCompatFlags\Layers";
/// Segments of [`LAYERS`] that must exist (`…\CurrentVersion`): `AppCompatFlags` and `Layers`
/// may be created.
const LAYERS_ANCHOR: usize = 4;
/// The key of `UserGpuPreferences` below `HKCU` (P4-11).
pub const GPU_PREFERENCES: &str = r"Software\Microsoft\DirectX\UserGpuPreferences";
/// Segments of [`GPU_PREFERENCES`] that must exist (`Software\Microsoft`): `DirectX` and
/// `UserGpuPreferences` may be created.
const GPU_PREFERENCES_ANCHOR: usize = 2;
/// Segments of a game key that must exist (`Software`).
const GAME_ANCHOR: usize = 1;

/// `<Vendor>` names a game key may not use (compared folded, ADR 0018 and G1).
pub const VENDOR_DENY: [&str; 11] = [
    "Microsoft",
    "Classes",
    "Policies",
    "Wow6432Node",
    "Clients",
    "RegisteredApplications",
    "AppDataLow",
    "Valve",
    "Rerun",
    "Mythen Studios",
    "Khronos",
];

/// Longest key segment of a game key.
pub const MAX_SEGMENT: usize = 64;
/// Longest value name of a game value.
pub const MAX_NAME: usize = 128;
/// Most segments of a game key below `<Product>`.
pub const MAX_REST: usize = 4;
/// Longest `REG_SZ` of a game value in UTF-16 units.
pub const MAX_SZ_UTF16: usize = 1_024;
/// Characters the string data of a new game value may not hold (G1: no path, no variable; a
/// rule for new values).
pub const NOT_IN_TEXT: [char; 4] = ['\\', '/', ':', '%'];
/// Characters a game value name may not hold (G1; a location rule, kept apart from
/// [`NOT_IN_TEXT`] so tightening one never tightens the other).
pub const NOT_IN_NAME: [char; 4] = ['\\', '/', ':', '%'];

/// The location rules of a `GameValue` slot: which keys and value names it may name (ADR 0018
/// amendment S1, which closes the location half of open point S1).
///
/// Two sets. [`LocationRules::CURRENT`] (the constants above) holds for planning, a Topo,
/// `Plan::encode` and the apply's decode ([`AsciiSeg::parse`], [`AsciiName::parse`],
/// [`GameKey::new`], and `plan::check` with the current rules). [`LocationRules::FORMAT_1`] is
/// frozen with wire format 1: a slot is read from the wire by it (a plan, a journal head), so
/// a recorded head (revert, `verify`, stacking) meets the rules of its format, never the ones
/// in force now, and a later tightening of [`LocationRules::CURRENT`] never makes an applied
/// transaction unrevertable (core rule 2). The current set is never looser than the frozen one
/// (`plan::check` holds both on encode and on the apply's decode; a test pins it), so a
/// recorded head of format 1 names only a place Rerun of format 1 could have written; a looser
/// rule needs a new wire format.
///
/// Fixed by the format besides these fields (a change is a format change, not a tightening):
/// printable ASCII without `\` and without a space at either end, the deny list compared
/// folded, the fixed keys and anchors of the slots. A tightening these fields cannot express
/// gets a field of its own, whose value in [`LocationRules::FORMAT_1`] allows what format 1
/// allowed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct LocationRules {
    /// `<Vendor>` names a game key may not use (compared folded).
    pub(crate) vendor_deny: &'static [&'static str],
    /// Longest key segment.
    pub(crate) max_segment: usize,
    /// Most segments of a game key below `<Product>`.
    pub(crate) max_rest: usize,
    /// Longest value name.
    pub(crate) max_name: usize,
    /// Characters a value name may not hold (G1).
    pub(crate) not_in_name: &'static [char],
}

/// The vendor deny list of wire format 1, frozen (never edited: [`VENDOR_DENY`] is the one a
/// tightening changes).
const FORMAT_1_VENDOR_DENY: [&str; 11] = [
    "Microsoft",
    "Classes",
    "Policies",
    "Wow6432Node",
    "Clients",
    "RegisteredApplications",
    "AppDataLow",
    "Valve",
    "Rerun",
    "Mythen Studios",
    "Khronos",
];

impl LocationRules {
    /// The rules in force now (planning, a Topo, encode, the apply's decode).
    pub(crate) const CURRENT: Self = Self {
        vendor_deny: &VENDOR_DENY,
        max_segment: MAX_SEGMENT,
        max_rest: MAX_REST,
        max_name: MAX_NAME,
        not_in_name: &NOT_IN_NAME,
    };

    /// The rules of wire format 1, frozen: never edited. A slot on the wire is read by them.
    pub(crate) const FORMAT_1: Self = Self {
        vendor_deny: &FORMAT_1_VENDOR_DENY,
        max_segment: 64,
        max_rest: 4,
        max_name: 128,
        not_in_name: &['\\', '/', ':', '%'],
    };

    /// Everything `self` allows, `frozen` allows too: `self` denies every vendor `frozen`
    /// denies (folded), its limits are no higher, and it forbids every character `frozen`
    /// forbids in a value name. Checked by test S1-N; enforced at run time by `plan::check`,
    /// which holds the frozen set on encode and apply.
    #[cfg(test)]
    pub(crate) fn no_looser_than(&self, frozen: &Self) -> bool {
        frozen
            .vendor_deny
            .iter()
            .all(|d| self.vendor_deny.iter().any(|c| fold(c) == fold(d)))
            && self.max_segment <= frozen.max_segment
            && self.max_rest <= frozen.max_rest
            && self.max_name <= frozen.max_name
            && frozen
                .not_in_name
                .iter()
                .all(|c| self.not_in_name.contains(c))
    }
}

/// [`LocationRules::CURRENT`], or the tightened set of R-L9 (tests).
pub(crate) fn current_location() -> LocationRules {
    #[cfg(test)]
    if let Some(r) = KNOB_LOCATION.with(std::cell::Cell::get) {
        return r;
    }
    LocationRules::CURRENT
}

/// Why `policy::registry` refuses.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum RegPolicyError {
    /// A key outside `HKCU`: only the elevated helper (phase 3) writes there.
    #[error("{0}: needs the elevated helper (phase 3)")]
    NeedsHelper(String),
    /// Allowed in principle, not yet (`compat_layer` lands in P2-11).
    #[error("{0}: not supported yet")]
    Unsupported(String),
    /// The slot or the value breaks a rule.
    #[error("{what}: {why}")]
    Denied {
        /// What was checked.
        what: String,
        /// The rule.
        why: &'static str,
    },
    /// The slot names a root the plan does not have.
    #[error("root {0} is not in the plan")]
    UnknownRoot(u16),
}

#[cfg(test)]
thread_local! {
    /// Control K-R6: the vendor deny list is compared without folding.
    pub(crate) static KNOB_UNFOLDED_DENY: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    /// Control K-R6: the G1 content rule is off.
    pub(crate) static KNOB_NO_CONTENT_RULE: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    /// R-L8: a tightened rule for new values (a shorter `REG_SZ` limit than [`MAX_SZ_UTF16`]).
    pub(crate) static KNOB_MAX_SZ: std::cell::Cell<Option<usize>> = const { std::cell::Cell::new(None) };
    /// R-L9: a tightened current location rule set (a longer deny list, fewer segments).
    pub(crate) static KNOB_LOCATION: std::cell::Cell<Option<LocationRules>> = const { std::cell::Cell::new(None) };
}

/// [`MAX_SZ_UTF16`], or the tightened limit of R-L8 (tests).
fn max_sz() -> usize {
    #[cfg(test)]
    if let Some(n) = KNOB_MAX_SZ.with(std::cell::Cell::get) {
        return n;
    }
    MAX_SZ_UTF16
}

fn unfolded_deny() -> bool {
    #[cfg(test)]
    return KNOB_UNFOLDED_DENY.with(std::cell::Cell::get);
    #[cfg(not(test))]
    false
}

/// The first character of `s` that is one of `chars` (G1: [`NOT_IN_TEXT`] for new string
/// data, the rule set's `not_in_name` for a value name).
fn path_char(s: &str, chars: &[char]) -> Option<char> {
    #[cfg(test)]
    if KNOB_NO_CONTENT_RULE.with(std::cell::Cell::get) {
        return None;
    }
    s.chars().find(|c| chars.contains(c))
}

fn denied(what: impl fmt::Display, why: &'static str) -> RegPolicyError {
    RegPolicyError::Denied {
        what: what.to_string(),
        why,
    }
}

/// Printable ASCII (`0x20` to `0x7E`) without `\` and without a space at either end.
fn ascii_rule(s: &str) -> Option<&'static str> {
    if !s.bytes().all(|b| (0x20..=0x7E).contains(&b)) {
        Some("only printable ASCII")
    } else if s.contains('\\') {
        Some("no backslash")
    } else if s.starts_with(' ') || s.ends_with(' ') {
        Some("no space at either end")
    } else {
        None
    }
}

/// One segment of a game key: printable ASCII, 1 to [`MAX_SEGMENT`] characters.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AsciiSeg(String);

impl AsciiSeg {
    /// Checks a segment with the current rules.
    pub fn parse(s: &str) -> Result<Self, RegPolicyError> {
        Self::parse_with(s, &current_location())
    }

    /// Checks a segment with `r`.
    pub(crate) fn parse_with(s: &str, r: &LocationRules) -> Result<Self, RegPolicyError> {
        if s.is_empty() || s.len() > r.max_segment {
            return Err(denied(
                format!("{s:?} (1 to {} characters)", r.max_segment),
                "a key segment is empty or too long",
            ));
        }
        match ascii_rule(s) {
            Some(why) => Err(denied(format!("{s:?}"), why)),
            None => Ok(Self(s.to_owned())),
        }
    }

    /// The segment.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// A game value name: printable ASCII without `\ / : %`, 0 to [`MAX_NAME`] characters (`""`
/// is the default value).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AsciiName(String);

impl AsciiName {
    /// Checks a value name with the current rules.
    pub fn parse(s: &str) -> Result<Self, RegPolicyError> {
        Self::parse_with(s, &current_location())
    }

    /// Checks a value name with `r`.
    pub(crate) fn parse_with(s: &str, r: &LocationRules) -> Result<Self, RegPolicyError> {
        if s.len() > r.max_name {
            return Err(denied(
                format!("{s:?} (at most {} characters)", r.max_name),
                "a value name is too long",
            ));
        }
        if let Some(why) = ascii_rule(s) {
            return Err(denied(format!("{s:?}"), why));
        }
        if let Some(c) = path_char(s, r.not_in_name) {
            return Err(denied(
                format!("{s:?} ({c:?})"),
                "a character a value name may not hold (no path or variable characters)",
            ));
        }
        Ok(Self(s.to_owned()))
    }

    /// The name.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// A game key `HKCU\Software\<Vendor>\<Product>[\…]`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GameKey {
    vendor: AsciiSeg,
    product: AsciiSeg,
    rest: Vec<AsciiSeg>,
}

impl GameKey {
    /// Checks a game key with the current rules: `<Vendor>` not on [`VENDOR_DENY`] (folded),
    /// at most [`MAX_REST`] segments below `<Product>`.
    pub fn new(
        vendor: AsciiSeg,
        product: AsciiSeg,
        rest: Vec<AsciiSeg>,
    ) -> Result<Self, RegPolicyError> {
        Self::new_with(vendor, product, rest, &current_location())
    }

    /// Checks a game key with `r` (its segments checked by the caller).
    pub(crate) fn new_with(
        vendor: AsciiSeg,
        product: AsciiSeg,
        rest: Vec<AsciiSeg>,
        r: &LocationRules,
    ) -> Result<Self, RegPolicyError> {
        let hit = if unfolded_deny() {
            r.vendor_deny.contains(&vendor.as_str())
        } else {
            let v = fold(vendor.as_str());
            r.vendor_deny.iter().any(|d| fold(d) == v)
        };
        if hit {
            return Err(denied(vendor.as_str(), "this vendor key is not writable"));
        }
        if rest.len() > r.max_rest {
            return Err(denied(
                format!("{} (at most {} segments)", product.as_str(), r.max_rest),
                "too many segments below <Vendor>\\<Product>",
            ));
        }
        Ok(Self {
            vendor,
            product,
            rest,
        })
    }

    /// The path below `HKCU`.
    fn path(&self) -> String {
        let mut p = format!(
            r"Software\{}\{}",
            self.vendor.as_str(),
            self.product.as_str()
        );
        for s in &self.rest {
            p.push('\\');
            p.push_str(s.as_str());
        }
        p
    }
}

/// Where a value is written (ADR 0018).
///
/// On the wire (a plan's `head.json`, ADR 0020 amendment P2-10b) a slot is externally tagged
/// in `snake_case`: `{"game_value":{"vendor":…,"product":…,"rest":[…],"name":…}}`,
/// `{"compat_layers":{"root":0,"exe":"…"}}`, `{"gpu_preference":{…}}`. Deserialising goes
/// through the checks of [`AsciiSeg`], [`AsciiName`], [`GameKey`] and `RelPath::parse`
/// (amendment P2-9) with the location rules frozen with the wire format
/// (`LocationRules::FORMAT_1`, amendment S1): a manipulated journal cannot name a key the
/// rules of its format refuse, and a rule tightened since does not make a recorded slot
/// unreadable. The rules in force now are `RegSlot::meets` with `LocationRules::CURRENT`
/// (`plan::check`, current rules only).
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(try_from = "SlotWire", into = "SlotWire")]
pub enum RegSlot {
    /// `AppCompatFlags\Layers`, value name the canonical path of `exe` in plan root `root`.
    CompatLayers {
        /// The plan root.
        root: RootIx,
        /// The executable, relative to the root.
        exe: RelPath,
    },
    /// A value of a game key.
    GameValue {
        /// The key.
        key: GameKey,
        /// The value name.
        name: AsciiName,
    },
    /// `UserGpuPreferences` (P4-11), value name the canonical path of `exe` in plan root
    /// `root`.
    GpuPreference {
        /// The plan root.
        root: RootIx,
        /// The executable, relative to the root.
        exe: RelPath,
    },
}

/// [`RegSlot`] on the wire: plain fields, checked by [`TryFrom`].
#[derive(serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
enum SlotWire {
    CompatLayers {
        root: RootIx,
        exe: RelPath,
    },
    GameValue {
        vendor: String,
        product: String,
        rest: Vec<String>,
        name: String,
    },
    GpuPreference {
        root: RootIx,
        exe: RelPath,
    },
}

impl TryFrom<SlotWire> for RegSlot {
    type Error = RegPolicyError;

    fn try_from(w: SlotWire) -> Result<Self, RegPolicyError> {
        Ok(match w {
            SlotWire::CompatLayers { root, exe } => Self::CompatLayers { root, exe },
            SlotWire::GpuPreference { root, exe } => Self::GpuPreference { root, exe },
            SlotWire::GameValue {
                vendor,
                product,
                rest,
                name,
            } => game_value(&vendor, &product, &rest, &name, &LocationRules::FORMAT_1)?,
        })
    }
}

/// A `GameValue` slot from its strings, checked with `r` (the rest's count first, so a long
/// list is refused before its segments are parsed).
fn game_value(
    vendor: &str,
    product: &str,
    rest: &[String],
    name: &str,
    r: &LocationRules,
) -> Result<RegSlot, RegPolicyError> {
    if rest.len() > r.max_rest {
        return Err(denied(
            format!("{product} (at most {} segments)", r.max_rest),
            "too many segments below <Vendor>\\<Product>",
        ));
    }
    let rest = rest
        .iter()
        .map(|s| AsciiSeg::parse_with(s, r))
        .collect::<Result<Vec<_>, _>>()?;
    Ok(RegSlot::GameValue {
        key: GameKey::new_with(
            AsciiSeg::parse_with(vendor, r)?,
            AsciiSeg::parse_with(product, r)?,
            rest,
            r,
        )?,
        name: AsciiName::parse_with(name, r)?,
    })
}

impl RegSlot {
    /// The slot meets the location rules `r` (amendment S1): a `GameValue` is checked again
    /// with them (`plan::check` holds [`LocationRules::FORMAT_1`] on encode and
    /// [`LocationRules::CURRENT`] with the current rules); the other slots name fixed keys,
    /// defined by the format.
    pub(crate) fn meets(&self, r: &LocationRules) -> Result<(), RegPolicyError> {
        match self {
            Self::CompatLayers { .. } | Self::GpuPreference { .. } => Ok(()),
            Self::GameValue { key, name } => {
                let rest: Vec<String> = key.rest.iter().map(|s| s.0.clone()).collect();
                game_value(&key.vendor.0, &key.product.0, &rest, &name.0, r).map(|_| ())
            }
        }
    }
}

impl From<RegSlot> for SlotWire {
    fn from(s: RegSlot) -> Self {
        match s {
            RegSlot::CompatLayers { root, exe } => Self::CompatLayers { root, exe },
            RegSlot::GpuPreference { root, exe } => Self::GpuPreference { root, exe },
            RegSlot::GameValue { key, name } => Self::GameValue {
                vendor: key.vendor.0,
                product: key.product.0,
                rest: key.rest.into_iter().map(|s| s.0).collect(),
                name: name.0,
            },
        }
    }
}

/// A key `policy::registry` allows, with its anchor: the first `anchor` segments must exist,
/// the ones below may be created.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AllowedKey {
    key: RegKey,
    anchor: usize,
}

impl AllowedKey {
    /// `HKCU` only (`NeedsHelper` otherwise), native view.
    fn new(hive: Hive, path: &str, anchor: usize) -> Result<Self, RegPolicyError> {
        let key = RegKey::new(hive, RegView::Native, path);
        if hive != Hive::CurrentUser {
            return Err(RegPolicyError::NeedsHelper(key.to_string()));
        }
        Ok(Self { key, anchor })
    }

    /// The key.
    pub fn key(&self) -> &RegKey {
        &self.key
    }

    /// The key cut to its first `segs` segments below the hive root, if that lies below the
    /// anchor and at most at the key itself (a `CreateKey` op names its key this way, so no
    /// key outside the slot can be expressed).
    pub(crate) fn cut(&self, segs: u8) -> Option<RegKey> {
        let all: Vec<&str> = self.key.path.split('\\').collect();
        let n = usize::from(segs);
        (n > self.anchor && n <= all.len())
            .then(|| RegKey::new(self.key.hive, self.key.view, all[..n].join("\\")))
    }

    /// The keys from just below the anchor down to the key itself, top-down.
    fn below_anchor(&self) -> Vec<RegKey> {
        let segs: Vec<&str> = self.key.path.split('\\').collect();
        (self.anchor + 1..=segs.len())
            .map(|n| RegKey::new(self.key.hive, self.key.view, segs[..n].join("\\")))
            .collect()
    }
}

/// A value `policy::registry` allows: its key, its name and the slot it came from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AllowedValue {
    key: AllowedKey,
    name: String,
    slot: RegSlot,
}

impl AllowedValue {
    /// The key.
    pub fn key(&self) -> &AllowedKey {
        &self.key
    }

    /// The value name.
    pub fn name(&self) -> &str {
        &self.name
    }

    /// The slot.
    pub fn slot(&self) -> &RegSlot {
        &self.slot
    }

    /// The keys below the anchor are shared Windows keys (`AppCompatFlags`, `Layers`; user
    /// decisions E6 and E7; `DirectX`, `UserGpuPreferences`, P4-11): created by Rerun, they hold
    /// the values of other programs too, so they are only one object each for stacking, and a
    /// revert leaves one that is not empty.
    pub fn shared_keys(&self) -> bool {
        matches!(
            self.slot,
            RegSlot::CompatLayers { .. } | RegSlot::GpuPreference { .. }
        )
    }
}

/// The canonical path of `exe` in `root` as Windows writes it (`D:\Games\X\game.exe`): the
/// root's path parsed again (it may come from the journal) plus the relative path, at most
/// [`MAX_VALUE_NAME_UTF16`] units.
fn exe_name(root: &RootPath, exe: &RelPath) -> Result<String, RegPolicyError> {
    let root = RootPath::new(root.path()).map_err(|e| denied(e.path, "not a plain root path"))?;
    let name = format!("{}\\{}", root, exe.as_str());
    exe_name_fits(&name)?;
    Ok(name)
}

fn exe_name_fits(name: &str) -> Result<(), RegPolicyError> {
    if name.encode_utf16().count() > MAX_VALUE_NAME_UTF16 {
        return Err(denied(
            "executable path",
            "longer than a registry value name may be",
        ));
    }
    Ok(())
}

/// The rules of `policy::registry` (no state in phase 2).
#[derive(Debug, Clone, Copy, Default)]
pub struct RegPolicy;

impl RegPolicy {
    /// The value `slot` names, if allowed. `roots` are the paths of the plan's roots, by
    /// [`RootIx`].
    pub fn check(
        &self,
        slot: &RegSlot,
        roots: &[RootPath],
    ) -> Result<AllowedValue, RegPolicyError> {
        let root_of = |ix: RootIx| {
            roots
                .get(usize::from(ix.0))
                .ok_or(RegPolicyError::UnknownRoot(ix.0))
        };
        match slot {
            RegSlot::CompatLayers { root, exe } => {
                let name = exe_name(root_of(*root)?, exe)?;
                Ok(AllowedValue {
                    key: AllowedKey::new(Hive::CurrentUser, LAYERS, LAYERS_ANCHOR)?,
                    name,
                    slot: slot.clone(),
                })
            }
            RegSlot::GameValue { key, name } => Ok(AllowedValue {
                key: AllowedKey::new(Hive::CurrentUser, &key.path(), GAME_ANCHOR)?,
                name: name.as_str().to_owned(),
                slot: slot.clone(),
            }),
            RegSlot::GpuPreference { root, exe } => {
                let name = exe_name(root_of(*root)?, exe)?;
                Ok(AllowedValue {
                    key: AllowedKey::new(
                        Hive::CurrentUser,
                        GPU_PREFERENCES,
                        GPU_PREFERENCES_ANCHOR,
                    )?,
                    name,
                    slot: slot.clone(),
                })
            }
        }
    }

    /// May `new` be written to `v`? Old values are never checked (a restore writes back
    /// exactly what was there).
    pub fn check_new(&self, v: &AllowedValue, new: &RegValue) -> Result<(), RegPolicyError> {
        let what = || format!("{} @ {:?}", v.key.key, v.name);
        match &v.slot {
            RegSlot::CompatLayers { .. } => Err(RegPolicyError::Unsupported(format!(
                "{}: compatibility layers land with compat_layer (P2-11)",
                what()
            ))),
            RegSlot::GpuPreference { .. } => Err(denied(
                what(),
                "a graphics preference is never set as a whole, only its own pair (gpu_pref)",
            )),
            RegSlot::GameValue { .. } => match new {
                RegValue::Dword(_) | RegValue::Qword(_) => Ok(()),
                RegValue::String(s) => {
                    if s.encode_utf16().count() > max_sz() {
                        Err(denied(what(), "a REG_SZ has at most 1,024 UTF-16 units"))
                    } else if !s.bytes().all(|b| (0x20..=0x7E).contains(&b)) {
                        // M1 (review): best-fit characters (U+FF1A, U+FF3C, U+2215, ...) turn
                        // into `: \ /` for an ANSI reader, bidi and format characters pass
                        // `is_control`: printable ASCII only, like the value names.
                        Err(denied(what(), "a REG_SZ holds printable ASCII only"))
                    } else if path_char(s, &NOT_IN_TEXT).is_some() {
                        Err(denied(
                            what(),
                            "no path or variable characters (\\ / : %) in a REG_SZ",
                        ))
                    } else {
                        Ok(())
                    }
                }
                _ => Err(denied(
                    what(),
                    "only REG_DWORD, REG_QWORD and REG_SZ are written",
                )),
            },
        }
    }

    /// May `add` be appended to a `CompatLayers` value holding `old` (`None`: missing)? `add`
    /// has 1 to 8 tokens, unique and in byte order, each on the add allowlist and none an
    /// elevation token or `REGISTERAPPRESTART` ([`layers::allowed`]), none already in `old`
    /// (folded); `old` in the strict grammar, without a prefix character joined to a word
    /// (`~X`, `$X`) or a lone `~`/`$` after another word (P2-11b); no added token of a group
    /// that another added token or a word of `old` holds (folded). Only the added tokens are
    /// checked against the groups: `old` itself may hold two words of one group (the tab
    /// writes System (Enhanced) as `GDIDPISCALING DPIUNAWARE`). The merged value at most
    /// [`layers::MAX_LAYERS_BYTES`] (module [`layers`]). Current rules only: a recorded head
    /// is never checked against it (ADR 0018 amendment P2-11, E4).
    pub fn check_tokens(
        &self,
        v: &AllowedValue,
        old: Option<&str>,
        add: &[TokenName],
    ) -> Result<(), RegPolicyError> {
        if !matches!(v.slot, RegSlot::CompatLayers { .. }) {
            return Err(denied(
                format!("{} @ {:?}", v.key.key, v.name),
                "only a compatibility-layer value takes tokens",
            ));
        }
        layers::check(old, add)
    }

    /// May `pref` be set on a `GpuPreference` value holding `old` (`None`: missing)? `old` in
    /// the strict grammar of [`gpu_pref`], its `GpuPreference` not `1` (the user's "Power
    /// saving", user decision E-G3 a) and not `pref` already; the new value at most
    /// [`gpu_pref::MAX_PREF_BYTES`]. Returns the new value ([`gpu_pref::set`]). Current rules
    /// only: a recorded head is never checked against it.
    pub fn check_pref(
        &self,
        v: &AllowedValue,
        old: Option<&str>,
        pref: GpuPref,
    ) -> Result<String, RegPolicyError> {
        if !matches!(v.slot, RegSlot::GpuPreference { .. }) {
            return Err(denied(
                format!("{} @ {:?}", v.key.key, v.name),
                "only a UserGpuPreferences value takes a graphics preference",
            ));
        }
        gpu_pref::check(old, pref)
    }

    /// The read side of the write side, for planners: state, value and missing keys without
    /// following links (ADR 0018 amendment P2-10b).
    pub fn reader<'s>(&self, sys: &'s dyn System) -> RegReader<'s> {
        #[expect(
            clippy::disallowed_methods,
            reason = "policy::registry is the one caller of System::registry_write (ADR 0018)"
        )]
        let w = sys.registry_write();
        RegReader { w }
    }

    /// The writer over the system's registry write side (through [`Self::reader`], the only
    /// caller of `System::registry_write`); `exec` writes the registry with it.
    pub(crate) fn writer<'s>(&self, sys: &'s dyn System) -> RegWriter<'s> {
        RegWriter {
            r: self.reader(sys),
            policy: *self,
        }
    }
}

/// What a planner reads of the registry (P2-10b): the methods of the write side that change
/// nothing, so a link or volatile key on the way is reported (`ReparsePoint`,
/// `Unsupported`), never followed. The one exception is [`Self::machine_layers`] (P3-6): it
/// reads the `HKLM` "all users" compatibility-layer value through the read side, which
/// follows links like every read of `Registry`; `HKLM` is only ever read, never written.
#[derive(Clone, Copy)]
pub struct RegReader<'s> {
    w: &'s dyn RegistryWrite,
}

impl fmt::Debug for RegReader<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RegReader").finish_non_exhaustive()
    }
}

impl RegReader<'_> {
    /// The state of the key.
    pub fn state(&self, k: &AllowedKey) -> SysResult<KeyState> {
        self.w.key_state(&k.key)
    }

    /// The current value (without following links). Key missing → `NotFound`.
    pub fn get(&self, v: &AllowedValue) -> SysResult<Option<RegValue>> {
        self.w.read(&v.key.key, &v.name)
    }

    /// The missing keys between the anchor and the key itself, top-down: each one a
    /// `CreateKey` op.
    pub fn missing_keys(&self, k: &AllowedKey) -> SysResult<Vec<RegKey>> {
        let mut out = Vec::new();
        for key in k.below_anchor() {
            if !out.is_empty() || self.w.key_state(&key)? == KeyState::Missing {
                out.push(key);
            }
        }
        Ok(out)
    }

    /// The "all users" value of the executable of a `CompatLayers` slot: the same value name
    /// below `HKLM\Software\…\AppCompatFlags\Layers` in `view` (P3-6, ADR 0018 amendment P3-6).
    /// Read only, through the read side ([`crate::sys::registry::Registry::get`]: `KEY_QUERY_VALUE`
    /// with the view's `KEY_WOW64_*` flag; the write side refuses `HKLM`). The key is a plain
    /// [`RegKey`], never an [`AllowedKey`], so no write can name it. Unlike the other methods
    /// it follows a link key on the way (an `HKLM` link needs an administrator). A missing key
    /// or value is `None`; another slot is `Unsupported` (a caller's bug, never "absent").
    pub fn machine_layers(&self, v: &AllowedValue, view: RegView) -> SysResult<Option<RegValue>> {
        if !matches!(v.slot, RegSlot::CompatLayers { .. }) {
            return Err(SysError::new(
                SysErrorKind::Unsupported,
                format!(
                    "{} @ {:?}: not a compatibility-layer value",
                    v.key.key, v.name
                ),
            ));
        }
        let key = RegKey::new(Hive::LocalMachine, view, LAYERS);
        match self.w.get(&key, &v.name) {
            Err(e) if e.kind == SysErrorKind::NotFound => Ok(None),
            r => r,
        }
    }
}

/// A refused or failed write.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum RegWriteError {
    /// The policy refused the new value.
    #[error(transparent)]
    Policy(#[from] RegPolicyError),
    /// The system call failed.
    #[error(transparent)]
    Sys(#[from] SysError),
}

/// The write side, reachable only through `policy::registry`: every method takes an
/// [`AllowedKey`] or [`AllowedValue`].
pub struct RegWriter<'s> {
    r: RegReader<'s>,
    policy: RegPolicy,
}

impl fmt::Debug for RegWriter<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RegWriter").finish_non_exhaustive()
    }
}

/// `k` is `of` itself or one of its keys below the anchor, else `InvalidPath`.
fn inside(k: &RegKey, of: &AllowedKey) -> SysResult<()> {
    if of.below_anchor().contains(k) {
        Ok(())
    } else {
        Err(SysError::new(
            SysErrorKind::InvalidPath,
            format!("{k}: not below the anchor of {}", of.key),
        ))
    }
}

#[expect(
    clippy::disallowed_methods,
    reason = "RegWriter is the one caller of the registry write methods (ADR 0018)"
)]
impl RegWriter<'_> {
    /// The state of the key.
    pub fn state(&self, k: &AllowedKey) -> SysResult<KeyState> {
        self.r.state(k)
    }

    /// The current value (without following links).
    pub fn get(&self, v: &AllowedValue) -> SysResult<Option<RegValue>> {
        self.r.get(v)
    }

    /// The missing keys between the anchor and the key itself, top-down: each one a
    /// `CreateKey` op.
    pub fn missing_keys(&self, k: &AllowedKey) -> SysResult<Vec<RegKey>> {
        self.r.missing_keys(k)
    }

    /// Creates `k`, which must be `of` or one of its keys below the anchor.
    pub fn create_key(&self, k: &RegKey, of: &AllowedKey) -> SysResult<bool> {
        inside(k, of)?;
        self.r.w.create_key(k)
    }

    /// Writes `new` if the current value is `expected` and the policy allows `new` (checked
    /// again here, whatever the caller checked before).
    pub fn set(
        &self,
        v: &AllowedValue,
        expected: Option<&RegValue>,
        new: &RegValue,
    ) -> Result<(), RegWriteError> {
        self.policy.check_new(v, new)?;
        Ok(self.r.w.set(&v.key.key, &v.name, expected, new)?)
    }

    /// Appends `add` to the `CompatLayers` value if it is still `expected` (`None`: missing)
    /// and [`RegPolicy::check_tokens`] allows it: the new value is formed here
    /// ([`layers::merge`]), never by the caller.
    pub fn add_tokens(
        &self,
        v: &AllowedValue,
        expected: Option<&RegValue>,
        add: &[TokenName],
    ) -> Result<(), RegWriteError> {
        let old = match expected {
            None => None,
            Some(RegValue::String(s)) => Some(s.as_str()),
            Some(_) => {
                return Err(
                    denied("the Layers value", "not a REG_SZ; Rerun leaves it alone").into(),
                );
            }
        };
        self.policy.check_tokens(v, old, add)?;
        let new = RegValue::String(layers::merge(old, add));
        Ok(self.r.w.set(&v.key.key, &v.name, expected, &new)?)
    }

    /// Revert of a value someone changed since the apply (`Drifted`): removes the words `ours`
    /// from the `CompatLayers` value if it is still `expected` ([`layers::unmerge`]), deleting
    /// the value if only prefix words are left (review S2). Nothing else is ever written:
    /// `Foreign` or `Untouched` is refused. `true`: the value was deleted.
    pub fn remove_tokens(
        &self,
        v: &AllowedValue,
        expected: &RegValue,
        ours: &[TokenName],
    ) -> Result<bool, RegWriteError> {
        let refuse = |why| Err(denied(format!("{} @ {:?}", v.key.key, v.name), why).into());
        if !matches!(v.slot, RegSlot::CompatLayers { .. }) {
            return refuse("only a compatibility-layer value takes tokens");
        }
        let RegValue::String(cur) = expected else {
            return refuse("not a REG_SZ");
        };
        match layers::unmerge(cur, ours) {
            Unmerged::Foreign | Unmerged::Untouched => refuse("nothing of Rerun's to remove"),
            Unmerged::Rest(Some(rest)) => Ok(self
                .r
                .w
                .set(&v.key.key, &v.name, Some(expected), &RegValue::String(rest))
                .map(|()| false)?),
            Unmerged::Rest(None) => Ok(self
                .r
                .w
                .delete_value(&v.key.key, &v.name, expected)
                .map(|()| true)?),
        }
    }

    /// Sets Rerun's `GpuPreference` pair in the `UserGpuPreferences` value if it is still
    /// `expected` (`None`: missing) and [`RegPolicy::check_pref`] allows it: the new value is
    /// formed here ([`gpu_pref::set`]), never by the caller.
    pub fn set_pref(
        &self,
        v: &AllowedValue,
        expected: Option<&RegValue>,
        pref: GpuPref,
    ) -> Result<(), RegWriteError> {
        let old = match expected {
            None => None,
            Some(RegValue::String(s)) => Some(s.as_str()),
            Some(_) => {
                return Err(denied(
                    "the UserGpuPreferences value",
                    "not a REG_SZ; Rerun leaves it alone",
                )
                .into());
            }
        };
        let new = RegValue::String(self.policy.check_pref(v, old, pref)?);
        Ok(self.r.w.set(&v.key.key, &v.name, expected, &new)?)
    }

    /// Revert of a value someone changed since the apply (`Drifted`): sets Rerun's pair `ours`
    /// back to what `old` held, or removes it ([`gpu_pref::unset`]), if the value is still
    /// `expected`; deletes the value when no pair is left. Nothing else is ever written:
    /// `Foreign` or `NotOurs` is refused. `true`: the value was deleted.
    pub fn unset_pref(
        &self,
        v: &AllowedValue,
        expected: &RegValue,
        ours: GpuPref,
        old: Option<&str>,
    ) -> Result<bool, RegWriteError> {
        let refuse = |why| Err(denied(format!("{} @ {:?}", v.key.key, v.name), why).into());
        if !matches!(v.slot, RegSlot::GpuPreference { .. }) {
            return refuse("only a UserGpuPreferences value takes a graphics preference");
        }
        let RegValue::String(cur) = expected else {
            return refuse("not a REG_SZ");
        };
        match gpu_pref::unset(cur, ours, old) {
            Unset::Foreign | Unset::NotOurs => refuse("nothing of Rerun's to take back"),
            Unset::Rest(Some(rest)) => Ok(self
                .r
                .w
                .set(&v.key.key, &v.name, Some(expected), &RegValue::String(rest))
                .map(|()| false)?),
            Unset::Rest(None) => Ok(self
                .r
                .w
                .delete_value(&v.key.key, &v.name, expected)
                .map(|()| true)?),
        }
    }

    /// Revert: puts `old` back exactly (also a raw or otherwise disallowed value), or deletes
    /// the value for `None`, if the current value is still `expected` (`Mismatch` otherwise).
    pub fn restore(
        &self,
        v: &AllowedValue,
        expected: &RegValue,
        old: Option<&RegValue>,
    ) -> SysResult<()> {
        match old {
            Some(old) => self.r.w.set(&v.key.key, &v.name, Some(expected), old),
            None => self.r.w.delete_value(&v.key.key, &v.name, expected),
        }
    }

    /// Deletes the empty key `k`, which must be `of` or one of its keys below the anchor.
    pub fn delete_empty_key(&self, k: &RegKey, of: &AllowedKey) -> SysResult<()> {
        inside(k, of)?;
        self.r.w.delete_empty_key(k)
    }

    /// Flushes `HKCU`.
    pub fn flush(&self) -> SysResult<()> {
        self.r.w.flush(Hive::CurrentUser)
    }

    /// The writes may run (not elevated, S2): `exec` asks before its first record.
    pub fn writable(&self) -> SysResult<()> {
        self.r.w.writable()
    }

    /// The state of `k`, which must be `of` or one of its keys below the anchor (a key a
    /// `CreateKey` op names), without following links.
    pub fn state_at(&self, k: &RegKey, of: &AllowedKey) -> SysResult<KeyState> {
        inside(k, of)?;
        self.r.w.key_state(k)
    }
}

#[cfg(test)]
mod tests;
