//! The preview of a plan (core rule 5, ADR 0020 "Preview"): every op with its root, path,
//! content source, SHA-256, length and attributes, the old state of a replace, the hint for a
//! configuration file, and once per plan what a revert does not restore (ADR 0017, D3). Every
//! untrusted field is an [`escape::Shown`] (`escape::path` for paths and for the source,
//! which joins package ID, version and file), built from the decoded plan, i.e. from the stored bytes.
//!
//! Registry ops (P2-10b) show the key and the value name (`escape::path`, `(default)` for the
//! default value), the old value (decoded from the plan's inline bytes up to `OLD_INLINE`,
//! strings through `escape::text`; otherwise type, length and SHA-256; `missing`) with a type
//! change marked (audit nit N6: the one place where old registry data reaches output, ADR 0016),
//! and the new value; a plan with registry ops adds [`REGISTRY_NOTE`] once.
//!
//! An `add tokens` op (P2-11) shows the value name (the executable's path), the old value, the
//! tokens it adds and the new value; a plan with such an op adds [`LAYERS_NOTE`] once. The
//! "all users" (`HKLM`) value of the same executable the planner saw (P3-6) is named per view,
//! marked as not changed; a recorded head masks it like every registry value.
//!
//! A `set gpu preference` op (P4-11) shows the value name (the executable's path), the old
//! value and the new one; a plan with such an op adds [`GPU_PREF_NOTE`] once; a recorded head
//! masks old and new (the new value holds the old one's other pairs).
//!
//! An `edit ini` op (P2-12) shows the file with its old and new hash, length and R/H/S (kept),
//! and per key `[section] key`, the old value (`missing`, `new section`) and the new one, every
//! name and value through `escape::text`; a plan with such an op adds [`INI_NOTE`] once.
//!
//! A launch profile op (P3-3) names its root "Rerun's launch profiles", its source `inline
//! (launch profile)`, and the profile decoded from the plan's bytes ([`ProfileShown`], the paths
//! through `escape::path`); bytes that do not decode (only in a recorded head: the apply decode
//! refuses them) are a hint, never an error of the preview (senior-dev condition B1). A plan
//! with a profile adds [`PROFILE_NOTE`] once, or [`PROFILE_WATCH_NOTE`] for a `watch` profile
//! (P3-4); [`ProfileShown`] says whether `direct` starts a launcher or `watch` a stub.

use std::fmt;

use rerun_proto::cpu::rule::{Bitness, CpuLimit, CpuRule, Mode, Prefer, PreferL3};
use rerun_proto::profile::{self as proto, LaunchProfile, Method, Priority};

use super::{
    ByteEdit, ContentRef, FileState, LayerView, Op, Plan, PlanBytes, PlanError, PlanOrigin,
    RootKind, Target, ValueState, allowed, created_key,
};
use crate::escape::{self, Shown};
use crate::policy::ini::Old;
use crate::sys::fs::Attrs;
use crate::sys::registry::{RegValue, reg_type};
use crate::wire::hex32;

/// What a revert does not restore (ADR 0017, "What exact means", user decision D3).
pub const NOT_RESTORED: &str = "a revert restores existence, content, length, read-only, \
hidden and system; not timestamps, file IDs, permissions, alternate data streams, extended \
attributes, short names, compression or encryption, or the archive attribute";

/// What a plan with registry ops says once (ADR 0020 amendment P2-10b, review S4): the normal
/// case of a game that writes its own key, and what a revert does not restore there.
pub const REGISTRY_NOTE: &str = "registry: if the game fills a created key or changes a value \
later (also by writing it with another type), a revert leaves it as it is and the transaction \
is closed with forget; a revert restores keys and values exactly, not the last-write times of \
registry keys";

/// What a plan with compatibility-layer ops says once (P2-11, ADR 0020 amendment P2-11; review
/// N3): what a revert of a shared value does.
pub const LAYERS_NOTE: &str = "compatibility layers: a revert removes only the tokens Rerun \
added; what you or Windows change in the value afterwards stays, and a value nobody changed is \
restored exactly. A token already in the value is not added again, also one an earlier Rerun \
transaction added: reverting that transaction removes it. A token you add yourself after the \
apply that Rerun added too is removed by the revert. The keys AppCompatFlags and Layers are \
shared with Windows: a revert deletes one Rerun created only when it is empty, so reverting \
transactions in another order than newest first can leave them empty for good. A layer applies \
only when Windows starts the game by exactly the path shown as the value name (not by a path \
through a link or junction); a revert takes effect from the next start";

/// The action of a `GpuPref` op (P4-11).
pub const GPU_PREF_ACTION: &str = "set gpu preference";

/// What a plan with a graphics preference says once (P4-11, ADR 0020 amendment P4-11; rule 5;
/// senior-dev conditions S3 and N2).
pub const GPU_PREF_NOTE: &str = "graphics preference: only the GpuPreference pair of the \
value changes, to High performance; every other setting of the executable in Settings > System > \
Display > Graphics (such as Auto HDR) stays as it is. It takes effect at the next start of the \
game. A revert restores the old value exactly if nobody changed it; if Windows or you changed \
the value since, it sets back only Rerun's preference while it is still High performance, and a \
preference you chose since stays. If you choose High performance yourself after the apply, \
Rerun cannot tell it from its own: the revert sets the old preference back. A preference that \
is High performance already is left as it is, also one an earlier Rerun transaction set: \
reverting that transaction takes it back. The keys DirectX and UserGpuPreferences are shared \
with Windows: a revert deletes one Rerun created only when it is empty, so reverting \
transactions in another order than newest first can leave them empty for good. Whether OpenGL \
and Vulkan games follow the setting depends on the graphics driver";

/// What a plan with INI ops says once (P2-12, ADR 0020 amendment P2-12; user decisions E1 b, E2
/// a, E5 a).
pub const INI_NOTE: &str = "INI files: a file nobody changed is restored exactly by the revert. \
If the game rewrote it, the revert sets back only the keys that still hold Rerun's value; keys \
the game or you changed, and everything else in the file, stay. A key the game sets to the \
same value as Rerun is set back too. A file that is gone at the time of the revert stays gone. \
The main executable must be the program that writes the file when it exits (with a launcher, \
the game itself)";

/// What a plan with a user data root says once (P4-12, ADR 0020 amendment P4-12; rule 5).
pub const USER_DATA_NOTE: &str = "your Documents folder: the game's folder there lies outside \
the game folder. No Windows cloud-files sync (OneDrive, Dropbox, iCloud, ...) was found for it; \
other sync tools (Google Drive, Syncthing, Nextcloud, ...) cannot be detected. A revert needs \
Documents at the same place: if it moves (or a cloud backup of it is switched on) \
in between, the revert refuses until it is back, or the transaction is closed with forget (its \
backup stays in Rerun's journal). A cloud save of the game (Steam Cloud) may write the file again: \
then only the keys that still hold Rerun's value are set back. Controlled folder access may block \
the change: the apply then changes nothing";

/// What a plan with firewall rules says once (P4-2d, ADR 0023 §7, §9, §11; rule 5).
pub const FIREWALL_NOTE: &str = "firewall rules: Rerun's helper adds them with administrator \
rights after every other change of the plan, in one run with one Windows administrator prompt \
(UAC); a revert removes them first, again with one prompt, and only if a rule is still there. \
A rule blocks the program by its path in every network profile, until it is reverted; it names \
the program, not its content. Declining the prompt at an apply undoes the other changes of the \
plan; declining it at a revert leaves the whole transaction as it is. Forget leaves a rule in \
place: remove it in Windows Defender Firewall with Advanced Security (group Rerun)";

/// The action of a `Hold` op (P4-8).
pub const HOLD_ACTION: &str = "keep shared file";

/// What a plan with `Hold` ops says once (P4-8, ADR 0020 amendment P4-8; rule 5).
pub const HOLD_NOTE: &str = "shared files: a package file the game folder holds already with exactly this content (installed by an earlier Rerun transaction, such as a loader several fixes need, or by you) is kept as it is, not written again. This transaction relies on it: if the transaction that installed it is reverted first, it keeps the file for this one, and the last revert that relies on it removes it if it is unchanged; a file no transaction of Rerun installed is left";

/// The action of a `ReplaceFile` whose content is a [`ContentRef::Patch`] (P4-10).
pub const PATCH_ACTION: &str = "patch file";

/// What a plan with a patch says once (P4-10, ADR 0020 amendment P4-10; rule 5).
pub const PATCH_NOTE: &str = "patched files: only the bytes shown change; the whole file as it \
is now is kept in Rerun's journal, and a revert restores exactly it. If Steam (\"Verify integrity \
of game files\") or the game's own repair puts the original back first, the revert finds it as it \
was and changes nothing; any other content (an update) is left as it is and the transaction \
stays open until forget. A patch makes a digital signature of the file invalid. The way back is \
one command: rerun revert <txn> (the transaction the apply names) restores the original file bit \
for bit";

/// One changed byte of a patch, as the preview prints it: `byte at 0x<offset>: 0x<old> ->
/// 0x<new>`.
pub struct PatchByte<'a>(pub &'a ByteEdit);

impl fmt::Display for PatchByte<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let e = self.0;
        write!(
            f,
            "byte at 0x{:x}: 0x{:02x} -> 0x{:02x}",
            e.offset, e.old, e.new
        )
    }
}

/// The part of [`PROFILE_NOTE`] and [`PROFILE_WATCH_NOTE`] both methods share: the start path,
/// one launch option per game, Steam as administrator (ADR 0022).
macro_rules! profile_note_tail {
    () => {
        "The rule applies only when Steam starts exactly the start program shown above (the \
program of the game's launch entry); another launch entry, or a start outside Steam, starts \
the game unchanged and rerun status shows path_mismatch. Steam has one launch option per game: \
with several Play entries only the one that starts that program gets the rule. While Steam \
runs as administrator, no rule applies"
    };
}

/// What a plan with a `direct` launch profile says once (P3-3d, plan `P3-3` §5): the lifetime of
/// the shim, then the shared part.
pub const PROFILE_NOTE: &str = concat!(
    "launch profile: rerun-launch runs only when Steam starts the game through the launch \
option; it starts the program, waits for it and exits with it, checks the limit about 5 s after \
the start and writes <LocalAppData>\\Rerun\\launch\\<id>.result; nothing else runs. ",
    profile_note_tail!()
);

/// What a plan with a `watch` launch profile says once (P3-4, plan `P3-4` §3.5, review A8): the
/// search and its lifetime, the time window, the path Windows reports, then the shared part.
pub const PROFILE_WATCH_NOTE: &str = concat!(
    "launch profile (method watch): rerun-launch runs only when Steam starts the game through \
the launch option; it starts the program Steam names unchanged, then looks for at most 120 s \
(every 0.1 s for the first 10 s, then less often) for a new process of the target shown above \
that started after it: not the program it started, not a copy that already ran, not one of \
another user or session, not one running as administrator (target_elevated). On the first one \
it sets the priority class, then the CPU rule, and checks them about 5 s later; if that process \
ends within the 5 s, it looks for the next one (at most 4). It writes \
<LocalAppData>\\Rerun\\launch\\<id>.result at most about 125 s after the start and exits once \
the program it started has exited too; nothing else runs. The rule reaches the game shortly \
after it started (within about 0.1 s at first): a game that counts its processors in its first \
moments may already have counted all of them. Windows reports the game's path with junctions, \
symbolic links, subst drives and 8.3 short names resolved: a game folder reached through one of \
them is never found (target_not_found). ",
    profile_note_tail!()
);

/// The old state of a key for display (senior-dev nit): the untrusted value as `Shown`, or a word
/// of Rerun's, never mixed in one string.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IniOldShown {
    /// The value (through `escape::text`).
    Value(Shown<'static>),
    /// The key was missing.
    Missing,
    /// The section was missing.
    NewSection,
}

impl fmt::Display for IniOldShown {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Value(v) => write!(f, "{v}"),
            Self::Missing => f.write_str("missing"),
            Self::NewSection => f.write_str("missing (new section)"),
        }
    }
}

/// One key of an `edit ini` op for display: every part through `escape::text`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IniShown {
    /// The section.
    pub section: Shown<'static>,
    /// The key.
    pub key: Shown<'static>,
    /// The old value.
    pub old: IniOldShown,
    /// The new value.
    pub new: Shown<'static>,
}

/// A launch profile decoded from a plan's inline bytes, for display (P3-3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProfileShown {
    /// The profile ID (the file name without `.profile`).
    pub id: String,
    /// `direct` or `watch`.
    pub method: &'static str,
    /// The program Steam must start for the rule to apply.
    pub start: Shown<'static>,
    /// The program whose limit is set (`direct`: `run` if the profile has one, else `start`).
    pub target: Shown<'static>,
    /// The program `rerun-launch` starts instead of `start` (profile format 3), if any.
    pub run: Option<Shown<'static>>,
    /// The arguments `rerun-launch` appends to the command line it starts, joined by one space
    /// (profile format 3; the pattern of `LaunchArg` needs no escaping), if any.
    pub args: Option<Shown<'static>>,
    /// `x86` or `x64`.
    pub bitness: &'static str,
    /// The priority class, if the profile sets one.
    pub priority: Option<&'static str>,
    /// The CPU limit, if the profile has one: a rule in the words of `docs/02-topo-format.md`,
    /// or a hand pick (`your own pick of processors 2-15 of group 0, mode hard, only on
    /// processor layout …`, ADR 0033).
    pub cpu: Option<String>,
    /// `direct` and the started program (`run`, else `start`) is not the main executable of
    /// root 0 (folded): a launcher; the check covers it, not the game (ADR 0022 amendment
    /// P3-3). Never for `watch`, which sets the rule on the game.
    pub launcher: bool,
    /// `watch` and `start` is `target` (folded): Steam starts the game's own program, so the
    /// search needs a second process of it (a stub that hands over, P3-4 P2).
    pub stub: bool,
    /// The profile as decoded (for the selection on this computer, P3-3d).
    pub decoded: LaunchProfile,
}

/// The profile of a launch profile op.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProfilePreview {
    /// Decoded.
    Decoded(Box<ProfileShown>),
    /// The bytes are no launch profile of this version (a recorded head only): the reason,
    /// never the content.
    Unreadable(String),
}

/// One root of a [`Preview`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PreviewRoot {
    /// Index in the plan.
    pub index: usize,
    /// A game folder or Rerun's launch profiles.
    pub kind: RootKind,
    /// Canonical path.
    pub path: Shown<'static>,
    /// The Steam app and library, if the root is a Steam install folder.
    pub steam: Option<(u32, Shown<'static>)>,
    /// The main executable asked by `users()`.
    pub main_exe: Option<Shown<'static>>,
}

/// One op of a [`Preview`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PreviewOp {
    /// Index in the plan.
    pub index: usize,
    /// What it does: `create folder`, `create file`, `replace file`, `create key`, `set value`,
    /// `add tokens`.
    pub action: &'static str,
    /// Root index (`None` for a registry op).
    pub root: Option<usize>,
    /// Path below the root, or the registry key (`HKCU\…`).
    pub path: Shown<'static>,
    /// The value name of a `set value` (`(default)` for the default value).
    pub name: Option<Shown<'static>>,
    /// The old value of a `set value` or `add tokens` (kind `missing` if there was none).
    pub old_value: Option<RegShown>,
    /// The new value of a `set value` or `add tokens`.
    pub new_value: Option<RegShown>,
    /// The tokens an `add tokens` adds, in order (their form is `[A-Z0-9_]`).
    pub tokens: Option<String>,
    /// The "all users" (`HKLM`) value of the executable of an `add tokens` op, per view in which
    /// the planner saw it (P3-6): the view (`64-bit view`, `32-bit view`) and the value. Never
    /// changed by Rerun.
    pub machine: Vec<(&'static str, RegShown)>,
    /// A `set value` changes the value's type.
    pub type_change: bool,
    /// Source: `<package id> <version>: <file>`.
    pub source: Option<Shown<'static>>,
    /// SHA-256 (hex) and length of the new content.
    pub content: Option<(String, u64)>,
    /// R/H/S of the new file (`-` for none).
    pub attrs: Option<String>,
    /// The old state of a replaced file: SHA-256 (hex), length, R/H/S.
    pub old: Option<(String, u64, String)>,
    /// A configuration file: a revert after the user edited it leaves it.
    pub config: bool,
    /// The keys of an `edit ini` op.
    pub ini: Vec<IniShown>,
    /// The launch profile a profile op writes (P3-3).
    pub profile: Option<ProfilePreview>,
    /// The op replaces an existing file (`ReplaceFile`): a front end need not compare `action`
    /// (review of P3-3d).
    pub replaces: bool,
    /// The firewall rule a `FirewallRule` op adds (P4-2d).
    pub firewall: Option<FirewallShown>,
    /// A `Hold` (P4-8): [`Self::content`] is the content the file holds already, nothing is
    /// written.
    pub held: bool,
    /// The bytes a patch changes (P4-10, `laa_patch`): offset, old and new byte; empty for every
    /// other op. Numbers only, nothing of the file's text.
    pub patch: Vec<ByteEdit>,
}

/// The rule of a `FirewallRule` op for display (P4-2d, ADR 0023 §6, rule 5).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FirewallShown {
    /// The program, as the rule names it (`escape::path`).
    pub program: Shown<'static>,
    /// `outbound`.
    pub direction: &'static str,
    /// The name with the transaction left open: `Rerun - <topo> - <transaction>-NNN`.
    pub name: Shown<'static>,
    /// The group, `Rerun`.
    pub group: &'static str,
}

/// A registry value for display (review S3: the `Shown` guarantee kept): `kind` is built by
/// Rerun only (the type, a number, or type, length and SHA-256; `missing`), `text` is the
/// untrusted string data through `escape::text`, shown last on its line with nothing after it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RegShown {
    /// `REG_SZ`, `REG_DWORD 1 (0x00000001)`, `REG_BINARY, 3 bytes, sha256 …`, `missing`.
    pub kind: String,
    /// The string data of a `REG_SZ`/`REG_EXPAND_SZ`.
    pub text: Option<Shown<'static>>,
}

impl fmt::Display for RegShown {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.text {
            Some(t) => write!(f, "{}: {t}", self.kind),
            None => f.write_str(&self.kind),
        }
    }
}

/// The preview of a whole plan.
///
/// `Debug` is compared by `flow::revert` (its digest of a preview, ADR 0027 amendment P5-2b):
/// derive only, never a manual impl (a source rule of `rerun-core`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Preview {
    /// The roots.
    pub roots: Vec<PreviewRoot>,
    /// The ops, in order.
    pub ops: Vec<PreviewOp>,
    /// [`NOT_RESTORED`], once per plan.
    pub not_restored: &'static str,
    /// [`REGISTRY_NOTE`], once per plan with registry ops.
    pub registry: Option<&'static str>,
    /// [`LAYERS_NOTE`], once per plan with `add tokens` ops.
    pub layers: Option<&'static str>,
    /// [`INI_NOTE`], once per plan with `edit ini` ops.
    pub ini: Option<&'static str>,
    /// [`PROFILE_NOTE`] or, for a `watch` profile, [`PROFILE_WATCH_NOTE`], once per plan with
    /// a launch profile op.
    pub profiles: Option<&'static str>,
    /// [`FIREWALL_NOTE`], once per plan with firewall rules (P4-2d).
    pub firewall: Option<&'static str>,
    /// [`HOLD_NOTE`], once per plan with `Hold` ops (P4-8).
    pub held: Option<&'static str>,
    /// [`PATCH_NOTE`], once per plan with a patch (P4-10).
    pub patched: Option<&'static str>,
    /// [`GPU_PREF_NOTE`], once per plan with a graphics preference (P4-11).
    pub gpu_pref: Option<&'static str>,
    /// [`USER_DATA_NOTE`], once per plan with a user data root (P4-12).
    pub user_data: Option<&'static str>,
    /// The variant IDs the plan's source picked (ID form, checked when the plan is decoded), in
    /// its order; empty for a plan from a step file. Display only (the app's "report a problem",
    /// P5-10a).
    pub variants: Vec<String>,
    /// The user's own settings the plan recorded ("Advanced", ADR 0029): display only, for the
    /// app's cards and history; the ops are the truth.
    pub manual: Option<super::Manual>,
}

/// `RHS` letters of the set attributes, `-` for none.
fn rhs(a: &Attrs) -> String {
    let s: String = [(a.readonly, 'R'), (a.hidden, 'H'), (a.system, 'S')]
        .into_iter()
        .filter_map(|(on, c)| on.then_some(c))
        .collect();
    if s.is_empty() { "-".to_owned() } else { s }
}

fn old(o: &FileState) -> (String, u64, String) {
    (hex32::to_string(&o.sha256), o.len, rhs(&o.attrs))
}

/// The CPU limit of a decoded profile in words: a rule's fields, or a hand pick's processors (as
/// `--cpus` takes them), group, mode and the layout it is bound to (ADR 0033), never as a rule.
fn limit_words(c: &CpuLimit) -> String {
    match c {
        CpuLimit::Rule(r) => cpu_words(r),
        CpuLimit::Pick(p) => format!(
            "your own pick of processors {} of group {}, mode {}, only on processor layout {}",
            crate::prim::launch_method::processor_ranges(p.mask),
            p.group,
            match p.mode {
                Mode::Hard => "hard",
                Mode::Soft => "soft",
            },
            p.layout
        ),
    }
}

/// The CPU rule in the words of `docs/02-topo-format.md`.
fn cpu_words(r: &CpuRule) -> String {
    let max = r
        .max_threads
        .map_or_else(|| "none".to_owned(), |n| n.to_string());
    let words = format!(
        "max_threads {max}, prefer {}, single_l3 {}, prefer_l3 {}, smt {}, mode {}",
        match r.prefer {
            Prefer::Performance => "performance",
            Prefer::Any => "any",
        },
        r.single_l3,
        match r.prefer_l3 {
            None => "none",
            Some(PreferL3::Largest) => "largest",
        },
        r.smt,
        match r.mode {
            Mode::Hard => "hard",
            Mode::Soft => "soft",
        },
    );
    // Only when given: every preview of a rule without it keeps its words.
    match r.exclude_first {
        Some(e) => format!("{words}, exclude_first {}", e.name()),
        None => words,
    }
}

/// The profile written by an op with inline bytes at `path`.
fn profile_of(plan: &Plan, path: &crate::path::RelPath, bytes: &[u8]) -> ProfilePreview {
    let p = match proto::decode(bytes) {
        Ok(p) => p,
        Err(e) => return ProfilePreview::Unreadable(e.to_string()),
    };
    let started = p.run.as_deref().unwrap_or(&p.start);
    let launcher = p.method == Method::Direct
        && plan.roots.first().is_some_and(|r| {
            r.main_exe.as_ref().is_some_and(|m| {
                crate::fold::fold(&format!(r"{}\{m}", r.path)) != crate::fold::fold(started)
            })
        });
    let stub =
        p.method == Method::Watch && crate::fold::fold(&p.start) == crate::fold::fold(&p.target);
    ProfilePreview::Decoded(Box::new(ProfileShown {
        id: path
            .as_str()
            .strip_suffix(".profile")
            .unwrap_or(path.as_str())
            .to_owned(),
        method: match p.method {
            Method::Direct => "direct",
            Method::Watch => "watch",
        },
        start: escape::path(&p.start).into_owned(),
        target: escape::path(&p.target).into_owned(),
        run: p.run.as_deref().map(|r| escape::path(r).into_owned()),
        args: (!p.args.is_empty()).then(|| escape::text(&proto::args_value(&p.args)).into_owned()),
        bitness: match p.bitness {
            Bitness::X86 => "x86",
            Bitness::X64 => "x64",
        },
        priority: p.priority.map(|x| match x {
            Priority::Normal => "normal",
            Priority::AboveNormal => "above_normal",
            Priority::High => "high",
        }),
        cpu: p.cpu.as_ref().map(limit_words),
        launcher,
        stub,
        decoded: p,
    }))
}

/// A registry type for display.
fn type_name(kind: u32) -> String {
    match kind {
        reg_type::REG_SZ => "REG_SZ".to_owned(),
        reg_type::REG_EXPAND_SZ => "REG_EXPAND_SZ".to_owned(),
        reg_type::REG_BINARY => "REG_BINARY".to_owned(),
        reg_type::REG_DWORD => "REG_DWORD".to_owned(),
        reg_type::REG_MULTI_SZ => "REG_MULTI_SZ".to_owned(),
        reg_type::REG_QWORD => "REG_QWORD".to_owned(),
        k => format!("type {k}"),
    }
}

/// A value by type, length and SHA-256.
fn opaque(s: &ValueState) -> String {
    format!(
        "{}, {} bytes, sha256 {}",
        type_name(s.kind),
        s.len,
        hex32::to_string(&s.sha256)
    )
}

/// A registry value for display: numbers and strings decoded (strings through
/// `escape::text`), anything else by type, length and SHA-256 (ADR 0016).
fn value_text(v: &RegValue, s: &ValueState) -> RegShown {
    let plain = |kind: String| RegShown { kind, text: None };
    let text = |kind: &str, t: &str| RegShown {
        kind: kind.to_owned(),
        text: Some(escape::text(t).into_owned()),
    };
    match v {
        RegValue::Dword(n) => plain(format!("REG_DWORD {n} ({n:#010x})")),
        RegValue::Qword(n) => plain(format!("REG_QWORD {n} ({n:#018x})")),
        RegValue::String(t) => text("REG_SZ", t),
        RegValue::ExpandString(t) => text("REG_EXPAND_SZ", t),
        _ => plain(opaque(s)),
    }
}

/// The old value of a `set value` for display.
fn old_value(o: Option<&ValueState>) -> RegShown {
    match o {
        None => RegShown {
            kind: "missing".to_owned(),
            text: None,
        },
        Some(s) => match &s.data {
            Some(d) => value_text(&RegValue::decode(s.kind, d), s),
            None => RegShown {
                kind: opaque(s),
                text: None,
            },
        },
    }
}

/// The key (`HKCU\…`) and value name of a registry op, for display; a slot the policy
/// refuses (never in a decoded plan) is shown as such.
fn reg_target(p: &Plan, k: usize, t: Target<'_>) -> (Shown<'static>, Option<Shown<'static>>) {
    let refused = || escape::path("(a slot the policy refuses)").into_owned();
    let key_text = |key: &crate::sys::registry::RegKey| {
        escape::path(&format!(r"{}\{}", key.hive, key.path)).into_owned()
    };
    match t {
        Target::Key { slot, segs } => match created_key(p, slot, segs, k) {
            Ok((_, key)) => (key_text(&key), None),
            Err(_) => (refused(), None),
        },
        Target::Value { slot } => match allowed(p, slot, k) {
            Ok(av) => {
                let name = if av.name().is_empty() {
                    escape::path("(default)").into_owned()
                } else {
                    escape::path(av.name()).into_owned()
                };
                (key_text(av.key().key()), Some(name))
            }
            Err(_) => (refused(), None),
        },
        Target::File { path, .. } | Target::Rule { program: path, .. } => {
            (escape::path(path.as_str()).into_owned(), None)
        }
    }
}

/// The rule of a `FirewallRule` op (P4-2d): the program as the rule names it (the root's
/// planned path and the executable), the direction, the name with the transaction left open.
fn firewall_of(p: &Plan, index: usize, op: &Op) -> Option<FirewallShown> {
    let Op::FirewallRule {
        root,
        program,
        direction,
    } = op
    else {
        return None;
    };
    let full = p
        .roots
        .get(usize::from(root.0))
        .map_or_else(|| program.to_string(), |r| format!("{}\\{program}", r.path));
    let topo = p.source.as_ref().map_or("?", |s| s.topo.as_str());
    Some(FirewallShown {
        program: escape::path(&full).into_owned(),
        direction: match direction {
            crate::policy::firewall::Direction::Out => "outbound",
        },
        name: escape::path(&format!(
            "{}{topo} - <transaction>-{index:03}",
            crate::policy::firewall::NAME_PREFIX
        ))
        .into_owned(),
        group: crate::policy::firewall::GROUP,
    })
}

/// The preview of `p`.
pub fn preview(p: &Plan) -> Preview {
    let roots = p
        .roots
        .iter()
        .enumerate()
        .map(|(index, r)| PreviewRoot {
            index,
            kind: r.kind,
            path: escape::path(&r.path.to_string()).into_owned(),
            steam: match &r.origin {
                PlanOrigin::Steam { store, app_id, .. } => {
                    Some((*app_id, escape::path(&store.to_string()).into_owned()))
                }
                PlanOrigin::Manual | PlanOrigin::AppDir | PlanOrigin::UserFolder { .. } => None,
            },
            main_exe: r
                .main_exe
                .as_ref()
                .map(|m| escape::path(m.as_str()).into_owned()),
        })
        .collect();
    let ops: Vec<PreviewOp> = p
        .ops
        .iter()
        .enumerate()
        .map(|(index, op)| {
            let (action, attrs, old_state) = match op {
                Op::CreateDir { .. } => ("create folder", None, None),
                Op::CreateFile { attrs, .. } => ("create file", Some(rhs(attrs)), None),
                Op::ReplaceFile {
                    attrs,
                    old: o,
                    content: ContentRef::Patch { .. },
                    ..
                } => (PATCH_ACTION, Some(rhs(attrs)), Some(old(o))),
                Op::ReplaceFile { attrs, old: o, .. } => {
                    ("replace file", Some(rhs(attrs)), Some(old(o)))
                }
                Op::CreateKey { .. } => ("create key", None, None),
                Op::SetValue { .. } => ("set value", None, None),
                Op::TokenList { .. } => ("add tokens", None, None),
                Op::GpuPref { .. } => (GPU_PREF_ACTION, None, None),
                Op::IniValue { old: o, .. } => ("edit ini", Some(rhs(&o.attrs)), Some(old(o))),
                Op::FirewallRule { .. } => ("block in firewall", None, None),
                Op::Hold { .. } => (HOLD_ACTION, None, None),
            };
            let (old_value, new_value, type_change) = match op {
                Op::SetValue { old: o, new, .. } => {
                    let v = new.value();
                    let shown = ValueState::of(&v).map_or_else(
                        || RegShown {
                            kind: "a value without an encoding".to_owned(),
                            text: None,
                        },
                        |s| value_text(&v, &s),
                    );
                    let changed = o
                        .as_ref()
                        .is_some_and(|o| v.encode().is_some_and(|(k, _)| k != o.kind));
                    (Some(old_value(o.as_ref())), Some(shown), changed)
                }
                Op::TokenList { old: o, new, .. } | Op::GpuPref { old: o, new, .. } => {
                    let v = RegValue::String(new.clone());
                    let shown = ValueState::of(&v).map_or_else(
                        || RegShown {
                            kind: "a value without an encoding".to_owned(),
                            text: None,
                        },
                        |s| value_text(&v, &s),
                    );
                    (Some(old_value(o.as_ref())), Some(shown), false)
                }
                _ => (None, None, false),
            };
            let tokens = match op {
                Op::TokenList { add, .. } => Some(
                    add.iter()
                        .map(crate::policy::registry::TokenName::as_str)
                        .collect::<Vec<_>>()
                        .join(" "),
                ),
                _ => None,
            };
            let machine = match op {
                Op::TokenList { machine, .. } => machine
                    .iter()
                    .map(|m| {
                        let v = RegValue::String(m.value.clone());
                        let shown = ValueState::of(&v).map_or_else(
                            || RegShown {
                                kind: "a value without an encoding".to_owned(),
                                text: None,
                            },
                            |s| value_text(&v, &s),
                        );
                        (view_words(m.view), shown)
                    })
                    .collect(),
                _ => Vec::new(),
            };
            let held = matches!(op, Op::Hold { .. });
            let shown_content = match op {
                Op::Hold { content, .. } => Some(content),
                _ => op.content(),
            };
            let (source, content, config) = match shown_content {
                Some(ContentRef::Package {
                    id,
                    version,
                    file,
                    sha256,
                    len,
                    config,
                }) => (
                    Some(escape::path(&format!("{id} {version}: {file}")).into_owned()),
                    Some((hex32::to_string(sha256), *len)),
                    *config,
                ),
                Some(c @ ContentRef::Patch { sha256, .. }) => {
                    (None, Some((hex32::to_string(sha256), c.len())), false)
                }
                Some(c @ ContentRef::Inline { sha256, .. }) => (
                    Some(escape::path("inline (launch profile)").into_owned()),
                    Some((hex32::to_string(sha256), c.len())),
                    false,
                ),
                None => match op {
                    Op::IniValue { new, .. } => {
                        (None, Some((hex32::to_string(&new.sha256), new.len)), false)
                    }
                    _ => (None, None, false),
                },
            };
            let ini = match op {
                Op::IniValue { edits, .. } => edits
                    .iter()
                    .map(|e| IniShown {
                        section: escape::text(e.section.as_str()).into_owned(),
                        key: escape::text(e.key.as_str()).into_owned(),
                        old: match &e.old {
                            Old::Value(v) => {
                                IniOldShown::Value(escape::text(v.as_str()).into_owned())
                            }
                            Old::NoKey => IniOldShown::Missing,
                            Old::NoSection => IniOldShown::NewSection,
                        },
                        new: escape::text(e.new.as_str()).into_owned(),
                    })
                    .collect(),
                _ => Vec::new(),
            };
            let profile = match (op.target(), op.content()) {
                (Target::File { path, .. }, Some(ContentRef::Inline { bytes, .. })) => {
                    Some(profile_of(p, path, bytes))
                }
                _ => None,
            };
            let (root, path, name) = match op.target() {
                Target::File { root, path, .. } => (
                    Some(usize::from(root.0)),
                    escape::path(path.as_str()).into_owned(),
                    None,
                ),
                t @ (Target::Key { .. } | Target::Value { .. }) => {
                    let (path, name) = reg_target(p, index, t);
                    (None, path, name)
                }
                Target::Rule { root, program } => (
                    Some(usize::from(root.0)),
                    escape::path(program.as_str()).into_owned(),
                    None,
                ),
            };
            let firewall = firewall_of(p, index, op);
            let patch = match op.content() {
                Some(ContentRef::Patch { edits, .. }) => edits.clone(),
                _ => Vec::new(),
            };
            PreviewOp {
                index,
                action,
                root,
                path,
                name,
                old_value,
                new_value,
                tokens,
                machine,
                type_change,
                source,
                content,
                attrs,
                old: old_state,
                config,
                ini,
                profile,
                replaces: matches!(op, Op::ReplaceFile { .. }),
                firewall,
                held,
                patch,
            }
        })
        .collect();
    let registry = p
        .ops
        .iter()
        .any(|o| o.target().is_registry())
        .then_some(REGISTRY_NOTE);
    let layers = p
        .ops
        .iter()
        .any(|o| matches!(o, Op::TokenList { .. }))
        .then_some(LAYERS_NOTE);
    let ini = p
        .ops
        .iter()
        .any(|o| matches!(o, Op::IniValue { .. }))
        .then_some(INI_NOTE);
    // The note of the profile's method; a recorded profile that does not decode gets the
    // `direct` one (what every profile was before P3-4).
    let firewall = p
        .ops
        .iter()
        .any(|o| o.target().is_helper())
        .then_some(FIREWALL_NOTE);
    let held = p
        .ops
        .iter()
        .any(|o| matches!(o, Op::Hold { .. }))
        .then_some(HOLD_NOTE);
    let patched = p
        .ops
        .iter()
        .any(|o| matches!(o.content(), Some(ContentRef::Patch { .. })))
        .then_some(PATCH_NOTE);
    let gpu_pref = p
        .ops
        .iter()
        .any(|o| matches!(o, Op::GpuPref { .. }))
        .then_some(GPU_PREF_NOTE);
    let user_data = p
        .roots
        .iter()
        .any(|r| r.kind == RootKind::UserData)
        .then_some(USER_DATA_NOTE);
    let profiles = ops.iter().find_map(|o| match &o.profile {
        Some(ProfilePreview::Decoded(s)) if s.decoded.method == Method::Watch => {
            Some(PROFILE_WATCH_NOTE)
        }
        Some(_) => Some(PROFILE_NOTE),
        None => None,
    });
    Preview {
        roots,
        ops,
        not_restored: NOT_RESTORED,
        registry,
        layers,
        ini,
        profiles,
        firewall,
        held,
        patched,
        gpu_pref,
        user_data,
        variants: p.source.as_ref().map_or_else(Vec::new, |s| {
            s.picks.iter().map(|k| k.variant.clone()).collect()
        }),
        manual: p.manual.clone(),
    }
}

impl fmt::Display for Preview {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for r in &self.roots {
            write!(f, "root {}: {}", r.index, r.path)?;
            if r.kind == RootKind::Profiles {
                write!(f, " (Rerun's launch profiles)")?;
            }
            if r.kind == RootKind::UserData {
                write!(f, " (in your Documents folder)")?;
            }
            if let Some((app, store)) = &r.steam {
                write!(f, " (Steam app {app} in {store})")?;
            }
            if let Some(m) = &r.main_exe {
                write!(f, ", main executable {m}")?;
            }
            writeln!(f)?;
        }
        if self.ops.is_empty() {
            writeln!(f, "nothing to do")?;
        }
        for o in &self.ops {
            match (o.root, &o.name) {
                (Some(r), _) => write!(f, "{:>3}. {} {}:{}", o.index, o.action, r, o.path)?,
                (None, Some(n)) => write!(f, "{:>3}. {} {} @ {}", o.index, o.action, o.path, n)?,
                (None, None) => write!(f, "{:>3}. {} {}", o.index, o.action, o.path)?,
            }
            if let Some(s) = &o.source {
                write!(f, " from {s}")?;
            }
            writeln!(f)?;
            if let (true, Some((sha, len))) = (o.held, &o.content) {
                writeln!(f, "     holds sha256 {sha}, {len} bytes (not written)")?;
            } else if let Some((sha, len)) = &o.content {
                write!(f, "     new sha256 {sha}, {len} bytes")?;
                if let Some(a) = &o.attrs {
                    write!(f, ", attributes {a}")?;
                }
                writeln!(f)?;
            }
            if let Some((sha, len, a)) = &o.old {
                writeln!(f, "     old sha256 {sha}, {len} bytes, attributes {a}")?;
            }
            for e in &o.patch {
                writeln!(f, "     {}", PatchByte(e))?;
            }
            if let Some(t) = &o.tokens {
                writeln!(f, "     adds {t}")?;
            }
            for (view, v) in &o.machine {
                writeln!(f, "     all users (HKLM, {view}), not changed: {v}")?;
            }
            if let (Some(old), Some(new)) = (&o.old_value, &o.new_value) {
                writeln!(f, "     old {old}")?;
                writeln!(f, "     new {new}")?;
                if o.type_change {
                    writeln!(f, "     the type of the value changes")?;
                }
            }
            for k in &o.ini {
                writeln!(f, "     [{}] {}: {} -> {}", k.section, k.key, k.old, k.new)?;
            }
            match &o.profile {
                Some(ProfilePreview::Decoded(p)) => {
                    writeln!(
                        f,
                        "     profile {}: method {}, {}",
                        p.id, p.method, p.bitness
                    )?;
                    if let Some(c) = &p.cpu {
                        writeln!(f, "     cpu {c}")?;
                    }
                    if let Some(x) = p.priority {
                        writeln!(f, "     priority {x}")?;
                    }
                    writeln!(f, "     start {}", p.start)?;
                    if let Some(run) = &p.run {
                        writeln!(
                            f,
                            "     run {run} (rerun-launch starts it instead of start)"
                        )?;
                    }
                    if let Some(args) = &p.args {
                        writeln!(f, "     args {args}")?;
                    }
                    // Review N4: the target after the start, as in the CLI (ADR 0016).
                    if p.target != p.start && p.run.as_ref() != Some(&p.target)
                        || p.decoded.method == Method::Watch
                    {
                        writeln!(f, "     target {}", p.target)?;
                    }
                }
                Some(ProfilePreview::Unreadable(why)) => {
                    writeln!(f, "     not a launch profile of this version: {why}")?;
                }
                None => {}
            }
            if let Some(r) = &o.firewall {
                writeln!(
                    f,
                    "     rule {}, group {}, {}",
                    r.name, r.group, r.direction
                )?;
                writeln!(f, "     program {}", r.program)?;
            }
            if o.config {
                writeln!(
                    f,
                    "     configuration file: once edited, a revert leaves it as it is"
                )?;
            }
        }
        writeln!(f, "note: {}", self.not_restored)?;
        if let Some(r) = self.registry {
            writeln!(f, "note: {r}")?;
        }
        if let Some(l) = self.layers {
            writeln!(f, "note: {l}")?;
        }
        if let Some(i) = self.ini {
            writeln!(f, "note: {i}")?;
        }
        if let Some(n) = self.profiles {
            writeln!(f, "note: {n}")?;
        }
        if let Some(n) = self.firewall {
            writeln!(f, "note: {n}")?;
        }
        if let Some(n) = self.held {
            writeln!(f, "note: {n}")?;
        }
        if let Some(n) = self.gpu_pref {
            writeln!(f, "note: {n}")?;
        }
        if let Some(n) = self.patched {
            writeln!(f, "note: {n}")?;
        }
        if let Some(n) = self.user_data {
            writeln!(f, "note: {n}")?;
        }
        Ok(())
    }
}

/// The preview of stored plan bytes ([`super::load`]), decoded with the rules in force now as
/// the apply decodes them: what `rerun plan` and `rerun apply` show is built from exactly the
/// bytes that are applied (ADR 0020, "Preview").
pub fn preview_stored(b: &PlanBytes) -> Result<Preview, PlanError> {
    Ok(preview(&super::decode(b.bytes())?))
}

/// The preview of a recorded head (`status`, `revert`, `forget`), decoded with the recorded
/// rules (a tightened rule never hides an applied transaction). Registry data stays out of it
/// (ADR 0016 amendment P2-10b; review S3): every old value, and the new value of an
/// `add tokens` op (it holds the old one), by type, length and SHA-256 only.
pub fn preview_head(b: &[u8]) -> Result<Preview, PlanError> {
    let p = super::decode_recorded(b)?;
    let mut v = preview(&p);
    for (op, shown) in p.ops.iter().zip(v.ops.iter_mut()) {
        match op {
            Op::SetValue { old, .. } => shown.old_value = Some(masked(old.as_ref())),
            Op::TokenList {
                old, new, machine, ..
            } => {
                for (m, (_, v)) in machine.iter().zip(shown.machine.iter_mut()) {
                    *v = masked(ValueState::of(&RegValue::String(m.value.clone())).as_ref());
                }
                shown.old_value = Some(masked(old.as_ref()));
                shown.new_value = Some(masked(
                    ValueState::of(&RegValue::String(new.clone())).as_ref(),
                ));
            }
            Op::GpuPref { old, new, .. } => {
                shown.old_value = Some(masked(old.as_ref()));
                shown.new_value = Some(masked(
                    ValueState::of(&RegValue::String(new.clone())).as_ref(),
                ));
            }
            _ => {}
        }
    }
    Ok(v)
}

/// The words of an "all users" view (P3-6).
fn view_words(v: LayerView) -> &'static str {
    match v {
        LayerView::Native => "64-bit view",
        LayerView::Wow32 => "32-bit view",
    }
}

/// A registry value by type, length and SHA-256 only (`missing` without one).
fn masked(s: Option<&ValueState>) -> RegShown {
    RegShown {
        kind: s.map_or_else(|| "missing".to_owned(), opaque),
        text: None,
    }
}
