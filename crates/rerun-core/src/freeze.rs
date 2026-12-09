//! Shared helpers of the `format_freeze` test modules (R5, ADR 0034): where the frozen fixtures
//! are, how they are read, the one failure text, and the one place that writes them.
//!
//! The normal test run never writes a fixture. A `bless_*` test writes only when
//! `RERUN_BLESS_FROZEN` is set: `1` writes the files that do not exist yet, `overwrite` replaces
//! existing ones (allowed before the first release only, ADR 0034 "What frozen means").

use std::fmt::Display;
use std::path::PathBuf;

/// `true` from the first release (audit A6) on: `RERUN_BLESS_FROZEN=overwrite` is then refused
/// for every frozen-1 fixture. Set it in the release commit (ADR 0034 section 2); `rerun-proto`
/// and `rerun-app` carry the same constant in their own `format_freeze` tests.
pub(crate) const FROZEN_1_RELEASED: bool = false;

/// The production compat-layer token tables for this thread while it lives: the core's tests
/// use synthetic ones by default, the frozen fixtures hold the real spellings.
pub(crate) struct Production;

impl Production {
    pub(crate) fn on() -> Self {
        crate::policy::registry::layers::knob::production(true);
        Self
    }
}

impl Drop for Production {
    fn drop(&mut self) {
        crate::policy::registry::layers::knob::production(false);
    }
}

/// The text every frozen-format failure starts with.
pub(crate) fn changed(what: impl Display) -> String {
    format!(
        "format change: {what}. A frozen format-1 fixture no longer reads; add a new format \
         version instead of changing format 1 (docs/adr/0034-format-freeze.md). Before the first \
         release (A6) a frozen fixture may be changed on purpose: say so in the commit message \
         and re-bless it with RERUN_BLESS_FROZEN=overwrite."
    )
}

/// `tests/fixtures/<format>/frozen-1`.
pub(crate) fn dir(format: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../tests/fixtures")
        .join(format)
        .join("frozen-1")
}

/// The bytes of a frozen fixture; a missing file is a format-change failure.
#[expect(
    clippy::disallowed_methods,
    reason = "test: reads a repository fixture, never a game folder"
)]
pub(crate) fn read(format: &str, name: &str) -> Vec<u8> {
    let p = dir(format).join(name);
    std::fs::read(&p)
        .unwrap_or_else(|e| panic!("{}", changed(format!("{} is missing ({e})", p.display()))))
}

/// Every file of `tests/fixtures/<format>/frozen-1/<sub>` with the extension `ext`, by name
/// (possibly none).
#[expect(
    clippy::disallowed_methods,
    reason = "test: reads a repository fixture folder, never a game folder"
)]
pub(crate) fn files_any(format: &str, sub: &str, ext: &str) -> Vec<(String, Vec<u8>)> {
    let d = dir(format).join(sub);
    let mut out: Vec<(String, Vec<u8>)> = std::fs::read_dir(&d)
        .unwrap_or_else(|e| panic!("{}", changed(format!("{} is missing ({e})", d.display()))))
        .filter_map(Result::ok)
        .filter(|e| e.path().extension().is_some_and(|x| x == ext))
        .map(|e| {
            let name = e.file_name().to_string_lossy().into_owned();
            let bytes = std::fs::read(e.path()).unwrap_or_else(|err| {
                panic!(
                    "{}",
                    changed(format!("{} cannot be read ({err})", e.path().display()))
                )
            });
            (name, bytes)
        })
        .collect();
    out.sort();
    out
}

/// Like [`files_any`], and at least one file must exist.
pub(crate) fn files(format: &str, sub: &str, ext: &str) -> Vec<(String, Vec<u8>)> {
    let out = files_any(format, sub, ext);
    assert!(
        !out.is_empty(),
        "{}",
        changed(format!("no *.{ext} fixture in {format}/frozen-1/{sub}"))
    );
    out
}

/// Whether a `bless_*` test may write, and whether over existing files.
#[expect(
    clippy::disallowed_methods,
    reason = "test gate: the environment says only whether a fixture may be written, never a path"
)]
fn mode() -> Option<bool> {
    match std::env::var("RERUN_BLESS_FROZEN").ok().as_deref() {
        Some("1") => Some(false),
        Some("overwrite") => {
            // Never in CI, and never once format 1 is released: a released fixture is not
            // changed (ADR 0034 section 2).
            assert!(
                !FROZEN_1_RELEASED && std::env::var_os("CI").is_none(),
                "RERUN_BLESS_FROZEN=overwrite is refused: in CI, or after the first release                  (FROZEN_1_RELEASED), a frozen fixture is never replaced; add a new format version"
            );
            Some(true)
        }
        _ => None,
    }
}

/// `true` if `RERUN_BLESS_FROZEN` is set (a `bless_*` test returns at once otherwise).
pub(crate) fn blessing() -> bool {
    mode().is_some()
}

/// Writes `bytes` as `tests/fixtures/<format>/frozen-1/<name>` if the file is missing, or always
/// with `RERUN_BLESS_FROZEN=overwrite`. Only called behind [`blessing`].
#[expect(
    clippy::disallowed_methods,
    reason = "bless helper: writes a repository fixture on request, never a game folder"
)]
pub(crate) fn bless(format: &str, name: &str, bytes: &[u8]) {
    let Some(over) = mode() else { return };
    let p = dir(format).join(name);
    if p.exists() && !over {
        return;
    }
    if let Some(parent) = p.parent() {
        std::fs::create_dir_all(parent).unwrap();
    }
    std::fs::write(&p, bytes).unwrap();
}

/// Every object key of `v` and, as `=<text>`, every string in it: what a coverage test asks for.
pub(crate) fn words(v: &serde_json::Value, out: &mut std::collections::BTreeSet<String>) {
    match v {
        serde_json::Value::Object(m) => {
            for (k, x) in m {
                out.insert(k.clone());
                words(x, out);
            }
        }
        serde_json::Value::Array(a) => a.iter().for_each(|x| words(x, out)),
        serde_json::Value::String(s) => {
            out.insert(format!("={s}"));
        }
        _ => {}
    }
}
