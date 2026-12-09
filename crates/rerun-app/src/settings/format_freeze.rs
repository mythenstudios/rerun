//! The app settings file, format 1, frozen (R5, ADR 0034; ADR 0027 amendment P5-10).
//!
//! `tests/fixtures/settings/frozen-1/` holds the files a Rerun of format 1 writes (every value of
//! every field appears in one of them) and files it must keep reading as the defaults or as a
//! newer Rerun's. `bless_frozen_settings` writes them once (`RERUN_BLESS_FROZEN=1`).
//!
//! The reader never fails (anything wrong is the defaults and is replaced by the next change),
//! so "unknown is refused cleanly" means here: an unknown field, value or format is never
//! half-read, and a newer format is never written over.

#![expect(
    clippy::disallowed_methods,
    reason = "test: reads and blesses repository fixtures, never a user's settings"
)]

use std::path::PathBuf;

use rerun_core::flow::{Seen, SettingsRead};

use super::{LangChoice, LibView, Settings, Writable, decode, encode};
use crate::theme::ThemeChoice;

/// `true` from the first release on (the same constant as `rerun-core`'s `freeze`).
const FROZEN_1_RELEASED: bool = false;

fn changed(what: &str) -> String {
    format!(
        "format change: {what}. A frozen format-1 fixture no longer reads; add a new format \
         version instead of changing format 1 (docs/adr/0034-format-freeze.md). Before the first \
         release (A6) a frozen fixture may be changed on purpose: say so in the commit message \
         and re-bless it with RERUN_BLESS_FROZEN=overwrite."
    )
}

fn dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../tests/fixtures/settings/frozen-1")
}

fn read(name: &str) -> Vec<u8> {
    std::fs::read(dir().join(name))
        .unwrap_or_else(|e| panic!("{}", changed(&format!("{name} is missing ({e})"))))
}

fn of(bytes: Vec<u8>) -> SettingsRead {
    SettingsRead::Bytes {
        bytes,
        seen: Seen::Hash([7; 32]),
    }
}

/// What Rerun writes: the canonical files, one per name.
fn written() -> Vec<(&'static str, Settings)> {
    let all = |language, theme, library, grouped, intro_seen| Settings {
        format: 1,
        language,
        theme,
        library,
        grouped,
        intro_seen,
    };
    vec![
        ("defaults", Settings::default()),
        (
            "de-nacht-compact-ungrouped-intro",
            all(
                LangChoice::De,
                ThemeChoice::Nacht,
                LibView::Compact,
                false,
                true,
            ),
        ),
        (
            "en-mythen-list-grouped",
            all(
                LangChoice::En,
                ThemeChoice::Mythen,
                LibView::List,
                true,
                false,
            ),
        ),
        (
            "windows-nacht-list-ungrouped",
            all(
                LangChoice::Windows,
                ThemeChoice::Nacht,
                LibView::List,
                false,
                false,
            ),
        ),
    ]
}

/// Files that are not the canonical form (an older or hand-edited file) but still read: the
/// fields that are missing are their defaults. `(name, bytes, what it reads as)`.
fn forgiving() -> Vec<(&'static str, &'static str, Settings)> {
    vec![
        ("only-format.json", r#"{"format":1}"#, Settings::default()),
        (
            "some-fields.json",
            r#"{"format":1,"language":"de","grouped":false}"#,
            Settings {
                language: LangChoice::De,
                grouped: false,
                ..Settings::default()
            },
        ),
        (
            "pretty-and-reordered.json",
            "{\n  \"intro_seen\": true,\n  \"format\": 1,\n  \"theme\": \"nacht\"\n}\n",
            Settings {
                theme: ThemeChoice::Nacht,
                intro_seen: true,
                ..Settings::default()
            },
        ),
    ]
}

/// Files that read as the defaults and may be replaced (`Writable::Yes`): not format 1 in a form
/// this reader knows, nothing half-read.
fn broken() -> Vec<(&'static str, &'static str)> {
    vec![
        ("broken-not-json.json", "language=de\n"),
        ("broken-array.json", "[1]"),
        (
            "broken-unknown-field.json",
            r#"{"format":1,"language":"de","font":"C:\\x.ttf"}"#,
        ),
        (
            "broken-unknown-value.json",
            r#"{"format":1,"language":"fr"}"#,
        ),
        ("broken-wrong-type.json", r#"{"format":1,"grouped":"yes"}"#),
        ("broken-format-0.json", r#"{"format":0,"language":"de"}"#),
        ("broken-format-text.json", r#"{"format":"1"}"#),
        ("broken-no-format.json", r#"{"language":"de"}"#),
    ]
}

/// Files of a newer Rerun: the defaults for this session, never written over.
fn newer() -> Vec<(&'static str, &'static str)> {
    vec![
        (
            "newer-format-2.json",
            r#"{"format":2,"language":"de","accent":"blue"}"#,
        ),
        (
            "newer-format-huge.json",
            r#"{"format":123456789012345678901234567890}"#,
        ),
        ("newer-format-float.json", r#"{"format":2.0}"#),
    ]
}

#[test]
fn bless_frozen_settings() {
    let over = match std::env::var("RERUN_BLESS_FROZEN").ok().as_deref() {
        Some("1") => false,
        Some("overwrite") => {
            // Never in CI, and never once format 1 is released (ADR 0034 section 2).
            assert!(
                !FROZEN_1_RELEASED && std::env::var_os("CI").is_none(),
                "RERUN_BLESS_FROZEN=overwrite is refused: in CI, or after the first release, a                  frozen fixture is never replaced; add a new format version"
            );
            true
        }
        _ => return,
    };
    let put = |name: &str, bytes: &[u8]| {
        let p = dir().join(name);
        if p.exists() && !over {
            return;
        }
        std::fs::create_dir_all(dir()).unwrap();
        std::fs::write(p, bytes).unwrap();
    };
    for (n, s) in written() {
        put(&format!("{n}.json"), &encode(&s));
    }
    for (n, b, _) in forgiving() {
        put(n, b.as_bytes());
    }
    for (n, b) in broken().into_iter().chain(newer()) {
        put(n, b.as_bytes());
    }
}

#[test]
fn files_a_format_1_rerun_wrote_read_back_byte_for_byte() {
    for (n, want) in written() {
        let b = read(&format!("{n}.json"));
        let (got, w) = decode(&of(b.clone()));
        assert_eq!(
            got,
            want,
            "{}",
            changed(&format!("{n}.json reads as other settings"))
        );
        assert_eq!(
            w,
            Writable::Yes,
            "{}",
            changed(&format!("{n}.json is not writable"))
        );
        assert!(
            encode(&got) == b,
            "{}",
            changed(&format!("{n}.json does not encode back to its bytes"))
        );
    }
    // Every value of every field is in one of the files.
    let all: Vec<Settings> = written().into_iter().map(|(_, s)| s).collect();
    for l in [LangChoice::Windows, LangChoice::En, LangChoice::De] {
        assert!(
            all.iter().any(|s| s.language == l),
            "{}",
            changed(&format!("no file with language number {}", l.index()))
        );
    }
    for t in [ThemeChoice::Mythen, ThemeChoice::Nacht] {
        assert!(
            all.iter().any(|s| s.theme == t),
            "{}",
            changed("no file with a theme")
        );
    }
    for v in [LibView::List, LibView::Compact] {
        assert!(
            all.iter().any(|s| s.library == v),
            "{}",
            changed(&format!("no file with library number {}", v.index()))
        );
    }
    for b in [true, false] {
        assert!(
            all.iter().any(|s| s.grouped == b),
            "{}",
            changed("a value of grouped has no file")
        );
        assert!(
            all.iter().any(|s| s.intro_seen == b),
            "{}",
            changed("a value of intro_seen has no file")
        );
    }
}

#[test]
fn older_and_hand_edited_files_read_with_defaults_for_what_is_missing() {
    for (n, _, want) in forgiving() {
        let (got, w) = decode(&of(read(n)));
        assert_eq!(
            got,
            want,
            "{}",
            changed(&format!("{n} reads as other settings"))
        );
        assert_eq!(
            w,
            Writable::Yes,
            "{}",
            changed(&format!("{n} is not writable"))
        );
    }
}

#[test]
fn a_file_with_an_unknown_field_value_or_type_is_the_defaults_and_replaceable() {
    for (n, _) in broken() {
        let (got, w) = decode(&of(read(n)));
        assert_eq!(
            got,
            Settings::default(),
            "{}",
            changed(&format!("{n} was half-read"))
        );
        assert_eq!(
            w,
            Writable::Yes,
            "{}",
            changed(&format!("{n} is no longer replaceable"))
        );
    }
}

#[test]
fn a_newer_rerun_s_file_is_the_defaults_for_the_session_and_never_written_over() {
    for (n, _) in newer() {
        let (got, w) = decode(&of(read(n)));
        assert_eq!(
            got,
            Settings::default(),
            "{}",
            changed(&format!("{n} was half-read"))
        );
        assert_eq!(
            w,
            Writable::SessionOnly,
            "{}",
            changed(&format!("{n} may be written over"))
        );
    }
}
