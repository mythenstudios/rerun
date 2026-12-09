//! The Steam launch option, frozen (R5, ADR 0034): the shim reads exactly what Rerun showed the
//! user to paste. `tests/fixtures/launch-option/frozen-1/option.txt` is that text for game 220
//! (`"<install>\rerun-launch.exe" --profile <32 hex> %command%`); Steam replaces `%command%` with
//! the game's command, and the shim's own command line parser must still take it apart.

#![expect(
    clippy::disallowed_methods,
    reason = "test: reads a repository fixture"
)]

use rerun_proto::profile::ProfileId;

use crate::cmdline;

fn read(name: &str) -> String {
    let p = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../tests/fixtures/launch-option/frozen-1")
        .join(name);
    std::fs::read_to_string(&p).unwrap_or_else(|e| {
        panic!(
            "format change: {} is missing ({e}). A frozen format-1 fixture no longer reads; add \
             a new format version instead of changing format 1 (docs/adr/0034-format-freeze.md).",
            p.display()
        )
    })
}

#[test]
fn the_shim_takes_apart_the_launch_option_a_user_pasted() {
    let option = read("option.txt");
    let id = read("profile-id-220.txt");
    let id = id.trim_end();
    assert!(
        option.trim_end().ends_with(" %command%"),
        "format change: the option ends in %command%"
    );
    let steam = r#""D:\SteamLibrary\steamapps\common\G\FFLauncher.exe" -skipintro"#;
    let line: Vec<u16> = option
        .trim_end()
        .replace("%command%", steam)
        .encode_utf16()
        .collect();
    let c = cmdline::parse(&line).unwrap_or_else(|e| {
        panic!(
            "format change: the shim no longer takes the frozen launch option ({e:?}). A frozen \
             format-1 fixture no longer reads; add a new format version instead of changing \
             format 1 (docs/adr/0034-format-freeze.md)."
        )
    });
    let token = String::from_utf16(c.token).unwrap();
    assert_eq!(
        token, id,
        "format change: the profile token of the launch option"
    );
    assert_eq!(ProfileId::from_hex(&token).unwrap().to_string(), id);
    assert_eq!(
        String::from_utf16(c.app).unwrap(),
        r"D:\SteamLibrary\steamapps\common\G\FFLauncher.exe",
        "format change: Steam's first argument"
    );
    assert_eq!(String::from_utf16(c.tail).unwrap(), steam);
    assert_eq!(
        String::from_utf16(c.parameters.unwrap()).unwrap(),
        "-skipintro"
    );
}
