//! RP: the rules of `policy::registry` against the fake (ADR 0018, amendment P2-9).

use std::cell::Cell;
use std::thread::LocalKey;

use super::*;
use crate::sys::fake::FakeSystem;
use crate::sys::registry::{RegistryWrite, reg_type};

fn seg(s: &str) -> AsciiSeg {
    AsciiSeg::parse(s).unwrap()
}

fn game(vendor: &str, product: &str) -> Result<GameKey, RegPolicyError> {
    GameKey::new(AsciiSeg::parse(vendor)?, AsciiSeg::parse(product)?, vec![])
}

fn value(name: &str) -> AllowedValue {
    RegPolicy
        .check(
            &RegSlot::GameValue {
                key: game("Ubisoft", "AC").unwrap(),
                name: AsciiName::parse(name).unwrap(),
            },
            &[],
        )
        .unwrap()
}

fn hkcu(p: &str) -> RegKey {
    RegKey::new(Hive::CurrentUser, RegView::Native, p)
}

fn is_denied<T: fmt::Debug>(r: Result<T, RegPolicyError>) -> bool {
    matches!(r, Err(RegPolicyError::Denied { .. }))
}

/// The rule table (RP); a function so the controls K-R6 run the same checks.
fn rp_table() -> Result<(), String> {
    let fail = |what: &str| Err(format!("RP: {what}"));
    // The vendor deny list, folded; G1 adds Khronos.
    for v in [
        "Microsoft",
        "microsoft",
        "MICROSOFT",
        "Wow6432Node",
        "WOW6432NODE",
        "Classes",
        "Policies",
        "Clients",
        "RegisteredApplications",
        "AppDataLow",
        "Valve",
        "VALVE",
        "Rerun",
        "rerun",
        "Mythen Studios",
        "mythen studios",
        "Khronos",
        "KHRONOS",
    ] {
        if !is_denied(game(v, "Product")) {
            return fail(&format!("vendor {v} is denied"));
        }
    }
    if game("Ubisoft", "Assassin's Creed").is_err() {
        return fail("a plain vendor is allowed");
    }
    // Segment rules.
    if AsciiSeg::parse(&"a".repeat(64)).is_err() {
        return fail("64 characters are allowed");
    }
    for bad in [
        String::new(),
        "a".repeat(65),
        r"a\b".into(),
        " a".into(),
        "a ".into(),
        "ä".into(),
        "a\u{7}".into(),
        "a\tb".into(),
    ] {
        if AsciiSeg::parse(&bad).is_ok() {
            return fail(&format!("segment {bad:?} is refused"));
        }
    }
    let four = vec![seg("a"), seg("b"), seg("c"), seg("d")];
    let mut five = four.clone();
    five.push(seg("e"));
    if GameKey::new(seg("V"), seg("P"), four).is_err()
        || GameKey::new(seg("V"), seg("P"), five).is_ok()
    {
        return fail("at most 4 segments below the product");
    }
    // Value names: 0 to 128, printable ASCII, no `\ / : %` (G1).
    for ok in [String::new(), "a".repeat(128), "Lang".into()] {
        if AsciiName::parse(&ok).is_err() {
            return fail(&format!("name {ok:?} is allowed"));
        }
    }
    for bad in [
        "a".repeat(129),
        r"C:\Games\x\layer.json".into(),
        "a/b".into(),
        "a:b".into(),
        "%TEMP%".into(),
        "ä".into(),
        " a".into(),
    ] {
        if AsciiName::parse(&bad).is_ok() {
            return fail(&format!("name {bad:?} is refused"));
        }
    }
    // Types and limits of new values; REG_BINARY is not written (user decision).
    let v = value("Lang");
    let p = RegPolicy;
    for ok in [
        RegValue::Dword(1),
        RegValue::Qword(u64::MAX),
        RegValue::String("x".repeat(1_024)),
        RegValue::String(String::new()),
        RegValue::String("de-CH, mode 2 (fast)".into()),
    ] {
        if p.check_new(&v, &ok).is_err() {
            return fail(&format!("{ok} is allowed"));
        }
    }
    for bad in [
        RegValue::String("x".repeat(1_025)),
        RegValue::String("a\nb".into()),
        RegValue::String(r"C:\Games\x.dll".into()),
        RegValue::String("%APPDATA%".into()),
        RegValue::String("a/b".into()),
        RegValue::String("a:b".into()),
        // Best-fit characters an ANSI reader turns into `\ : % /`, bidi, format, non-ASCII.
        RegValue::String("C\u{FF1A}\u{FF3C}x".into()),
        RegValue::String("a\u{FF3C}b".into()),
        RegValue::String("\u{FF05}TEMP\u{FF05}".into()),
        RegValue::String("a\u{FF0F}b".into()),
        RegValue::String("a\u{2215}b".into()),
        RegValue::String("a\u{202E}b".into()),
        RegValue::String("a\u{2028}b".into()),
        RegValue::String("caf\u{E9}".into()),
        RegValue::Binary(vec![]),
        RegValue::Binary(vec![1; 16]),
        RegValue::ExpandString("x".into()),
        RegValue::MultiString(vec!["x".into()]),
        RegValue::decode(reg_type::REG_LINK, &[0x61, 0]),
        RegValue::decode(reg_type::REG_NONE, &[1]),
    ] {
        if !is_denied(p.check_new(&v, &bad)) {
            return fail(&format!("{bad} is refused"));
        }
    }
    Ok(())
}

#[test]
fn rp_the_rule_table_holds() {
    rp_table().unwrap();
}

/// K-R6: an unfolded deny list, or the content rule switched off, fails the table.
#[test]
fn rp_catches_an_unfolded_deny_list_or_a_missing_content_rule() {
    let knobs: [(&str, &'static LocalKey<Cell<bool>>, &str); 2] = [
        (
            "unfolded deny list",
            &KNOB_UNFOLDED_DENY,
            "vendor microsoft",
        ),
        ("no content rule", &KNOB_NO_CONTENT_RULE, "is refused"),
    ];
    for (what, knob, at) in knobs {
        knob.with(|k| k.set(true));
        let r = rp_table();
        knob.with(|k| k.set(false));
        let e = r.expect_err(what);
        assert!(e.contains(at), "{what}: {e}");
    }
}

/// What a failed pin of the frozen format-1 location rules tells the developer.
const FROZEN: &str = "the location rules of wire format 1 are frozen (ADR 0018 amendment S1): \
                      a recorded head of format 1 is read by them, so never edit them; tighten \
                      LocationRules::CURRENT instead, and a looser rule or another fixed key \
                      needs a new plan and journal format with its own frozen set";

/// A `GameValue` slot on the wire.
fn wire(vendor: &str, product: &str, rest: &[&str], name: &str) -> Result<RegSlot, String> {
    let j = serde_json::json!({"game_value": {
        "vendor": vendor, "product": product, "rest": rest, "name": name
    }});
    serde_json::from_value::<RegSlot>(j).map_err(|e| e.to_string())
}

/// S1-P (the location half): the rules a slot is read from the wire by, pinned as data and as
/// decisions through the wire (the form shared with the current rules included).
#[test]
fn s1_p_the_location_rules_of_format_1_are_frozen() {
    assert_eq!(
        crate::plan::FORMAT,
        1,
        "{FROZEN}: the wire reads only format 1"
    );
    assert_eq!(
        LocationRules::FORMAT_1,
        LocationRules {
            vendor_deny: &[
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
            ],
            max_segment: 64,
            max_rest: 4,
            max_name: 128,
            not_in_name: &['\\', '/', ':', '%'],
        },
        "{FROZEN}"
    );
    // The fixed keys and anchors of the slots are defined by the format.
    assert_eq!(
        (
            LAYERS,
            LAYERS_ANCHOR,
            GPU_PREFERENCES,
            GPU_PREFERENCES_ANCHOR,
            GAME_ANCHOR
        ),
        (
            r"Software\Microsoft\Windows NT\CurrentVersion\AppCompatFlags\Layers",
            4,
            r"Software\Microsoft\DirectX\UserGpuPreferences",
            2,
            1
        ),
        "{FROZEN}"
    );
    // Decisions through the wire, read with the frozen rules (also while a tightened current
    // set is in force, R-L9).
    let a64 = "a".repeat(64);
    let n128 = "n".repeat(128);
    let ok: [(&str, &str, Vec<&str>, &str); 6] = [
        ("Ubisoft", "Assassin's Creed", vec![], "Lang"),
        (&a64, &a64, vec![a64.as_str(), "b", "c", "d"], ""),
        ("V", "P", vec![], &n128),
        ("Vendor ~!#", "P", vec!["a b"], "x=y; (1)"),
        ("Microsoft2", "P", vec![], "x"),
        ("Mythen", "Studios", vec![], "x"),
    ];
    let checked = |knob: Option<LocationRules>| {
        KNOB_LOCATION.with(|c| c.set(knob));
        for (v, p, r, n) in &ok {
            assert!(
                wire(v, p, r, n).is_ok(),
                "{FROZEN}: {v}\\{p}\\{r:?} @ {n:?}"
            );
        }
        let a65 = "a".repeat(65);
        let n129 = "n".repeat(129);
        let mut bad: Vec<(&str, &str, Vec<&str>, &str)> = vec![
            ("", "P", vec![], "x"),
            (&a65, "P", vec![], "x"),
            ("V", "P", vec!["a", "b", "c", "d", "e"], "x"),
            ("V", "P", vec![], &n129),
            ("V", r"P\Q", vec![], "x"),
            (" V", "P", vec![], "x"),
            ("V ", "P", vec![], "x"),
            ("V\u{e4}", "P", vec![], "x"),
            ("V", "P", vec!["a\tb"], "x"),
            ("V", "P", vec![], "a/b"),
            ("V", "P", vec![], "a:b"),
            ("V", "P", vec![], "%TEMP%"),
            ("V", "P", vec![], r"a\b"),
            ("V", "P", vec![], " a"),
        ];
        let folded: Vec<String> = FORMAT_1_VENDOR_DENY
            .iter()
            .flat_map(|d| [d.to_string(), d.to_lowercase(), d.to_uppercase()])
            .collect();
        for d in &folded {
            bad.push((d.as_str(), "P", vec![], "x"));
        }
        for (v, p, r, n) in &bad {
            assert!(
                wire(v, p, r, n).is_err(),
                "{FROZEN}: {v}\\{p}\\{r:?} @ {n:?}"
            );
        }
        KNOB_LOCATION.with(|c| c.set(None));
    };
    checked(None);
    // The tightest current set the fields can express changes no decision of the wire.
    checked(Some(LocationRules {
        vendor_deny: &["Ubisoft", "V", "Vendor ~!#", "Microsoft2", "Mythen", "a"],
        max_segment: 1,
        max_rest: 0,
        max_name: 0,
        not_in_name: &['\\', '/', ':', '%', 'L', 'n', 'x'],
    }));
}

/// S1-N: the current location rules are never looser than the frozen ones (a looser rule
/// needs a new format); the predicate catches each way of being looser (control) and accepts
/// a stricter set and another spelling of a denied vendor.
#[test]
fn s1_n_the_current_location_rules_are_no_looser_than_format_1() {
    let f1 = LocationRules::FORMAT_1;
    assert!(
        LocationRules::CURRENT.no_looser_than(&f1),
        "{FROZEN}: CURRENT is looser"
    );
    let looser = [
        LocationRules {
            vendor_deny: &FORMAT_1_VENDOR_DENY[1..],
            ..f1
        },
        LocationRules {
            max_segment: 65,
            ..f1
        },
        LocationRules { max_rest: 5, ..f1 },
        LocationRules {
            max_name: 129,
            ..f1
        },
        LocationRules {
            not_in_name: &['\\', '/', ':'],
            ..f1
        },
    ];
    for l in looser {
        assert!(!l.no_looser_than(&f1), "{l:?}");
    }
    let stricter = LocationRules {
        vendor_deny: &[
            "microsoft",
            "CLASSES",
            "Policies",
            "Wow6432Node",
            "Clients",
            "RegisteredApplications",
            "AppDataLow",
            "Valve",
            "Rerun",
            "Mythen Studios",
            "Khronos",
            "Acme",
        ],
        max_segment: 32,
        max_rest: 2,
        max_name: 64,
        not_in_name: &['\\', '/', ':', '%', '*'],
    };
    assert!(stricter.no_looser_than(&f1));
}

/// A tightened current set refuses through the constructors and [`RegSlot::meets`], while the
/// wire still reads the slot (the two sets are independent).
#[test]
fn s1_c_the_current_rules_refuse_what_the_wire_still_reads() {
    let tight = LocationRules {
        max_rest: 0,
        ..LocationRules::FORMAT_1
    };
    let slot = wire("V", "P", &["Sub"], "x").unwrap();
    KNOB_LOCATION.with(|c| c.set(Some(tight)));
    let wired = wire("V", "P", &["Sub"], "x");
    let made = GameKey::new(seg("V"), seg("P"), vec![seg("Sub")]);
    let current = slot.meets(&current_location());
    let frozen = slot.meets(&LocationRules::FORMAT_1);
    KNOB_LOCATION.with(|c| c.set(None));
    assert_eq!(wired.as_ref(), Ok(&slot));
    assert!(is_denied(made));
    assert!(is_denied(current));
    assert_eq!(frozen, Ok(()));
}

#[test]
fn compat_layers_name_the_executable_in_its_root() {
    let roots = [
        RootPath::new(r"D:\Games\X").unwrap(),
        RootPath::new(r"e:/Lib/steamapps/common/Y").unwrap(),
    ];
    let slot = |root: u16, exe: &str| RegSlot::CompatLayers {
        root: RootIx(root),
        exe: RelPath::parse(exe).unwrap(),
    };
    let v = RegPolicy.check(&slot(0, r"bin\game.exe"), &roots).unwrap();
    assert_eq!(v.name(), r"D:\Games\X\bin\game.exe");
    assert_eq!(v.key().key(), &hkcu(LAYERS));
    let v = RegPolicy.check(&slot(1, "y.exe"), &roots).unwrap();
    assert_eq!(v.name(), r"E:\Lib\steamapps\common\Y\y.exe");
    assert!(!v.name().starts_with(r"\\?\"));
    assert_eq!(
        RegPolicy.check(&slot(2, "y.exe"), &roots),
        Err(RegPolicyError::UnknownRoot(2))
    );
    // New values wait for compat_layer (P2-11).
    assert!(matches!(
        RegPolicy.check_new(&v, &RegValue::String("~ WIN7RTM".into())),
        Err(RegPolicyError::Unsupported(_))
    ));
    // A value name longer than the registry allows is refused.
    assert!(exe_name_fits(&"a".repeat(MAX_VALUE_NAME_UTF16)).is_ok());
    assert!(is_denied(exe_name_fits(
        &"a".repeat(MAX_VALUE_NAME_UTF16 + 1)
    )));
}

fn gpu_slot() -> AllowedValue {
    RegPolicy
        .check(
            &RegSlot::GpuPreference {
                root: RootIx(0),
                exe: RelPath::parse(r"bin\g.exe").unwrap(),
            },
            &[RootPath::new(r"D:\G").unwrap()],
        )
        .unwrap()
}

/// P4-11: the `UserGpuPreferences` slot is released: its key, anchor and value name like a
/// `CompatLayers` value; shared keys; never set as a whole. `HKLM` still needs the helper.
#[test]
fn gpu_preference_slot_and_hklm_needs_the_helper() {
    let v = gpu_slot();
    assert_eq!(
        v.key().key(),
        &hkcu(r"Software\Microsoft\DirectX\UserGpuPreferences")
    );
    assert_eq!(v.name(), r"D:\G\bin\g.exe");
    assert!(v.shared_keys());
    assert!(!value("Lang").shared_keys());
    assert!(is_denied(
        RegPolicy.check_new(&v, &RegValue::String("GpuPreference=2;".into()))
    ));
    // Tokens and preferences do not cross slots.
    assert!(is_denied(RegPolicy.check_pref(
        &value("Lang"),
        None,
        GpuPref::HighPerformance
    )));
    assert!(is_denied(RegPolicy.check_tokens(
        &v,
        None,
        &[TokenName::parse("HIGHDPIAWARE").unwrap()]
    )));
    // An unknown root is refused like for every slot.
    assert!(matches!(
        RegPolicy.check(
            &RegSlot::GpuPreference {
                root: RootIx(1),
                exe: RelPath::parse("g.exe").unwrap(),
            },
            &[RootPath::new(r"D:\G").unwrap()],
        ),
        Err(RegPolicyError::UnknownRoot(1))
    ));
    assert!(matches!(
        AllowedKey::new(Hive::LocalMachine, r"SOFTWARE\Rerun", 1),
        Err(RegPolicyError::NeedsHelper(_))
    ));
}

/// P4-11: `DirectX` and `UserGpuPreferences` may be created below `Software\Microsoft`;
/// `set_pref` forms the value itself and checks it again, `unset_pref` takes back only Rerun's
/// pair and deletes a value without a pair left; both refuse a value that changed.
#[test]
fn the_writer_sets_and_unsets_only_rerun_s_pair() {
    let ms = hkcu(r"Software\Microsoft");
    let sys = FakeSystem::builder().key(ms.clone()).build().unwrap();
    let w = RegPolicy.writer(&sys);
    let v = gpu_slot();
    let k = v.key();
    let missing = w.missing_keys(k).unwrap();
    assert_eq!(
        missing,
        [ms.join("DirectX"), ms.join(r"DirectX\UserGpuPreferences")]
    );
    assert_eq!(
        w.create_key(&ms, k).unwrap_err().kind,
        SysErrorKind::InvalidPath
    );
    for m in &missing {
        assert!(w.create_key(m, k).unwrap());
    }
    let hp = GpuPref::HighPerformance;
    w.set_pref(&v, None, hp).unwrap();
    let new = RegValue::String("GpuPreference=2;".into());
    assert_eq!(w.get(&v).unwrap(), Some(new.clone()));
    // Set again: the preference is there already.
    assert!(matches!(
        w.set_pref(&v, Some(&new), hp),
        Err(RegWriteError::Policy(RegPolicyError::Denied { .. }))
    ));
    // Another type is never merged.
    assert!(matches!(
        w.set_pref(&v, Some(&RegValue::Dword(2)), hp),
        Err(RegWriteError::Policy(_))
    ));
    // Windows added a pair: only Rerun's pair goes, the rest stays.
    let drifted = RegValue::String("AutoHDREnable=0;GpuPreference=2;".into());
    w.restore(&v, &new, Some(&drifted)).unwrap();
    assert!(!w.unset_pref(&v, &drifted, hp, None).unwrap());
    let rest = RegValue::String("AutoHDREnable=0;".into());
    assert_eq!(w.get(&v).unwrap(), Some(rest.clone()));
    // Nothing of Rerun's left: refused, nothing written.
    assert!(w.unset_pref(&v, &rest, hp, None).is_err());
    // A value with only Rerun's pair and no old value is deleted.
    w.restore(&v, &rest, Some(&new)).unwrap();
    assert!(w.unset_pref(&v, &new, hp, None).unwrap());
    assert_eq!(w.get(&v).unwrap(), None);
    // A stale `expected` is a mismatch.
    assert_eq!(
        match w.set_pref(&v, Some(&rest), hp) {
            Err(RegWriteError::Sys(e)) => e.kind,
            other => panic!("{other:?}"),
        },
        SysErrorKind::Mismatch
    );
    // The shared keys are left for the caller (exec deletes them only when empty).
    w.delete_empty_key(&ms.join(r"DirectX\UserGpuPreferences"), k)
        .unwrap();
    w.delete_empty_key(&ms.join("DirectX"), k).unwrap();
}

/// `missing_keys` lists only the keys below the anchor, top-down; `create_key` and
/// `delete_empty_key` refuse a key at or above the anchor or outside the allowed key.
#[test]
fn the_writer_creates_and_deletes_only_below_the_anchor() {
    let cv = hkcu(r"Software\Microsoft\Windows NT\CurrentVersion");
    let sys = FakeSystem::builder().key(cv.clone()).build().unwrap();
    let w = RegPolicy.writer(&sys);
    let roots = [RootPath::new(r"D:\G").unwrap()];
    let layers = RegPolicy
        .check(
            &RegSlot::CompatLayers {
                root: RootIx(0),
                exe: RelPath::parse("g.exe").unwrap(),
            },
            &roots,
        )
        .unwrap();
    let k = layers.key();
    let missing = w.missing_keys(k).unwrap();
    assert_eq!(
        missing,
        [cv.join("AppCompatFlags"), cv.join(r"AppCompatFlags\Layers")]
    );
    for m in &missing {
        assert!(w.create_key(m, k).unwrap());
    }
    assert!(w.missing_keys(k).unwrap().is_empty());
    for bad in [
        cv.clone(),
        hkcu("Software"),
        hkcu(""),
        hkcu(r"Software\Other\X"),
    ] {
        assert_eq!(
            w.create_key(&bad, k).unwrap_err().kind,
            SysErrorKind::InvalidPath,
            "{bad}"
        );
        assert_eq!(
            w.delete_empty_key(&bad, k).unwrap_err().kind,
            SysErrorKind::InvalidPath,
            "{bad}"
        );
    }
    // A game key may be created from `<Vendor>` down.
    let g = value("Lang");
    assert_eq!(
        w.missing_keys(g.key()).unwrap(),
        [hkcu(r"Software\Ubisoft"), hkcu(r"Software\Ubisoft\AC")]
    );
    w.delete_empty_key(&cv.join(r"AppCompatFlags\Layers"), k)
        .unwrap();
    w.flush().unwrap();
}

/// `set` checks the new value again; `restore` writes back exactly what was there, also a
/// value no `set` may write, and deletes for `None`.
#[test]
fn set_checks_the_new_value_and_restore_does_not() {
    let key = hkcu(r"Software\Ubisoft\AC");
    let raw = RegValue::decode(reg_type::REG_BINARY, &[1, 2, 3]);
    let sys = FakeSystem::builder()
        .value(key.clone(), "Blob", raw.clone())
        .build()
        .unwrap();
    let w = RegPolicy.writer(&sys);
    let blob = value("Blob");
    assert!(matches!(
        w.set(&blob, Some(&raw), &RegValue::Binary(vec![9])),
        Err(RegWriteError::Policy(RegPolicyError::Denied { .. }))
    ));
    w.set(&blob, Some(&raw), &RegValue::Dword(7)).unwrap();
    assert_eq!(w.get(&blob).unwrap(), Some(RegValue::Dword(7)));
    w.restore(&blob, &RegValue::Dword(7), Some(&raw)).unwrap();
    assert_eq!(w.get(&blob).unwrap(), Some(raw.clone()));
    // A restore of a value someone changed meanwhile is refused.
    assert_eq!(
        w.restore(&blob, &RegValue::Dword(7), None)
            .unwrap_err()
            .kind,
        SysErrorKind::Mismatch
    );
    w.restore(&blob, &raw, None).unwrap();
    assert_eq!(w.get(&blob).unwrap(), None);
    assert_eq!(
        sys.fake_registry().key_state(&key).unwrap(),
        KeyState::Present {
            values: 0,
            subkeys: 0
        }
    );
}

/// P3-6 (security review N-2): the "all users" read names only a compatibility-layer value;
/// another slot is an error, never "absent", and a present `HKLM` value is read in its view.
#[test]
fn machine_layers_reads_only_a_compat_layers_slot() {
    use crate::sys::registry::{Hive, RegView};
    let key = RegKey::new(Hive::LocalMachine, RegView::Wow32, LAYERS);
    let sys = FakeSystem::builder()
        .value(key, r"D:\G\g.exe", RegValue::String("~ X".into()))
        .build()
        .unwrap();
    let r = RegPolicy.reader(&sys);
    let e = r.machine_layers(&value("V"), RegView::Native).unwrap_err();
    assert_eq!(e.kind, crate::sys::SysErrorKind::Unsupported, "{e}");
    let layers = RegPolicy
        .check(
            &RegSlot::CompatLayers {
                root: RootIx(0),
                exe: RelPath::parse("g.exe").unwrap(),
            },
            &[RootPath::new(r"D:\G").unwrap()],
        )
        .unwrap();
    assert_eq!(
        r.machine_layers(&layers, RegView::Wow32).unwrap(),
        Some(RegValue::String("~ X".into()))
    );
    assert_eq!(r.machine_layers(&layers, RegView::Native).unwrap(), None);
}
