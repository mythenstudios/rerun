//! Start-time guard (P5-5 preparation): the window with its six embedded fonts is created,
//! shown and drawn once, headless through Slint's software renderer (no winit window, no
//! system access beyond reading the installed fonts). It measured about 5 ms to the first frame
//! and about 25 ms with a library page of mixed scripts (Latin, CJK, Cyrillic, Hangul, symbols,
//! which also takes the system font fallback), in a `ci` build on the developer machine, with
//! or without the fonts within 12 ms of each other. The bound is generous (the user's report of
//! 1.6 s to the first window was never in this part): it catches a font registration or a
//! fallback that starts to scan the system fonts or to shape everything again. The dialogs of
//! the download (P5-5b) and the wait for the UAC dialog (P5-5c) are drawn too, and the settings
//! page in each theme and in Windows' high contrast (P5-10c, TH3).

use std::rc::Rc;
use std::time::{Duration, Instant};

use slint::ComponentHandle as _;
use slint::Model as _;
use slint::platform::software_renderer::{MinimalSoftwareWindow, RepaintBufferType, Rgb565Pixel};
use slint::platform::{Platform, WindowAdapter};

use super::download::download_data;
use super::generated::AppliedData;
use super::generated::LicenceData;
use super::store_data;
use super::write::dialog_data;
use super::write::uac_data;
use super::{
    AppWindow, BadgeData, RowData, SectionData, Str, ThemeChoice, model, set_strings, set_theme,
    theme,
};
use crate::text::{Lang, Sym};
use crate::theme::{Rgb, SysColors};
use crate::vm::{
    Badge, LaunchVm, Names, PackageState, TxnCardVm, Value, consent, failed, progress, store,
    store_dialog, uac_wait,
};
use rerun_core::catalog::model::Tier;
use rerun_core::elevate::{PromptKind, PromptState};
use rerun_core::flow::{DownloadNeed, FetchError, NeedState, PackageNeed};
use rerun_core::flow::{RemovePreview, StoreView, StoredPackage, StoredState};

struct Headless(Rc<MinimalSoftwareWindow>);

impl Platform for Headless {
    fn create_window_adapter(&self) -> Result<Rc<dyn WindowAdapter>, slint::PlatformError> {
        Ok(self.0.clone())
    }
}

const WIDTH: u32 = 1280;
const HEIGHT: u32 = 800;

/// The library page with names of several scripts and every status symbol.
fn rows() -> Vec<RowData> {
    let names = [
        "Mafia II",
        "ゲーム 日本語",
        "Игра Кириллица",
        "Game™ ® – “quoted”",
        "한국어 게임",
        "Ünïcödé Ångström",
    ];
    let symbols = ["■", "□", "◆", "—"];
    (0..60usize)
        .map(|i| RowData {
            app_id: i32::try_from(i).unwrap_or(0),
            name: names[i % names.len()].into(),
            detail: "C:/Games/Alpha — 1.2 GB".into(),
            exe: "game.exe".into(),
            badge: BadgeData {
                sym: symbols[i % symbols.len()].into(),
                word: "applied".into(),
                quiet: false,
            },
        })
        .collect()
}

/// The only test that installs a Slint platform: the platform is one per process.
#[test]
fn the_window_draws_its_first_frames_fast() {
    let start = Instant::now();
    let window = MinimalSoftwareWindow::new(RepaintBufferType::NewBuffer);
    slint::platform::set_platform(Box::new(Headless(window.clone()))).unwrap();
    let ui = AppWindow::new().unwrap();
    let created = start.elapsed();
    set_theme(&ui, &theme::tokens(ThemeChoice::default(), None));
    set_strings(&ui, Lang::En);
    window.set_size(slint::PhysicalSize::new(WIDTH, HEIGHT));
    ui.show().unwrap();
    let buf = std::cell::RefCell::new(vec![Rgb565Pixel(0); (WIDTH * HEIGHT) as usize]);
    let draw = || {
        let mut drawn = false;
        window.draw_if_needed(|r| {
            r.render(&mut buf.borrow_mut(), WIDTH as usize);
            drawn = true;
        });
        drawn
    };
    assert!(draw(), "the first frame is drawn");
    let first = start.elapsed();
    ui.set_sections(model(vec![SectionData {
        title: "Section".into(),
        rows: model(rows()),
    }]));
    assert!(draw(), "the page with rows is drawn");
    let with_rows = start.elapsed();
    // The download dialogs (P5-5b) draw in the one dialog: consent, progress (no confirm button,
    // a cancel that waits), failure.
    let need = PackageNeed {
        id: "fix-pack".to_owned(),
        name: "Fix pack".to_owned(),
        version: "1.0".to_owned(),
        license: "MIT".to_owned(),
        tier: Tier::Established,
        repo: Some("https://github.com/owner/fix-pack".to_owned()),
        page: None,
        downloads: vec![DownloadNeed {
            arch: None,
            url: "https://github.com/owner/fix-pack/releases/download/v1.0/fix-pack.zip".to_owned(),
            host: "github.com".to_owned(),
            sha256: "ab".repeat(32),
        }],
        state: NeedState::Missing,
    };
    let needs = [need];
    // What the window drew, as one number: a binding that is wrong draws another picture.
    let picture = || {
        buf.borrow().iter().fold(0u64, |a, p| {
            a.wrapping_mul(1_000_003).wrapping_add(u64::from(p.0))
        })
    };
    let closed = picture();
    ui.set_dialog(download_data(&consent(1, "fix-pack", &needs, 1, Lang::De)));
    ui.set_dialog_open(true);
    assert!(draw(), "the consent dialog is drawn");
    let d = ui.get_dialog();
    assert_eq!(d.kind, 2);
    assert!(!d.no_confirm && d.can_confirm && d.confirm == "Herunterladen");
    assert_eq!(d.ops.row_count(), 1);
    let consent_pic = picture();
    assert_ne!(consent_pic, closed, "the open dialog changes the picture");
    let reading = [PackageState::Reading {
        read: 1_300_000,
        announced: Some(3_250_000),
    }];
    ui.set_dialog(download_data(&progress(
        1,
        "fix-pack",
        &needs,
        &reading,
        1,
        true,
        Lang::En,
    )));
    assert!(draw(), "the progress dialog is drawn");
    let d = ui.get_dialog();
    assert!(d.no_confirm && d.cancel_disabled && d.cancel_label == "Cancelling ...");
    let progress_pic = picture();
    assert_ne!(
        progress_pic, consent_pic,
        "progress looks other than consent"
    );
    ui.set_dialog(download_data(&failed(
        1,
        "fix-pack",
        &needs,
        &reading,
        &FetchError::NoIndex,
        2,
        Lang::En,
    )));
    assert!(draw(), "the failure dialog is drawn");
    let d = ui.get_dialog();
    assert!(d.no_confirm && !d.cancel_disabled, "no retry for NoIndex");
    let failed_pic = picture();
    assert_ne!(
        failed_pic, progress_pic,
        "failure looks other than progress"
    );
    // The wait for the UAC dialog (P5-5c): the same dialog without any button.
    let state = PromptState {
        kind: PromptKind::Credentials,
        secure_desktop: Some(false),
        signed_only: false,
    };
    ui.set_dialog(uac_data(&uac_wait(&state, Lang::De)));
    assert!(draw(), "the wait for Windows is drawn");
    let d = ui.get_dialog();
    assert!(d.kind == 3 && d.no_confirm && d.no_cancel);
    assert_eq!(d.title, "Warte auf Windows-Bestätigung (UAC) ...");
    assert_eq!(
        d.notes.row_count(),
        3,
        "credentials, not secure, the taskbar"
    );
    assert_ne!(picture(), failed_pic, "the wait looks other than a failure");
    // The packages group of the settings and its removal dialog (P5-8b-3): a package row, the
    // folded list of its files, and the open list.
    ui.set_dialog_open(false);
    let pkg = StoredPackage {
        id: "fix-pack".to_owned(),
        version: "1.0".to_owned(),
        name: Some("Fix pack".to_owned()),
        in_index: true,
        state: StoredState::Unpacked,
        files: 1,
        paths: vec!["fix.dll".to_owned()],
        bytes: 1_500_000,
        archives: vec!["ab".repeat(32)],
        used_by: Vec::new(),
        keep: None,
    };
    let view = StoreView {
        packages: vec![pkg.clone()],
        loose_archives: Vec::new(),
        leftovers: (0, 0),
        foreign: Vec::new(),
    };
    ui.set_page(4);
    assert!(draw(), "the settings page is drawn");
    let settings_before = picture();
    ui.set_store(store_data(&store(&view, &Names::new(), Lang::De)));
    assert!(draw(), "the packages group is drawn");
    assert_eq!(ui.get_store().rows.row_count(), 1);
    let row = ui.get_store().rows.row_data(0).unwrap();
    assert_eq!(
        (row.title.as_str(), row.remove_label.as_str()),
        ("Fix pack", "Entfernen\u{2026}")
    );
    assert!(row.can_remove);
    assert_ne!(
        picture(),
        settings_before,
        "the packages change the settings page"
    );
    let preview = RemovePreview {
        remove: vec![pkg],
        loose_archives: Vec::new(),
        leftovers: (0, 0),
        stays: Vec::new(),
        bytes: 1_500_000,
    };
    ui.set_dialog(dialog_data(&store_dialog(
        &preview,
        &Names::new(),
        false,
        1,
        Lang::De,
    )));
    ui.set_dialog_open(true);
    assert!(draw(), "the removal dialog is drawn");
    let d = ui.get_dialog();
    assert_eq!(d.kind, 6);
    assert!(d.can_confirm && !d.no_confirm);
    assert_eq!(d.lists.row_count(), 2, "the packages and the folded files");
    let files = d.lists.row_data(1).unwrap();
    assert!(!files.show.is_empty() && !files.hide.is_empty());
    assert_eq!(files.lines.row_count(), 2, "the file and the archive");
    ui.set_dialog_open(false);
    // TH3: the settings page in Nacht and in Windows' high contrast ("Night sky"): each draws
    // another picture, and the theme choice is off while high contrast is on.
    assert!(draw(), "the settings page again");
    let mythen = picture();
    assert_eq!(ui.get_theme_choice(), 0);
    set_theme(&ui, &theme::tokens(ThemeChoice::Nacht, None));
    ui.set_theme_choice(1);
    assert!(draw(), "Nacht is drawn");
    let nacht = picture();
    assert_ne!(nacht, mythen, "Nacht looks other than Mythen");
    let night_sky = SysColors {
        window: Rgb(0, 0, 0),
        window_text: Rgb(0xff, 0xff, 0xff),
        highlight: Rgb(0x8e, 0xe3, 0xf0),
        highlight_text: Rgb(0x26, 0x3b, 0x50),
        gray_text: Rgb(0xa6, 0xa6, 0xa6),
    };
    set_theme(&ui, &theme::tokens(ThemeChoice::Nacht, Some(&night_sky)));
    ui.set_high_contrast(true);
    assert!(draw(), "high contrast is drawn");
    let hc = picture();
    assert_ne!(hc, nacht, "high contrast looks other than Nacht");
    assert_ne!(hc, mythen, "high contrast looks other than Mythen");
    set_theme(&ui, &theme::tokens(ThemeChoice::default(), None));
    ui.set_high_contrast(false);
    ui.set_theme_choice(0);
    // P5-10e: the third-party licences draw over the settings page, every entry of the embedded
    // notices in their (virtualised) list.
    assert!(draw(), "the settings page in Mythen again");
    let settings = picture();
    let (preamble, notices) = crate::notices::parse(crate::notices::TEXT);
    ui.set_licences_intro(preamble.as_str().into());
    ui.set_licences(model(
        notices
            .iter()
            .map(|n| LicenceData {
                heading: n.heading.as_str().into(),
                text: n.text.as_str().into(),
            })
            .collect(),
    ));
    ui.set_licences_open(true);
    let licences_start = Instant::now();
    assert!(draw(), "the licences are drawn");
    let licences = licences_start.elapsed();
    assert_ne!(picture(), settings, "the licences change the picture");
    assert_eq!(ui.get_licences().row_count(), notices.len());
    ui.set_licences_open(false);
    ui.set_page(0);
    // P5-10d: the compact view draws another picture than the list (the same rows), and a new
    // language reaches the fixed texts at once.
    assert!(draw(), "the library list is drawn");
    let list = picture();
    ui.set_view_choice(1);
    assert!(draw(), "the compact library is drawn");
    assert_ne!(picture(), list, "compact rows look other than the list");
    ui.set_view_choice(0);
    // The applied card with the Steam launch option (and one without) draws another picture, and
    // the copy button's accessible name carries the game.
    ui.set_page(1);
    let card = |launch: Option<LaunchVm>| TxnCardVm {
        txn: "00000001-0123456789abcdef".parse().unwrap(),
        id: "0001".to_owned(),
        app_id: Some(220),
        game: Some(Value::Text("Invented W".to_owned())),
        state: Badge {
            sym: Sym::Applied,
            word: "Applied".to_owned(),
            quiet: false,
        },
        problem: None,
        ops: Vec::new(),
        note: "This card holds 1 change.".to_owned(),
        can_undo: true,
        can_forget: true,
        launch,
        own: None,
    };
    let option = LaunchVm {
        heading: "Steam launch option".to_owned(),
        lines: Vec::new(),
        option: Some(
            rerun_core::escape::path(r#""C:\Rerun\rerun-launch.exe" --profile ab -- %command%"#)
                .into_owned(),
        ),
        intro: "Paste this (Properties, General):".to_owned(),
        notes: vec!["After an undo, remove the option by hand.".to_owned()],
        problems: Vec::new(),
        copy: "Copy launch option".to_owned(),
        copied: "Copied".to_owned(),
    };
    let applied_with = |c: TxnCardVm| AppliedData {
        sym: "■".into(),
        title: "Applied".into(),
        sub: String::new().into(),
        detail: String::new().into(),
        cards: model(vec![super::write::card(&c)]),
    };
    ui.set_applied(applied_with(card(None)));
    assert!(draw(), "the card without a launch option is drawn");
    let plain = picture();
    ui.set_applied(applied_with(card(Some(option))));
    assert!(draw(), "the card with a launch option is drawn");
    assert_ne!(picture(), plain, "the launch option changes the card");
    let c = ui.get_applied().cards.row_data(0).unwrap();
    assert!(c.has_launch && c.launch.copy == "Copy launch option");
    assert!(c.launch.option.contains("--profile"));
    // The options section of the game page (ADR 0032): a live value, an off value, the
    // explanation of "Unchanged", the notice of the journal's state, and the preview's launch
    // profile part by part. Drawn, with the names of the radio buttons a screen reader reads.
    {
        use rerun_core::catalog::model::TopoOption;
        use rerun_core::exec::{LiveChoice, LiveError, LiveState};
        use rerun_core::flow::{OptionView, ValueView};
        use rerun_core::journal::TxnId;
        use rerun_core::topo::ValueRefusal;

        use super::generated::{PartsData, PreviewData, ProfilePartData, ProfilePartsData};

        let txn: TxnId = "00000003-0123456789abcdef".parse().unwrap();
        let o: TopoOption = serde_json::from_str(
            r#"{"id":"graphics-api","title":"Graphics API","sources":[{"type":"pcgw","url":"https://www.pcgamingwiki.com/wiki/Invented"}],
"values":[{"id":"dx9","title":"DirectX 9","status":"verified","steps":[{"start":"dx9.exe"}]},
{"id":"dx10","title":"DirectX 10","status":"unverified","steps":[{"start":"dx10.exe"}]}]}"#,
        )
        .unwrap();
        let views = [OptionView {
            option: o.clone(),
            values: vec![
                ValueView {
                    value: o.values[0].clone(),
                    refused: None,
                    warned: Vec::new(),
                },
                ValueView {
                    value: o.values[1].clone(),
                    refused: Some(ValueRefusal::NotMatched),
                    warned: Vec::new(),
                },
            ],
        }];
        let live = Ok(LiveState {
            choices: vec![LiveChoice {
                txn,
                topo: "invented".to_owned(),
                option: "graphics-api".to_owned(),
                value: "dx9".to_owned(),
            }],
            ..LiveState::default()
        });
        let mut g = crate::vm::game_loading(220, None, None, Lang::En);
        *g.options = crate::vm::options(&views, &live, "invented", Lang::En);
        let mut sel = crate::vm::Selection::default();
        ui.set_game(super::game(&g, &sel));
        ui.set_game_loading(false);
        ui.set_game_open(true);
        ui.set_page(0);
        assert!(draw(), "the game page with options is drawn");
        let with_options = picture();
        let data = ui.get_game().options;
        assert_eq!(data.options.row_count(), 1);
        let opt = data.options.row_data(0).unwrap();
        let names: Vec<String> = opt.choices.iter().map(|c| c.name.to_string()).collect();
        assert_eq!(
            names,
            [
                "Graphics API: Unchanged",
                "Graphics API: DirectX 9",
                "Graphics API: DirectX 10"
            ]
        );
        let on: Vec<bool> = opt.choices.iter().map(|c| c.checked).collect();
        let off: Vec<bool> = opt.choices.iter().map(|c| c.offered).collect();
        assert_eq!(
            (on, off),
            (vec![false, true, false], vec![true, true, false])
        );
        assert!(opt.has_live && opt.live.after.contains("No. 3"));
        assert!(opt.hint.is_empty(), "no explanation before the click");
        // "Unchanged" while the value is live: the explanation and the undo of that change.
        sel.choose(&g, 0, 0);
        ui.set_game(super::game(&g, &sel));
        assert!(draw(), "the explanation is drawn");
        assert_ne!(picture(), with_options, "the explanation changes the page");
        let opt = ui.get_game().options.options.row_data(0).unwrap();
        assert!(opt.hint.contains("No. 3") && opt.undo_card == -1);
        // The notice of a journal state that forbids every plan.
        *g.options = crate::vm::options(
            &views,
            &Err(LiveError::Changed { txn }),
            "invented",
            Lang::De,
        );
        ui.set_game(super::game(&g, &crate::vm::Selection::default()));
        assert!(draw(), "the notice is drawn");
        assert!(ui.get_game().options.has_notice);
        // The preview: the launch profile part by part, with its origin and the fallback.
        ui.set_preview(PreviewData {
            state: 2,
            has_parts: true,
            profile_parts: ProfilePartsData {
                heading: "The launch profile, part by part".into(),
                parts: model(vec![ProfilePartData {
                    label: "Starts this program instead of Steam's own".into(),
                    detail: "game_dx9.exe".into(),
                    from: "From the option".into(),
                    from_name: "graphics-api = dx9".into(),
                }]),
                fallback: PartsData {
                    before: "If the Rerun starter cannot use the profile: ".into(),
                    name: "FFLauncher.exe".into(),
                    after: "".into(),
                },
            },
            ..PreviewData::default()
        });
        assert!(draw(), "the preview with the parts is drawn");
        // The Advanced section (ADR 0029): collapsed at first, with every control named when it
        // is open; a live rule, the readout and a lock are drawn in both languages.
        for lang in [Lang::En, Lang::De] {
            use crate::vm::{AdvancedVm, Field, FixSel, Form, ReadoutVm};
            use rerun_core::exec::LiveManual;
            use rerun_core::flow::{AdvancedStart, AdvancedView, Bitness};
            use rerun_core::plan::{Manual, ManualLaunch, ManualMethod};
            use rerun_core::prim::CpuRuleSpec;
            let en = lang == Lang::En;
            let rule = Manual {
                launch: Some(ManualLaunch {
                    cpu: Some(CpuRuleSpec {
                        max_threads: Some(8),
                        ..CpuRuleSpec::default()
                    }),
                    ..ManualLaunch::default()
                }),
                ..Manual::default()
            };
            let game_exe = rerun_core::path::RelPath::parse("game.exe").unwrap();
            let view = AdvancedView {
                main_exe: Some(game_exe.clone()),
                bitness: Bitness::X64,
                start: AdvancedStart::Choose(vec![game_exe]),
                default_method: ManualMethod::Direct,
                anti_cheat: false,
                kept_run: false,
                rule_txn: None,
                tokens: &["DISABLEDXMAXIMIZEDWINDOWEDMODE", "HIGHDPIAWARE"],
                live: Some(LiveManual {
                    txn,
                    manual: rule,
                    launch_txn: Some(txn),
                    flags: Vec::new(),
                }),
                logical: Some(32),
                steps: vec![1, 2, 4, 8, 16, 31],
                hybrid: true,
                cpu_name: None,
                live_pick_stale: false,
            };
            let a = AdvancedVm {
                view: Some(view),
                own: None,
                lang,
                topology: None,
                facts: None,
            };
            let mut g = crate::vm::game_loading(220, None, None, lang);
            *g.advanced = a.clone();
            let mut sel = crate::vm::Selection::preselected(&g);
            ui.set_advanced_open(false);
            ui.set_game(super::game(&g, &sel));
            assert!(draw(), "the collapsed section is drawn");
            let closed = picture();
            ui.set_advanced_open(true);
            assert!(draw(), "the open section is drawn");
            assert_ne!(picture(), closed, "opening it changes the page");
            let d = ui.get_game().advanced;
            assert!(d.available && !d.active.is_empty());
            assert_eq!(d.name, if en { "Advanced" } else { "Erweitert" });
            assert_eq!(
                d.threads_label,
                if en {
                    "Maximum threads"
                } else {
                    "Maximale Threads"
                }
            );
            assert_eq!(d.smt.label, "SMT");
            assert_eq!(
                d.l3.label,
                if en {
                    "One cache group"
                } else {
                    "Ein Cache-Bereich"
                }
            );
            assert_eq!(
                d.flags.row_data(0).unwrap().label,
                if en {
                    "Fullscreen optimisations off"
                } else {
                    "Vollbildoptimierung aus"
                }
            );
            assert!(d.has_prefer && d.has_start);
            assert_eq!(
                d.priority.choices.row_data(3).unwrap().name,
                if en {
                    "Priority: High"
                } else {
                    "Priorität: Hoch"
                }
            );
            // A click changes rows in place (the models stay, so the focus stays) and the answer
            // of the worker fills the readout.
            let rows_before = d.flags.row_count();
            sel.edit(&g, Field::Flag(0));
            let mut gd = ui.get_game();
            let render = sel.advanced(&g);
            gd.advanced = super::advanced::data(
                &gd.advanced,
                &render,
                Some(&ReadoutVm {
                    line: "8 of 32 logical processors: cache group 0 (L3, 32 MB), cores 0\u{2013}7, without SMT"
                        .to_owned(),
                    detail: None,
                    note: Some("A 32-bit program sees only processors 0 to 31.".to_owned()),
                }),
                -1,
            );
            ui.set_game(gd);
            assert!(draw(), "the clicked form is drawn");
            let d = ui.get_game().advanced;
            assert!(d.flags.row_data(0).unwrap().checked);
            assert!(d.readout.contains("8 of 32") && !d.readout_note.is_empty());
            assert_eq!(d.flags.row_count(), rows_before, "the rows are kept");
            // A chosen CPU fix: the launch part is locked with its reason.
            let mut f = Form::prefilled(&a);
            f.edit(&a, &FixSel::default(), Field::Smt(false));
            let locked = a.render(
                &f,
                &FixSel {
                    cpu: Some("limit".to_owned()),
                    layer: None,
                },
            );
            let mut gd = ui.get_game();
            gd.advanced = super::advanced::data(&gd.advanced, &locked, None, -1);
            ui.set_game(gd);
            assert!(draw(), "the locked section is drawn");
            let d = ui.get_game().advanced;
            assert!(d.has_launch_note && !d.smt.enabled && d.launch_note.name == "limit");
            // A game without a Topo (slice E-1b): the main program and the start from the
            // candidates, the hint of the last start with its button, then the honest limit.
            {
                use rerun_core::catalog::model::Arch;
                use rerun_core::detect::exe::Role;
                use rerun_core::flow::{CandidatesView, SteamStart};
                use rerun_core::path::RelPath;
                use rerun_core::topo::{Candidates, ExeCandidate};
                let cand = |p: &str, role, main| ExeCandidate {
                    path: RelPath::parse(p).unwrap(),
                    role,
                    arch: Arch::X64,
                    main,
                };
                let mut cv = CandidatesView {
                    candidates: Candidates {
                        exes: vec![
                            cand("game.exe", Role::Game, true),
                            cand("FFLauncher.exe", Role::Launcher, false),
                        ],
                        anti_cheat: Vec::new(),
                        complete: true,
                    },
                    steam_start: SteamStart::Candidate(RelPath::parse("FFLauncher.exe").unwrap()),
                    live_start: None,
                    default_method: ManualMethod::Direct,
                    anti_cheat: false,
                    kept_run: false,
                    rule_txn: None,
                    tokens: &["DISABLEDXMAXIMIZEDWINDOWEDMODE", "HIGHDPIAWARE"],
                    live: None,
                    live_error: None,
                    logical: Some(32),
                    steps: vec![1, 2, 4, 8, 16, 31],
                    hybrid: false,
                    cpu_name: None,
                    live_pick_stale: false,
                };
                let mut g = crate::vm::game_loading(220, None, None, lang);
                *g.advanced = AdvancedVm::of_candidates(&cv, lang);
                let sel = crate::vm::Selection::preselected(&g);
                ui.set_game(super::game(&g, &sel));
                assert!(draw(), "the section of a game without a Topo is drawn");
                let d = ui.get_game().advanced;
                assert!(d.available && d.has_main && d.has_start && d.has_steam);
                assert_eq!(
                    d.main.choices.row_data(0).unwrap().name,
                    if en {
                        "Main program: game.exe"
                    } else {
                        "Hauptprogramm: game.exe"
                    }
                );
                assert!(d.main.choices.row_data(0).unwrap().checked);
                assert_eq!(d.steam_name, "FFLauncher.exe");
                assert!(!d.steam_take.is_empty() && d.steam_limit.is_empty());
                // Not a single candidate: no button, the limit instead.
                cv.steam_start = SteamStart::NotCandidate("other.exe".to_owned());
                *g.advanced = AdvancedVm::of_candidates(&cv, lang);
                ui.set_game(super::game(&g, &sel));
                assert!(draw(), "the limit is drawn");
                let d = ui.get_game().advanced;
                assert!(d.steam_take.is_empty() && !d.steam_limit.is_empty());
                assert_eq!(d.steam_name, "other.exe");
            }
            // The map of the processors (ADR 0033, slice K-3): the own pick chosen, on a 5950X
            // (32 threads, two cache groups), an i9-14900K (P and E), a Threadripper (128
            // threads, two processor groups), collapsed and open, with and without a pick,
            // in Windows' high contrast. Every processor has its name; a click changes rows in
            // place at every level (the focus stays).
            {
                use crate::vm::Selection;
                use rerun_core::hw::CpuTopology;
                const R5950X: &str =
                    include_str!("../../../../tests/fixtures/cpu/ryzen9-5950x.json");
                const I9: &str = include_str!("../../../../tests/fixtures/cpu/i9-14900k.json");
                const TR: &str =
                    include_str!("../../../../tests/fixtures/cpu/threadripper-7980x.json");
                // A tall window, so that the whole page is drawn (the map lies far down it).
                let tall = 3600u32;
                window.set_size(slint::PhysicalSize::new(WIDTH, tall));
                buf.borrow_mut()
                    .resize((WIDTH * tall) as usize, Rgb565Pixel(0));
                let page = |json: &str, facts: Option<&str>, name: &str| {
                    let t: CpuTopology = serde_json::from_str(json).unwrap();
                    let mut v = a.view.clone().unwrap();
                    v.live = None;
                    v.cpu_name = Some(name.to_owned());
                    let mut g = crate::vm::game_loading(220, None, None, lang);
                    *g.advanced = AdvancedVm {
                        view: Some(v),
                        own: None,
                        lang,
                        topology: Some(Ok(t)),
                        facts: facts.map(|f| rerun_core::sys::fake::facts_json(f).unwrap().0),
                    };
                    let mut sel = Selection::preselected(&g);
                    sel.edit(&g, Field::CpuMode(1));
                    (g, sel)
                };
                let (g, mut sel) = page(
                    R5950X,
                    Some(include_str!(
                        "../../../../tests/fixtures/cpu/facts/ryzen9-5950x.json"
                    )),
                    "AMD Ryzen 9 5950X 16-Core Processor",
                );
                ui.set_game(super::game(&g, &sel));
                ui.set_advanced_open(true);
                assert!(draw(), "the map without a pick is drawn");
                let empty = picture();
                let d = ui.get_game().advanced;
                assert!(
                    d.pick_mode && d.has_map && !d.cpu_mode.choices.row_data(0).unwrap().checked
                );
                assert_eq!(d.map.name, "AMD Ryzen 9 5950X 16-Core Processor");
                assert_eq!(d.map.blocks.row_count(), 2);
                let b0 = d.map.blocks.row_data(0).unwrap();
                assert_eq!(b0.items.row_count(), 8, "one cell per core");
                // The blocks carry the names the core gave them (the facts of this PC), and the
                // legend line says what a CCX is.
                assert_eq!(b0.title, "CCX 0 \u{b7} L3 32 MB");
                assert!(b0.die_title.is_empty() && !d.map.names_note.is_empty());
                assert_eq!(map_cores(&b0).len(), 8);
                let c3 = map_cores(&b0)[3].clone();
                assert_eq!(c3.threads.row_count(), 2);
                let t7 = c3.threads.row_data(1).unwrap();
                assert_eq!(t7.label, "7");
                assert_eq!(
                    t7.name,
                    if en {
                        "Core 3, thread 2 (logical processor 7), not selected"
                    } else {
                        "Kern 3, Thread 2 (logischer Prozessor 7), nicht gewählt"
                    }
                );
                assert!(t7.enabled && !t7.selected && !t7.locked);
                assert!(!d.map.has_only_p && d.map.legend.is_empty());
                // A pick: the same models, the rows changed in place.
                sel.edit(&g, Field::PickBlock { group: 0, llc: 1 });
                let mut gd = ui.get_game();
                let before = gd.advanced.map.blocks.clone();
                let render = sel.advanced(&g);
                let readout = sel.readout_local(&g);
                gd.advanced = super::advanced::data(&gd.advanced, &render, readout.as_ref(), -1);
                ui.set_game(gd);
                assert!(draw(), "the map with a pick is drawn");
                let d = ui.get_game().advanced;
                assert!(
                    d.map.blocks == before,
                    "the model of the cache groups is kept"
                );
                let b1 = d.map.blocks.row_data(1).unwrap();
                let held = map_cores(&b1)[0].threads.row_data(0).unwrap();
                assert!(
                    held.selected && held.name.contains(if en { "selected" } else { "gewählt" })
                );
                assert!(
                    !map_cores(&d.map.blocks.row_data(0).unwrap())[0]
                        .threads
                        .row_data(0)
                        .unwrap()
                        .selected
                );
                assert!(d.readout.contains("16"), "{}", d.readout);
                assert_ne!(
                    picture(),
                    empty,
                    "a picked processor looks other than a free one"
                );
                // Collapsed: no map, another picture; open again: the same one.
                let open = picture();
                ui.set_advanced_open(false);
                assert!(draw(), "the collapsed section is drawn");
                assert_ne!(picture(), open, "closing the section changes the page");
                ui.set_advanced_open(true);
                assert!(draw());
                // High contrast: the edge carries the shapes.
                let night_sky = SysColors {
                    window: Rgb(0, 0, 0),
                    window_text: Rgb(0xff, 0xff, 0xff),
                    highlight: Rgb(0x8e, 0xe3, 0xf0),
                    highlight_text: Rgb(0x26, 0x3b, 0x50),
                    gray_text: Rgb(0xa6, 0xa6, 0xa6),
                };
                let normal = picture();
                set_theme(&ui, &theme::tokens(ThemeChoice::Nacht, Some(&night_sky)));
                ui.set_high_contrast(true);
                assert!(draw(), "the map in high contrast is drawn");
                assert_ne!(
                    picture(),
                    normal,
                    "high contrast looks other than the theme"
                );
                set_theme(&ui, &theme::tokens(ThemeChoice::default(), None));
                ui.set_high_contrast(false);
                // A hybrid PC: the kinds are told apart by their labels and the legend.
                let (g, mut sel) = page(
                    I9,
                    Some(include_str!(
                        "../../../../tests/fixtures/cpu/facts/i9-14900k.json"
                    )),
                    "Intel(R) Core(TM) i9-14900K",
                );
                sel.edit(&g, Field::PickPerformance);
                ui.set_game(super::game(&g, &sel));
                assert!(draw(), "the hybrid map is drawn");
                let d = ui.get_game().advanced;
                assert!(d.map.has_only_p && !d.map.legend.is_empty());
                let b = d.map.blocks.row_data(0).unwrap();
                assert_eq!(map_cores(&b).len(), 24);
                // The four E-core modules are frames of four cores in rows of two; the eight
                // P-cores are single cells.
                assert_eq!(b.items.row_count(), 12);
                let frames: Vec<_> = b.items.iter().filter(|i| !i.title.is_empty()).collect();
                assert_eq!(frames.len(), 4);
                assert!(
                    frames
                        .iter()
                        .all(|f| f.span == 4 && f.cores.row_count() == 4)
                );
                assert!(
                    b.title
                        .starts_with(if en { "Shared L3" } else { "Gemeinsamer L3" })
                );
                assert!(d.map.names_note.is_empty(), "no legend line on Intel");
                let kinds: Vec<String> = map_cores(&b).iter().map(|c| c.kind.to_string()).collect();
                assert_eq!(kinds.iter().filter(|k| *k == "P").count(), 8);
                assert_eq!(kinds.iter().filter(|k| *k == "E").count(), 16);
                // 128 threads in two processor groups: drawn, every processor named.
                let (g, mut sel) = page(TR, None, "AMD Ryzen Threadripper PRO 7980X");
                sel.edit(&g, Field::Thread { group: 1, index: 5 });
                ui.set_game(super::game(&g, &sel));
                assert!(draw(), "the 128 threads are drawn");
                let d = ui.get_game().advanced;
                let mut n = 0;
                let mut titled = 0;
                for b in d.map.blocks.iter() {
                    titled += usize::from(!b.group_title.is_empty());
                    for c in map_cores(&b) {
                        for t in c.threads.iter() {
                            assert!(!t.name.is_empty());
                            n += 1;
                        }
                    }
                }
                assert_eq!((n, titled), (128, 2));
                window.set_size(slint::PhysicalSize::new(WIDTH, HEIGHT));
                buf.borrow_mut().truncate((WIDTH * HEIGHT) as usize);
            }
            ui.set_advanced_open(false);
        }
        ui.set_game_open(false);
    }
    ui.set_page(0);
    let texts = |ui: &AppWindow| -> Vec<String> {
        let g = ui.global::<Str>();
        let mut v: Vec<String> = [
            g.get_library_title(),
            g.get_search_label(),
            g.get_group_by_status(),
            g.get_view_label(),
            g.get_settings_title(),
            g.get_settings_look(),
            g.get_set_theme(),
            g.get_set_language(),
            g.get_set_language_desc(),
            g.get_set_library_view(),
            g.get_set_library_view_desc(),
            g.get_btn_apply(),
            g.get_back(),
            g.get_rescan(),
        ]
        .iter()
        .map(ToString::to_string)
        .collect();
        for m in [
            g.get_nav(),
            g.get_theme_names(),
            g.get_view_names(),
            g.get_language_names(),
        ] {
            v.extend(m.iter().map(|x| x.to_string()));
        }
        v
    };
    set_strings(&ui, Lang::En);
    let en = texts(&ui);
    set_strings(&ui, Lang::De);
    let de = texts(&ui);
    assert_eq!(en.len(), de.len());
    // The names that are the same in both languages by design: the languages' own names, the
    // name of the Windows nav page and of the first theme.
    let same: Vec<&String> = en
        .iter()
        .zip(&de)
        .filter(|(a, b)| a == b)
        .map(|(a, _)| a)
        .collect();
    assert_eq!(same, ["System", "Mythen", "English", "Deutsch"]);
    assert_eq!(ui.global::<Str>().get_language_names().row_count(), 3);
    assert_eq!(ui.global::<Str>().get_view_names().row_count(), 2);
    set_strings(&ui, Lang::En);
    assert!(
        super::language_jobs().contains(&crate::worker::Job::Library),
        "a new language reads the library again"
    );
    // `repaint` paints the whole window (`chrome::Unmaximize`), with the renderer reusing its
    // buffer as on Windows, where only what changed is painted otherwise.
    let painted = || {
        let mut size = None;
        window.draw_if_needed(|r| {
            r.set_repaint_buffer_type(RepaintBufferType::ReusedBuffer);
            let region = r.render(&mut buf.borrow_mut(), WIDTH as usize);
            size = Some(region.bounding_box_size());
        });
        size.map(|s| (s.width, s.height))
    };
    painted();
    // Teeth: a hover on the maximise button paints only that button.
    ui.set_max_nc_hover(true);
    let hover = painted().unwrap();
    assert!(hover.0 < WIDTH / 10 && hover.1 < HEIGHT / 10, "{hover:?}");
    ui.set_max_nc_hover(false);
    painted();
    ui.set_repaint(!ui.get_repaint());
    assert_eq!(painted(), Some((WIDTH, HEIGHT)));
    ui.set_repaint(!ui.get_repaint());
    assert_eq!(painted(), Some((WIDTH, HEIGHT)));
    eprintln!(
        "headless start: window created {created:?}, first frame {first:?}, with 60 rows {with_rows:?}, licences drawn in {licences:?}"
    );
    assert!(created < Duration::from_millis(500), "{created:?}");
    assert!(first < Duration::from_millis(750), "{first:?}");
    assert!(with_rows < Duration::from_secs(1), "{with_rows:?}");
}

/// The window and the Rust side agree on where the focus goes back to after the clear dialog
/// (N12): the button of the history page takes it when `Modal.return-to` is `CLEAR_OPENER`, which
/// is what `st.opener` is while that dialog is open.
#[test]
fn the_clear_button_takes_the_focus_back() {
    let slint = include_str!("../../ui/app.slint");
    let want = format!(
        "take-focus: Modal.return-to == {};",
        super::write::CLEAR_OPENER
    );
    assert_eq!(slint.matches(&want).count(), 1, "{want}");
}

/// The window and the Rust side agree on where the focus goes back to after a removal dialog: the
/// button that opened it takes it when `Modal.return-to` is what `st.opener` was, and no two
/// openers share a value.
#[test]
fn the_packages_buttons_take_the_focus_back() {
    use super::write::{CLEAR_OPENER, STORE_ALL_OPENER, STORE_ROW_OPENER};
    let slint = [
        include_str!("../../ui/app.slint"),
        include_str!("../../ui/settings.slint"),
    ]
    .concat();
    let all = format!("take-focus: Modal.return-to == {STORE_ALL_OPENER};");
    assert_eq!(slint.matches(&all).count(), 1, "{all}");
    let row = format!("take-focus: Modal.return-to == {STORE_ROW_OPENER} - root.index;");
    assert_eq!(slint.matches(&row).count(), 1, "{row}");
    const { assert!(STORE_ALL_OPENER != CLEAR_OPENER && STORE_ROW_OPENER < STORE_ALL_OPENER) };
}

/// The window and the Rust side agree on where the focus goes back to when the third-party
/// licences close (P5-10e): "Show licences" carries `LICENCES_OPENER`, which no other opener uses.
#[test]
fn the_licences_button_takes_the_focus_back() {
    use super::open::{LICENCES_OPENER, REPORT_OPENER};
    use super::write::{CLEAR_OPENER, STORE_ALL_OPENER};
    let slint = include_str!("../../ui/settings.slint");
    let want = format!("focus-id: {LICENCES_OPENER};");
    assert_eq!(slint.matches(&want).count(), 1, "{want}");
    for other in [REPORT_OPENER, CLEAR_OPENER, STORE_ALL_OPENER] {
        assert_ne!(LICENCES_OPENER, other);
    }
}

/// The map of the processors (ADR 0033, slice K-3) is built so that a screen reader and the
/// keyboard reach every processor: each one is a check box with its name, state and reason, only
/// one is a Tab stop at a time (the roving focus), the arrow keys, Home, End and Space work, the
/// readout is a live region, and the window's `edit` codes are the ones the view model reads.
#[test]
fn every_processor_of_the_map_is_a_named_stop_of_the_keyboard() {
    let map = include_str!("../../ui/cpu_map.slint");
    for want in [
        "accessible-role: checkbox;",
        "accessible-checkable: true;",
        "accessible-checked: root.t.selected;",
        "accessible-label: root.t.name;",
        "accessible-description: root.t.desc;",
        "focus-on-tab-navigation: (root.active >= 0 ? root.active : root.tab-stop) == root.t.pos;",
        "Key.LeftArrow",
        "Key.RightArrow",
        "Key.UpArrow",
        "Key.DownArrow",
        "Key.Home",
        "Key.End",
        "e.text == \" \"",
        "accessible-action-default",
    ] {
        assert!(map.contains(want), "{want}");
    }
    assert_eq!(
        map.matches("for t in root.c.threads: ThreadToggle").count(),
        1
    );
    assert_eq!(
        map.matches(": ThreadToggle {").count(),
        1,
        "one kind of stop"
    );
    // The quick picks are named buttons.
    assert!(map.contains("accessible-label: root.a.name;"));
    // The readout is said when it changes.
    let adv = include_str!("../../ui/advanced.slint");
    assert!(adv.contains("accessible-live-region: AccessibleLiveness.polite;"));
    // The codes the window sends are the view model's.
    use crate::vm::Field;
    for (code, call) in [
        (13, "root.edit(13, i)"),
        (14, "root.edit(14, v)"),
        (15, "root.edit(15, 0)"),
        (16, "root.edit(16, 0)"),
        (17, "root.edit(17, b.only-value)"),
        (18, "root.edit(18, 0)"),
        (19, "root.edit(19, 0)"),
        (20, "root.edit(20, 0)"),
    ] {
        assert!(
            map.contains(call) || adv.contains(call),
            "the window sends {call}"
        );
        assert!(Field::from_ui(code, 1).is_some(), "{code}");
    }
    assert_eq!(Field::from_ui(21, 0), None);
    assert_eq!(
        Field::from_ui(14, 64 + 5),
        Some(Field::Thread { group: 1, index: 5 })
    );
    assert_eq!(
        Field::from_ui(17, 4096 * 2 + 3),
        Some(Field::PickBlock { group: 2, llc: 3 })
    );
}

/// The cores of a block of the map as the window has them, in reading order (the cells of its
/// grid hold one core, or the cores of an E-core module).
fn map_cores(b: &super::generated::MapBlockData) -> Vec<super::generated::MapCoreData> {
    b.items
        .iter()
        .flat_map(|i| i.cores.iter().collect::<Vec<_>>())
        .collect()
}
