# 05 · Sources policy

## Tiers

| Tier | Criteria | Behavior in Rerun |
|---|---|---|
| `official` | Patch from the developer or publisher | direct download, hash pinned |
| `established` | Public repo with releases or long-established official project page, traceable author, listed on PCGamingWiki (e.g. DXVK, dxwrapper, dgVoodoo 2, Special K, Ultimate ASI Loader, ThirteenAG Widescreen Fixes, EaglePatch) | direct download from the original release, version + SHA256 pinned |
| `community` | Nexus Mods, PCGamingWiki community uploads, Steam Workshop/guides with a file – only with a traceable author | Rerun opens the original page, the user downloads it themselves, Rerun then checks the hash |

## Excluded

- Mirror and re-upload sites, even if the file is identical. Always only the author's source.
- No-CD/cracked exe files, DRM removal. Retail with SafeDisc/SecuROM → notice "GOG or Steam version required".
- Closed-source binaries from anonymous authors.
- Anything that requires disabling the virus scanner.
- File hosters without a link to the author (MediaFire, Mega, Google Drive), unless the author links them in the repo/guide themselves and the file gets a pinned hash.

## PCGamingWiki

- Research basis via the API (MediaWiki; anonymous Cargo queries are refused by the wiki, checked 2026-11-10). Status `hackable` = candidate for a fix.
- `rerun-workbench draft` (P4-14, curator tool, never shipped) reads a page's template parameters (app ID, API versions, `hackable` flags) and section anchors and writes a Topo draft of facts and links only: never a step, never a download of what the page links, never text of the page (`docs/02-topo-format.md`, "Drafts from PCGamingWiki").
- Content is licensed CC BY-NC-SA: do not copy, use own wording, link as source.
- PCGW is never evaluated live in the client. Topos are the reviewed form.

## Reference data

Tables that map hardware facts to names (the GPU architecture table `data/gpu-arch.yaml`, ADR 0015) follow the same standard as Topos:

- Every entry names its own source (`source`): vendor documentation or driver INF files, Mesa, the PCI ID Repository, or a dump of a real machine.
- No invented IDs: no extrapolated neighbours, ranges only as a source states them.
- Unknown stays unknown: a device without a sourced entry is `unknown`, never guessed from its name or nearby IDs.
- Licence check before any bulk import (e.g. Mesa under MIT; the PCI ID Repository under BSD-3-Clause, which requires a notice); notices travel with the data.
- Test entries are synthetic and stay in test code.

The compatibility-layer tokens (`policy::registry::layers`, ADR 0018 amendment P2-11b) follow the same standard. Their source is a dump of a real machine: Explorer's compatibility tab in Windows Sandbox (SB-L1, `docs/09-testing.md`), whose raw values are the fixture `tests/fixtures/layers/sb-l1-2026-11-07.txt`; a test binds every word of the lists to it. A token Rerun may add needs, besides, the SB-L6 probe (it starts a 32-bit and a 64-bit image without elevation in a non-elevated session, `__COMPAT_LAYER` holding it) and a fix that uses it; the two tokens below are in before any Topo exists (Topos come in phase 4) as the classic display fixes of old games, display only and no pair (user decision B2 of P2-11b), the others wait for the first Topo that needs them. Microsoft documentation and PCGamingWiki are plausibility checks, not a gate; the PCGamingWiki link belongs in the Topo that uses a token. The source is bound to the build: before A6 the probes run again on the current build (done 2026-12-15, the guided Sandbox run of `docs/09-testing.md`: SB-L6 and SB-L1 for both tokens, the same values as on 2026-11-07).

| Token (add allowlist) | Compatibility tab | SB-L1 dump | SB-L6 | Build, date |
|---|---|---|---|---|
| `DISABLEDXMAXIMIZEDWINDOWEDMODE` | Disable fullscreen optimizations | `layers-06-nofso` | no 740 on x86 and x64 | 26100, 2026-11-07; 26100.10251, 2026-12-15 (same values) |
| `HIGHDPIAWARE` | Change high DPI settings: override, scaling performed by Application | `layers-10-dpi-app` | no 740 on x86 and x64 | 26100, 2026-11-07; 26100.10251, 2026-12-15 (same values) |

Observed and in the group table only (not addable): `16BITCOLOR` (`layers-04-color16`), `256COLOR` (`layers-12-combined`), `640X480` (`layers-05-640x480`), `DPIUNAWARE` (`layers-21-dpi-system`), `GDIDPISCALING` (`layers-22-dpi-sysenh`), `WINXPSP3` (`layers-02-xpsp3`), `WIN7RTM` (`layers-03-win7`). Observed and neither: `RUNASADMIN` (`layers-07-admin`), `REGISTERAPPRESTART` (`layers-08-restart`), `TRANSFORMLEGACYCOLORMANAGED` (`layers-09-icc`).

The anti-cheat markers (`detect::exe::anti_cheat::MARKERS`, P4-4, user decision E4) follow the same standard: a folder or file name of an anti-cheat system next to the game, each with its source. Any entry of the name counts (fail closed: a false find costs fixes, never a ban, P4 risk R7); an entry the user may not open, and a searched folder that is a link or cannot be asked, count as unreadable, which no release of a dead system covers. An entry without a vendor source yet is marked `TODO` and needs one, or a dump of a real machine, before A6.

| System | Marker | Source |
|---|---|---|
| `easy-anti-cheat` | folder `EasyAntiCheat` | https://dev.epicgames.com/docs/epic-online-services/trust-and-safety/anti-cheat-interfaces/anti-cheat-interfaces (Epic's "Windows 'dist' Subdirectory Structure" lists `<GameRoot>` with `EasyAntiCheat` holding `Settings.json`; also on the walk's skip list, ADR 0014) |
| `easy-anti-cheat` | folder `EasyAntiCheat_EOS` | https://www.epicgames.com/help/en-US/fortnite-battle-royale-c-202300000001636/technical-support-c-202300000001719/how-do-i-install-easy-anti-cheat-on-my-computer-to-play-fortnite-a202300000010358 (Epic Games support, Fortnite: "find the EasyAntiCheat_EOS folder in your Fortnite install directory") |
| `easy-anti-cheat` | file `start_protected_game.exe` | https://dev.epicgames.com/docs/epic-online-services/trust-and-safety/anti-cheat-interfaces/anti-cheat-interfaces (Epic's "Anti-Cheat Bootstrapper" is `start_protected_game.exe`; the `dist` layout puts it directly in `<GameRoot>`) |
| `battleye` | folder `BattlEye` | https://www.battleye.com/support/faq/ ("the "BattlEye" folder in your game directory") |
| `punkbuster` | folder `PunkBuster` | developer-machine dump, ADR 0014 amendment 2026-11-05 |
| `punkbuster` | folder `pb` | https://www.pbbans.com/info-center-pbsetup.html ("the game PB folder") |
| `gameguard` | folder `GameGuard` | https://gameguardfaq.nprotect.com/eng/con_01_4.html (nProtect GameGuard FAQ: "Delete GameGuard folder inside the installed game folder") |
| `xigncode` | folder `XIGNCODE` | https://faq.wellbia.com/index_en.html (Wellbia XIGNCODE FAQ: "a compressed copy of the entire xigncode folder"; written lowercase there, the match is case-insensitive) |
| `ea-anticheat` | file `EAAntiCheat.GameServiceLauncher.exe` | https://help.ea.com/en-us/help/pc/ea-anticheat/ (EA Help: "isn't blocking EAAntiCheat.GameService.exe or EAAntiCheat.GameServiceLauncher.exe"; the same page: the EA Javelin anticheat files are visible in the game's folder) |

The graphics preference values (`policy::registry::gpu_pref`, ADR 0018 amendment P4-11) follow the same standard. `GpuPreference` `0` (let Windows decide), `1` (power saving), `2` (high performance) and the pair `AutoHDREnable` come from Microsoft Q&A and Kapil Arya, "Set Graphics Preference for Apps in Windows 11" (checked 2026-11-05, `03b-gpu-display.md` "Sources"); the digits and `SwapEffectUpgradeEnable` are confirmed by the dump of what Settings > System > Display > Graphics writes (SB-G1, developer machine, build 26300.9711, 2026-11-10: `tests/fixtures/gpu-pref/sb-g1-2026-11-10.txt`). Rerun writes only `2`, and plans only next to the known pairs `gpu_pref::KNOWN_PAIRS` (`AutoHDREnable`, `SwapEffectUpgradeEnable`); any other form or pair (a specific GPU, not measured) is refused.

## Links in the app

Every variant links directly to its source: the specific Steam guide, the thread, the repo, the PCGW section. Never just the home page.

## Review on inclusion

1. Original source found and documented.
2. License permits use (Rerun hosts nothing, only links). A package without a license file is allowed only if all of these hold:
   - the author publishes the file openly as a release, and the package points at that original release URL (pinned version + SHA256);
   - Rerun installs the plugin's files unchanged, at the place the author's own README/install instructions name; a dependency the instructions name (e.g. a loader) may come in another version than the one named there, but only in a version we verified with that plugin; Rerun rehosts nothing (the user's machine fetches it on the user's request);
   - the package states `license: "LicenseRef-NoLicense-UpstreamRelease"` (the schema accepts any SPDX-style word, so `LicenseRef-…` values pass) and a comment/`notes` names the author's install instructions (README section);
   - if the author objects, the package is removed.

   Same reasoning for dgVoodoo 2: its readme forbids bundling inside launchers or frameworks, but Rerun bundles nothing; it downloads the author's original zip and unpacks the DLLs the author's instructions name. License value `LicenseRef-dgVoodoo2-Freeware`. Risk noted: an automated per-game installer can be read as the "framework" that clause names; a short written OK from the author is to be obtained before the first release (A6), otherwise the package goes back to draft.
3. Hash computed ourselves.
4. File run once through a malware scan during curation (not at runtime).
5. Trade-offs and side effects entered.

## Exception: fonts in the repository

Rerun's repository holds no third-party binaries (packages point to upstream releases). The one
exception, by user decision 2026-11-12, are the brand fonts of the app in
`crates/rerun-app/assets/fonts/`: font files (`.ttf`) under the SIL Open Font License 1.1, taken
unmodified from the original source (the Archivo repository at a pinned commit, IBM's own `IBM/plex`
releases), each family with its `OFL.txt`. `FONTS.md` next to them records the source, version
and SHA-256 of every file, and a test (`tests/fonts.rs`) fails when a file or a licence text
differs or is missing. Never an executable, never a font from a mirror or a font site, never a
modified font. A new font needs the same record and a decision of its own.

## Third-party notices

The licences of everything Rerun ships are collected in
`crates/rerun-app/assets/THIRD-PARTY-NOTICES.txt` (P5-10e, user decision E5 a), embedded into
`rerun-app.exe` and shown under Settings > About Rerun; the release (P5-13) puts it next to the
binaries. It is generated, never written by hand: the test `crates/rerun-app/tests/notices.rs`
lists every crate linked into a shipped binary, that is the normal dependencies of `rerun-app`,
`rerun-cli`, `rerun-launch`, `rerun-helper` and `rerun-cpu`, each resolved alone as its release
build is (`cargo tree -p <package> -e normal,no-proc-macro` for the Windows targets x86_64 and
i686), so no build or dev dependency and no proc macro (none of them ends up in a binary).
`cargo metadata` gives each crate's licence expression and package folder; the licence files
there (`LICENSE*`, `LICENCE*`, `COPYING*`, `COPYRIGHT*`, `NOTICE*`, `UNLICENSE*`, the files of a
`LICENSES` folder, the manifest's `license-file`) are copied with line ends, trailing spaces and
control characters normalised. Each text is one entry under every crate that ships it (texts that
differ only in white space count as one). Rerun's own `LICENSE` and the three fonts' `OFL.txt`
come first.

A crate whose package ships no licence file gets the **SPDX standard text** of every licence its
expression names, with the authors its manifest lists (the standard text has no copyright line).
The texts are `crates/rerun-app/assets/licences/<SPDX-ID>.txt`, taken verbatim from the SPDX
License List 3.28.0 (`spdx/license-list-data`, as carried by the `spdx` crate 0.13.4): today
`MIT`, `Apache-2.0` and `BSL-1.0` (for `accesskit*`, `lyon_*`, `taffy` and `clipboard-win`). A
crate that names a licence without a text there fails the test, so a new one is added on purpose
from the SPDX list, never written from memory.

The check runs with `cargo test`: the generated text must equal the committed file
(`RERUN_BLESS=1 cargo test -p rerun-app --test notices` writes it anew). Both cargo commands run
through the cargo that runs the tests, `--locked`, and `--offline` outside GitHub Actions; where
the nested cargo cannot list the crates (a build that needs a `--config` it does not inherit, a
registry without the sources), the check is skipped with a message, except on GitHub Actions,
where it is binding. A change of `Cargo.lock` that changes the linked crates therefore fails CI
until the file is regenerated.
