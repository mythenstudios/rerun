<picture>
  <source media="(prefers-color-scheme: dark)" srcset="brand/social/readme-header-dark.png">
  <img alt="rerun" src="brand/social/readme-header-light.png">
</picture>

Old games. New systems.

Rerun detects your installed PC games and applies the compatibility fixes they need on Windows 11: CPU affinity, compatibility modes, DLL wrappers like DXVK or dgVoodoo 2, community patches and launch options. Every change is previewed first, logged, and can be reverted completely.

- No background process. Nothing runs unless you start a game through it.
- Fixes only apply when they match your GPU, CPU and Windows build.
- Only original, verified sources. Pinned versions, checked hashes.

**Status:** the first public beta (`1.0.0-beta.1`) is being prepared; until then only a private, unsigned alpha exists, built by the developer for his own machine. See [`docs/08-roadmap.md`](docs/08-roadmap.md).

## What it does

- Finds your installed Steam games and matches each against a signed index of game recipes ("Topos", `topos/`): which problems a game has on today's hardware, and which fixes solve them under which conditions (GPU, CPU, Windows build).
- Applies a chosen fix only after a preview of every file, registry value and launch setting it changes, records it in a journal before the change, and reverts it exactly. Fix kinds: CPU rules and your own pick of processors through a small start shim (`rerun-launch.exe`, set as the game's Steam launch option), compatibility modes, game INI settings, pinned packages from their upstream releases (DXVK, dgVoodoo 2, Ultimate ASI Loader, community patches), the large-address-aware flag, the GPU preference, and game options such as a game's DirectX version.
- Comes as an app (`rerun-app.exe`) and a command line (`rerun.exe`). Both run as a normal user; nothing runs in the background.

## What it does not do

- No firewall fixes in the first release: they need a separately installed helper with administrator rights, which the first release does not ship.
- No fixes that touch a game's DLLs or executables when an anti-cheat system is found next to it, and nothing for online play.
- No cracks, no-CD executables, mirrors or anonymous files (`docs/05-sources-policy.md`).
- No change to Steam's own settings: you paste the launch option Rerun shows into the game's properties and remove it again after a revert.
- Only Steam games for now; games from other stores or discs come later.

## Requirements and limits

- Windows 11, 64-bit.
- Not code-signed yet: Smart App Control may block Rerun at any time until releases are signed (see "Code signing policy" below).
- The start shim's known limits (Steam Input and cloud sync with the shim, window state, executable wrappers, very large or hybrid processors, launcher edge cases) are listed with how each fails in [`docs/04-launch-methods.md`, "Known limits of the first release"](docs/04-launch-methods.md#known-limits-of-the-first-release).

## Install and remove

Rerun installs per user, without administrator rights, to `%LOCALAPPDATA%\Programs\Rerun` with `install.ps1` and is removed with `uninstall.ps1`, which is refused while a change is still applied (revert it first) and removes the program, the Start-menu shortcut and Rerun's data folder unless `-KeepData` is given. It also runs portable from its zip. Details: [`packaging/windows/README.txt`](packaging/windows/README.txt), ADR 0030. The alpha is built locally with `scripts/alpha-build.ps1`.

## Privacy policy

This program will not transfer any information to other networked systems unless specifically requested by the user or the person installing or operating it.

In detail: Rerun has no telemetry, no update check and no account. It goes online only when you download a package: then it fetches exactly the archive the signed index pins, from the upstream project's release page (a fixed list of forge hosts for redirects), sending no data of yours beyond the request itself (user agent `Rerun/<version>`). Links to a fix's sources and "Report a problem" open in your browser; the problem report is a pre-filled GitHub issue (Rerun's build, the Windows build, the game's Steam app ID, the index and its Topos for the game, the fixes applied to it, GPU vendor and architecture, CPU counts, how the last start went) that you read and submit yourself. Everything else stays on your PC: the index is imported from a file, and Rerun's data lives in `%LOCALAPPDATA%\Rerun`.

## Code signing policy

Releases are to be code-signed through the SignPath Foundation; the application is in preparation, and until it is granted no release is signed. Only binaries built from this repository's source by its release workflow are signed, never third-party files, and every signing request is approved by hand.

- Committers and reviewers: [Mythen Studios](https://github.com/mythenstudios), the repository owner; every change from anyone else (a pull request) is reviewed before it is merged.
- Approvers: [Mythen Studios](https://github.com/mythenstudios).

## Security

Please report a vulnerability privately, as described in [`SECURITY.md`](SECURITY.md).

Rerun by Mythen Studios.

## License

The Rerun source code is licensed under the [GNU General Public License v3.0 or later](LICENSE) (`GPL-3.0-or-later`).
The app binary `rerun-app.exe` links the Slint UI toolkit under its GPL-3.0-only option, so the distributed `rerun-app.exe` is effectively `GPL-3.0-only`; `rerun.exe`, `rerun-launch.exe`, `rerun-helper.exe` and `rerun-cpu.asi` do not link Slint and stay `GPL-3.0-or-later` (ADR 0026).
The licences of the crates linked into the binaries and of the bundled fonts are collected in [`crates/rerun-app/assets/THIRD-PARTY-NOTICES.txt`](crates/rerun-app/assets/THIRD-PARTY-NOTICES.txt) (generated from `Cargo.lock`; the app shows it under Settings > About Rerun).
The game recipes in `topos/` and the package descriptions in `packages/` (facts and links only) are dedicated to the public domain under [CC0 1.0](LICENSES/CC0-1.0.txt).
The Rerun name, logo and brand assets in `brand/` (and their copies in `crates/rerun-app/assets/`) are not covered by the code license; see `brand/BRAND.md`.
