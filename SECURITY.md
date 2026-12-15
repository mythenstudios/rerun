# Security policy

Rerun changes files, registry values and launch settings on a user's PC, so its safety rules matter: every change previewed, journaled and reverted exactly, no background process, no code injection, administrator rights only where unavoidable, downloads only pinned and hashed (`docs/06-security.md`).

## Supported versions

Only the latest release, currently the beta line `0.1.x`, receives security fixes. The private alpha builds are not supported.

## Reporting a vulnerability

Please do not open a public issue. Report it privately through GitHub: on the repository's **Security** tab, choose **Report a vulnerability** (GitHub's private vulnerability reporting). Include what you did, what happened, the Rerun version (`rerun --version`) and the Windows build; a transaction ID or a plan (`rerun plan ... --dry-run`) helps. Never attach a private key, a password or a file you do not want to share.

Rerun is maintained by one developer; you get an answer as soon as possible. A confirmed issue is fixed in a new release and published as a GitHub security advisory, with credit if you want it.

## Scope

In scope: `rerun.exe`, `rerun-app.exe`, `rerun-launch.exe`, the install and uninstall scripts, the signed index and its verification, the package download and extraction, and anything that lets a Topo, a package, a stored plan, a journal or another file under the user's control make Rerun change something it did not show in its preview, or fail to revert it.

Out of scope: problems of the games themselves or of upstream packages (report those to their projects; Rerun pins them by version and hash), and Smart App Control blocking an unsigned build.
