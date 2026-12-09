# Frozen index, format 1 (ADR 0034)

`../format-1.json` and `../format-1.json.sig` are the frozen signed bundle: index format 1
holding entry format 1, invented Topos and packages only (no real game, URL or hash), signed
with the **published test key** (`rerun_core::catalog::key::test_key`, feature `test-key`).
No release key is involved; never use one here.

`src/` holds the sources the bundle is built from, so a deliberate refresh (allowed before the
first release, A6; never after) is reproducible:

```powershell
cargo build -p rerun-workbench --features test-key --config .dev/sac-build/sac.toml
target\debug\rerun-workbench index build --root tests\fixtures\index\frozen-1\src --seq 1 --issued 2026-12-09T12:00:00Z out\format-1.json
target\debug\rerun-workbench index sign-test out\format-1.json
copy out\format-1.json     tests\fixtures\index\format-1.json
copy out\format-1.json.sig tests\fixtures\index\format-1.json.sig
```

`current.json` is the pointer `store::import` writes for this bundle (`seq` 1, the SHA-256 of
`format-1.json`); refresh it with the new hash.

The test `catalog::format_freeze` asks for every property of `schema/topo.schema.json` and
`schema/package.schema.json` (except the draft-only `anti_cheat` and its `dead`), so a field added to format 1
before the release fails it until the sources hold the field and the bundle is rebuilt.
After the first release a changed field is a new entry format, not a new bundle (ADR 0034).
