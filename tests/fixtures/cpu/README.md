# CPU fixtures

Serialized `rerun_proto::cpu::CpuTopology` (JSON, ADR 0010). Every fixture must pass `CpuTopology::validate`:

- `cpus` sorted by `(group, index)`; `cpu_set_id` is the CPU Set ID (Windows: `0x100 + n` on a single-group machine).
- `core` and `llc` are **dense** numbers `0, 1, …` in the order in which they first appear in `cpus`, never the raw Windows `CoreIndex`/`LastLevelCacheIndex`. SMT siblings share `core`.
- `llcs[llc]` holds `level` (3 for an L3, 2 where the L2 is the last level) and `size` in bytes.
- `efficiency_class`: higher = more powerful (AMD without hybrid cores: 0 everywhere).

A real machine is stored **raw** as `<cpu>.raw.json` next to its expected parsed `<cpu>.json`:

```json
{
  "format": 1,
  "description": "CPU model, Windows build",
  "cpu_sets": ["<hex, 32 bytes per line>", "..."],
  "processor_info": ["<hex, 32 bytes per line>", "..."]
}
```

`cpu_sets` are the bytes of `GetSystemCpuSetInformation(Process = NULL)`, `processor_info` those of `GetLogicalProcessorInformationEx(RelationAll)`, 64-bit layout, exactly the returned length.

**Format 2** (P5-CPUNAMES, ADR 0010 amendment) adds three fields, read next to format 1:

```json
  "dies": ["<hex of GetLogicalProcessorInformationEx(RelationProcessorDie)>", "..."] | null,
  "modules": ["<hex of RelationProcessorModule, research only>", "..."] | null,
  "cpuid": { "leaf0": ["<8 hex>", "x4"], "leaf1_eax": "<8 hex>", "hypervisor": true, "hv_vendor": ["<8 hex>", "x3"] | null, "hv_ebx3": "<8 hex>" | null } | null
```

`null` for a relation Windows refused; `cpuid` holds only the allowlisted words (`sys::CpuidWords`): leaf 0, `EAX` and `ECX[31]` of leaf 1, and with a hypervisor its vendor words and `EBX` of leaf `0x4000_0003`.

**Structure facts.** Every fixture has a sidecar `facts/<cpu>.json` (format 1, test input for `hw::cpu_names`; a subfolder, so the readers of the parsed fixtures above are unchanged):

```json
{ "format": 1, "source": "measured|datasheet|synthetic", "note": "where the facts come from",
  "vendor": "amd|intel|other|no_cpuid", "family": 25, "virt": "bare_metal|root|guest",
  "dies": [[{"group": 0, "mask": "000000000000ffff"}], "..."] | null,
  "packages": [[{"group": 0, "mask": "00000000ffffffff"}], "..."],
  "l2": [{"cpus": [{"group": 0, "mask": "0000000000000003"}], "size": 524288}, "..."] }
```

Masks are 16 lower-case hex digits per group. A format-2 dump must give its sidecar exactly (`cpu_fixtures.rs`), and its sidecar is `measured`; the others say in their `note` what is assumed (Windows' dies are unmeasured except on the 5950X). `names.golden` is the snapshot of the names of every fixture with its sidecar and its variants (`crates/rerun-core/src/hw/cpu_names/tests.rs`; a difference writes `target/cpu-names.golden` for review). `rerun-core/tests/cpu_fixtures.rs` parses every raw file and compares with the JSON. The raw bytes contain no identifying data (indices, masks, cache geometry, flags): the dump test (`dump_cpu_topology`, see `docs/09-testing.md`) zeroes every CPU Set byte the parser does not read (bytes 20 to `Size` of each record: `SchedulingClass`, which Windows fills from the chip's preferred-core ranking and which differs per sample, `AllocationTag`, reserved bytes), and `cpu_fixtures.rs` checks that every committed dump has them zero. New dump: `cargo test -p rerun-core --lib dump_cpu_topology -- --ignored` (writes format 2; on a PC without the source tree `rerun system --cpu-dump > cpu-dump.json` prints the same file, its description naming the processor and the Windows build), then read it (only the CPU Set bytes are scrubbed; the other buffers go out as Windows returns them, ADR 0010), copy `target/cpu-dump.json` to `<cpu>.raw.json` with a real description and `target/cpu-dump.parsed.json` to `<cpu>.json` after checking the shape by hand, and write `facts/<cpu>.json` marked `measured`.

| File | System | Source | facts: source |
|---|---|---|---|
| `ryzen9-5950x.raw.json`, `ryzen9-5950x.json` | 2 CCDs × 8 cores × 2 threads, 32 MiB L3 each, CPU Set IDs `0x100`–`0x11F` | Real dump, Windows 11 build 26300.9711 (2026-11-05). | measured (dump format 2, 2026-12-09, build 26300.10248: the topology buffers byte-identical to the first dump; root partition with VBS) |
| `ryzen9-5950x-smt-off.json` | **Synthetic.** The 5950X with SMT off in the firmware: 2 CCDs × 8 cores × 1 thread, 32 MiB L3 each, indices 0–15 across both CCDs | Derived from the 5950X dump (the first thread of each core, renumbered in order, CPU Set IDs `0x100`–`0x10F`); indices 0–15 still exist but mean other processors, so a hand pick made with SMT on must not apply (ADR 0033). A dump replaces it when measured. | synthetic |
| `i5-6600.json` | 4 cores, no SMT, 6 MiB L3 | Built from the datasheet. | datasheet |
| `ryzen9-7950x3d.json` | 2 CCDs × 8 cores × 2 threads; CCD 0 96 MiB L3 (V-Cache), CCD 1 32 MiB | Built from the datasheet. | datasheet |
| `ryzen9-9950x3d2.json` | 2 CCDs × 8 cores × 2 threads, 96 MiB L3 each | Built from reviews (docs/03 sources). | datasheet |
| `ryzen7-3700x.json` | 1 CCD, 2 CCX × 4 cores × 2 threads, 16 MiB L3 each | Built from the datasheet. | datasheet (one die assumed) |
| `ryzen-ai-9-hx370.json` | 4 Zen 5 cores × 2 threads on 16 MiB L3, then 8 Zen 5c cores × 2 threads on 8 MiB L3, one efficiency class | Built from the datasheet; the class (0 for both) is an assumption until a dump. | datasheet (one die assumed) |
| `i9-14900k.json` | 8 P-cores × 2 threads (class 1), then 16 E-cores (class 0), one 36 MiB L3 | Built from the datasheet. | datasheet |
| `core-ultra-9-285k.json` | 8 P-cores (class 1), then 16 E-cores (class 0), no SMT, one 36 MiB L3 | Built from the datasheet; enumeration order (P first) is an assumption until a dump. | datasheet (dies unknown: null) |
| `core-ultra-7-155h.json` | 6 P-cores × 2 threads (class 2), 8 E-cores (class 1) on a 24 MiB L3; 2 LP E-cores (class 0) with a 2 MiB L2 as last level | Built from the datasheet; classes and order are assumptions until a dump. | datasheet (dies unknown: null) |
| `core-ultra-7-258v.json` | Lunar Lake: 4 P-cores (class 1) on a 12 MiB L3; 4 LP E-cores (class 0) with a 4 MiB L2 as last level | Built from the datasheet; classes are an assumption until a dump. | datasheet (dies unknown: null) |
| `core-ultra-x9-388h.json` | Panther Lake: 4 P-cores (class 1), 8 E-cores (class 0) on an 18 MiB L3; 4 LP E-cores (class 0, the same class as the E-cores) with a 4 MiB L2 as last level | Built from announcements (docs/03 sources); E and LP E in one class on purpose, the case where only the LLC separates them. | synthetic (family and P-core L2 assumed; dies unknown: null) |
| `threadripper-7980x.json` | 8 CCDs × 8 cores × 2 threads, 32 MiB L3 each; two processor groups of 64 (CCD 0–3, CCD 4–7) | Built from the datasheet; the group split is an assumption until a dump. | datasheet (one die per CCD assumed) |
| `nova-lake-2tile.json` | **Synthetic.** 2 compute tiles of 8 P-cores (class 1) + 16 E-cores (class 0) on a 36 MiB L3 each; 4 LP E-cores (class 0) with a 4 MiB L2 | Unreleased; shape from leaks (docs/03 sources), sizes invented. | synthetic |
| `zen6-12c.json` | **Synthetic.** 2 CCDs × 12 cores × 2 threads, 48 MiB L3 each | Unreleased; shape from leaks (docs/03 sources). | synthetic |

Every fixture except the real dump uses CPU Set IDs `0x100 + n` in `(group, index)` order and puts the threads of a core next to each other; a dump replaces the fixture when the hardware is available.

`crates/rerun-core/tests/cpu_layout.rs` pins the layout fingerprint (`rerun_proto::cpu::pick::layout`, procedure v1, part of launch profile format 3) of every fixture as a fixed hex value: a new fixture needs its value there, and a changed value means the procedure changed, which needs a new profile format (ADR 0033).

`select.golden` is the snapshot of the CPU rule selection on every fixture (ADR 0022): `crates/rerun-core/tests/cpu_select.rs` compares it and, on a difference, writes the new snapshot to `target/cpu-select.golden` for review. A new fixture therefore needs a reviewed snapshot in the same commit.
