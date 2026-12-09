# 03 · CPU topology and affinity

## Principle

Topos speak in **rules**, not in thread numbers. Rerun reads the topology from Windows at launch and translates the rule to the CPU at hand. A CPU database is needed only for genuine exceptions.

**The one bound exception: a hand pick (ADR 0033).** In the user's own settings an expert may pick logical processors of one group by hand. A thread number means something else on every machine (and on the same machine after SMT or cores are switched in the firmware), so a pick is bound to the **processor layout** it was made on: the profile stores its fingerprint (`rerun_proto::cpu::pick::layout`, procedure v1, part of launch profile format 3), and `rerun-launch` applies the pick only while the live layout is the same; otherwise the game starts unchanged (`layout_changed`, docs/04) and the pick has to be made again. A pick is never mapped onto another layout and never appears in a Topo (the catalogue has no field for it). Unlike a rule it may include LP E-cores (D2 b). The format and the shim exist since slice K-1, core and CLI since K-2 (`rerun system --cpus`, `rerun plan <app-id> --cpus`, below); the app's map (K-3) is in docs/07, Advanced.

## Data source

Two Windows calls, parsed together (ADR 0010):

- `GetSystemCpuSetInformation` (system-wide, `Process = NULL`): per logical processor the CPU Set `Id`, `Group`, `LogicalProcessorIndex`, `CoreIndex`, `LastLevelCacheIndex`, `EfficiencyClass` and the flags. Authoritative for the CPU Set ID, the set of `(group, index)` and the flags.
- `GetLogicalProcessorInformationEx(RelationAll)`, one call: cores (`RelationProcessorCore`), caches with level, type, size and group masks (`RelationCache`), active groups (`RelationGroup`). Authoritative for core and LLC membership (per logical processor the highest-level unified or data cache that contains it), LLC level and size. Other relationships (die, module, NUMA, package) are skipped by the topology parser.

Next to them, not part of the topology: the processor name for display (`sys::Topology::brand`, P5-CPUMAP N-1), the 48 bytes of `CPUID` leaves `0x8000_0002..=0x8000_0004`, read only in `sys::win::cpu` (ADR 0010 amendment P5-CPUMAP N-1) and checked by `hw::cpu_name` (printable ASCII, padding trimmed). Untrusted and display only: never a `when` key, never matched on, never part of the fingerprint of a CPU pick (ADR 0015 amendment P5-CPUMAP N-1).

Also next to them, also not part of the topology: the **structure facts** that name the blocks of the processor map (`sys::Topology::facts`, ADR 0010 amendment P5-CPUNAMES): the vendor (`CPUID` leaf 0, compared with `AuthenticAMD` and `GenuineIntel`), the display family (leaf 1), whether this is a virtual machine, Windows' dies (`GetLogicalProcessorInformationEx(RelationProcessorDie)`, asked explicitly: `RelationAll` left them out on the developer machine; any failure of that call or bytes that do not parse give none, which only drops the CCD level) and the packages and level-2 caches with their masks (from the same `RelationAll` buffer). Both buffers go through `rerun_proto::cpu::parse::units`, the bounded record walker of the topology parser (the one function of `rerun-proto` that `rerun-launch` never calls). The hypervisor bit (`CPUID.1:ECX[31]`) alone does not mean a virtual machine: Windows with virtualization-based security (memory integrity) runs in Hyper-V's root partition on real hardware and sets it too. Only with the bit set are leaves `0x4000_0000` (vendor) and `0x4000_0003` (`EBX`: the high half of the partition privileges) read: "Microsoft Hv" with both `CreatePartitions` (bit 0) and `CpuManagement` (bit 12) is the root partition (the topology is the machine's), any other answer a guest. Measured on the developer machine (CN-0, 2026-12-09, build 26300.10248): hypervisor bit set, "Microsoft Hv", highest leaf `0x4000_000C`, `EBX` of `0x4000_0003` = `0x002B_B9FF` (bits 0 and 12 set), so the root partition. A nested guest that runs Hyper-V itself may hold `CreatePartitions`, but without `CpuManagement` it counts as a guest (neutral names); one that also holds `CpuManagement` is taken as real hardware, and its names then describe the virtual processors its host gives it. Not read: `CPUID` `0x1A` and `0x8000_0026` (they describe only the processor the reading thread runs on; per logical processor they would need a pinned thread), `0x8000_001E` NodeId (the package on the developer machine, firmware-dependent), and `RelationProcessorModule` for any rule (meaning undocumented, a core on AMD; it is kept in the dump for research). Display only: no fact enters a rule, a pick, the layout fingerprint, a plan, a launch profile or a `when` key, and the system profile does not hold them (only the map's readers read them).

The two must agree: same `(group, index)` as the active group masks, the same core partition, the same LLC partition (per group), the same efficiency class per thread. Any mismatch is an error naming the failed check, never a best-effort topology. CPU Sets with `RealTime` or `Allocated` are not available to a game and are left out; `Parked`, `SchedulingClass`, `AllocationTag` and `NumaNodeIndex` are ignored.

From this the following is built (in `rerun-proto::cpu`, so that `rerun-launch` can read the live topology at launch; `CpuTopology` instead of `Topology`, to avoid colliding with the trait `sys::Topology`):

```rust
pub struct LogicalCpu {
    pub cpu_set_id: u32,       // CPU Set ID, for SetProcessDefaultCpuSets (runtime value)
    pub group: u16,            // processor group
    pub index: u8,             // index within the group, < 64
    pub core: u32,             // dense core number (SMT siblings share it)
    pub llc: u32,              // dense last-level-cache number, index into `llcs`
    pub efficiency_class: u8,  // higher = stronger
}
pub struct Llc { pub level: u8, pub size: u64 }
pub struct CpuTopology { pub cpus: Vec<LogicalCpu>, pub llcs: Vec<Llc> }
```

`cpus` is sorted by `(group, index)`; cores and LLCs are numbered `0, 1, …` in the order in which they first appear. Raw Windows indices (`CoreIndex`, `LastLevelCacheIndex`, group-relative) never leave the parser, and an LLC shared across two groups is one `llc`. `CpuTopology::validate` checks: non-empty and at most 4,096 entries; strictly sorted; `index < 64`; unique `cpu_set_id`; dense `core`/`llc`; the threads of one core share group, LLC and efficiency class; one `Llc` per `llc`, `size > 0`, `level` in `1..=4`. The parser output, the fake and every fixture go through it.

### Parser

`CpuTopology::from_windows(cpu_sets, processor_info)` in `rerun-proto::cpu::parse`: pure, safe Rust without dependencies, reading fields by offset from the byte slices in the layout of a 64-bit process (`KAFFINITY` = 8 bytes). Every record header must fit, `Size` must be non-zero, at least the minimum of its type (with its variable mask array) and fit in the returned length. `GroupCount == 0` in a cache record (reserved before Windows 11) counts as 1. Mask bits of inactive processors are ignored.

| Structure (64-bit) | Offsets used |
|---|---|
| `SYSTEM_CPU_SET_INFORMATION` (32 bytes, minimum 20) | `Size` 0, `Type` 4, `Id` 8, `Group` 12, `LogicalProcessorIndex` 14, `CoreIndex` 15, `LastLevelCacheIndex` 16, `EfficiencyClass` 18, `AllFlags` 19 |
| `SYSTEM_LOGICAL_PROCESSOR_INFORMATION_EX` | `Relationship` 0, `Size` 4, union 8 |
| `PROCESSOR_RELATIONSHIP` (from record start) | `EfficiencyClass` 9, `GroupCount` 30, `GroupMask[]` 32 |
| `CACHE_RELATIONSHIP` (from record start) | `Level` 8, `CacheSize` 12, `Type` 16, `GroupCount` 38, `GroupMasks[]` 40 |
| `GROUP_RELATIONSHIP` (from record start) | `ActiveGroupCount` 10, `GroupInfo[]` 32 (48 bytes each: `ActiveProcessorCount` 1, `ActiveProcessorMask` 40) |
| `GROUP_AFFINITY` (16 bytes) | `Mask` 0, `Group` 8 |

The FFI lives in one module per binary: `rerun-core::sys::win::cpu` now (size query, `u64`-aligned buffer, at most 4 retries on `ERROR_INSUFFICIENT_BUFFER`, 1 MiB cap, only the returned length goes to the parser), a copy of the same two calls in `rerun-launch` (`src/win/cpu.rs`, 64-bit builds only, ADR 0010 amendment P3-1b). `sys::win::WinTopology` reads both on every call. A layout test compares these offsets with `offset_of!` on the `windows-sys` structures (all equal, 2026-11-05). Banned in `clippy.toml`: both calls outside `sys::win::cpu`, every other processor-count source (`GetSystemInfo`, `GetNativeSystemInfo`, `GetLogicalProcessorInformation`, `Get{Active,Maximum}Processor{,Group}Count`, `NtQuerySystemInformation`, `std::thread::available_parallelism`) and every affinity, CPU Set and Job Object limit setter until phase 3.

## Cases

| Case | Detection | Rule effect |
|---|---|---|
| SMT (Intel markets it as Hyper-Threading; Windows reports both as `LTP_PC_SMT`) | several `LogicalCpu` with the same `core` | `smt: off` → one thread per core, on Intel and AMD alike |
| Multiple CCDs (Ryzen 9, Threadripper) | several `llc` groups | `single_l3: true` → all threads from one group |
| X3D with 2 CCDs | `llcs` sizes unequal | `prefer_l3: largest` → V-Cache CCD |
| Intel hybrid (P/E) | several `efficiency_class` | `prefer: performance` → highest class |
| LP E-cores (Core Ultra) | own LLC with a lower `level` (L2 as last level); the class alone may not tell them from E-cores | never for games: step 1 drops them, no rule selects them |
| > 64 threads | several groups | the game stays in one group (step 1); the mask is per group |
| 32-bit game | PE header x86 | only indices below 32 of the group (step 2) |
| Zen 2 CCX (Ryzen 3000) | two `llc` groups of 4 cores per CCD | `single_l3: true` → 4 cores, not 8; never infer the group size from the product name |
| X3D with V-Cache on both CCDs (9950X3D2) | several `llc` groups, **equal** sizes | `prefer_l3: largest` → tie → same as `single_l3` (see step 4) |
| Hybrid without SMT (Arrow Lake, Lunar Lake, Panther Lake) | several `efficiency_class`, one thread per `core` | `smt: off` is a no-op, not an error |
| Compact cores (Zen 5c, later Zen 6c) | own `llc` group with a smaller size; efficiency class still to be verified | `single_l3` → the cluster with more threads (Zen 5c); `prefer_l3: largest` → full-size cores |
| Intel with several compute tiles (Nova Lake-S, unreleased) | several `llc` groups on one Intel package | treated exactly like dual-CCD Ryzen: `single_l3` keeps a game on one tile |
| Community fix for stutter with Vsync (PCGW, Assassin's Creed II, "Stuttering and/or screen tearing with Vsync on or off": "removing the first core of your CPU availability" in Task Manager, or Process Lasso to "remove CPU 0 access") | logical processor 0 of group 0, the processor Task Manager calls "CPU 0" | `exclude_first: thread` → every candidate except CPU 0, which is what the masks quoted there do (`e`, `fe` on 4 cores / 8 threads, which keeps CPU 1, `3e`, `ffe`, `fffe`); `exclude_first: core` → also its SMT sibling (step 4b), for Topos whose source names a whole core (PCGW names none for AC II). The fix is the instruction, not a mask: `fffe` is "all but CPU 0" only on a 16-thread machine; read literally on a larger one it means CPUs 1–15 only |

## Selection algorithm (order)

`rerun_proto::cpu::rule::select(topology, rule, bitness)` (ADR 0022), pure, on the live topology at every start:

1. **Group.** Candidates = the logical CPUs of the group with the most logical CPUs; on a tie the lowest group number (a machine with one group: group 0). Within it, every LLC whose `level` is below the highest `level` in the group drops out: LP E-cores sit on their own L2 as last level next to an L3, and no rule ever selects them. A machine whose LLCs all have the same level (e.g. an old CPU with two L2s and no L3) keeps them all.
2. **32-bit.** For an x86 game only indices `< 32` stay. A WOW64 process holds every affinity mask as a 32-bit value, so a bit at index 32 or higher is invisible to the game and lost when it reads and sets its own mask (ADR 0022, B6). The limit comes before the L3 step, so the L3 choice only sees processors the game can address. Nothing left → error (`bitness`).
3. **`prefer: performance`** → only the highest `efficiency_class` among the candidates.
4. **`prefer_l3: largest`** → the LLC with the largest size, then the most candidates, then the lowest `llc` number. **`single_l3`** alone → the LLC with the most candidates, then the largest size, then the lowest `llc` number. Candidates here are the threads left before the SMT step (so SMT siblings count). Either way exactly one LLC: a rule with `single_l3` or `prefer_l3` never spreads a game across tied LLCs (9950X3D2, plain dual-CCD parts, two Nova Lake tiles). Without either, all LLCs left after step 3 stay. The number of cores per LLC is always read, never assumed (4 on Zen 2, 8 on Zen 3–5, up to 12 on Zen 6, 16 on Zen 6c).

   **4b. `exclude_first`** (ADR 0022, amendment P4-13) → `thread` drops logical processor 0 of group 0 (Task Manager's "CPU 0", a fixed identity on every machine); `core` drops every thread of the physical core that holds it (CPU 0 and its SMT sibling; without SMT the same as `thread`). A no-op when CPU 0 is not in the group of step 1 (unequal groups, the larger one is not group 0) or not in the topology at all; the group is never changed because of CPU 0. After the L3 step, so excluding CPU 0 never moves the LLC choice (on the 7950X3D `single_l3` stays on the V-Cache CCD with 15 candidates against 16); before the SMT and `max_threads` steps, which fill up from what is left.
5. **`smt: off`** → only the first remaining thread (lowest index left after step 4b) of each `core`. With `exclude_first: thread` CPU 1 stands in for core 0; with `core` core 0 is gone.
6. **`max_threads: N`** → the first `N` in the order "the first thread of every core, then the second thread of every core, …", each by index: cores before SMT siblings. On the 5950X, `max_threads: 8` with `single_l3` gives 8 cores × 1 thread on CCD 0 with `smt` on or off.
7. **Empty result** → error naming the step that emptied the candidates (`bitness`, `exclude_first`, or `max_threads: 0`), never a silent fallback. `exclude_first` empties the set only when everything left after step 4 is CPU 0 or its core (a one-processor VM, or an LLC of CPU 0 alone chosen by step 4). Steps 1, 3, 4 and 5 cannot empty a non-empty candidate set.

On the 5950X (cores are pairs `2n`, `2n+1`): `exclude_first: thread` → `0xFFFFFFFE` (31 of 32), with `smt: off` `0x55555556` (16, CPU 1 for core 0); `exclude_first: core` → `0xFFFFFFFC` (30), with `smt: off` `0x55555554` (15); `thread` with `single_l3, max_threads: 8` → `0x5556` (8 cores × 1 thread).

The result is one group, a mask within it, the CPU Set IDs of the same processors and "`threads` of `of`" (`of` = all logical processors of the machine). Golden snapshot of every fixture × a rule table × both bitnesses: `tests/fixtures/cpu/select.golden`; properties (subset of the group, one group, no LLC below the top level, x86 below index 32, one LLC with `single_l3`/`prefer_l3`, `max_threads` a prefix, never CPU 0 with `exclude_first` nor its core with `core`, and with `smt` on and no `max_threads` exactly the selection without `exclude_first` minus what it excludes) on every fixture and on random topologies.

## Coverage by CPU family (as of 2026-11-05)

Rerun keeps no model list; every row below is handled by the rules above. The table records what each family looks like to the parser, so fixtures and tests can target the differences. "Unreleased" rows come from announcements and leaks and must be re-checked against a real dump before they are treated as fact.

| Family | Status | What the parser sees | Notes | Map names (P5-CPUNAMES) |
|---|---|---|---|---|
| Intel Core 6th–11th gen | released | one `llc`, one efficiency class, SMT on most SKUs | fixture `i5-6600.json` (no SMT) | shared L3 |
| Intel Core 12th–14th gen (Alder/Raptor Lake) | released | one `llc`, two classes, SMT on P-cores only | | shared L3, E-core modules (4 E-cores per L2) |
| Core Ultra 100 (Meteor Lake, mobile) | released | three core types; LP-E on the SoC tile with their own `llc` (level 2) | | shared L3, E-core modules, power-saving cores (L2, no L3) |
| Core Ultra 200S/HX (Arrow Lake, incl. 200K Plus) | released | two classes, no SMT, one `llc` | 200H/U add two LP-E cores | shared L3, E-core modules |
| Core Ultra 200V (Lunar Lake) | released | 4 P + 4 LP-E, no SMT; LP-E cluster outside the P-core ring | | shared L3, power-saving cores (L2, no L3) |
| Core Ultra Series 3 (Panther Lake, mobile) | released (CES 2026) | 4P + 4LP-E or 4P + 8E + 4LP-E; LP-E use the same core design as the E-cores on a separate power island | **the efficiency class alone may not separate E from LP-E**; the `llc` must. Verify with a dump. | shared L3, E-core modules, power-saving cores |
| Core Ultra 400 (Nova Lake-S, desktop) | unreleased (announced/leaked, H2 2026 or later) | up to 16P + 32E + 4LP-E on two compute tiles, each with its own large LLC | first Intel desktop part with several L3 groups | L3 group per tile (several L3s on top are neutral), E-core modules, power-saving cores |
| Ryzen 1000/2000 (Zen, Zen+) | released | CCX of 4 cores with their own L3 | Zen+ is the oldest officially supported by Windows 11 | CCX n; Threadripper 1000/2000 and EPYC 7001 (several dies of two CCXs) would show "CCD d" (known limit) |
| Ryzen 3000 (Zen 2) | released | per CCD two CCX of 4 cores, 16 MB L3 each | | CCX n; CCD d only where a Windows die holds two L3s (unmeasured: one die per CCD expected) |
| Ryzen 5000/7000/9000 (Zen 3–5) | released | per CCD one group of 8 cores, 32 MB L3; Ryzen 9 has two | fixture `ryzen9-5950x` (real dump) | CCX n (each die holds one L3: no CCD level, user decision Q1 a); measured on the 5950X |
| X3D, one CCD (5800X3D, 7800X3D, 9800X3D) | released | one `llc` | | CCX 0 |
| X3D, two CCDs, V-Cache on one (7900X3D, 7950X3D, 9900X3D, 9950X3D) | released | two `llc`, unequal sizes | see pitfall on AMD's driver | CCX 0, CCX 1, "largest cache" on the V-Cache one |
| X3D, V-Cache on both CCDs (9950X3D2 Dual Edition) | released (April 2026) | two `llc`, equal sizes (96 MB each) | tie-break in step 3 | CCX 0, CCX 1, no mark (equal) |
| Ryzen AI 300 (Strix Point) | released | Zen 5 and Zen 5c clusters with different L3 sizes | efficiency class to be verified | CCX 0, CCX 1 (one die); compact cores get no name of their own yet |
| Ryzen AI Max (Strix Halo) | released | two Zen 5 CCDs, like desktop Ryzen 9 | | CCX 0, CCX 1 |
| Zen 6 desktop/mobile | unreleased (late 2026 to 2027) | CCD with up to 12 cores and 48 MB L3, up to two CCDs; Zen 6c up to 16 per CCD | the reason group sizes are never assumed | CCX n (verify with a dump) |
| Threadripper, EPYC, Xeon | released | many `llc` groups, more than 64 threads, several processor groups | | AMD: CCX n (CCD d where a die holds two L3s, e.g. Bergamo-like parts); Xeon: shared L3 per group, several on top neutral |
| Windows on ARM (Snapdragon X) | out of scope for v1 | — | `tested_on: [arm64]` in the Topo format | — |

## Pitfalls

- **Core count ≠ affinity.** `GetSystemInfo().dwNumberOfProcessors` stays the same, no matter which mask is set. Games that count this way and crash with too many cores need `inproc` with `report_cores`.
- **Hard vs. soft.** Affinity (Job Object group affinity, `SetProcessAffinityMask`) is hard. CPU Sets (`SetProcessDefaultCpuSets`) are a preference; often better on hybrid CPUs because Thread Director can keep working. Default: hard.
- **Games that set affinity themselves.** Only `hold` (set again) or `inproc` (hook) helps.
- **Vendor schedulers already at work.** On dual-CCD X3D parts with V-Cache on one CCD, AMD's chipset driver parks the other CCD for games it recognises (via Game Bar); on Intel hybrid parts Thread Director steers threads. Rerun's rule must agree with them (`prefer_l3: largest` picks the same CCD the driver keeps awake) and never fight them. Parked state is ignored by the parser on purpose; the post-launch check reports what the game actually got.

## UI

Thread tiles grouped by topology: one row per L3 group or core type, SMT siblings as a pair, V-Cache CCD marked. Presets are generated from the detected system ("P-cores only" only on hybrid, "V-Cache CCD only" only on X3D with 2 CCDs).

**Your own rule ("Advanced", ADR 0029):** the user sets a rule of the declarative fields themselves, in the app or with `rerun plan <app-id> --cpu <field>=<value>,…`: `max_threads` (1 to 1024), `smt`, `single_l3`, `prefer`, `prefer_l3`, `exclude_first`, `mode`, each optional, at least one; never `report_cores` and never a single logical processor or a thread number (the rule is selected again on every start, like a Topo's; a pick of processors is its own thing, below). The preview shows what the rule selects on this computer now (`prim::launch_method::on_this_machine`, never part of the plan), so the user sees the effect of `smt: false` or `prefer_l3: largest` before applying. The app's Advanced section shows the same selection **live while the user edits the fields**, before any plan: `flow::rule_view` (`prim::rule_on_this_machine`) on the topology read once per session, for the bitness of the main program, in one sentence with the count of logical processors, the cache group (number, level, size), the cores as ranges and whether both threads of a core are used (for example "8 of 32 logical processors: cache group 0 (L3, 32 MB), cores 0–7, without SMT" for `max_threads 8, smt false, single_l3` on a Ryzen 9 5950X). The steps of the thread limit it offers come from the topology too (`flow::thread_steps`). Example (Tomb Raider: Underworld, app 8140, Steam starts `tru.exe` itself): `rerun plan 8140 --cpu max_threads=8,smt=false --priority above_normal --dry-run`.

**Your own pick (ADR 0033, ADR 0029 amendment P5-CPUMAP):** instead of a rule the user may name the logical processors of one group by hand, bound to this PC's processor layout. `rerun system --cpus` draws the map a pick is made on (`flow::cpu_map`): the layout fingerprint, per processor group its cache groups (level, size, "the largest cache" where the others are smaller, LP E-cores marked as power-saving cores) and their cores (P-, E- or LP E-core on a hybrid PC) with their logical processors, and on a group with indices of 32 or above that a 32-bit game uses 0 to 31 only. `rerun plan <app-id> --cpus [<group>:]<list> [--cpu-mode hard|soft]` takes those numbers (`2-15`, `0,2,4-7`, `1:0-63`) with the layout read now. The planner refuses a pick that cannot be bound: no readable topology, another layout, a group or index this PC lacks, an index of 32 or above for an x86 chain, every logical processor ("limits nothing"); LP E-cores are allowed and the readout notes them. The preview shows the selection here and that the pick holds only on this layout. Principle: a pick is the user's own choice for this machine, never Topo content and never mapped onto another layout; after any change of the processors it starts the game without it (`layout_changed`) and is made again. Example: `rerun plan 8140 --cpus 2-15 --dry-run`.

## Names of the map's blocks (ADR 0010 amendment P5-CPUNAMES)

The map (`rerun system --cpus`, the app's Advanced section) names every block with the word its vendor uses, derived from the structure measured on this PC by the pure `hw::cpu_names::names(topology, facts)`, never from a model list. The facts choose the vocabulary; the blocks, their sizes and borders always come from the topology. Where the structure does not settle a name, the block keeps a neutral one ("L3 group n"): honest rather than wrong.

Basis, in this order: facts unreadable → neutral; a virtual machine (hypervisor present, not the Hyper-V root partition) → neutral, because its processors need not be the real ones; AMD from family `0x17` (Zen) → AMD; Intel → Intel; anything else (another vendor, AMD before Zen, no `CPUID`) → neutral. Then per processor group, with `top` the group's highest last-level cache level:

| # | Basis | Condition | Name |
|---|---|---|---|
| R1 | AMD | block of level 3 | **CCX n** (AMD: the cores sharing one L3) |
| R2 | AMD | Windows reports at least two dies with processors of the topology (at most 4,096, none equal to a whole package: that is a socket), every processor of the topology is in exactly one, every LLC lies in one die, the dies follow the cache order without coming back, **and** at least one die holds two or more L3s | additionally **CCD d** above its CCXs. Where each die holds exactly one L3 (Zen 3 to 5, Threadripper) Windows' "die" cannot be told from a CCX, so only "CCX n" (user decision Q1 a, 2026-12-09); a measured Zen 2 dump with a die over two L3s raises this case with an ADR line |
| R3 | all | unequal sizes of the normal blocks of a group | the mark "largest cache" as before (no "V-Cache", user decision Q2 a) |
| R4 | Intel | exactly one L3 on `top` in the group | **shared L3**; several (Nova Lake tiles, Xeon) → neutral L3 groups |
| R5 | Intel, hybrid | the L2 facts are consistent (every thread of a core in the same L2, each processor in at most one, every L2 inside one LLC); an L2 holds two or more cores, all below the group's top efficiency class, in a block on `top` above level 2 | **E-core module m** inside its block, with its L2 size; inconsistent → no modules |
| R6 | Intel | block of level 2 below a `top` of 3 | **power-saving cores** (L2, no L3) |
| F | any | everything else | **L<level> group n** |

Known limit: Zen and Zen+ parts with several dies (Threadripper 1000/2000, EPYC 7001) hold two CCXs per die and show the die as "CCD", although AMD uses that word from Zen 2 on; telling them apart would need the model number, which Rerun does not use for names. Compact cores (Zen 5c, R7) get no name of their own until a dump shows Windows reports them in their own efficiency class; they stay "CCX n". Numbers are dense in Windows' order (`n` is the map's `llc` number, `d` and `m` count in order of first appearance), not physical positions: a Threadripper with disabled CCDs still counts 0, 1, 2, … The names are display only: every rule, pick, fingerprint, plan and launch profile path takes `CpuTopology` alone, and a test confirms the map's layout, blocks, cores and locks are the same with and without facts.

## Test fixtures

`tests/fixtures/cpu/` (see its `README.md`). A real machine is stored **raw**: `<cpu>.raw.json` (format 1, or format 2 with the die and module buffers and the allowlisted `CPUID` words) holds the bytes of the calls as hex, next to it `<cpu>.json` is the expected parsed `CpuTopology`; a test parses the raw file and compares. Every fixture has a sidecar `facts/<cpu>.json` with its structure facts (test input, marked measured, datasheet or synthetic; a format-2 dump must give its sidecar exactly), and `names.golden` is the reviewed snapshot of the names of every fixture with its facts and as a guest, unreadable, without dies, with dies that split an L3 and with an L2 across two LLCs. Machines without a dump are parsed-only fixtures (`CpuTopology` JSON, validated). Parser edge cases are byte records built in the `rerun-proto` tests.

Present: `ryzen9-5950x.raw.json` + `ryzen9-5950x.json` (2 CCD, 32 T, real dump, Windows 11 build 26300), and built from datasheets or announcements (the README lists the assumptions each one makes until a dump exists): `i5-6600.json`, `ryzen9-7950x3d.json`, `ryzen9-9950x3d2.json` (equal V-Cache, tie-break), `ryzen7-3700x.json` (Zen 2, two CCX per CCD), `ryzen-ai-9-hx370.json` (Zen 5 + Zen 5c), `i9-14900k.json`, `core-ultra-9-285k.json`, `core-ultra-7-155h.json` (LP-E), `core-ultra-7-258v.json` (Lunar Lake, LP-E), `core-ultra-x9-388h.json` (Panther Lake, E and LP-E in one class), `threadripper-7980x.json` (two groups of 64). Synthetic, until real hardware exists: `nova-lake-2tile.json` (two compute tiles), `zen6-12c.json` (12 cores per CCD), `ryzen9-5950x-smt-off.json` (the 5950X dump with SMT off: indices 0–15 still exist but mean 16 cores on both CCDs, the case a hand pick must not survive). `crates/rerun-core/tests/cpu_layout.rs` pins the layout fingerprint of every fixture; a changed value is a changed profile format.

## Sources (checked 2026-11-05)

- Panther Lake configurations and LP-E design: heise online, "Panther Lake notebook processor" (heise.de/-10748523); PCWorld, "Intel launches Core Ultra Series 3" (pcworld.com/article/3023764).
- Nova Lake-S tiles and bLLC (leaks, unreleased): Tom's Hardware and TweakTown reports on the 52/44/28/24-core bLLC configurations.
- Zen 2 CCX layout and Zen 6 CCD (12 cores, 48 MB L3, unreleased): Wccftech, "Zen 6 Olympic Ridge" core configurations.
- 9950X3D2 Dual Edition (V-Cache on both CCDs, 96 MB L3 each, April 2026): StorageReview and HotHardware reviews.

Sources of the names of the map's blocks (P5-CPUNAMES, 2026-12-09), vendors first:

- CCX as the cores that share one L3, CCX and CCD per generation: AMD, Processor Programming Reference (PPR) for the Zen families (`0x17`, `0x19`, `0x1A`), core complex definition.
- E-cores in modules of four sharing one L2; LP E-cores of Meteor Lake, Lunar Lake and Panther Lake outside the L3: Intel, 64 and IA-32 Architectures Optimization Reference Manual.
- `RelationProcessorDie` and `RelationProcessorModule` exist, their meaning is not documented beyond the name: Microsoft Learn, `LOGICAL_PROCESSOR_RELATIONSHIP` enumeration (winnt.h).
- Hypervisor vendor leaf `0x4000_0000` ("Microsoft Hv") and the partition privilege flags in `EBX` of `0x4000_0003` (`CreatePartitions` = bit 0, `CpuManagement` = bit 12, both held by the root partition): Microsoft, Hypervisor Top Level Functional Specification (TLFS), to be confirmed against its current text; the same pair as the root detection of Linux' `mshyperv` driver; matches the measurement on the developer machine above.
