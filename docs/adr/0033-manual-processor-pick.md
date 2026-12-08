# ADR 0033 · Manual processor pick ("Advanced")

**Status:** proposed · 2026-11-27, slices K-1 and K-2 built 2026-12-08 (accepted with slice K-3) · extends ADR 0029 (moves "single processors" from phase 6 to phase 5, user 2026-11-27; amendment P5-CPUMAP), ADR 0022 (amendment P5-CPUMAP: the pick branch of profile format 3) · phase 5, plan P5-CPUMAP, slices K-1 (format and shim), K-2 (core and CLI), K-3 (the map in the app)

## Context
Experts want to choose the logical processors of a game by hand, on a map of their CPU. docs/03 keeps Topos to rules ("never thread numbers"), because a thread number means something else on every machine, and on the same machine after SMT or cores are switched in the firmware: with SMT off a 5950X still has indices 0 to 15, but they are 16 cores on both CCDs instead of CCD 0 with both threads. A hand pick is the user's choice for this PC, not Topo content, but it must never be applied to a processor layout it was not made for.

## Decision
- A pick is one processor group and a mask within it (`rerun_proto::cpu::pick::CpuPick`), with its mode (hard/soft) and the fingerprint of the layout it was made on (`Layout`, user decision D1 a: FNV-1a 64 over every logical processor's group, index, core, LLC and efficiency class and every LLC's level and size, in a tagged, versioned byte stream; never CPU Set IDs). It is a change detector, not a security boundary (the profile is user-writable, ADR 0022 D2).
- **The fingerprint procedure v1 is part of the profile format.** Changing it (a field, the order, the hash) means a new profile format, whose shim still computes v1 for older files; goldens pin the value of every CPU fixture (`crates/rerun-core/tests/cpu_layout.rs`).
- Only in the user's own settings (`ManualLaunch.pick`, slice K-2), exclusive with the CPU rule. Topos cannot express it: the catalogue has no such field.
- LP E-cores may be picked (user decision D2 b): marked as power-saving cores with a note in the readout, no refusal in the planner or the shim (on a Lunar Lake part the E-cores are only LP E-cores).
- Planner (slice K-2), in this order: refused without a readable topology, on another layout, for a group that does not exist, for an index the group lacks, with an index of 32 or above for an x86 chain (ADR 0022 B6), and when it covers every logical processor ("limits nothing"). Never refused for an LP E-core (D2 b overrides the plan draft's refusal; the readout notes it). F5, the anti-cheat rule and `run` apply as for a rule.
- Profile format 3 gets, before the format freeze (R5), a third branch `cpu=pick` next to `none` and `rule`, with exactly `cpu.group`, `cpu.mask`, `cpu.mode`, `cpu.layout` (ADR 0022 amendment P5-CPUMAP). `PROFILE_FORMAT` stays 3; every existing file keeps its bytes; formats 1 and 2 refuse `cpu=pick`.
- `rerun-launch` computes the layout at every start; a different layout starts Steam's command unchanged and records `layout_changed` (ADR 0022 D3). It never maps a pick onto another layout.
- The app shows a map (one block per cache group, cores with their threads, P/E/LP-E), quick actions, and a readout; the CLI takes `--cpus` (slices K-2, K-3).

## Alternatives
- Check only that the picked indices exist: guesses after an SMT or CPU change (rejected, D1 c).
- Store per-processor core, LLC and class in the profile: more tolerant, larger profile and codec (not taken, D1 b).
- Store a rule derived from the pick: cannot express arbitrary picks.
- Profile format 4, written for every profile: keeps "format = key set" strict and lets an old shim say `UnsupportedFormat(4)`, but changes the bytes of every profile, 21 goldens and two scripts while format 3 is not frozen yet (not taken; an old shim reading `cpu=pick` says `BadValue`, accepted for the private alpha).
- LP E-cores visible but locked (D2 a): fewer test cases, but on Lunar Lake no E-core could ever be picked (not taken).

## Consequences
New `rerun_proto::cpu::pick`, the pick branch of profile format 3, the result reason `layout_changed`, `ManualLaunch.pick` before the format freeze (R5). A pick has to be made again after any change of the processor layout; a fingerprint that changes without a change of the processors (Game Mode, a driver or firmware update) would fail closed and is measured on the developer machine first (docs/09, D-1). A live pick is carried over under a plan that sets no CPU limit only while the layout is the same; otherwise that plan is refused (`EngineError::KeptPick`).

## Core and CLI as built (slice K-2, 2026-12-08)
- **Wire form:** `prim::CpuPickSpec { group, processors, mode?, layout }` (`LayoutText`: 16 lower-case hex digits) in `ManualLaunch.pick` (plan format, before R5) and `LaunchMethodSpec.pick` (the step; also in a step file, a test feature). Form: `CpuPickSpec::form` (1 to 64 indices, ascending, each once, below 64), checked by `Manual::check` with both rule sets.
- **Planner:** `PlanCtx::cpu` is the topology the front end read, only when the selection or the live profile holds a pick. The refusals of "Decision" above, in that order: unreadable, layout, group, missing indices, x86, "limits nothing". The profile is `cpu=pick` with the live layout (`rerun plan 8140 --cpus 2-15 --dry-run` shows it).
- **Carry-over:** a live pick is the rule part of the live profile like a rule (`topo::RulePart.pick`); kept under an options plan only when its layout is this PC's, otherwise `EngineError::KeptPick { txn }`. `ReplacesRule` for every replacement between rules and picks; the same pick again plans nothing.
- **Readout:** `MachineWhy::{LayoutChanged, PickMissing}`, `MachineView.low_power`; `flow::cpu_map` (the map, also for `rerun system --cpus`), `flow::pick_view`.
- **Deviations from the plan:** no `NotYet`: the whole of K-2 is built. The map's LP E-core blocks are marked, never locked (D2 b); `ThreadLock` has only `X86Beyond32`. `CpuMapView` has no `name` (review nit: the name is the system profile's). `AdvancedView.{cpu_name, live_pick_stale}` and `pick_from_rule` stay with K-3.
