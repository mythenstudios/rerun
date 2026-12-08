//! Golden tests of `rerun system` (ADR 0016, `docs/09-testing.md`, "CLI"). Everything renders
//! through `Out`, so the last-resort net is checked to never fire.
//!
//! Apart from the developer machine's `0x1002`/`0x7550` (the built-in table's one entry),
//! device IDs here are synthetic.

use std::io;

use rerun_core::hw::arch::{TableError, TableErrorKind, TablePos};
use rerun_core::hw::{
    self, ArchId, GpuArch, GpuArchTable, GpuEntry, GpuProfile, GpuVendor, SystemProfile,
};
use rerun_core::sys::fake::{FakeSystem, FakeSystemBuilder, RYZEN_5950X_BRAND};
use rerun_core::sys::registry::{Hive, RegKey, RegValue, RegView};
use rerun_core::sys::{GpuAdapter, SysErrorKind};

use super::{render, system};
use crate::cli::Exit;
use crate::out::Out;
use crate::out::tests::Failing;

const RYZEN_5950X: &str = include_str!("../../../../tests/fixtures/cpu/ryzen9-5950x.json");
const I5_6600: &str = include_str!("../../../../tests/fixtures/cpu/i5-6600.json");

fn adapter(name: &str, vendor_id: u32, device_id: u32, vram: u64, software: bool) -> GpuAdapter {
    GpuAdapter {
        name: name.to_owned(),
        vendor_id,
        device_id,
        dedicated_video_memory: vram,
        software,
        ..GpuAdapter::default()
    }
}

/// The developer machine's discrete card, as `dump_gpu_adapters` reported it.
fn rx_9070_xt() -> GpuAdapter {
    adapter("AMD Radeon RX 9070 XT", 0x1002, 0x7550, 16 << 30, false)
}

fn basic_render_driver() -> GpuAdapter {
    adapter("Microsoft Basic Render Driver", 0x1414, 0x8c, 0, true)
}

fn table() -> &'static GpuArchTable {
    GpuArchTable::builtin().unwrap()
}

/// The developer machine's shape: RX 9070 XT and the Basic Render Driver, the 5950X with its
/// brand string, a build with `UBR`.
fn dev_machine() -> FakeSystemBuilder {
    machine()
        .cpu_brand(RYZEN_5950X_BRAND)
        .topology_json(RYZEN_5950X)
}

/// The developer machine's GPUs and build, no topology and no brand string (synthetic CPUs).
fn machine() -> FakeSystemBuilder {
    FakeSystem::builder()
        .gpu(rx_9070_xt())
        .gpu(basic_render_driver())
        .os_build(26300, Some(9711))
}

/// `name` as `CPUID` returns it: NUL-padded to 48 bytes.
fn brand(name: &[u8]) -> [u8; 48] {
    let mut raw = [0; 48];
    raw[..name.len()].copy_from_slice(name);
    raw
}

fn read(b: FakeSystemBuilder, table: Option<&GpuArchTable>) -> SystemProfile {
    hw::read(&b.build().unwrap(), table)
}

fn shown(p: &SystemProfile, table_error: Option<&TableError>) -> String {
    let mut out = Out::new(Vec::new());
    out.lines(&render(p, table_error)).unwrap();
    String::from_utf8(out.into_inner()).unwrap()
}

const DEV_CPU: &str = "\
CPU
  name: AMD Ryzen 9 5950X 16-Core Processor
  2 L3 groups x 8 cores x 2 threads (16 cores, 32 threads)
  L3 group 0: 32 MiB, 8 cores x 2 threads, cores 0-7
  L3 group 1: 32 MiB, 8 cores x 2 threads, cores 8-15
  efficiency class 0: 16 cores, 32 threads
  hybrid: no (1 efficiency class)
";

const CONDITIONS: &str = "Conditions (the facts Topo `when` keys are evaluated against)\n";

#[test]
fn the_developer_machine() {
    let p = read(dev_machine(), Some(table()));
    let expected = format!(
        "\
GPU
  adapter 0: AMD Radeon RX 9070 XT
    AMD, PCI 0x1002:0x7550, 16384 MiB VRAM, integrated: no, architecture: rdna4

{DEV_CPU}
OS
  Windows build 26300.9711

{CONDITIONS}  gpu.vendor: amd
  gpu.arch: rdna4
  gpu.integrated: false
  gpu.hybrid: false
  cpu.threads: 32
  cpu.hybrid: false
  os.build: 26300
"
    );
    assert_eq!(shown(&p, None), expected);
}

#[test]
fn system_prints_the_profile_and_exits_0() {
    let sys = dev_machine().build().unwrap();
    let (mut out, mut err) = (Out::new(Vec::new()), Out::new(Vec::new()));
    assert_eq!(system(&sys, false, &mut out, &mut err), Exit::Report);
    let expected = shown(&hw::read(&sys, Some(table())), None);
    assert_eq!(String::from_utf8(out.into_inner()).unwrap(), expected);
    assert!(err.into_inner().is_empty());
}

#[test]
fn system_on_a_closed_pipe_exits_0_and_on_a_write_error_1() {
    let sys = dev_machine().build().unwrap();
    for (kind, exit, stderr) in [
        (io::ErrorKind::BrokenPipe, Exit::Report, ""),
        (
            io::ErrorKind::PermissionDenied,
            Exit::Fatal,
            "rerun: cannot write the output: permission denied\n",
        ),
    ] {
        let mut out = Out::new(Failing {
            kind,
            ok: 2,
            written: Vec::new(),
        });
        let mut err = Out::new(Vec::new());
        assert_eq!(system(&sys, false, &mut out, &mut err), exit);
        assert_eq!(String::from_utf8(err.into_inner()).unwrap(), stderr);
        assert_eq!(
            String::from_utf8(out.into_inner().written).unwrap(),
            "GPU\n  adapter 0: AMD Radeon RX 9070 XT\n"
        );
    }
}

/// An entry as `hw` builds it.
fn entry(a: GpuAdapter, arch: Option<&str>, integrated: Option<bool>) -> GpuEntry {
    GpuEntry {
        vendor: GpuVendor::from_id(a.vendor_id),
        arch: arch.map_or(GpuArch::Unknown, |id| {
            GpuArch::Known(ArchId::new(id).unwrap())
        }),
        integrated,
        adapter: a,
    }
}

/// The GPU block and the four GPU conditions of `p`.
fn gpu_part(p: &SystemProfile, table_error: Option<&TableError>) -> (String, String) {
    let all = shown(p, table_error);
    let gpu = all.split("\n\n").next().unwrap().to_owned();
    let conditions: Vec<&str> = all.lines().filter(|l| l.starts_with("  gpu.")).collect();
    (gpu, conditions.join("\n"))
}

#[test]
fn two_hardware_adapters_show_each_value_and_the_rule() {
    let mut p = read(dev_machine(), Some(table()));
    p.gpu = Ok(GpuProfile {
        adapters: vec![
            entry(
                adapter("Synthetic iGPU", 0x8086, 0x0F01, 128 << 20, false),
                None,
                None,
            ),
            entry(rx_9070_xt(), Some("rdna4"), Some(false)),
        ],
    });
    let (gpu, conditions) = gpu_part(&p, None);
    assert_eq!(
        gpu,
        "\
GPU
  adapter 0: Synthetic iGPU
    Intel, PCI 0x8086:0x0f01, 128 MiB VRAM, integrated: unknown, architecture: unknown \
(0x8086:0x0f01 not in the table)
  adapter 1: AMD Radeon RX 9070 XT
    AMD, PCI 0x1002:0x7550, 16384 MiB VRAM, integrated: no, architecture: rdna4
  note: GPU conditions (gpu.vendor, gpu.arch, gpu.integrated) are checked on each hardware \
adapter: yes if every one says yes, no if every one says no, else unknown"
    );
    assert_eq!(
        conditions,
        "  gpu.vendor: adapter 0: intel; adapter 1: amd\n  \
         gpu.arch: adapter 0: unknown (matches no value); adapter 1: rdna4\n  \
         gpu.integrated: adapter 0: unknown (matches no value); adapter 1: false\n  \
         gpu.hybrid: true"
    );
}

#[test]
fn an_integrated_adapter_from_the_table_and_another_vendor() {
    let mut p = read(dev_machine(), Some(table()));
    p.gpu = Ok(GpuProfile {
        adapters: vec![entry(
            adapter("Synthetic Adreno", 0x5143, 0x0001, 0, false),
            Some("xe2"),
            Some(true),
        )],
    });
    let (gpu, conditions) = gpu_part(&p, None);
    assert_eq!(
        gpu,
        "\
GPU
  adapter 0: Synthetic Adreno
    vendor 0x5143, PCI 0x5143:0x0001, 0 MiB VRAM, integrated: yes, architecture: xe2"
    );
    assert_eq!(
        conditions,
        "  gpu.vendor: other (vendor 0x5143, matches no value)\n  gpu.arch: xe2\n  \
         gpu.integrated: true\n  gpu.hybrid: false"
    );
}

#[test]
fn no_hardware_adapter() {
    let p = read(
        FakeSystem::builder()
            .gpu(basic_render_driver())
            .gpu(adapter(
                "Microsoft Basic Render Driver",
                0x1414,
                0x8c,
                0,
                false,
            ))
            .topology_json(RYZEN_5950X)
            .os_build(26300, Some(9711)),
        Some(table()),
    );
    let (gpu, conditions) = gpu_part(&p, None);
    assert_eq!(
        gpu,
        "GPU\n  no hardware adapter (software adapters are not counted)"
    );
    assert_eq!(
        conditions,
        "  gpu.vendor: no hardware adapter (matches no value)\n  \
         gpu.arch: no hardware adapter (matches no value)\n  \
         gpu.integrated: no hardware adapter (matches no value)\n  \
         gpu.hybrid: false"
    );
}

#[test]
fn the_adapters_could_not_be_read() {
    let p = read(
        FakeSystem::builder()
            .gpu_error(SysErrorKind::AccessDenied)
            .topology_json(RYZEN_5950X)
            .os_build(26300, Some(9711)),
        Some(table()),
    );
    let (gpu, conditions) = gpu_part(&p, None);
    assert_eq!(
        gpu,
        "GPU\n  could not read the graphics adapters: GPU: access denied: gpu adapters"
    );
    assert_eq!(
        conditions,
        "  gpu.vendor: unavailable (a condition on it is unknown)\n  \
         gpu.arch: unavailable (a condition on it is unknown)\n  \
         gpu.integrated: unavailable (a condition on it is unknown)\n  \
         gpu.hybrid: unavailable (a condition on it is unknown)"
    );
}

#[test]
fn an_invalid_table_makes_every_architecture_unavailable() {
    // `hw::read` without a table, as `system` does when `builtin()` fails.
    let p = read(dev_machine(), None);
    let e = TableError {
        at: TablePos::Entry(0),
        kind: TableErrorKind::Overlap { other: 0 },
    };
    let (gpu, conditions) = gpu_part(&p, Some(&e));
    assert_eq!(
        gpu,
        "\
GPU
  the built-in GPU architecture table is invalid, no architecture is available: gpu arch \
table: entries[0]: a device is also covered by entries[0]
  adapter 0: AMD Radeon RX 9070 XT
    AMD, PCI 0x1002:0x7550, 16384 MiB VRAM, integrated: unknown, architecture: unavailable \
(no valid architecture table)"
    );
    assert_eq!(
        conditions,
        "  gpu.vendor: amd\n  gpu.arch: unavailable (a condition on it is unknown)\n  \
         gpu.integrated: unavailable (a condition on it is unknown)\n  gpu.hybrid: false"
    );
}

#[test]
fn a_hostile_adapter_name_is_escaped() {
    let mut p = read(dev_machine(), Some(table()));
    let name = "Evil\u{1b}]0;title\u{7}\u{202E}GPU\u{E0041}\u{2028}x";
    p.gpu = Ok(GpuProfile {
        adapters: vec![entry(
            adapter(name, 0x1002, 0x7550, 16 << 30, false),
            Some("rdna4"),
            Some(false),
        )],
    });
    let (gpu, _) = gpu_part(&p, None);
    assert_eq!(
        gpu.lines().nth(1).unwrap(),
        r#"  adapter 0: "Evil\u{1b}]0;title\u{7}\u{202e}GPU\u{e0041}\u{2028}x""#
    );
    // A full-width or right-to-left name is legitimate and stays readable.
    p.gpu = Ok(GpuProfile {
        adapters: vec![entry(
            adapter("Ｒａｄｅｏｎ שלום", 0x1002, 0x7550, 0, false),
            None,
            None,
        )],
    });
    let (gpu, _) = gpu_part(&p, None);
    assert_eq!(
        gpu.lines().nth(1).unwrap(),
        "  adapter 0: Ｒａｄｅｏｎ שלום"
    );
}

#[test]
fn a_four_core_cpu_without_smt() {
    let p = read(
        machine()
            .topology_json(I5_6600)
            .cpu_brand(brand(b"Intel(R) Core(TM) i5-6600 CPU @ 3.30GHz")),
        Some(table()),
    );
    let all = shown(&p, None);
    let cpu = all.split("\n\n").nth(1).unwrap();
    assert_eq!(
        cpu,
        "\
CPU
  name: Intel(R) Core(TM) i5-6600 CPU @ 3.30GHz
  1 L3 group x 4 cores x 1 thread (4 cores, 4 threads)
  L3 group 0: 6 MiB, 4 cores x 1 thread, cores 0-3
  efficiency class 0: 4 cores, 4 threads
  hybrid: no (1 efficiency class)"
    );
    assert!(
        all.contains("  cpu.threads: 4\n  cpu.hybrid: false\n"),
        "{all}"
    );
}

/// A topology fixture as JSON (validated by the fake): per core `(core, threads, llc,
/// efficiency class)`, per last-level cache `(level, size)`.
fn topology_json(cores: &[(u32, usize, u32, u8)], llcs: &[(u8, u64)]) -> String {
    let mut cpus = Vec::new();
    for &(core, threads, llc, class) in cores {
        for _ in 0..threads {
            let i = cpus.len();
            cpus.push(format!(
                r#"{{"cpu_set_id":{},"group":0,"index":{i},"core":{core},"llc":{llc},"efficiency_class":{class}}}"#,
                0x100 + i
            ));
        }
    }
    let llcs: Vec<String> = llcs
        .iter()
        .map(|(level, size)| format!(r#"{{"level":{level},"size":{size}}}"#))
        .collect();
    format!(
        r#"{{"cpus":[{}],"llcs":[{}]}}"#,
        cpus.join(","),
        llcs.join(",")
    )
}

/// A synthetic hybrid part: 2 P-cores with SMT (class 1), 4 E-cores (class 0), one L3.
fn hybrid() -> String {
    topology_json(
        &[
            (0, 2, 0, 1),
            (1, 2, 0, 1),
            (2, 1, 0, 0),
            (3, 1, 0, 0),
            (4, 1, 0, 0),
            (5, 1, 0, 0),
        ],
        &[(3, 12 << 20)],
    )
}

#[test]
fn a_hybrid_cpu() {
    let p = read(machine().topology_json(&hybrid()), Some(table()));
    let all = shown(&p, None);
    let cpu = all.split("\n\n").nth(1).unwrap();
    assert_eq!(
        cpu,
        "\
CPU
  name: not reported by the processor
  1 L3 group, 6 cores, 8 threads (threads per core differ)
  L3 group 0: 12 MiB, 6 cores, 8 threads, cores 0-5
  efficiency class 0: 4 cores, 4 threads
  efficiency class 1: 2 cores, 4 threads
  hybrid: yes (2 efficiency classes)"
    );
    assert!(
        all.contains("  cpu.threads: 8\n  cpu.hybrid: true\n"),
        "{all}"
    );
}

#[test]
fn groups_of_different_sizes_and_levels() {
    // Two groups: 4 cores with SMT under an L3, 2 cores under an L2 (last level).
    let t = topology_json(
        &[
            (0, 2, 0, 0),
            (1, 2, 0, 0),
            (2, 2, 0, 0),
            (3, 2, 0, 0),
            (4, 1, 1, 0),
            (5, 1, 1, 0),
        ],
        &[(3, 16 << 20), (2, 2 << 20)],
    );
    let p = read(machine().topology_json(&t), Some(table()));
    let all = shown(&p, None);
    assert_eq!(
        all.split("\n\n").nth(1).unwrap(),
        "\
CPU
  name: not reported by the processor
  2 last-level cache groups, 6 cores, 10 threads (groups of different sizes)
  L3 group 0: 16 MiB, 4 cores x 2 threads, cores 0-3
  L2 group 1: 2 MiB, 2 cores x 1 thread, cores 4-5
  efficiency class 0: 6 cores, 10 threads
  hybrid: no (1 efficiency class)"
    );
}

#[test]
fn the_topology_could_not_be_read() {
    let p = read(
        FakeSystem::builder()
            .gpu(rx_9070_xt())
            .os_build(26300, Some(9711)),
        Some(table()),
    );
    let all = shown(&p, None);
    assert_eq!(
        all.split("\n\n").nth(1).unwrap(),
        "CPU\n  name: not reported by the processor\n  could not read the CPU topology: CPU \
         topology: unsupported: fake topology: none configured (FakeSystemBuilder::topology)"
    );
    assert!(
        all.contains(
            "  cpu.threads: unavailable (a condition on it is unknown)\n  \
             cpu.hybrid: unavailable (a condition on it is unknown)\n"
        ),
        "{all}"
    );
}

/// The name line (first CPU line) of `b`, the rest of the block unchanged.
fn name_line(b: FakeSystemBuilder) -> String {
    let all = shown(&read(b, Some(table())), None);
    let cpu = all.split("\n\n").nth(1).unwrap();
    let mut lines = cpu.lines();
    assert_eq!(lines.next(), Some("CPU"));
    let name = lines.next().unwrap().to_owned();
    assert_eq!(
        lines.next(),
        Some("  2 L3 groups x 8 cores x 2 threads (16 cores, 32 threads)")
    );
    name
}

#[test]
fn the_cpu_name_is_display_only_and_checked() {
    // Intel's left padding (right-aligned in the 47 bytes before the NUL) is trimmed.
    let mut left = [b' '; 48];
    let p4 = b"Intel(R) Pentium(R) 4 CPU 3.00GHz";
    left[47 - p4.len()..47].copy_from_slice(p4);
    left[47] = 0;
    assert_eq!(
        name_line(machine().topology_json(RYZEN_5950X).cpu_brand(left)),
        "  name: Intel(R) Pentium(R) 4 CPU 3.00GHz"
    );
    // Inner runs of spaces (Core 2) become one.
    assert_eq!(
        name_line(
            machine()
                .topology_json(RYZEN_5950X)
                .cpu_brand(brand(b"Intel(R) Core(TM)2 Duo CPU     E8400  @ 3.00GHz"))
        ),
        "  name: Intel(R) Core(TM)2 Duo CPU E8400 @ 3.00GHz"
    );
    // Printable ASCII is shown as is, quotes and backslashes included.
    assert_eq!(
        name_line(
            machine()
                .topology_json(RYZEN_5950X)
                .cpu_brand(brand(br#"QEMU "Virtual" CPU \ 2.5+"#))
        ),
        r#"  name: QEMU "Virtual" CPU \ 2.5+"#
    );
    // A hypervisor's control characters never reach the terminal, not even escaped.
    let mut hostile = brand(b"AMD Ryzen 9 5950X\x1b]0;title\x07");
    hostile[30] = 0xE2;
    let mut high = brand(b"AMD Ryzen 9 5950X");
    high[5] = 0xE2;
    for raw in [hostile, high] {
        assert_eq!(
            name_line(machine().topology_json(RYZEN_5950X).cpu_brand(raw)),
            "  could not read the CPU name: CPU name: malformed"
        );
    }
    // Nothing left after trimming: no name, as without the brand leaves.
    for raw in [[0; 48], [b' '; 48]] {
        assert_eq!(
            name_line(machine().topology_json(RYZEN_5950X).cpu_brand(raw)),
            "  name: not reported by the processor"
        );
    }
    assert_eq!(
        name_line(
            machine()
                .topology_json(RYZEN_5950X)
                .cpu_brand_error(SysErrorKind::AccessDenied)
        ),
        "  could not read the CPU name: CPU name: access denied: fake topology: brand string"
    );
    // Never a condition.
    let all = shown(&read(dev_machine(), Some(table())), None);
    let conditions = all.split("\n\n").nth(3).unwrap();
    assert!(!conditions.contains("name"), "{conditions}");
    assert!(!conditions.contains("Ryzen"), "{conditions}");
}

fn os_block(b: FakeSystemBuilder) -> (String, String) {
    let all = shown(&read(b, Some(table())), None);
    let os = all.split("\n\n").nth(2).unwrap().to_owned();
    let build = all.lines().last().unwrap().to_owned();
    (os, build)
}

#[test]
fn the_build_without_ubr_and_unreadable() {
    let base = || {
        FakeSystem::builder()
            .gpu(rx_9070_xt())
            .topology_json(RYZEN_5950X)
    };
    assert_eq!(
        os_block(base().os_build(22631, None)),
        (
            "OS\n  Windows build 22631 (update revision unknown)".to_owned(),
            "  os.build: 22631".to_owned()
        )
    );
    let key = RegKey::new(
        Hive::LocalMachine,
        RegView::Native,
        r"SOFTWARE\Microsoft\Windows NT\CurrentVersion",
    );
    let unavailable = "  os.build: unavailable (a condition on it is unknown)".to_owned();
    assert_eq!(
        os_block(base().value(
            key.clone(),
            "CurrentBuildNumber",
            RegValue::String("26300\u{1b}[2J".to_owned())
        )),
        (
            "OS\n  could not read the Windows build: CurrentBuildNumber: malformed".to_owned(),
            unavailable.clone()
        )
    );
    assert_eq!(
        os_block(base().key(key)),
        (
            "OS\n  could not read the Windows build: CurrentBuildNumber: missing".to_owned(),
            unavailable
        )
    );
}

const CORE_ULTRA_155H: &str = include_str!("../../../../tests/fixtures/cpu/core-ultra-7-155h.json");
const THREADRIPPER: &str = include_str!("../../../../tests/fixtures/cpu/threadripper-7980x.json");

fn map_of(sys: &FakeSystem) -> String {
    let (mut out, mut err) = (Out::new(Vec::new()), Out::new(Vec::new()));
    assert_eq!(system(sys, true, &mut out, &mut err), Exit::Report);
    assert!(err.into_inner().is_empty());
    String::from_utf8(out.into_inner()).unwrap()
}

/// C-TE22 (ADR 0033): `rerun system --cpus`, the map a pick is made on. Golden on the developer
/// machine's 5950X: the layout, one group, two cache groups of eight cores with their logical
/// processors as `--cpus` takes them.
#[test]
fn system_cpus_draws_the_map_of_the_5950x() {
    let mut want = String::from(
        "processor map (the numbers of rerun plan <app-id> --cpus; your own pick holds only on \
         this processor layout):\n  processor layout 991dd876c95e1653\n  group 0: logical \
         processors 0-31\n",
    );
    for ccd in 0..2u32 {
        want.push_str(&format!("    cache group {ccd} (L3, 32 MiB):\n"));
        for core in ccd * 8..ccd * 8 + 8 {
            want.push_str(&format!(
                "      core {core}: {},{}\n",
                2 * core,
                2 * core + 1
            ));
        }
    }
    assert_eq!(map_of(&dev_machine().build().unwrap()), want);
}

#[test]
fn system_cpus_names_the_kinds_the_groups_and_the_unreadable() {
    // Core Ultra 7 155H: P-, E- and LP E-cores, the LP block marked (D2 b: pickable).
    let m = map_of(&machine().topology_json(CORE_ULTRA_155H).build().unwrap());
    for line in [
        "\n  processor layout 44ae2b3446be1ca9\n",
        "\n      core 0 (P-core): 0,1\n",
        "\n    cache group 1 (L2, 2 MiB), power-saving cores (LP E-cores): no rule selects them, \
         your own pick may:\n",
        " (LP E-core): 20\n",
        " (E-core): ",
    ] {
        assert!(m.contains(line), "{line}\n{m}");
    }
    // Threadripper 7980X: two groups; how to pick in group 1; the x86 bound.
    let m = map_of(&machine().topology_json(THREADRIPPER).build().unwrap());
    for line in [
        "\n  group 0: logical processors 0-63\n",
        "\n  group 1: logical processors 0-63 (pick them with --cpus 1:<list>)\n",
        "\n  a 32-bit game can use logical processors 0 to 31 of a group only\n",
    ] {
        assert!(m.contains(line), "{line}\n{m}");
    }
    // No topology: said, nothing else.
    let m = map_of(&machine().build().unwrap());
    assert!(
        m.starts_with("processor map (")
            && m.contains("\n  could not read the CPU topology: ")
            && !m.contains("\n  processor layout "),
        "{m}"
    );
}
