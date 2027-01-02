#!/usr/bin/env python3
"""Unit tests for scripts/format-benchmark-summary.py."""

import os
import subprocess
import sys
import tempfile
import unittest


def write(path: str, content: str) -> None:
    with open(path, "w", encoding="utf-8") as f:
        f.write(content)


class FormatBenchmarkSummaryTests(unittest.TestCase):
    def setUp(self) -> None:
        repo_root = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
        self.script = os.path.join(repo_root, "scripts", "format-benchmark-summary.py")

    def test_full_bench_dir_renders_all_sections(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            write(
                os.path.join(td, "host-info.txt"),
                "Date: 2026-12-29T10:00:00Z\nKernel: Linux 6.8 x86_64\nCPU: AMD EPYC\nFlags: avx2 avx512f vaes\n",
            )
            write(
                os.path.join(td, "it09a.log"),
                "\n".join(
                    [
                        ">>> Building p0-vaes (release)...",
                        "=== IT09a Row 5a: p0-vaes XtsDualCheck cipher-only (1 vs 2 workers, ready->t0->go) ===",
                        "has_avx512_vaes=true backend=Avx512Vaes samples=9 (warmup=1) overlapping_2w=9/9",
                        "blocks_per_worker=16384 1w: med=1200.00 MiB/s | 2w: med=2350.00 MiB/s | scaling=1.96x",
                        "",
                        "=== IT09a §7.3: 64-Agent Reference Layout Verification (total=65488MiB, 2MiB-align slack=48MiB) ===",
                        "cores=16 (p0=2 cores[0..2], agent=14 cores[2..16])",
                        "test it09a_layout_64_agent_section_7_3 ... ok",
                        "=== IT09a Row 1: Pure Userspace Compute ===",
                        "native=6.50ms frame_mock=6.90ms ratio=1.06x",
                        "=== IT09a Row 2: LLM / Tool-Use Agent Loop ===",
                        "p0_l3_fwd_rtt_overhead=0.0056%",
                        "=== IT09a Row 3: Build & Package Storms ===",
                        "batched=144 unbatched=6144 reduction=42.67x",
                        "=== IT09a Row 4: Cloud Networked Block I/O ===",
                        "coalescing=32.00x",
                        "=== IT09a Row 6: High-Rate Intra-VPC TCP Bulk Transfer ===",
                        "TSO_ON_submit_tx=3.38ms TSO_OFF_submit_tx=5.32ms",
                        "=== IT09a Row 7: Sub-Minute Agent Checkpoint ===",
                        "guest_pause_full=0.060ms guest_pause_inc=0.067ms",
                        "IT09a benchmark run completed successfully.",
                    ]
                ),
            )
            write(
                os.path.join(td, "qemu-lx32-kvm.log"),
                "\n".join(
                    [
                        "==> Running QEMU with KVM acceleration",
                        "--- QEMU COM1 output (gcc) ---",
                        "LX32_C_APP_RESULT=5.0",
                        "LX32_GCC_PASS",
                        "LX32_SUITE_OK",
                        "--- end QEMU COM1 output (gcc, exit=33, elapsed=12s) ---",
                        "--- QEMU COM1 output (pip) ---",
                        "Successfully installed skyu-pkg-0.1.0",
                        "LX32_PIP_PASS",
                        "LX32_SUITE_OK",
                        "--- end QEMU COM1 output (pip, exit=33, elapsed=19s) ---",
                        "--- QEMU COM1 output (npm) ---",
                        "added 1 package in 8s",
                        "LX32_NPM_PASS",
                        "LX32_SUITE_OK",
                        "--- end QEMU COM1 output (npm, exit=33, elapsed=15s) ---",
                        "--- QEMU COM1 output (cargo) ---",
                        "Finished `dev` profile [unoptimized + debuginfo] target(s) in 42s",
                        "LX32_CARGO_PASS",
                        "LX32_SUITE_OK",
                        "--- end QEMU COM1 output (cargo, exit=33, elapsed=51s) ---",
                        "LX32-runtime-builds QEMU checks passed (release).",
                    ]
                ),
            )
            for plat in ("systrap", "kvm"):
                write(
                    os.path.join(td, f"gvisor-{plat}.log"),
                    "\n".join(
                        [
                            "runsc:    runsc version 0.0~20230807.0 spec: 1.1.0",
                            f"Flags:    --rootless --platform={plat} --ignore-cgroups --network=none",
                            "Samples:  1 warmup + 9 measured",
                            f"### Measured Summary (Native Linux vs gVisor {plat})",
                            "",
                            f"| Workload | Native Linux (`med` / `p95`) | gVisor `{plat}` (`med` / `p95`) | Ratio (`gVisor / Native`) | Checksum / Note |",
                            "| :--- | :--- | :--- | :--- | :--- |",
                            "| **Cold startup** | `1.500` / `1.600 ms` | `100.000` / `110.000 ms` | **`66.67×`** | ok |",
                            "",
                            "Idle per-sandbox memory: PSS Sentry=`18.00 MiB`, Gofer=`11.00 MiB`, Total=`29.00 MiB`",
                        ]
                    ),
                )

            res = subprocess.run(
                [sys.executable, self.script, "--bench-dir", td],
                text=True,
                capture_output=True,
            )
            self.assertEqual(res.returncode, 0, f"stderr={res.stderr}")
            md = res.stdout
            for needle in (
                "## SkyuOS Benchmark Results",
                "### Suite Status",
                "| IT09a Host Component Microbenchmarks | **`PASS`** |",
                "| Live QEMU LX32 Build Suite | **`PASS`** |",
                "| Native Linux vs gVisor (systrap) | **`PASS`** |",
                "| Native Linux vs gVisor (kvm) | **`PASS`** |",
                "### Host & Environment",
                "has_avx512_vaes=true",
                "=== IT09a §7.3:",
                "=== IT09a Row 1:",
                "=== IT09a Row 2:",
                "=== IT09a Row 3:",
                "=== IT09a Row 4:",
                "=== IT09a Row 6:",
                "=== IT09a Row 7:",
                "### Live QEMU LX32 Build Suite (KVM)",
                "| `gcc` | `KVM` | **`PASS`** | `12s` | `33` | `LX32_C_APP_RESULT=5.0; LX32_SUITE_OK` |",
                "| `pip` | `KVM` | **`PASS`** | `19s` | `33` | `Successfully installed skyu-pkg-0.1.0; LX32_SUITE_OK` |",
                "| `npm` | `KVM` | **`PASS`** | `15s` | `33` | `added 1 package in 8s; LX32_SUITE_OK` |",
                "| `cargo` | `KVM` | **`PASS`** | `51s` | `33` | `Finished `dev` profile [unoptimized + debuginfo] target(s) in 42s; LX32_SUITE_OK` |",
                "### Native Linux vs gVisor (`systrap`)",
                "gVisor `systrap` (`med` / `p95`)",
                "### Native Linux vs gVisor (`kvm`)",
                "gVisor `kvm` (`med` / `p95`)",
                "Idle per-sandbox memory: PSS Sentry=`18.00 MiB`",
            ):
                self.assertIn(needle, md, f"missing {needle!r} in:\n{md}")

    def test_it09a_mixed_libtest_prefixed_and_bare_reference(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            write(
                os.path.join(td, "it09a.log"),
                "\n".join(
                    [
                        "running 5 tests",
                        "test it09a_layout_64_agent_section_7_3 ... === IT09a §7.3: 64-Agent Reference Layout Verification ===",
                        "cores=16 (p0=2 cores[0..2], agent=14 cores[2..16])",
                        "ok",
                        "test it09a_row1_pure_userspace_compute ... === IT09a Row 1: Pure Userspace Compute ===",
                        "native=6.50ms frame_mock=6.90ms ratio=1.06x",
                        "ok",
                        "test it09a_row2_llm_tool_use_agent_loop ... === IT09a Row 2: LLM / Tool-Use Agent Loop ===",
                        "p0_l3_fwd_rtt_overhead=0.0056%",
                        "ok",
                        "test it09a_row3_build_fork_exec_mmu_batching ... === IT09a Row 3: Build & Package Storms ===",
                        "batched=144 unbatched=6144 reduction=42.67x",
                        "ok",
                        "test it09a_row6_intra_vpc_tcp_tso_on_vs_off ... === IT09a Row 6: High-Rate Intra-VPC TCP Bulk Transfer ===",
                        "TSO_ON_submit_tx=3.38ms TSO_OFF_submit_tx=5.32ms",
                        "ok",
                        "test result: ok. 5 passed; 0 failed; 0 ignored",
                        "=== IT09a Row 3 (QEMU TCG Plain-VM Reference from LX32, docs/skyuos-m4-notes.md) ===",
                        "  NOTE: Measured under QEMU TCG (no /dev/kvm)",
                        "IT09a benchmark run completed successfully.",
                    ]
                ),
            )
            res = subprocess.run(
                [sys.executable, self.script, "--bench-dir", td],
                text=True,
                capture_output=True,
            )
            self.assertEqual(res.returncode, 0, f"stderr={res.stderr}")
            md = res.stdout
            ref_idx = md.find("#### Static Historical QEMU TCG Reference (Not Measured in This Run)")
            self.assertNotEqual(ref_idx, -1, f"missing reference subsection in:\n{md}")
            live_part = md[:ref_idx]
            ref_part = md[ref_idx:]
            for needle in (
                "=== IT09a §7.3: 64-Agent Reference Layout Verification ===",
                "cores=16 (p0=2 cores[0..2], agent=14 cores[2..16])",
                "=== IT09a Row 1: Pure Userspace Compute ===",
                "native=6.50ms frame_mock=6.90ms ratio=1.06x",
                "=== IT09a Row 2: LLM / Tool-Use Agent Loop ===",
                "=== IT09a Row 3: Build & Package Storms ===",
                "=== IT09a Row 6: High-Rate Intra-VPC TCP Bulk Transfer ===",
            ):
                self.assertIn(needle, live_part, f"missing {needle!r} in live section:\n{live_part}")
            self.assertNotIn("\nok\n", live_part)
            self.assertIn("=== IT09a Row 3 (QEMU TCG Plain-VM Reference from LX32", ref_part)
            self.assertNotIn("QEMU TCG Plain-VM Reference", live_part)

    def test_failed_lx32_case_and_missing_suites_reported_clearly(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            write(
                os.path.join(td, "qemu-lx32-kvm.log"),
                "\n".join(
                    [
                        "==> Running QEMU with KVM acceleration",
                        "--- QEMU COM1 output (gcc) ---",
                        "agent-kernel: panic at src/foo.rs:42",
                        "--- end QEMU COM1 output (gcc, exit=124, elapsed=600s) ---",
                        "--- QEMU COM1 output (pip) ---",
                        "LX32_SUITE_FAIL pip",
                        "--- end QEMU COM1 output (pip, exit=1, elapsed=5s) ---",
                        "--- QEMU COM1 output (npm) ---",
                        "booting...",
                    ]
                ),
            )
            res = subprocess.run(
                [
                    sys.executable,
                    self.script,
                    "--bench-dir",
                    td,
                    "--suite-status",
                    "it09a=skipped",
                    "--suite-status",
                    "lx32=failure",
                ],
                text=True,
                capture_output=True,
            )
            self.assertEqual(res.returncode, 0, f"stderr={res.stderr}")
            md = res.stdout
            self.assertIn("| IT09a Host Component Microbenchmarks | **`SKIPPED`** |", md)
            self.assertIn("| Live QEMU LX32 Build Suite | **`FAIL`** |", md)
            self.assertIn("| Native Linux vs gVisor (systrap) | **`NOT RUN`** |", md)
            self.assertIn("| Native Linux vs gVisor (kvm) | **`NOT RUN`** |", md)
            self.assertIn("**Status: FAIL**", md)
            self.assertIn("TIMEOUT (exit=124)", md)
            self.assertIn("agent-kernel panic", md)
            self.assertIn("LX32_SUITE_FAIL", md)
            self.assertIn("truncated / no end marker", md)
            lx32_part = md[md.find("### Live QEMU LX32 Build Suite") :]
            self.assertNotIn("**`PASS`**", lx32_part)

    def test_time_split_of_a_build_becomes_a_table(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            write(
                os.path.join(td, "qemu-lx32-kvm.log"),
                "\n".join(
                    [
                        "==> Running QEMU with KVM acceleration",
                        "--- QEMU COM1 output (gcc) ---",
                        "LX32_RUN gcc-run",
                        "TIME_SPLIT gcc-compile user=151144 run_user=6132 kernel=770157 mmu=6186"
                        " waiting=488298 p0=3403565 us exits=6492 serial=64.6%\r",
                        "TIME_SPLIT gcc-compile page_fault us=548439 waiting=3210 p0=98700 count=1730\r",
                        "TIME_SPLIT gcc-compile syscall_61 us=0 waiting=10000 count=1\r",
                        "TIME_SPLIT gcc-compile syscall_89 us=42350 count=1235\r",
                        "LX32_GCC_PASS",
                        "LX32_SUITE_OK",
                        "--- end QEMU COM1 output (gcc, exit=33, elapsed=5s) ---",
                        "LX32-runtime-builds QEMU checks passed (release).",
                    ]
                ),
            )
            proc = subprocess.run(
                [sys.executable, self.script, "--bench-dir", td],
                capture_output=True,
                text=True,
                check=True,
            )
            md = proc.stdout
            self.assertIn(
                "| `gcc-compile` | 151.1 | 6.1 | 770.2 | 6.2 | 488.3 | 3403.6 | 6492 | 64.6% |", md
            )
            self.assertRegex(md, r"gcc-compile +page_fault +548\.4 ms +3\.2 ms +98\.7 ms +1730")
            # Reports of older versions have fewer times.
            self.assertRegex(md, r"gcc-compile +syscall_61 +0\.0 ms +10\.0 ms +\? +1\n")
            self.assertRegex(md, r"gcc-compile +syscall_89 +42\.[34] ms\* +\? +\? +1235\n")
            self.assertIn("* includes the time in which the kernel waited\n", md)

    def compare(self, base: list[str], head: list[str]) -> str:
        with tempfile.TemporaryDirectory() as td:
            compare = os.path.join(td, "compare")
            os.mkdir(compare)
            write(os.path.join(compare, "base.txt"), "main (0123abc)\n")
            for version, logs in (("base", base), ("head", head)):
                for i, log in enumerate(logs):
                    write(os.path.join(compare, f"{version}-{i}.log"), log)
            proc = subprocess.run(
                [sys.executable, self.script, "--bench-dir", td],
                capture_output=True,
                text=True,
                check=True,
            )
        self.assertIn("### Comparison of the LX32 builds with main (0123abc)", proc.stdout)
        return proc.stdout

    @staticmethod
    def time_split(label: str, kernel: int) -> str:
        return (
            f"TIME_SPLIT {label} user=1000 run_user=100 kernel={kernel} mmu=400 waiting=9"
            " p0=500 us exits=1 serial=64.6%\r\n"
        )

    @staticmethod
    def passed_case(label: str, output: str) -> str:
        return (
            f"--- QEMU COM1 output ({label}) ---\n{output}\n"
            f"--- end QEMU COM1 output ({label}, exit=33, elapsed=5s) ---\n"
            f"==> LX32 case passed ({label}, exit=33, elapsed=5s, marker=LX32_PASS)\n"
        )

    def test_comparison_shows_the_median_of_each_command(self) -> None:
        def log(kernel: int) -> str:
            return self.passed_case(
                "cargo", self.time_split("boot", 1) + self.time_split("cargo-build", kernel)
            )

        md = self.compare([log(8000), log(90000), log(7000)], [log(3000), log(1000)])
        self.assertIn("| `cargo-build` | 10 | 4 | -60.0% | 3 + 2 |", md)
        self.assertNotIn("`boot`", md)
        self.assertNotIn("No times", md)

    def test_comparison_leaves_out_failed_builds(self) -> None:
        gcc = self.passed_case("gcc", self.time_split("gcc-compile", 8000))
        # The command was fast because it failed. The script then prints the output again.
        output = self.time_split("cargo-build", 0)
        failed = (
            f"{gcc}--- QEMU COM1 output (cargo) ---\n{output}\n"
            "--- end QEMU COM1 output (cargo, exit=35, elapsed=1s) ---\n"
            f"--- full QEMU COM1 log (cargo) ---\n{output}\n"
            "--- end full QEMU COM1 log (cargo) ---\n"
        )
        # Here QEMU exited as expected, but the script missed a line in the output.
        unconfirmed = gcc + self.passed_case("cargo", output).split("==>")[0]
        good = gcc + self.passed_case("cargo", self.time_split("cargo-build", 8000))
        md = self.compare([good, failed, unconfirmed], [failed, unconfirmed])
        self.assertIn("| `gcc-compile` | 10 | 10 | +0.0% | 3 + 2 |", md)
        self.assertIn("| `cargo-build` | 10 | – | – | 1 + 0 |", md)

    def test_comparison_with_a_version_that_measures_nothing(self) -> None:
        old = self.passed_case("gcc", "LX32_GCC_PASS")
        new = self.passed_case("gcc", self.time_split("gcc-compile", 8000))
        md = self.compare([old, old], [new])
        self.assertIn("**No times for main (0123abc)**, runs: 2.", md)
        self.assertIn("| `gcc-compile` | – | 10 | – | 0 + 1 |", md)
        md = self.compare([old], [old])
        self.assertIn("**No times for main (0123abc)**, runs: 1.", md)
        self.assertIn("**No times for this version**, runs: 1.", md)
        self.assertNotIn("| Command |", md)

    def test_parallel_build_shows_how_much_faster_more_vcpus_are(self) -> None:
        def log(*times: str) -> str:
            line = "Finished `dev` profile [unoptimized] target(s) in "
            return self.passed_case("parallel", "\n".join(line + time for time in times))

        logs = {
            "vcpus-1-1": log("1m 30s", "20.00s"),
            "vcpus-1-2": log("1m 10s", "22.00s"),
            "vcpus-2-1": log("40.00s", "14.00s"),
            "vcpus-2-2": log("1.00s", "1.00s").split("==>")[0],
            "vcpus-4-1": "agent-kernel: panic",
        }
        with tempfile.TemporaryDirectory() as td:
            os.mkdir(os.path.join(td, "parallel"))
            for name, text in logs.items():
                write(os.path.join(td, "parallel", f"{name}.log"), text)
            command = [sys.executable, self.script, "--bench-dir", td]
            proc = subprocess.run(command, capture_output=True, text=True, check=True)
        self.assertIn("| 1 | 80.0 | 1.00x | 21.0 | 1.00x | 2 of 2 |", proc.stdout)
        self.assertIn("| 2 | 40.0 | 2.00x | 14.0 | 1.50x | 1 of 2 |", proc.stdout)
        self.assertIn("| 4 | – | – | – | – | 0 of 1 |", proc.stdout)

    def test_partial_bench_dir_exits_zero(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            write(os.path.join(td, "host-info.txt"), "CPU: Test CPU\n")
            write(
                os.path.join(td, "gvisor-systrap.log"),
                "### Measured Summary (Native Linux vs gVisor systrap)\n\n| A | B |\n\nIdle per-sandbox memory: PSS Total=`29.00 MiB`\n",
            )
            res = subprocess.run(
                [sys.executable, self.script, "--bench-dir", td, "--suite-status", "it09a="],
                text=True,
                capture_output=True,
            )
            self.assertEqual(res.returncode, 0, f"stderr={res.stderr}")
            self.assertIn("### Host & Environment", res.stdout)
            self.assertIn("### Native Linux vs gVisor (`systrap`)", res.stdout)
            self.assertIn("| IT09a Host Component Microbenchmarks | **`NOT RUN`** |", res.stdout)
            self.assertIn("| Live QEMU LX32 Build Suite | **`NOT RUN`** |", res.stdout)
            self.assertIn("| Native Linux vs gVisor (kvm) | **`NOT RUN`** |", res.stdout)
            self.assertNotIn("### Live QEMU LX32 Build Suite (", res.stdout)

    def test_it09a_failure_tail_and_lx32_skipped_and_authoritative_pass(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            write(
                os.path.join(td, "it09a.log"),
                "\n".join(
                    [
                        "=== IT09a Row 1: Pure Userspace Compute ===",
                        "native=6.50ms frame_mock=6.90ms ratio=1.06x",
                        "",
                        "thread 'it09a_row2' panicked at src/bench.rs:12: assertion failed",
                        "test result: FAILED. 1 passed; 1 failed",
                    ]
                ),
            )
            write(
                os.path.join(td, "qemu-lx32-kvm.log"),
                "\n".join(
                    [
                        "==> Running QEMU with KVM acceleration",
                        "--- QEMU COM1 output (gcc) ---",
                        "LX32_C_APP_RESULT=5.0",
                        "--- end QEMU COM1 output (gcc, exit=33, elapsed=10s) ---",
                        "==> LX32 case passed (gcc, exit=33, elapsed=10s, marker=LX32_GCC_PASS)",
                        "--- QEMU COM1 output (pip) ---",
                        "No module named pip",
                        "--- end QEMU COM1 output (pip, exit=1, elapsed=4s) ---",
                    ]
                ),
            )
            res = subprocess.run(
                [sys.executable, self.script, "--bench-dir", td],
                text=True,
                capture_output=True,
            )
            self.assertEqual(res.returncode, 0, f"stderr={res.stderr}")
            md = res.stdout
            self.assertIn("#### Failure Tail", md)
            self.assertIn("panicked at src/bench.rs:12", md)
            self.assertIn("| `gcc` | `KVM` | **`PASS`** | `10s` | `33` | `LX32_GCC_PASS; LX32_SUITE_OK` |", md)
            self.assertIn("| `pip` | `KVM` | **`FAIL`** | `4s` | `1` |", md)
            self.assertIn("| `npm` | `KVM` | **`NOT RUN`** | `n/a` | `n/a` | `skipped after earlier failure` |", md)
            self.assertIn("| `cargo` | `KVM` | **`NOT RUN`** | `n/a` | `n/a` | `skipped after earlier failure` |", md)


if __name__ == "__main__":
    unittest.main()
