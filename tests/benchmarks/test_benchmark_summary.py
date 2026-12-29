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
                        "--- end QEMU COM1 output (gcc, exit=33, elapsed=12s) ---",
                        "--- QEMU COM1 output (pip) ---",
                        "Successfully installed skyu-pkg-0.1.0",
                        "--- end QEMU COM1 output (pip, exit=33, elapsed=19s) ---",
                        "--- QEMU COM1 output (npm) ---",
                        "added 1 package in 8s",
                        "--- end QEMU COM1 output (npm, exit=33, elapsed=15s) ---",
                        "--- QEMU COM1 output (cargo) ---",
                        "Finished `dev` profile [unoptimized + debuginfo] target(s) in 42s",
                        "--- end QEMU COM1 output (cargo, exit=33, elapsed=51s) ---",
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
                            "Idle per-sandbox RSS: Sentry=`28.00 MiB`, Gofer=`20.00 MiB`, Total=`48.00 MiB`",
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
                "| `gcc` | `KVM` | `12s` | `33` | `LX32_C_APP_RESULT=5.0` |",
                "| `pip` | `KVM` | `19s` | `33` | `Successfully installed skyu-pkg-0.1.0` |",
                "| `npm` | `KVM` | `15s` | `33` | `added 1 package in 8s` |",
                "| `cargo` | `KVM` | `51s` | `33` | `Finished `dev` profile [unoptimized + debuginfo] target(s) in 42s` |",
                "### Native Linux vs gVisor (`systrap`)",
                "gVisor `systrap` (`med` / `p95`)",
                "### Native Linux vs gVisor (`kvm`)",
                "gVisor `kvm` (`med` / `p95`)",
                "Idle per-sandbox RSS: Sentry=`28.00 MiB`",
            ):
                self.assertIn(needle, md, f"missing {needle!r} in:\n{md}")

    def test_partial_bench_dir_exits_zero(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            write(os.path.join(td, "host-info.txt"), "CPU: Test CPU\n")
            write(
                os.path.join(td, "gvisor-systrap.log"),
                "### Measured Summary (Native Linux vs gVisor systrap)\n\n| A | B |\n",
            )
            res = subprocess.run(
                [sys.executable, self.script, "--bench-dir", td],
                text=True,
                capture_output=True,
            )
            self.assertEqual(res.returncode, 0, f"stderr={res.stderr}")
            self.assertIn("### Host & Environment", res.stdout)
            self.assertIn("### Native Linux vs gVisor (`systrap`)", res.stdout)
            self.assertNotIn("Live QEMU LX32", res.stdout)


if __name__ == "__main__":
    unittest.main()
