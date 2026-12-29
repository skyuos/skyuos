#!/usr/bin/env python3
"""Unit tests for platform-aware report rendering in scripts/run-benchmarks-gvisor-ref.sh."""

import os
import subprocess
import unittest


def render(
    script: str,
    platform: str,
    nat_compute_check: str = "123",
    gv_compute_check: str = "123",
    rss: str = "sentry_kb=29444 gofer_kb=20816 total_kb=50260 sentry_pss_kb=18432 gofer_pss_kb=11264 total_pss_kb=29696 sentry_pids=[10] gofer_pids=[11]",
) -> subprocess.CompletedProcess:
    nat_out = (
        f"BENCH compute check={nat_compute_check} 8000000 8100000\n"
        "BENCH getpid check=1 85000000 86000000\n"
        "BENCH forkexec check=64 90000000 91000000\n"
        "BENCH fsync check=1048576 100000000 101000000\n"
        "BENCH tcp check=456 5000000 5100000\n"
    )
    gv_out = (
        f"BENCH compute check={gv_compute_check} 8200000 8300000\n"
        "BENCH getpid check=1 500000000 510000000\n"
        "BENCH forkexec check=64 900000000 910000000\n"
        "BENCH fsync check=1048576 110000000 111000000\n"
        "BENCH tcp check=456 10000000 10100000\n"
    )
    return subprocess.run(
        [
            script,
            "--render-report",
            platform,
            "1500000 1600000",
            "190000000 200000000",
            nat_out,
            gv_out,
            rss,
        ],
        text=True,
        capture_output=True,
    )


class GvisorRefReportTests(unittest.TestCase):
    def setUp(self) -> None:
        repo_root = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
        self.script = os.path.join(repo_root, "scripts", "run-benchmarks-gvisor-ref.sh")

    def test_render_report_labels_systrap_and_kvm(self) -> None:
        systrap = render(self.script, "systrap")
        self.assertEqual(systrap.returncode, 0, f"stderr={systrap.stderr}")
        self.assertIn("### Measured Summary (Native Linux vs gVisor systrap)", systrap.stdout)
        self.assertIn("gVisor `systrap` (`med` / `p95`)", systrap.stdout)
        self.assertNotIn("gVisor `kvm`", systrap.stdout)

        kvm = render(self.script, "kvm")
        self.assertEqual(kvm.returncode, 0, f"stderr={kvm.stderr}")
        self.assertIn("### Measured Summary (Native Linux vs gVisor kvm)", kvm.stdout)
        self.assertIn("gVisor `kvm` (`med` / `p95`)", kvm.stdout)
        self.assertNotIn("systrap", kvm.stdout)

    def test_render_report_prints_pss_and_legacy_rss(self) -> None:
        with_pss = render(self.script, "systrap")
        self.assertEqual(with_pss.returncode, 0, f"stderr={with_pss.stderr}")
        self.assertIn("Idle per-sandbox memory: PSS Sentry=`18.00 MiB` (`18432 KiB`), Gofer=`11.00 MiB` (`11264 KiB`), Total=`29.00 MiB` (`29696 KiB`)", with_pss.stdout)
        self.assertIn("double-counts shared pages", with_pss.stdout)

        legacy = render(
            self.script,
            "systrap",
            rss="sentry_kb=29444 gofer_kb=20816 total_kb=50260 sentry_pids=[10] gofer_pids=[11]",
        )
        self.assertEqual(legacy.returncode, 0, f"stderr={legacy.stderr}")
        self.assertIn("Idle per-sandbox RSS: Sentry=`28.75 MiB`", legacy.stdout)
        self.assertIn("PSS unavailable;", legacy.stdout)
        self.assertIn("double-counts shared pages", legacy.stdout)

    def test_render_report_rejects_checksum_mismatch(self) -> None:
        bad = render(self.script, "kvm", nat_compute_check="123", gv_compute_check="999")
        self.assertNotEqual(bad.returncode, 0)
        self.assertIn("checksum mismatch", bad.stderr)

    def test_cmd_timeout_validation_and_help(self) -> None:
        help_res = subprocess.run([self.script, "--help"], text=True, capture_output=True)
        self.assertEqual(help_res.returncode, 0)
        self.assertIn("SKYUOS_GVISOR_CMD_TIMEOUT", help_res.stdout)

        for bad_val in ("0", "abc", "-5"):
            env = dict(os.environ)
            env["SKYUOS_GVISOR_CMD_TIMEOUT"] = bad_val
            res = subprocess.run([self.script], env=env, text=True, capture_output=True)
            self.assertEqual(res.returncode, 2, f"val={bad_val} stderr={res.stderr}")
            self.assertIn("SKYUOS_GVISOR_CMD_TIMEOUT", res.stderr)

    def test_measure_startup_quick_timeout_and_nonzero(self) -> None:
        import statistics
        import sys
        import time

        # Quick fixed-duration child: exit-driven wait must not add CPython's
        # ~50 ms waitpid(WNOHANG) polling delay.
        quick = subprocess.run(
            [
                self.script,
                "--measure-startup",
                "1",
                "5",
                "5",
                "quick-test",
                "--",
                sys.executable,
                "-c",
                "import time; time.sleep(0.075)",
            ],
            text=True,
            capture_output=True,
        )
        self.assertEqual(quick.returncode, 0, f"stderr={quick.stderr}")
        vals_ms = [int(x) / 1e6 for x in quick.stdout.strip().split()]
        self.assertEqual(len(vals_ms), 5)
        med_ms = statistics.median(vals_ms)
        # Spawn + 75 ms sleep without polling inflation stays close to ~85-95 ms;
        # CPython's subprocess.run(..., timeout=...) inflates a 75 ms sleeper to ~114 ms+.
        self.assertLess(
            med_ms,
            108.0,
            f"median {med_ms:.2f} ms appears inflated by polling wait: {vals_ms}",
        )

        # Stalled child: must kill/reap on deadline and exit 124 promptly.
        t0 = time.monotonic()
        stalled = subprocess.run(
            [
                self.script,
                "--measure-startup",
                "0",
                "1",
                "0.15",
                "stall-test",
                "--",
                sys.executable,
                "-c",
                "import time; time.sleep(10)",
            ],
            text=True,
            capture_output=True,
        )
        elapsed = time.monotonic() - t0
        self.assertEqual(stalled.returncode, 124, f"stderr={stalled.stderr}")
        self.assertIn("timed out", stalled.stderr)
        self.assertLess(elapsed, 2.0, f"stalled child took too long to terminate: {elapsed:.2f}s")

        # Nonzero exit: must preserve child exit code.
        nonzero = subprocess.run(
            [
                self.script,
                "--measure-startup",
                "0",
                "1",
                "5",
                "nonzero-test",
                "--",
                sys.executable,
                "-c",
                "import sys; sys.exit(7)",
            ],
            text=True,
            capture_output=True,
        )
        self.assertEqual(nonzero.returncode, 7, f"stderr={nonzero.stderr}")
        self.assertIn("exit=7", nonzero.stderr)


if __name__ == "__main__":
    unittest.main()
