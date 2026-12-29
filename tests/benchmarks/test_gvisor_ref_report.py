#!/usr/bin/env python3
"""Unit tests for platform-aware report rendering in scripts/run-benchmarks-gvisor-ref.sh."""

import os
import subprocess
import unittest


def render(script: str, platform: str, nat_compute_check: str = "123", gv_compute_check: str = "123") -> subprocess.CompletedProcess:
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
    rss = "sentry_kb=29444 gofer_kb=20816 total_kb=50260 sentry_pids=[10] gofer_pids=[11]"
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

    def test_render_report_rejects_checksum_mismatch(self) -> None:
        bad = render(self.script, "kvm", nat_compute_check="123", gv_compute_check="999")
        self.assertNotEqual(bad.returncode, 0)
        self.assertIn("checksum mismatch", bad.stderr)


if __name__ == "__main__":
    unittest.main()
