#!/usr/bin/env python3
"""Unit tests for copy_python_stdlib pruning in scripts/run-qemu-lx31b.sh."""

import os
import subprocess
import tempfile
import unittest


def write_file(path: str, content: bytes = b"") -> None:
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "wb") as f:
        f.write(content)


class CopyPythonStdlibTests(unittest.TestCase):
    def test_prunes_third_party_packages_caches_and_tests_while_keeping_stdlib(self):
        repo_root = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
        script = os.path.join(repo_root, "scripts", "run-qemu-lx31b.sh")

        with tempfile.TemporaryDirectory() as td:
            stdlib = os.path.join(td, "stdlib")
            platstdlib = os.path.join(td, "platstdlib")
            dst = os.path.join(td, "dst")

            # Stdlib files that must be kept.
            write_file(os.path.join(stdlib, "os.py"), b"# os\n")
            write_file(os.path.join(stdlib, "json", "decoder.py"), b"# decoder\n")
            write_file(
                os.path.join(platstdlib, "lib-dynload", "_socket.cpython-312-x86_64-linux-gnu.so"),
                b"\x7fELF",
            )

            # Entries that must be pruned.
            write_file(os.path.join(stdlib, "site-packages", "thirdparty", "__init__.py"), b"x=1\n")
            write_file(os.path.join(stdlib, "site-packages", "thirdparty", "_native.so"), b"\x7fELF")
            write_file(os.path.join(platstdlib, "site-packages", "platpkg", "mod.py"), b"y=2\n")
            write_file(os.path.join(stdlib, "dist-packages", "vendor", "pkg.py"), b"z=3\n")
            write_file(os.path.join(stdlib, "__pycache__", "os.py"), b"cache")
            write_file(os.path.join(stdlib, "json", "__pycache__", "decoder.py"), b"cache")
            write_file(os.path.join(stdlib, "test", "test_big.py"), b"big")

            for src in (stdlib, platstdlib):
                res = subprocess.run(
                    ["bash", "-c", 'set -euo pipefail; source "$1"; copy_python_stdlib "$2" "$3"', "_", script, src, dst],
                    text=True,
                    capture_output=True,
                )
                self.assertEqual(res.returncode, 0, f"stderr={res.stderr}\nstdout={res.stdout}")

            # Verify kept files.
            self.assertTrue(os.path.isfile(os.path.join(dst, "os.py")))
            self.assertTrue(os.path.isfile(os.path.join(dst, "json", "decoder.py")))
            self.assertTrue(
                os.path.isfile(
                    os.path.join(dst, "lib-dynload", "_socket.cpython-312-x86_64-linux-gnu.so")
                )
            )

            # Verify pruned paths are completely absent.
            for rel in ("site-packages", "dist-packages", "__pycache__", os.path.join("json", "__pycache__"), "test"):
                self.assertFalse(os.path.exists(os.path.join(dst, rel)), f"expected {rel} to be pruned")


if __name__ == "__main__":
    unittest.main()
