#!/usr/bin/env python3
"""CLI unit tests for stage_alpine_musl.py extraction error propagation."""

import hashlib
import io
import os
import subprocess
import sys
import tarfile
import tempfile
import unittest


def make_apk_bytes(member_name: str, payload: bytes) -> bytes:
    """Builds a minimal APK v2 concatenated gzip archive (control + data streams)."""
    ctrl = io.BytesIO()
    with tarfile.open(fileobj=ctrl, mode="w:gz") as tf:
        info = tarfile.TarInfo(".PKGINFO")
        pkginfo = b"pkgname = test\npkgver = 1.0\n"
        info.size = len(pkginfo)
        tf.addfile(info, io.BytesIO(pkginfo))

    data = io.BytesIO()
    with tarfile.open(fileobj=data, mode="w:gz") as tf:
        info = tarfile.TarInfo(member_name)
        info.size = len(payload)
        info.mode = 0o755
        tf.addfile(info, io.BytesIO(payload))

    return ctrl.getvalue() + data.getvalue()


class StageAlpineMuslTests(unittest.TestCase):
    def test_extract_error_propagates_and_clean_extract_succeeds(self):
        script = os.path.join(os.path.dirname(__file__), "stage_alpine_musl.py")
        with tempfile.TemporaryDirectory() as td:
            cache = os.path.join(td, "cache")
            out_root = os.path.join(td, "root")
            os.makedirs(cache)
            os.makedirs(out_root)

            apk_bytes = make_apk_bytes("usr/bin/tool", b"#!/bin/sh\necho ok\n")
            apk_name = "test-1.0.apk"
            with open(os.path.join(cache, apk_name), "wb") as f:
                f.write(apk_bytes)
            sha = hashlib.sha256(apk_bytes).hexdigest()

            lockfile = os.path.join(td, "lock.sha256")
            with open(lockfile, "w", encoding="utf-8") as f:
                f.write(f"{sha}  {apk_name}\n")

            # Place a regular file at <out-root>/usr so mkdir/extract hits OSError (FileExistsError/NotADirectoryError).
            blocker = os.path.join(out_root, "usr")
            with open(blocker, "wb") as f:
                f.write(b"blocker")

            bad = subprocess.run(
                [sys.executable, script, "--lockfile", lockfile, "--cache-dir", cache, "--out-root", out_root],
                text=True,
                capture_output=True,
            )
            self.assertNotEqual(bad.returncode, 0, f"expected nonzero exit, got stdout={bad.stdout} stderr={bad.stderr}")

            # Removing the blocker allows clean extraction of usr/bin/tool.
            os.unlink(blocker)
            good = subprocess.run(
                [sys.executable, script, "--lockfile", lockfile, "--cache-dir", cache, "--out-root", out_root],
                text=True,
                capture_output=True,
            )
            self.assertEqual(good.returncode, 0, f"unexpected error: {good.stderr}")
            tool = os.path.join(out_root, "usr", "bin", "tool")
            self.assertTrue(os.path.isfile(tool))
            with open(tool, "rb") as f:
                self.assertEqual(f.read(), b"#!/bin/sh\necho ok\n")

    def test_no_data_payload_raises_nonzero(self):
        script = os.path.join(os.path.dirname(__file__), "stage_alpine_musl.py")
        with tempfile.TemporaryDirectory() as td:
            cache = os.path.join(td, "cache")
            out_root = os.path.join(td, "root")
            os.makedirs(cache)
            os.makedirs(out_root)

            ctrl = io.BytesIO()
            with tarfile.open(fileobj=ctrl, mode="w:gz") as tf:
                info = tarfile.TarInfo(".PKGINFO")
                pkginfo = b"pkgname = empty\n"
                info.size = len(pkginfo)
                tf.addfile(info, io.BytesIO(pkginfo))
            apk_bytes = ctrl.getvalue()
            apk_name = "empty-1.0.apk"
            with open(os.path.join(cache, apk_name), "wb") as f:
                f.write(apk_bytes)
            lockfile = os.path.join(td, "lock.sha256")
            with open(lockfile, "w", encoding="utf-8") as f:
                f.write(f"{hashlib.sha256(apk_bytes).hexdigest()}  {apk_name}\n")

            res = subprocess.run(
                [sys.executable, script, "--lockfile", lockfile, "--cache-dir", cache, "--out-root", out_root],
                text=True,
                capture_output=True,
            )
            self.assertNotEqual(res.returncode, 0)
            self.assertIn("no data payload", res.stderr)

    def test_stage_only_preserves_dir_when_stage_dir_unset(self):
        import shutil

        repo_root = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
        wrapper = os.path.join(repo_root, "scripts", "run-qemu-lx31c-musl.sh")
        with tempfile.TemporaryDirectory() as td:
            cache = os.path.join(td, "cache")
            os.makedirs(cache)
            apk_bytes = make_apk_bytes("usr/bin/tool", b"#!/bin/sh\necho ok\n")
            apk_name = "stage-test-1.0.apk"
            with open(os.path.join(cache, apk_name), "wb") as f:
                f.write(apk_bytes)
            lockfile = os.path.join(td, "lock.sha256")
            with open(lockfile, "w", encoding="utf-8") as f:
                f.write(f"{hashlib.sha256(apk_bytes).hexdigest()}  {apk_name}\n")

            env = os.environ.copy()
            env.pop("LX31C_STAGE_DIR", None)
            env["LX31C_LOCKFILE"] = lockfile
            env["LX31C_CACHE_DIR"] = cache
            res = subprocess.run(
                [wrapper, "--stage-only"],
                env=env,
                text=True,
                capture_output=True,
            )
            self.assertEqual(res.returncode, 0, f"stderr={res.stderr}\nstdout={res.stdout}")
            prefix = "LX31c Alpine musl staging ready at "
            stage_dir = None
            for line in res.stdout.splitlines():
                if line.startswith(prefix):
                    stage_dir = line[len(prefix) :].strip()
                    break
            self.assertIsNotNone(stage_dir, f"missing staging line in stdout={res.stdout}")
            try:
                tool = os.path.join(stage_dir, "usr", "bin", "tool")
                self.assertTrue(os.path.isfile(tool), f"expected {tool} to persist after exit 0")
                with open(tool, "rb") as f:
                    self.assertEqual(f.read(), b"#!/bin/sh\necho ok\n")
            finally:
                if stage_dir and os.path.isdir(stage_dir):
                    shutil.rmtree(stage_dir)


if __name__ == "__main__":
    unittest.main()
