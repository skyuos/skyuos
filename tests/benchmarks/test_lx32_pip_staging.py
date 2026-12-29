#!/usr/bin/env python3
"""Regression tests for LX32 Python/pip staging and guest PYTHONPATH."""

import os
import shutil
import subprocess
import tempfile
import unittest


class Lx32PipStagingTests(unittest.TestCase):
    def setUp(self) -> None:
        self.repo_root = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
        self.init_launcher = os.path.join(self.repo_root, "tests", "lx32-builds", "init_launcher.c")

    def test_init_launcher_sets_pythonpath_in_py_envp(self) -> None:
        with open(self.init_launcher, "r", encoding="utf-8") as f:
            src = f.read()
        start = src.index("char *py_envp[] = {")
        end = src.index("};", start)
        block = src[start:end]
        self.assertIn('"PYTHONPATH=/usr/lib/python3.12/site-packages",', block)

    def test_staged_system_python_requires_pythonpath_and_loads_staged_pip(self) -> None:
        py_bin = "/usr/bin/python3.12" if os.path.isfile("/usr/bin/python3.12") else shutil.which("python3")
        self.assertIsNotNone(py_bin, "python3 binary not found")
        assert py_bin is not None

        mm = subprocess.check_output(
            [py_bin, "-c", "import sys; print(f'{sys.version_info.major}.{sys.version_info.minor}')"],
            text=True,
        ).strip()
        stdlib = subprocess.check_output(
            [py_bin, "-c", "import sysconfig; print(sysconfig.get_path('stdlib'))"],
            text=True,
        ).strip()
        platstdlib = subprocess.check_output(
            [py_bin, "-c", "import sysconfig; print(sysconfig.get_path('platstdlib'))"],
            text=True,
        ).strip()

        with tempfile.TemporaryDirectory() as stage:
            usr_bin = os.path.join(stage, "usr", "bin")
            stage_stdlib = os.path.join(stage, "usr", "lib", f"python{mm}")
            stage_site = os.path.join(stage_stdlib, "site-packages")
            os.makedirs(usr_bin, exist_ok=True)
            os.makedirs(stage_site, exist_ok=True)

            staged_py = os.path.join(usr_bin, f"python{mm}")
            shutil.copy2(os.path.realpath(py_bin), staged_py)

            # Mirror LX32 stdlib copy (pruning caches, tests, and site/dist-packages).
            for src_dir in dict.fromkeys((stdlib, platstdlib)):
                for dirpath, dirnames, filenames in os.walk(src_dir):
                    dirnames[:] = [
                        d
                        for d in dirnames
                        if d not in ("__pycache__", "test", "site-packages", "dist-packages")
                    ]
                    rel = os.path.relpath(dirpath, src_dir)
                    dst_dir = stage_stdlib if rel == "." else os.path.join(stage_stdlib, rel)
                    os.makedirs(dst_dir, exist_ok=True)
                    for fn in filenames:
                        if fn.endswith((".py", ".so")):
                            shutil.copy2(os.path.join(dirpath, fn), os.path.join(dst_dir, fn))

            # Stage a minimal pip stub under site-packages (not dist-packages).
            fake_pip = os.path.join(stage_site, "pip")
            os.makedirs(fake_pip, exist_ok=True)
            with open(os.path.join(fake_pip, "__init__.py"), "w", encoding="utf-8") as f:
                f.write("__version__ = '0.0.test'\n")
            with open(os.path.join(fake_pip, "__main__.py"), "w", encoding="utf-8") as f:
                f.write("import pip; print(f'pip {pip.__version__} from {pip.__file__}')\n")

            base_env = {
                "PATH": f"{usr_bin}:/usr/bin:/bin",
                "PYTHONHOME": os.path.join(stage, "usr"),
                "PYTHONNOUSERSITE": "1",
                "PYTHONDONTWRITEBYTECODE": "1",
            }
            # Without PYTHONPATH, -S (and Noble non-venv default sys.path) cannot find site-packages/pip.
            without_pp = subprocess.run(
                [staged_py, "-S", "-m", "pip", "--version"],
                env=base_env,
                text=True,
                capture_output=True,
            )
            self.assertNotEqual(without_pp.returncode, 0)
            self.assertIn("No module named pip", without_pp.stderr)

            # With PYTHONPATH pointing at staged site-packages, pip imports strictly from stage.
            with_pp_env = dict(base_env)
            with_pp_env["PYTHONPATH"] = stage_site
            with_pp = subprocess.run(
                [staged_py, "-S", "-m", "pip", "--version"],
                env=with_pp_env,
                text=True,
                capture_output=True,
            )
            self.assertEqual(with_pp.returncode, 0, f"stderr={with_pp.stderr}")
            self.assertIn(os.path.realpath(stage), os.path.realpath(with_pp.stdout.split(" from ", 1)[1].strip()))

    def test_run_qemu_lx32_uses_dynamic_sysroot_and_guards_python_312(self) -> None:
        script_path = os.path.join(self.repo_root, "scripts", "run-qemu-lx32.sh")
        with open(script_path, "r", encoding="utf-8") as f:
            src = f.read()
        self.assertNotIn('"/opt/rustup/"', src)
        self.assertIn('copy_ldd_deps "${CARGO_BIN}" "${CARGO_STAGE}" "${SYSROOT}/"', src)
        self.assertIn('copy_ldd_deps "${RUSTC_BIN}" "${CARGO_STAGE}" "${SYSROOT}/"', src)
        self.assertIn('if [[ "${PY_MM}" != "3.12" ]]; then', src)


if __name__ == "__main__":
    unittest.main()
