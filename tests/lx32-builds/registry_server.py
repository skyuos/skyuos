#!/usr/bin/env python3
"""Host-local HTTP registry server for LX32 live QEMU package-install tests.

Serves three minimal, spec-compliant, cryptographically hashed HTTP registries
bound to ``127.0.0.1:<ephemeral_port>`` (reachable from the QEMU guest via
slirp host alias ``http://192.168.76.2:<port>/``):

1. PyPI Simple Index (PEP 503):
   - ``/pypi/simple/``
   - ``/pypi/simple/skyu-pkg/``
   - ``/pypi/packages/skyu_pkg-0.1.0-py3-none-any.whl``
2. npm Registry:
   - ``/npm/skyu-greet``
   - ``/npm/skyu-greet/-/skyu-greet-0.1.0.tgz``
3. Cargo Sparse HTTP Registry (RFC 2789):
   - ``/cargo/index/config.json``
   - ``/cargo/index/sk/yu/skyu_dep``
   - ``/cargo/crates/skyu_dep/0.1.0/download``

Every HTTP request is appended as one JSON line to ``--log-file``.
"""

from __future__ import annotations

import argparse
import base64
import gzip
import hashlib
import io
import json
import os
import signal
import sys
import tarfile
import threading
import zipfile
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Dict, Tuple
from urllib.parse import urlsplit


def build_wheel_bytes() -> Tuple[bytes, str]:
    """Builds a valid ``skyu_pkg-0.1.0-py3-none-any.whl`` in memory."""
    buf = io.BytesIO()
    init_py = (
        "def compute(x: int) -> int:\n"
        "    return (x * 6) + 6\n"
    ).encode("utf-8")
    metadata = (
        "Metadata-Version: 2.1\n"
        "Name: skyu-pkg\n"
        "Version: 0.1.0\n"
        "Summary: SkyuOS LX32 pip install smoke package\n"
    ).encode("utf-8")
    wheel_meta = (
        "Wheel-Version: 1.0\n"
        "Generator: skyuos-lx32-registry\n"
        "Root-Is-Purelib: true\n"
        "Tag: py3-none-any\n"
    ).encode("utf-8")

    files = {
        "skyu_pkg/__init__.py": init_py,
        "skyu_pkg-0.1.0.dist-info/METADATA": metadata,
        "skyu_pkg-0.1.0.dist-info/WHEEL": wheel_meta,
    }
    record_lines = []
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for name, data in files.items():
            zi = zipfile.ZipInfo(name, date_time=(1980, 1, 1, 0, 0, 0))
            zi.compress_type = zipfile.ZIP_DEFLATED
            zi.external_attr = 0o644 << 16
            zf.writestr(zi, data)
            digest = base64.urlsafe_b64encode(hashlib.sha256(data).digest()).rstrip(b"=").decode("ascii")
            record_lines.append(f"{name},sha256={digest},{len(data)}")
        rec_name = "skyu_pkg-0.1.0.dist-info/RECORD"
        record_lines.append(f"{rec_name},,")
        rec_zi = zipfile.ZipInfo(rec_name, date_time=(1980, 1, 1, 0, 0, 0))
        rec_zi.compress_type = zipfile.ZIP_DEFLATED
        rec_zi.external_attr = 0o644 << 16
        zf.writestr(rec_zi, ("\n".join(record_lines) + "\n").encode("utf-8"))

    raw = buf.getvalue()
    return raw, hashlib.sha256(raw).hexdigest()


def _tar_gz_bytes(entries: Dict[str, bytes]) -> bytes:
    buf = io.BytesIO()
    with gzip.GzipFile(fileobj=buf, mode="wb", mtime=0) as gz:
        with tarfile.open(fileobj=gz, mode="w", format=tarfile.USTAR_FORMAT) as tf:
            for name, data in entries.items():
                ti = tarfile.TarInfo(name=name)
                ti.size = len(data)
                ti.mode = 0o644
                ti.mtime = 0
                ti.uid = 0
                ti.gid = 0
                tf.addfile(ti, io.BytesIO(data))
    return buf.getvalue()


def build_npm_tarball_bytes() -> Tuple[bytes, str, str]:
    """Builds a valid ``skyu-greet-0.1.0.tgz`` with sha1 shasum and sha512 SRI."""
    pkg_json = json.dumps(
        {
            "name": "skyu-greet",
            "version": "0.1.0",
            "main": "index.js",
            "description": "SkyuOS LX32 npm install smoke package",
        },
        indent=2,
    ).encode("utf-8")
    index_js = (
        "'use strict';\n"
        "module.exports = {\n"
        "  greet: function(name) { return 'hello-' + name + '-lx32'; },\n"
        "  value: 42\n"
        "};\n"
    ).encode("utf-8")
    raw = _tar_gz_bytes(
        {
            "package/package.json": pkg_json,
            "package/index.js": index_js,
        }
    )
    shasum = hashlib.sha1(raw).hexdigest()
    integrity = "sha512-" + base64.b64encode(hashlib.sha512(raw).digest()).decode("ascii")
    return raw, shasum, integrity


def build_cargo_crate_bytes() -> Tuple[bytes, str]:
    """Builds a valid ``skyu_dep-0.1.0.crate`` tarball and SHA-256 hex digest."""
    cargo_toml = (
        '[package]\n'
        'name = "skyu_dep"\n'
        'version = "0.1.0"\n'
        'edition = "2021"\n'
    ).encode("utf-8")
    lib_rs = (
        "pub fn skyu_answer(base: i32) -> i32 {\n"
        "    base * 7\n"
        "}\n"
    ).encode("utf-8")
    raw = _tar_gz_bytes(
        {
            "skyu_dep-0.1.0/Cargo.toml": cargo_toml,
            "skyu_dep-0.1.0/src/lib.rs": lib_rs,
        }
    )
    return raw, hashlib.sha256(raw).hexdigest()


class RegistryState:
    def __init__(self, advertised_host: str, port: int, log_path: Path | None) -> None:
        self.base_url = f"http://{advertised_host}:{port}"
        self.log_path = log_path
        self._lock = threading.Lock()

        self.whl_bytes, self.whl_sha256 = build_wheel_bytes()
        self.npm_tgz, self.npm_shasum, self.npm_integrity = build_npm_tarball_bytes()
        self.crate_bytes, self.crate_sha256 = build_cargo_crate_bytes()

        self.pypi_root_html = (
            "<!DOCTYPE html><html><body>"
            '<a href="skyu-pkg/">skyu-pkg</a>'
            "</body></html>\n"
        ).encode("utf-8")
        self.pypi_pkg_html = (
            "<!DOCTYPE html><html><body>"
            f'<a href="../../packages/skyu_pkg-0.1.0-py3-none-any.whl#sha256={self.whl_sha256}">'
            "skyu_pkg-0.1.0-py3-none-any.whl</a>"
            "</body></html>\n"
        ).encode("utf-8")

        self.npm_meta_json = json.dumps(
            {
                "name": "skyu-greet",
                "dist-tags": {"latest": "0.1.0"},
                "versions": {
                    "0.1.0": {
                        "name": "skyu-greet",
                        "version": "0.1.0",
                        "main": "index.js",
                        "dist": {
                            "tarball": f"{self.base_url}/npm/skyu-greet/-/skyu-greet-0.1.0.tgz",
                            "shasum": self.npm_shasum,
                            "integrity": self.npm_integrity,
                        },
                    }
                },
            }
        ).encode("utf-8")

        self.cargo_config_json = json.dumps(
            {
                "dl": f"{self.base_url}/cargo/crates",
                "api": f"{self.base_url}/cargo",
            }
        ).encode("utf-8")
        self.cargo_index_line = (
            json.dumps(
                {
                    "name": "skyu_dep",
                    "vers": "0.1.0",
                    "deps": [],
                    "cksum": self.crate_sha256,
                    "features": {},
                    "yanked": False,
                },
                separators=(",", ":"),
            )
            + "\n"
        ).encode("utf-8")

    def log(self, method: str, path: str, status: int, length: int) -> None:
        rec = {
            "method": method,
            "path": path,
            "status": status,
            "bytes": length,
        }
        line = json.dumps(rec, separators=(",", ":"))
        with self._lock:
            if self.log_path is not None:
                with self.log_path.open("a", encoding="utf-8") as fp:
                    fp.write(line + "\n")
            print(line, flush=True)


def make_handler(state: RegistryState):
    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, format: str, *args) -> None:  # noqa: A002
            return

        def _dispatch(self, send_body: bool) -> None:
            parsed = urlsplit(self.path)
            path = parsed.path

            routes: Dict[str, Tuple[str, bytes]] = {
                "/pypi/simple": ("text/html; charset=utf-8", state.pypi_root_html),
                "/pypi/simple/": ("text/html; charset=utf-8", state.pypi_root_html),
                "/pypi/simple/skyu-pkg": ("text/html; charset=utf-8", state.pypi_pkg_html),
                "/pypi/simple/skyu-pkg/": ("text/html; charset=utf-8", state.pypi_pkg_html),
                "/pypi/simple/skyu_pkg": ("text/html; charset=utf-8", state.pypi_pkg_html),
                "/pypi/simple/skyu_pkg/": ("text/html; charset=utf-8", state.pypi_pkg_html),
                "/pypi/packages/skyu_pkg-0.1.0-py3-none-any.whl": (
                    "application/octet-stream",
                    state.whl_bytes,
                ),
                "/npm/skyu-greet": ("application/json", state.npm_meta_json),
                "/npm/skyu-greet/-/skyu-greet-0.1.0.tgz": (
                    "application/octet-stream",
                    state.npm_tgz,
                ),
                "/cargo/index/config.json": ("application/json", state.cargo_config_json),
                "/cargo/index/sk/yu/skyu_dep": ("text/plain; charset=utf-8", state.cargo_index_line),
                "/cargo/crates/skyu_dep/0.1.0/download": (
                    "application/octet-stream",
                    state.crate_bytes,
                ),
            }

            hit = routes.get(path)
            if hit is None:
                body = b"not found\n"
                self.send_response(404)
                self.send_header("Content-Type", "text/plain; charset=utf-8")
                self.send_header("Content-Length", str(len(body)))
                self.send_header("Connection", "close")
                self.end_headers()
                if send_body:
                    self.wfile.write(body)
                state.log(self.command, path, 404, len(body))
                return

            ctype, body = hit
            self.send_response(200)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Connection", "close")
            self.end_headers()
            if send_body:
                self.wfile.write(body)
            state.log(self.command, path, 200, len(body))

        def do_GET(self) -> None:  # noqa: N802
            self._dispatch(send_body=True)

        def do_HEAD(self) -> None:  # noqa: N802
            self._dispatch(send_body=False)

    return Handler


def main() -> int:
    parser = argparse.ArgumentParser(description="LX32 host-local HTTP package registries")
    parser.add_argument("--bind", default="127.0.0.1", help="Bind IP (default: 127.0.0.1)")
    parser.add_argument("--port", type=int, default=0, help="Port (default: 0 ephemeral)")
    parser.add_argument(
        "--advertised-host",
        default="192.168.76.2",
        help="Host IP embedded in npm tarball URLs and Cargo config.json",
    )
    parser.add_argument("--port-file", type=Path, default=None, help="Write bound port here")
    parser.add_argument("--log-file", type=Path, default=None, help="Append JSONL request logs here")
    args = parser.parse_args()

    if args.log_file is not None:
        args.log_file.parent.mkdir(parents=True, exist_ok=True)
        args.log_file.write_text("", encoding="utf-8")

    # Bind socket first so ephemeral port is known before building URLs.
    httpd = ThreadingHTTPServer((args.bind, args.port), BaseHTTPRequestHandler)
    actual_port = httpd.server_address[1]
    state = RegistryState(args.advertised_host, actual_port, args.log_file)
    httpd.RequestHandlerClass = make_handler(state)

    if args.port_file is not None:
        args.port_file.parent.mkdir(parents=True, exist_ok=True)
        tmp = args.port_file.with_suffix(".tmp")
        tmp.write_text(f"{actual_port}\n", encoding="utf-8")
        os.replace(tmp, args.port_file)

    def _stop(_sig: int, _frame) -> None:
        threading.Thread(target=httpd.shutdown, daemon=True).start()

    signal.signal(signal.SIGTERM, _stop)
    signal.signal(signal.SIGINT, _stop)

    print(f"PORT={actual_port}", flush=True)
    try:
        httpd.serve_forever()
    finally:
        httpd.server_close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
