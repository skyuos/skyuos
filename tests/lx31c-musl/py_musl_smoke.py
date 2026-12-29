#!/usr/bin/env python3
"""LX31c 5-domain smoke test for unmodified Alpine Linux musl python3."""

import ctypes
import hashlib
import http.server
import os
import select
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
import urllib.request

SYS_TIMERFD_CREATE = 283
SYS_TIMERFD_SETTIME = 286
SYS_TIMERFD_GETTIME = 287
CLOCK_MONOTONIC = 1
TFD_CLOEXEC = 0x80000
TFD_NONBLOCK = 0x800


def test_files():
    with tempfile.TemporaryDirectory(prefix="lx31c-py-") as td:
        p = os.path.join(td, "sample.bin")
        payload = os.urandom(4096) + b"skyuos-musl-py"
        with open(p, "wb") as f:
            f.write(payload)
            f.flush()
            os.fsync(f.fileno())
        with open(p, "rb") as f:
            got = f.read()
        assert hashlib.sha256(got).digest() == hashlib.sha256(payload).digest()
        os.rename(p, p + ".renamed")
        assert os.path.exists(p + ".renamed")
        os.unlink(p + ".renamed")
    print("lx31c-py: files OK")


def test_processes():
    out = subprocess.check_output(
        [sys.executable, "-c", "import os; print(os.getpid())"], text=True
    ).strip()
    assert int(out) > 0 and int(out) != os.getpid()
    print("lx31c-py: processes OK")


def test_threads():
    results = []
    lock = threading.Lock()
    barrier = threading.Barrier(4)

    def worker(idx):
        barrier.wait(timeout=5.0)
        total = sum(i * (idx + 1) for i in range(1000))
        with lock:
            results.append(total)

    threads = [threading.Thread(target=worker, args=(i,)) for i in range(4)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=5.0)
        assert not t.is_alive()
    assert sorted(results) == [sum(i * (k + 1) for i in range(1000)) for k in range(4)]
    print("lx31c-py: threads OK")


def test_timers():
    t0 = time.monotonic()
    time.sleep(0.025)
    assert time.monotonic() - t0 >= 0.015

    libc = ctypes.CDLL(None, use_errno=True)
    fd = libc.syscall(SYS_TIMERFD_CREATE, CLOCK_MONOTONIC, TFD_CLOEXEC | TFD_NONBLOCK)
    assert fd >= 0, f"timerfd_create failed errno={ctypes.get_errno()}"
    try:
        # struct itimerspec: it_interval (0, 0), it_value (0, 20ms)
        spec = struct.pack("qqqq", 0, 0, 0, 20_000_000)
        old = ctypes.create_string_buffer(32)
        rc = libc.syscall(SYS_TIMERFD_SETTIME, fd, 0, spec, old)
        assert rc == 0, f"timerfd_settime failed errno={ctypes.get_errno()}"
        p = select.poll()
        p.register(fd, select.POLLIN)
        ev = p.poll(1000)
        assert ev and (ev[0][1] & select.POLLIN), f"timerfd poll timeout: {ev}"
        raw = os.read(fd, 8)
        count = struct.unpack("<Q", raw)[0]
        assert count >= 1, f"unexpected timerfd count {count}"
    finally:
        os.close(fd)
    print("lx31c-py: timers (incl. timerfd) OK")


def test_sockets():
    class Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            body = b"skyuos-lx31c-loopback-ok"
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, fmt, *args):
            pass

    srv = http.server.HTTPServer(("127.0.0.1", 0), Handler)
    port = srv.server_address[1]
    t = threading.Thread(target=srv.handle_request, daemon=True)
    t.start()
    try:
        with urllib.request.urlopen(f"http://127.0.0.1:{port}/", timeout=5) as resp:
            assert resp.status == 200
            assert resp.read() == b"skyuos-lx31c-loopback-ok"
    finally:
        t.join(timeout=5.0)
        srv.server_close()

    # Verify AF_UNIX socketpair round-trip.
    a, b = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        a.sendall(b"ping")
        assert b.recv(4) == b"ping"
    finally:
        a.close()
        b.close()

    # Optional live virtio-net-pci HTTP fetch when LX31C_HTTP_URL is provided.
    ext_url = os.environ.get("LX31C_HTTP_URL")
    if ext_url:
        with urllib.request.urlopen(ext_url, timeout=10) as resp:
            assert resp.status == 200
            data = resp.read()
            assert b"LX31C_NET_OK" in data, f"unexpected body: {data[:64]!r}"
        print(f"lx31c-py: live virtio-net HTTP OK ({ext_url})")
    print("lx31c-py: sockets OK")


def main():
    test_files()
    test_processes()
    test_threads()
    test_timers()
    test_sockets()
    print("LX31C_PY_MUSL_SMOKE_OK")


if __name__ == "__main__":
    main()
