import os
import sys

print("LX31B_PY_BOOT", flush=True)


def report(name):
    print(f"LX31B_PY_CASE {name}: TPASS", flush=True)


def main():
    import socket
    import threading
    import time

    # 1. Files + symlinks
    path = "/tmp_py_smoke.txt"
    payload = b"skyuos-python312-ok"
    with open(path, "wb") as f:
        f.write(payload)
    with open(path, "rb") as f:
        got = f.read()
    assert got == payload, f"file mismatch: {got!r}"
    st = os.stat(path)
    assert st.st_size == len(payload)
    os.unlink(path)
    if os.path.lexists("/lib64/ld-linux-x86-64.so.2"):
        target = os.readlink("/lib64/ld-linux-x86-64.so.2")
        assert "ld-linux-x86-64.so.2" in target, f"unexpected readlink: {target!r}"
    report("files_and_symlinks")

    # 2. os.fork + os.waitpid
    pid = os.fork()
    if pid == 0:
        os._exit(7)
    wpid, status = os.waitpid(pid, 0)
    assert wpid == pid
    assert os.WIFEXITED(status) and os.WEXITSTATUS(status) == 7, f"bad status: {status}"
    report("fork_waitpid")

    # 3. threading + Lock
    counter = 0
    lock = threading.Lock()

    def worker():
        nonlocal counter
        for _ in range(50):
            with lock:
                counter += 1

    threads = [threading.Thread(target=worker) for _ in range(2)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert counter == 100, f"expected 100, got {counter}"
    report("threading_lock")

    # 4. time.sleep / clock_nanosleep + monotonic
    t0 = time.monotonic()
    time.sleep(0.05)
    t1 = time.monotonic()
    assert (t1 - t0) >= 0.04, f"sleep returned too early: {t1 - t0:.4f}s"
    report("timers_sleep")

    # 5. AF_UNIX socketpair + 127.0.0.1 loopback TCP
    s0, s1 = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
    s0.sendall(b"unix-ping")
    assert s1.recv(16) == b"unix-ping"
    s1.sendall(b"unix-pong")
    assert s0.recv(16) == b"unix-pong"
    s0.close()
    s1.close()

    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.bind(("127.0.0.1", 0))
    srv.listen(4)
    port = srv.getsockname()[1]
    cli = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    cli.connect(("127.0.0.1", port))
    conn, _addr = srv.accept()
    cli.sendall(b"tcp-loopback")
    assert conn.recv(32) == b"tcp-loopback"
    conn.sendall(b"tcp-ack")
    assert cli.recv(32) == b"tcp-ack"
    cli.close()
    conn.close()
    srv.close()
    report("sockets_unix_and_loopback")

    print("LX31B_PY_SUMMARY: 5/5 TPASS", flush=True)


try:
    main()
except BaseException as exc:
    print(f"LX31B_PY_ERR: {type(exc).__name__}: {exc}", flush=True)
    sys.exit(1)
