#!/usr/bin/env bash
set -euo pipefail

# IT06b live bare-metal QEMU checkpoint verification over virtio-net-pci:
# - Generates an ephemeral ECDSA-P256 CA + server leaf certificate (SAN:
#   DNS:s3.skyuos.local, DNS:coord.skyuos.local, IP:192.168.76.2).
# - Starts a real TLS 1.3 S3 server (127.0.0.1:19443, AWS SigV4 PUT/GET/HEAD)
#   and a real TLS 1.3 CK13 Coordinator server (127.0.0.1:19444, P0CD v1
#   GetChallenge/AttestSession/AcquireWriter/PinRoots).
# - Boots QEMU with user-mode guestfwd for 192.168.76.2:19443 & :19444 over
#   virtio-net-pci and asserts:
#   1. QEMU exits 33 (EXIT_SUCCESS)
#   2. COM1 prints `p0-kernel: checkpoint pinned (transport=virtio-net, seq=0)`
#   3. S3 server received >= 3 PUT objects (packfile(s) + index + manifest)
#   4. CK13 Coordinator server confirmed PinRoots (writer_epoch=1)

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
MANIFEST_PATH="${REPO_ROOT}/Cargo.toml"
PROFILE="release"
CARGO_PROFILE_ARGS=(--release)

for arg in "$@"; do
  case "${arg}" in
    --release)
      PROFILE="release"
      CARGO_PROFILE_ARGS=(--release)
      ;;
    --debug)
      PROFILE="debug"
      CARGO_PROFILE_ARGS=()
      ;;
    *)
      echo "usage: $0 [--release|--debug]" >&2
      exit 2
      ;;
  esac
done

TARGET_DIR="$(python3 -c '
import json, subprocess, sys
out = subprocess.check_output(
    ["cargo", "metadata", "--manifest-path", sys.argv[1], "--no-deps", "--format-version", "1"],
    text=True,
)
print(json.loads(out)["target_directory"])
' "${MANIFEST_PATH}")"

WORK_DIR="$(mktemp -d)"
SERVER_PID=""
cleanup() {
  if [[ -n "${SERVER_PID}" ]]; then
    kill "${SERVER_PID}" 2>/dev/null || true
    wait "${SERVER_PID}" 2>/dev/null || true
  fi
  rm -rf "${WORK_DIR}"
}
trap cleanup EXIT

S3_PORT=19443
COORD_PORT=19444
NOW_UNIX_SECS="$(date +%s)"
EXPECTED_EXIT=33

echo "==> Generating ephemeral TLS 1.3 CA and server certificate (SAN: s3/coord.skyuos.local, 192.168.76.2)"
cat > "${WORK_DIR}/openssl.cnf" <<EOF
[req]
distinguished_name = dn
x509_extensions = v3_ext
prompt = no

[dn]
CN = s3.skyuos.local

[v3_ext]
subjectAltName = DNS:s3.skyuos.local,DNS:coord.skyuos.local,IP:192.168.76.2
basicConstraints = CA:FALSE
keyUsage = digitalSignature
extendedKeyUsage = serverAuth
EOF

openssl ecparam -name prime256v1 -genkey -noout -out "${WORK_DIR}/ca.key"
openssl req -x509 -new -key "${WORK_DIR}/ca.key" -sha256 -days 30 \
  -subj "/CN=SkyuOS IT06b Test CA" -out "${WORK_DIR}/ca.pem"
openssl x509 -in "${WORK_DIR}/ca.pem" -outform DER -out "${WORK_DIR}/ca.der"

openssl ecparam -name prime256v1 -genkey -noout -out "${WORK_DIR}/srv.key"
openssl req -new -key "${WORK_DIR}/srv.key" -subj "/CN=s3.skyuos.local" -out "${WORK_DIR}/srv.csr"
openssl x509 -req -in "${WORK_DIR}/srv.csr" -CA "${WORK_DIR}/ca.pem" -CAkey "${WORK_DIR}/ca.key" \
  -CAcreateserial -out "${WORK_DIR}/srv.pem" -days 30 -sha256 \
  -extfile "${WORK_DIR}/openssl.cnf" -extensions v3_ext
NOW_UNIX_SECS="$(( $(date +%s) + 60 ))"

mkdir -p "${WORK_DIR}/s3-objects"

cat > "${WORK_DIR}/servers.py" <<'PY'
import base64
import hashlib
import json
import os
import socket
import ssl
import struct
import sys
import threading

work_dir = sys.argv[1]
s3_port = int(sys.argv[2])
coord_port = int(sys.argv[3])
srv_pem = os.path.join(work_dir, "srv.pem")
srv_key = os.path.join(work_dir, "srv.key")
s3_dir = os.path.join(work_dir, "s3-objects")
s3_log = os.path.join(work_dir, "s3-log.jsonl")
coord_log = os.path.join(work_dir, "coord-log.jsonl")

log_lock = threading.Lock()
s3_objects = {}
s3_lock = threading.Lock()
coord_state = {}
coord_lock = threading.Lock()

def append_log(path, rec):
    with log_lock:
        with open(path, "a", encoding="utf-8") as f:
            f.write(json.dumps(rec) + "\n")

def make_tls_ctx():
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.load_cert_chain(srv_pem, srv_key)
    return ctx

def recv_exact(conn, n):
    buf = bytearray()
    while len(buf) < n:
        chunk = conn.recv(n - len(buf))
        if not chunk:
            return None
        buf.extend(chunk)
    return bytes(buf)

def handle_s3_conn(conn):
    try:
        while True:
            head = bytearray()
            while b"\r\n\r\n" not in head:
                chunk = conn.recv(4096)
                if not chunk:
                    return
                head.extend(chunk)
                if len(head) > 65536:
                    return
            idx = head.index(b"\r\n\r\n")
            header_bytes = bytes(head[:idx])
            rest = bytes(head[idx + 4:])
            lines = header_bytes.decode("latin1").split("\r\n")
            parts = lines[0].split(" ")
            if len(parts) < 2:
                return
            method, path = parts[0], parts[1].split("?", 1)[0]
            headers = {}
            for line in lines[1:]:
                if ":" in line:
                    k, v = line.split(":", 1)
                    headers[k.strip().lower()] = v.strip()
            if headers.get("expect", "").lower() == "100-continue":
                conn.sendall(b"HTTP/1.1 100 Continue\r\n\r\n")
            body = bytearray(rest)
            if headers.get("transfer-encoding", "").lower() == "chunked":
                decoded = bytearray()
                pos = 0
                while True:
                    while b"\r\n" not in body[pos:]:
                        chunk = conn.recv(4096)
                        if not chunk:
                            return
                        body.extend(chunk)
                    crlf = body.index(b"\r\n", pos)
                    sz = int(body[pos:crlf].split(b";", 1)[0].strip(), 16)
                    pos = crlf + 2
                    if sz == 0:
                        while b"\r\n" not in body[pos:]:
                            chunk = conn.recv(4096)
                            if not chunk:
                                break
                            body.extend(chunk)
                        break
                    while len(body) < pos + sz + 2:
                        chunk = conn.recv(4096)
                        if not chunk:
                            return
                        body.extend(chunk)
                    decoded.extend(body[pos:pos + sz])
                    pos += sz + 2
                payload = bytes(decoded)
            else:
                clen = int(headers.get("content-length", "0"))
                while len(body) < clen:
                    chunk = conn.recv(min(65536, clen - len(body)))
                    if not chunk:
                        return
                    body.extend(chunk)
                payload = bytes(body[:clen])

            if method == "PUT":
                auth = headers.get("authorization", "")
                if not auth.startswith("AWS4-HMAC-SHA256 "):
                    conn.sendall(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                    return
                b3 = headers.get("x-amz-meta-skyuos-blake3", "")
                with s3_lock:
                    s3_objects[path] = (payload, b3)
                sha256_b64 = base64.b64encode(hashlib.sha256(payload).digest()).decode("ascii")
                etag = hashlib.md5(payload).hexdigest()
                want_close = headers.get("connection", "").lower() == "close"
                conn_hdr = "close" if want_close else "keep-alive"
                append_log(s3_log, {"method": "PUT", "path": path, "bytes": len(payload), "sha256_b64": sha256_b64, "b3": b3, "conn": conn_hdr})
                b3_hdr = f"x-amz-meta-skyuos-blake3: {b3}\r\n" if b3 else ""
                resp = (
                    f"HTTP/1.1 200 OK\r\n"
                    f'ETag: "{etag}"\r\n'
                    f"x-amz-checksum-sha256: {sha256_b64}\r\n"
                    f"{b3_hdr}"
                    f"Content-Length: 0\r\n"
                    f"Connection: {conn_hdr}\r\n\r\n"
                ).encode("ascii")
                conn.sendall(resp)
                if want_close:
                    try:
                        conn.unwrap()
                    except Exception:
                        pass
                    return
            elif method in ("GET", "HEAD"):
                with s3_lock:
                    entry = s3_objects.get(path)
                want_close = headers.get("connection", "").lower() == "close"
                conn_hdr = "close" if want_close else "keep-alive"
                append_log(s3_log, {"method": method, "path": path, "found": entry is not None, "conn": conn_hdr})
                if entry is None:
                    conn.sendall(f"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: {conn_hdr}\r\n\r\n".encode("ascii"))
                else:
                    data, b3 = entry
                    etag = hashlib.md5(data).hexdigest()
                    sha256_b64 = base64.b64encode(hashlib.sha256(data).digest()).decode("ascii")
                    b3_hdr = f"x-amz-meta-skyuos-blake3: {b3}\r\n" if b3 else ""
                    hdr = (
                        f"HTTP/1.1 200 OK\r\n"
                        f'ETag: "{etag}"\r\n'
                        f"x-amz-checksum-sha256: {sha256_b64}\r\n"
                        f"{b3_hdr}"
                        f"Content-Length: {len(data)}\r\n"
                        f"Connection: {conn_hdr}\r\n\r\n"
                    ).encode("ascii")
                    conn.sendall(hdr if method == "HEAD" else hdr + data)
                if want_close:
                    try:
                        conn.unwrap()
                    except Exception:
                        pass
                    return
            else:
                conn.sendall(b"HTTP/1.1 405 Method Not Allowed\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                return
    except Exception as exc:
        append_log(s3_log, {"error": repr(exc)})
    finally:
        try:
            conn.close()
        except Exception:
            pass

def send_coord_frame(conn, opcode, request_id, payload):
    hdr = struct.pack("<4sBBHQI", b"P0CD", 1, opcode, 0, request_id, len(payload))
    conn.sendall(hdr + payload)

def handle_coord_conn(conn):
    try:
        while True:
            hdr = recv_exact(conn, 20)
            if hdr is None:
                return
            magic, ver, op, _flags, req_id, plen = struct.unpack("<4sBBHQI", hdr)
            if magic != b"P0CD" or ver != 1:
                return
            payload = recv_exact(conn, plen) if plen > 0 else b""
            if payload is None:
                return
            if op == 0x01:  # GetChallenge
                nonce = os.urandom(32)
                expires = 10**18
                send_coord_frame(conn, 0x81, req_id, nonce + struct.pack("<Q", expires))
                append_log(coord_log, {"op": "GetChallenge", "req_id": req_id})
            elif op == 0x02:  # AttestSession
                # ENCODED_EVIDENCE_LEN(190) + X25519_KEY_LEN(32) = 222
                signing_pk = payload[222:254]
                resp = struct.pack("<B", len(signing_pk)) + signing_pk
                send_coord_frame(conn, 0x82, req_id, resp)
                append_log(coord_log, {"op": "AttestSession", "req_id": req_id, "pk_len": len(signing_pk)})
            elif op == 0x03:  # AcquireWriter
                lin = payload[:16]
                with coord_lock:
                    st = coord_state.setdefault(lin, {"epoch": 0, "head": None, "history": []})
                    st["epoch"] += 1
                    epoch = st["epoch"]
                send_coord_frame(conn, 0x83, req_id, struct.pack("<Q", epoch))
                append_log(coord_log, {"op": "AcquireWriter", "lineage": lin.hex(), "epoch": epoch})
            elif op == 0x05:  # PinRoots
                count = struct.unpack("<I", payload[:4])[0]
                pos = 4
                out = bytearray(struct.pack("<I", count))
                for _ in range(count):
                    lin = payload[pos:pos + 16]; pos += 16
                    writer_epoch = struct.unpack("<Q", payload[pos:pos + 8])[0]; pos += 8
                    exp_tag = payload[pos]; pos += 1
                    exp_head = None
                    if exp_tag == 1:
                        exp_head = payload[pos:pos + 32]; pos += 32
                    new_head = payload[pos:pos + 32]; pos += 32
                    with coord_lock:
                        st = coord_state.setdefault(lin, {"epoch": writer_epoch, "head": None, "history": []})
                        if writer_epoch < st["epoch"]:
                            out.extend(b"\x04" + struct.pack("<Q", st["epoch"]))
                        elif st["head"] != exp_head:
                            if st["head"] is None:
                                out.extend(b"\x03\x00")
                            else:
                                out.extend(b"\x03\x01" + st["head"])
                        else:
                            st["head"] = new_head
                            st["history"].append(new_head)
                            out.extend(b"\x00" + new_head + struct.pack("<Q", writer_epoch))
                            append_log(coord_log, {
                                "op": "PinRoots",
                                "lineage": lin.hex(),
                                "writer_epoch": writer_epoch,
                                "seq": len(st["history"]) - 1,
                                "expected_head": exp_head.hex() if exp_head else None,
                                "new_head": new_head.hex(),
                            })
                send_coord_frame(conn, 0x85, req_id, bytes(out))
            else:
                append_log(coord_log, {"op": f"unknown_{op:#x}", "req_id": req_id})
                return
    except Exception as exc:
        append_log(coord_log, {"error": repr(exc)})
    finally:
        try:
            conn.close()
        except Exception:
            pass

def serve(port, handler, tls_ctx):
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind(("127.0.0.1", port))
    sock.listen(16)
    while True:
        raw, _ = sock.accept()
        try:
            tls = tls_ctx.wrap_socket(raw, server_side=True)
        except Exception:
            raw.close()
            continue
        threading.Thread(target=handler, args=(tls,), daemon=True).start()

tls_ctx = make_tls_ctx()
t1 = threading.Thread(target=serve, args=(s3_port, handle_s3_conn, tls_ctx), daemon=True)
t2 = threading.Thread(target=serve, args=(coord_port, handle_coord_conn, tls_ctx), daemon=True)
t1.start()
t2.start()
with open(os.path.join(work_dir, "servers.ready"), "w", encoding="utf-8") as f:
    f.write("ready\n")
t1.join()
PY

python3 "${WORK_DIR}/servers.py" "${WORK_DIR}" "${S3_PORT}" "${COORD_PORT}" &
SERVER_PID=$!
for _ in $(seq 1 50); do
  if [[ -f "${WORK_DIR}/servers.ready" ]]; then
    break
  fi
  sleep 0.1
done
if [[ ! -f "${WORK_DIR}/servers.ready" ]]; then
  echo "error: TLS 1.3 test servers failed to start" >&2
  exit 1
fi

echo "==> Building IT02 encrypted FS28 SnapFS fixture"
cargo run --locked --manifest-path "${MANIFEST_PATH}" -p snapfs-tools --features fixture --bin it02-fixture -- \
  "${WORK_DIR}/it02-root.img" --force
DEK_HEX="495430325f464958545552455f44454b9173553719fbddbf20426486a8caec0e"

echo "==> Building p0-kernel (${PROFILE}, test-console + ephemeral IT06b test CA)"
P0_RUSTFLAGS='--cfg curve25519_dalek_backend="serial" --cfg sha2_backend="soft" --cfg aes_backend="soft" --cfg polyval_backend="soft"'
IT06B_TEST_CA_DER="${WORK_DIR}/ca.der" \
IT06B_NOW_UNIX_SECS="${NOW_UNIX_SECS}" \
RUSTFLAGS="${P0_RUSTFLAGS}" \
cargo rustc --locked \
  --manifest-path "${MANIFEST_PATH}" \
  -p p0-frame \
  --target x86_64-unknown-none \
  --features p0-kernel,test-console \
  --bin p0-kernel \
  "${CARGO_PROFILE_ARGS[@]}" \
  -- \
  --cfg it06b_has_test_ca \
  -C relocation-model=static \
  -C link-arg=-T"${REPO_ROOT}/crates/p0-frame/p0-kernel.ld" \
  -C link-arg=-no-pie

echo "==> Building agent-kernel (${PROFILE}, x86_64-unknown-none)"
cargo rustc --locked \
  --manifest-path "${MANIFEST_PATH}" \
  -p ostd-hv \
  --target x86_64-unknown-none \
  --features agent-kernel \
  --bin agent-kernel \
  "${CARGO_PROFILE_ARGS[@]}" \
  -- \
  -C relocation-model=static \
  -C link-arg=-T"${REPO_ROOT}/crates/ostd-hv/agent-kernel.ld" \
  -C link-arg=-no-pie

P0_ELF="${TARGET_DIR}/x86_64-unknown-none/${PROFILE}/p0-kernel"
AGENT_ELF="${TARGET_DIR}/x86_64-unknown-none/${PROFILE}/agent-kernel"

echo "==> Building cvm-hv with it02-first-boot (${PROFILE}, x86_64-unknown-none)"
IT02_P0_ELF="${P0_ELF}" \
IT02_AGENT_ELF="${AGENT_ELF}" \
IT02_DEK_HEX="${DEK_HEX}" \
cargo rustc --locked \
  --manifest-path "${MANIFEST_PATH}" \
  -p cvm-hv \
  --target x86_64-unknown-none \
  --features it02-first-boot \
  --bin cvm-hv \
  "${CARGO_PROFILE_ARGS[@]}" \
  -- \
  -C relocation-model=static \
  -C link-arg=-T"${REPO_ROOT}/crates/cvm-hv/linker.ld" \
  -C link-arg=-no-pie

KERNEL_ELF="${TARGET_DIR}/x86_64-unknown-none/${PROFILE}/cvm-hv"

ACCEL_ARGS=(-accel tcg)
CPU_ARG=(-cpu max,vendor=GenuineIntel)
if [[ -r /dev/kvm && -w /dev/kvm ]]; then
  ACCEL_ARGS=(-accel kvm)
  CPU_ARG=(-cpu host,topoext=on)
fi

OUT_FILE="${WORK_DIR}/qemu-com1.log"
set +e
timeout 90 qemu-system-x86_64 \
  -machine q35 \
  "${CPU_ARG[@]}" \
  "${ACCEL_ARGS[@]}" \
  -smp "${QEMU_CORES:-2},sockets=1,cores=${QEMU_CORES:-2},threads=1" \
  -m 256M \
  -nographic \
  -no-reboot \
  -device isa-debug-exit,iobase=0xf4,iosize=0x04 \
  -drive "file=${WORK_DIR}/it02-root.img,format=raw,if=none,id=hd0" \
  -device virtio-blk-pci,drive=hd0,disable-legacy=on,disable-modern=off \
  -netdev "user,id=net0,net=192.168.76.0/24,host=192.168.76.2" \
  -device virtio-net-pci,netdev=net0,disable-legacy=on,disable-modern=off \
  -kernel "${KERNEL_ELF}" \
  < /dev/null > "${OUT_FILE}" 2>&1
QEMU_EXIT=$?
set -e

echo "--- QEMU COM1 output (exit=${QEMU_EXIT}) ---"
cat "${OUT_FILE}"
echo "--- end QEMU COM1 output ---"
echo "--- S3 TLS server log ---"
cat "${WORK_DIR}/s3-log.jsonl" 2>/dev/null || echo "(empty)"
echo "--- CK13 Coordinator TLS server log ---"
cat "${WORK_DIR}/coord-log.jsonl" 2>/dev/null || echo "(empty)"

if [[ "${QEMU_EXIT}" -ne "${EXPECTED_EXIT}" ]]; then
  echo "error: expected QEMU exit ${EXPECTED_EXIT}, got ${QEMU_EXIT}" >&2
  exit 1
fi

for needle in \
  "p0-kernel: checkpoint pinned (transport=virtio-net, seq=0)" \
  "IT02_FIRST_BOOT_MARKER" \
  "p0-kernel: agent 1 exited with status 42" \
  "cvm-hv: IT02 first boot ok"; do
  if ! grep -qF "${needle}" "${OUT_FILE}"; then
    echo "error: COM1 missing required text: ${needle}" >&2
    exit 1
  fi
done

python3 - "${WORK_DIR}/s3-log.jsonl" "${WORK_DIR}/coord-log.jsonl" <<'PY'
import json, sys
s3_path, coord_path = sys.argv[1], sys.argv[2]
with open(s3_path, encoding="utf-8") as f:
    s3_events = [json.loads(line) for line in f if line.strip()]
puts = [e for e in s3_events if e.get("method") == "PUT" and e.get("bytes", 0) > 0]
assert len(puts) >= 3, f"expected >= 3 S3 PUTs (pack + index + manifest), got {len(puts)}: {s3_events}"
with open(coord_path, encoding="utf-8") as f:
    coord_events = [json.loads(line) for line in f if line.strip()]
pins = [e for e in coord_events if e.get("op") == "PinRoots" and e.get("writer_epoch") == 1 and e.get("seq") == 0]
assert len(pins) >= 1, f"expected confirmed PinRoots(seq=0, epoch=1), got: {coord_events}"
print(f"Verified over virtio-net-pci: {len(puts)} S3 SigV4 TLS 1.3 PUTs, {len(pins)} CK13 Coordinator TLS 1.3 PinRoots.")
PY

echo "IT06b live virtio-net-pci checkpoint verification passed (${PROFILE}, exit=${QEMU_EXIT})."
