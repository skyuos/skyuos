#!/usr/bin/env bash
set -euo pipefail

# IT09a reference comparison: Native Linux vs gVisor (runsc --platform=systrap).
#
# NOTE: On a devbox without /dev/kvm, SkyuOS only runs in-process frame-mock
# microbenchmarks or software-emulated QEMU TCG, whereas gVisor systrap runs
# natively on the CPU. Therefore these measurements are a native-CPU reference
# baseline (NOT apples-to-apples against frame-mock or QEMU TCG). True
# head-to-head KVM / SEV-SNP comparisons vs gVisor (systrap and kvm platforms)
# belong in IT09b-benchmarks-snp.

WARMUP="${SKYUOS_GVISOR_WARMUP:-1}"
SAMPLES="${SKYUOS_GVISOR_SAMPLES:-9}"
RUNSC_BIN="${RUNSC_BIN:-runsc}"
PLATFORM="${SKYUOS_GVISOR_PLATFORM:-systrap}"
CMD_TIMEOUT="${SKYUOS_GVISOR_CMD_TIMEOUT:-120}"

render_report() {
  local platform="$1"
  local nat_start_ns="$2"
  local gv_start_ns="$3"
  local nat_out="$4"
  local gv_out="$5"
  local rss_report="$6"
  python3 - "${platform}" "${nat_start_ns}" "${gv_start_ns}" "${nat_out}" "${gv_out}" "${rss_report}" <<'PY'
import math, sys

def parse_ns_list(s):
    return [int(x) for x in s.strip().split()]

def parse_suite(text):
    out = {}
    for line in text.strip().splitlines():
        parts = line.split()
        if not parts or parts[0] != "BENCH":
            continue
        name = parts[1]
        check = parts[2].split("=", 1)[1]
        vals = [int(x) for x in parts[3:]]
        out[name] = (check, vals)
    return out

def med_p95(vals):
    s = sorted(vals)
    n = len(s)
    med = s[n // 2] if n % 2 == 1 else 0.5 * (s[n // 2 - 1] + s[n // 2])
    idx = max(0, min(n - 1, math.ceil(n * 0.95) - 1))
    return med, s[idx]

def med_min(vals):
    s = sorted(vals)
    n = len(s)
    med = s[n // 2] if n % 2 == 1 else 0.5 * (s[n // 2 - 1] + s[n // 2])
    return med, s[0]

platform = sys.argv[1]
nat_start = parse_ns_list(sys.argv[2])
gv_start = parse_ns_list(sys.argv[3])
nat = parse_suite(sys.argv[4])
gv = parse_suite(sys.argv[5])
rss_raw = sys.argv[6]

for key in ("compute", "getpid", "forkexec", "fsync", "tcp"):
    assert key in nat and key in gv, f"missing benchmark {key}"
    if key in ("compute", "fsync", "tcp", "forkexec"):
        assert nat[key][0] == gv[key][0], f"checksum mismatch for {key}: native={nat[key][0]} gvisor={gv[key][0]}"

print(f"### Measured Summary (Native Linux vs gVisor {platform})")
print()
print(f"| Workload | Native Linux (`med` / `p95`) | gVisor `{platform}` (`med` / `p95`) | Ratio (`gVisor / Native`) | Checksum / Note |")
print("| :--- | :--- | :--- | :--- | :--- |")

nm, np = med_p95(nat_start)
gm, gp = med_p95(gv_start)
print(f"| **Cold startup / spawn** (`/probe noop`) | `{nm/1e6:.3f}` / `{np/1e6:.3f} ms` | `{gm/1e6:.3f}` / `{gp/1e6:.3f} ms` | **`{gm/nm:.2f}×`** | fresh `runsc run` vs direct exec |")

# Compute (4.00 MiB)
nm, np = med_p95(nat["compute"][1])
gm, gp = med_p95(gv["compute"][1])
nt = [4.0 / (v / 1e9) for v in nat["compute"][1]]
gt = [4.0 / (v / 1e9) for v in gv["compute"][1]]
ntm, ntmin = med_min(nt)
gtm, gtmin = med_min(gt)
print(f"| **Row 1 equiv: Pure userspace compute** (`4.00 MiB` FNV-1a + JSON) | `{nm/1e6:.3f}` / `{np/1e6:.3f} ms` (`{ntm:.1f}` / `{ntmin:.1f} MiB/s`) | `{gm/1e6:.3f}` / `{gp/1e6:.3f} ms` (`{gtm:.1f}` / `{gtmin:.1f} MiB/s`) | **`{gm/nm:.2f}×`** | check=`{nat['compute'][0]}` match |")

# getpid (100,000 raw syscalls)
nm, np = med_p95(nat["getpid"][1])
gm, gp = med_p95(gv["getpid"][1])
print(f"| **Tight syscall latency** (`100,000 × getpid`) | `{nm/1e5:.1f}` / `{np/1e5:.1f} ns/call` | `{gm/1e5:.1f}` / `{gp/1e5:.1f} ns/call` | **`{gm/nm:.2f}×`** | raw `syscall(SYS_getpid)` |")

# fork/exec (64 sequential)
nm, np = med_p95(nat["forkexec"][1])
gm, gp = med_p95(gv["forkexec"][1])
print(f"| **Row 3 equiv: `fork`/`exec` storm** (`64` sequential) | `{nm/1e6:.3f}` / `{np/1e6:.3f} ms` (`{nm/64/1e3:.1f} µs/spawn`) | `{gm/1e6:.3f}` / `{gp/1e6:.3f} ms` (`{gm/64/1e3:.1f} µs/spawn`) | **`{gm/nm:.2f}×`** | `64/64` exit `0` |")

# fsync (256 x 4 KiB = 1.00 MiB)
nm, np = med_p95(nat["fsync"][1])
gm, gp = med_p95(gv["fsync"][1])
ntm, ntmin = med_min([1.0 / (v / 1e9) for v in nat["fsync"][1]])
gtm, gtmin = med_min([1.0 / (v / 1e9) for v in gv["fsync"][1]])
print(f"| **Row 4 equiv: `4 KiB` write + `fsync`** (`256` blocks, `1.00 MiB`) | `{nm/1e6:.3f}` / `{np/1e6:.3f} ms` (`{ntm:.2f}` / `{ntmin:.2f} MiB/s`) | `{gm/1e6:.3f}` / `{gp/1e6:.3f} ms` (`{gtm:.2f}` / `{gtmin:.2f} MiB/s`) | **`{gm/nm:.2f}×`** | `1,048,576 B` verified |")

# TCP loopback (4.00 MiB)
nm, np = med_p95(nat["tcp"][1])
gm, gp = med_p95(gv["tcp"][1])
ntm, ntmin = med_min([4.0 / (v / 1e9) for v in nat["tcp"][1]])
gtm, gtmin = med_min([4.0 / (v / 1e9) for v in gv["tcp"][1]])
print(f"| **Row 6 equiv: Loopback TCP** (`4.00 MiB`, `127.0.0.1`) | `{nm/1e6:.3f}` / `{np/1e6:.3f} ms` (`{ntm:.1f}` / `{ntmin:.1f} MiB/s`) | `{gm/1e6:.3f}` / `{gp/1e6:.3f} ms` (`{gtm:.1f}` / `{gtmin:.1f} MiB/s`) | **`{gm/nm:.2f}×`** | check=`{nat['tcp'][0]}` match |")

print()
kv = dict(item.split("=", 1) for item in rss_raw.split() if "=" in item and not item.startswith("sentry_pids") and not item.startswith("gofer_pids"))
s_kb = int(kv.get("sentry_kb", 0))
g_kb = int(kv.get("gofer_kb", 0))
t_kb = int(kv.get("total_kb", s_kb + g_kb))
s_mb = s_kb / 1024.0
g_mb = g_kb / 1024.0
t_mb = t_kb / 1024.0
s_pss = int(kv.get("sentry_pss_kb", -1))
g_pss = int(kv.get("gofer_pss_kb", -1))
t_pss = int(kv.get("total_pss_kb", -1))
if s_pss >= 0 and g_pss >= 0 and t_pss >= 0:
    print(
        f"Idle per-sandbox memory: PSS Sentry=`{s_pss / 1024.0:.2f} MiB` (`{s_pss} KiB`), "
        f"Gofer=`{g_pss / 1024.0:.2f} MiB` (`{g_pss} KiB`), Total=`{t_pss / 1024.0:.2f} MiB` "
        f"(`{t_pss} KiB`); raw VmRSS sum Sentry=`{s_mb:.2f} MiB` (`{s_kb} KiB`), "
        f"Gofer=`{g_mb:.2f} MiB` (`{g_kb} KiB`), Total=`{t_mb:.2f} MiB` "
        "(note: summing two VmRSS values double-counts shared pages of the same `runsc` binary) "
        f"({rss_raw})"
    )
else:
    print(
        f"Idle per-sandbox RSS: Sentry=`{s_mb:.2f} MiB` (`{s_kb} KiB`), "
        f"Gofer=`{g_mb:.2f} MiB` (`{g_kb} KiB`), Total=`{t_mb:.2f} MiB` "
        "(PSS unavailable; note: summing two VmRSS values double-counts shared pages of the same `runsc` binary) "
        f"({rss_raw})"
    )
PY
}

measure_startup() {
  local warmups="$1"
  local samples="$2"
  local timeout_s="$3"
  local label="$4"
  shift 4
  python3 - "${warmups}" "${samples}" "${timeout_s}" "${label}" "$@" <<'PY'
import math, os, select, subprocess, sys, time

warmups = int(sys.argv[1])
samples = int(sys.argv[2])
timeout_s = float(sys.argv[3])
label = sys.argv[4]
cmd = sys.argv[5:]

if warmups < 0 or samples < 1 or timeout_s <= 0 or not cmd:
    print("error: invalid arguments to measure_startup", file=sys.stderr, flush=True)
    sys.exit(2)


def run_with_deadline(argv, deadline_s):
    proc = subprocess.Popen(argv)
    pidfd = None
    try:
        pidfd = os.pidfd_open(proc.pid, 0)
        poller = select.poll()
        poller.register(pidfd, select.POLLIN)
        deadline = time.monotonic() + deadline_s
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                proc.kill()
                proc.wait()
                return None
            timeout_ms = max(1, math.ceil(remaining * 1000.0))
            if poller.poll(timeout_ms):
                return proc.wait()
    except BaseException:
        if proc.poll() is None:
            proc.kill()
        proc.wait()
        raise
    finally:
        if pidfd is not None:
            os.close(pidfd)


def run_checked(phase_desc):
    rc = run_with_deadline(cmd, timeout_s)
    if rc is None:
        print(
            f"error: {label} timed out ({phase_desc}, timeout={timeout_s:g}s)",
            file=sys.stderr,
            flush=True,
        )
        sys.exit(124)
    if rc != 0:
        print(
            f"error: {label} failed ({phase_desc}, exit={rc})",
            file=sys.stderr,
            flush=True,
        )
        sys.exit(rc if rc > 0 else 128 - rc)


for i in range(warmups):
    run_checked(f"warmup={i + 1}/{warmups}")

vals = []
for i in range(samples):
    t0 = time.monotonic_ns()
    run_checked(f"sample={i + 1}/{samples}")
    vals.append(time.monotonic_ns() - t0)
print(" ".join(str(v) for v in vals))
PY
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --render-report)
      shift
      if [[ $# -ne 6 ]]; then
        echo "error: --render-report requires 6 arguments: <platform> <nat_start_ns> <gv_start_ns> <nat_out> <gv_out> <rss_report>" >&2
        exit 2
      fi
      render_report "$1" "$2" "$3" "$4" "$5" "$6"
      exit 0
      ;;
    --measure-startup)
      shift
      if [[ $# -lt 6 || "$5" != "--" ]]; then
        echo "error: --measure-startup requires <warmup> <samples> <timeout_s> <label> -- <cmd...>" >&2
        exit 2
      fi
      w="$1"
      s="$2"
      t="$3"
      lbl="$4"
      shift 5
      measure_startup "${w}" "${s}" "${t}" "${lbl}" "$@"
      exit 0
      ;;
    -h|--help)
      echo "Usage: $0"
      echo "Environment overrides:"
      echo "  SKYUOS_GVISOR_WARMUP    Warmup iterations per benchmark (default: 1, >= 0)"
      echo "  SKYUOS_GVISOR_SAMPLES   Measured samples per benchmark (default: 9, >= 1)"
      echo "  SKYUOS_GVISOR_PLATFORM    runsc platform (default: systrap)"
      echo "  SKYUOS_GVISOR_CMD_TIMEOUT Per-command timeout in seconds (default: 120, >= 1)"
      echo "  RUNSC_BIN                 Path to runsc binary (default: runsc)"
      exit 0
      ;;
    *)
      echo "error: unknown argument: $1" >&2
      exit 2
      ;;
  esac
done

if ! [[ "${WARMUP}" =~ ^[0-9]+$ ]]; then
  echo "error: SKYUOS_GVISOR_WARMUP must be a non-negative integer, got '${WARMUP}'" >&2
  exit 2
fi
if ! [[ "${SAMPLES}" =~ ^[1-9][0-9]*$ ]]; then
  echo "error: SKYUOS_GVISOR_SAMPLES must be a positive integer, got '${SAMPLES}'" >&2
  exit 2
fi
if ! [[ "${CMD_TIMEOUT}" =~ ^[1-9][0-9]*$ ]]; then
  echo "error: SKYUOS_GVISOR_CMD_TIMEOUT must be a positive integer, got '${CMD_TIMEOUT}'" >&2
  exit 2
fi
if ! command -v "${RUNSC_BIN}" >/dev/null 2>&1; then
  echo "error: ${RUNSC_BIN} not found in PATH" >&2
  exit 1
fi
if ! command -v gcc >/dev/null 2>&1; then
  echo "error: gcc not found in PATH" >&2
  exit 1
fi
if ! command -v python3 >/dev/null 2>&1; then
  echo "error: python3 not found in PATH" >&2
  exit 1
fi

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
COMMIT="$(git -C "${REPO_ROOT}" rev-parse HEAD 2>/dev/null || echo unknown)"
RUNSC_VER="$("${RUNSC_BIN}" --version 2>&1 | tr '\n' ' ' | sed 's/ *$//')"
RUNSC_FLAGS=(--rootless "--platform=${PLATFORM}" --ignore-cgroups --network=none)
SANDBOX_ID="skyuos-gvisor-ref-$$"

WORK_DIR="$(mktemp -d)"
cleanup() {
  timeout --kill-after=5 15 "${RUNSC_BIN}" --root "${WORK_DIR}/state" "${RUNSC_FLAGS[@]}" kill "${SANDBOX_ID}-rss" KILL >/dev/null 2>&1 || true
  timeout --kill-after=5 15 "${RUNSC_BIN}" --root "${WORK_DIR}/state" "${RUNSC_FLAGS[@]}" delete --force "${SANDBOX_ID}-rss" >/dev/null 2>&1 || true
  timeout --kill-after=5 15 "${RUNSC_BIN}" --root "${WORK_DIR}/state" "${RUNSC_FLAGS[@]}" delete --force "${SANDBOX_ID}" >/dev/null 2>&1 || true
  rm -rf "${WORK_DIR}"
}
trap cleanup EXIT

mkdir -p "${WORK_DIR}/rootfs/ws" "${WORK_DIR}/state" "${WORK_DIR}/fs-native" "${WORK_DIR}/fs-gvisor"

cat > "${WORK_DIR}/probe.c" <<'EOF'
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

extern char **environ;

static uint64_t now_ns(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) {
        perror("clock_gettime");
        exit(2);
    }
    return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}

__attribute__((noinline))
static uint64_t compute_kernel(const uint8_t *data, size_t len) {
    uint64_t hash = 0xcbf29ce484222325ULL;
    uint64_t tokens = 0;
    for (size_t i = 0; i < len; i++) {
        uint8_t b = data[i];
        hash ^= (uint64_t)b;
        hash *= 0x00000100000001b3ULL;
        if (b == '{' || b == '}' || b == '[' || b == ']' || b == ':' || b == ',' || b == '"') {
            tokens++;
        }
    }
    return hash ^ (tokens << 32);
}

static uint64_t run_compute(uint64_t *out_check) {
    const size_t buf_len = 64 * 1024;
    const size_t iters = 64;
    static const char pat[] = "{\"agent\":\"skyuos\",\"step\":42,\"tool\":\"shell\",\"args\":[\"cargo\",\"test\"],\"ok\":true},";
    const size_t pat_len = sizeof(pat) - 1;
    uint8_t *buf = (uint8_t *)malloc(buf_len);
    if (!buf) exit(3);
    for (size_t i = 0; i < buf_len; i++) {
        buf[i] = (uint8_t)pat[i % pat_len];
    }

    uint64_t t0 = now_ns();
    uint64_t acc = 0;
    for (size_t i = 0; i < iters; i++) {
        __asm__ volatile("" : : "r"(buf) : "memory");
        acc = acc * 31ULL + compute_kernel(buf, buf_len);
    }
    uint64_t t1 = now_ns();

    free(buf);
    *out_check = acc;
    return t1 - t0;
}

static uint64_t run_getpid(uint64_t *out_check) {
    const long iters = 100000;
    volatile long sink = 0;
    uint64_t t0 = now_ns();
    for (long i = 0; i < iters; i++) {
        sink += syscall(SYS_getpid);
    }
    uint64_t t1 = now_ns();
    *out_check = (uint64_t)sink;
    return t1 - t0;
}

static uint64_t run_forkexec(const char *self_path, uint64_t *out_check) {
    const int iters = 64;
    char *child_argv[3];
    child_argv[0] = (char *)self_path;
    child_argv[1] = (char *)"noop";
    child_argv[2] = NULL;

    uint64_t t0 = now_ns();
    for (int i = 0; i < iters; i++) {
        pid_t pid = fork();
        if (pid < 0) {
            perror("fork");
            exit(4);
        }
        if (pid == 0) {
            execve(self_path, child_argv, environ);
            _exit(127);
        }
        int status = 0;
        if (waitpid(pid, &status, 0) != pid) {
            perror("waitpid");
            exit(5);
        }
        if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) {
            fprintf(stderr, "child failed status=%d\n", status);
            exit(6);
        }
    }
    uint64_t t1 = now_ns();

    *out_check = (uint64_t)iters;
    return t1 - t0;
}

static uint64_t run_fsync(const char *dir_path, uint64_t *out_check) {
    const int blocks = 256;
    const size_t blk_sz = 4096;
    char path[512];
    if (snprintf(path, sizeof(path), "%s/bench.bin", dir_path) >= (int)sizeof(path)) {
        exit(7);
    }
    uint8_t buf[4096];
    memset(buf, 0x5a, sizeof(buf));
    int fd = open(path, O_CREAT | O_TRUNC | O_RDWR, 0600);
    if (fd < 0) {
        perror("open");
        exit(8);
    }

    uint64_t total = 0;
    uint64_t t0 = now_ns();
    for (int i = 0; i < blocks; i++) {
        buf[0] = (uint8_t)(i & 0xff);
        ssize_t n = write(fd, buf, blk_sz);
        if (n != (ssize_t)blk_sz) {
            perror("write");
            close(fd);
            exit(9);
        }
        if (fsync(fd) != 0) {
            perror("fsync");
            close(fd);
            exit(10);
        }
        total += (uint64_t)n;
    }
    uint64_t t1 = now_ns();

    close(fd);
    unlink(path);
    *out_check = total;
    return t1 - t0;
}

static uint64_t fnv_update(uint64_t h, const uint8_t *buf, size_t n) {
    for (size_t i = 0; i < n; i++) {
        h ^= (uint64_t)buf[i];
        h *= 0x00000100000001b3ULL;
    }
    return h;
}

static uint64_t run_tcp_loopback(uint64_t *out_check) {
    const size_t total_bytes = 4 * 1024 * 1024;
    const size_t chunk = 64 * 1024;

    uint8_t *rbuf = (uint8_t *)malloc(total_bytes);
    if (!rbuf) exit(17);

    int srv = socket(AF_INET, SOCK_STREAM, 0);
    if (srv < 0) { perror("socket"); exit(11); }
    int opt = 1;
    setsockopt(srv, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));
    struct sockaddr_in addr = {0};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = 0;
    if (bind(srv, (struct sockaddr *)&addr, sizeof(addr)) < 0) { perror("bind"); exit(12); }
    socklen_t alen = sizeof(addr);
    if (getsockname(srv, (struct sockaddr *)&addr, &alen) < 0) { perror("getsockname"); exit(13); }
    if (listen(srv, 1) < 0) { perror("listen"); exit(14); }

    pid_t pid = fork();
    if (pid < 0) { perror("fork"); exit(15); }
    if (pid == 0) {
        close(srv);
        int cli = socket(AF_INET, SOCK_STREAM, 0);
        if (cli < 0) _exit(20);
        if (connect(cli, (struct sockaddr *)&addr, sizeof(addr)) < 0) _exit(21);
        uint8_t *sbuf = (uint8_t *)malloc(chunk);
        if (!sbuf) _exit(22);
        for (size_t i = 0; i < chunk; i++) sbuf[i] = (uint8_t)((i * 37 + 13) & 0xff);
        const char ready = 'R';
        if (write(cli, &ready, 1) != 1) _exit(25);
        char go = 0;
        if (read(cli, &go, 1) != 1 || go != 'G') _exit(26);
        size_t sent = 0;
        while (sent < total_bytes) {
            size_t want = total_bytes - sent;
            if (want > chunk) want = chunk;
            size_t off = 0;
            while (off < want) {
                ssize_t n = write(cli, sbuf + off, want - off);
                if (n <= 0) _exit(23);
                off += (size_t)n;
            }
            sent += want;
        }
        close(cli);
        free(sbuf);
        _exit(0);
    }

    int conn = accept(srv, NULL, NULL);
    if (conn < 0) { perror("accept"); exit(16); }

    // Wait for sender initialization ('R') before starting t0, then release sender ('G').
    char ready = 0;
    if (read(conn, &ready, 1) != 1 || ready != 'R') {
        fprintf(stderr, "tcp sender ready mismatch ready=%d\n", (int)ready);
        exit(25);
    }
    const char go = 'G';
    uint64_t t0 = now_ns();
    if (write(conn, &go, 1) != 1) { perror("write go"); exit(26); }

    size_t got = 0;
    for (;;) {
        size_t rem = total_bytes - got;
        size_t want = rem < chunk ? rem : chunk;
        if (want == 0) {
            char extra;
            ssize_t n = read(conn, &extra, 1);
            if (n < 0 && errno == EINTR) continue;
            if (n != 0) {
                fprintf(stderr, "unexpected trailing tcp bytes n=%zd\n", n);
                exit(27);
            }
            break;
        }
        ssize_t n = read(conn, rbuf + got, want);
        if (n < 0) {
            if (errno == EINTR) continue;
            perror("read");
            exit(18);
        }
        if (n == 0) break;
        got += (size_t)n;
    }
    uint64_t t1 = now_ns();

    close(conn);
    close(srv);

    int status = 0;
    if (waitpid(pid, &status, 0) != pid || !WIFEXITED(status) || WEXITSTATUS(status) != 0) {
        fprintf(stderr, "tcp sender failed status=%d\n", status);
        exit(19);
    }
    if (got != total_bytes) {
        fprintf(stderr, "tcp byte mismatch got=%zu want=%zu\n", got, total_bytes);
        exit(24);
    }

    // Verify payload checksum strictly after t1.
    *out_check = fnv_update(0xcbf29ce484222325ULL, rbuf, total_bytes);
    free(rbuf);
    return t1 - t0;
}

static volatile sig_atomic_t g_stop = 0;
static void on_term(int sig) { (void)sig; g_stop = 1; }

static void print_bench(const char *name, int warmup, int samples, uint64_t (*fn)(uint64_t *)) {
    uint64_t check = 0;
    int has_check = 0;
    for (int i = 0; i < warmup; i++) {
        uint64_t c = 0;
        (void)fn(&c);
        if (!has_check) {
            check = c;
            has_check = 1;
        } else if (c != check) {
            fprintf(stderr, "warmup checksum mismatch in %s: %llu != %llu\n",
                    name, (unsigned long long)c, (unsigned long long)check);
            exit(30);
        }
    }
    uint64_t *elapsed = (uint64_t *)malloc((size_t)samples * sizeof(uint64_t));
    if (!elapsed) exit(31);
    for (int i = 0; i < samples; i++) {
        uint64_t c = 0;
        elapsed[i] = fn(&c);
        if (!has_check) {
            check = c;
            has_check = 1;
        } else if (c != check) {
            fprintf(stderr, "checksum mismatch in %s: %llu != %llu\n",
                    name, (unsigned long long)c, (unsigned long long)check);
            exit(30);
        }
    }
    printf("BENCH %s check=%llu", name, (unsigned long long)check);
    for (int i = 0; i < samples; i++) {
        printf(" %llu", (unsigned long long)elapsed[i]);
    }
    printf("\n");
    free(elapsed);
}

static const char *g_self = NULL;
static const char *g_ws = NULL;
static uint64_t wrap_forkexec(uint64_t *out_check) { return run_forkexec(g_self, out_check); }
static uint64_t wrap_fsync(uint64_t *out_check) { return run_fsync(g_ws, out_check); }

int main(int argc, char **argv) {
    if (argc < 2) {
        fprintf(stderr, "usage: %s noop|sleep|suite <warmup> <samples> <ws_dir>\n", argv[0]);
        return 2;
    }
    if (strcmp(argv[1], "noop") == 0) {
        return 0;
    }
    if (strcmp(argv[1], "sleep") == 0) {
        signal(SIGTERM, on_term);
        signal(SIGINT, on_term);
        while (!g_stop) {
            sleep(1);
        }
        return 0;
    }
    if (strcmp(argv[1], "suite") == 0) {
        if (argc < 5) return 2;
        int warmup = atoi(argv[2]);
        int samples = atoi(argv[3]);
        if (warmup < 0 || samples < 1) return 2;
        g_self = argv[0];
        g_ws = argv[4];
        print_bench("compute", warmup, samples, run_compute);
        print_bench("getpid", warmup, samples, run_getpid);
        print_bench("forkexec", warmup, samples, wrap_forkexec);
        print_bench("fsync", warmup, samples, wrap_fsync);
        print_bench("tcp", warmup, samples, run_tcp_loopback);
        fflush(stdout);
        return 0;
    }
    fprintf(stderr, "unknown mode: %s\n", argv[1]);
    return 2;
}
EOF

gcc -O2 -static "${WORK_DIR}/probe.c" -o "${WORK_DIR}/rootfs/probe"

write_config() {
  local out="$1"
  local args_json="$2"
  local ws_src="$3"
  cat > "${out}" <<EOF
{
  "ociVersion": "1.0.2",
  "process": {
    "terminal": false,
    "user": { "uid": 0, "gid": 0 },
    "args": ${args_json},
    "env": ["PATH=/usr/bin:/bin"],
    "cwd": "/"
  },
  "root": { "path": "rootfs", "readonly": false },
  "mounts": [
    { "destination": "/proc", "type": "proc", "source": "proc" },
    { "destination": "/dev", "type": "tmpfs", "source": "tmpfs" },
    { "destination": "/tmp", "type": "tmpfs", "source": "tmpfs" },
    { "destination": "/ws", "type": "bind", "source": "${ws_src}", "options": ["rbind", "rw"] }
  ],
  "linux": {
    "namespaces": [
      { "type": "pid" },
      { "type": "ipc" },
      { "type": "uts" },
      { "type": "mount" }
    ]
  }
}
EOF
}

echo "=================================================================="
echo "SkyuOS IT09a Reference Baseline: Native Linux vs gVisor (runsc)"
echo "=================================================================="
echo "Date:     $(date -u '+%Y-%m-%dT%H:%M:%SZ')"
echo "Commit:   ${COMMIT}"
echo "Kernel:   $(uname -srmo)"
if command -v lscpu >/dev/null 2>&1; then
  echo "CPU:      $(lscpu | awk -F: '/Model name/ {gsub(/^ +/,"",$2); print $2; exit}')"
  echo "vCPUs:    $(nproc)"
fi
echo "Memory:   $(free -h | awk '/^Mem:/ {print $2 " total, " $7 " available"}')"
if [[ -e /dev/kvm ]]; then
  echo "KVM:      present (/dev/kvm)"
else
  echo "KVM:      absent (native-CPU reference baseline ONLY; not apples-to-apples vs frame-mock/TCG)"
fi
echo "runsc:    ${RUNSC_VER}"
echo "Flags:    ${RUNSC_FLAGS[*]}"
echo "Samples:  ${WARMUP} warmup + ${SAMPLES} measured (latency: median/p95, throughput: median/min)"
echo "=================================================================="
echo

# 1. Measure cold startup / spawn latency (exit-driven wait for both native and gVisor).
echo "[1/3] cold startup (platform=${PLATFORM}, warmup=${WARMUP}, samples=${SAMPLES}, timeout=${CMD_TIMEOUT}s)" >&2
NATIVE_STARTUP_NS="$(measure_startup "${WARMUP}" "${SAMPLES}" "${CMD_TIMEOUT}" "native cold startup" "${WORK_DIR}/rootfs/probe" noop)"

write_config "${WORK_DIR}/config.json" '["/probe", "noop"]' "${WORK_DIR}/fs-gvisor"
GVISOR_STARTUP_NS="$(measure_startup "${WARMUP}" "${SAMPLES}" "${CMD_TIMEOUT}" "runsc cold startup (platform=${PLATFORM})" "${RUNSC_BIN}" --root "${WORK_DIR}/state" "${RUNSC_FLAGS[@]}" run --bundle "${WORK_DIR}" "${SANDBOX_ID}")"

# 2. Run in-process steady-state suites (identical static binary).
echo "[2/3] steady-state suite (platform=${PLATFORM}, timeout=${CMD_TIMEOUT}s)" >&2
NATIVE_OUT="$("${WORK_DIR}/rootfs/probe" suite "${WARMUP}" "${SAMPLES}" "${WORK_DIR}/fs-native")"
write_config "${WORK_DIR}/config.json" "[\"/probe\", \"suite\", \"${WARMUP}\", \"${SAMPLES}\", \"/ws\"]" "${WORK_DIR}/fs-gvisor"
set +e
GVISOR_OUT="$(timeout --kill-after=10 "${CMD_TIMEOUT}" "${RUNSC_BIN}" --root "${WORK_DIR}/state" "${RUNSC_FLAGS[@]}" run --bundle "${WORK_DIR}" "${SANDBOX_ID}")"
GV_SUITE_RC=$?
set -e
if [[ "${GV_SUITE_RC}" -eq 124 || "${GV_SUITE_RC}" -eq 137 ]]; then
  echo "error: runsc steady-state suite timed out (platform=${PLATFORM}, timeout=${CMD_TIMEOUT}s)" >&2
  exit 124
elif [[ "${GV_SUITE_RC}" -ne 0 ]]; then
  echo "error: runsc steady-state suite failed (platform=${PLATFORM}, exit=${GV_SUITE_RC})" >&2
  exit "${GV_SUITE_RC}"
fi

# 3. Measure idle per-sandbox RSS/PSS (Sentry + Gofer).
echo "[3/3] idle memory (platform=${PLATFORM}, timeout=${CMD_TIMEOUT}s)" >&2
RSS_ID="${SANDBOX_ID}-rss"
write_config "${WORK_DIR}/config.json" '["/probe", "sleep"]' "${WORK_DIR}/fs-gvisor"
set +e
timeout --kill-after=10 "${CMD_TIMEOUT}" "${RUNSC_BIN}" --root "${WORK_DIR}/state" "${RUNSC_FLAGS[@]}" run --detach --bundle "${WORK_DIR}" "${RSS_ID}" >/dev/null
GV_RSS_RC=$?
set -e
if [[ "${GV_RSS_RC}" -eq 124 || "${GV_RSS_RC}" -eq 137 ]]; then
  echo "error: runsc detached idle sandbox timed out (platform=${PLATFORM}, timeout=${CMD_TIMEOUT}s)" >&2
  exit 124
elif [[ "${GV_RSS_RC}" -ne 0 ]]; then
  echo "error: runsc detached idle sandbox failed (platform=${PLATFORM}, exit=${GV_RSS_RC})" >&2
  exit "${GV_RSS_RC}"
fi
sleep 1
RSS_REPORT="$(python3 - "${WORK_DIR}/state" "${RSS_ID}" <<'PY'
import os, sys
root_arg = f"--root={sys.argv[1]}"
cid = sys.argv[2]
sentry_kb = 0
gofer_kb = 0
sentry_pss_kb = 0
gofer_pss_kb = 0
pss_ok = True
sentry_pids = []
gofer_pids = []
matching_cmds = []
for entry in os.listdir("/proc"):
    if not entry.isdigit():
        continue
    pid = int(entry)
    try:
        with open(f"/proc/{pid}/cmdline", "rb") as f:
            raw_parts = [p.decode("utf-8", "replace") for p in f.read().split(b"\x00") if p]
    except OSError:
        continue
    if not raw_parts:
        continue
    cmd = " ".join(raw_parts)
    if root_arg not in cmd and cid not in cmd:
        continue
    matching_cmds.append(f"{pid}: {cmd}")
    basename = os.path.basename(raw_parts[0])
    is_sentry = "runsc-sandbox" in cmd or basename in ("runsc-sandbox", "sentry")
    is_gofer = "runsc-gofer" in cmd or basename in ("runsc-gofer", "gofer")
    if not is_sentry and not is_gofer:
        continue
    rss_kb = 0
    try:
        with open(f"/proc/{pid}/status", "r", encoding="utf-8") as f:
            for line in f:
                if line.startswith("VmRSS:"):
                    rss_kb = int(line.split()[1])
                    break
    except OSError:
        continue
    pid_pss = None
    try:
        with open(f"/proc/{pid}/smaps_rollup", "r", encoding="utf-8") as f:
            for line in f:
                if line.startswith("Pss:"):
                    pid_pss = int(line.split()[1])
                    break
    except OSError:
        pid_pss = None
    if pid_pss is None:
        pss_ok = False
    if is_sentry:
        sentry_kb += rss_kb
        if pid_pss is not None:
            sentry_pss_kb += pid_pss
        sentry_pids.append(pid)
    elif is_gofer:
        gofer_kb += rss_kb
        if pid_pss is not None:
            gofer_pss_kb += pid_pss
        gofer_pids.append(pid)
assert sentry_pids and gofer_pids, (
    f"missing runsc processes: sentry={sentry_pids} gofer={gofer_pids}; "
    f"matching_cmds={matching_cmds}"
)
if pss_ok:
    print(
        f"sentry_kb={sentry_kb} gofer_kb={gofer_kb} total_kb={sentry_kb + gofer_kb} "
        f"sentry_pss_kb={sentry_pss_kb} gofer_pss_kb={gofer_pss_kb} total_pss_kb={sentry_pss_kb + gofer_pss_kb} "
        f"sentry_pids={sentry_pids} gofer_pids={gofer_pids}"
    )
else:
    print(
        f"sentry_kb={sentry_kb} gofer_kb={gofer_kb} total_kb={sentry_kb + gofer_kb} "
        f"sentry_pids={sentry_pids} gofer_pids={gofer_pids}"
    )
PY
)"
timeout --kill-after=5 15 "${RUNSC_BIN}" --root "${WORK_DIR}/state" "${RUNSC_FLAGS[@]}" kill "${RSS_ID}" TERM >/dev/null 2>&1 || true
sleep 0.2
timeout --kill-after=5 15 "${RUNSC_BIN}" --root "${WORK_DIR}/state" "${RUNSC_FLAGS[@]}" kill "${RSS_ID}" KILL >/dev/null 2>&1 || true
timeout --kill-after=5 15 "${RUNSC_BIN}" --root "${WORK_DIR}/state" "${RUNSC_FLAGS[@]}" delete --force "${RSS_ID}" >/dev/null 2>&1 || true

# 4. Verify checksums and print formatted summary table.
render_report "${PLATFORM}" "${NATIVE_STARTUP_NS}" "${GVISOR_STARTUP_NS}" "${NATIVE_OUT}" "${GVISOR_OUT}" "${RSS_REPORT}"
echo "done (platform=${PLATFORM})" >&2
