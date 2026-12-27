#!/usr/bin/env bash
set -euo pipefail

# IT09a-benchmarks-plain-vm runner
# Executes the plain-VM §7.2 workload matrix and §7.3 64-agent layout verification
# in --release mode with SKYUOS_BENCH_FULL=1, plus a direct p0-vaes 1-vs-2 worker
# benchmark linking against libp0_vaes.rlib (zero Cargo.toml/Cargo.lock edits).

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "${REPO_ROOT}"

export CARGO_BUILD_JOBS="${CARGO_BUILD_JOBS:-2}"
export SKYUOS_BENCH_FULL=1

WITH_QEMU_LX32=0
for arg in "$@"; do
    case "$arg" in
        --with-qemu-lx32) WITH_QEMU_LX32=1 ;;
        -h|--help)
            echo "Usage: $0 [--with-qemu-lx32]"
            echo "  --with-qemu-lx32  Also re-run scripts/run-qemu-lx32.sh --release (slow under TCG)."
            exit 0
            ;;
        *)
            echo "Unknown argument: $arg" >&2
            exit 2
            ;;
    esac
done

echo "=================================================================="
echo "SkyuOS IT09a Plain-VM Benchmark Suite"
echo "=================================================================="
echo "Date:     $(date -u '+%Y-%m-%dT%H:%M:%SZ')"
echo "Commit:   $(git rev-parse HEAD)"
echo "Kernel:   $(uname -srmo)"
echo "Rustc:    $(rustc --version)"
echo "Cargo:    $(cargo --version)"
if command -v lscpu >/dev/null 2>&1; then
    echo "CPU:      $(lscpu | awk -F: '/Model name/ {gsub(/^ +/,"",$2); print $2; exit}')"
    echo "vCPUs:    $(nproc)"
fi
FLAGS="$(grep -m1 '^flags' /proc/cpuinfo | tr ' ' '\n' | grep -E '^(avx|avx2|avx512f|vaes|aes|pclmulqdq|vpclmulqdq|sse4_2)$' | sort -u | tr '\n' ' ' || true)"
echo "Flags:    ${FLAGS:-none}"
if [[ -e /dev/kvm ]]; then
    echo "KVM:      present (/dev/kvm)"
else
    echo "KVM:      absent (QEMU runs in TCG software emulation)"
fi
if command -v free >/dev/null 2>&1; then
    echo "Memory:   $(free -h | awk '/^Mem:/ {print $2 " total, " $7 " available"}')"
fi
echo "=================================================================="
echo

# ------------------------------------------------------------------
# Row 5a: Direct p0-vaes XtsDualCheck benchmark (1 vs 2 P0 workers)
# Built against target/release/libp0_vaes.rlib in a temp dir so no
# Cargo.toml or Cargo.lock changes are required.
# ------------------------------------------------------------------
echo ">>> Building p0-vaes (release) for Row 5a..."
cargo build --locked --release -p p0-vaes
TARGET_DIR="${CARGO_TARGET_DIR:-${REPO_ROOT}/target}"
P0_VAES_RLIB="${TARGET_DIR}/release/libp0_vaes.rlib"
if [[ ! -f "${P0_VAES_RLIB}" ]]; then
    echo "ERROR: expected ${P0_VAES_RLIB}" >&2
    exit 1
fi

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "${TMP_DIR}"' EXIT

cat > "${TMP_DIR}/p0_vaes_bench.rs" <<'EOF'
use std::time::Instant;
use p0_vaes::{XtsDualCheck, XTS_DATA_UNIT_SIZE, XTS_KEY_LEN};

fn run_worker(blocks: usize, seed: u8) -> (usize, std::time::Duration, u8) {
    let mut key = [0u8; XTS_KEY_LEN];
    key[0] = seed;
    key[32] = seed.wrapping_add(0x55);
    let mut engine = XtsDualCheck::new(&key);
    let mut buf = vec![0xA5u8; XTS_DATA_UNIT_SIZE];
    for (i, b) in buf.iter_mut().enumerate() {
        *b = (i as u8).wrapping_mul(17).wrapping_add(seed);
    }
    let original = buf.clone();

    let t0 = Instant::now();
    for lba in 0..blocks {
        let tweak = lba as u128;
        engine
            .encrypt_data_unit(tweak, &mut buf)
            .expect("encrypt_data_unit");
    }
    let elapsed = t0.elapsed();

    let mut verify = original.clone();
    engine.encrypt_data_unit(0, &mut verify).expect("enc verify");
    assert_ne!(verify, original);
    engine.decrypt_data_unit(0, &mut verify).expect("dec verify");
    assert_eq!(verify, original);

    (blocks * XTS_DATA_UNIT_SIZE, elapsed, buf[0])
}

fn main() {
    let has_vaes = p0_vaes::has_avx512_vaes();
    let backend = p0_vaes::backend();
    // 256 × 4 KiB = 1 MiB per worker keeps constant-time algebraic GF(2^8)
    // ScalarFallback fast (~1-3s); AVX-512 VAES silicon uses larger streams in IT09b.
    let blocks_per_worker = if has_vaes { 16_384 } else { 256 };

    let (bytes_1w, dur_1w, sink1) = run_worker(blocks_per_worker, 0x11);
    let mib_s_1w = (bytes_1w as f64 / (1024.0 * 1024.0)) / dur_1w.as_secs_f64();
    let us_blk_1w = (dur_1w.as_secs_f64() * 1e6) / blocks_per_worker as f64;

    let t2 = Instant::now();
    let (r0, r1) = std::thread::scope(|s| {
        let h0 = s.spawn(|| run_worker(blocks_per_worker, 0x11));
        let h1 = s.spawn(|| run_worker(blocks_per_worker, 0x22));
        (h0.join().unwrap(), h1.join().unwrap())
    });
    let dur_2w = t2.elapsed();
    let bytes_2w = r0.0 + r1.0;
    let mib_s_2w = (bytes_2w as f64 / (1024.0 * 1024.0)) / dur_2w.as_secs_f64();
    let us_blk_2w = (dur_2w.as_secs_f64() * 1e6) / (2 * blocks_per_worker) as f64;
    let scaling = mib_s_2w / mib_s_1w;

    assert_ne!(sink1, 0xFF);
    println!("=== IT09a Row 5a: p0-vaes XtsDualCheck (1 vs 2 P0 workers) ===");
    println!("has_avx512_vaes={has_vaes} backend={backend:?}");
    println!(
        "blocks_per_worker={blocks_per_worker} (4 KiB/blk) \
         1w: {mib_s_1w:.2} MiB/s ({us_blk_1w:.2} us/blk, {:.2} ms) | \
         2w: {mib_s_2w:.2} MiB/s ({us_blk_2w:.2} us/blk, {:.2} ms) | scaling={scaling:.2}x",
        dur_1w.as_secs_f64() * 1e3,
        dur_2w.as_secs_f64() * 1e3,
    );
    if !has_vaes {
        println!("NOTE: Host lacks AVX-512F + VAES -> ScalarFallback active. Hardware AVX-512 VAES throughput (~3-3.5 GB/s/core) and SEV-SNP overhead are measured in IT09b-benchmarks-snp.");
    }
}
EOF

rustc --edition 2021 -O "${TMP_DIR}/p0_vaes_bench.rs" \
    --extern "p0_vaes=${P0_VAES_RLIB}" \
    -o "${TMP_DIR}/p0_vaes_bench"
"${TMP_DIR}/p0_vaes_bench"
echo

# ------------------------------------------------------------------
# §7.3 + Rows 1, 2, 3, 6 (linux-abi)
# ------------------------------------------------------------------
echo ">>> Running linux-abi IT09a benchmarks (§7.3 + Rows 1, 2, 3, 6, release)..."
cargo test --locked --release -p linux-abi --test it09a_workload_benchmarks -- --nocapture --test-threads=1
echo

# ------------------------------------------------------------------
# Rows 4, 5b (plain), 7 (partition0-io)
# ------------------------------------------------------------------
echo ">>> Running partition0-io IT09a benchmarks (Rows 4, 5b plain, 7, release)..."
cargo test --locked --release -p partition0-io --test it09a_benchmarks -- --nocapture --test-threads=1
echo

# ------------------------------------------------------------------
# Row 5c: partition0-io VolumeCrypto with --features dual-check-crypto
# ------------------------------------------------------------------
echo ">>> Running partition0-io Row 5c (VolumeCrypto --features dual-check-crypto, release)..."
cargo test --locked --release -p partition0-io --features dual-check-crypto \
    --test it09a_benchmarks it09a_row5_volume_crypto_1_vs_2_workers -- --nocapture --test-threads=1
echo

# ------------------------------------------------------------------
# Optional live QEMU TCG build timings (LX32)
# ------------------------------------------------------------------
echo "=== IT09a Row 3 (QEMU TCG Plain-VM Reference from LX32, docs/skyuos-m4-notes.md) ==="
echo "  NOTE: Measured under QEMU TCG (no /dev/kvm), -m 1536M, live virtio-net-pci:"
echo "    gcc:   LX32_C_APP_RESULT=5.0, LX32_GCC_PASS, exit=33"
echo "    pip:   Successfully installed skyu-pkg-0.1.0, LX32_PIP_IMPORT_OK, exit=33"
echo "    npm:   added 1 package in 53s, LX32_NPM_REQUIRE_OK, exit=33"
echo "    cargo: Finished dev profile [unoptimized + debuginfo] target(s) in 6m 40s, exit=33"
if [[ "${WITH_QEMU_LX32}" -eq 1 ]]; then
    echo ">>> Re-running live scripts/run-qemu-lx32.sh --release ..."
    ./scripts/run-qemu-lx32.sh --release
fi
echo
echo "IT09a benchmark run completed successfully."
