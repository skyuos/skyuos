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
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Barrier};
use std::time::Instant;
use p0_vaes::{XtsDualCheck, XTS_DATA_UNIT_SIZE, XTS_KEY_LEN};

fn median_p95(samples: &mut [f64]) -> (f64, f64) {
    assert!(!samples.is_empty());
    samples.sort_by(|a, b| a.total_cmp(b));
    let n = samples.len();
    let median = if n % 2 == 1 {
        samples[n / 2]
    } else {
        0.5 * (samples[n / 2 - 1] + samples[n / 2])
    };
    let idx = ((n as f64) * 0.95).ceil() as usize;
    let p95 = samples[idx.saturating_sub(1).min(n - 1)];
    (median, p95)
}

fn run_symmetric(num_workers: usize, blocks_per_worker: usize) -> (usize, f64, usize) {
    let buf_len = blocks_per_worker * XTS_DATA_UNIT_SIZE;
    let start = Arc::new(Barrier::new(num_workers + 1));
    let end = Arc::new(Barrier::new(num_workers + 1));
    let active = Arc::new(AtomicUsize::new(0));
    let max_active = Arc::new(AtomicUsize::new(0));

    let (elapsed_ms, total_bytes) = std::thread::scope(|s| {
        let mut handles = Vec::with_capacity(num_workers);
        for w in 0..num_workers {
            let start = Arc::clone(&start);
            let end = Arc::clone(&end);
            let active = Arc::clone(&active);
            let max_active = Arc::clone(&max_active);
            handles.push(s.spawn(move || {
                let seed = 0x11u8.wrapping_add((w as u8) * 0x11);
                let mut key = [0u8; XTS_KEY_LEN];
                key[0] = seed;
                key[32] = seed.wrapping_add(0x55);
                let mut engine = XtsDualCheck::new(&key);
                let mut timed_buf = vec![0xA5u8; buf_len];
                for (i, b) in timed_buf.iter_mut().enumerate() {
                    *b = (i as u8).wrapping_mul(17).wrapping_add(seed);
                }
                let original = timed_buf.clone();

                start.wait();
                let cur = active.fetch_add(1, Ordering::AcqRel) + 1;
                max_active.fetch_max(cur, Ordering::AcqRel);

                for lba in 0..blocks_per_worker {
                    let off = lba * XTS_DATA_UNIT_SIZE;
                    engine
                        .encrypt_data_unit(
                            lba as u128,
                            &mut timed_buf[off..off + XTS_DATA_UNIT_SIZE],
                        )
                        .expect("encrypt_data_unit");
                }

                active.fetch_sub(1, Ordering::AcqRel);
                end.wait();

                // Verify the entire timed buffer outside the timer so any skipped block fails.
                assert_ne!(timed_buf, original);
                for lba in 0..blocks_per_worker {
                    let off = lba * XTS_DATA_UNIT_SIZE;
                    engine
                        .decrypt_data_unit(
                            lba as u128,
                            &mut timed_buf[off..off + XTS_DATA_UNIT_SIZE],
                        )
                        .expect("decrypt_data_unit");
                }
                assert_eq!(timed_buf, original, "full timed buffer decrypt mismatch");
                buf_len
            }));
        }

        start.wait();
        let t0 = Instant::now();
        end.wait();
        let elapsed_ms = t0.elapsed().as_secs_f64() * 1e3;

        let mut bytes = 0usize;
        for h in handles {
            bytes += h.join().unwrap();
        }
        (elapsed_ms, bytes)
    });

    (total_bytes, elapsed_ms, max_active.load(Ordering::Acquire))
}

fn main() {
    let has_vaes = p0_vaes::has_avx512_vaes();
    let backend = p0_vaes::backend();
    // 64 × 4 KiB = 256 KiB per worker × (1 warmup + 9 repeats) stays fast under
    // constant-time algebraic GF(2^8) ScalarFallback; AVX-512 VAES runs 16,384.
    let blocks_per_worker = if has_vaes { 16_384 } else { 64 };
    let warmups = 1usize;
    let repeats = 9usize;

    for _ in 0..warmups {
        let _ = run_symmetric(1, blocks_per_worker);
        let _ = run_symmetric(2, blocks_per_worker);
    }

    let mut mib_1w = Vec::with_capacity(repeats);
    let mut ms_1w = Vec::with_capacity(repeats);
    let mut mib_2w = Vec::with_capacity(repeats);
    let mut ms_2w = Vec::with_capacity(repeats);
    let mut peak_active_2w = 0usize;

    for _ in 0..repeats {
        let (b1, t1, max1) = run_symmetric(1, blocks_per_worker);
        assert_eq!(max1, 1);
        mib_1w.push((b1 as f64 / (1024.0 * 1024.0)) / (t1 / 1e3));
        ms_1w.push(t1);

        let (b2, t2, max2) = run_symmetric(2, blocks_per_worker);
        assert_eq!(b2, 2 * b1);
        peak_active_2w = peak_active_2w.max(max2);
        mib_2w.push((b2 as f64 / (1024.0 * 1024.0)) / (t2 / 1e3));
        ms_2w.push(t2);
    }
    assert_eq!(peak_active_2w, 2, "2-worker run must be concurrent");

    let (med_mib_1w, p95_mib_1w) = median_p95(&mut mib_1w);
    let (med_ms_1w, p95_ms_1w) = median_p95(&mut ms_1w);
    let (med_mib_2w, p95_mib_2w) = median_p95(&mut mib_2w);
    let (med_ms_2w, p95_ms_2w) = median_p95(&mut ms_2w);
    let us_blk_1w = (med_ms_1w * 1e3) / blocks_per_worker as f64;
    let us_blk_2w = (med_ms_2w * 1e3) / (2 * blocks_per_worker) as f64;
    let scaling = med_mib_2w / med_mib_1w;

    println!("=== IT09a Row 5a: p0-vaes XtsDualCheck cipher-only (1 vs 2 workers, symmetric Barrier) ===");
    println!("has_avx512_vaes={has_vaes} backend={backend:?} samples={repeats} (warmup={warmups})");
    println!(
        "blocks_per_worker={blocks_per_worker} (4 KiB/blk) \
         1w: med={med_mib_1w:.2} p95={p95_mib_1w:.2} MiB/s ({us_blk_1w:.2} us/blk, med={med_ms_1w:.2} p95={p95_ms_1w:.2} ms) | \
         2w: med={med_mib_2w:.2} p95={p95_mib_2w:.2} MiB/s ({us_blk_2w:.2} us/blk, med={med_ms_2w:.2} p95={p95_ms_2w:.2} ms) | \
         scaling={scaling:.2}x peak_active_2w={peak_active_2w}"
    );
    println!("NOTE: Row 5 times ONLY the cipher (not NVMe I/O); shipped BlockHarvester uses VolumeCrypto rather than p0-vaes.");
    if !has_vaes {
        println!("NOTE: Host lacks AVX-512F + VAES -> ScalarFallback active. Hardware AVX-512 VAES throughput and SEV-SNP overhead are measured in IT09b-benchmarks-snp.");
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
