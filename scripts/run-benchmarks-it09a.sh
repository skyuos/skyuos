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
echo "SkyuOS IT09a Host Component Microbenchmark Suite (A8)"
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
use std::sync::{Arc, Barrier, Condvar, Mutex};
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

fn median_min(samples: &mut [f64]) -> (f64, f64) {
    assert!(!samples.is_empty());
    samples.sort_by(|a, b| a.total_cmp(b));
    let n = samples.len();
    let median = if n % 2 == 1 {
        samples[n / 2]
    } else {
        0.5 * (samples[n / 2 - 1] + samples[n / 2])
    };
    (median, samples[0])
}

fn compute_overlap_ns(a: (u64, u64), b: (u64, u64)) -> u64 {
    a.1.min(b.1).saturating_sub(a.0.max(b.0))
}

struct RunResult {
    total_bytes: usize,
    elapsed_ms: f64,
    ready_count: usize,
    overlap_ns: u64,
}

fn run_symmetric(num_workers: usize, blocks_per_worker: usize) -> RunResult {
    let buf_len = blocks_per_worker * XTS_DATA_UNIT_SIZE;
    let ready = Arc::new(Barrier::new(num_workers + 1));
    let done = Arc::new(Barrier::new(num_workers + 1));
    let go = Arc::new((Mutex::new(None::<Instant>), Condvar::new()));

    let (total_bytes, intervals) = std::thread::scope(|s| {
        let mut handles = Vec::with_capacity(num_workers);
        for w in 0..num_workers {
            let ready = Arc::clone(&ready);
            let done = Arc::clone(&done);
            let go = Arc::clone(&go);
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

                // Signal ready, then block until coordinator records t0 and releases go.
                ready.wait();
                let (lock, cv) = &*go;
                let t0 = {
                    let mut guard_go = lock.lock().unwrap();
                    while guard_go.is_none() {
                        guard_go = cv.wait(guard_go).unwrap();
                    }
                    guard_go.unwrap()
                };

                let start_ns = t0.elapsed().as_nanos() as u64;
                for lba in 0..blocks_per_worker {
                    let off = lba * XTS_DATA_UNIT_SIZE;
                    engine
                        .encrypt_data_unit(
                            lba as u128,
                            &mut timed_buf[off..off + XTS_DATA_UNIT_SIZE],
                        )
                        .expect("encrypt_data_unit");
                }
                let end_ns = t0.elapsed().as_nanos() as u64;

                done.wait();

                // Verify the entire timed buffer after all encryption finishes.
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
                (buf_len, (start_ns, end_ns))
            }));
        }

        ready.wait();
        let t0 = Instant::now();
        {
            let (lock, cv) = &*go;
            *lock.lock().unwrap() = Some(t0);
            cv.notify_all();
        }
        done.wait();

        let mut bytes = 0usize;
        let mut intervals = Vec::with_capacity(num_workers);
        for h in handles {
            let (b, iv) = h.join().unwrap();
            bytes += b;
            intervals.push(iv);
        }
        (bytes, intervals)
    });

    let max_worker_end_ns = intervals.iter().map(|&(_, end)| end).max().unwrap_or(0);
    let elapsed_ms = max_worker_end_ns as f64 / 1e6;
    let overlap_ns = if intervals.len() == 2 {
        compute_overlap_ns(intervals[0], intervals[1])
    } else {
        0
    };
    RunResult {
        total_bytes,
        elapsed_ms,
        ready_count: intervals.len(),
        overlap_ns,
    }
}

fn main() {
    assert_eq!(compute_overlap_ns((0, 100), (100, 200)), 0);
    assert_eq!(compute_overlap_ns((0, 100), (50, 150)), 50);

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
    let mut mib_2w_all = Vec::with_capacity(repeats);
    let mut ms_2w_all = Vec::with_capacity(repeats);
    let mut mib_2w_ovl = Vec::with_capacity(repeats);
    let mut ms_2w_ovl = Vec::with_capacity(repeats);
    let mut overlapping_samples = 0usize;

    for _ in 0..repeats {
        let r1 = run_symmetric(1, blocks_per_worker);
        assert_eq!(r1.ready_count, 1);
        mib_1w.push((r1.total_bytes as f64 / (1024.0 * 1024.0)) / (r1.elapsed_ms / 1e3));
        ms_1w.push(r1.elapsed_ms);

        let r2 = run_symmetric(2, blocks_per_worker);
        assert_eq!(r2.ready_count, 2);
        assert_eq!(r2.total_bytes, 2 * r1.total_bytes);
        let m2 = (r2.total_bytes as f64 / (1024.0 * 1024.0)) / (r2.elapsed_ms / 1e3);
        mib_2w_all.push(m2);
        ms_2w_all.push(r2.elapsed_ms);
        if r2.overlap_ns > 0 {
            overlapping_samples += 1;
            mib_2w_ovl.push(m2);
            ms_2w_ovl.push(r2.elapsed_ms);
        }
    }

    let (med_mib_1w, min_mib_1w) = median_min(&mut mib_1w);
    let (med_ms_1w, p95_ms_1w) = median_p95(&mut ms_1w);
    let us_blk_1w = (med_ms_1w * 1e3) / blocks_per_worker as f64;

    let (use_mib_2w, use_ms_2w, scaling_label) = if overlapping_samples * 2 >= repeats {
        let (m_mib, min_mib) = median_min(&mut mib_2w_ovl);
        let (m_ms, p_ms) = median_p95(&mut ms_2w_ovl);
        ((m_mib, min_mib), (m_ms, p_ms), format!("{:.2}x", m_mib / med_mib_1w))
    } else {
        let (m_mib, min_mib) = median_min(&mut mib_2w_all);
        let (m_ms, p_ms) = median_p95(&mut ms_2w_all);
        ((m_mib, min_mib), (m_ms, p_ms), "N/A (insufficient overlapping pairs)".to_string())
    };
    let us_blk_2w = (use_ms_2w.0 * 1e3) / (2 * blocks_per_worker) as f64;

    println!("=== IT09a Row 5a: p0-vaes XtsDualCheck cipher-only (1 vs 2 workers, ready->t0->go) ===");
    println!("has_avx512_vaes={has_vaes} backend={backend:?} samples={repeats} (warmup={warmups}) overlapping_2w={overlapping_samples}/{repeats}");
    println!(
        "blocks_per_worker={blocks_per_worker} (4 KiB/blk) \
         1w: med={med_mib_1w:.2} min={min_mib_1w:.2} MiB/s ({us_blk_1w:.2} us/blk, med={med_ms_1w:.2} p95={p95_ms_1w:.2} ms) | \
         2w: med={:.2} min={:.2} MiB/s ({us_blk_2w:.2} us/blk, med={:.2} p95={:.2} ms) | \
         scaling={scaling_label}",
        use_mib_2w.0, use_mib_2w.1, use_ms_2w.0, use_ms_2w.1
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
