# IT09a Host Component Microbenchmark Report

Host component microbenchmarks for `IT09a-benchmarks-plain-vm` (PR `#166`, branch `gemini/IT09a-benchmarks-plain-vm`, M7 gate; **owner approval A8, 2026-12-27**) covering the 64-agent packing layout (`docs/skyuos-design.md` §7.3) and all seven workload profiles of the §7.2 runtime overhead matrix, plus the recorded single-agent `LX32` QEMU TCG build reference (`docs/skyuos-m4-notes.md`).

All **measured** timings below were collected directly by `./scripts/run-benchmarks-it09a.sh` (`--release`, `SKYUOS_BENCH_FULL=1`, `CARGO_BUILD_JOBS=2`, `1` warmup + `9` measured samples reporting **median and p95**) on the devbox described below. Analytical cloud-RTT projections (Row 4) are explicitly separated and labeled as models, not measurements.

## 1. Environment & Honest Scope Limits

| Property | Observed Value |
| :--- | :--- |
| Date (UTC) | `2026-12-27T19:23:54Z` |
| Branch / PR | `gemini/IT09a-benchmarks-plain-vm` / PR `#166` (revision addressing Astra & Fable review of `29dec90`) |
| Kernel | `Linux 6.18.65 x86_64 GNU/Linux` |
| Toolchain | `rustc 1.100.1 (20ddd0171 2026-11-25)` / `cargo 1.100.1 (3acc79c0c 2026-11-05)` |
| CPU | `Intel(R) Xeon(R) CPU @ 2.30GHz` (`4` vCPUs) |
| Crypto / SIMD Flags | `aes avx avx2 pclmulqdq sse4_2` (NO `avx512f`, NO `vaes`) |
| `p0_vaes::has_avx512_vaes()` | `false` (`p0_vaes::backend() == ScalarFallback`) |
| KVM | Absent (`/dev/kvm` missing — QEMU runs in TCG software emulation) |
| Memory | `15Gi total, 14Gi available` |

**Deferred to `IT09b-benchmarks-snp` (per owner approval A8, 2026-12-27):**
- Full **16-core / 64 GiB KVM plain-VM** multi-agent runs alongside real **AMD EPYC SEV-SNP** silicon.
- Hardware SEV-SNP / TDX memory-controller encryption overhead on LLC misses.
- Physical Ring-0 `SYSCALL` / `INVPCID` transition latency.
- Hardware AVX-512F + `VAES` throughput (`p0-vaes` falls back to constant-time algebraic `GF(2^8)` `ScalarFallback` on this Xeon).
- Hardware NIC TSO offload vs software segmentation throughput.
- Live cloud S3 endpoint latency, real NVMe/EBS `fsync` latency, and live Raft coordinator RPC latency (Row 7 uses an **in-process mock S3 TLS 1.3 HTTP/1.1 server**, a **RAM disk with no-op flush**, and **`MockCoordinator`**).

## 2. §7.3 64-Agent Reference Layout Verification

Verified by `it09a_layout_64_agent_section_7_3` calling `cvm_hv::StaticPartitionMap::reference_64_agent_layout(0).validate()`:

| Resource Component | Verified Allocation | Share of Total (`65,488 MiB`) | Notes |
| :--- | :--- | :--- | :--- |
| Physical cores | `16` total (`2` P0 + `14` agent) | — | P0 cores `[0..2]`; agent cores `[2..16]` (`[5,5,5,5,5,5,5,5,4,4,4,4,4,4]`, 32 agents per P0 worker via `(pid - 1) % 2`) |
| `hv_reserved` | `8 MiB` | — | `cvm-hv` code, data, per-core stacks, supervisor entry areas |
| `swiotlb` | `64 MiB` | — | Shared-RMP L0 bounce arena |
| `pt_pool` | `520 MiB` | — | `8 MiB × 64` agent quotas + `8 MiB` P0 tables |
| **HV + SWIOTLB + PT subtotal** | **`592 MiB`** | **`0.90%`** | Exact match to design §7.3 |
| **`Partition 0` RAM** | **`512 MiB`** | **`0.78%`** | Exact match to design §7.3 |
| **Fixed per-agent kernel + DMA** | **`32 MiB × 64 = 2.00 GiB`** | **`3.13%`** | `16 MiB` `[KERNEL_TYPED_MEM]` + `16 MiB` `[STATIC_DMA_ARENA]` |
| **Usable agent payload** | **`974 MiB × 64 = 60.88 GiB`** | **`95.19%`** | Backing ELF processes + `SnapFS` direct block cache |
| **Per-agent PT quota** | **`2,048` frames (`8 MiB`)** | — | Hard cap enforced by `cvm-hv` |
| 2 MiB-alignment slack | `48 MiB` under `64 GiB` | — | `65,488 MiB <= 65,536 MiB` |

## 3. §7.2 Target Comparison Summary

| §7.2 Workload Row | Design §7.2 Target (Batched + DFA) | What `IT09a` Measures (Host Microbenchmark) | Measured Result (`median`, `1w+9r`) | What `IT09b` Covers |
| :--- | :--- | :--- | :--- | :--- |
| **1. Pure Userspace Compute** | `~3%–10%` | `frame-mock` `copy_to_user`/`copy_from_user` boundary vs native Rust | `1.04×` (`6.954 ms` vs `6.662 ms`) | SEV-SNP/TDX LLC-miss encryption |
| **2. LLM / Tool-Use Loop** | `~2%–6%` | `L3Forwarder` round-trip (`out + in`) over HTTP CRLF + `SnapFs` edit/`fsync` | `0.58 µs/turn` (`0.0058%` of `10 ms` WAN RTT) | Real WAN RTT + full VM transition |
| **3. Build & Package Storms** | `~9%–18%` (~`5–10×` fewer PV-MMU transitions) | Dense sequential like-for-like hypercall count (`MmuBatch` + 16p fault-around) + `LX32` TCG ref | **`42.67×`** fewer hypercalls (`144` vs `6,144`) | Real `INVPCID`/VM-exit latency + KVM builds |
| **4. Cloud Block I/O** | `~3%–8%` | 64 agents across **2 independent `BlockHarvester` workers × 32** (`(pid - 1) % 2`) | **`32.00×`** coalescing/worker & aggregate (`512 → 16` flushes) | Real EBS/PD flush RTT & full I/O stack |
| **5. Local NVMe Bulk Writes** | `~10%–18%` (2 P0 `VAES` workers, ~`3–3.5 GB/s/core`) | Cipher-only symmetric `Barrier` 1w vs 2w (`p0-vaes` `ScalarFallback` & `VolumeCrypto`) | `VolumeCrypto` plain `762.92 MiB/s` (`1.86×`), dual-check `473.73 MiB/s` (`2.02×`); `p0-vaes` `ScalarFallback` `0.60 MiB/s` (`1.95×`) | Physical NVMe I/O + AVX-512 `VAES` silicon |
| **6. Intra-VPC 10 Gbps TCP** | `~8%–15%` (TSO ON; TSO OFF separate) | `4.00 MiB` TCP bulk loopback, post-handshake counters, split `fwd`/`submit_tx`/`mock_nic` | `TSO_OFF/TSO_ON`: **`1.59×`** `p0_submit_tx`, **`22.83×`** upstream frames (`129` vs `2,945`) | Hardware NIC TSO vs SW segmentation |
| **7. Sub-Minute Checkpoint** | `~1–3 ms` guest pause | RAM-disk `SnapFS` TXG + **default 5 MiB S3** in-process mock TLS 1.3 + `MockCoordinator` | Pause `0.054 ms` full / `0.059 ms` inc; mock S3 `9.495` / `5.399 ms`; mock pin-tick `0.005` / `0.005` / `0.066 ms` (64-agent) | Real disk flush + live S3 + Raft coordinator |

## 4. Detailed Measurements (`--release`, `SKYUOS_BENCH_FULL=1`, `1` warmup + `9` samples)

### Row 1 — Pure Userspace Compute (`it09a_row1_pure_userspace_compute`)

Tight FNV-1a numeric mixing + JSON/AST delimiter scan over `64 × 64 KiB` (`4.00 MiB`):

| Path | Median | p95 | Throughput (median) | Ratio vs Native |
| :--- | :--- | :--- | :--- | :--- |
| Native host Rust | `6.662 ms` | `8.574 ms` | `600.4 MiB/s` | `1.00×` |
| Via `frame-mock` `copy_to_user` + `copy_from_user` | `6.954 ms` | `7.426 ms` | `575.2 MiB/s` | `1.04×` |

> **Caveat:** Reflects in-process `frame-mock` copy-boundary overhead, not hardware SEV-SNP / TDX memory-encryption latency on LLC misses.

### Row 2 — LLM / Tool-Use Agent Loop (`it09a_row2_llm_tool_use_agent_loop`)

`20` end-to-end tool turns combining `net_core` `SocketStack` ↔ `partition0_io::VirtioNetBackend` + `L3Forwarder` (`EgressPolicy::public_internet_only()`) HTTP `POST` / `200 OK` round-trips (**real CRLF headers verified**) and `SnapFs` file edits + `fsync` + read-back verification (handshake counters zeroed prior to timing):

| Metric | Median | p95 |
| :--- | :--- | :--- |
| Total loop (`20` turns; `25.30 µs/turn` avg) | `0.506 ms` | `0.888 ms` |
| `SnapFs` edit + `fsync` + verify per turn | `15.79 µs` | `29.64 µs` |
| Partition 0 `L3Forwarder` **round-trip** (`20` out + `20` in calls) | **`0.58 µs/turn`** | `3.87 µs/turn` |
| Round-trip `L3Forwarder` overhead vs `10 ms` / `50 ms` / `200 ms` WAN RTT | `0.0058%` / `0.0012%` / `0.0003%` | — |

### Row 3 — Build & Package Storms (`it09a_row3_build_fork_exec_mmu_batching`)

`16` dense sequential `fork`/`exec` + read-only `.so` fault-around bursts (`64` exec pages + `64` `SnapFs`-backed `.so` pages + `share_cow_into` + teardown), comparing real `MmuBatch` (up to `64` ops) + **asserted exact `16`-page fault-around** (`4` batches/burst) against a **like-for-like** single-page `MmuMap` / `MmuUnmap` baseline (zero spurious `protect` calls since the `.so` mapping is already `PROT_READ`):

| Mode | Total Hypercalls | Breakdown | Median (in-process) | p95 |
| :--- | :--- | :--- | :--- | :--- |
| **Batched (`MmuBatch` + 16p fault-around)** | **`144`** | `96` `MmuBatch`, `48` `MmuUnmap`, `0` `MmuMap`, `0` `MmuProtect` | `5.842 ms` | `6.238 ms` |
| **Unbatched (like-for-like single-page)** | **`6,144`** | `3,072` `MmuMap`, `0` `MmuProtect`, `3,072` `MmuUnmap` | `0.679 ms` | `0.799 ms` |
| **Hypercall transition reduction** | **`42.67×`** | Dense sequential best case (`384 / 9`) | `0.12×` (see note) | — |

> **Note:** On the in-process host mock, the batched path runs full `SnapFs` read + `FilePageCache` + `FrameAllocator` + `VmMapSet` CoW bookkeeping, whereas the unbatched baseline calls bare `MockUserSpace` map/unmap with zero Ring-0 VM-exit or `INVPCID` cost.

**Recorded live single-agent QEMU TCG build reference (`LX32`, `docs/skyuos-m4-notes.md`, `-m 1536M`, live `virtio-net-pci`, no `/dev/kvm`):**

| Workload | Result | Exit |
| :--- | :--- | :--- |
| `gcc` | `LX32_C_APP_RESULT=5.0`, `LX32_GCC_PASS` | `33` |
| `pip` | `Successfully installed skyu-pkg-0.1.0`, `LX32_PIP_IMPORT_OK` | `33` |
| `npm` | `added 1 package in 53s`, `LX32_NPM_REQUIRE_OK` | `33` |
| `cargo` | `Finished dev profile [unoptimized + debuginfo] target(s) in 6m 40s` | `33` |

### Row 4 — Cloud Networked Block I/O (`it09a_row4_cloud_block_fsync_group_commit`)

`64` concurrent agents split across **2 independent `BlockHarvester` workers** using the §7.3 `StaticPartitionMap::reference_64_agent_layout` assignment (`p0_worker_id = (pid - 1) % 2`, **32 agents per worker**, disjoint extents), `8` rounds of `4 × 4 KiB` writes followed by simultaneous `VIRTIO_BLK_T_FLUSH` (`dual_check = false`):

- **Per worker (asserted exact):** `1,024` writes, `256` guest flushes → `8` upstream flushes (**`32.00×`** coalescing)
- **Aggregate (asserted exact):** `2,048` writes, `512` guest flushes → `16` upstream flushes (`112` sweeps, **`32.00×`** coalescing)
- **Measured CPU time (no-op RAM backing):** `median = 78.958 ms`, `p95 = 122.845 ms` (`101.32 MiB/s`, `38.55 µs` per `4 KiB` write)

**Analytical cloud-RTT model** *(NOT measured; compares sequential per-agent `512 × RTT` against 2-worker overlapped `8 × RTT + med_cpu` and serialized `16 × RTT + med_cpu`):*

| Assumed Cloud Flush RTT | Uncoalesced (`512 × RTT`) | 2-Worker Overlapped (`8 × RTT + CPU`) | 2-Worker Serial (`16 × RTT + CPU`) |
| :--- | :--- | :--- | :--- |
| `0.5 ms` | `256.0 ms` | `83.0 ms` (`3.09×`) | `87.0 ms` (`2.94×`) |
| `1.0 ms` | `512.0 ms` | `87.0 ms` (`5.89×`) | `95.0 ms` (`5.39×`) |
| `2.0 ms` | `1024.0 ms` | `95.0 ms` (`10.78×`) | `111.0 ms` (`9.23×`) |

### Row 5 — Cipher-Only Microbenchmark (Symmetric 1 vs 2 Workers)

Identical `std::sync::Barrier`-synchronized harness for both 1-worker and 2-worker runs (setup occurs before `start.wait()`, timer stops at `end.wait()` strictly after all encryption loops finish). Asserts `peak_active_2w == 2` and decrypts the **entire** timed ciphertext buffer back to `original` outside the timer.

> **Caveat:** Row 5 times **only the cipher** — not physical NVMe I/O. Moreover, the shipped `BlockHarvester` write path uses `partition0_io::VolumeCrypto`, not `p0-vaes`. `p0-vaes` runs `ScalarFallback` on this Xeon because `AVX-512F + VAES` are absent.

| Engine | Mode | Blocks / Worker | 1 Worker (`med` / `p95` MiB/s, `µs/blk`, `med` / `p95` ms) | 2 Workers (`med` / `p95` MiB/s, `µs/blk`, `med` / `p95` ms) | Scaling (`peak=2`) |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `p0-vaes::XtsDualCheck` | `ScalarFallback` | `64` (`256 KiB`) | `0.31` / `0.31 MiB/s` (`12,743.25 µs/blk`, `815.57` / `862.34 ms`) | `0.60` / `0.61 MiB/s` (`6,525.26 µs/blk`, `835.23` / `893.97 ms`) | **`1.95×`** |
| `partition0_io::VolumeCrypto` | `dual_check = false` | `4,096` (`16 MiB`) | `410.65` / `415.56 MiB/s` (`9.51 µs/blk`, `38.96` / `47.17 ms`) | `762.92` / `826.42 MiB/s` (`5.12 µs/blk`, `41.94` / `54.45 ms`) | **`1.86×`** |
| `partition0_io::VolumeCrypto` | `dual_check = true` | `4,096` (`16 MiB`) | `234.56` / `241.57 MiB/s` (`16.65 µs/blk`, `68.21` / `69.07 ms`) | `473.73` / `484.93 MiB/s` (`8.25 µs/blk`, `67.55` / `73.83 ms`) | **`2.02×`** |

### Row 6 — High-Rate Intra-VPC TCP Bulk Transfer (`it09a_row6_intra_vpc_tcp_tso_on_vs_off`)

`4.00 MiB` sustained TCP transfer over `net_core` ↔ `partition0_io` (`ext_mtu = 1,500`, `ext_mss = 1,460`). Counters are zeroed post-handshake right at `t0`; receiver uses a fast contiguous cursor and asserts **`fin_received == true`** and **byte-identical delivery** in both modes.

| Configuration | Loopback E2E (`med` / `p95`) | Throughput | `p0_fwd` | **`p0_submit_tx`** (`med` / `p95`) | `mock_nic` | Super | Upstream | Wire Segs | FPS | Paths |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **TSO ON** (`HOST_TSO4`) | `22.186` / `24.549 ms` | `180.30 MiB/s` (`1.512 Gbps`) | `0.203 ms` | **`3.368` / `3.720 ms`** | `1.028 ms` | `128` | **`129`** | `2,945` | `5,815` | `tso_pass=128`, `sw_gso=0` |
| **TSO OFF** (SW seg) | `24.802` / `26.141 ms` | `161.28 MiB/s` (`1.353 Gbps`) | `0.207 ms` | **`5.356` / `6.421 ms`** | `0.565 ms` | `128` | **`2,945`** | `2,945` | `118,741` | `tso_pass=0`, `sw_gso=128` |

- **Ratios (`TSO_OFF / TSO_ON`):** `e2e = 1.12×`, **`p0_submit_tx = 1.59×`**, **`upstream_frames = 22.83×`** (`2,945 / 129`).
- **Caveat:** End-to-end loopback time is still dominated by in-process `net_core`/smoltcp polling, mock bounce-copying, and the test receiver rather than a physical NIC wire; isolating **`p0_submit_tx`** shows the real **`1.59×`** CPU savings from avoiding Partition 0 software segmentation in addition to the **`22.83×`** reduction in upstream frames.

### Row 7 — Sub-Minute Agent Checkpoint (`it09a_row7_checkpoint_s3_tls_and_pin`)

Real `SnapFs` TXG commit + send hold + `SnapAck` (**RAM disk with no-op flush**) + `CheckpointStreamer` (`send` full & incremental) + `CheckpointPublisher` AEAD packfiles + real `CK10` `S3ObjectStore` with **production default `5 MiB` multipart threshold / `5 MiB` part size** (`allow_non_standard_part_sizes = false`) talking real AWS SigV4 over live `rustls` TLS 1.3 loopback to an **in-process mock S3 TLS 1.3 HTTP/1.1 server** + `PinBatcher` / **`MockCoordinator`** `PinRoots`.

Both the `64 KiB` full payload and the `8 KiB` incremental delta are incompressible pseudo-random bytes (`puts=6`, `multipart=0`, `gets=1`, `heads=7`, `sigv4_verified=14`, `bytes_uploaded=78,088` — `full=68,677 B`, `inc=9,411 B`).

| Scenario | Guest Pause (`SnapFS` TXG + hold + `SnapAck`, no-op RAM flush) | Mock S3 Upload Completion (send + AEAD + TLS 1.3 SigV4) | `pin_tick_mock` (`batcher.tick` only) | `enqueue_tick_confirm_mock` (`enqueue + tick + confirm`) |
| :--- | :--- | :--- | :--- | :--- |
| Full (`65,536 B` incompressible) | `0.054` / `0.064 ms` | `9.495` / `10.336 ms` | **`0.005` / `0.015 ms`** | `0.009` / `0.021 ms` |
| Incremental (`8,192 B` incompressible delta) | `0.059` / `0.068 ms` | `5.399` / `5.484 ms` | **`0.005` / `0.012 ms`** | `0.008` / `0.016 ms` |
| 64-agent batched `PinRoots` (`pinned = 64`) | — | — | **`0.066` / `0.076 ms`** | — *(tick-only synthetic batch)* |

## 5. Reproducing

```bash
./scripts/run-benchmarks-it09a.sh
# Optional: re-run live QEMU TCG build suite (slow without /dev/kvm)
./scripts/run-benchmarks-it09a.sh --with-qemu-lx32
```

Default fast debug-mode CI checks (`1` warmup + `3` repeats):

```bash
CARGO_BUILD_JOBS=2 cargo test --locked -p partition0-io --test it09a_benchmarks
CARGO_BUILD_JOBS=2 cargo test --locked -p linux-abi --test it09a_workload_benchmarks
```
