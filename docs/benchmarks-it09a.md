# IT09a Host Component Microbenchmark Report

Host component microbenchmarks for `IT09a-benchmarks-plain-vm` (PR `#166`, branch `gemini/IT09a-benchmarks-plain-vm`, M7 gate; **owner approval A8, 2026-12-27, re-confirmed by owner**) covering the 64-agent packing layout (`docs/skyuos-design.md` §7.3) and all seven workload profiles of the §7.2 runtime overhead matrix, plus the recorded single-agent `LX32` QEMU TCG build reference (`docs/skyuos-m4-notes.md`).

All **measured** timings below were collected directly by `./scripts/run-benchmarks-it09a.sh` (`--release`, `SKYUOS_BENCH_FULL=1`, `CARGO_BUILD_JOBS=2`, `1` warmup + `9` measured samples) on the devbox described below. For clarity on tail direction with 9 samples, **latency columns report `median / p95` (worst-case high)** while **throughput (`MiB/s`) columns report `median / min` (worst-case low)**. Analytical cloud-RTT projections (Row 4) are explicitly separated and labeled as models, not measurements.

## 1. Environment & Honest Scope Limits

| Property | Observed Value |
| :--- | :--- |
| Date (UTC) | `2026-12-28T02:50:00Z` |
| Branch / PR | `gemini/IT09a-benchmarks-plain-vm` / PR `#166` (revision addressing Astra `PRRT_kwDOWXqvDs7JbfzY` & Fable nits on `137dd7a`) |
| Kernel | `Linux 6.18.65 x86_64 GNU/Linux` |
| Toolchain | `rustc 1.100.1 (20ddd0171 2026-11-25)` / `cargo 1.100.1 (3acc79c0c 2026-11-05)` |
| CPU | `Intel(R) Xeon(R) CPU @ 2.30GHz` (`4` vCPUs) |
| Crypto / SIMD Flags | `aes avx avx2 pclmulqdq sse4_2` (NO `avx512f`, NO `vaes`) |
| `p0_vaes::has_avx512_vaes()` | `false` (`p0_vaes::backend() == ScalarFallback`) |
| KVM | Absent (`/dev/kvm` missing — QEMU runs in TCG software emulation) |
| Memory | `15Gi total, 14Gi available` |

**Deferred to `IT09b-benchmarks-snp` (per owner approval A8, 2026-12-27, re-confirmed by owner):**
- Full **16-core / 64 GiB KVM plain-VM** multi-agent runs alongside real **AMD EPYC SEV-SNP** silicon.
- **Live S3 object-store upload** (Row 7 uses `CK10` `S3ObjectStore` SigV4 + TLS 1.3 against an **in-process mock S3 HTTP/1.1 server**).
- **Real NVMe / EBS / PD `fsync` latency** (Row 4 & Row 7 use no-op RAM backing).
- **Real coordinator Raft pin latency** (Row 7 uses **`MockCoordinator`**).
- Hardware SEV-SNP / TDX memory-controller encryption overhead on LLC misses.
- Physical Ring-0 `SYSCALL` / `INVPCID` transition latency.
- Hardware AVX-512F + `VAES` throughput (`p0-vaes` falls back to constant-time algebraic `GF(2^8)` `ScalarFallback` on this Xeon; per reviewer FYI on a VAES-capable host, `p0-vaes` currently reaches `~855 MiB/s`/core vs the §7.2 target of `3–3.5 GB/s`/core — tracked for `IT09b` verification/tuning).
- Hardware NIC TSO offload vs software segmentation throughput.

**Separately added to `IT09b-benchmarks-snp` (per owner confirmation, 2026-12-29, outside A8):**
- Head-to-head **KVM and SEV-SNP** comparison against **gVisor (`runsc` `--platform=systrap` and `--platform=kvm`)** on the same 16-core / 64 GiB host (see §5 for the devbox native-CPU reference baseline).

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
| **1. Pure Userspace Compute** | `~3%–10%` | `frame-mock` `copy_to_user`/`copy_from_user` boundary vs native Rust | `1.06×` (`6.954 ms` vs `6.568 ms`) | SEV-SNP/TDX LLC-miss encryption |
| **2. LLM / Tool-Use Loop** | `~2%–6%` | `L3Forwarder` round-trip (`out + in`) over HTTP CRLF + `SnapFs` edit/`fsync` | `0.56 µs/turn` (`0.0056%` of `10 ms` WAN RTT) | Real WAN RTT + full VM transition |
| **3. Build & Package Storms** | `~9%–18%` (~`5–10×` fewer PV-MMU transitions) | Dense sequential like-for-like hypercall count (`MmuBatch` + 16p fault-around) + `LX32` TCG ref | **`42.67×`** fewer hypercalls (`144` vs `6,144`) | Real `INVPCID`/VM-exit latency + KVM builds |
| **4. Cloud Block I/O** | `~3%–8%` | 64 agents across 2 `BlockHarvester` workers × 32 (`(pid - 1) % 2`, stepped in turn on 1 thread) | **`32.00×`** coalescing/worker & aggregate (`512 → 16` flushes) | Real EBS/PD flush RTT & full I/O stack |
| **5. Local NVMe Bulk Writes** | `~10%–18%` (2 P0 `VAES` workers, ~`3–3.5 GB/s/core`) | Cipher-only `ready → t0 → go`, `elapsed = max(end_ns)/1e6`, overlap-filtered (`9/9` pairs) | `VolumeCrypto` plain `813.56 MiB/s` (`1.98×`), dual-check `459.23 MiB/s` (`1.93×`); `p0-vaes` `ScalarFallback` `0.59 MiB/s` (`1.96×`) | Physical NVMe I/O + AVX-512 `VAES` silicon (`~855 MiB/s/core` FYI) |
| **6. Intra-VPC 10 Gbps TCP** | `~8%–15%` (TSO ON; TSO OFF separate) | `4.00 MiB` TCP bulk loopback, post-handshake counters, split `fwd`/`submit_tx`/`mock_nic` | `TSO_OFF/TSO_ON`: **`1.57×`** `p0_submit_tx`, **`22.83×`** upstream frames (`129` vs `2,945`) | Hardware NIC TSO vs SW segmentation |
| **7. Sub-Minute Checkpoint** | `~1–3 ms` guest pause | RAM-disk `SnapFS` TXG + **default 5 MiB S3** in-process mock TLS 1.3 + `MockCoordinator` | Pause `0.060 ms` full / `0.067 ms` inc; mock S3 `10.216` / `5.499 ms`; mock pin-tick `0.006` / `0.006` / `0.070 ms` (64-agent) | Real disk flush + live S3 + Raft coordinator |

## 4. Detailed Measurements (`--release`, `SKYUOS_BENCH_FULL=1`, `1` warmup + `9` samples)

### Row 1 — Pure Userspace Compute (`it09a_row1_pure_userspace_compute`)

Tight FNV-1a numeric mixing + JSON/AST delimiter scan over `64 × 64 KiB` (`4.00 MiB`):

| Path | Latency (`med` / `p95`) | Throughput (`med`) | Ratio vs Native |
| :--- | :--- | :--- | :--- |
| Native host Rust | `6.568` / `6.908 ms` | `609.0 MiB/s` | `1.00×` |
| Via `frame-mock` `copy_to_user` + `copy_from_user` | `6.954` / `7.477 ms` | `575.2 MiB/s` | `1.06×` |

> **Caveat:** Reflects in-process `frame-mock` copy-boundary overhead, not hardware SEV-SNP / TDX memory-encryption latency on LLC misses.

### Row 2 — LLM / Tool-Use Agent Loop (`it09a_row2_llm_tool_use_agent_loop`)

`20` end-to-end tool turns combining `net_core` `SocketStack` ↔ `partition0_io::VirtioNetBackend` + `L3Forwarder` (`EgressPolicy::public_internet_only()`) HTTP `POST` / `200 OK` round-trips (**real CRLF headers verified**) and `SnapFs` file edits + `fsync` + read-back verification (handshake counters zeroed prior to timing):

| Metric | Median | p95 (worst-case) |
| :--- | :--- | :--- |
| Total loop (`20` turns; `25.21 µs/turn` avg) | `0.504 ms` | `0.575 ms` |
| `SnapFs` edit + `fsync` + verify per turn | `16.17 µs` | `18.12 µs` |
| Partition 0 `L3Forwarder` **round-trip** (`20` out + `20` in calls) | **`0.56 µs/turn`** | `3.86 µs/turn` |
| Round-trip `L3Forwarder` overhead vs `10 ms` / `50 ms` / `200 ms` WAN RTT | `0.0056%` / `0.0011%` / `0.0003%` | — |

### Row 3 — Build & Package Storms (`it09a_row3_build_fork_exec_mmu_batching`)

`16` dense sequential `fork`/`exec` + read-only `.so` fault-around bursts (`64` exec pages + `64` `SnapFs`-backed `.so` pages + `share_cow_into` + teardown), comparing real `MmuBatch` (up to `64` ops) + **asserted exact `16`-page fault-around** (`4` batches/burst) against a **like-for-like** single-page `MmuMap` / `MmuUnmap` baseline (zero spurious `protect` calls since the `.so` mapping is already `PROT_READ`):

| Mode | Total Hypercalls | Breakdown | Latency (`med` / `p95`, in-process) |
| :--- | :--- | :--- | :--- |
| **Batched (`MmuBatch` + 16p fault-around)** | **`144`** | `96` `MmuBatch`, `48` `MmuUnmap`, `0` `MmuMap`, `0` `MmuProtect` | `5.710` / `6.755 ms` |
| **Unbatched (like-for-like single-page)** | **`6,144`** | `3,072` `MmuMap`, `0` `MmuProtect`, `3,072` `MmuUnmap` | `0.664` / `0.749 ms` |
| **Hypercall transition reduction** | **`42.67×`** | Dense sequential best case (`384 / 9`) | `0.12×` wall ratio (see note) |

> **Note:** On the in-process host mock, the batched path runs full `SnapFs` read + `FilePageCache` + `FrameAllocator` + `VmMapSet` CoW bookkeeping, whereas the unbatched baseline calls bare `MockUserSpace` map/unmap with zero Ring-0 VM-exit or `INVPCID` cost.

**Recorded live single-agent QEMU TCG build reference (`LX32`, `docs/skyuos-m4-notes.md`, `-m 1536M`, live `virtio-net-pci`, no `/dev/kvm`):**

| Workload | Result | Exit |
| :--- | :--- | :--- |
| `gcc` | `LX32_C_APP_RESULT=5.0`, `LX32_GCC_PASS` | `33` |
| `pip` | `Successfully installed skyu-pkg-0.1.0`, `LX32_PIP_IMPORT_OK` | `33` |
| `npm` | `added 1 package in 53s`, `LX32_NPM_REQUIRE_OK` | `33` |
| `cargo` | `Finished dev profile [unoptimized + debuginfo] target(s) in 6m 40s` | `33` |

### Row 4 — Cloud Networked Block I/O (`it09a_row4_cloud_block_fsync_group_commit`)

`64` concurrent agents split across **2 independent `BlockHarvester` workers** (**stepped in turn on one host thread**) using the §7.3 `StaticPartitionMap::reference_64_agent_layout` assignment (`p0_worker_id = (pid - 1) % 2`, **32 agents per worker**, disjoint extents), `8` rounds of `4 × 4 KiB` writes followed by simultaneous `VIRTIO_BLK_T_FLUSH` (`dual_check = false`):

- **Per worker (asserted exact):** `1,024` writes, `256` guest flushes → `8` upstream flushes (**`32.00×`** coalescing)
- **Aggregate (asserted exact):** `2,048` writes, `512` guest flushes → `16` upstream flushes (`112` sweeps, **`32.00×`** coalescing)
- **Measured CPU time (no-op RAM backing):** `median = 81.182 ms`, `p95 = 88.177 ms` (`98.54 MiB/s`, `39.64 µs` per `4 KiB` write)

**Analytical cloud-RTT model** *(NOT measured; compares sequential per-agent `512 × RTT` against 2-worker overlapped `8 × RTT + med_cpu` and serialized `16 × RTT + med_cpu`):*

| Assumed Cloud Flush RTT | Uncoalesced (`512 × RTT`) | 2-Worker Overlapped (`8 × RTT + CPU`) | 2-Worker Serial (`16 × RTT + CPU`) |
| :--- | :--- | :--- | :--- |
| `0.5 ms` | `256.0 ms` | `85.2 ms` (`3.01×`) | `89.2 ms` (`2.87×`) |
| `1.0 ms` | `512.0 ms` | `89.2 ms` (`5.74×`) | `97.2 ms` (`5.27×`) |
| `2.0 ms` | `1024.0 ms` | `97.2 ms` (`10.54×`) | `113.2 ms` (`9.05×`) |

### Row 5 — Cipher-Only Microbenchmark (`ready → t0 → go`, Overlap-Filtered)

Identical harness for 1-worker and 2-worker runs: workers complete setup and wait at `ready`, coordinator captures **`t0 = Instant::now()` strictly before releasing the `Condvar` `go` signal**, each worker records `(start_ns, end_ns)` relative to `t0` around encryption only and waits at `done` before decryption, and after joining all workers **`elapsed_ms = max(end_ns) / 1e6`** (regression test `it09a_row5_elapsed_excludes_coordinator_post_done_delay` sleeps `100 ms` after `done.wait()` and asserts `elapsed_ms == max_worker_end_ns / 1e6`). Every worker decrypts its **entire** timed ciphertext buffer back to `original`. A unit check confirms serialized intervals report `overlap_ns == 0`. Scaling uses strictly overlapping pairs (`overlap_ns > 0`), reporting `N/A (insufficient overlapping pairs)` if fewer than half overlap.

> **Caveat:** Row 5 times **only the cipher** — not physical NVMe I/O. Shipped `BlockHarvester` uses `partition0_io::VolumeCrypto`, not `p0-vaes`. `p0-vaes` runs `ScalarFallback` on this Xeon (no `AVX-512F + VAES`; per reviewer FYI on a VAES-capable host, `p0-vaes` currently achieves `~855 MiB/s`/core vs the §7.2 target of `3–3.5 GB/s`/core).

| Engine | Mode | Blocks / Worker | Overlapping | 1 Worker (`med` / `min` MiB/s; `µs/blk`; `med` / `p95` ms) | 2 Workers (`med` / `min` MiB/s; `µs/blk`; `med` / `p95` ms) | Scaling |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| `p0-vaes::XtsDualCheck` | `ScalarFallback` | `64` (`256 KiB`) | `9/9` | `0.30` / `0.28 MiB/s`; `13,043.17 µs/blk`; `834.76` / `898.96 ms` | `0.59` / `0.57 MiB/s`; `6,666.92 µs/blk`; `853.37` / `879.52 ms` | **`1.96×`** |
| `partition0_io::VolumeCrypto` | `dual_check = false` | `4,096` (`16 MiB`) | `9/9` | `410.23` / `355.33 MiB/s`; `9.52 µs/blk`; `39.00` / `45.03 ms` | `813.56` / `673.91 MiB/s`; `4.80 µs/blk`; `39.33` / `47.48 ms` | **`1.98×`** |
| `partition0_io::VolumeCrypto` | `dual_check = true` | `4,096` (`16 MiB`) | `9/9` | `238.55` / `201.81 MiB/s`; `16.38 µs/blk`; `67.07` / `79.28 ms` | `459.23` / `419.52 MiB/s`; `8.51 µs/blk`; `69.68` / `76.28 ms` | **`1.93×`** |

### Row 6 — High-Rate Intra-VPC TCP Bulk Transfer (`it09a_row6_intra_vpc_tcp_tso_on_vs_off`)

`4.00 MiB` sustained TCP transfer over `net_core` ↔ `partition0_io` (`ext_mtu = 1,500`, `ext_mss = 1,460`). Counters are zeroed post-handshake right at `t0`; receiver uses a contiguous-cursor path (+ OOO `BTreeMap`) and strictly asserts **`fin_received == true`**, **byte-identical delivery**, and **exact deterministic packet/segment counts** in both modes.

| Configuration | Loopback E2E (`med` / `p95`) | Throughput (`med`) | `p0_fwd` | **`p0_submit_tx`** (`med` / `p95`) | `mock_nic` | Super | Upstream | Wire Segs | FPS | Paths |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **TSO ON** (`HOST_TSO4`) | `22.707` / `24.051 ms` | `176.16 MiB/s` (`1.478 Gbps`) | `0.219 ms` | **`3.386` / `3.539 ms`** | `1.053 ms` | `128` | **`129`** | `2,945` | `5,681` | `tso_pass=128`, `sw_gso=0` |
| **TSO OFF** (SW seg) | `25.056` / `25.662 ms` | `159.64 MiB/s` (`1.339 Gbps`) | `0.215 ms` | **`5.318` / `5.555 ms`** | `0.593 ms` | `128` | **`2,945`** | `2,945` | `117,536` | `tso_pass=0`, `sw_gso=128` |

- **Ratios (`TSO_OFF / TSO_ON`):** `e2e = 1.10×`, **`p0_submit_tx = 1.57×`**, **`upstream_frames = 22.83×`** (`2,945 / 129`).
- **Caveat:** End-to-end loopback time is dominated by in-process `net_core`/smoltcp polling, mock bounce-copying, and the test receiver rather than a physical NIC wire; isolating **`p0_submit_tx`** shows the **`1.57×`** CPU savings from avoiding Partition 0 software segmentation in addition to the **`22.83×`** reduction in upstream frames.

### Row 7 — Sub-Minute Agent Checkpoint (`it09a_row7_checkpoint_s3_tls_and_pin`)

Real `SnapFs` TXG commit + send hold + `SnapAck` (**RAM disk with no-op flush**) + `CheckpointStreamer` (`send` full & incremental) + `CheckpointPublisher` AEAD packfiles + real `CK10` `S3ObjectStore` with **production default `5 MiB` multipart threshold / `5 MiB` part size** (`allow_non_standard_part_sizes = false`) talking real AWS SigV4 over live `rustls` TLS 1.3 loopback to an **in-process mock S3 TLS 1.3 HTTP/1.1 server** + `PinBatcher` / **`MockCoordinator`** `PinRoots`.

Both the `64 KiB` full payload and the `8 KiB` incremental delta are incompressible pseudo-random bytes. Exact deterministic counts for the PR #166 baseline timings below: `puts=6`, `multipart_init=0`, `multipart_parts=0`, `multipart_complete=0`, `gets=1`, `heads=7`, `sigv4_verified=14`, `manifest.seq=0`/`1`, `pack_refs.len()=1`, `full_bytes_uploaded=68,677 B`, `inc_bytes_uploaded=9,411 B`, `total_bytes_uploaded=78,088 B`. (Current post-IT06b PR #167 assertions expect `inc_bytes_uploaded=9,470 B` and `total_bytes_uploaded=78,147 B` due to the extra `StreamRecord::Object` emitted by `send_incremental_from_base_record_with_next_gen`; `full_bytes_uploaded` is unchanged at `68,677 B`.)

| Scenario | Guest Pause (`med` / `p95`, no-op RAM flush) | Mock S3 Upload (`med` / `p95`) | `pin_tick_mock` (`med` / `p95`, `tick` only) | `enqueue_tick_confirm_mock` (`med` / `p95`) |
| :--- | :--- | :--- | :--- | :--- |
| Full (`65,536 B` incompressible) | `0.060` / `0.069 ms` | `10.216` / `11.777 ms` | **`0.006` / `0.006 ms`** | `0.011` / `0.012 ms` |
| Incremental (`8,192 B` incompressible delta) | `0.067` / `0.428 ms` | `5.499` / `6.246 ms` | **`0.006` / `0.007 ms`** | `0.010` / `0.012 ms` |
| 64-agent batched `PinRoots` (`pinned = 64`) | — | — | **`0.070` / `0.166 ms`** | — *(tick-only synthetic batch)* |

## 5. Reference Comparison vs gVisor (`runsc --platform=systrap`)

> [!WARNING]
> **Native-CPU reference baseline — NOT apples-to-apples against `frame-mock` or QEMU TCG.**
> Because this devbox lacks `/dev/kvm`, gVisor's `systrap` platform executes natively on the host CPU, whereas SkyuOS can only run in-process `frame-mock` microbenchmarks (Sections 2–4) or software-emulated QEMU TCG (`LX32`). Do **not** compare absolute millisecond timings in this section directly against Sections 3–4. True apples-to-apples head-to-head KVM and SEV-SNP comparisons against gVisor (`--platform=systrap` and `--platform=kvm`) on the same 16-core / 64 GiB hardware are tracked in `IT09b-benchmarks-snp` (`docs/skyuos-task-pr-plan.md`).

Measured on `2026-12-29T13:40:53Z` via `./scripts/run-benchmarks-gvisor-ref.sh` executing an identical static C binary (`gcc -O2 -static`) on Native Linux and rootless gVisor (`1` warmup + `9` measured samples; latency reported as `median / p95` worst-case high, throughput as `median / min` worst-case low; `t0..t1` tightly wraps each timed workload excluding buffer init, `open`/`unlink`, TCP handshake + sender `'R'` ready byte, and payload FNV-1a verification):

- **Environment:** `Linux 6.18.65 x86_64`, `Intel(R) Xeon(R) CPU @ 2.30GHz` (`4` vCPUs, `15Gi` RAM, `/dev/kvm` absent)
- **Runtime:** `runsc version 0.0~20230807.0` (`spec: 1.1.0`, Ubuntu 24.04 package)
- **Flags:** `--rootless --platform=systrap --ignore-cgroups --network=none`
- **Branch / Commit:** `gemini/IT09a-gvisor-comparison` / `3142626646215fa916a3cddb67fcc9f63e614cf5`

| Workload | Native Linux (`med` / `p95`) | gVisor `systrap` (`med` / `p95`) | Ratio (`gVisor / Native`) | Checksum / Note |
| :--- | :--- | :--- | :--- | :--- |
| **Cold startup / spawn** (`/probe noop`) | `1.896` / `3.701 ms` | `287.142` / `314.212 ms` | **`151.42×`** | fresh `runsc run` vs direct exec |
| **Row 1 equiv: Pure userspace compute** (`4.00 MiB` FNV-1a + JSON) | `11.137` / `11.596 ms` (`359.2` / `344.9 MiB/s`) | `9.920` / `12.018 ms` (`403.2` / `332.8 MiB/s`) | **`0.89×`** | `check=11936001056595729408` match |
| **Tight syscall latency** (`100,000 × getpid`) | `1,222.4` / `1,444.3 ns/call` | `6,346.2` / `6,979.8 ns/call` | **`5.19×`** | raw `syscall(SYS_getpid)` |
| **Row 3 equiv: `fork`/`exec` storm** (`64` sequential) | `123.211` / `151.321 ms` (`1,925.2 µs/spawn`) | `1,605.987` / `1,847.354 ms` (`25,093.5 µs/spawn`) | **`13.03×`** | `64/64` exit `0` |
| **Row 4 equiv: `4 KiB` write + `fsync`** (`256` blocks, `1.00 MiB`) | `1,712.710` / `1,903.997 ms` (`0.58` / `0.53 MiB/s`) | `1,851.369` / `1,974.918 ms` (`0.54` / `0.51 MiB/s`) | **`1.08×`** | `1,048,576 B` verified |
| **Row 6 equiv: Loopback TCP** (`4.00 MiB`, `127.0.0.1`) | `6.537` / `10.727 ms` (`611.9` / `372.9 MiB/s`) | `11.626` / `16.125 ms` (`344.1` / `248.1 MiB/s`) | **`1.78×`** | `check=16243840396510241573` match |

- **Idle per-sandbox memory (PSS preferred to avoid double-counting shared `runsc` binary pages):**
  - **PSS (`/proc/<pid>/smaps_rollup`):** Sentry (`runsc-sandbox`) `19.14 MiB` (`19,603 KiB`) + Gofer (`runsc-gofer`) `11.87 MiB` (`12,156 KiB`) = **`31.01 MiB`** (`31,759 KiB`).
  - **Raw `VmRSS` sum (`/proc/<pid>/status`):** Sentry `27.91 MiB` (`28,580 KiB`) + Gofer `20.51 MiB` (`21,004 KiB`) = `48.42 MiB` (`49,584 KiB`). Summing two `VmRSS` values double-counts ~`17.4 MiB` of shared pages from the same `runsc` binary.
  - Because Gofer omits the container ID from `argv`, `scripts/run-benchmarks-gvisor-ref.sh` matches both processes by the sandbox's unique `--root=<state_dir>`.
- **Run-to-run variance & host syscall caveat:** This 4-vCPU shared devbox exhibits noticeable jitter on short CPU/loopback loops — e.g., earlier `1w+9r` runs observed compute ratios from `1.00×` to `1.39×` (and `0.89×` here when native hit host preemption) and loopback TCP ratios from `1.78×` to `3.00×`. Native `syscall(SYS_getpid)` also measures unusually high (`~900–1,222 ns/call` vs `~50–150 ns/call` on bare-metal Linux) due to sandboxed/virtualized devbox syscall mitigations/interception, which compresses the measured `gVisor / Native` ratio relative to bare metal.

**Architectural reading against SkyuOS §7.2 targets** *(see `docs/skyuos-design.md` §2.3 for the full trade-off matrix):*
- **Compute (Row 1):** gVisor runs pure userspace loops at native parity (no syscalls fire; observed `0.89×`–`1.39×` reflects shared-vCPU jitter). Under confidential computing, both gVisor-in-CVM and SkyuOS pay hardware SEV-SNP/TDX memory-encryption latency on LLC misses (`~3%–10%` target, not yet measured on silicon).
- **Syscall & `fork`/`exec` storms (Row 3):** `systrap` adds `5.19×` per raw `getpid()` (`~5.1 µs` delta; higher ratio on bare metal where native `getpid` is faster) and `13.03×` on sequential `fork`/`exec` (`~25.1 ms/spawn`). SkyuOS's target (`~9%–18%` overhead, not yet measured end-to-end under KVM) relies on ~80-cycle `LSTAR` bounces plus `HvCall::MmuBatch` and 16-page fault-around (`42.67×` fewer hypercalls in Row 3 dense sequential microbenchmark) — to be tested head-to-head on KVM in `IT09b`.
- **Sequential `fsync` (Row 4):** Underlying disk flush latency dominates (`~6.7 ms/fsync` median native). Because Ubuntu 24.04's `runsc 20230807` defaults to `-directfs=true`, Sentry issues `write`/`fsync` directly without Gofer RPCs on open FDs; the small `~0.5 ms/fsync` delta (`1.08×`) comes from Sentry `systrap` interception, not Gofer. SkyuOS targets multi-agent throughput by coalescing concurrent agent flushes via `Partition 0` group-commit (`32.00×` flush coalescing in Row 4 microbenchmark) while also adding `XTS-AES-256` encryption and `BLAKE3` checks.
- **TCP throughput (Row 6):** Post-handshake `4.00 MiB` loopback TCP (waiting for sender `'R'` ready byte after buffer init, excluding `fork`, handshake, and payload FNV-1a verification) shows `1.78×` median overhead (`344.1` vs `611.9 MiB/s`; up to `3.00×` in earlier jittered runs) for gVisor's Go `netstack`. SkyuOS targets `~8%–15%` overhead via 64 KiB L3 TCP GSO/GRO super-frames (`22.83×` fewer upstream frames with `HOST_TSO4` in Row 6).
- **Memory & cold start:** gVisor's measured **`31.01 MiB` idle PSS** (`48.42 MiB` raw `VmRSS` sum) and `287.1 ms` cold `runsc run` spawn contrast with SkyuOS's static `32 MiB` fixed kernel+DMA **design budget** (verified in §7.3 layout, **not yet measured end-to-end under KVM/SEV-SNP**) and `~2–10 ms` **target** clone into pre-validated HPA slots (§2.1, §7.3). Newer gVisor releases (2024–2026) include further `systrap`, `directfs`, and checkpoint/restore optimizations beyond Ubuntu 24.04's `20230807` package, which `IT09b` should re-measure on a current release.

## 6. Reproducing

```bash
./scripts/run-benchmarks-it09a.sh
# Optional: re-run live QEMU TCG build suite (slow without /dev/kvm)
./scripts/run-benchmarks-it09a.sh --with-qemu-lx32
# Optional: native Linux vs gVisor (runsc systrap) reference baseline
./scripts/run-benchmarks-gvisor-ref.sh
# Dispatch-only GitHub Actions KVM benchmark workflow (IT09a + live KVM LX32 + gVisor systrap/kvm)
gh workflow run benchmarks.yml --ref main
```

Default fast debug-mode CI checks (`1` warmup + `3` repeats; safe under `taskset -c 0`):

```bash
CARGO_BUILD_JOBS=2 cargo test --locked -p partition0-io --test it09a_benchmarks
taskset -c 0 cargo test --locked -p partition0-io --test it09a_benchmarks it09a_row5_volume_crypto_1_vs_2_workers
CARGO_BUILD_JOBS=2 cargo test --locked -p linux-abi --test it09a_workload_benchmarks
```
