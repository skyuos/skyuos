# IT09a Plain-VM Benchmark Report

Plain-VM baseline measurements for `IT09a-benchmarks-plain-vm` (owner approval A3, M7 gate) covering the 64-agent packing layout (`docs/skyuos-design.md` §7.3) and all seven workload profiles of the §7.2 runtime overhead matrix.

All numbers below were produced directly by `./scripts/run-benchmarks-it09a.sh` (`--release`, `SKYUOS_BENCH_FULL=1`, `CARGO_BUILD_JOBS=2`) on the host described below, except where explicitly cited as recorded QEMU TCG measurements from `LX32` (`docs/skyuos-m4-notes.md`). No values are extrapolated or estimated.

## 1. Environment & Honest Caveats

| Property | Observed Value |
| :--- | :--- |
| Date (UTC) | `2026-12-27T17:20:41Z` |
| Base Commit | `045da40e1aacda9d0d2a53fde2e98abc266cd0d8` |
| Kernel | `Linux 6.18.65 x86_64 GNU/Linux` |
| Toolchain | `rustc 1.100.1 (20ddd0171 2026-11-25)` / `cargo 1.100.1 (3acc79c0c 2026-11-05)` |
| CPU | `Intel(R) Xeon(R) CPU @ 2.30GHz` (`4` vCPUs) |
| Crypto / SIMD Flags | `aes avx avx2 pclmulqdq sse4_2` (NO `avx512f`, NO `vaes`) |
| `p0_vaes::has_avx512_vaes()` | `false` (`p0_vaes::backend() == ScalarFallback`) |
| KVM | Absent (`/dev/kvm` missing — QEMU runs in TCG software emulation) |
| Memory | `15Gi total, 14Gi available` |

**Scope limits deferred to `IT09b-benchmarks-snp` (physical silicon):**
- Host CPU lacks `AVX-512F` and `VAES`, so `p0-vaes` selects its constant-time algebraic `GF(2^8)` `ScalarFallback` rather than the 8-block interleaved hardware `VAES` kernel (~3–3.5 GB/s/core on target silicon).
- Hardware AMD SEV-SNP / Intel TDX memory-controller encryption overhead on LLC misses, physical Ring-0 `SYSCALL`/`INVPCID` transition latency, real hardware NIC TSO offload, and real Raft coordinator RPC latency cannot be measured on this VM.
- Guest-kernel benchmarks use in-process `frame-mock` / `MockP0Frame` arenas; `LX32` live QEMU numbers run under TCG software emulation.
- All Row 7 pin completion timings run against in-process `MockCoordinator` and are explicitly labeled as **mock-coordinator measurements**.

## 2. §7.3 64-Agent Reference Layout Verification

Verified by `it09a_layout_64_agent_section_7_3` calling `cvm_hv::StaticPartitionMap::reference_64_agent_layout(0).validate()`:

| Resource Component | Verified Allocation | Share of Total (`65,488 MiB`) | Notes |
| :--- | :--- | :--- | :--- |
| Physical cores | `16` total (`2` P0 + `14` agent) | — | P0 cores `[0..2]`; agent cores `[2..16]` (`[5,5,5,5,5,5,5,5,4,4,4,4,4,4]`, 32 agents per P0 worker) |
| `hv_reserved` | `8 MiB` | — | `cvm-hv` code, data, per-core stacks, supervisor entry areas |
| `swiotlb` | `64 MiB` | — | Shared-RMP L0 bounce arena |
| `pt_pool` | `520 MiB` | — | `8 MiB × 64` agent quotas + `8 MiB` P0 tables |
| **HV + SWIOTLB + PT subtotal** | **`592 MiB`** | **`0.90%`** | Exact match to design §7.3 |
| **`Partition 0` RAM** | **`512 MiB`** | **`0.78%`** | Exact match to design §7.3 |
| **Fixed per-agent kernel + DMA** | **`32 MiB × 64 = 2.00 GiB`** | **`3.13%`** | `16 MiB` `[KERNEL_TYPED_MEM]` + `16 MiB` `[STATIC_DMA_ARENA]` |
| **Usable agent payload** | **`974 MiB × 64 = 60.88 GiB`** | **`95.19%`** | Backing ELF processes + `SnapFS` direct block cache |
| **Per-agent PT quota** | **`2,048` frames (`8 MiB`)** | — | Hard cap enforced by `cvm-hv` |
| 2 MiB-alignment slack | `48 MiB` under `64 GiB` | — | `65,488 MiB <= 65,536 MiB` |

## 3. §7.2 Workload Matrix Results (`--release`, `SKYUOS_BENCH_FULL=1`)

### Row 1 — Pure Userspace Compute (`it09a_row1_pure_userspace_compute`)

Tight FNV-1a numeric mixing + JSON/AST delimiter scan over `64 × 64 KiB` (`4.00 MiB`):

| Path | Elapsed | Throughput | Ratio vs Native |
| :--- | :--- | :--- | :--- |
| Native host Rust | `8.686 ms` | `460.5 MiB/s` | `1.00×` |
| Via `frame-mock` `copy_to_user` + `copy_from_user` | `11.618 ms` | `344.3 MiB/s` | `1.34×` |

> **Caveat:** Reflects in-process `frame-mock` copy-boundary overhead, not hardware SEV-SNP / TDX memory-encryption latency on LLC misses.

### Row 2 — LLM / Tool-Use Agent Loop (`it09a_row2_llm_tool_use_agent_loop`)

`20` end-to-end tool turns combining `net_core` `SocketStack` ↔ `partition0_io::VirtioNetBackend` + `L3Forwarder` (with `EgressPolicy::public_internet_only()`) HTTP `POST` / `200 OK` round-trips and `SnapFs` file edits + `fsync` + read-back verification:

| Metric | Measured Value |
| :--- | :--- |
| Total elapsed (`20` turns) | `0.612 ms` |
| Average turn time | `30.58 µs` |
| Average `SnapFs` edit + `fsync` + verify | `21.57 µs` |
| Partition 0 `L3Forwarder` overhead | `0.70 µs/pkt` (`22` calls) |
| Overhead vs `10 ms` simulated WAN RTT | `0.0070%` |
| Overhead vs `50 ms` simulated WAN RTT | `0.0014%` |
| Overhead vs `200 ms` simulated WAN RTT | `0.0003%` |

### Row 3 — Build & Package Storms (`it09a_row3_build_fork_exec_mmu_batching`)

`16` `fork`/`exec` + `.so` fault-around bursts (`64` exec pages + `64` `SnapFs`-backed `.so` pages + CoW `share_cow_into` + teardown) comparing real `MmuBatch` (up to `64` ops) + `16`-page fault-around (`LX03`/`LX07`/`LX08`) against unbatched single-page `MmuMap` / `MmuProtect` / `MmuUnmap`:

| Mode | Total Hypercalls | Breakdown | Elapsed (in-process) |
| :--- | :--- | :--- | :--- |
| **Batched (`MmuBatch` + 16p fault-around)** | **`144`** | `96` `MmuBatch`, `48` `MmuUnmap`, `0` `MmuMap`, `0` `MmuProtect` | `6.307 ms` |
| **Unbatched (single-page)** | **`7,168`** | `3,072` `MmuMap`, `1,024` `MmuProtect`, `3,072` `MmuUnmap` | `0.729 ms` |
| **Hypercall transition reduction** | **`49.78×`** | — | `0.12×` (see note) |

> **Note:** On this in-process host mock, the batched path runs the full `SnapFs` read + `FilePageCache` + `FrameAllocator` + `VmMapSet` CoW bookkeeping, whereas the unbatched baseline calls bare `MockUserSpace` map/protect/unmap with zero Ring-0 VM-exit or `INVPCID` cost. The real `49.78×` transition reduction directly drives latency savings under hardware `cvm-hv` Ring-0 transitions (measured in `IT09b`).

**Recorded live plain-VM QEMU TCG build reference (`LX32`, `docs/skyuos-m4-notes.md`, `-m 1536M`, live `virtio-net-pci`, no `/dev/kvm`):**

| Workload | Result | Exit |
| :--- | :--- | :--- |
| `gcc` | `LX32_C_APP_RESULT=5.0`, `LX32_GCC_PASS` | `33` |
| `pip` | `Successfully installed skyu-pkg-0.1.0`, `LX32_PIP_IMPORT_OK` | `33` |
| `npm` | `added 1 package in 53s`, `LX32_NPM_REQUIRE_OK` | `33` |
| `cargo` | `Finished dev profile [unoptimized + debuginfo] target(s) in 6m 40s` | `33` |

### Row 4 — Cloud Networked Block I/O (`it09a_row4_cloud_block_fsync_group_commit`)

`64` concurrent agents running `8` rounds of `4` × `4 KiB` writes followed by simultaneous `VIRTIO_BLK_T_FLUSH` through `BlkBackend` rings + `BlockHarvester` + `DeviceFlushGroup` (`IO06`) + `VolumeCrypto` (`dual_check = false`):

- `guest_writes = 2,048`, `guest_flushes = 512`
- `upstream_writes = 2,048`, `upstream_flushes = 8` (`72` harvester sweeps)
- **`fsync` coalescing ratio:** **`64.00×`** (`512 / 8`)
- CPU elapsed: `114.947 ms` (`69.60 MiB/s`, `56.13 µs` per `4 KiB` write)

| Simulated Cloud Flush RTT | Uncoalesced (`512 × RTT`) | Coalesced (`8 × RTT + CPU`) | Speedup |
| :--- | :--- | :--- | :--- |
| `0.5 ms` | `256.0 ms` | `118.9 ms` | `2.15×` |
| `1.0 ms` | `512.0 ms` | `122.9 ms` | `4.16×` |
| `2.0 ms` | `1024.0 ms` | `130.9 ms` | `7.82×` |

### Row 5 — Local NVMe Bulk Writes (1 vs 2 P0 Workers)

All variants encrypt `4 KiB` sequential LBA streams and verify decrypt round-trip integrity.

| Engine | Backend / Mode | Blocks / Worker | 1 Worker | 2 Workers | Scaling |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `p0-vaes::XtsDualCheck` | `ScalarFallback` (`has_avx512_vaes = false`) | `256` (`1 MiB`) | `0.30 MiB/s` (`12,890.34 µs/blk`, `3,299.93 ms`) | `0.60 MiB/s` (`6,470.37 µs/blk`, `3,312.83 ms`) | `1.99×` |
| `partition0_io::VolumeCrypto` | `dual_check = false` (plain) | `4,096` (`16 MiB`) | `419.90 MiB/s` (`9.30 µs/blk`, `38.10 ms`) | `491.36 MiB/s` (`7.95 µs/blk`, `65.12 ms`) | `1.17×` |
| `partition0_io::VolumeCrypto` | `dual_check = true` (`--features dual-check-crypto`) | `4,096` (`16 MiB`) | `238.81 MiB/s` (`16.36 µs/blk`, `67.00 ms`) | `462.36 MiB/s` (`8.45 µs/blk`, `69.21 ms`) | `1.94×` |

> **Caveat:** `p0-vaes`'s `ScalarFallback` is a pure-Rust constant-time algebraic `GF(2^8)` Fermat-inversion implementation used strictly when the CPU lacks `AVX-512F + VAES`. Target AVX-512 `VAES` throughput (~3–3.5 GB/s/core) and SEV-SNP overhead are measured on physical silicon in `IT09b-benchmarks-snp`.

### Row 6 — High-Rate Intra-VPC TCP Bulk Transfer (`it09a_row6_intra_vpc_tcp_tso_on_vs_off`)

`4.00 MiB` sustained TCP transfer over `net_core` (`L3Interface`/`NetDevice`/`SocketStack`) ↔ `partition0_io` (`VirtioNetBackend` + `L3Forwarder` + `GroTable` + `UpstreamNetDriver`) with `ext_mtu = 1,500`, `ext_mss = 1,460`, **byte-identical payload verified** in both modes:

| Configuration | Elapsed | Throughput | Gbps | Super-Frames | Upstream Frames | Wire Segs | Upstream FPS | Path Counts |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **Upstream TSO ON** (`VIRTIO_NET_F_HOST_TSO4`) | `37.649 ms` | `106.24 MiB/s` | `0.891` | `128` | **`131`** | `2,947` | `3,479` | `tso_pass=128`, `sw_gso=0` |
| **Upstream TSO OFF** (SW segment `<= 1,460 B`) | `35.504 ms` | `112.66 MiB/s` | `0.945` | `128` | **`2,947`** | `2,947` | `83,004` | `tso_pass=0`, `sw_gso=128` |

- **Upstream frame reduction (TSO ON vs OFF):** **`22.50×`** (`2,947 / 131`)
- **In-process elapsed ratio (`TSO_OFF / TSO_ON`):** `0.94×`
- **Byte-identical delivery:** `true` (all TSO-OFF wire frames `<= 1,514 B`)

> **Caveat:** In the in-process loopback harness, the mock NIC oracle (`nic_segment_tso`) performs software TCP segmentation and checksum calculation *inside* the timed loop for TSO ON as well, so CPU cost between TSO ON and TSO OFF appears nearly equal (~`0.94×`) even though TSO ON submits **`22.50×` fewer** upstream descriptors/frames. Hardware NIC TSO throughput is measured in `IT09b-benchmarks-snp`.

### Row 7 — Sub-Minute Agent Checkpoint (`it09a_row7_checkpoint_s3_tls_and_pin`)

Real `SnapFs` TXG commit + send hold + `SnapAck` + `CheckpointStreamer` (`send` full & incremental) + `CheckpointPublisher` AEAD packfiles + real `CK10` `S3ObjectStore` (real AWS SigV4 over live `rustls` TLS 1.3 loopback against in-process S3 HTTP/1.1 mock implementing `PUT`, multipart `?uploads` + part `PUT` + `CompleteMultipartUpload`, `GET`, `HEAD`, `ETag`, and `x-amz-checksum-sha256`) + `PinBatcher` / `MockCoordinator` `PinRoots`.

Observed S3 TLS 1.3 activity: `puts=5`, `multipart_init=1`, `multipart_parts=33`, `multipart_complete=1`, `gets=1`, `heads=7`, `sigv4_verified=48`, `bytes_uploaded=70,433`.

| Scenario | Guest Pause (`SnapFS` TXG + hold + `SnapAck`) | S3 Upload Completion (send + AEAD + TLS 1.3 SigV4) | Pin Completion (**mock-coordinator**) |
| :--- | :--- | :--- | :--- |
| Full checkpoint (`65,536 B` incompressible) | **`0.107 ms`** | **`40.242 ms`** | **`0.014 ms`** *(mock-coordinator)* |
| Incremental checkpoint (`8,192 B` delta) | **`0.141 ms`** | **`4.942 ms`** | **`0.012 ms`** *(mock-coordinator)* |
| 64-agent batched `PinRoots` (`pinned = 64`) | — | — | **`0.067 ms`** *(mock-coordinator)* |

## 4. Reproducing

```bash
./scripts/run-benchmarks-it09a.sh
# Optional: re-run live QEMU TCG build suite (slow without /dev/kvm)
./scripts/run-benchmarks-it09a.sh --with-qemu-lx32
```

Default fast debug-mode CI checks (both `< 5s`):

```bash
CARGO_BUILD_JOBS=2 cargo test --locked -p partition0-io --test it09a_benchmarks
CARGO_BUILD_JOBS=2 cargo test --locked -p linux-abi --test it09a_workload_benchmarks
```
