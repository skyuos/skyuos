# skyuos Implementation Task and PR Plan

**Status:** Draft v1

**Date:** December 2026

**Source:** [skyuos design document](skyuos-design.md), Draft v6

This plan breaks the Draft v6 design into 169 tasks. Each task is one pull request, sized to be reviewed in one sitting. The tasks are grouped into 11 tracks that can proceed in parallel, and every dependency between tasks is listed in the tables and drawn in the diagrams of §3.

The design document remains the specification. This plan decides only the order of the work and where each pull request begins and ends.

## 1. Conventions

### 1.1 Branches and pull requests

* **One task, one pull request.** A pull request implements exactly one row of a table in §3.
* **Branch name:** `<agent>/<task-id>-<short-description>`.
  * `<agent>` is the lowercase name of the coding agent or person doing the work, for example `claude`, `gemini`, or `codex`.
  * `<task-id>` is the ID from this plan, written exactly as it appears here, for example `FS02`.
  * `<short-description>` is lowercase kebab-case. The first column of every table gives `<task-id>-<short-description>` ready to use.
  * Example: `claude/FS02-blkptr-codec`.
* **Pull request title** starts with the task ID, for example `FS02: 64-byte BlkPtr codec`.
* **Starting a task.** A task can start once every task in its *Depends on* column has merged to `main`. Search open pull requests and branches for the task ID first, then open a draft pull request early so that others can see the task is taken.
* **Finishing a task.** The row's scope is implemented, the tests it names are in the same pull request, and CI passes. Each row cites the design sections that specify it.
* **Rows marked †** settle a point the design leaves open (§4). Their pull request also amends `docs/skyuos-design.md`.
* **Splitting a task.** If a task outgrows size L, split it into `FS08a`, `FS08b`, and so on, and update this file in the first of those pull requests. A new task takes the next free number in its band.
* **Status** lives in GitHub, not in this file. Searching pull requests for a task ID shows whether it is open or merged.

### 1.2 Reading the tables and diagrams

**Size** is the expected diff, counting tests and proofs:

| Size | Changed lines |
| :--- | :--- |
| S | up to about 300 |
| M | about 300–700 |
| L | about 700–1,200 |

**Number bands** show what kind of task an ID is:

| Band | Kind | Diagram shape |
| :--- | :--- | :--- |
| 01–29 | Implementation, with its unit tests | Rectangle |
| 30–39 | Test suites and integration, with no production code | Rounded box |
| 40–49 | Proofs and model checking | Hexagon |

In each track's diagram, an arrow points from a task to a task that depends on it. A dashed node is a dependency in another track. The tables are authoritative; if a diagram and a table disagree, fix the diagram.

## 2. Tracks, milestones, and where to start

### 2.1 Tracks

| Prefix | Track | Crates | Design phase (§9) | Tasks |
| :--- | :--- | :--- | :--- | :--- |
| WS | Workspace and shared ABI | `hv-abi`, CI | — | 7 |
| FR | Guest frame | `frame-api`, `frame-mock`, `ostd-hv` | 2 | 6 |
| FS | SnapFS | `snapfs-core`, `snapfs-sim`, `snapfs-tools` | 1 | 37 |
| VG | Guest virtio drivers | `virtio-guest` | 2 | 6 |
| HV | Micro-hypervisor | `cvm-hv` | 2 | 34 |
| IO | Partition 0 data plane | `p0-frame`, `p0-vaes`, `partition0-io` | 3 | 18 |
| CK | Checkpoint publication | `ckpt-types`, `partition0-io` | 3 | 14 |
| KM | Attestation and keys | `partition0-io` | 3 | 5 |
| NET | Guest networking | `net-core` | 3 | 4 |
| LX | Linux ABI and agent kernel | `linux-abi` | 3 | 25 |
| IT | Integration and benchmarks | all | 2–3 | 13 |

The diagram below shows how the tracks feed the milestones. It is a summary. An arrow between two tracks means that some task in the second depends on some task in the first, not that the first track must finish before the second starts. An arrow into a milestone means the milestone needs tasks from that track or milestone. Some cross-track dependencies are left out, and so are the proof tasks (band 40–49): FS40 and HV40 feed M1 and M2, and the rest feed M7. §3 has every dependency.

```mermaid
flowchart LR
    WS["WS<br/>Workspace, shared ABI"]
    FR["FR<br/>Guest frame"]
    FS["FS<br/>SnapFS"]
    VG["VG<br/>Guest virtio drivers"]
    HV["HV<br/>cvm-hv"]
    IO["IO<br/>Partition 0 data plane"]
    CK["CK<br/>Checkpoint publication"]
    KM["KM<br/>Attestation, keys"]
    NET["NET<br/>Guest networking"]
    LX["LX<br/>Linux ABI, agent kernel"]

    M1(["M1<br/>SnapFS on host"])
    M2(["M2<br/>Hypervisor conformance"])
    M3(["M3<br/>First agent boot"])
    M4(["M4<br/>Agent workloads"])
    M5(["M5<br/>Checkpoint, restore, fork"])
    M6(["M6<br/>Confidential VMs"])
    M7(["M7<br/>Verified and measured"])

    WS --> FR & FS & HV & KM
    FR --> VG & IO & LX
    FS --> M1 & CK & LX
    VG --> NET & M2
    HV --> M2 & M6
    IO --> M2 & CK
    M1 & M2 & LX --> M3
    NET --> M4
    M3 --> M4 & M5 & M6
    CK --> M5
    KM --> CK & M6
    M4 & M5 & M6 --> M7
```

### 2.2 Milestones

Every task belongs to the earliest milestone that needs it. The *Milestone* column in §3 gives that assignment.

Proofs do not wait for M7. The two Verus model tasks, FS40 and HV40, are gates for M1 and M2, so each model exists while most of `snapfs-core` and `cvm-hv` is still being written, and code that Verus cannot handle is found early. Every other task in band 40–49 is assigned to M7 because that is when all of them must be complete, but each one starts as soon as its dependencies merge.

| Milestone | Reached when | Gate tasks | Tasks |
| :--- | :--- | :--- | :--- |
| **M0: Foundations** | The workspace builds, CI and the verification toolchain run, and the shared ABI and host mock frame exist. | WS02, WS03, WS06, FR02 | 9 |
| **M1: SnapFS on host** | The SnapFS implementation and its Phase 1 test suites pass in userspace, and the Verus pool model exists. | FS28, FS31, FS32, FS34, FS40 | 36 |
| **M2: Hypervisor conformance** | The conformance guest passes on `cvm-hv` under QEMU, the guest virtio drivers work against the Partition 0 backends on a host, and the Verus partition model exists. | HV30, HV40, IT01 | 31 |
| **M3: First agent boot** | `cvm-hv` boots Partition 0 and one agent on a plain VM, and the agent runs a binary from its encrypted SnapFS root, with its output on the host console. | IT02 | 19 |
| **M4: Agent workloads** | 64 agents run together; networking and durability hold under injected faults; Python, Node.js, and build workloads run. | IT03, IT04, IT05, LX31c, LX32 | 21 |
| **M5: Checkpoint, restore, fork** | An agent is checkpointed, restored, resumed, and forked through the full publication protocol. | IT06a, IT06b, CK10, CK13, CK30 | 19 |
| **M6: Confidential VMs** | The stack boots on SEV-SNP and TDX, DEKs are released only against attestation, and no agent output reaches the host. | IT07a, IT07b, IT08a, IT08b | 10 |
| **M7: Verified and measured** | Every proof and model-checking task is complete, and the §7.2 workload matrix is measured on the 64-agent layout. | IT09a, IT09b and every other task in band 40–49 | 20 |
| **M8: Bare metal** | `cvm-hv` boots on bare metal with a static IOMMU. | HV26 | 2 |

### 2.3 Where to start

WS01 has no dependencies and lands first. Once it merges, 7 tasks are ready at once: WS02–WS04, FS01, HV01, CK01, CK02.

Two chains of similar length lead to the first agent boot (M3), so work on both should begin at once:

* **SnapFS and the kernel** (14 tasks): WS01 → FS01 → FS02 → FS04 → FS07 → FS08 → FS09 → FS11 → FS14 → LX06 → LX07 → LX08 → LX18 → IT02.
* **The hypervisor** (13 tasks): WS01 → WS04 → WS05 → HV02 → HV04 → HV06 → HV07 → HV11 → HV15 → HV16 → HV17 → HV18 → IT02.

The longest chain in the whole plan has 20 tasks and runs through the checkpoint pipeline: WS01 → FS01 → FS02 → FS04 → FS07 → FS08 → FS09 → FS11 → FS12 → FS20 → FS21 → FS22 → CK05 → CK06 → CK07 → CK08 → CK12 → CK11 → IT06a → IT09a (followed by silicon measurement in IT09b and bare-metal checkpoint integration in IT06b).

## 3. Task tracks

### 3.1 WS: Workspace and shared ABI

Everything else builds on these tasks. WS01 lands first. WS04–WS06 fix the constants and layouts that `cvm-hv`, `ostd-hv`, and Partition 0 must agree on, so they come before any code on either side of the hypercall boundary.

```mermaid
flowchart TD
    WS00["WS00<br/>Task and PR plan"]
    WS01["WS01<br/>Cargo workspace"]
    WS02["WS02<br/>CI: lint and test"]
    WS03["WS03<br/>CI: Verus and Kani"]
    WS04["WS04<br/>Agent hypercall ABI"]
    WS05["WS05<br/>Shared pages, arena map"]
    WS06["WS06<br/>Partition 0 interface ABI"]
    WS01 --> WS02
    WS01 --> WS03
    WS01 --> WS04
    WS04 --> WS05
    WS04 --> WS06
    classDef ext stroke-dasharray: 4 3
```

| Task | Scope and exit test | Depends on | Size | Milestone | Design |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `WS00-task-pr-plan` | This document. | — | S | M0 | §9 |
| `WS01-cargo-workspace` | Root workspace, pinned toolchain, and an empty crate for every workspace member: `hv-abi`, `frame-api`, `frame-mock`, `ckpt-types`, `snapfs-core`, `snapfs-sim`, `snapfs-tools`, `virtio-guest`, `net-core`, `linux-abi`, `ostd-hv`, `cvm-hv`, `p0-frame`, `p0-vaes`, and `partition0-io`. Sets `#![no_std]` and `#![forbid(unsafe_code)]` where §4.3 requires them. `cargo build` and `cargo test` pass. | — | S | M0 | §4, §4.3 |
| `WS02-ci-lint-test` | GitHub Actions for `fmt`, `clippy -D warnings`, and `cargo test`, plus a check that fails when `unsafe` appears in any crate other than `cvm-hv`, `ostd-hv`, `p0-frame`, and `p0-vaes`. | WS01 | S | M0 | §4.3 |
| `WS03-ci-verus-kani` | Pinned Verus and Kani versions, a `verify` CI job, and one placeholder proof and one harness that pass. Documents the local commands. | WS01 | S | M0 | §4.3 |
| `WS04-hv-abi-hypercalls` | † `hv-abi`: the eight `HvCall` numbers and their register convention, `MmuOp`, `MmuProgress`, `ProtFlags`, status codes, `PAGE_SIZE`, and `MMU_WORK_BUDGET`. Size and offset tests pin every `#[repr(C)]` layout. | WS01 | S | M0 | §3.2 |
| `WS05-hv-abi-shared-pages` | † `hv-abi`: the 64-byte `VcpuSharedState`, the four event bits, the boot-info page (`ram_len`, segment bounds, IPv4 config, `ext_mtu`, `ext_mss`, `hold_reserve_blocks`, TSC scale, `init` command line), the `[STATIC_DMA_ARENA]` layout (rings, `MmuOp` staging array, snapshot control queue, console ring), and byte codecs for `SnapAck`, `SnapRelease`, and `SnapRevoke`. | WS04 | M | M0 | §3.1, §4.2, §5, §6.3 |
| `WS06-hv-abi-p0-interface` | † `hv-abi` types for the Partition 0 privileged interface: attestation report request, event injection, bounce I/O submission, `SnapCommitAck` delivery, partition slot reset and reload, and console output. The console output call exists only under the `test-console` build feature, which is off by default and which no confidential launch profile enables, because the host is untrusted (§8). | WS04 | S | M0 | §3.2, §8 |

### 3.2 FR: Guest frame

The traits and the host mock (FR01, FR02) come first, so that `virtio-guest`, `net-core`, and `linux-abi` can be built and tested under `cargo test` before `cvm-hv` exists. FR03–FR05 are the real frame, `ostd-hv`, which the design budgets at about 850 lines of `unsafe` Rust.

```mermaid
flowchart TD
    WS05(["WS05"]):::ext
    WS03(["WS03"]):::ext
    FR01["FR01<br/>Frame traits"]
    FR02["FR02<br/>Host mock frame"]
    FR03["FR03<br/>ostd-hv boot, hypercalls"]
    FR04["FR04<br/>ostd-hv DMA, events, time"]
    FR05["FR05<br/>ostd-hv user spaces"]
    FR40{{"FR40<br/>ostd-hv proofs"}}
    WS05 --> FR01
    FR01 --> FR02
    FR01 --> FR03
    FR03 --> FR04
    FR03 --> FR05
    FR04 & FR05 & WS03 --> FR40
    classDef ext stroke-dasharray: 4 3
```

| Task | Scope and exit test | Depends on | Size | Milestone | Design |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `FR01-frame-api-traits` | `frame-api`: `VerifiedFrame`, `VmSpaceOps`, `UntypedSliceOps`, and `EventMask`, as §4.1 declares them. | WS05 | S | M0 | §4.1 |
| `FR02-frame-mock` | `frame-mock` (std): an in-process `VerifiedFrame` with simulated user address spaces, DMA region, events, and timers, so the safe crates run under `cargo test`. It enforces the real frame's limits (64-op batches, arena bounds, page-table quota). Ships a contract suite, generic over `VerifiedFrame`, that starts with quota exhaustion and partial MMU progress; HV30 runs the same suite on the real frame. | FR01 | M | M0 | §4.1, §4.2 |
| `FR03-ostd-hv-boot-hypercalls` | `ostd-hv`: kernel entry point, boot-info parsing, the three-way static GPA split, and stubs for the eight hypercalls. | FR01 | M | M2 | §3.2, §4.2 |
| `FR04-ostd-hv-dma-events-time` | Bounds-checked `DmaRegion`, atomic-swap `take_pending_events`, `evt_masked` handling, `dma_notify`, `arm_timer`, `RDTSC` clocks, `halt_until_event`, and `ack_snapshot_commit`. | FR03 | M | M2 | §4.1, §5 |
| `FR05-ostd-hv-userspace` | `VmSpaceOps`: `map_untyped`, `map_batch` (stages at most 64 ops in the arena and resumes from `MmuProgress`), `unmap`, `protect`, `run_user`, and bounds-checked `copy_user`. | FR03 | M | M2 | §3.2, §4.1 |
| `FR40-ostd-hv-proofs` | Verus and Kani: disjointness of `TypedMem`, `DmaArena`, and `UserSpace` mappings; `MmuBatch` array bounds (`count <= 64`); bounds-checked user copies. | FR04, FR05, WS03 | M | M7 | §4.3 |

### 3.3 FS: SnapFS

This track is Phase 1 of the design roadmap. The design budgets `snapfs-core` at about 4,500 lines. All of it runs in userspace harnesses over the `BlockIo` trait, so nothing here waits for the hypervisor. FS34 also needs the manifest types and mock object store from the CK track.

```mermaid
flowchart TD
    WS01(["WS01"]):::ext
    WS05(["WS05"]):::ext
    CK01(["CK01"]):::ext
    CK02(["CK02"]):::ext
    WS03(["WS03"]):::ext
    FS01["FS01<br/>BlockIo, core types"]
    FS02["FS02<br/>BlkPtr codec"]
    FS03["FS03<br/>Crash-injecting device"]
    FS04["FS04<br/>Digests, compression"]
    FS05["FS05<br/>Layout, uberblock"]
    FS06["FS06<br/>Block cache"]
    FS07["FS07<br/>Object tree read path"]
    FS08["FS08<br/>CoW write, canonical height"]
    FS09["FS09<br/>Object set, meta-dnode"]
    FS10["FS10<br/>Allocator, alloc_tree"]
    FS11["FS11<br/>TXG commit"]
    FS12["FS12<br/>Release path, deferred free"]
    FS13["FS13<br/>Directories"]
    FS14["FS14<br/>FsOps API"]
    FS15["FS15<br/>Snapshots, deadlists"]
    FS16["FS16<br/>Snapshot deletion"]
    FS17["FS17<br/>Intent log append"]
    FS18["FS18<br/>Intent log replay, tail"]
    FS19["FS19<br/>fsync, group commit"]
    FS20["FS20<br/>Send holds"]
    FS21["FS21<br/>Hold reserve, revocation"]
    FS22["FS22<br/>Guest checkpoint step"]
    FS23["FS23<br/>Stream format"]
    FS24["FS24<br/>Full send"]
    FS25["FS25<br/>Incremental send"]
    FS26["FS26<br/>recv"]
    FS27["FS27<br/>Fast-path base record"]
    FS28["FS28<br/>mkfs and image tools"]
    FS30("FS30<br/>POSIX oracle fuzzing")
    FS31("FS31<br/>Crash sequences")
    FS32("FS32<br/>Hold sequences")
    FS33("FS33<br/>send/recv tests")
    FS34("FS34<br/>Checkpoint acceptance")
    FS40{{"FS40<br/>Verus pool model"}}
    FS41{{"FS41<br/>Proof: block conservation"}}
    FS42{{"FS42<br/>Proof: crash atomicity"}}
    FS43{{"FS43<br/>Proof: send/recv"}}
    WS01 --> FS01
    FS01 --> FS02
    FS01 --> FS03
    FS02 --> FS04
    FS02 --> FS05
    FS01 --> FS06
    FS04 & FS06 --> FS07
    FS07 --> FS08
    FS08 --> FS09
    FS05 --> FS10
    FS09 & FS10 --> FS11
    FS03 & FS11 --> FS12
    FS09 --> FS13
    FS11 & FS13 --> FS14
    FS12 --> FS15
    FS15 --> FS16
    FS11 --> FS17
    FS17 --> FS18
    FS14 & FS18 --> FS19
    FS12 --> FS20
    FS20 --> FS21
    FS21 & WS05 --> FS22
    FS02 & CK01 --> FS23
    FS09 & FS23 --> FS24
    FS24 --> FS25
    FS12 & FS23 --> FS26
    FS25 & FS26 --> FS27
    FS14 --> FS28
    FS16 & FS19 --> FS30
    FS30 --> FS31
    FS16 & FS21 & FS24 --> FS32
    FS27 --> FS33
    FS22 & FS30 & FS33 & CK02 --> FS34
    FS12 & WS03 --> FS40
    FS16 & FS21 & FS40 --> FS41
    FS19 & FS40 --> FS42
    FS27 & FS40 --> FS43
    classDef ext stroke-dasharray: 4 3
```

| Task | Scope and exit test | Depends on | Size | Milestone | Design |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `FS01-blockio-core-types` | The `BlockIo` trait (batched read, write, and flush, each returning errors), block, TXG, and object ID types, and the sans-I/O `step(event) -> effects` skeleton. | WS01 | S | M1 | §4.2, §9 |
| `FS02-blkptr-codec` | 64-byte little-endian `BlkPtr` encode and decode. Rejects nonzero reserved bytes and undefined `flags` bits, and passes the §6.1 test vector. | FS01 | S | M1 | §6.1 |
| `FS03-sim-blockdev` | Test crate: a `BlockIo` with a volatile write cache, a crash at any chosen write or flush boundary, injectable write and flush errors, and seeded determinism. | FS01 | M | M1 | §9 |
| `FS04-digests-compression` | `phys_blake3` over the stored bytes; `logical_blake3` over the logical projection, with leaf and pointer-block domain separation; LZ4 with `phys_len_sectors`; all-zero leaves stored as holes. | FS02 | M | M1 | §6.1 |
| `FS05-layout-uberblock` | † Region layout and the uberblock codec (TXG, root, alloc-tree root, snapshot table, `log_replay_from`, `log_head_block`, `log_key`, checksum); 32-slot primary and mirror rings. Open picks the newest valid uberblock and never rewinds. | FS02 | M | M1 | §6.1, §6.2, §6.4 |
| `FS06-block-cache` | Fixed-capacity, array-backed Clock cache. | FS01 | S | M1 | §5 |
| `FS07-object-tree-read` | † Dnode codec (type, size, `nlevels`, generation, attributes, root pointers) and fan-out-64 traversal that verifies `phys_blake3` on every read. | FS04, FS06 | M | M1 | §6.1 |
| `FS08-cow-write-canonical-height` | CoW write, overwrite, truncate, and hole punch. Each commit grows or collapses an object to canonical height and computes both digests while rewriting parents, without reading unchanged children. | FS07 | L | M1 | §6.1 |
| `FS09-object-set-meta-dnode` | The meta-dnode holding the dnode array, object allocation and free with generation numbers, and the object-set root. | FS08 | M | M1 | §6.1, §6.3 |
| `FS10-alloc-tree` | † The on-disk `alloc_tree` and the in-memory allocatable pool. | FS05 | M | M1 | §6.2 |
| `FS11-txg-commit` | Dirty tracking and commit in the order tree blocks, `FLUSH`, uberblock, `FLUSH`. Any failed write or flush fails the volume. | FS09, FS10 | M | M1 | §6.2, §7.1 |
| `FS12-release-path` | `release(bp, freeing_txg)`: immediate reuse for a block born in `curr_txg`, otherwise `DeferredFree[txg]`, drained once that uberblock is durable. Includes the deferred-reuse crash sequence (TXGs 100, 101, 102). | FS03, FS11 | M | M1 | §6.2 |
| `FS13-directories` | † Directory object format with lookup, create, unlink, rename, and readdir. | FS09 | M | M1 | §6.3 |
| `FS14-fsops-api` | The value-passing `FsOps` surface that `linux-abi` calls: path lookup, read, write, truncate, attributes, directory operations, and `fsync` on one mounted dataset. Until FS19 lands, `fsync` commits a TXG. | FS11, FS13 | M | M1 | §4 |
| `FS15-snapshots-deadlists` | † User snapshots recorded in the uberblock with their deadlists; overwrite rule 1 appends to `Deadlist[S_latest]`. | FS12 | M | M1 | §6.2 |
| `FS16-snapshot-delete` | Rule 2: each deadlist block either takes the release path with the deleting TXG or merges into the predecessor's deadlist. | FS15 | S | M1 | §6.2 |
| `FS17-intent-log-append` | Record format (sequence number, TXG, length, keyed BLAKE3-128 MAC), a per-session `log_key` committed before the first record, group append, and the bypass for writes larger than half the ring. | FS11 | M | M1 | §6.4 |
| `FS18-intent-log-replay` | Replay from `log_head_block` at the watermark over contiguous sequence numbers with MAC checks; a slot is reused only below the durable watermark. | FS17 | M | M1 | §6.4 |
| `FS19-fsync-group-commit` | Moves `FsOps::fsync` onto the intent log: 64–256 KiB extent coalescing, coalesced `fsync`, a forced TXG commit when the ring is full, no sequence gaps, and `EIO` plus volume failure on any log or flush error. | FS14, FS18 | M | M1 | §6.4, §6.6, §7.1 |
| `FS20-send-holds` | Hold create and release. `HeldForSend` entries keep `freeing_txg`; the hold test is `bp.birth_txg <= hold.txg < freeing_txg`; at most two holds; a restart drops them. | FS12 | M | M1 | §6.2, §6.3 |
| `FS21-hold-revocation` | The `hold_reserve_blocks` cap and revocation from the oldest hold to the newest, emitting `SnapRevoke`. | FS20 | S | M1 | §6.3 |
| `FS22-checkpoint-step` | On `EV_SNAP_DOORBELL`: commit, place the hold, emit `SnapAck`. Acknowledges `skipped` when two holds are outstanding, and applies `SnapRelease`. | FS21, WS05 | S | M1 | §6.3 |
| `FS23-stream-format` | Stream header and the `OBJECT`, `FREEOBJECTS`, `WRITE`, and `FREE` record codecs. The header's base field uses the `ManifestId` type from `ckpt-types`. | FS02, CK01 | S | M1 | §6.3 |
| `FS24-send-full` | Full send from a root `BlkPtr`, verifying `phys_blake3` on every read and never reading the uberblock ring. | FS09, FS23 | M | M1 | §6.3 |
| `FS25-send-incremental` | Birth-TXG pruning, replace-by-generation, `FREE` for holes in rewritten pointer blocks and dnode root pointers, `FREEOBJECTS`, and the meta-dnode `OBJECT`. | FS24 | M | M1 | §6.3 |
| `FS26-recv` | Header and base checks; applies records through the normal write path in one TXG; frees by `size` and by `nlevels` span through the release path; replace semantics; discards the TXG if the logical digest differs. Tests replace an object and then fail the digest check, or crash before the new uberblock is durable; the old root must read back intact. | FS12, FS23 | L | M1 | §6.2, §6.3 |
| `FS27-base-record` | The per-agent base record: set on a pin or a `recv` with the local TXG, cleared on rollback or branch switch, and never taken from `sender_txg`. | FS25, FS26 | S | M1 | §6.3 |
| `FS28-snapfs-tools` | Host tools: `mkfs`, build an image from a directory tree, and a verifying tree walk. | FS14 | M | M1 | §5 |
| `FS30-posix-oracle-fuzz` | An in-memory POSIX oracle and differential fuzzing of file, directory, and snapshot mutations, with a crash at every write and flush boundary. | FS16, FS19 | L | M1 | §9 |
| `FS31-crash-sequences` | Fixed sequences: intent-log wrap on a tiny ring, flush ordering, and forged and gapped log records. | FS30 | M | M1 | §6.4, §9 |
| `FS32-hold-sequences` | Fixed sequences: older hold against snapshot deletion, two-hold revocation, overlapping hold release, and drain under a chain of overlapping holds. After the deletion, a full send from the held root must verify and return the original contents before the hold is released. | FS16, FS21, FS24 | M | M1 | §6.2, §9 |
| `FS33-send-recv-tests` | Object-lifecycle incrementals, a large `sender_txg`, placement independence, base-mismatch rejection, and sibling fallback. | FS27 | M | M1 | §6.3, §9 |
| `FS34-checkpoint-acceptance` | Pause `send` mid-stream, wrap the 32-slot ring with overwrites, crash at each boundary, then restore every published checkpoint from the mock store and compare logical digests. | FS22, FS30, FS33, CK02 | M | M1 | §9 |
| `FS40-verus-pool-model` | Verus model of pool state: the on-disk set partition, the in-memory split of `FreeAllocTree`, and the tree-to-block refinement skeleton. | FS12, WS03 | M | M1 | §4.3, §6.2 |
| `FS41-proof-block-conservation` | No leaks, and no reuse of a block reachable from the recovery root, a send hold, or a snapshot. | FS16, FS21, FS40 | L | M7 | §6.2, §9 |
| `FS42-proof-crash-atomicity` | Atomic uberblock-ring recovery and exactly-once intent-log replay, including log wrap. | FS19, FS40 | L | M7 | §6.4, §9 |
| `FS43-proof-send-recv` | `L(recv(R, send(A, B))) = L(B)` when `L(R) = L(A)` and `A` is a verified ancestor of `B`; canonical tree height. | FS27, FS40 | L | M7 | §6.3, §9 |

### 3.4 VG: Guest virtio drivers

The design budgets `virtio-guest` at about 1,000 lines. The drivers are built against the mock frame and meet the Partition 0 backends in IT01.

```mermaid
flowchart TD
    FR02(["FR02"]):::ext
    FS01(["FS01"]):::ext
    WS03(["WS03"]):::ext
    VG01["VG01<br/>Split ring core"]
    VG02["VG02<br/>EVENT_IDX, guest side"]
    VG03["VG03<br/>virtio-blk driver"]
    VG04["VG04<br/>virtio-net driver"]
    VG40{{"VG40<br/>Kani: ring safety"}}
    VG41{{"VG41<br/>Verus: ring progress"}}
    FR02 --> VG01
    VG01 --> VG02
    VG02 & FS01 --> VG03
    VG02 --> VG04
    VG03 & VG04 & WS03 --> VG40
    VG02 & WS03 --> VG41
    classDef ext stroke-dasharray: 4 3
```

| Task | Scope and exit test | Depends on | Size | Milestone | Design |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `VG01-split-ring-core` | 256-slot split ring over `UntypedSliceOps` with a descriptor free list, `idx & 0xFF` indexing, and the pinned feature set with no fallback. | FR02 | M | M2 | §5 |
| `VG02-event-idx` | Publish `avail.idx`, fence, read `avail_event`; and the `used_event` re-check before halting. | VG01 | S | M2 | §7.1 |
| `VG03-blk-driver` | `BlockIo` over `virtio-blk`: batched reads, writes, and `FLUSH`; `IOERR` mapping; `VIRTIO_BLK_F_FLUSH` required. | VG02, FS01 | M | M2 | §5, §7.1 |
| `VG04-net-driver` | 64 KiB Rx and Tx tokens carrying `virtio_net_hdr`, and the four offload feature bits. | VG02 | M | M2 | §5, §7.1 |
| `VG40-kani-ring-harnesses` | Kani: descriptor index safety and no double free. | VG03, VG04, WS03 | S | M7 | §4.3 |
| `VG41-verus-ring-progress` | Verus: free-list and ring progress; no lost wakeup, including one descriptor published during the device's poll-to-sleep transition. | VG02, WS03 | M | M7 | §4.3, §7.1 |

### 3.5 HV: Micro-hypervisor

The design budgets `cvm-hv` at 3,500–5,000 lines. The plain-VM path comes first (HV01–HV19), then SEV-SNP and TDX behind the default `tee` feature (HV20–HV24), then bare metal (HV25, HV26). HV02 and HV03 are pure logic with host tests; from HV04 on, tests run under QEMU.

```mermaid
flowchart TD
    WS01(["WS01"]):::ext
    WS05(["WS05"]):::ext
    WS04(["WS04"]):::ext
    WS06(["WS06"]):::ext
    FR02(["FR02"]):::ext
    FR04(["FR04"]):::ext
    FR05(["FR05"]):::ext
    WS03(["WS03"]):::ext
    HV01["HV01<br/>Boot, QEMU harness"]
    HV02["HV02<br/>Static partition map"]
    HV03["HV03<br/>Page-table core"]
    HV04["HV04<br/>Entry area, per-core roots"]
    HV05["HV05<br/>SMP bring-up"]
    HV06["HV06<br/>SYSCALL trampoline"]
    HV07["HV07<br/>Exceptions, IST handlers"]
    HV08["HV08<br/>Partition address spaces"]
    HV09["HV09<br/>ELF loader, CPL3 entry"]
    HV10["HV10<br/>Context switch"]
    HV11["HV11<br/>Scheduler, host quantum"]
    HV12["HV12<br/>MmuMap"]
    HV13["HV13<br/>MmuUnmap, MmuBatch"]
    HV14["HV14<br/>RunUserAsid"]
    HV15["HV15<br/>Events, timer, halt"]
    HV16["HV16<br/>DmaNotify routing"]
    HV17["HV17<br/>P0 call gate, injection"]
    HV18["HV18<br/>L0_SWIOTLB bounce I/O"]
    HV19["HV19<br/>Partition lifecycle"]
    HV20["HV20<br/>SEV-SNP boot, #VC"]
    HV21["HV21<br/>SNP attestation"]
    HV22["HV22<br/>TDX boot, #VE"]
    HV23["HV23<br/>TDX report, quote"]
    HV24["HV24<br/>Measured P0 image"]
    HV25["HV25<br/>UEFI/ACPI loader"]
    HV26["HV26<br/>Static IOMMU"]
    HV30("HV30<br/>Hypercall conformance")
    HV40{{"HV40<br/>Verus model, disjointness"}}
    HV41{{"HV41<br/>Proof: PTE confinement"}}
    HV42{{"HV42<br/>Proof: MMU bounds"}}
    HV43{{"HV43<br/>Proof: entry and return"}}
    HV44{{"HV44<br/>Proof: context, quantum"}}
    HV45{{"HV45<br/>Proof: shared pages; Kani"}}
    HV46{{"HV46<br/>Proof: P0 gate, lifecycle"}}
    WS01 --> HV01
    WS05 --> HV02
    WS04 --> HV03
    HV01 & HV02 & HV03 --> HV04
    HV04 --> HV05
    HV04 --> HV06
    HV06 --> HV07
    HV04 --> HV08
    HV06 & HV08 --> HV09
    HV06 --> HV10
    HV05 & HV07 & HV10 --> HV11
    HV09 --> HV12
    HV12 --> HV13
    HV07 & HV10 & HV12 --> HV14
    HV11 --> HV15
    HV15 --> HV16
    HV14 & HV16 & WS06 --> HV17
    HV17 --> HV18
    HV17 --> HV19
    HV18 --> HV20
    HV20 --> HV21
    HV18 --> HV22
    HV22 --> HV23
    HV09 --> HV24
    HV05 --> HV25
    HV18 & HV25 --> HV26
    HV13 & HV17 & FR02 & FR04 & FR05 --> HV30
    HV02 & HV03 & WS03 --> HV40
    HV13 & HV40 --> HV41
    HV41 --> HV42
    HV20 & HV22 & HV40 --> HV43
    HV11 & HV40 --> HV44
    HV20 & HV22 & HV40 --> HV45
    HV19 & HV41 & HV44 --> HV46
    classDef ext stroke-dasharray: 4 3
```

| Task | Scope and exit test | Depends on | Size | Milestone | Design |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `HV01-boot-qemu-harness` | PVH boot into 64-bit mode, serial console, panic handler, and a QEMU test runner in CI. | WS01 | M | M2 | §2.2 |
| `HV02-static-partition-map` | Static partition config: 2 MiB-aligned HPA slices, DMA sub-slices, core pinning, the agent-to-worker routing table, and the page-table frame pool with per-agent quotas. Boot rejects overlapping slices. | WS05 | M | M2 | §3.1, §3.3, §7.3 |
| `HV03-page-table-core` | Host-testable four-level table code: 4 KiB leaf map, unmap, and protect; intermediate tables allocated and freed against a quota; 2 MiB leaves for static mappings. | WS04 | M | M2 | §3.2, §7.3 |
| `HV04-entry-area-core-roots` | Per-core GDT, IDT, TSS, `hv_cr3[c]`, and the entry-area subtree at `ENTRY_AREA_VA`, holding the trampoline, metadata page, entry stack, and IST stacks. | HV01, HV02, HV03 | M | M2 | §3.3 |
| `HV05-smp-bringup` | AP startup, share-nothing per-core state, LAPIC timer setup, and one thread per core (`nosmt`). | HV04 | M | M2 | §3.1, §8 |
| `HV06-syscall-trampoline` | `LSTAR` and `IA32_FMASK` setup, entry with no `SWAPGS`, the `CR3` switch, hypercall dispatch, checked `SYSRET`, and `IRETQ` resume. | HV04 | M | M2 | §3.3 |
| `HV07-exception-ist-handlers` | Exception routing, and IST handlers for `#NMI`, `#DB`, `#DF`, and `#MC` that save and restore `CR3`, copy their frame to the private stack, and raise nothing before the copy. | HV06 | M | M2 | §3.3 |
| `HV08-partition-address-spaces` | Kernel-ASID roots with static 2 MiB leaves (4 KiB for `[KERNEL_TYPED_MEM]`), Partition 0 roots that map every DMA arena, up to 63 user-ASID roots with PCIDs, and the entry area linked into every root. | HV04 | M | M2 | §3.3, §7.3 |
| `HV09-elf-loader` | Validates and copies 64-bit ELF segments into partition RAM, writes the boot-info page, and enters `CPL3`. | HV06, HV08 | S | M2 | §3.1, §5 |
| `HV10-context-switch` | Saves and restores GPRs, `FSBASE`/`GSBASE`, and `XSAVE` state per partition, and clears the entry and IST stacks before a switch. | HV06 | M | M2 | §3.3 |
| `HV11-scheduler-host-quantum` | Per-core round-robin with a 2 ms quantum that `evt_masked` and `SetTimer` cannot postpone. Preemption delivers no guest event. | HV05, HV07, HV10 | M | M2 | §4.2 |
| `HV12-mmu-map` | `MmuMap` with the `gpa < ram_len` check, `U/S = 1`, `vaddr` below $2^{47}$, `asid = 0` rejected, `ENOMEM` when the quota is exhausted, and one `INVPCID`. | HV09 | S | M2 | §3.2 |
| `HV13-mmu-unmap-batch` | `MmuUnmap` and `MmuBatch` under the 64-unit budget with `MmuProgress`, copy-before-validate, and one `INVPCID` per call. | HV12 | M | M2 | §3.2 |
| `HV14-run-user-asid` | Copies and checks the register frame, enters the user ASID, and returns to the kernel ASID on an L2 `SYSCALL`, a `#PF`, or any unmasked event. | HV07, HV10, HV12 | M | M2 | §3.2, §3.3 |
| `HV15-events-timer-halt` | Maps `VcpuSharedState`; `SetTimer` and `EV_TIMER`; `PollOrHalt` as `CLI`, check, `STI; HLT`; paravirtual clock parameters. | HV11 | M | M2 | §3.2, §5, §7.1 |
| `HV16-dma-notify` | Sets the serving worker's pending bit, fences, reads that worker's `poll_active`, and sends an IPI only when it reads 0. | HV15 | S | M2 | §3.2, §7.1 |
| `HV17-p0-interface-events` | The Partition 0 call gate with a caller check, event injection that interrupts an agent running user code, `SnapCommitAck` delivery, and, only under `test-console`, console output to the serial port. A QEMU test injects an unmasked event into a running user ASID and checks that control returns to the kernel ASID with the event pending. | HV14, HV16, WS06 | M | M2 | §3.2 |
| `HV18-bounce-io` | † The `L0_SWIOTLB` arena, bounce I/O submission for Partition 0, and the upstream virtio transport. | HV17 | L | M3 | §3.2, §3.3 |
| `HV19-partition-lifecycle` | † Scrub, reload, and restart of a static partition slot at Partition 0's request. | HV17 | M | M4 | §2.1, §5 |
| `HV20-snp-boot-vc` | SEV-SNP: `PVALIDATE` at boot, the GHCB protocol, `#VC` on its IST stack, and the shared RMP attribute only on `L0_SWIOTLB`. Behind the default `tee` feature. | HV18 | L | M6 | §2.2, §3.3 |
| `HV21-snp-attestation` | SNP report requests over the VMPCK channel, for Partition 0 only, with domain-tagged `REPORT_DATA`. | HV20 | M | M6 | §8.1 |
| `HV22-tdx-boot-ve` | TDX: `TDCALL`, `#VE` on its IST stack, and the shared-GPA bit only on `L0_SWIOTLB`. | HV18 | L | M6 | §2.2, §3.3 |
| `HV23-tdx-report-quote` | `TDG.MR.REPORT` and the `GetQuote` relay, for Partition 0 only. | HV22 | M | M6 | §8.1 |
| `HV24-measured-p0-image` | The Partition 0 image is part of the measured launch image and is loaded only from there. | HV09 | S | M6 | §8.1 |
| `HV25-uefi-acpi-loader` | Bare metal: discard-after-boot UEFI and ACPI (`MADT`, `MCFG`, `DMAR`) loader. | HV05 | M | M8 | §2.2 |
| `HV26-static-iommu` | Bare metal: immutable boot-time VT-d and AMD-Vi tables that confine PCIe DMA to the bounce arena. | HV18, HV25 | L | M8 | §2.2, §3.3 |
| `HV30-hypercall-conformance` | A test guest on `ostd-hv` that runs the FR02 contract suite and exercises all eight hypercalls and their error paths under QEMU, including partial progress, quota exhaustion, and `SnapCommitAck` delivery to a test Partition 0. An agent's attempt to reach the Partition 0 interface is rejected. | HV13, HV17, FR02, FR04, FR05 | M | M2 | §3.2 |
| `HV40-verus-model-disjointness` | Verus ghost state for partitions and page tables, and the proof of spatial HPA disjointness. | HV02, HV03, WS03 | M | M2 | §3.3 |
| `HV41-proof-pte-confinement` | Leaf confinement for `MmuMap` and, by induction, `MmuBatch`; kernel-ASID immutability; a supervisor-only entry area in every root. | HV13, HV40 | L | M7 | §3.3 |
| `HV42-proof-mmu-bounds` | The work bound including holes, the partial-progress contract, one-ASID invalidation, and copy-before-validate. | HV41 | M | M7 | §3.2 |
| `HV43-proof-entry-return` | Every `SYSCALL` and IST entry, from the kernel ASID and from user ASIDs, reaches `hv_cr3[c]` without `GSBASE` or a nested `#VC`/`#VE`; IST handlers restore the interrupted `CR3`; every `SYSRET` sees a canonical `RIP` and sanitized `RFLAGS`. | HV20, HV22, HV40 | L | M7 | §3.3 |
| `HV44-proof-context-quantum` | GPR and `XSAVE` non-interference across switches; the host quantum preempts every partition. | HV11, HV40 | M | M7 | §3.3, §4.2 |
| `HV45-proof-swiotlb-kani` | Only `L0_SWIOTLB` frames are shared with L0; Kani harnesses for `#VC`/GHCB handling and batch bounds. | HV20, HV22, HV40 | M | M7 | §3.3, §4.3 |
| `HV46-proof-p0-gate-lifecycle` | No agent hypercall reaches the Partition 0 interface. Slot scrub and reload preserve HPA disjointness, leaf confinement, and context scrubbing while other partitions run. | HV19, HV41, HV44 | M | M7 | §3.2, §3.3, §8.1 |

### 3.6 IO: Partition 0 data plane

The design budgets `partition0-io` at 9,000–13,000 lines, shared between this track, CK, and KM. `partition0-io` itself forbids `unsafe`. The call shim into `cvm-hv` lives in `p0-frame` (IO01) and the `VAES` intrinsics in `p0-vaes` (IO08), in the same way that `ostd-hv` holds the agent kernel's `unsafe` code. IO01 also provides a host mock of the shim, so the rest of the track is built and tested without `cvm-hv`.

```mermaid
flowchart TD
    FR01(["FR01"]):::ext
    WS06(["WS06"]):::ext
    WS03(["WS03"]):::ext
    VG02(["VG02"]):::ext
    IO01["IO01<br/>P0 runtime"]
    IO02["IO02<br/>Device-side ring"]
    IO03["IO03<br/>Poll loop, sleep protocol"]
    IO04["IO04<br/>virtio-blk backend"]
    IO05["IO05<br/>Upstream block driver"]
    IO06["IO06<br/>Flush group commit"]
    IO07["IO07<br/>XTS volume crypto"]
    IO08["IO08<br/>VAES dual-check engine"]
    IO09["IO09<br/>Multi-agent harvester"]
    IO10["IO10<br/>virtio-net backend, validator"]
    IO11["IO11<br/>Upstream net, segmentation"]
    IO12["IO12<br/>L3 forwarder, egress filter"]
    IO13["IO13<br/>GRO receive"]
    IO14["IO14<br/>P0 network endpoint, TLS"]
    IO15["IO15<br/>Console drain"]
    IO40{{"IO40<br/>Kani and fuzz: parsers"}}
    IO41{{"IO41<br/>Model check: sleep protocol"}}
    IO42{{"IO42<br/>Verus: dual check, flush"}}
    FR01 & WS06 --> IO01
    IO01 --> IO02
    IO02 --> IO03
    IO02 --> IO04
    IO01 --> IO05
    IO04 & IO05 --> IO06
    IO04 --> IO07
    IO07 --> IO08
    IO03 & IO06 & IO07 --> IO09
    IO02 --> IO10
    IO10 --> IO11
    IO11 --> IO12
    IO11 --> IO13
    IO11 --> IO14
    IO02 --> IO15
    IO10 & WS03 --> IO40
    IO03 & VG02 & WS03 --> IO41
    IO06 & IO08 & WS03 --> IO42
    classDef ext stroke-dasharray: 4 3
```

| Task | Scope and exit test | Depends on | Size | Milestone | Design |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `IO01-p0-runtime` | † `p0-frame`: Partition 0 entry, the `unsafe` shim for the Partition 0 calls, arena views as `UntypedSliceOps`, and a host mock of the shim. `partition0-io`, which stays `#![forbid(unsafe_code)]`: one worker per dedicated core and the copy-then-validate helpers. | FR01, WS06 | M | M2 | §3.2, §4.3, §7.1 |
| `IO02-device-ring` | Device-side split ring over an agent arena: copy-then-validate descriptors, publish `used.idx`, fence, read `used_event`, and inject the event when it is due. | IO01 | M | M2 | §3.2, §7.1 |
| `IO03-worker-poll-sleep` | Adaptive polling with a 50 µs hot window, and the five-step poll-to-sleep transition over per-worker state. | IO02 | M | M3 | §7.1 |
| `IO04-blk-backend` | † `virtio-blk` device: request parsing, static per-agent volume extents, completion on upstream write completion, and `IOERR` propagation. | IO02 | M | M2 | §7.1 |
| `IO05-upstream-blk` | Upstream `virtio-blk` driver over bounce I/O with scatter-gather batches. Refuses a device that does not offer `VIRTIO_BLK_F_FLUSH`. | IO01 | M | M3 | §7.1 |
| `IO06-flush-group-commit` | Per-device flush group commit: wait for the covered writes, issue one upstream flush, then complete the covered guest flushes. A late flush waits for the next one, and failures reach every affected guest. | IO04, IO05 | M | M3 | §7.1 |
| `IO07-xts-volume-crypto` | XTS-AES-256 per volume (HKDF from the tenant DEK and volume ID, LBA tweak) with a scalar decrypt-and-compare check that zeroizes the key and halts on mismatch. The check is a feature that plain VMs turn off. DEKs come through a key-table trait, with a fixed-key test provider until KM03 lands. | IO04 | M | M3 | §7.1, §8 |
| `IO08-vaes-dual-check` | † `p0-vaes`: eight-block interleaved AVX-512 `VAES` encrypt-then-decrypt with an in-register compare, behind a safe interface. This is the only crate that holds the intrinsics. | IO07 | M | M7 | §4.3, §7.1 |
| `IO09-harvester` | One sweep drains pending block writes from every active agent ring and submits one coalesced scatter-gather batch per upstream device. | IO03, IO06, IO07 | M | M3 | §7.1 |
| `IO10-net-hdr-validator` | `virtio-net` device with the four `virtio_net_hdr` checks, drop on failure, and MSS clamping on SYN and SYN-ACK in both directions. | IO02 | M | M2 | §7.1 |
| `IO11-upstream-net` | Upstream `virtio-net` driver; Ethernet header with `csum_start` and `hdr_len` raised by 14; TSO pass-through when negotiated, software segmentation and checksums otherwise. | IO10 | M | M4 | §7.1 |
| `IO12-l3-forwarder` | † Per-agent L3 forwarding, upstream neighbor resolution, and the egress filter. | IO11 | M | M4 | §5, §8 |
| `IO13-gro-receive` | Coalesces in-order external TCP segments into super-segments for the guest. | IO11 | S | M4 | §7.1 |
| `IO14-p0-net-tls` | Partition 0's own TCP/IP endpoint and `rustls` client, used for the object store, coordinator, and KMS. | IO11 | M | M5 | §7.3 |
| `IO15-console-drain` | Drains each agent's console ring. Under `test-console` it forwards the bytes, tagged with the agent's ID, through the console output call; in every other build it discards them, so agent output never reaches the host. | IO02 | S | M3 | §5, §8 |
| `IO40-kani-fuzz-parsers` | Kani harnesses for ring and GSO parsing; fuzzing of `hdr_len`, `gso_size`, checksum offsets, and fragmented IPv4 against the validator. | IO10, WS03 | S | M7 | §4.3, §9 |
| `IO41-model-check-sleep` | Model check of two workers with agents routed to each, plus the agent-side `used_event` mirror. No doorbell or completion may be lost. | IO03, VG02, WS03 | M | M7 | §7.1, §9 |
| `IO42-verus-dfa-flush` | Verus: the dual-check zeroize-and-halt invariant and the flush group-commit state machine. | IO06, IO08, WS03 | M | M7 | §4.3 |

### 3.7 CK: Checkpoint publication

CK01 puts the manifest types in a leaf crate, `ckpt-types`, that `snapfs-core` also uses for the stream header. The checkpoint pipeline is written sans-I/O against the mock store and coordinator (CK02, CK03). CK10 and CK13 add the network transports, and CK11 wires the pipeline into the Partition 0 workers.

```mermaid
flowchart TD
    WS01(["WS01"]):::ext
    FS22(["FS22"]):::ext
    FS27(["FS27"]):::ext
    KM01(["KM01"]):::ext
    IO14(["IO14"]):::ext
    IO09(["IO09"]):::ext
    KM03(["KM03"]):::ext
    CK01["CK01<br/>Manifest types"]
    CK02["CK02<br/>Mock object store"]
    CK03["CK03<br/>Mock coordinator"]
    CK04["CK04<br/>Packfile format"]
    CK05["CK05<br/>Streamer"]
    CK06["CK06<br/>Publisher"]
    CK07["CK07<br/>Pin batcher"]
    CK08["CK08<br/>Writer epochs, Fork"]
    CK09["CK09<br/>Restore"]
    CK10["CK10<br/>S3 and GCS client"]
    CK11["CK11<br/>Checkpoint service"]
    CK12["CK12<br/>Coordinator attestation"]
    CK13["CK13<br/>Coordinator client"]
    CK30("CK30<br/>Pin protocol tests")
    WS01 --> CK01
    WS01 --> CK02
    CK01 --> CK03
    CK01 --> CK04
    CK04 & FS22 & FS27 --> CK05
    CK02 & CK05 --> CK06
    CK03 & CK06 --> CK07
    CK07 & KM01 --> CK08
    CK06 --> CK09
    CK02 & IO14 --> CK10
    CK09 & CK12 & IO09 & KM03 --> CK11
    CK08 --> CK12
    CK12 & IO14 --> CK13
    CK08 & CK09 --> CK30
    classDef ext stroke-dasharray: 4 3
```

| Task | Scope and exit test | Depends on | Size | Milestone | Design |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `CK01-manifest-types` | `ckpt-types` (`#![no_std]`, safe): `CheckpointManifest`, `ObjectRef`, the canonical encoding, and `ManifestId`. `snapfs-core` uses `ManifestId` in stream headers. | WS01 | S | M1 | §6.5 |
| `CK02-mock-object-store` | The `ObjectStore` trait and an in-memory mock with read-after-write consistency, reported checksums, and injectable partial uploads. | WS01 | S | M1 | §6.5 |
| `CK03-mock-coordinator` | The `Coordinator` trait and a mock with per-agent compare-and-set `PinRoots`, idempotent retry, `AcquireWriter`, `Fork`, and key-bound sessions. | CK01 | M | M5 | §6.5 |
| `CK04-packfile-format` | Per-tenant packfiles of up to 16 MiB: LZ4 extents, AES-256-GCM in 64 KiB chunks, a per-packfile HKDF key, a single-use random pack ID, and associated data of tenant, pack ID, and chunk index. Includes the index object. | CK01 | M | M5 | §7.1 |
| `CK05-streamer` | Consumes `SnapAck` (copy, then validate), chooses incremental or full from the base record, runs `send` against the agent volume, posts `SnapRelease` once staged or cancelled, and handles `SnapRevoke` and guest restart. | CK04, FS22, FS27 | L | M5 | §6.3 |
| `CK06-publisher` | Uploads packfiles, then the index, then the manifest, and confirms each checksum. Closes a tenant's packfile at 16 MiB or at the end of the tick. | CK02, CK05 | M | M5 | §6.5, §7.1 |
| `CK07-pin-batcher` | One `PinRoots` RPC per 10–50 ms tick with per-agent results, retry by manifest identity, and a base-record update on each pin. | CK03, CK06 | M | M5 | §6.5, §7.1 |
| `CK08-writer-epochs-fork` | `AcquireWriter` on resume, `Fork`, and read-only open of a checkpoint that is not the head. Requests are signed through the boot identity's signing handle (KM01), which is the `instance_key`. | CK07, KM01 | M | M5 | §6.5 |
| `CK09-restore` | Fetches and verifies a manifest chain, opens its packfiles, runs `recv` into a fresh volume, and sets the base record to the local commit TXG. | CK06 | M | M5 | §6.3, §6.5 |
| `CK10-s3-gcs-client` | `ObjectStore` over S3 and GCS: multipart `PUT` and checksum confirmation over `rustls`. | CK02, IO14 | L | M5 | §6.5 |
| `CK11-checkpoint-service` | Wires the tick, doorbell injection, streamer, publisher, and pin batcher into the Partition 0 workers. Reads volumes through the block path and takes DEKs from the key table. A test checks that the coordinator binds the same signing public key that the KMS saw, each under its own evidence tag. | CK09, CK12, IO09, KM03 | M | M5 | §6.3, §6.5, §8.1 |
| `CK12-coordinator-attestation` | An attested coordinator session under the coordinator tag. Evidence from one protocol is rejected by the other. | CK08 | S | M5 | §6.5, §8.1 |
| `CK13-coordinator-client` | † `Coordinator` over the network on an attested session. | CK12, IO14 | M | M5 | §6.5 |
| `CK30-pin-protocol-tests` | A partial upload leaves the old head; a lost pin reply retries to the same head; a fenced epoch and a wrong key are rejected; no packfile mixes tenants; destroying one DEK leaves other tenants restorable. | CK08, CK09 | M | M5 | §6.5, §9 |

### 3.8 KM: Attestation and keys

These tasks bind DEK release to the measured Partition 0 (§8.1). KM01 owns the boot identity: the signing key that the KMS sees is the `instance_key` that the coordinator binds to a writer epoch (§6.5), so both clients take it from one place. KM01–KM03 run against a mock KMS. Real hardware evidence arrives with HV21 and HV23 and is exercised over the network in IT07a/IT07b and IT08a/IT08b.

```mermaid
flowchart TD
    WS06(["WS06"]):::ext
    IO07(["IO07"]):::ext
    IO14(["IO14"]):::ext
    KM01["KM01<br/>Boot identity, REPORT_DATA"]
    KM02["KM02<br/>Mock KMS"]
    KM03["KM03<br/>KMS client, DEK table"]
    KM04["KM04<br/>KMS network transport"]
    KM05["KM05<br/>Bare-metal crypto parity"]
    WS06 --> KM01
    KM01 --> KM02
    KM02 & IO07 --> KM03
    KM03 & IO14 --> KM04
    KM03 --> KM05
    classDef ext stroke-dasharray: 4 3
```

| Task | Scope and exit test | Depends on | Size | Milestone | Design |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `KM01-boot-identity-report-data` | The Partition 0 boot identity: one HPKE recipient key pair and one signing key pair, generated once at boot and exposed as handles. `REPORT_DATA` construction for the `"skyuos/p0-kms/v1"` and `"skyuos/p0-coord/v1"` tags, an evidence container, and a verifier for test evidence. | WS06 | S | M5 | §6.5, §8.1 |
| `KM02-mock-kms` | A mock KMS that performs every check in §8.1 step 4, including nonce freshness, exporter binding, proof of possession, and the placement grant, and releases DEKs under HPKE. | KM01 | M | M5 | §8.1 |
| `KM03-kms-client-dek-table` | The KMS session under the boot identity, and DEK unwrap into the tenant DEK table, on `aws-lc-rs`. The table implements IO07's key-table trait, and a test checks that the volume codec encrypts under the released key. Meets the three §8.1 acceptance criteria against the mock over an in-memory TLS session. | KM02, IO07 | M | M5 | §7.1, §8.1 |
| `KM04-kms-transport` | The KMS session over Partition 0's TLS endpoint, with the exporter value taken from the live session. | KM03, IO14 | S | M6 | §8.1 |
| `KM05-bare-metal-crypto-parity` | Scalar blinding and bare-metal crypto backend parity for HPKE / `HpkeRecipientHandle` (migrating host handle X25519 off `x25519-dalek` and resolving the `x86_64-unknown-none` RustCrypto deviation from §4.3/§8). *(Owner-approved (2026-12-25) backend split tracked here.)* | KM03 | S | M6 | §4.3, §8, §8.1 |

### 3.9 NET: Guest networking

The design budgets `net-core` at about 2,000 lines on the `smoltcp` state machine. Risk: as far as we know, `smoltcp`'s device interface has no segmentation-offload hook. NET02 starts by confirming that against the pinned version and choosing between a patch to `smoltcp` and a wrapper around it.

```mermaid
flowchart TD
    VG04(["VG04"]):::ext
    WS03(["WS03"]):::ext
    NET01["NET01<br/>L3 interface"]
    NET02["NET02<br/>TCP GSO and GRO"]
    NET03["NET03<br/>SocketOps"]
    NET40{{"NET40<br/>Kani: packet parsers"}}
    VG04 --> NET01
    NET01 --> NET02
    NET01 --> NET03
    NET02 & WS03 --> NET40
    classDef ext stroke-dasharray: 4 3
```

| Task | Scope and exit test | Depends on | Size | Milestone | Design |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `NET01-l3-interface` | A `smoltcp` IP-medium device over the 64 KiB token trait, with address, gateway, and `ext_mtu` from the boot-info page. | VG04 | M | M4 | §5 |
| `NET02-tcp-gso-gro` | TCP super-segments of up to 64 KiB with `virtio_net_hdr` (`hdr_len`, `gso_size` at most `ext_mss`, partial checksum), the MSS advertised from `ext_mss`, and super-segment receive. | NET01 | L | M4 | §7.1 |
| `NET03-socket-ops` | Value-passing `SocketOps` for TCP and UDP with bounded socket buffers. UDP datagrams are sized from `ext_mtu`. | NET01 | M | M4 | §4, §7.1 |
| `NET40-kani-net-parsers` | Kani harnesses and property tests: panic-free parsing of 64 KiB frames with untrusted header fields. | NET02, WS03 | S | M7 | §4.3 |

### 3.10 LX: Linux ABI and agent kernel

The design budgets `linux-abi` at 8,000–10,000 lines. LX01–LX17 are built against the mock frame. LX18 links the real kernel with block storage and the console (LX19). LX15 and LX17 then add networking and checkpointing to that binary, and LX30–LX32 run real binaries after the first boot (IT02).

```mermaid
flowchart TD
    FR02(["FR02"]):::ext
    FS14(["FS14"]):::ext
    NET03(["NET03"]):::ext
    FS22(["FS22"]):::ext
    FR04(["FR04"]):::ext
    FR05(["FR05"]):::ext
    VG03(["VG03"]):::ext
    IT02(["IT02"]):::ext
    IT04(["IT04"]):::ext
    WS03(["WS03"]):::ext
    LX01["LX01<br/>Kernel loop, dispatch"]
    LX02["LX02<br/>Frame allocator"]
    LX03["LX03<br/>VM mappings, mmap"]
    LX04["LX04<br/>Page faults, CoW"]
    LX05["LX05<br/>FD table"]
    LX06["LX06<br/>File syscalls"]
    LX07["LX07<br/>File mmap, fault-around"]
    LX08["LX08<br/>execve, ELF loading"]
    LX09["LX09<br/>fork, exit, wait"]
    LX10["LX10<br/>Task scheduler, timers"]
    LX11["LX11<br/>Signals"]
    LX12["LX12<br/>futex, rseq, TLS"]
    LX13["LX13<br/>Pipes, eventfd"]
    LX14["LX14<br/>epoll"]
    LX15["LX15<br/>Sockets"]
    LX16["LX16<br/>Misc syscalls, pseudo-files"]
    LX17["LX17<br/>Checkpoint doorbell"]
    LX18["LX18<br/>Agent kernel binary"]
    LX19["LX19<br/>Console, exit status"]
    LX30("LX30<br/>LTP subset")
    LX31a("LX31a<br/>Runtime ABI prereqs")
    LX31b("LX31b<br/>Python & Node (glibc)")
    LX31c("LX31c<br/>musl, net & fpstate")
    LX32("LX32<br/>Build workloads")
    LX40{{"LX40<br/>Verus: FD, task isolation"}}
    FR02 --> LX01
    LX01 --> LX02
    LX02 --> LX03
    LX03 --> LX04
    LX01 --> LX05
    LX05 & FS14 --> LX06
    LX04 & LX06 --> LX07
    LX07 --> LX08
    LX04 & LX05 --> LX09
    LX01 --> LX10
    LX09 & LX10 --> LX11
    LX09 & LX10 --> LX12
    LX05 & LX10 --> LX13
    LX13 --> LX14
    LX14 & LX18 & NET03 --> LX15
    LX06 --> LX16
    LX18 & FS22 --> LX17
    LX08 & LX10 & LX19 & FR04 & FR05 & VG03 --> LX18
    LX05 --> LX19
    IT02 & LX11 & LX13 & LX16 --> LX30
    LX30 & LX12 & LX15 --> LX31a
    LX31a --> LX31b
    LX31b --> LX31c
    LX31b & IT04 --> LX32
    LX08 & LX12 & LX14 & WS03 --> LX40
    classDef ext stroke-dasharray: 4 3
```

| Task | Scope and exit test | Depends on | Size | Milestone | Design |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `LX01-kernel-loop` | `Task`, syscall dispatch, `errno` mapping, user-copy helpers, the run loop around `run_user`, and cooperative preemption points. | FR02 | M | M3 | §4.2, §5 |
| `LX02-frame-allocator` | Page allocator for `[USER_AND_CACHE_UNTYPED]` with reference counts. | LX01 | S | M3 | §4.2 |
| `LX03-vm-mappings` | The `VmMapping` set with `mmap`, `munmap`, `mprotect`, and `brk`; staged `MmuBatch` updates that resume from `MmuProgress`; `ENOMEM` on quota exhaustion. | LX02 | L | M3 | §5, §7.1 |
| `LX04-page-faults-cow` | Demand-zero and copy-on-write faults. | LX03 | M | M3 | §5 |
| `LX05-fd-table` | `FDTable`, open file descriptions, `dup`, `fcntl`, and `close`. | LX01 | M | M3 | §4.3 |
| `LX06-file-syscalls` | Mounts the SnapFS root. `openat`, `read`, `write`, `pread64`, `pwrite64`, `readv`, `writev`, `statx`, `getdents64`, `fsync`, and the directory syscalls over `FsOps`. | LX05, FS14 | L | M3 | §5 |
| `LX07-file-mmap-fault-around` | `MAP_PRIVATE` file mappings from the block cache, with 16-page fault-around in one `MmuBatch`. | LX04, LX06 | M | M3 | §5, §7.1 |
| `LX08-execve-elf` | Static and dynamic ELF loading, `auxv` and stack setup, and batched pre-population. | LX07 | M | M3 | §5, §7.1 |
| `LX09-fork-exit-wait` | `clone3` for processes and threads, one batch per ASID on `fork`, multi-task `exit` and `exit_group` with tear-down in bounded calls, `wait4`, and at most 63 user ASIDs. | LX04, LX05 | L | M4 | §3.2, §5 |
| `LX10-scheduler-timers` | Task run queue on one vCPU, `clock_gettime`, `nanosleep`, `EV_TIMER` preemption, and halt when idle. | LX01 | M | M3 | §4.2, §5 |
| `LX11-signals` | `rt_sigaction`, `rt_sigprocmask`, `rt_sigreturn`, `kill`, and `tgkill`. | LX09, LX10 | M | M4 | §5 |
| `LX12-futex-rseq` | `futex`, `rseq`, `set_tid_address`, robust lists, and `arch_prctl`. | LX09, LX10 | M | M4 | §5 |
| `LX13-pipes-eventfd` | `pipe2` and `eventfd2`. | LX05, LX10 | S | M4 | §5 |
| `LX14-epoll` | `epoll_create1`, `epoll_ctl`, and `epoll_pwait` over shared wait queues. | LX13 | M | M4 | §5 |
| `LX15-sockets` | Socket syscalls over `SocketOps`, integrated with `epoll`. Links `net-core` and the `virtio-net` driver into the agent kernel. | LX14, LX18, NET03 | M | M4 | §5 |
| `LX16-misc-syscalls` | `getrandom`, `uname`, identity and limit calls, `/dev/null`, `/dev/urandom`, and the `/proc` entries that runtimes read. | LX06 | M | M4 | §5 |
| `LX17-checkpoint-doorbell` | Routes `EV_SNAP_DOORBELL` to the SnapFS checkpoint step and `ack_snapshot_commit`, applies `SnapRelease`, and links this path into the agent kernel. | LX18, FS22 | S | M5 | §6.3 |
| `LX18-agent-kernel` | The agent kernel ELF: `ostd-hv`, `virtio-guest` (block), `snapfs-core`, and `linux-abi` linked together, mounting the root volume and starting `init` from the boot-info command line. LX15 and LX17 add networking and checkpointing to this binary. | LX08, LX10, LX19, FR04, FR05, VG03 | M | M3 | §4, §5 |
| `LX19-console-exit-status` | Standard streams backed by the console ring. `exit` and `exit_group` for a single task, with `init`'s exit status published to the ring exactly once; LX09 adds multi-task tear-down and `wait4`. | LX05 | S | M3 | §5 |
| `LX30-ltp-subset` | An LTP subset, selected and running in CI under QEMU. | IT02, LX11, LX13, LX16 | M | M4 | §9 |
| `LX31a-runtime-prereqs` | Runtime ABI prerequisites for Python 3.12 and Node.js 22: lazy zero-frame `PROT_NONE` reservations, startup/runtime syscalls (`getcwd`, `chdir`, `newfstatat`, `access`/`faccessat`/`faccessat2`, `readlink`/`readlinkat`, `ioctl`, `madvise`, `sched_getaffinity`, `sched_yield`, `prctl`, `capget`, `sigaltstack` with `SA_ONSTACK`, `getrusage`, `poll`/`ppoll`), `rseq` lifecycle wiring, host 5-domain suite, and bare-metal QEMU smoke suite. *(Split per §1.1, owner-approved (2026-12-25); does not complete unmodified runtime execution.)* | LX30, LX12, LX15 | M | M4 | §5, §9 |
| `LX31b-runtime-python-node-glibc` | Unmodified `glibc` builds of Python 3.12 and Node.js 22 pass 5-domain smoke suites covering files, processes, threads, timers, and sockets in QEMU over encrypted FS28 SnapFS root images (unblocks `LX32`). *(Split per §1.1, owner approval **A6** (2026-12-26).)* | LX31a | L | M4 | §5, §9 |
| `LX31c-runtime-musl-net-fpstate` | Unmodified `musl` builds of Python and Node.js, `timerfd_*`, `SigContext.fpstate` (`XSAVE`/`XRSTOR`) signal round-trip, formalizing `r9`/`r10`/`r8` XSAVE context tagging in `hv-abi`, single-page SMC `W^X` (`HV08`) tracking, live QEMU `virtio-net-pci` runtime smoke (also wired in `LX32`), **`#164` follow-ups** (coalescing adjacent `shared_anon` VMAs in `vm_mappings.rs`, charging `StreamBuf` chunk capacity rather than queued byte count in `local_socket.rs`, cross-process futex wakeups on `MAP_SHARED | MAP_ANONYMOUS`, per-AS VMA mapping-count limit, split-offset mutation test in `stream_buf_partial_commit_and_first_chunk_enobufs`, pre-existing pipes heap cap, opt-in `run-qemu-lx31b.sh` CI wiring, and transient `node22` `SIGBUS`), and **`LX32` follow-ups** (multithreaded `execve` sibling teardown, `run-qemu-lx32.sh` CI/pinning, `p0-kernel` >24-segment TSO, AB-BA `EDEADLK`). *(Owner approval **A6** (2026-12-26).)* | LX31b | M | M4 | §5, §9 |
| `LX32-runtime-builds` | `cargo build`, `gcc`, `pip install`, and `npm install` complete, fetching packages over live QEMU `virtio-net-pci` against reproducible host-local HTTP PyPI/npm/Cargo registries *(owner approval **A7** (2026-12-26))*. | LX31b, IT04 | M | M4 | §9 |
| `LX40-verus-fd-task` | Verus: FD capability isolation, deadlock-free `epoll` and `futex` wait queues, and ELF loader batch bounds. | LX08, LX12, LX14, WS03 | L | M7 | §4.3 |

### 3.11 IT: Integration and benchmarks

These tasks join the tracks. Each one is the gate for a milestone in §2.

```mermaid
flowchart TD
    VG03(["VG03"]):::ext
    VG04(["VG04"]):::ext
    IO04(["IO04"]):::ext
    IO10(["IO10"]):::ext
    HV18(["HV18"]):::ext
    HV30(["HV30"]):::ext
    LX18(["LX18"]):::ext
    IO09(["IO09"]):::ext
    IO15(["IO15"]):::ext
    FS28(["FS28"]):::ext
    HV19(["HV19"]):::ext
    LX15(["LX15"]):::ext
    NET02(["NET02"]):::ext
    IO12(["IO12"]):::ext
    IO13(["IO13"]):::ext
    FS19(["FS19"]):::ext
    LX17(["LX17"]):::ext
    CK11(["CK11"]):::ext
    HV21(["HV21"]):::ext
    HV24(["HV24"]):::ext
    KM04(["KM04"]):::ext
    HV23(["HV23"]):::ext
    LX32(["LX32"]):::ext
    IO08(["IO08"]):::ext
    CK10(["CK10"]):::ext
    IT01["IT01<br/>Virtio loopback"]
    IT02["IT02<br/>First agent boot"]
    IT03["IT03<br/>64-agent packing"]
    IT04["IT04<br/>Network end to end"]
    IT05["IT05<br/>Durability end to end"]
    IT06a["IT06a<br/>Checkpoint end to end (host)"]
    IT06b["IT06b<br/>Checkpoint bare-metal integration"]
    IT07a["IT07a<br/>SEV-SNP bring-up (sim)"]
    IT07b["IT07b<br/>SEV-SNP bring-up (hw)"]
    IT08a["IT08a<br/>TDX bring-up (sim)"]
    IT08b["IT08b<br/>TDX bring-up (hw)"]
    IT09a["IT09a<br/>Benchmarks (plain VM)"]
    IT09b["IT09b<br/>Benchmarks (SEV-SNP)"]
    VG03 & VG04 & IO04 & IO10 --> IT01
    HV18 & HV30 & LX18 & IO09 & IO15 & FS28 --> IT02
    IT02 & HV19 --> IT03
    IT02 & LX15 & NET02 & IO12 & IO13 --> IT04
    IT02 & FS19 --> IT05
    IT02 & HV19 & LX17 & CK11 --> IT06a
    IT06a --> IT06b
    IT04 & HV21 & HV24 & KM04 --> IT07a
    IT07a --> IT07b
    IT04 & HV23 & HV24 & KM04 --> IT08a
    IT08a --> IT08b
    IT03 & IT05 & IT06a & IT07a & LX32 & IO08 & CK10 --> IT09a
    IT07b & IT09a --> IT09b
    classDef ext stroke-dasharray: 4 3
```

| Task | Scope and exit test | Depends on | Size | Milestone | Design |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `IT01-virtio-loopback` | Host test that joins the `virtio-guest` drivers to the Partition 0 block and net backends over one shared arena. | VG03, VG04, IO04, IO10 | M | M2 | §7.1 |
| `IT02-first-boot` | On QEMU/KVM with `test-console`, `cvm-hv` boots Partition 0 and one agent, which runs a static binary from its SnapFS root. The binary prints a marker and exits with a known nonzero status, and both must appear on the host console. A fixture encrypts the FS28 image through the IO07 volume codec under a fixed test DEK and volume ID, and the agent mounts it through the normal read path. IT03, IT05, and IT06a reuse the fixture. | HV18, HV30, LX18, IO09, IO15, FS28 | M | M3 | §2.2 |
| `IT03-multi-agent` | 64 agents on the §7.3 core and memory layout. Restarting one agent leaves the others running. | IT02, HV19 | M | M4 | §7.3 |
| `IT04-network-e2e` | Identical TCP payloads arrive over a 1,500-byte path with upstream TSO on and off. UDP and QUIC datagrams never exceed `ext_mtu`. | IT02, LX15, NET02, IO12, IO13 | M | M4 | §7.1, §9 |
| `IT05-durability-e2e` | Injected upstream write and flush errors, and a crash between write and flush completion. Every `fsync` acknowledged through the intent log survives. | IT02, FS19 | M | M4 | §7.1, §9 |
| `IT06a-checkpoint-e2e` | Host E2E checkpoint, restore, resume with `AcquireWriter`, and `Fork` across two instances, against the mock store and coordinator plus live `CK13` TLS 1.3 loopback (per owner approval A5, 2026-12-26). | IT02, HV19, LX17, CK11 | L | M5 | §6.5, §9 |
| `IT06b-checkpoint-bare-metal` | Bare-metal checkpoint integration follow-up (per owner approval A5, 2026-12-26): `crates/p0-frame/src/bin/p0-kernel.rs:389` live `CheckpointService` + `harvest_sweep_with_checkpoints`/`WorkerContext::run_tick_hook` + `virtio-net` transport wiring; `crates/ostd-hv/src/bin/agent-kernel.rs` `BootInfo` real `lineage_id` plumbing; `crates/cvm-hv/src/bin/cvm-hv.rs` `P0Call::PartitionControl` (`0x0105`), physical HPA volatile-zeroing `PartitionSlotMemory`, synchronous remote-core `CoreTlbInvalidator` shootdown IPI, and bare-metal QEMU stop-scrub-reload-start self-test; PR `#159` open hardening items (destroyed-tenant pins and hung-device staging cap in `checkpoint_service.rs`); and eliminating full-send fallback cost on extra guest commits between ticks. | IT06a | L | M5 | §6.3, §6.5, §9 |
| `IT07a-snp-bringup-sim` | Software/QEMU-verifiable SEV-SNP bring-up without `test-console` (per owner approval A3, 2026-12-25): SEV-SNP Table 22 report parser/verifier + `TestVcekSigner`, wire v1 `EVIDENCE_KIND_SEV_SNP` KMS transport, confidential bare-metal build gate (`p0-kernel` + `cvm-hv` without `test-console`), and joined E2E simulation verifying deny/allow DEK release (`!= IT02_FIXTURE_DEK`), encrypted SnapFS mount, network marker delivery, and zero marker leakage on host console. | IT04, HV21, HV24, KM04 | M | M6 | §2.2, §8, §8.1 |
| `IT07b-snp-bringup-hw` | Silicon follow-up on real AMD EPYC SEV-SNP hardware without `test-console`: live `PVALIDATE`/`VMGEXIT`/`#VC`, hardware `VMPCK0` secrets page, AMD ARK/ASK/VCEK certificate-chain verification (plus Turin TCB layout), embedded `p0-kernel` attested KMS DEK release where the released key differs from the IT02 fixture key and the root volume stays unavailable when release is denied, encrypted root mount, network marker delivery, zero marker leakage on host console, **provisioned cloud TLS root CAs, attested coordinator sessions, and live confidential S3/GCS checkpointing**. | IT07a | L | M6 | §2.2, §8, §8.1 |
| `IT08a-tdx-bringup-sim` | Software/QEMU-verifiable TDX bring-up without `test-console` (per owner approval A3, 2026-12-25): TDX quote parser/verifier + test signer, wire v1 `EVIDENCE_KIND_TDX` KMS transport, confidential build checks, and joined E2E simulation verifying deny/allow DEK release (`!= IT02_FIXTURE_DEK`), encrypted SnapFS mount, network marker delivery, and zero marker leakage on host console. | IT04, HV23, HV24, KM04 | M | M6 | §2.2, §8, §8.1 |
| `IT08b-tdx-bringup-hw` | Silicon follow-up on real Intel TDX hardware without `test-console`: live `TDG.MR.REPORT`/`GetQuote`, Intel DCAP collateral verification, embedded `p0-kernel` attested KMS DEK release where the released key differs from the IT02 fixture key and the root volume stays unavailable when release is denied, encrypted root mount, network marker delivery, zero marker leakage on host console, **provisioned cloud TLS root CAs, attested coordinator sessions, and live confidential S3/GCS checkpointing**. | IT08a | L | M6 | §2.2, §8, §8.1 |
| `IT09a-benchmarks-plain-vm` | Reproducible host component microbenchmarks of the §7.2 workload matrix on the §7.3 64-agent layout (2 P0 workers × 32 agents, TSO ON vs OFF separately, default 5 MiB S3 part size with pause/upload/mock-pin split via `CK10` `S3ObjectStore` SigV4 + TLS 1.3 against an **in-process mock S3 server** and `MockCoordinator`, plus recorded single-agent `LX32` QEMU TCG reference; **owner approval A8, 2026-12-27**, re-confirmed by owner — devbox has 4 vCPUs, 15 GiB RAM, and no `/dev/kvm`; full 16-core / 64 GiB KVM plain-VM runs, live S3, real NVMe/EBS `fsync`, and Raft coordinator latency move to `IT09b`). | IT03, IT05, IT06a, IT07a, LX32, IO08, CK10 | M | M7 | §7.2 |
| `IT09b-benchmarks-snp` | Silicon follow-up measuring the §7.2 workload matrix on **both** a full 16-core / 64 GiB KVM plain-VM host and real AMD EPYC SEV-SNP hardware alongside the host microbenchmark baselines from `IT09a`, including **live S3 object-store upload, real NVMe/EBS `fsync`, and real coordinator Raft pin latency**, with TSO and no-TSO paths reported separately (per **owner approval A8, 2026-12-27**). Also includes a head-to-head **KVM and SEV-SNP comparison against gVisor (`runsc` `--platform=systrap` and `--platform=kvm`)** on the same host (per **separate owner confirmation, 2026-12-29**). | IT07b, IT09a | M | M7 | §7.2 |

## 4. Points the design leaves open

Planning the work showed places where the design names a mechanism without specifying it far enough to implement. Each one is assigned to a task marked † in §3. That task's pull request amends the design document, so the decision is reviewed where the rest of the design lives.

| Open point | What the design says | Settled in |
| :--- | :--- | :--- |
| Hypercall calling convention | §3.2 gives `HvCall` as a Rust enum, with no call numbers or argument registers. | WS04 |
| Partition 0 interface | §3.2 names three operations but gives no call numbers or arguments, and does not say how a `SnapCommitAck` reaches Partition 0. | WS06 |
| Partition lifecycle | §2.1 cites a 2–10 ms boot or clone into pre-validated slots, and §6.3 refers to a guest restart, but no call creates, resets, or restarts a partition. | WS06, HV19 |
| Upstream device transport | §7.1 has Partition 0 drive upstream `virtio-blk` and `virtio-net` devices through `L0_SWIOTLB`. Device discovery and the virtio transport are not specified. | HV18 |
| SnapFS on-disk formats | Only `BlkPtr` has a byte layout (§6.1). The uberblock, dnode, directory, `alloc_tree`, and deadlist need one too. | FS05, FS07, FS10, FS13, FS15 |
| Per-agent volumes | The design treats each agent's disk as one logical volume (§6, §7.1) but does not say how volumes are placed on the upstream devices. | IO04 |
| Guest addressing and egress | Every guest uses `10.0.2.2/30` (§5), and §8 names L3 egress filtering in Partition 0. Address translation and the filter policy are not specified. | IO12 |
| Standard streams and agent control | The design has no console device and no channel for starting a workload in an agent or collecting its output. The plan adds a console ring and an `init` command line, and forwards console output to the host only in the plain-VM test configuration. | WS05, WS06 |
| Partition 0's `unsafe` surface | §4.3 allows `unsafe` in `partition0-io` only for thin crypto FFI. Partition 0 also needs a call shim into `cvm-hv`, raw arena access, and `VAES` intrinsics. | IO01, IO08 |
| Coordinator wire protocol | §6.5 defines the coordinator's operations and their semantics, but not a wire format. | CK13 |

## 5. Not planned here

* **Coordinator and KMS services.** The design specifies their behavior (§6.5, §8.1) and tests against mocks (§9). This plan builds the Partition 0 clients and the mocks, not the services.
* **Variant C2 and native drivers.** The deprivileged Linux `Partition D` and native Rust NVMe and NIC drivers (§2.2) have no tasks. Bare metal therefore stops at HV26, which confines DMA to the bounce arena.
* **`ostd-cvm`.** The §4 diagram shows this larger frame for a standalone CVM per agent. The §9 roadmap does not include it.
* **Packfile garbage collection.** §7.1 states that collection works tenant by tenant but gives no mechanism.
* **An independent anchor for writer epochs.** §6.5 puts coordinator rollback out of scope.
* **Deferred by the design itself.** Large pages for user mappings (§7.3) and UDP segmentation offload (§7.1).
