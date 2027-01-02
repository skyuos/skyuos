# Technical Design Document: Full-Stack Verifiable Rust Micro-Hypervisor, MicroVM Kernel & SnapFS for Confidential Agent Workloads

**Status:** Draft v6 (Full-Stack Co-Design + Cross-Layer Batching & Packing Model; revised after reviews of Drafts v3, v4, and v5) for External Review

**Date:** December 2026

**Target Environment:** Co-Designed Separation Micro-Hypervisor (`cvm-hv`) & Paravirtualized Agent MicroVMs across Attested Confidential VMs (AMD SEV-SNP / Intel TDX), Regular Cloud VMs, and Bare-Metal Hosts

**Verification Status:** No proofs have landed yet. Where §§2–4 and §8 say that `cvm-hv`, `ostd-hv`, or a safe-Rust crate *guarantees*, *confines*, or *isolates* something, the statement is a **verification target** scheduled in §9, not an established result. Appendices A, B, and C list the changes since Drafts v3, v4, and v5.

## 1. Executive Summary

This document specifies a full-stack verifiable virtualization and storage architecture written in Rust and purpose-built for ephemeral AI agent workloads (code execution, tool sandboxing, rapid state checkpointing, and branching) running inside hardware Confidential VMs (CVMs), regular cloud VMs, or bare-metal servers.

Rather than layering microVMs atop an unverified, multi-million-line Linux host kernel, KVM module, and legacy device emulator inside the CVM boundary, the system co-designs the **in-CVM separation micro-hypervisor (`cvm-hv`)**, the **guest framekernel (`ostd-hv` + safe OS services)**, and a **single-device Copy-on-Write Merkle filesystem (`SnapFS`)** so that every component in the Trusted Computing Base (TCB) is small enough for formal verification while achieving near-native throughput via deterministic cross-layer batching:

1. **Co-Designed Separation Micro-Hypervisor (`cvm-hv`, \~3,500–5,000 LoC Rust):** Replaces the L1 Linux host kernel, KVM, and Firecracker inside the outer SEV-SNP / TDX boundary. By dropping x86 instruction/MMIO decoding, shadow page-table write-trap walkers, legacy boot modes, and virtual APIC/PIC controllers in favor of an 8-hypercall paravirtual ABI (including batched MMU updates) and static HPA memory slices, `cvm-hv` reduces Ring-0 / `VMPL0` verification to four hardware isolation invariants.

2. **Partition 0 Safe-Rust I/O, Batching & Crypto Service:** Cryptographic Data Encryption Keys (DEKs), KMS attestation clients, S3/GCS credentials, Differential Fault Analysis (DFA) dual-execution block encryption, and `SnapFS` incremental object-store streaming execute inside a dedicated `CPL3` service partition (Partition 0) pinned to dedicated physical cores. Under load, Partition 0 coalesces multi-agent block/network rings, amortizes L0 `SWIOTLB` flushes, and batches control-plane root-pinning commits.

3. **Verifiable Guest Framekernel (`ostd-hv` \~850 LoC + Safe OS Services \~16,000 LoC):** Inside each agent partition, privileged hypercall and user-space trap glue is isolated in a minimal `unsafe` Trusted Frame (`ostd-hv`), while `virtio` ring drivers, 64 KiB super-frame L3 TCP/IP networking, `SnapFS`, and the \~130-syscall Linux ABI layer are written in safe Rust (`#![forbid(unsafe_code)]`) under a run-to-completion model, in which one vCPU at a time runs the kernel.

4. **SnapFS (Single-Device ZFS-Style CoW Filesystem):** Provides `BLAKE3` Merkle-tree block integrity, atomic Transaction Group (TXG) commits, $O(1)$ snapshots via birth-TXG deadlists, and $O(\Delta)$ incremental `send`/`recv` streams over a single logical `virtio-blk` volume—omitting multi-device RAID-Z/`vdev` pool management.

## 2. System Topology & Multi-Platform Portability

Standard hardware nested virtualization (VT-x / AMD-V inside L1) is generally unavailable on cloud SEV-SNP and TDX instances because routing nested VM exits through an untrusted L0 cloud hypervisor exposes register and memory state, while hardware intra-CVM privilege slices (AMD VMPLs or Intel TD-Partitioning) only offer 3–4 partitions per CVM.

To host dozens to hundreds of isolated agent microVMs inside one outer CVM without keeping a monolithic Linux kernel in Ring 0, `cvm-hv` executes in Ring 0 (`VMPL0`) inside the CVM and multiplexes isolated `CPL3` address-space partitions—**Partition 0** (the I/O, crypto, and backup service) and **Partitions** $1 \dots N$ (individual agent microVMs, each with separate hardware `CR3` roots for its L2 guest kernel `ASID 0` and L2 guest user processes `ASID 1..K`).

```mermaid
flowchart TB
    subgraph Outer_CVM["Host / Outer Confidential VM Boundary (AMD SEV-SNP / Intel TDX / Regular VM / Bare Metal)"]
        direction TB

        subgraph Agents["CPL3 Agent MicroVM Partitions (Partitions 1..N, 1 to 4 vCPUs each)"]
            direction LR
            subgraph VM1["Partition 1: Agent MicroVM #1"]
                U1["Untrusted Agent Userspace (ASID 1..K)<br/>(glibc/musl, Python, Node, Bash)"]
                K1["Safe Rust OS Services (ASID 0)<br/>(Linux ABI, SnapFS, 64KiB L3 Net, Virtio)"]
                F1["ostd-hv Trusted Frame<br/>(~850 LoC unsafe Rust)"]
                U1 -->|L2 SYSCALL via cvm-hv LSTAR| K1 --> F1
            end

            subgraph VM2["Partition N: Agent MicroVM #N"]
                U2["Untrusted Agent Userspace (ASID 1..K)<br/>(glibc/musl, Python, Node, Bash)"]
                K2["Safe Rust OS Services (ASID 0)<br/>(Linux ABI, SnapFS, 64KiB L3 Net, Virtio)"]
                F2["ostd-hv Trusted Frame<br/>(~850 LoC unsafe Rust)"]
                U2 -->|L2 SYSCALL via cvm-hv LSTAR| K2 --> F2
            end
        end

        subgraph P0["Partition 0: CPL3 Safe-Rust I/O, Multi-Tenant Batcher & SnapFS Service (Dedicated Cores)"]
            VDev["Adaptive-Polling Virtio Backends<br/>(64KiB GSO Segmentation & Blk Coalescer)"]
            DfaAes["Vectorized VAES DFA Storage Engine<br/>(Batched Encrypt-then-Decrypt Dual Check)"]
            Streamer["Attested SnapFS Backup Streamer<br/>(S3 Packfiles + Batched Root Pinning)"]
            VDev --> DfaAes
            DfaAes -->|Immutable Uberblock @txg| Streamer
        end

        subgraph HV["Ring 0 / VMPL0: Rust Separation Micro-Hypervisor (cvm-hv, ~3.5k–5k LoC, Verification Target)"]
            MMU["Static HPA Partitioning & Batched PV-MMU<br/>(Owns all Hardware CR3 + Static IOMMU)"]
            TEE["SEV-SNP #VC / GHCB / PVALIDATE<br/>(or TDX #VE / TDCALL) & L0_SWIOTLB"]
            Sched["8-Hypercall Dispatcher, Shared Event Pages<br/>& Per-Core Share-Nothing Partition Switcher"]
        end

        F1 & F2 <-->|8-Hypercall ABI + MmuBatch| HV
        VDev <-->|Lockless EVENT_IDX Shared DMA Rings| HV
        P0 <-->|Batched Ciphertext Bounce| TEE
    end

    subgraph Untrusted["External Infrastructure (L0 Cloud Fabric / Physical Bus)"]
        L0["L0 Hypervisor or Physical NVMe/NIC Fabric"]
        ObjStore["Object Store (S3 / GCS)<br/>AEAD Content-Addressed SnapFS Packfiles"]
        Coord["Attested Control-Plane Coordinator<br/>Batched Monotonic Root Pinning (Raft/Multi-Raft)"]
    end

    TEE <-->|Batched L0_SWIOTLB I/O| L0
    Streamer <-->|TLS + AEAD Packfiles| ObjStore
    Streamer <-->|mTLS Batched Epoch Pinning| Coord
```

### 2.1 Topology Trade-Off Comparison

The metrics below represent illustrative architectural estimates; actual code footprints, spawn latencies, and syscall overheads vary across CPU generations (e.g., Zen 4/5 vs. Emerald/Granite Rapids), cloud NIC/storage fabrics, and workload profiles.

| Dimension | Option A: Standalone CVM per Agent (1 MicroVM = 1 Hardware CVM) | Option B: Nested PVM MicroVMs on L1 Linux + Firecracker | Option C: Nested Partitions on `cvm-hv` (Selected Design; Verification Target) |
| :--- | :--- | :--- | :--- |
| **In-CVM Ring-0 Privileged TCB** | \~20,000–25,000 LoC (Guest kernel + `#VC`/`#VE` + crypto in every VM). | \~Millions of LoC (Unverified L1 Linux UKI + `kvm-pvm.ko` + `dm-crypt.ko`). | **\~3,500–5,000 LoC** (`cvm-hv` in Ring 0; Verus verification target). |
| **Per-Agent `ostd` Frame TCB** | \~4,500–6,000 LoC (`unsafe` TEE exceptions, `PVALIDATE`, `SWIOTLB`). | \~800–1,200 LoC (`unsafe` PVM hypercalls + MMIO traps). | **\~800–900 LoC** (`unsafe` 8-hypercall PV ABI; zero MMIO traps). |
| **Cryptographic Key Isolation** | DEKs reside inside each agent kernel's Ring-0 memory. | DEKs isolated in L1 Linux, but exposed to any L1 Linux kernel vulnerability. | DEKs isolated in Partition 0 (`CPL3`), hardware-isolated by `cvm-hv` page tables (verification target); released only to the attested Partition 0 recipient key (§8.1). |
| **Spawn Latency & Density** | Typically \~200–500 ms boot; capped by socket hardware ASID limits. | Typically \~5–15 ms boot/clone; hundreds of agents share 1 CVM ASID. | **Typically \~2–10 ms boot/clone** into static pre-validated HPA slots; high density per CVM. |
| **Syscall & `fork`/`exec` Overhead** | Near-native (\~1%–5%). | Moderate (\~15%–40% on `fork`/`exec` storms via unbatched PVM exits). | **Low (\~6%–15% on `fork`/`exec` storms)** via \~80-cycle `LSTAR` bounce + `HvCall::MmuBatch`. |

### 2.2 Portability Across CVMs, Regular Cloud VMs, and Bare Metal

Because `cvm-hv` isolates partitions using architectural x86-64 `CR3`/`PCID` page tables rather than vendor-specific TEE partitioning primitives, the guest agent binaries (`ostd-hv` + safe OS crates) run **bit-for-bit unchanged** across three deployment substrates:

| Deployment Substrate | `cvm-hv` Ring-0 Footprint | Boot & DMA Isolation Mechanism | `Partition 0` Storage & NIC Mode |
| :--- | :--- | :--- | :--- |
| **1. Confidential VM (SEV-SNP / TDX)** | \~3.5k–5k LoC (includes `#VC`/`#VE`, GHCB/`TDCALL`, `PVALIDATE`) | Measured PVH/OVMF boot; `L0_SWIOTLB` shared-RMP bounce buffer | `virtio` (Variant C1) or deprivileged Linux `Partition D` (Variant C2); **VAES DFA dual-check ON** |
| **2. Regular Cloud VM (KVM / EC2 / GCP)** | **\~2.8k–4k LoC** (`--no-default-features` strips TEE glue) | PVH direct boot; software `L0_SWIOTLB` ring | Standard host `virtio-blk`/`net`; **DFA dual-check OFF** (recovers full \~5 GB/s/core AES-NI speed) |
| **3. Bare-Metal Server (x86-64)** | **\~4.5k–6k LoC** (adds static boot-time VT-d / AMD-Vi IOMMU pinning) | Discard-after-boot \~500-LoC UEFI/ACPI (`MADT`/`MCFG`/`DMAR`) loader; immutable IOMMU restricts PCIe DMA strictly to `Partition D` / bounce arena | Variant C2 deprivileged `Partition D` (or native Rust NVMe/NIC); share-nothing per-core `cvm-hv` schedulers |

### 2.3 Comparison with gVisor (`runsc`)

SkyuOS and [gVisor](https://gvisor.dev/) (`runsc`) address overlapping multi-tenant AI-agent workloads — executing untrusted Python, Node.js, and CLI toolchains with faster startup and a stronger syscall boundary than bare Linux containers — while making opposite architectural bets on the kernel boundary, confidential computing, storage checkpointing, and ecosystem compatibility.

| Dimension | gVisor (`runsc`: Sentry + Gofer) | SkyuOS (Option C: `cvm-hv` + Safe-Rust OS) |
| :--- | :--- | :--- |
| **Isolation & Ring-0 TCB** | Host Linux kernel (multi-million LoC, shared across sandboxes via seccomp-bpf filters) + per-sandbox Go userspace kernel (Sentry) and filesystem proxy (Gofer). | **\~3,500–5,000 LoC** Ring-0 `cvm-hv` (Verus verification target) + safe-Rust per-agent kernel (`#![forbid(unsafe_code)]` across 11 OS crates). |
| **Confidential Computing & DEK/DFA** | Relies on wrapping the whole host VM/cluster in SEV-SNP or TDX; the host Linux kernel sees decrypted guest state and keys unless separately isolated. | End-to-end measured boot into `cvm-hv` + `Partition 0`; tenant DEKs stay hardware-isolated in `Partition 0` (`CPL3`), released only against fresh attestation (§8.1), with in-register AVX-512 `VAES` DFA dual-check on disk writes. |
| **Syscall & MMU Path** | `systrap` (default; seccomp `SECCOMP_RET_TRAP` (`SIGSYS`)/stub-thread interception, no `/dev/kvm` needed) or `kvm` platform (per-exit VM transitions). | \~80-cycle `LSTAR` bounce into `ostd-hv` + batched `HvCall::MmuBatch` ($\le 64$ leaf updates) + 16-page fault-around; no legacy MMIO/EPT instruction decoding. |
| **Filesystem & Incremental Checkpointing** | Gofer (`LISAFS` / `directfs` / OCI overlay) proxying host filesystem operations. `runsc checkpoint` writes full CRIU-style state images locally; no built-in CVM-encrypted S3 delta pipeline or coordinator fencing. | CoW `SnapFS` with end-to-end `BLAKE3` Merkle verification, `Partition 0` multi-agent flush group-commit, AEAD content-addressed S3 packfiles, and epoch-fenced Raft root pinning (§6.5). |
| **Networking & Egress Control** | Go `netstack` (or `--network=host`) with standard container CNI/iptables policy. | `net-core` (`smoltcp`) + 64 KiB L3 TCP GSO/GRO super-frames + fail-closed `Partition 0` L3 egress filter rejecting metadata, RFC 1918, cross-agent, and spoofed traffic (§8). |
| **Memory Footprint & Packing** | Dynamic per-sandbox Sentry + Gofer memory: measured **`31.01 MiB` PSS** (raw `VmRSS` sum **`48.42 MiB`**, which double-counts shared `runsc` binary pages) on devbox under `runsc 20230807` `systrap`, plus shared host page cache. | Static **`32 MiB`** fixed kernel+DMA **design budget** per agent (layout-verified in §7.3; end-to-end KVM/SEV-SNP footprint measured in `IT09b`; `974 MiB` usable payload in the 64-agent / 64 GiB layout); no duplicated guest Linux page cache. |
| **Ecosystem & Maturity** | **Stronger today:** drop-in OCI / Docker / Kubernetes (`RuntimeClass`), \~280+ Linux syscalls, SMP/multi-vCPU guest support, GPU `nvproxy`, zero custom Ring-0 hypervisor, runs on standard Linux hosts immediately. | **Narrower scope:** \~130 Linux syscalls targeting agent sandboxes (Python/Node/CLI/build tools) with one vCPU, or up to four (§3.4); no GPU passthrough or general-purpose Kubernetes daemon compatibility yet; full KVM/SEV-SNP validation tracked in `IT07b`/`IT08b`/`IT09b`. |

**Reference baseline vs. head-to-head benchmarking:** On the `/dev/kvm`-absent devbox, [`docs/benchmarks-it09a.md`](benchmarks-it09a.md) §5 records a **native-CPU reference baseline** of Native Linux vs. gVisor (`runsc --rootless --platform=systrap`) via `./scripts/run-benchmarks-gvisor-ref.sh` (explicitly caveated as *not* apples-to-apples against SkyuOS `frame-mock` or QEMU TCG). True apples-to-apples KVM and SEV-SNP head-to-head benchmarking against gVisor (`systrap` and `kvm` platforms) is tracked in `IT09b-benchmarks-snp`.

## 3. Co-Designed Separation Micro-Hypervisor (`cvm-hv`)

General-purpose hypervisors (KVM + QEMU/Firecracker) exceed 100,000 LoC largely to emulate legacy x86 hardware quirks for unmodified guests. Controlling both `cvm-hv` and the guest's `ostd-hv` frame lets us replace implicit hardware traps with explicit, batched paravirtual hypercalls.

### 3.1 Co-Design Cuts Enabling Hypervisor Verification

| Hypervisor Subsystem | General-Purpose KVM + VMM (\~80k–130k LoC) | Co-Designed `cvm-hv` (\~3.5k–5k LoC) | Formal Verification Payoff |
| :--- | :--- | :--- | :--- |
| **MMIO & Instruction Decoding** | \~15,000+ LoC decoding variable-length x86 instructions on EPT/`#PF` traps to emulate `virtio-mmio` registers. | **0 LoC:** Guest invokes explicit `HvCall::DmaNotify(dev_queue_mask)` register hypercall. | Removes x86 instruction decoder and guest instruction-pointer page walks from proof scope. |
| **Virtual MMU / Shadow Paging** | \~12,000+ LoC write-protecting guest PTE frames, trapping PTE writes, and maintaining reverse maps (`rmap`). | **\~650 LoC Direct & Batched PV-MMU:** Guest calls `MmuMap`, `MmuUnmap`, or `MmuBatch`. `cvm-hv` owns all `CR3` frames exclusively. | Reduces MMU safety to a bounds check (`gpa < part.ram_len`) over a bounded loop ($\le 64$ leaf-PTE updates per call, §3.2) plus tree invariants. |
| **vCPU Boot & CPU Modes** | 16-bit Real Mode $\to$ 32-bit Protected Mode $\to$ 64-bit Long Mode, BIOS/ACPI, GDT/LDT/TSS emulation. | **\~250 LoC 64-Bit ELF Loader:** Copies validated 64-bit ELF segments into partition RAM and enters 64-bit `CPL3` directly. | Restricts architectural CPU specification to 64-bit Long Mode (`CPL3` guests, `CPL0` `cvm-hv`). |
| **Interrupts & Timers** | Virtual Local APIC, IOAPIC, 8259 PIC, PIT/HPET, MSI-X tables, IRR/ISR priority matrices. | **\~200 LoC Shared Event Page:** One 64-byte `VcpuSharedState` struct per vCPU (`pending_events`, `evt_masked`, `poll_active`): one per vCPU of an agent partition, and one per Partition 0 worker core. | Guest masks events during syscalls via a 1-cycle memory write; `cvm-hv` elides the doorbell IPI to a Partition 0 worker whose `poll_active == 1` (§7.1). Masking defers guest event delivery only; the `cvm-hv` host quantum still preempts (§4.2). |
| **Host Physical Memory & SMP** | Dynamic `memslot` interval trees, cross-core page-table locks, TLB shootdown IPI storms. | **\~350 LoC Static HPA Slices & Share-Nothing Cores:** Partition $i$ owns `[base_hpa_i, base_hpa_i + len_i)` pinned to one physical core's scheduler pool. Only a partition with several vCPUs has a core for each of them (§3.4). | `GPA -> HPA` is `base_hpa_i + gpa`; partitions with one vCPU share nothing between cores. |

#### `VcpuSharedState` Layout (64 Bytes, `align(64)`)

Defined in `crates/hv-abi` (`shared.rs`). Event bits in `pending_events` (`u32`): `EV_TIMER = 1 << 0`, `EV_VIRTIO_BLK = 1 << 1`, `EV_VIRTIO_NET = 1 << 2`, `EV_SNAP_DOORBELL = 1 << 3`, `EV_VCPU = 1 << 4` (`EV_ALL_VALID = 0x1F`).

| Offset | Field | Type | Notes |
| :--- | :--- | :--- | :--- |
| `0` | `pending_events` | `u32` | Atomic event bitmask (`EV_*`) |
| `4` | `evt_masked` | `u32` | Nonzero masks guest delivery (not the host quantum) |
| `8` | `poll_active` | `u32` | Nonzero lets `cvm-hv` elide doorbell IPIs to a Partition 0 worker |
| `12` | `device_event_vcpu` | `u32` | In the state of vCPU 0 of an agent: the vCPU that gets the events of devices (§3.4). `0` elsewhere |
| `16` | `tsc_mult` | `u32` | Fixed-point `RDTSC`-to-ns multiplier |
| `20` | `tsc_shift` | `u32` | Right-shift exponent (`< 64`) |
| `24` | `tsc_epoch_raw` | `u64` | Raw `RDTSC` at `monotonic_epoch_ns` |
| `32` | `monotonic_epoch_ns` | `u64` | Monotonic baseline in nanoseconds |
| `40` | `wall_offset_ns` | `i64` | Signed offset from monotonic to wall-clock ns |
| `48` | `seq` | `u32` | Seqlock counter for time-parameter updates |
| `52` | `reserved1` | `[u32; 3]` | Must be `0` |

Monotonic time is computed with overflow-safe `u128` arithmetic: `monotonic_epoch_ns + (((tsc.saturating_sub(tsc_epoch_raw) as u128) * tsc_mult as u128) >> tsc_shift)`, returning `None` if `tsc_shift >= 64` or the result overflows `u64`.

### 3.2 The 10-Hypercall Guest-to-Hypervisor ABI (With Batching)

All interactions between an agent partition's `ostd-hv` frame (`ASID 0`) and `cvm-hv` occur through ten deterministic hypercalls:

```rust
/// Every guest-installable leaf is one 4 KiB page; one `MmuOp` touches exactly one page.
pub const PAGE_SIZE: u64 = 4096;
/// Maximum work units `cvm-hv` performs in one `MmuUnmap` or `MmuBatch` call (see below).
pub const MMU_WORK_BUDGET: u32 = 64;

#[repr(C)]
#[derive(Clone, Copy)]
pub struct MmuOp {
    pub vaddr: u64,  // 4 KiB-aligned, below 2^47 (never in the entry area, §3.3)
    pub gpa: u64,    // Target GPA for MAP/PROTECT; must be 0 for UNMAP
    pub flags: u32,  // MAP | UNMAP | PROTECT + ProtFlags (R/W/X)
    pub pad: u32,    // must be 0; the target ASID is a MmuBatch argument, not per op
}

/// Returned by `MmuMap`, `MmuUnmap`, and `MmuBatch`.
#[repr(C)]
pub struct MmuProgress {
    pub done: u32,         // MmuBatch: ops [0, done) applied
    pub status: u32,       // OK, or the error (EINVAL, ENOMEM) that stopped the call
    pub resume_vaddr: u64, // MmuUnmap: first address not yet processed (== end when finished)
}

#[repr(u64)]
pub enum HvCall {
    /// Install or update a single 4 KiB leaf PTE in user `asid` (1..K = L2 Processes).
    /// `asid = 0` is rejected with EINVAL: the kernel ASID is mapped statically at partition creation.
    /// Fails with ENOMEM when the agent's page-table quota (§7.3) is exhausted.
    MmuMap { asid: u16, vaddr: u64, gpa: u64, prot: ProtFlags },

    /// Unmap `[vaddr, vaddr + len)` in user `asid` front to back, spending at most `MMU_WORK_BUDGET`
    /// work units. The caller re-issues from `resume_vaddr` until it reaches `vaddr + len`.
    MmuUnmap { asid: u16, vaddr: u64, len: u64 },

    /// Apply up to 64 queued one-page `MmuOp` entries, all in user `asid`, from `[STATIC_DMA_ARENA]`
    /// offset `batch_dma_off`, in order, in a single Ring-0 transition and a single `INVPCID` flush of
    /// that ASID's PCID (amortizes fork/exec/mmap storms). Stops at the first invalid op.
    MmuBatch { asid: u16, batch_dma_off: u32, count: u16 },

    /// Switch hardware CR3 to L2 user `asid` and resume user execution from the register frame at
    /// `regs_gpa`. Returns to the kernel ASID immediately, without entering user mode, if any unmasked
    /// `pending_events` bit is set. Afterwards, an L2 SYSCALL, #PF, or *any* guest event
    /// (`EV_TIMER`, `EV_VIRTIO_*`, `EV_SNAP_DOORBELL`) restores `asid = 0` (L2 Kernel entry);
    /// host-quantum expiry instead suspends the partition with no guest-visible event (§4.2).
    RunUserAsid { asid: u16, regs_gpa: u64 },

    /// Bitmask doorbell notifying Partition 0 of queued descriptors across `virtio-blk` / `virtio-net`
    /// (invoked ONLY when `VIRTIO_RING_F_EVENT_IDX` indicates Partition 0 is sleeping).
    /// Always sets the pending bit of the Partition 0 worker that serves this agent; elides only the IPI (§7.1, pipeline 2).
    DmaNotify { dev_queue_mask: u32 },

    /// Arm this partition's guest timer, delivered as `EV_TIMER` (nanoseconds monotonic).
    /// Does not affect the `cvm-hv` host quantum (§4.2).
    SetTimer { deadline_ns: u64 },

    /// Yield vCPU until `VcpuSharedState.pending_events != 0` or timer deadline expires.
    /// Returns immediately if a bit is already pending; bits stay set until taken.
    PollOrHalt,

    /// Signal Partition 0 that TXG `txg` is durable and that a send hold now retains its root.
    /// The `SnapAck` record (lineage, txg, root `BlkPtr`, hold id) is at `ack_dma_off` (§6.3).
    SnapCommitAck { ack_dma_off: u32 },

    /// Start vCPU `vcpu` of this partition at `entry` in `asid = 0`, with `stack` in `rsp` and `arg`
    /// in `rdi`. Each vCPU starts once; vCPU 0 runs from the beginning (§3.4).
    StartVcpu { vcpu: u16, entry: u64, stack: u64, arg: u64 },

    /// Send `EV_VCPU` to vCPU `vcpu` of this partition, which wakes it or stops its user code.
    InterruptVcpu { vcpu: u16 },
}
```

**Per-call work bound and partial progress.** Each MMU hypercall spends at most `MMU_WORK_BUDGET` = 64 work units. One unit is one leaf-PTE slot examined (whether it was present or already empty), or one absent upper-level entry skipped as a whole. A sparse `MmuUnmap` range therefore costs time in proportion to what it examines, not to its byte length. Each unit may also allocate or free at most three intermediate tables, charged to the agent's page-table quota (§7.3). Each call ends with exactly one TLB invalidation. Every op in a call targets the single ASID named in the call, so one single-context `INVPCID` for that ASID's PCID covers everything the call changed. Other vCPUs of the partition that run this ASID leave user mode before the call ends (§3.4). A `fork` that write-protects the parent and maps the child therefore issues one batch per ASID. Worst-case Ring-0 time per call is fixed, whatever range a guest requests.

`MmuProgress` reports how far a call got. For `MmuBatch`, ops in `[0, done)` are fully applied; for `MmuUnmap`, everything below `resume_vaddr` is unmapped. Their stale translations were invalidated before the hypercall returned, and nothing beyond that point has changed. After a partial call, the caller resumes from `done` or `resume_vaddr`, so `munmap` and `exit_group` tear down large ranges as a sequence of bounded calls.

**Kernel ASID.** `asid = 0` is mapped once, at partition creation, with the 2 MiB leaves described in §7.3. No hypercall can modify it, and `MmuMap`, `MmuUnmap`, `MmuBatch`, and `RunUserAsid` reject `asid = 0` with `EINVAL`. The MMU walker therefore only ever meets 4 KiB leaves in the tables it changes, and it never has to split a large page.

**No double fetches.** Partition 0 maps every agent's `[STATIC_DMA_ARENA]` read-write and runs concurrently on other cores, so arena contents can change while `cvm-hv` reads them. `cvm-hv` copies the whole `MmuOp[count]` array into a per-core Ring-0 buffer before validating any op, and it validates and applies only that copy. It does the same for the `RunUserAsid` register frame, which it also checks before returning to user mode (§3.3). Partition 0 follows the same copy-then-validate rule for every record it reads from an agent's arena, including `SnapAck` and `virtio` descriptors.

#### Hypercall Calling Convention

Agent hypercalls enter `cvm-hv` via x86-64 `SYSCALL` (never passing arguments in `RCX` or `R11`, which hardware overwrites with the return `RIP` and `RFLAGS`). Call numbers `0..=9` belong to the agent ABI; `0x0100..` is reserved for the privileged Partition 0 interface. Fixed ABI constants in `crates/hv-abi` are `PAGE_SIZE = 4096`, `LARGE_PAGE_SIZE = 2 MiB`, `MMU_WORK_BUDGET = 64`, `USER_VA_LIMIT = 2^47`, `KERNEL_ASID = 0`, and `MAX_USER_ASIDS = 63`.

| Call (`RAX`) | `RDI` (`arg0`) | `RSI` (`arg1`) | `RDX` (`arg2`) | `R10` (`arg3`) |
| :--- | :--- | :--- | :--- | :--- |
| `0` `MmuMap` | `asid: u16` | `vaddr: u64` | `gpa: u64` | `prot: ProtFlags (u32)` |
| `1` `MmuUnmap` | `asid: u16` | `vaddr: u64` | `len: u64` | `0` |
| `2` `MmuBatch` | `asid: u16` | `batch_dma_off: u32` | `count: u16` | `0` |
| `3` `RunUserAsid` | `asid: u16` | `regs_gpa: u64` | `0` | `0` |
| `4` `DmaNotify` | `dev_queue_mask: u32` | `0` | `0` | `0` |
| `5` `SetTimer` | `deadline_ns: u64` | `0` | `0` | `0` |
| `6` `PollOrHalt` | `0` | `0` | `0` | `0` |
| `7` `SnapCommitAck` | `ack_dma_off: u32` | `0` | `0` | `0` |
| `8` `StartVcpu` | `vcpu: u16` | `entry: u64` | `stack: u64` | `arg: u64` |
| `9` `InterruptVcpu` | `vcpu: u16` | `0` | `0` | `0` |

Narrow arguments (`u16`/`u32`) are zero-extended; nonzero upper bits or nonzero unused argument registers are rejected with `EINVAL`. Unknown call numbers return `ENOSYS`.

* **Outputs:** `RAX` always carries `HvStatus` zero-extended to `u64` (upper 32 bits are `0`).
  * MMU calls (`MmuMap`, `MmuUnmap`, `MmuBatch`) return `RDX = MmuProgress.done as u64` (upper 32 bits `0`) and `RSI = MmuProgress.resume_vaddr`:
    * `MmuMap`: `done = 1` on `HvStatus::Ok` (`0` on error), `resume_vaddr = 0`.
    * `MmuBatch`: `done` = count of ops `[0, done)` applied before completion or stopping error, `resume_vaddr = 0`.
    * `MmuUnmap`: `done = 0`, `resume_vaddr` = first unprocessed virtual address (`vaddr + len` when complete; `0` on pre-scan `EINVAL` when no range scanning occurred).
  * `RunUserAsid`: `RDX`, `RSI`, and `RDI` carry `UserExitInfo` and the guest `UserRegs` frame at `regs_gpa` is updated in place **only when `RAX == HvStatus::Ok`**, with `RDX = (exit_reason as u64) | ((vector as u64) << 32)`, `RSI = fault_addr`, and `RDI = error_code`. On any error (`RAX != HvStatus::Ok`), `RDX = RSI = RDI = 0` and `UserRegs` is untouched; callers must check `RAX` before interpreting `RDX`, because `UserExitReason::Syscall == 0`.
* **Clobbered / preserved registers:** Hardware clobbers `RCX` and `R11`. Caller-saved `RAX`, `RDI`, `RSI`, `RDX`, `R8`, `R9`, and `R10` are clobbered, and `cvm-hv` zeroes any unused caller-saved output register before returning. Callee-saved `RBX`, `RBP`, `R12..R15`, and `RSP` are preserved.
* **`HvStatus` codes (`#[repr(u32)]`):** `Ok = 0`, `Eperm = 1`, `Eio = 5`, `Enomem = 12`, `Efault = 14`, `Ebusy = 16`, `Einval = 22`, `Enosys = 38`.
* **`MmuOp.flags` bit layout (`u32`):** bits `0..3` hold `ProtFlags` (`READ = 1 << 0`, `WRITE = 1 << 1`, `EXEC = 1 << 2`, `NONE = 0`); bits `8..10` hold `MmuOpKind` (`Map = 1`, `Unmap = 2`, `Protect = 3`); all other bits and `MmuOp.pad` must be `0`. `vaddr` must be 4 KiB-aligned and `< USER_VA_LIMIT`; `Unmap` requires `gpa == 0` and `prot == 0`; `Map` and `Protect` require a 4 KiB-aligned `gpa`.
* **`UserRegs` and `UserExitInfo`:** `UserRegs` (`#[repr(C)]`, 160 bytes) stores all 16 GPRs (`rax, rbx, rcx, rdx, rsi, rdi, rbp, rsp, r8..r15`) followed by `rip`, `rflags`, `fs_base`, and `gs_base` (20 `u64` fields). `UserExitInfo` (`#[repr(C)]`, 24 bytes) carries `reason: u32` (`UserExitReason`: `Syscall = 0`, `PageFault = 1`, `Exception = 2`, `PendingEvent = 3`), `vector: u32`, `fault_addr: u64`, and `error_code: u64`.
* **`RunUserAsid` XSAVE context tagging & synchronous sync (`hv_abi::{RunUserXsaveTag, RunUserXsaveSyncOp}`):** These use the number of `RunUserAsid` and no others. On normal `RunUserAsid` entries (`asid >= 1`), auxiliary registers carry per-task SIMD/XSAVE lifecycle hints: `R10 = (ctx_id & RUN_USER_XSAVE_CTX_ID_MASK) | (reset << 63)` (bit 63 resets the slot to clean defaults on `execve`; bits 61..=62 must be `0`), `R8 = free_ctx_id` (dead slot to reclaim, `0` = none), and `R9 = (clone_parent_id << 32) | clone_child_id` (eager clone before release/resume, `0` = none). For Linux `SigContext.fpstate` save/restore, `RAX = RunUserAsid`, `RDI = KERNEL_ASID (0)`, `RSI = buf_gpa` (64-byte-aligned kernel-RAM buffer of `XSAVE_SYNC_BYTES = 832` bytes: 512 FXSAVE + 64 XSAVE header + 256 YMM_Hi128), `RDX = R8 = R9 = 0`, and `R10 = ctx_id | SYNC_READ_BIT (1 << 62)` or `SYNC_WRITE_BIT (1 << 61)` performs a synchronous validated transfer before `HvCall::from_raw_regs` dispatch; `asid == 0` with `r10 == 0` continues to return `EINVAL`. On `Write`, `cvm-hv` rejects unsupported `xstate_bv` bits, nonzero `xcomp_bv`, nonzero header reserved bytes, and invalid `MXCSR` before updating the slot so `XRSTOR` can never `#GP` the hypervisor. `RDI = RSI = RDX = 0` and `R10` with both sync bits and nothing else frees and clones slots as `R8` and `R9` say, without running user code. A guest with several vCPUs does that before another vCPU can run one of the threads. A slot that another vCPU runs on gives `EBUSY`.

**Partition 0 interface.** The ten hypercalls above are the *agent* ABI. Partition 0 has a separate privileged interface starting at `P0_CALL_BASE = 0x0100` (disjoint from `0..=9`) that `cvm-hv` accepts only when the caller is Partition 0. Partition 0 is additionally permitted to invoke `HvCall::SetTimer` (`5`) and `HvCall::PollOrHalt` (`6`), while agent-only calls (`0..=4`, `7..=9`) are rejected with `EPERM` when invoked by Partition 0. Conversely, any agent call with `RAX >= P0_CALL_BASE` (`0x0100`) is rejected uniformly with `EPERM` **before** feature-gated decoding of `0x0106`, so an agent cannot probe whether `test-console` is enabled. The Partition 0 interface uses the same `SYSCALL` input register convention (`RAX = call_nr`, `RDI = arg0`, `RSI = arg1`, `RDX = arg2`, `R10 = 0`; narrow `u16`/`u32` args zero-extended, unused regs `0`, unknown call numbers `ENOSYS`).

| Call (`RAX`) | `RDI` (`arg0`) | `RSI` (`arg1`) | `RDX` (`arg2`) | `RDX` output on `Ok` |
| :--- | :--- | :--- | :--- | :--- |
| `0x0100` `GetAttestationReport` | `req_gpa: u64` | `resp_gpa: u64` | `resp_cap: u32` | bytes written (`header + evidence_len`) |
| `0x0101` `InjectAgentEvent` | `target_partition: u16` | `event_mask: u32` | `0` | `0` |
| `0x0102` `BounceIoSubmit` | `desc_gpa: u64` | `count: u16` | `0` | accepted descriptor count |
| `0x0103` `BounceIoPoll` | `comp_gpa: u64` | `cap: u16` | `0` | completions written |
| `0x0104` `PollSnapCommitAcks` | `out_gpa: u64` | `cap: u16` | `0` | notices written |
| `0x0105` `PartitionControl` | `target_partition: u16` | `op: PartitionOp (u16)` | `arg_gpa: u64` | `PartitionState` for `QueryState`, else `0` |
| `0x0106` `ConsoleWrite` (`test-console` only) | `agent_partition: u16` | `buf_gpa: u64` | `len: u32` | `0` |

* **Partition 0 events:** `cvm-hv` signals Partition 0 workers through their own `VcpuSharedState.pending_events` bits: `P0_EV_TIMER = 1 << 0`, `P0_EV_AGENT_DOORBELL = 1 << 1`, `P0_EV_BOUNCE_COMP = 1 << 2`, and `P0_EV_SNAP_ACK = 1 << 3` (`P0_EV_ALL_VALID = 0x0F`).
* **Attestation (`0x0100`):** `AttestationReq` (`#[repr(C)]`, 216 B) carries `protocol_tag` (`AttestationProtocolTag`: `P0KmsV1 = 0` → `"skyuos/p0-kms/v1"`, `P0CoordV1 = 1` → `"skyuos/p0-coord/v1"`), `hpke_pubkey_len`/`signing_pubkey_len` (`1..=65`), zero-padded 65-byte keys, a 32-byte `nonce`, and a 32-byte `tls_exporter`. `cvm-hv` writes `AttestationRespHeader` (`#[repr(C)]`, 80 B: `tee_kind` in `TeeKind { None = 0, SevSnp = 1, Tdx = 2 }`, echoed `protocol_tag`, `evidence_len`, `reserved = 0`, 64-byte `report_data`) followed by `evidence_len` bytes of platform evidence (§8.1).
* **Bounce I/O (`0x0102`, `0x0103`):** `BounceIoDesc` (`#[repr(C)]`, 40 B) encodes `req_id: u64`, `buf_gpa: u64` (buffer in Partition 0 GPA space; `cvm-hv` owns `L0_SWIOTLB` slot allocation and bounce copies so Partition 0 never maps host-mutable shared-RMP pages), `lba: u64` (in **512-byte sectors**, matching `virtio-blk` and `BootInfo::blk_capacity_sectors`; `0` for `Flush`/`NetTx`/`NetRx`), `op: u16` (`BounceIoOp`: `Read = 1`, `Write = 2`, `Flush = 3`, `NetTx = 4`, `NetRx = 5`), `device_id: u16`, `len: u32`, `flags: u32` (`0`), and `reserved: u32` (`0`). Partition 0 must keep `[buf_gpa, buf_gpa + len)` stable until the matching `BounceIoComp` for `req_id` is polled from `BounceIoPoll`; for `Read`/`NetRx`, received bytes are guaranteed visible only after completion. For `BounceIoSubmit`, `cvm-hv` copies and validates all `count` descriptors before accepting any: if any descriptor is invalid it returns `EINVAL` with `RDX = 0`; on any error (`RAX != Ok`), zero descriptors are accepted (`RDX = 0`). If all descriptors are valid, `cvm-hv` accepts the longest prefix `[0, n)` that fits in the bounce ring and returns `Ok` with `RDX = n` (the caller retries `[n, count)`; `n = 0` when full). `BounceIoComp` (`#[repr(C)]`, 16 B) returns `req_id`, `status` (`HvStatus`), and `bytes_done`.
* **`SnapCommitAck` delivery (`0x0104`):** When an agent calls `SnapCommitAck(ack_dma_off)`, `cvm-hv` queues a `SnapCommitAckNotice` (`#[repr(C)]`, 8 B: `partition_id: u16`, `reserved: u16`, `ack_dma_off: u32`) and sets `P0_EV_SNAP_ACK` on Partition 0, which drains queued notices with `PollSnapCommitAcks` and validates the record copied out of that agent's `[STATIC_DMA_ARENA]`.
* **Partition lifecycle (`0x0105`):** `PartitionOp` defines `Stop = 1`, `Scrub = 2`, `LoadElf = 3`, `Start = 4`, and `QueryState = 5`. `PartitionState` reports `Empty = 0`, `Stopped = 1`, `Ready = 2`, `Running = 3`, or `Faulted = 4`. `arg_gpa` points to a 32-byte `PartitionLoadSpec` (`elf_gpa`, `elf_len`, `boot_info_gpa`, `ram_len`) for `LoadElf` and is `0` for all other operations. Only Partition 0 (`caller_partition_id == 0`) may call `0x0105` (agents receive `EPERM` before `arg_gpa` validation), and only valid static agent slots (`1..=MAX_AGENTS` in `StaticPartitionMap`, never `0` or sparse gaps) may be targeted (`EINVAL`). Internally each slot tracks private `ReadyToLoad` (`Empty`), `Loaded` (`Ready`), `Running`, `Quiescing` (`Stopped`), `Stopped`, `Scrubbing` (`Empty`, dirty/unscrubbed), and `Faulted` states (boot-only `configure_slot`): `Stop` marks the slot halted/`Quiescing`, refuses while the target is on-core in either a user ASID (`ActiveUserTracker`) or kernel ASID (`scheduler.current()`) or owns in-flight/quarantined `L0_SWIOTLB` bounce I/O (`EBUSY`), and enters `Stopped` **without** draining pending events, doorbells, `SnapCommitAck` queue bits, or unregistering from `CoreScheduler` so a clean `Stop -> Start` resume preserves wakeups and timer state. `Scrub` requires off-core (neither user-ASID nor `scheduler.current()`) and bounce-I/O quiescence, drains target-only pending events, doorbells, and `SnapCommitAck` queue bits, unregisters from `CoreScheduler`, synchronously invalidates all active user ASIDs (`1..=63`) and kernel ASID (`0`) on `slice.core_id` (`CoreTlbInvalidator`) strictly **before** freeing page-table frames, volatile-zeroes `PartitionContext` (GPRs, segment bases, full 4 KiB `XSAVE`), `vcpu_state`, static RAM, and `[STATIC_DMA_ARENA]`, and leaves the slot in `Scrubbing` (`scrub_required = true`, blocking `LoadElf`/`Start` with `EBUSY`; frames remain unfreed on shootdown failure) if any shootdown or zeroize step fails (`EIO`). `LoadElf` accepts only `ReadyToLoad` slots, validates `map` and P0 buffer bounds (`range.end().is_some()`, `p0.hpa.contains_range`), single-pass copies and validates `PartitionLoadSpec`, ELF64 image (bounded, W^X), and byte-exact canonical `BootInfo` (identity/geometry match) from Partition 0 memory into hypervisor-private volatile-scrubbed buffers, builds a verified W^X kernel root (`AddressSpaceSet::init_agent` + `stage_elf_into_ram`), and rolls back page tables plus re-scrubs memory/context on post-mutation failure. `Start` accepts `Loaded` (fresh sanitized CPL3 `PartitionContext`, cleared halted/events/doorbells/ack-queue bits, fresh `CoreScheduler` slot) or clean `Stopped` (resumes without clearing pending state when `scrub_required == false`), rejecting `Running`, `Quiescing`, `Scrubbing`, `ReadyToLoad`, and `Faulted`. Bare-metal `bin/cvm-hv.rs` wiring, volatile HPA-slice `PartitionSlotMemory`, synchronous remote shootdown IPI, and QEMU self-test are deferred to `IT03`. An agent with several vCPUs can't be controlled this way yet: every operation on it returns `ENOSYS`.
* **`test-console` gating (`0x0106`):** `ConsoleWrite` exists *only* under the default-off Cargo feature `test-console`. Without `test-console`, `0x0106` is rejected with `ENOSYS`. Confidential launch profiles must keep `test-console` disabled (§8).

### 3.3 Four Machine Invariants Targeted for Verification in `cvm-hv`

Because `cvm-hv` contains no dynamic general-purpose heap, filesystem, network stack, or instruction decoder, its formal specification in Verus targets four foundational separation properties. None is proven yet; §9 Phase 2 schedules the proofs.

1. **Spatial Partition Disjointness:**
   Each partition $i \in \{0 \dots N\}$ owns a static HPA slice $R_i = [\text{base}_i, \text{base}_i + \text{len}_i)$ such that $\forall i \neq j,\; R_i \cap R_j = \emptyset$. The sole cross-partition mapping window is each agent partition's explicit DMA sub-slice $D_k \subset R_k$ (`[STATIC_DMA_ARENA]`), which is additionally mapped read/write into Partition 0 and excluded from the agent's `TypedMem`.

2. **Hardware Page-Table & Static IOMMU Confinement:**
   Each hardware `CR3` root belonging to Partition $k$ ($k \ge 1$) divides its virtual address space into two disjoint parts:
   * **Guest-installable range** (the canonical lower half, below $2^{47}$): every valid leaf PTE resolves exclusively to a physical frame $p \in R_k$, enforces user privilege (`U/S = 1`), and never aliases `cvm-hv` text, stacks, page-table pool frames, the entry area, or `L0_SWIOTLB`. This covers 4 KiB leaves installed via `MmuMap` or `MmuBatch` in user ASIDs, and the static 2 MiB `asid = 0` mapping built at partition creation, which no hypercall can change. `MmuBatch` reuses this confinement lemma by induction.
   * **Supervisor entry area** (a fixed range `ENTRY_AREA_VA` in the top 2 GiB of the upper half): on x86-64, `SYSCALL` selects the `LSTAR` entry point, and interrupts and exceptions select IDT entries. Neither installs a different `CR3`, so the first Ring-0 instructions must be fetchable through the calling partition's own tables. Each physical core has its own `cvm-hv`-owned, supervisor-only (`U/S = 0`) entry-area subtree, and every root of a partition scheduled on core $c$ (each Partition 0 worker has its own roots) points this range at core $c$'s subtree. Partitions are statically pinned to cores (§3.1), so the mapping never changes. The vCPUs of one partition run on several cores, so each of these cores enters the partition through its own copy of the top-level table (§3.4). The subtree maps only the following:
     * the entry/exit trampoline (read-execute);
     * the GDT, IDT, and TSS (read-only);
     * the per-core trampoline metadata page (read-write, non-executable): this core's private `cvm-hv` root `hv_cr3[c]`, a scratch slot for the interrupted `RSP`, and the top of `cvm-hv`'s private per-core stack;
     * the per-core `SYSCALL` entry stack and one dedicated IST stack each for `#NMI`, `#DB`, `#DF`, `#MC`, and `#VC` (SEV-SNP) or `#VE` (TDX) (read-write, non-executable).

     **No `SWAPGS`, so no polarity question.** Every per-core datum sits at a fixed virtual address in the core's own subtree, and the top 2 GiB placement lets the trampoline address it with sign-extended 32-bit absolute operands. The entry path therefore never reads or swaps `GSBASE`; guest `FSBASE`/`GSBASE` are saved and restored only on the partition-switch path, with `RDGSBASE`/`WRGSBASE`. `SYSCALL` entry stores the guest `RSP` in the scratch slot, loads the entry stack, and switches to the private `CR3`. `IA32_FMASK` clears `TF`, `IF`, `AC`, `DF`, and `NT` on `SYSCALL`, so no single-step, interrupt, or nested-task flag can land in that window.

     **IST stacks and nesting.** `#NMI`, `#DB`, `#DF`, `#MC`, and `#VC`/`#VE` always arrive on their own IST stacks. That includes arriving inside the `SYSCALL` window, and a CPL3 guest raising `#VC` directly (for example with `CPUID`) on the partition's own `CR3`. Each handler first saves the active `CR3` on its IST stack and loads `hv_cr3[c]`, and it restores the saved `CR3` before `IRETQ`. That one rule covers entry from CPL3, entry while `cvm-hv` already runs on its own root, and entry in the `SYSCALL` prologue after the switch to CPL0 but before `CR3` is loaded. The last case arises, for example, from an `#NMI`, or from a `#DB` deferred across `POP SS` + `SYSCALL` (CVE-2018-8897). The handler never infers the interrupted context from `CS & 3`. It then copies its hardware frame to `cvm-hv`'s private stack before doing anything that could raise another exception. Before that copy, the `#NMI`, `#MC`, and `#DF` handlers execute nothing that can raise `#VC` or `#VE`: no `CPUID`, no intercepted MSR access, no MMIO. A nested `#VC` therefore cannot overwrite a live IST frame, and an `IRETQ` from a nested handler cannot unmask NMIs early.

     **Safe return.** Before `SYSRET`, `cvm-hv` checks that the return `RIP` is canonical and below $2^{47}$, and that `RFLAGS` has `IF = 1`, `TF = RF = NT = AC = 0`, and `IOPL = 0`. This avoids Intel's Ring-0 `#GP` on a non-canonical `RCX` after the guest `RSP` is live. A register frame that fails these checks is rejected: `RunUserAsid` returns `EINVAL`, and the return to the guest kernel's fixed entry point always passes. User code can set `TF`, `NT` and `AC` itself, so each exit from it clears them and `RF` in the saved `RFLAGS`. Resuming a context that a host-quantum interrupt saved uses `IRETQ` from `cvm-hv`'s own stack instead, because hardware-pushed frames are canonical by construction.

     `cvm-hv` itself runs on one private root per core, `hv_cr3[c]`, rather than one shared root. Each `hv_cr3[c]` maps core $c$'s entry-area subtree at the same fixed `ENTRY_AREA_VA`, so an IST exception that arrives while `cvm-hv` is already on its own root still reaches that core's IST stack and metadata page. The trampoline switches to `hv_cr3[c]` before it touches any other state, and reverses the sequence on return. It clears the entry and IST stacks before switching partitions, so the entry area holds no long-lived secrets. No hypercall accepts a `vaddr` in this range. Partitions can never write its PML4 entry or anything in its subtree.

   On bare metal, immutable boot-time IOMMU tables restrict PCIe DMA exclusively to `L0_SWIOTLB` / `Partition D`. Linux's [page-table isolation entry area](https://docs.kernel.org/6.12/arch/x86/pti.html) uses the same split. The Phase 2 proof covers the whole `ENTRY_AREA_VA` subtree, and entry and return through the trampoline from both the kernel ASID (`asid = 0`) and process ASIDs. It includes `SYSCALL`/`SYSRET`, page-fault, timer-interrupt, IST (`#NMI`, `#DB`, `#DF`, `#MC`), and `#VC`/`#VE` entry.

3. **Register & SIMD Context Non-Interference:**
   Switching execution from Partition $i$ to Partition $j$ deterministically (whether at a hypercall, an exception, or host-quantum expiry, §4.2) saves and overwrites all general-purpose registers, `FSBASE`/`GSBASE`, and `XSAVE` FPU/AVX state from Partition $j$'s private descriptor before `SYSRET`/`IRETQ`.

4. **TEE Confidentiality Boundary (`L0_SWIOTLB` RMP Invariant):**
   Only frames inside `cvm-hv`'s L0 hypervisor bounce region (`L0_SWIOTLB`) carry the SEV-SNP shared RMP attribute (or TDX shared-GPA bit); all frames in `cvm-hv` and $R_0 \dots R_N$ remain validated private encrypted CVM pages after boot initialization.

### 3.4 Partitions with Several vCPUs

An agent partition has one vCPU unless its configuration asks for more, up to `MAX_AGENT_VCPUS` = 4. `BootInfo.extra_vcpus` tells the guest. Each vCPU is pinned to a core of its own, and no other partition runs there.

* **Start.** vCPU 0 begins at the entry point of the kernel ELF. The others wait until the guest starts each of them with `StartVcpu`, which fails with `EBUSY` the second time. They all run in `asid = 0` on the same memory, and the guest gives each one a stack.
* **Events.** Each vCPU has its own `VcpuSharedState`, in an array at `vcpu_shared_state_gpa`, and its own timer, registers and `XSAVE` state. Events of devices and Partition 0 go to the vCPU that the guest names in `device_event_vcpu`. `InterruptVcpu` sets `EV_VCPU` and stays pending until the target takes it. It costs an IPI only if the target runs user code or waits in `PollOrHalt`.
* **Page tables.** One lock protects the page tables and the frame pool of the partition. Each ASID has one set of tables, and each core enters it through its own copy of the top level, because the entry area differs per core (§3.3). A core copies the top level whenever it starts to run user code.
* **TLB.** Each entry to user mode loads `CR3`, which drops all translations of the core. So before a call removes or changes an entry, `cvm-hv` interrupts only the cores that run the same ASID at that moment, and waits until each has left user mode once. It holds the lock of the page tables until the change is done, so no core can enter in between. Therefore no core ever uses an entry that is gone, and freed page-table frames can be used again at once. A call that only adds mappings interrupts nobody, so a guest must accept a page fault for a page that another vCPU has just mapped.
* **User code.** Several vCPUs can run the same ASID. The `XSAVE` state of a thread can be in use on one vCPU at a time.

## 4. Guest Framekernel Decomposition & Verification Boundaries

Inside each agent microVM partition (Partitions $1 \dots N$), the guest kernel enforces a compile-time boundary between its minimal `unsafe` Trusted Frame (`ostd-hv`) and `#![forbid(unsafe_code)]` OS services.

```mermaid
flowchart LR
    subgraph SafeZone["Guest Safe Rust Verification Zone (#![forbid(unsafe_code)])"]
        direction TB
        ABI["crates/linux-abi<br/>(~8–10k LoC)<br/>Task, FDTable, Batched VmMapping,<br/>Epoll, Futex, ~130 Syscalls"]
        VFS_FS["crates/snapfs-core<br/>(~4.5k LoC, no_std, shared w/ Partition 0)<br/>CoW Merkle Tree, TXG Group-Commit,<br/>Deadlist Allocator, Send/Recv"]
        NET["crates/net-core<br/>(~2k LoC)<br/>64KiB Super-Frame L3 TCP/UDP<br/>(smoltcp State Machine)"]
        VIRT["crates/virtio-guest<br/>(~1.0k LoC)<br/>Pinned Virtio 1.2 + EVENT_IDX<br/>256-Slot Split Rings"]

        ABI -->|Value-Passing FsOps| VFS_FS
        ABI -->|Value-Passing SocketOps| NET
        VFS_FS -->|Batched BlockIo Trait| VIRT
        NET -->|64KiB Rx/Tx Token Trait| VIRT
    end

    subgraph UnsafeZone["Guest Trusted Frame (Isolated unsafe Rust)"]
        FRAME["crates/ostd-hv (~850 LoC)<br/>or crates/ostd-cvm (~4.5k LoC)<br/>10-Hypercall Glue, MmuBatch Staging,<br/>VcpuSharedState, Static DMA Arena"]
    end

    ABI & VIRT ==>|VerifiedFrame Trait Contract| FRAME
```

### 4.1 The `VerifiedFrame` Trait Contract

```rust
pub trait VerifiedFrame {
    type UserSpace: VmSpaceOps;      // map_untyped, map_batch, unmap, protect, run_user, copy_user
    type DmaRegion: UntypedSliceOps; // Bounds-checked byte slice access within [STATIC_DMA_ARENA]

    fn take_pending_events(&mut self) -> EventMask; // Atomic swap on VcpuSharedState.pending_events
    fn dma_notify(&mut self, dev_queue_mask: u32);  // Coalesced multi-queue doorbell
    fn arm_timer(&mut self, deadline_ns: u64);
    fn monotonic_ns(&self) -> u64;
    fn wall_clock_ns(&self) -> u64;
    fn halt_until_event(&mut self);
    fn ack_snapshot_commit(&mut self, ack: &SnapAck); // Writes the record to the arena, then SnapCommitAck
}
```

### 4.2 Core Invariants Simplifying Guest Verification

1. **Static GPA Partitioning (`TypedMem` vs. `UntypedMem`):**
   Each agent partition's GPA space `[0, ram_len)` is divided once at boot into three non-overlapping segments:
   * **`[KERNEL_TYPED_MEM]` (16 MiB):** Guest kernel code, stack, and safe Rust structs (`TypedMem`), mapped only in `asid = 0` and unmapped from Partition 0.
   * **`[STATIC_DMA_ARENA]` (16 MiB):** `UntypedMem` backing `virtio-blk` and `virtio-net` split rings, 64 KiB network super-frames, block I/O slots, the snapshot control queue (`SnapAck`, `SnapRelease`, `SnapRevoke` records, §6.3), and the 64-entry `MmuOp` staging array (shared with Partition 0 / `cvm-hv`).
   * **`[USER_AND_CACHE_UNTYPED]` (Remaining RAM):** `UntypedMem` backing user process `asid = 1..K` mappings and the fixed-capacity `SnapFS` direct block cache.

   $$
   \text{TypedMem} \cap \text{DmaArena} = \emptyset \quad \land \quad \text{UserUntyped} \cap \text{DmaArena} = \emptyset
   $$

   **`[STATIC_DMA_ARENA]` Map (`16 MiB`, `crates/hv-abi::arena`).** Every top-level region is page-aligned and tiles `[0, 0x0100_0000)` without gaps or overlap:

   | Offset | Length | Region | Contents |
   | :--- | :--- | :--- | :--- |
   | `0x0000_0000` | `0x0000_1000` (4 KiB) | `MMU_BATCH_STAGING` | Staging page for up to 64 `MmuOp` entries (`64 × 24 = 1536` B) |
   | `0x0000_1000` | `0x0000_4000` (16 KiB) | `SNAP_CTRL_QUEUE` | `G2P` ring (`0x0000_1000`, 8 KiB): 64 B `SnapCtrlRingHeader` (`head`/`tail` wrapping `u32` slot indices) @ `+0x0000`, reserved @ `+0x0040..0x1000`, 4 KiB data @ `+0x1000..0x2000` (32 × 128 B slots for `SnapAck` / zero-padded `SnapRevoke`). `P2G` ring (`0x0000_3000`, 8 KiB): 64 B header @ `+0x0000`, reserved @ `+0x0040..0x1000`, 4 KiB data @ `+0x1000..0x2000` (128 × 32 B slots for `SnapRelease`). |
   | `0x0000_5000` | `0x0001_0000` (64 KiB) | `CONSOLE_RING` | 64 B `ConsoleRingHeader` (`head`/`tail` wrapping `u32` byte offsets, `exit_status_valid: u32`, `exit_status: i32`, `reserved: [u32; 12]`) @ `+0x0000`, reserved @ `+0x0040..0x8000`, 32 KiB (`32,768` B, power-of-two) output ring @ `+0x8000..0x10000` |
   | `0x0001_5000` | `0x0000_B000` (44 KiB) | `VIRTIO_QUEUE_META` | 4 KiB config page (`0x0001_5000`), `blk`/`net_rx`/`net_tx` 12 KiB 256-slot split rings (`0x0001_6000`, `0x0001_9000`, `0x0001_C000`), 4 KiB reserved (`0x0001_F000`) |
   | `0x0002_0000` | `0x003E_0000` (3,968 KiB) | `VIRTIO_BLK_DATA` | `virtio-blk` DMA data buffers |
   | `0x0040_0000` | `0x0060_0000` (6 MiB) | `VIRTIO_NET_RX_DATA` | 96 × 64 KiB `virtio-net` RX super-frame slots |
   | `0x00A0_0000` | `0x0060_0000` (6 MiB) | `VIRTIO_NET_TX_DATA` | 96 × 64 KiB `virtio-net` TX super-frame slots |

2. **Run-to-Completion Kernel Mode, One vCPU at a Time:**
   Agent microVMs run 1 vCPU per sandbox by default, and up to 4 (§3.4). `VcpuSharedState.evt_masked` stays set (`1`) throughout L2 syscall execution and clears only upon `RunUserAsid`, `PollOrHalt`, or explicit cooperative preemption points in large `copy_from_user` loops. Avoiding kernel preemption eliminates spinlocks, IRQ lock-ordering deadlocks, and RCU grace periods, allowing Verus proofs over `SnapFS`, `FDTable`, and `Epoll` to use sequential Hoare logic (`&mut State`).

   With several vCPUs, one lock in `ostd-hv` protects the whole kernel state, so these proofs stay valid. A vCPU takes the lock when it enters the kernel, finishes what the thread asked for, chooses the next thread, and gives the lock back before it runs user code or halts. So user code runs in parallel, and the kernel doesn't. What does change is user memory: threads on other vCPUs can write to it during a system call. The kernel therefore reads each value only once before it uses it. Before it removes an address space or ends a thread, it interrupts the vCPUs that run it and waits until they have left user mode.

   `evt_masked` defers *guest* event delivery. It does not defer *host* scheduling. Each per-core `cvm-hv` scheduler arms its own preemption deadline, `min(now + HOST_QUANTUM, current partition's SetTimer deadline)`, with `HOST_QUANTUM` = 2 ms fixed at boot. A partition cannot postpone or disarm the host quantum; `SetTimer` only changes when that partition receives `EV_TIMER`. When the quantum expires, `cvm-hv` saves the interrupted context (guest kernel mid-syscall or user process) and switches to the next runnable partition on that core in round-robin order, *without* delivering a guest event. To the guest, the syscall just takes longer, so the sequential proof obligations above are unchanged. Progress guarantee: on a core with $n$ runnable partitions, each partition runs for at least one quantum in every $n$ consecutive quanta *during which the outer host actually schedules that core*. An L0 that withholds the physical CPU can still deny service (§8).

3. **Sans-I/O Functional Cores:**
   `snapfs-core` and `virtio-guest` execute as deterministic state transducers (`fn step(&mut self, event) -> SmallVec<Effect>`). Because `snapfs-core` is `#![no_std]` and `#![forbid(unsafe_code)]`, the identical crate (and, once Phase 1 lands, the same proofs) is linked into both the L2 guest kernel and Partition 0's backup streamer.

### 4.3 Full-Stack Verification Matrix

| Layer / Crate | `unsafe` Allowed? | Approx. Size | Primary Verification Properties | Tooling |
| :--- | :--- | :--- | :--- | :--- |
| **`cvm-hv` (Micro-Hypervisor)** | Yes (Ring 0 / `VMPL0`) | \~3.5k–5k LoC | Spatial HPA partition disjointness, `CR3` leaf PTE confinement in the guest-installable range (`U/S = 1` across `MmuMap` & `MmuBatch`), supervisor-only per-core entry area with IST entry and checked `SYSRET` return across all ASIDs, $\le 64$ work units per MMU call on one user ASID (kernel ASID immutable), copy-before-validate for arena inputs, non-postponable host quantum, GPR/`XSAVE` scrub/restore, `L0_SWIOTLB`-only shared RMP bit. | Verus (page-table & partition ghost state) + Kani (`#VC`/GHCB & batch bounds) |
| **`partition0-io` (Service)** | No (`#![forbid(unsafe_code)]`) | \~9k–13k LoC | `virtio` backend ring & 64 KiB GSO bounds safety, batched DFA dual-execution (`Decrypt(Encrypt(P)) == P`) zeroize-and-halt invariant, guest `FLUSH` completed only after a covering upstream flush (§7.1), per-worker poll-to-sleep recheck (no lost doorbells), copy-then-validate arena reads (§3.2), `virtio_net_hdr` validation, per-tenant packfile keying, manifest-complete and epoch-fenced root pinning with key-authenticated callers (§6.5). | Verus (DFA & batch flush state machine) + Kani (ring/GSO parsers) + `aws-lc-rs` |
| **`p0-frame` (Partition 0 Frame)** | Yes (`CPL3` Partition 0) | \~300–500 LoC | Privileged `SYSCALL` shim (`0x0100..=0x0106`, `SetTimer`, `PollOrHalt`), seqlock `VcpuSharedState` access, and bounds-checked atomic `RawArenaView` (`off + len <= STATIC_DMA_ARENA_SIZE`) behind the safe `P0Frame` trait. | Code audit + host `MockP0Frame` tests |
| **`p0-vaes` (Partition 0 VAES)** | Yes (`CPL3` Partition 0) | \~200–400 LoC | Eight-block interleaved AVX-512 `VAES` encrypt-then-decrypt with in-register compare behind a safe interface (`IO08`). | Code audit + differential scalar comparison tests |
| **`ostd-hv` (Guest Frame)** | Yes (`CPL3` `asid = 0`) | \~850 LoC | Disjointness of `TypedMem`, `DmaArena`, and `UserSpace` mappings; `MmuBatch` array bounds (`count <= 64`); bounds-checked user copies. | Verus + Kani |
| **`virtio-guest`** | No | \~1.0k LoC | Fixed 256-slot descriptor index modular safety (`idx & 0xFF`), `EVENT_IDX` notification suppression soundness (no lost wakeups, including one descriptor published during the device's poll-to-sleep transition, §7.1), no double-free. | Kani (bounded model checking) + Verus (ring progress & free-list) |
| **`snapfs-core`** | No | \~4.5k LoC | Crash atomicity across Uberblock commits & Intent Log group-commits (including log wrap, §6.4), no reuse of blocks reachable from the recovery root or any send hold, via a single release path (§6.2), keyed intent-log records with no sequence gaps (§6.4), canonical tree height, Merkle `phys_blake3` integrity, Deadlist block conservation, logical equivalence of `recv(R, send(A, B))` and `B` for a verified ancestor `A` (§6.3). | Verus (tree-to-block refinement proof) + power-loss differential fuzzing |
| **`net-core`** | No | \~2.0k LoC | Panic-free L3/L4 parsing of up to 64 KiB TCP super-frames with untrusted `virtio_net_hdr` fields (`hdr_len`, `gso_size`, checksum offsets) validated (§7.1), bounded socket buffer memory allocation, TCP state compliance. | Kani (packet parser harnesses) + property testing |
| **`linux-abi`** | No | \~8k–10k LoC | FD capability isolation, deadlock-free `epoll`/`futex` wait queues, ELF loader `MmuBatch` population bounds, POSIX `errno` conformance. | Verus (FD & task isolation) + Linux Test Project (LTP) subset |

Partition 0's `unsafe` surface is strictly separated from `partition0-io`, matching the guest split between `ostd-hv` and safe OS crates: `partition0-io` keeps `#![forbid(unsafe_code)]`, while `p0-frame` owns the hypercall shim and raw arena views and `p0-vaes` owns the AVX-512 `VAES` engine. Specifically, `p0-vaes` is `#![no_std]` with zero heap allocation, zero external crate dependencies, a table-free constant-time scalar fallback (algebraic `GF(2^8)` Fermat inversion S-box/inverse S-box and branchless `xtime`/`gmul` with zero secret-dependent array indexing or branches), and a fully safe public API; its `unsafe` surface is limited to three private primitives: (1) an `#![no_std]` `CPUID`/`XGETBV(0)` probe (`OSXSAVE`, `XCR0 & 0xE6 == 0xE6`, `AVX512F`, and `VAES`), (2) `#[target_feature(enable = "avx512f,vaes")]` single-block tweak encryption and eight-block interleaved `VAES` encrypt-then-decrypt intrinsics with in-register compare (`vpxorq`/`vptestmq` across two 512-bit ZMM registers, using full-array pointer provenance and gated on `all(target_arch = "x86_64", target_feature = "sse")` — **note for `IT09`**: the stock `x86_64-unknown-none` target is soft-float and therefore compiles out `vaes.rs` onto `ScalarFallback`, so bare-metal Partition 0 benchmarks must use an SSE-enabled target spec or `-C target-feature=+sse` build), and (3) `core::ptr::write_volatile` + `SeqCst` compiler-fence zeroization of round-key schedules, scratch buffers, and mismatched caller buffers. Lengths must be nonzero multiples of 16 bytes (no ciphertext stealing).

## 5. Pure-Guest Simplifications & Pruned Linux ABI

* **Direct 64-Bit ELF Load & No `initramfs`:** `cvm-hv` loads the 64-bit guest kernel ELF directly into Partition $k$ RAM alongside a static boot-info page and enters 64-bit `CPL3`. The guest mounts its `SnapFS` root device directly without BIOS/UEFI, ACPI, PCI, or an in-kernel `cpio`/gzip `initramfs` unpacker.
* **Shared-Page Paravirtual Time & 5 Event Bits:** Monotonic and wall clocks derive directly from `RDTSC` scaled by `VcpuSharedState` parameters without PIT/HPET calibration loops. Events use a 5-bit mask (`EV_TIMER`, `EV_VIRTIO_BLK`, `EV_VIRTIO_NET`, `EV_SNAP_DOORBELL`, `EV_VCPU`).
* **Pinned Virtio 1.2 Split-Ring Profile:** Hardcodes `QUEUE_SIZE = 256`, omitting legacy ring layouts, indirect descriptors, and trapped MMIO config probing. Every device negotiates exactly `VIRTIO_F_VERSION_1 | VIRTIO_RING_F_EVENT_IDX` plus the per-device bits below. A device that does not offer them fails initialization; there is no fallback.
  * `virtio-blk`: `VIRTIO_BLK_F_FLUSH`, in writeback mode (`VIRTIO_BLK_F_CONFIG_WCE` is not negotiated). A write completion means only that the data reached Partition 0's upstream device. It does not mean the data is stable. Stability requires a successful `VIRTIO_BLK_T_FLUSH` (§7.1, pipeline 4).
  * `virtio-net`: `VIRTIO_NET_F_CSUM | VIRTIO_NET_F_GUEST_CSUM | VIRTIO_NET_F_HOST_TSO4 | VIRTIO_NET_F_GUEST_TSO4`. Each 64 KiB super-frame carries a `virtio_net_hdr` with its segmentation size and checksum offsets (§7.1, pipeline 3).
* **Point-to-Point 64 KiB Super-Frame L3 Networking:** Guest IPv4 addressing (`10.0.2.2/30`, gateway `10.0.2.1`), the interface MTU `ext_mtu` (the external path MTU, for example 1,500), and `ext_mss` (`ext_mtu` − 40) come from the boot-info page. Only TCP uses 64 KiB GSO/GRO super-frames on the ring (§7.1, pipeline 3). Operating at L3 omits ARP, Neighbor Discovery, DHCP, VLANs, multicast, raw sockets, and `iptables`/`nftables` inside the guest.
  * *Upstream translation and neighbor resolution (`IO12`†):* Because every guest uses `10.0.2.2/30` internally, Partition 0 performs per-agent L3 translation on Hop 2 in one of two modes: (a) **NAPT mode** (default), mapping each `(agent_id, guest_src_ip=10.0.2.2, l4_proto, src_port_or_icmp_id, remote_ip, remote_port)` onto a shared upstream IPv4 address and a bounded ephemeral port/ICMP-ID pool (default `40000..=60000`, global cap `1024`, per-agent cap `256`) with strict remote-tuple pinning on inbound demultiplexing, fairness eviction (evicting from the heaviest agent strictly above `requester_count + 1`, preferring closing/unconfirmed -> ICMP/UDP -> TCP, oldest-first within tier; if full and every active agent holds at most 1 flow, a 0-flow agent receives `NatTableFull`), outbound-only `last_seen_ns` refresh (inbound packets never extend `expiry_ns`), immediate flow flush on per-agent policy change, per-protocol idle timeouts (`120 s` TCP established or half-closed single-FIN, `60 s` UDP, `30 s` ICMP Echo), `4 s` short timeout for both-FINs closing (timed from `now_ns`, capped at existing `expiry_ns`) and for unconfirmed non-`SYN` TCP entries (cleared on outbound `SYN` or pinned inbound reply), and `10 s` teardown after TCP `RST` (capped at existing `expiry_ns`; `rst_in` is cleared on any subsequent non-`RST` outbound segment). Inbound `RST` is honoured for teardown only when `seq == last_out_ack` (`rcv_nxt`, RFC 5961 §3.2) and inbound `FIN` only within a 16 MiB forward window of `last_out_ack` (residual risk: an attacker who guesses the exact pinned remote tuple, external port, and sequence number—or hits before the first outbound `ACK`—can still trigger teardown, though a live guest's next non-`RST` segment clears `rst_in`); or (b) **static IP-per-agent mode**, binding each agent to a unique external IPv4 address with ports preserved, inbound policy evaluation against the remote source, and upstream routing (or proxy-ARP) required to deliver bound external IPs to Partition 0's MAC. Because NAPT shares `external_ip` with Partition 0's own sockets, `IT04` must either keep Partition 0's local ephemeral port range disjoint from `40000..=60000` or demultiplex matching NAPT flows ahead of the host stack. On translation, Partition 0 validates the RFC 791 IPv4 header checksum (and completed TCP/UDP/ICMP checksums when neither `VIRTIO_NET_HDR_F_NEEDS_CSUM` nor `VIRTIO_NET_HDR_F_DATA_VALID` is set, allowing IPv4 UDP `0x0000` checksum-absent per RFC 768) before policy evaluation, NAT state mutation, or rewriting; decrements IPv4 TTL (dropping `ttl <= 1`); recomputes the header checksum; rejects IPv4 options (`IHL > 5`), fragments, reserved flag bit `0x8000`, trailing unchecksummed UDP bytes (`udp_len != l4.len()`), and nonzero `gso_size`/`hdr_len` under `GSO_NONE`; and updates TCP/UDP/ICMP checksums incrementally (RFC 1624; UDP `0x0000` "no checksum" is preserved and nonzero results folding to `0x0000` emit `0xFFFF`). ICMP error messages (including Type 3 Code 4 Fragmentation Needed for PMTUD) are currently dropped in both directions, so external path MTUs below `ext_mtu` may black-hole until related-flow ICMP translation is added. When `VIRTIO_NET_HDR_F_NEEDS_CSUM` is set (including `GSO_TCPV4`), only the positive partial IPv4 pseudo-header sum is adjusted for the rewritten IP address so rewritten L4 ports inside `csum_start..` are never double-counted. Partition 0 resolves the upstream gateway MAC address via a bounded RFC 826 ARP cache (64 entries, 60 s TTL, proactive refresh at 75% TTL, rate-limited requests, 64-slot pending queue with 8-slot per-agent sub-quota, 5 s pending TTL, and unregister purge) that checks pending queue admission before allocating NAT state and enforces strict anti-spoofing: replies are accepted only when unicast to Partition 0's MAC, with `eth.src == arp.sha` (valid unicast MAC), `arp.tpa`/`arp.tha` matching Partition 0, `arp.spa` matching the configured gateway IP, and an active pending request.
* **Block Cache and File Pages (No Swap):** Memory management omits swap and `kswapd`. `SnapFS` owns one fixed-size array-backed Clock block cache; `read`/`write` syscalls copy straight between user buffers and cached `SnapFS` blocks, while `MAP_PRIVATE` executable faults populate frames in batches (up to 16 read-ahead pages via `MmuBatch`). These clean pages stay in memory after the last mapping is gone, because builds start the same programs again and again. An allocation that finds no free page takes one of them back, so they never use memory that something else needs. Files that processes map with `MAP_SHARED` have a second copy in memory while they are mapped (§6.4).
* **Pruned Syscall ABI (\~120–140 Syscalls):** Supports unmodified `glibc`/`musl` binaries for Python, Node.js, Go, Rust, and coreutils (`mmap`, `mprotect`, `munmap`, `msync`, `brk`, `clone3`, `execve`, `wait4`, `futex`, `rseq`, `arch_prctl`, `openat`, `read`, `write`, `pread64`, `pwrite64`, `readv`, `writev`, `fallocate`, `statx`, `getdents64`, `epoll_*`, `eventfd2`, `inotify_*`, `pipe2`, pseudo-terminals (`/dev/ptmx`, `/dev/pts`), Unix sockets with descriptor passing, `socket`, `connect`, `bind`, `listen`, `accept4`, `sendto`, `recvfrom`, `clock_gettime`, `nanosleep`, `setitimer`, `timer_create`, `getrandom`), omitting `io_uring`, `bpf`, System V IPC, kernel modules, and nested `namespaces`/`cgroups`.
* **Console Ring & `init` Exit Status:** Guest standard output/error write into `CONSOLE_RING` in `[STATIC_DMA_ARENA]` (§4.2). When `init` exits, the guest writes `exit_status` and sets `exit_status_valid = 1` in `ConsoleRingHeader`. Forwarding console output to the host occurs only in the plain-VM test configuration (`test-console`, `WS06`).

#### `BootInfo` Page Layout (4,096 Bytes, `align(4096)`)

Defined in `crates/hv-abi` (`shared.rs`). `BootInfo::validate` requires `magic == 0x534B_5955_424F_4F54` (`"SKYUBOOT"`), `version == 1`, zero reserved/padding fields and trailing `init_cmdline` bytes, `ipv4_prefix_len <= 32`, `ext_mtu >= 576`, `1 <= ext_mss <= ext_mtu - 40`, `tsc_mult != 0`, `tsc_shift < 64`, `init_cmdline_len <= 512`, `0 < ram_len <= USER_VA_LIMIT` (page-aligned), page-aligned non-overlapping non-empty segments within `ram_len`, `dma_arena_base` 2 MiB-aligned, `dma_arena_len == 16 MiB`, `extra_vcpus <= 3`, and a 64-byte-aligned `vcpu_shared_state_gpa` with `vcpu_shared_state_gpa + 64 * (1 + extra_vcpus) <= ram_len` outside `user_untyped` and `dma_arena`.

| Offset | Field | Type | Notes |
| :--- | :--- | :--- | :--- |
| `0` | `magic` | `u64` | `0x534B_5955_424F_4F54` (`"SKYUBOOT"`) |
| `8` | `version` | `u32` | `1` |
| `12` | `partition_id` | `u32` | Static partition identifier |
| `16` | `ram_len` | `u64` | Total guest GPA RAM length (page-aligned) |
| `24` | `kernel_typed_base` | `u64` | Base GPA of `[KERNEL_TYPED_MEM]` |
| `32` | `kernel_typed_len` | `u64` | Length of `[KERNEL_TYPED_MEM]` |
| `40` | `dma_arena_base` | `u64` | Base GPA of `[STATIC_DMA_ARENA]` (2 MiB-aligned for §7.3 leaf mapping) |
| `48` | `dma_arena_len` | `u64` | Must equal `16 MiB` (`0x0100_0000`) |
| `56` | `user_untyped_base` | `u64` | Base GPA of `[USER_AND_CACHE_UNTYPED]` |
| `64` | `user_untyped_len` | `u64` | Length of `[USER_AND_CACHE_UNTYPED]` |
| `72` | `vcpu_shared_state_gpa` | `u64` | 64 B-aligned GPA of an array with the `VcpuSharedState` of each vCPU |
| `80` | `ipv4_addr` | `[u8; 4]` | Guest IPv4 address (e.g., `10.0.2.2`) |
| `84` | `ipv4_prefix_len` | `u8` | Prefix length (`0..=32`, e.g., `30`) |
| `85` | `ipv4_pad` | `[u8; 3]` | Must be `0` |
| `88` | `ipv4_gateway` | `[u8; 4]` | Gateway IPv4 address (e.g., `10.0.2.1`) |
| `92` | `ext_mtu` | `u16` | External path MTU (`>= 576`) |
| `94` | `ext_mss` | `u16` | External TCP MSS (`1..=ext_mtu - 40`) |
| `96` | `blk_capacity_sectors` | `u64` | `virtio-blk` capacity in 512-byte sectors |
| `104` | `hold_reserve_blocks` | `u64` | Snapshot hold reserve cap (§6.3) |
| `112` | `tsc_mult` | `u32` | Fixed-point `RDTSC`-to-ns multiplier (nonzero) |
| `116` | `tsc_shift` | `u32` | Right-shift exponent (`< 64`) |
| `120` | `tsc_khz` | `u64` | Nominal TSC frequency in kHz |
| `128` | `init_cmdline_len` | `u32` | Valid bytes in `init_cmdline` (`0..=512`) |
| `132` | `extra_vcpus` | `u32` | Number of vCPUs besides vCPU 0 (`0..=3`) |
| `136` | `init_cmdline` | `[u8; 512]` | NUL-separated `argv` for `init` |
| `648` | `lineage_id` | `[u8; 16]` | Snapshot lineage identifier (§6.3) |
| `664` | `reserved1` | `[u8; 3432]` | Must be `0` (pads page to 4,096 B) |

## 6. SnapFS: Single-Device CoW Merkle Filesystem

Targeting a **single logical `virtio-blk` volume** preserves OpenZFS's integrity and incremental streaming model inside \~4,500 lines of verifiable safe Rust.

### 6.1 On-Disk Layout & 64-Byte Block Pointer (`BlkPtr`)

Storage is addressed in 4 KiB logical blocks (`offset_blocks: u64`):

```
+--------------------+------------------------+----------------------------------------------+--------------------+
| Blocks 0..31       | Blocks 32..2079 (8MiB) | Blocks 2080 .. (N - 33)                      | Blocks (N-32)..N-1 |
| Primary Uberblocks | Circular Intent Log    | CoW Data, DNodes, Deadlists, Alloc Tree      | Mirror Uberblocks  |
+--------------------+------------------------+----------------------------------------------+--------------------+
```

In `snapfs-core::uberblock::PoolLayout`, the intent log length `log_blocks` is parameterized (default `DEFAULT_LOG_BLOCKS = 2048` blocks / 8 MiB; minimum `MIN_LOG_BLOCKS = 4` so §6.4 tiny-ring wrap fixtures can use e.g. 8 blocks) with `UBERBLOCK_RING_SLOTS = 32` and `MIN_DATA_BLOCKS = 64`: primary ring `[0, 32)`, intent log `[32, 32 + log_blocks)`, data region `[32 + log_blocks, N - 32)`, and mirror ring `[N - 32, N)`. `total_blocks` must satisfy `N >= 64 + log_blocks + 64`.

```rust
/// Encoded size of one BlkPtr. A 4 KiB indirect block holds exactly 64 of them and no header.
pub const BLKPTR_LEN: usize = 64;
pub const BLKPTRS_PER_INDIRECT: usize = 4096 / BLKPTR_LEN; // 64

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct BlkPtr {
    pub offset_blocks: u64,        // 4 KiB logical block offset (0 = sparse hole)
    pub birth_txg: u64,            // TXG in which this block was allocated (max of subtree)
    pub phys_len_sectors: u16,     // Compressed physical length in 512B sectors (1..=8)
    pub flags: u16,                // Compression, tree level, object type (bit layout below)
    pub phys_blake3: [u8; 16],     // 128-bit truncated BLAKE3 of the stored (physical) payload
    pub logical_blake3: [u8; 16],  // 128-bit truncated BLAKE3 of the logical projection
}
```

Draft v3 called this a 32-byte pointer, but its fields total 40 bytes, with the digest at byte 24 under the x86-64 C layout. That gives 102 pointers per 4 KiB block, not 128. Draft v4 adds a placement-independent logical digest, which §6.3 needs, and pads the pointer to 64 bytes so that an indirect block holds exactly 64 pointers. With fan-out 64, three indirect levels cover a 1 GiB file (262,144 leaves). `snapfs-core` forbids `unsafe`, so the pointer is serialized byte by byte rather than transmuted from a `#[repr(C)]` struct. The in-memory struct layout does not matter; the on-disk encoding is little-endian and defined as follows:

| Offset | Size | Field | Encoding |
| :--- | :--- | :--- | :--- |
| 0 | 8 | `offset_blocks` | `u64` LE |
| 8 | 8 | `birth_txg` | `u64` LE |
| 16 | 2 | `phys_len_sectors` | `u16` LE |
| 18 | 2 | `flags` | `u16` LE: bits 0–1 compression (0 = none, 1 = LZ4), bits 2–4 tree level (0 = leaf), bits 8–15 object type, all other bits 0 |
| 20 | 4 | reserved | zero |
| 24 | 16 | `phys_blake3` | raw bytes |
| 40 | 16 | `logical_blake3` | raw bytes |
| 56 | 8 | reserved | zero |

Decoders reject nonzero reserved bytes or undefined `flags` bits. Both the guest and Partition 0 builds of `snapfs-core` must pass a shared test vector. The pointer below has `offset_blocks = 2080`, `birth_txg = 101`, `phys_len_sectors = 8`, LZ4, leaf, object type 2, `phys_blake3 = 00..0f`, and `logical_blake3 = 10..1f`:

```
00: 20 08 00 00 00 00 00 00  65 00 00 00 00 00 00 00
10: 08 00 01 02 00 00 00 00  00 01 02 03 04 05 06 07
20: 08 09 0a 0b 0c 0d 0e 0f  10 11 12 13 14 15 16 17
30: 18 19 1a 1b 1c 1d 1e 1f  00 00 00 00 00 00 00 00
```

Each pointer carries two digests:

* **Physical digest** (`phys_blake3`) covers the exact stored bytes, including child pointers' offsets and birth TXGs. Every read verifies it, so it authenticates placement as well as content.
* **Logical digest** (`logical_blake3`) is the BLAKE3-128 of the block's *logical projection*, with domain separation between leaf blocks and pointer-bearing blocks. For a leaf data block, the projection is its uncompressed content. A block that embeds `BlkPtr`s (an indirect block, a dnode block, or the object-set root) is projected by replacing every embedded pointer with `(level, object type, logical_blake3)`, where a hole projects to zeros, and by dropping any physical space-accounting fields and each dnode's object generation number. Offsets, birth TXGs, generations, physical lengths, compression choices, and physical digests therefore have no effect, and two trees with the same dataset content in different places have equal logical digests. All-zero leaves are always stored as holes, so sparse and explicit zeros cannot diverge.
* **Canonical tree height.** Because the projection includes each pointer's `level`, the shape of every object's tree must be a function of its content. An object's height (`nlevels`) is always the minimum that addresses its highest non-hole block, or 1 for an empty object. When a write grows an object past its current height, the commit adds levels; when a truncation or hole punch lowers the highest non-hole block, the same commit collapses the tree to the new minimum. Sender and receiver therefore always agree on height for equal content. CoW commit computes both digests while it rewrites each parent; it never reads unchanged children to do so.

**`ObjectType` tags** (stored in `BlkPtr::flags` bits 8–15 and dnode headers): `0 = None` (free/hole), `1 = MetaDnode`, `2 = FileData`, `3 = Directory`, `4 = Symlink`, `5 = AllocTree`, `6 = Deadlist`, `7 = ObjSetRoot`.

**`Dnode` layout (256 bytes, little-endian).** A 4 KiB dnode block holds exactly `DNODES_PER_BLOCK = 16` dnodes with no block header. `MAX_NLEVELS = 5` (fan-out 64 gives span $64^{\text{nlevels}-1}$ blocks, covering up to 64 GiB per object). Free slots (`obj_type = None`) must be canonical all-zero (`nlevels = 0`, `root_bp = BlkPtr::hole()`, zero metadata and reserved bytes). Non-free dnodes require `1 <= nlevels <= 5` and, when `root_bp` is non-hole, `root_bp.level == nlevels - 1` and `root_bp.obj_type == obj_type`.

| Offset | Size | Field | Encoding |
| :--- | :--- | :--- | :--- |
| 0 | 1 | `obj_type` | `u8` (`ObjectType`; `0 = None`/free) |
| 1 | 1 | `nlevels` | `u8` (`0` iff free; `1..=5` otherwise) |
| 2 | 2 | reserved0 | zero |
| 4 | 4 | `mode` | `u32` LE |
| 8 | 8 | `size` | `u64` LE |
| 16 | 8 | `generation` | `u64` LE (excluded from `DOMAIN_DNODE_BLOCK` logical digest) |
| 24 | 4 | `uid` | `u32` LE |
| 28 | 4 | `gid` | `u32` LE |
| 32 | 4 | `nlink` | `u32` LE |
| 36 | 4 | `flags` | `u32` LE |
| 40 | 8 | `atime_ns` | `u64` LE |
| 48 | 8 | `mtime_ns` | `u64` LE |
| 56 | 8 | `ctime_ns` | `u64` LE |
| 64 | 64 | `root_bp` | encoded `BlkPtr` |
| 128 | 8 | `used_blocks` | `u64` LE (excluded from `DOMAIN_DNODE_BLOCK` logical digest) |
| 136 | 120 | reserved1 | zero |

`DOMAIN_DNODE_BLOCK` hashes each dnode's 72-byte logical projection (`obj_type`, `nlevels`, `mode`, `size`, `uid`, `gid`, `nlink`, `flags`, `atime_ns`, `mtime_ns`, `ctime_ns`, and `(root_bp.level, root_bp.obj_type, root_bp.logical_blake3)` or 18 zero bytes if hole; free dnodes project to 72 zero bytes), explicitly omitting `generation`, `used_blocks`, and all physical `BlkPtr` fields (`offset_blocks`, `birth_txg`, `phys_len_sectors`, `compression`, `phys_blake3`).

**`Directory` object layout (`snapfs-core::dir`, little-endian).** A directory is an `ObjectType::Directory` dnode storing a canonical contiguous byte stream of length `dnode.size`. An empty directory (`0` entries) MUST have `dnode.size == 0`, `dnode.nlevels == 1`, and `dnode.root_bp == BlkPtr::hole()`. A non-empty directory (`entry_count >= 1`) starts at stream offset `0` with a 32-byte header followed immediately by `entry_count` variable-length entries with zero inter-entry padding:

| Offset | Size | Field | Encoding |
| :--- | :--- | :--- | :--- |
| 0 | 8 | `magic` | `*b"SKYUDR01"` |
| 8 | 4 | `version` | `u32` LE (`1`) |
| 12 | 4 | `entry_count` | `u32` LE (`>= 1` in non-empty canonical directories) |
| 16 | 16 | `reserved` | zero |

Each directory entry record is encoded immediately after the previous record (first entry at stream offset `32`):

| Offset | Size | Field | Encoding |
| :--- | :--- | :--- | :--- |
| 0 | 8 | `object_id` | `u64` LE (`>= 1`; `0` / `META_DNODE` rejected) |
| 8 | 8 | `generation` | `u64` LE (`>= 1`; target handle generation at `create`) |
| 16 | 1 | `entry_type` | `u8` (`2 = FileData`, `3 = Directory`, `4 = Symlink`) |
| 17 | 1 | `name_len` | `u8` (`1..=255`) |
| 18 | 6 | `reserved` | zero |
| 24 | `name_len` | `name` | raw POSIX bytes (no `'/'`, no `'\0'`, not `"."`, not `".."`) |

Entries MUST be strictly sorted in ascending raw byte lexicographical order (`prev.name < curr.name`), rejecting duplicates and out-of-order records. `dnode.size` MUST equal `32 + sum(24 + name_len)` exactly (no trailing garbage), and unused tail bytes `[dnode.size % 4096 .. 4096]` in the final 4 KiB block MUST be zero. Decoders reject bad magic, unsupported versions, `entry_count == 0` in a header, empty dirs with nonzero size or non-hole `root_bp`, `0 < size < 32`, nonzero reserved or tail-padding bytes, invalid names, unknown `entry_type` tags, `object_id == 0`, `generation == 0`, truncated records, trailing bytes, and unsorted or duplicate names. Directory leaf blocks are encoded via `DOMAIN_LEAF` (`encode_data_block`), so identical sets of `(name, object_id, generation, entry_type)` entries produce bit-for-bit identical blocks, canonical `size` and `nlevels`, and identical `logical_blake3` digests regardless of insertion, deletion, or rename order. Note that `entry.generation` resides inside the directory leaf bytes hashed by `DOMAIN_LEAF` (unlike `Dnode::generation`, which is excluded from `DOMAIN_DNODE_BLOCK`) and is replayed verbatim by `send`/`recv` `WRITE` records (§6.3).

**`SnapshotSlot` layout (192 bytes, little-endian).** Inactive slots (`index >= snapshot_count`) MUST be all zeros.

| Offset | Size | Field | Encoding |
| :--- | :--- | :--- | :--- |
| 0 | 8 | `snap_id` | `u64` LE (`>= 1` when active, unique across active slots) |
| 8 | 8 | `txg` | `u64` LE (`>= 1` when active) |
| 16 | 2 | `name_len` | `u16` LE (`1..=40` when active) |
| 18 | 6 | reserved | zero |
| 24 | 40 | `name` | UTF-8 bytes; trailing bytes `name[name_len..40]` zero |
| 64 | 64 | `root_bp` | encoded `BlkPtr` |
| 128 | 64 | `deadlist_bp` | encoded `BlkPtr` (`hole` if empty) |

**`Uberblock` layout (4,096 bytes, little-endian).** Written to slot `txg % 32` in both the primary ring (`[0, 32)`) and mirror ring (`[N - 32, N)`).

| Offset | Size | Field | Encoding |
| :--- | :--- | :--- | :--- |
| 0 | 8 | `magic` | `*b"SKYUUB01"` |
| 8 | 4 | `version` | `u32` LE (`1`) |
| 12 | 4 | `reserved0` | zero |
| 16 | 8 | `txg` | `u64` LE (`>= 1`) |
| 24 | 8 | `timestamp_ns` | `u64` LE |
| 32 | 8 | `total_blocks` | `u64` LE (matches volume capacity `N`) |
| 40 | 8 | `log_start_block` | `u64` LE (must equal `32`) |
| 48 | 8 | `log_num_blocks` | `u64` LE (`>= 4`; default `2048`) |
| 56 | 8 | `log_replay_from` | `u64` LE (watermark $W_t$, §6.4) |
| 64 | 8 | `log_head_block` | `u64` LE (ring-relative offset `< log_num_blocks`, §6.4) |
| 72 | 32 | `log_key` | raw bytes (per-session 256-bit MAC key, §6.4) |
| 104 | 64 | `root_bp` | encoded `BlkPtr` (active object-set root) |
| 168 | 64 | `alloc_tree_bp` | encoded `BlkPtr` (`alloc_tree` root) |
| 232 | 4 | `snapshot_count` | `u32` LE (`0..=16`) |
| 236 | 4 | `reserved1` | zero |
| 240 | 3072 | `snapshots` | 16 × `SnapshotSlot` (active strictly ascending by `txg`, `snap.txg <= ub.txg`, unused all zero) |
| 3312 | 752 | reserved | zero |
| 4064 | 32 | `checksum` | `BLAKE3-256(bytes[0..4064])` |

Decoders reject bad magic, unsupported versions, checksum mismatches, nonzero reserved or padding bytes, invalid layout bounds, `log_head_block >= log_num_blocks`, invalid embedded `BlkPtr`s (including non-hole pointers outside `[data_start, data_end)` or with `birth_txg` exceeding `ub.txg` — or `slot.txg` for snapshot `root_bp`), unsorted or future snapshots, duplicate `snap_id`s, and nonzero unused snapshot slots. Both `write_uberblock_slot` and `open_newest_uberblock` require `io.num_blocks() == layout.total_blocks()` before any I/O. Opening a pool scans all 64 slots, skips invalid or layout-mismatched or misplaced (`slot != txg % 32`) slots, picks the strictly highest valid `txg`, and returns `RewindRejected` if that `txg` is below a caller-supplied `min_txg` (or if no valid slot exists when `min_txg > 0`). `write_uberblock_slot` writes both ring copies without flushing; TXG commit (`FS11`) enforces `tree blocks -> FLUSH -> uberblock -> FLUSH`.

### 6.2 Birth-TXG & Deadlist Snapshot Lifetime Model

```mermaid
flowchart TD
    UB100["Snapshot S_k (@txg = 100)<br/>(Immutable Root BlkPtr)"]
    UB105["Active Dataset (@txg = 105)<br/>(New CoW Root BlkPtr)"]

    IndA["Indirect Block (birth=95)"]
    IndB["Indirect Block' (birth=105)"]

    L1["Leaf Block A (birth=90)<br/>Shared Zero-Copy"]
    L2_Old["Leaf Block B_old (birth=95)<br/>Overwritten in TXG 105"]
    L2_New["Leaf Block B_new (birth=105)"]
    DL100["Deadlist[S_k @txg=100]<br/>Records B_old (birth 95 <= 100)"]

    UB100 --> IndA
    IndA --> L1
    IndA --> L2_Old

    UB105 --> IndB
    IndB -->|Unmodified Pointer| L1
    IndB --> L2_New
    L2_Old -.->|Appended on CoW Free| DL100
```

SnapFS must keep three kinds of root readable. Their lifetimes differ even when there are no user snapshots:

* **Recovery root:** the root $R_d$ of the newest *durable* uberblock, meaning written and then flushed. A crash during the next commit recovers to $R_d$, so it must stay intact until a replacement uberblock is durable. Older uberblock ring slots are not recovery points. Recovery opens the newest valid uberblock (primary or mirror) and never rewinds past it.
* **Send holds:** volatile in-memory holds on a checkpoint root that Partition 0 is streaming (§6.3). A hold keeps the root readable even after the 32-slot uberblock ring wraps.
* **User snapshots:** durable, recorded in the uberblock together with their deadlists.

1. **CoW Overwrite Rule in `curr_txg`:** When block `bp` is overwritten while $S_{\text{latest}}$ is the newest user snapshot:
   * If `bp.birth_txg <= latest_snap_txg`, append `bp` to `Deadlist[S_latest]`.
   * Otherwise, the `alloc_tree` that `curr_txg` writes records `bp` as free, and `bp` takes the **release path** below.

   **Release path.** Every block that leaves on-disk use goes through this one function, `release(bp, freeing_txg)`. That includes overwrites under Rule 1, blocks returned by snapshot deletion under Rule 2, and blocks whose hold is released or revoked. In memory, `bp` joins the allocatable pool only when nothing can still read it:
   * If `bp` was born in `curr_txg` itself, it is **immediately allocatable**, because no durable root or hold can reference it.
   * If any active send hold has `bp.birth_txg <= hold.txg < freeing_txg`, `bp` goes to **`HeldForSend[newest such hold]`**, recorded together with its `freeing_txg`. The upper bound matters: a hold with `hold.txg >= freeing_txg` pins a root committed at or after the TXG that freed `bp`, so it cannot reference `bp`. For snapshot deletion, `freeing_txg` is the deleting TXG, and the deadlist block was overwritten before that. Without the bound, a released block would jump *forward* into each newer overlapping hold and never drain. The test is still deliberately conservative: it may retain a block that the hold's tree no longer references, but it never releases one the hold still needs.
   * Otherwise, `bp` goes to **`DeferredFree[freeing_txg]`**. It becomes allocatable only after the uberblock for `freeing_txg` and its flush complete, because only then does the recovery root stop referencing it. If that TXG is already durable, `bp` is allocatable at once.

   When a hold is released or revoked, each of its blocks re-enters `release` with its original `freeing_txg` and that hold excluded. It can therefore only move to an *older* hold that still covers it, or on toward `DeferredFree`. *Example:* `bp` is born at TXG 90 while $H_{95}$ is active, is overwritten at 105 (into `HeldForSend[H_95]`), and $H_{106}$ is created at 106. When $H_{95}$ releases, `release(bp, 105)` skips $H_{106}$, because 106 ≥ 105, and `bp` drains to the allocatable pool once TXG 105 is durable.

   *Example:* The latest snapshot is at TXG 100, and the last durable root is at 101. A block born in 101 and overwritten in 102 is recorded as free by TXG 102 but sits in `DeferredFree[102]`. If power fails before uberblock 102 is durable, recovery opens root 101 and finds that block intact. Phase 1 crash tests include this sequence (§9).
2. **$O(\vert\text{Deadlist}\vert)$ Snapshot Deletion Rule:** When deleting $S_k$ (with retained predecessor $S_{k-1}$): blocks in `Deadlist[S_k]` with `bp.birth_txg > S_{k-1}.txg` (every block, if $S_k$ is the oldest snapshot) are recorded as free in `alloc_tree` and take the release path with `freeing_txg` set to the deleting TXG; older blocks merge into `Deadlist[S_{k-1}]`. Deletion never waits on holds, and a hold of any age still protects its blocks, because the release path checks every active hold.

   *Counterexample that Draft v4 allowed:* `bp` is born at TXG 90, send hold $H_{95}$ pins $R_{95}$, and user snapshot $S_{100}$ is created. At TXG 105, `bp` is overwritten and appended to `Deadlist[S_100]`, since 90 ≤ 100. At TXG 106, $S_{100}$ is deleted. Draft v4 waited only for holds newer than $S_{100}$, so it returned `bp` to the allocatable pool once TXG 106 flushed, while $H_{95}$ still referenced it. Under the release path, `bp` goes to `HeldForSend[H_95]`, because 95 ≥ 90. Phase 1 includes this sequence (§9).
3. **Verus Set-Partition Invariant:** At every committed TXG boundary, every physical block $b \in [2080, N - 32)$ belongs to **exactly one** disjoint on-disk set: `LiveReachable`, `Deadlist[S_k]`, or `FreeAllocTree`. In memory, `FreeAllocTree` = `Allocatable` ⊎ `DeferredFree` ⊎ `HeldForSend`, and no block reachable from the recovery root or from a send-hold root is in `Allocatable`.

**On-disk `alloc_tree` encoding (`snapfs-core::alloc_tree`).** `Uberblock::alloc_tree_bp` roots a fan-out-64 CoW Merkle tree (`ObjectType::AllocTree`, `level = 0..=4`) storing `FreeAllocTree`. A sparse hole root (`BlkPtr::hole()`) represents an empty free list (pool 100% allocated). Each 4,096-byte leaf block (`level = 0`, little-endian) uses the `SKYUEX01` format:

| Offset | Size | Field | Encoding |
| :--- | :--- | :--- | :--- |
| 0 | 8 | `magic` | `*b"SKYUEX01"` |
| 8 | 4 | `version` | `u32` LE (`1`) |
| 12 | 4 | `entry_count` | `u32` LE (`0..=254` at raw leaf codec; `1..=254` in every leaf of a non-hole tree) |
| 16 | 16 | `reserved` | zero |
| 32 | 4064 | `extents` | `entry_count` pairs of `(start_block: u64, len_blocks: u64)` LE; trailing slots `entry_count..254` all zero |

Every extent must have `len_blocks >= 1`, no `u64` overflow, and lie within `[data_start, data_end)`. Extents are strictly sorted and non-adjacent (`prev.end < next.start`) both within each leaf and across leaf boundaries. Non-full leaves (`1 <= entry_count <= 254`) are permitted in multi-leaf trees (maximal 254-extent packing per leaf is not required; only `entry_count >= 1` is required for every leaf in a non-hole tree), allowing `PoolAllocator::persist` to converge across fan-out threshold cliffs when enough allocatable blocks exist (e.g., `256` or `16,322` isolated 1-block extents). Residual shape gaps (`r = 2, 66, 67`, and analogous gaps at higher levels) remain if deferred or held blocks prevent both coalescing and stepping across the gap; in those states `persist` returns `NoSpace` and rolls back cleanly. Leaf and indirect blocks reuse `codec::{encode_data_block, encode_indirect_block, decode_from_io_block}` with full `phys_blake3` verification on load. Strict decoders reject bad magic, unsupported versions, nonzero reserved header bytes, `entry_count > 254`, zero-length or overflowing extents, unsorted/overlapping/adjacent extents, nonzero trailing slots, empty leaves in non-hole trees, duplicate tree-node block offsets, tree-node blocks that overlap the tree's own free extents, out-of-region extents or block pointers, unexpected `obj_type`/`level`, non-canonical hole pointers, and all-hole indirect blocks. `PoolAllocator::persist` allocates blocks for the new tree using a batched lowest-LBA convergence loop that balances extents across non-empty leaves across threshold cliffs, encodes blocks uncompressed (`Compression::None`, `phys_len_sectors = 8`, because SnapFS allocates whole 4 KiB blocks and avoids per-call LZ4 scratch allocation in `no_std`; loaders accept both `None` and `Lz4`), writes tree blocks without flushing, and rolls back cleanly on `NoSpace` or I/O error. TXG commit (`FS11`) owns flush ordering (`tree blocks -> FLUSH -> uberblock -> FLUSH`) and block-reservation headroom policy (keeping enough allocatable blocks to persist `alloc_tree` without hitting deferred-free saturation or residual shape gaps).

**On-disk deadlist encoding (`snapfs-core::snapshot`).** Each `SnapshotSlot::deadlist_bp` roots a fan-out-64 CoW Merkle tree (`ObjectType::Deadlist`, `level = 0..=4`) storing `Deadlist[S_k]` (the prior-TXG dataset blocks born at or before `S_k.txg` that were later overwritten or merged into `S_k`). A sparse hole root (`BlkPtr::hole()`) represents an empty deadlist. Each 4,096-byte leaf block (`level = 0`, little-endian) uses the `SKYUDL01` format:

| Offset | Size | Field | Encoding |
| :--- | :--- | :--- | :--- |
| 0 | 8 | `magic` | `*b"SKYUDL01"` |
| 8 | 4 | `version` | `u32` LE (`1`) |
| 12 | 4 | `entry_count` | `u32` LE (`0..=63` at raw leaf codec; `1..=63` in every leaf of a non-hole tree) |
| 16 | 48 | `reserved` | zero |
| 64 | 4032 | `entries` | `entry_count` encoded 64-byte `BlkPtr`s; trailing slots `entry_count..63` all zero |

Every deadlist entry must be a valid non-hole `BlkPtr` pointing inside `[data_start, data_end)` with `1 <= entry.birth_txg <= S_k.txg`. Entries are strictly sorted by `offset_blocks` ascending (`prev.offset_blocks < next.offset_blocks`) both within each leaf and across leaf boundaries, rejecting duplicates in $O(1)$ per entry. Deadlist tree nodes carry `obj_type == ObjectType::Deadlist`, `1 <= node.birth_txg <= ub.txg`, and `child.birth_txg <= parent.birth_txg`, and are packed maximally left-to-right (up to 63 entries per leaf, 64 children per indirect block; no cliff convergence is needed because deadlist node blocks are allocated outside the deadlist entries). Leaf and indirect blocks reuse `codec::{encode_data_block, encode_indirect_block, decode_from_io_block}` with full `phys_blake3` verification on load; writers emit uncompressed blocks (`Compression::None`, `phys_len_sectors = 8`) while loaders accept both `None` and `Lz4`. Strict decoders reject bad magic, unsupported versions, nonzero reserved header bytes, `entry_count > 63`, nonzero trailing slots, hole or invalid `BlkPtr` entries, out-of-region entries or tree nodes, `entry.birth_txg == 0` or `entry.birth_txg > S_k.txg`, `node.birth_txg == 0` or `node.birth_txg > ub.txg`, `child.birth_txg > parent.birth_txg`, unsorted or duplicate entry offsets, empty leaves in non-hole trees, duplicate tree-node block offsets, tree-node blocks that appear inside the deadlist's own entries, unexpected `obj_type`/`level`, non-canonical hole pointers, non-hole children after a hole at any indirect level, underfilled non-final leaves (`< 63`) or indirect blocks (`< 64`), non-minimal tree height (single-child root), and all-hole indirect blocks. When Overwrite Rule 1 appends to `Deadlist[S_latest]` during TXG commit, the updated tree is written CoW without flushing before Barrier #1, newly allocated deadlist tree-node blocks join `allocated`, and superseded prior-TXG deadlist tree-node blocks are pool-global metadata (never added to any deadlist) freed via `on_disk_free` -> `DeferredFree[curr_txg]`. Non-I/O errors (including `NoSpace`) roll back allocator and snapshot-slot updates cleanly; I/O errors poison the volume to `VolumeState::Failed`.

### 6.3 Partition-0 Cooperative Incremental `send` / `recv` to Object Stores

Running `snapfs-core::send` and `recv` inside **Partition 0** keeps backup `ioctl`s, object-store TLS stacks, and DEKs completely outside agent microVMs.

**Stream scope and the equality `recv` provides.** A stream carries the *dataset object set*: dnodes, directories, and file data. It does not carry pool-local metadata such as uberblocks, `alloc_tree`, deadlists, the intent log, or holds. `recv` is a **logical replay**. The receiver allocates every block itself, so its physical layout, and therefore its root `phys_blake3`, generally differs from the sender's. Placement-preserving image restore is not supported. Writing $L(\cdot)$ for a root's `logical_blake3` (§6.1) and $A \preceq B$ for "A is a verified ancestor of B" (defined below), the property that §9 proves and tests is:

$$
L(\text{recv}(R, \text{send}(A, B))) = L(B) \quad \text{whenever} \quad L(R) = L(A) \;\land\; A \preceq B
$$

**Identity.** A checkpoint is named by its `ManifestId` (§6.5), not by a TXG. A *lineage* is a single-writer chain of manifests. TXG numbers are local to one pool and are never compared across pools.

**Ancestry precondition for the birth-TXG fast path.** Subtrees with `bp.birth_txg <= base_txg` are pruned in $O(1)$. The pruning is sound only when the base is an ancestor of the target *in the sending pool's own history*. The pool's live dataset must have passed through the base tree at local TXG `base_txg` and then reached the target by CoW alone, with no restore, `recv`, rollback, or branch switch in between. Only then was every block born at or before `base_txg` already present in the base. Counterexample: two branches fork at TXG 100, and branch B rewrites a leaf at 105 and keeps it through 120. `send(A@110 → B@120)` would skip that leaf because 105 ≤ 110, even though A never had it. Partition 0 therefore records, per agent, the one base the fast path may use: the agent's last pinned manifest and the local TXG at which the pool's tree matched it. Partition 0 sets this record when a checkpoint is pinned or a stream is received, and it clears the record when the pool is rolled back or switched to another branch. Siblings are sent from their common ancestor if the receiver holds it; otherwise they get a full send.

**Stream header and receiver check.** Every stream begins with a header naming the target manifest's lineage, physical root, and logical digest. An incremental stream's header also names the exact base `ManifestId` and that base's logical digest. Before applying any record, `recv` checks two things: that Partition 0's record shows the receiving pool's live tree as the result of that base manifest, and that the pool's root `logical_blake3` equals the base's logical digest. If either check fails, it rejects the stream without modifying state.

**Stream records.** Deletions and shrinking objects need explicit records, not only holes inside rewritten indirect blocks:

* `OBJECT { id, type, size, nlevels, attrs }` describes every dnode whose block changed since the base. Each dnode carries a generation number (the local TXG that created the object). If an object's generation is newer than `base_txg`, the object was created, or its slot reused, after the base. In that case the sender marks the record *replace* and sends the whole object, and `recv` frees any existing object in that slot before creating the new one. Otherwise `recv` updates the object in place and frees every block the incoming record rules out, whether or not `size` changed: every block past `ceil(size / 4096)`, and every block at or beyond the span that the incoming `nlevels` can address (block index $\ge 64^{\text{nlevels} - 1}$).
* `FREEOBJECTS { first, count }` covers every empty dnode slot in a rewritten dnode block, so that unlinked objects and their subtrees are freed. The object set's meta-dnode, which holds the dnode array, is sent as an `OBJECT` record of its own, and `recv` frees every object whose ID lies beyond the span its incoming `nlevels` can address.
* `WRITE { id, block, data }` and `FREE { id, first_block, count }` cover data blocks born after `base_txg` and holes in every rewritten pointer-bearing block. That includes the root pointers embedded in a rewritten dnode, so a collapsed `nlevels = 1` object whose root pointer is a hole sends `FREE { id, first_block: 0, count: 1 }`.

These rules matter because a height collapse removes indirect blocks that the sender never visits. *Counterexample from review:* in base $A$, object 5 has `size` = 256 KiB, block 0 = `"a"`, and block 10 = `"b"`, so `nlevels = 2`. In TXG 105 the guest overwrites block 10 with zeros without changing `size`. Block 10 becomes a hole, and the object collapses to `nlevels = 1`, with the dnode pointing straight at the unchanged block 0. `send` prunes block 0 and never sees the vanished indirect block, so it emits no `FREE` for block 10. The span rule makes `recv` drop block 10 anyway, because $10 \ge 64^0$.

`recv` applies every record through the normal SnapFS write path, so the commit re-collapses each object, and the meta-dnode, to canonical height (§6.1) after `FREE` records too.

**Commit and base bookkeeping.** `recv` applies a whole stream in one local TXG. It then compares its new root's `logical_blake3` with the target's, and on a mismatch it discards that TXG. On success, Partition 0 records the *receiving pool's* local commit TXG as that agent's fast-path base. A manifest's `sender_txg` is sender-local and informational only (§6.5). It is never used as `base_txg` by another pool: a pool restored at local TXG 1 from a manifest with `sender_txg = 500` would otherwise prune the next 499 local TXGs of writes.

**Send holds.** Before acknowledging a checkpoint, the guest places a send hold on the committed root. The root and all of its descendants then stay readable while Partition 0 streams them, regardless of uberblock ring wrap or later overwrites (§6.2).

1. On `EV_SNAP_DOORBELL`, the guest commits TXG $t$ in the order tree blocks, `FLUSH`, uberblock, `FLUSH`. Before running any further operation, it creates hold $H_t$ on root $R_t$ and writes `SnapAck { lineage_id, txg: t, root: BlkPtr, hold_id }` into the snapshot control queue in `[STATIC_DMA_ARENA]`. Only then does it call `HvCall::SnapCommitAck`. The streamer starts from `root.offset_blocks` and checks every block it reads against its parent's `phys_blake3`. It never re-reads the uberblock ring.
2. Partition 0 releases the hold by posting `SnapRelease { hold_id, outcome }` and raising `EV_SNAP_DOORBELL`. It does so once it has read every block the stream needs (the stream is fully staged), or when it cancels the send. Release does not wait for the remote pin.
3. Each agent has at most two active holds. A checkpoint tick that arrives while two are outstanding is acknowledged as `skipped` and folded into the next tick.
4. Blocks retained only by holds are capped at `hold_reserve_blocks`, which the boot-info page sets (default: 10% of the data region). When a write would exceed that cap, or the allocator would otherwise run out of space, the guest **revokes** holds from oldest to newest until the retained blocks fit under the cap and the allocation can proceed. Revoking only the oldest hold is not enough: blocks overwritten after a newer hold was created sit in that newer hold's set, so the oldest hold may free nothing. For each revoked hold, the guest posts `SnapRevoke { hold_id }`, notifies Partition 0, and returns the hold's blocks through the release path. Guest writes continue. Revocation is safe even if Partition 0 does not cooperate: any reused block the streamer reads fails `phys_blake3` verification, the send aborts, and nothing is pinned. The next checkpoint is sent incrementally from the agent's last *pinned* manifest, which the guest does not need to keep locally.
5. Holds are volatile. A guest restart drops them all (their blocks are already free on disk), and Partition 0 cancels any in-flight send for that guest.

**Snapshot control record wire formats (`crates/hv-abi::snap_ctrl`, little-endian).** Records travel in fixed aligned slots over `SNAP_CTRL_G2P_RING` (32 × 128 B slots; `SnapAck`, and `SnapRevoke` zero-padded to 128 B) and `SNAP_CTRL_P2G_RING` (128 × 32 B slots; `SnapRelease`) in `[STATIC_DMA_ARENA]` (§4.2). Ring `head`/`tail` cursors are wrapping `u32` slot indices (`idx & (SLOTS - 1)`), so every `SnapAck` referenced by `HvCall::SnapCommitAck { ack_dma_off }` is contiguous and 128-byte aligned. Decoders reject wrong lengths, wrong tags, unknown enum bytes, and nonzero reserved bytes.

| Record (size) | Tag `[0]` | Kind `[1]` | Payload | Reserved (must be `0`) |
| :--- | :--- | :--- | :--- | :--- |
| `SnapAck` (`128` B) | `0x01` | `status`: `0 = Committed`, `1 = Skipped` | `[8..24]` `lineage_id: [u8; 16]`; `[24..32]` `txg: u64`; `[32..40]` `hold_id: u64`; `[40..104]` `root_blkptr: [u8; 64]` (opaque encoded `BlkPtr`) | `[2..8]`, `[104..128]` |
| `SnapRelease` (`32` B) | `0x02` | `outcome`: `0 = Staged`, `1 = Cancelled`, `2 = Error` | `[8..16]` `hold_id: u64` | `[2..8]`, `[16..32]` |
| `SnapRevoke` (`32` B) | `0x03` | `reason`: `0 = ReserveExceeded`, `1 = AllocatorPressure`, `2 = Restart` | `[8..16]` `hold_id: u64` | `[2..8]`, `[16..32]` |

When `SnapAck.status == Skipped`, both encode and decode require `txg == 0`, `hold_id == 0`, and `root_blkptr == [0; 64]`.

```mermaid
sequenceDiagram
    autonumber
    participant Coord as Attested Control Plane (Raft/Multi-Raft)
    participant P0 as Partition 0 (Multi-Tenant Batcher + Streamer)
    participant HV as cvm-hv (Ring 0 Micro-Hypervisor)
    participant L2 as Agent Partitions 1..M (Guest SnapFS)
    participant S3 as Untrusted Object Store (S3/GCS)

    Coord->>P0: Epoch Checkpoint Tick (Agents 1..M)
    P0->>HV: Inject EV_SNAP_DOORBELL across Partitions 1..M
    HV->>L2: Set VcpuSharedState.pending_events |= EV_SNAP_DOORBELL
    L2->>L2: Commit TXG t (tree blocks, FLUSH, Uberblock, FLUSH)
    L2->>L2: Place send hold H_t on root R_t, write SnapAck to DMA arena
    L2->>HV: HvCall::SnapCommitAck(ack_dma_off)
    HV-->>P0: Deliver SnapAck records for Agents 1..M

    P0->>P0: Check recorded base is a verified ancestor (else full send)
    P0->>P0: snapfs_core::send(base -> R_t) per Agent, verifying phys_blake3 on every read
    P0-->>L2: SnapRelease(hold_id) + EV_SNAP_DOORBELL once the stream is staged
    P0->>P0: Pack LZ4 extents into 4–16 MiB AEAD Packfiles + VAES Dual-Check
    P0->>S3: Multipart PUT packfiles, then index, then manifest
    P0->>P0: Confirm every upload completed with the expected checksum
    P0->>Coord: Single Batched RPC: PinRoots([(lineage, epoch, expected_head, new_manifest), ...])
    Coord-->>P0: Per-Agent CAS Results (1 Raft Group-Commit for all M agents)
```

### 6.4 Intent Log Ring, Replay Watermark & `fsync`

The 8 MiB intent log (blocks 32..2079) is a ring of self-identifying, variable-length records. Every record starts on a 4 KiB block boundary and carries a monotonically increasing 64-bit sequence number, the TXG it belongs to, its length in blocks, and a 128-bit MAC. Records hold their data inline, including untrusted user file data. A write larger than half the ring goes through a TXG commit instead of the log.

* **Replay watermark and head.** The uberblock for TXG $t$ records three log fields (byte offsets in §6.1): `log_replay_from` $W_t$, the sequence number of the first record whose operation is *not* contained in tree $t$; `log_head_block`, the ring-relative block offset (`< log_num_blocks`) where record $W_t$ starts; and `log_key`, described next. Recovery opens the newest valid uberblock, starts at `log_head_block`, and replays records with contiguous sequence numbers starting at $W_t$, following each record's length to find the next. It stops at the first record that is missing, has an unexpected sequence number, or fails its MAC. Records below $W_t$ are never replayed, so each acknowledged operation is applied exactly once.
* **Keyed records.** Each record's MAC is keyed BLAKE3-128 under `log_key` over `(seq, start_block, header, payload)`. An unkeyed checksum is not enough: stale inline user data left in the ring by an earlier wrap could contain a crafted header with `seq == W_t` and a matching checksum, which recovery would replay as a forged operation. `log_key` is a fresh 256-bit secret that the guest kernel generates each time it opens the pool. Before it writes the first log record of that session, the kernel commits a TXG whose uberblock carries the new key. No syscall exposes the key, and every record written in an earlier session, including any record recovery chose not to replay, fails the new key's MAC and can never be resurrected. A per-session key suffices, and avoids the problem a per-TXG key would create: records written while TXG $t+1$ is still committing would be keyed under a value that recovery from uberblock $t$ could not know.
* **Tail advance.** A ring slot becomes reusable only when every record in it has a sequence number below $W_d$, where $d$ is the newest *durable* uberblock. Flushing the log itself never makes slots reusable.
* **`fsync` with a full ring.** Sometimes the records an `fsync` needs do not fit in the reusable space. The `fsync` then forces a TXG commit (tree blocks, `FLUSH`, uberblock with the new watermark, `FLUSH`), which makes the pending operations durable in the tree itself, and returns once that commit completes. If the commit fails, `fsync` returns `EIO` and acknowledges nothing (§7.1, pipeline 4). No `fsync` ever overwrites a record at or above $W_d$.
* **Bounded unsynced state.** Programs may write any amount of data without calling `fsync`, so the kernel memory held for uncommitted changes has two limits. First, the operations queued for the next log append, which include a copy of written data, may need at most 1 MiB of log space. Past that, or while no log key is committed, the queue is dropped and the next `fsync` commits a TXG instead. Later operations are not logged before that commit either, because logging them alone would lose the dropped ones. Second, once the open TXG's lists of changed blocks and objects reach 512 KiB, the next mutation commits the TXG before it runs. That commit keeps blocks pinned by send holds (§6.3) like any other, so it is skipped while the holds are kept in a table that SnapFS cannot see.
* **Deleting and shortening large files.** The list of freed blocks counts towards the second limit, so a file is freed from its end in steps of at most 2,048 allocated blocks (8 MiB), and the TXG may commit between two steps. Holes cost no steps. Removing the last name of a file first leaves it in the object set with `nlink == 0`. The object-set root counts such objects, and the next writable mount frees those that a crash left behind, so no space is lost. A crash while a file is being shortened may leave it with a size between the old and the new one.
* **Space kept for deleting.** A step writes a few blocks, and only the commit after it gives the freed ones back. Any operation that does not free space therefore fails with `ENOSPC` rather than leave less than 32 blocks (128 KiB) on top of what the next commit needs, so a full volume can always be emptied again. One that does free space may use those 32 blocks, but not what the next commit needs. The blocks a commit needs for the deadlist of a user snapshot are not counted. When space runs low, the TXG also commits earlier. On a volume that an older version filled further, a file of up to 24 MiB is freed at once, which takes no new blocks. A larger one stays until there are about 7 free blocks.
* **Deleted files that are still open.** The agent kernel tells `SnapFS` to keep files that lose their last name. After each system call that can remove a name, close a descriptor or unmap memory, and after each exit, it frees those that no process has open or mapped. They are on disk with a link count of 0, so after a crash the next writable boot frees them like any other leftover. Removed directories are freed at once.
* **Writable shared mappings.** All `MAP_SHARED` mappings of a file use the same frames, so processes see each other's changes at once. `SnapFS` keeps its own copy, which `read` and `write` use. Pages are mapped read-only until the first write; that page fault marks the page as changed and has `SnapFS` hold enough free blocks to save it, or the process gets `SIGBUS`. That space includes the indirect blocks and a reserve for the metadata of a commit, because every save writes to new blocks and only a commit frees the old ones. The agent kernel saves the changed pages, and makes them read-only again, before a call that reads or changes the file, for `fsync` and `msync(MS_SYNC)`, before a checkpoint, and when no process maps them any more. After a call has changed the file, it loads the pages again. If that fails, it unmaps them, and the next access loads them. One vCPU at a time runs the kernel, so another thread that writes to such a page during the call waits for its end, and no change is lost. It can read the old contents until the page is loaded again. On a full disk, the kernel itself can still write to a page that is in memory, for example a robust list. Such pages stay in memory until there is space. If they are more than 1 MiB, those that no process maps any more are given up, and the next `fsync` of the file reports it. Mapped pages stay in memory until more than 24 MiB of them are; then all that can be saved are unmapped, and the next access loads them. So the kernel loads a page again before it uses it for the arguments of a call, a signal frame, a restartable sequence or the robust list of a thread that exits. There are never more than 32 MiB: a large `write` from such a mapping can write less than it was asked to, and a process gets `SIGSEGV` if there is no room for a page because too many others can't be saved. The file's `mtime` changes when pages are saved, not when they are written. A time that a program sets with `utimensat` stays, because the pages are saved before it. `fallocate` only checks that there is enough space, because every write goes to new blocks, and it does not punch holes. A writable boot creates `/dev/shm`, where `shm_open` and `sem_open` keep their files, and deletes the files that are left there.
* **No sequence gaps.** An `fsync` that covers record $k$ is acknowledged only once every record at or below $k$ is durable, so acknowledged records always form a contiguous prefix. Any failed write to the intent log fails the volume, exactly as a failed `FLUSH` does (§7.1, pipeline 4). Otherwise a failed append at $k$, followed by an acknowledged $k + 1$, would leave a gap that stops recovery at $k$ and silently loses $k + 1$.

Phase 1 exercises this with a tiny-ring fixture (for example, eight blocks) so that the log wraps within a few operations. With crashes injected at every write and flush boundary, every acknowledged operation must appear exactly once in the recovered state. The fixture also plants crafted record headers inside user file data, crashes before the record at `log_head_block` is rewritten, and injects a failed log write; none of these may replay a forged record or lose an acknowledged one.

### 6.5 Checkpoint Manifests, Remote Pins & Writer Epochs

A successful remote pin certifies two things: the checkpoint can be restored from objects that already exist, and the writer that pinned it was allowed to advance the lineage.

**Manifest.** Each published checkpoint has an immutable manifest:

```rust
pub struct CheckpointManifest {
    pub lineage_id: [u8; 16],
    pub seq: u64,                      // base.seq + 1 whenever base is Some; 0 only when base is None
    pub writer_epoch: u64,             // fencing epoch from AcquireWriter or Fork
    pub sender_txg: u64,               // sender-local TXG; informational, never a base for another pool
    pub root_phys_blake3: [u8; 16],    // sender's physical root
    pub root_logical_blake3: [u8; 16], // placement-independent dataset digest (§6.3)
    pub base: Option<ManifestId>,      // None for a full send
    pub index: ObjectRef,              // immutable index mapping stream records to packfile extents
    pub packs: Vec<ObjectRef>,         // every packfile the stream reads
}
// ObjectRef = (object key, length, BLAKE3-256 of the stored ciphertext).
// ManifestId = BLAKE3-256 of the manifest's canonical encoding.
```

**Publication order.** For each agent, Partition 0 uploads packfiles first, then the index, then the manifest. It treats an object as published only after the store confirms the completed write and the reported checksum matches the expected one. The object store must provide read-after-write consistency for new objects, as S3 and GCS do. An agent joins a `PinRoots` batch only when all of its objects are published and its `base` is that lineage's current pinned head.

**Pin semantics.** `PinRoots` carries a batch of independent per-agent compare-and-set operations, each `(lineage_id, writer_epoch, expected_head, new_head)`. The coordinator advances a lineage's head only if the current head equals `expected_head` and `writer_epoch` equals the lineage's current epoch. One agent's failure does not affect the others in the batch. Retries are keyed by manifest identity: if the head already equals `new_head`, recorded with the same `expected_head` and epoch, the coordinator returns success without publishing anything new. A lost reply is therefore harmless.

**Writer epochs.** Attestation proves that an instance runs approved code. It does not decide which of two correctly attested instances may continue a lineage, and both may read the same authentic checkpoint. To *resume* writing, an instance calls `AcquireWriter(lineage_id, expected_head, instance_key)`. The coordinator atomically checks that the head still equals `expected_head`, increments the lineage's writer epoch, and binds the new epoch to `instance_key`. Every later `PinRoots` entry carries that epoch, so the previous writer is fenced out. An instance that opens a checkpoint other than the current head either stays read-only or calls `Fork(parent_lineage, manifest, instance_key)`. `Fork` creates a new lineage whose head is initialized to the forked manifest, at epoch 1 bound to `instance_key`. The new lineage's first `PinRoots` therefore uses `expected_head` = the forked manifest, and its first manifest has `base` = the forked manifest and `seq` = forked `seq` + 1, so the rule that a pinned manifest's `base` is the current head needs no special case.

**Caller authentication.** `instance_key` is the signing key Partition 0 generates at boot. The coordinator accepts `AcquireWriter`, `Fork`, `PinRoots`, and `QueryHead` only over a session in which Partition 0 has proven possession of that key, and it applies each `PinRoots` entry only if the session's key is the one bound to the lineage's current epoch, not merely if the request carries the right epoch number. Partition 0 attests the key to the coordinator the same way it attests to the KMS (§8.1), except that `REPORT_DATA` uses the separate domain tag `"skyuos/p0-coord/v1"`, so evidence produced for one protocol cannot be replayed into the other.

**Attested coordinator wire protocol (`CK13`).** Over the network, Partition 0 talks to the coordinator across a strict TLS 1.3 connection (`WebPkiServerVerifier`, session resumption disabled, trusted timestamp floor) carrying canonical length-prefixed binary frames. In `CK13` wire v1, the coordinator endpoint itself is authenticated by WebPKI only (not hardware-attested), and `CK08`'s signed request envelopes (`prepare_*`/`execute_signed_*`, `head_seq`) are deferred beyond wire v1 in favor of session-bound `P0CoordV1` attestation:

1. **Frame header (20 bytes, little-endian).** `magic` (`"P0CD"`, 4 B) ‖ `version` (`1`, 1 B) ‖ `opcode` (1 B) ‖ `flags` (`0`, 2 B) ‖ `request_id` (`u64 >= 1`, strictly monotonic per connection, 8 B) ‖ `payload_len` (`u32 <= 65536`, 4 B). Decoders reject bad magic, unsupported versions, non-zero flags, zero or non-increasing `request_id`, unknown opcodes or enum tags, invalid booleans/`Option` tags, oversized headers (before buffering the payload), truncation, and trailing bytes (both inside and outside the declared payload).
2. **Channel binding & handshake.** After TLS 1.3 completes, both endpoints independently derive a 32-byte RFC 8446 §7.5 exporter using label `"EXPORTER-skyuos-p0-coord-v1"` and context `"skyuos/p0-coord/v1"`; the exporter is never sent on the wire. The client sends `GetChallenge` (`0x01`) and receives `Challenge` (`0x81`: 32-byte nonce + `expires_at_ns`; challenge issuance is rate-limited per connection and the issued nonce is bound strictly to that connection's state). The client obtains `P0CoordV1` evidence binding `(hpke_pubkey, signing_pubkey, nonce, tls_exporter)`, signs the `"skyuos/p0-coord-pop/v1"` proof-of-possession transcript, and sends `AttestSession` (`0x02`). The server verifies the nonce matches this connection's `pending_challenge`, verifies the evidence, nonce freshness, recomputed `REPORT_DATA` against its own TLS exporter, and PoP signature, binds the connection to `instance_key`, and replies `Attested` (`0x82`: echoed `session_key`). The client verifies `session_key` equals its boot signing key and zeroizes the exporter. Re-attestation on an already-attested connection is rejected.
3. **RPC frames, chunking, paginated history & membership.** Authenticated requests are `AcquireWriter` (`0x03`), `Fork` (`0x04`), `PinRoots` (`0x05`, at most 256 entries per frame; clients chunk larger batches sequentially under one shared deadline), `QueryHead` (`0x06`), `QueryHistoryPage` (`0x07`, `offset` + `limit <= 512`), and `ContainsManifest` (`0x08`, `lineage_id` + `manifest_id`), with matching responses `0x83..=0x86`, `0x88`, `0x89`, and structured `Error` (`0x87`, carrying a canonical error code and optional `current_head` for `HeadMismatch`). `QueryHead` always succeeds regardless of history length, returning authoritative metadata (`head`, `writer_epoch`, `bound_key`), `history_total`, `history_start`, and the newest up-to-512 manifest window; `QueryHistoryPage` retrieves older entries and `ContainsManifest` checks full server-side history membership (so `open_readonly` works past 512 pins). Cached snapshots with `history_start > 0` are treated as truncated and never returned as complete history from `get_lineage`. Any RPC sent before `AttestSession` succeeds is rejected with `Unattested` and closes the connection.
4. **Fail-closed teardown & recovery.** RPC deadlines track the caller's monotonic clock (with an idle wait hook driven by `next_poll_delay_ns`, capped to 10 ms per slice, waking early on inbound RX frames), not poll counts. Any framing violation, pre-buffered or leftover trailing bytes, premature reply before request transmission finishes, attestation error, wrong-domain (`"skyuos/p0-kms/v1"`) evidence, EKM mismatch, mismatched `session.instance_key()`, wrong `request_id` or `lineage_id`, semantic response mismatch (e.g. `AcquireWriter` epoch 0, `Fork` epoch != 1, mismatched `Pinned` head/epoch, inconsistent history window/offset/empty page/epoch 0/`history_total`), unexpected response opcode, server `InternalError`, timeout, or EOF immediately aborts the TLS session and zeroizes buffered plaintext and secrets. Ambiguous post-send failures (including server `InternalError`) on mutating RPCs surface as `ReplyDropped` through the `Coordinator` trait; `Coordinator::fetch_lineage` and `Coordinator::query_manifest_membership` run live queries (reconnecting and re-attesting automatically when a `CoordAttestationClient` reconnect provider is installed), while callers (`CK11`/`PinBatcher`) own retrying `PinRoots` idempotently.

**Coordinator rollback is out of scope.** The coordinator is a Raft group of attested replicas with independent storage. This design assumes an adversary cannot restore a majority of them to older state. A deployment that cannot accept that assumption must anchor writer epochs in an independent monotonic reference, such as a hardware monotonic counter or an append-only transparency log. Partition 0 must then refuse to pin after any coordinator recovery until the latest epoch has been re-established against that reference.

Phase 3 tests this protocol against a mock store and coordinator:

* a partial upload leaves the old head active;
* a lost reply to a committed pin returns the same new head on retry, without a second publication;
* a pin from a fenced epoch is rejected.

### 6.6 Three Milestones That Do Not Imply Each Other

| Milestone | Reached when | Does not establish |
| :--- | :--- | :--- |
| **Locally durable** | `fsync` returns: the intent-log append (or a forced TXG commit) and a covering `FLUSH` have both completed successfully (§6.4, §7.1). | That any remote copy exists. |
| **Remotely restorable** | `PinRoots` commits a manifest whose packfiles, index, and base were all published first (§6.5). | That any instance may write after restoring it. |
| **Authorized to advance** | `AcquireWriter` or `Fork` returns a new writer epoch bound to this instance's key (§6.5). | That this instance's later writes are durable or pinned. |

## 7. Runtime Performance Model, Cross-Layer Batching & Host Packing

Without batching, paravirtualized address-space switching and multi-layer storage encryption suffer under high-frequency event storms (`fork`/`exec` compiler bursts, small-packet TCP streams, and concurrent `fsync`s across dozens of agents). Because every layer from `linux-abi` down to `Partition 0` is co-designed, the stack implements **adaptive cross-layer batching**: zero-delay pass-through at queue depth 1 (preserving low single-request latency) and automatic coalescing as in-flight load rises.

### 7.1 Five Cross-Layer Batching Pipelines Under Load

```mermaid
flowchart LR
    subgraph L2Guest["Agent Partition k (CPL3 Guest)"]
        SysB["1. VM Batcher<br/>execve / fork / munmap<br/>(Up to 64 PTEs/call)"]
        BlkB["2. SnapFS TXG &<br/>Intent-Log Coalescer<br/>(64KiB–256KiB extents)"]
        NetB["3. 64KiB TCP GSO<br/>Super-Frames<br/>(~45x fewer ring ops)"]
    end

    subgraph Ring0["cvm-hv (CPL0)"]
        MmuB["HvCall::MmuBatch<br/>1 Transition + 1 INVPCID"]
    end

    subgraph Part0["Partition 0 Multi-Tenant Harvester (Dedicated Cores)"]
        Poll["4. Adaptive EVENT_IDX Poller<br/>Drains Rings Across All Active<br/>Agents w/o Doorbell Hypercalls"]
        Vaes["8-Block Interleaved VAES<br/>Encrypt-then-Decrypt Pipeline<br/>+ Group-Commit L0_SWIOTLB Flush"]
        S3B["5. S3 Packfile Bundler &<br/>Batched Raft Root-Pinning RPC"]
        Poll --> Vaes --> S3B
    end

    SysB -->|"MmuOp[64]"| MmuB
    BlkB & NetB -->|Shared DMA Rings| Poll
```

1. **PV-MMU Page-Table Batching (`HvCall::MmuBatch`):**
   * *Bottleneck:* Process lifecycle bursts (`fork`, `execve`, dynamic linker `.so` loading, `munmap`, and read-ahead page faults) modify hundreds of PTEs per millisecond. Issuing one `MmuMap` hypercall per 4 KiB page wastes tens of thousands of cycles in Ring-0 transitions and repeated TLB invalidations.
   * *Mechanism:* `linux-abi` stages PTE mutations into a 64-entry `MmuOp` array in `[STATIC_DMA_ARENA]` (e.g., pre-populating ELF code/data pages on `execve`, fault-around windows of 16 read-only executable pages from `SnapFS`, and VMA tear-downs on `munmap`/`exit_group`) and flushes them in one `HvCall::MmuBatch`, executing a single `INVPCID` before returning. Each `MmuOp` covers exactly one 4 KiB page, so large tear-downs proceed as successive calls of at most 64 pages, resuming from `MmuProgress.done` (§3.2).
   * *Verification Cost:* Adds \~45 lines of bounded loop code (`for i in 0..min(count, 64)`, one leaf-PTE update per iteration) in `cvm-hv`, reusing the exact single-PTE confinement lemma by induction.

2. **Lockless `EVENT_IDX` Adaptive Ring Polling & Doorbell Elision:**
   * *Bottleneck:* Under sustained I/O load, `HvCall::DmaNotify` transitions and cross-core IPIs between agent cores and Partition 0 cores dominate per-IOPS overhead.
   * *Mechanism:* Partition 0 workers run an adaptive poll loop over active agents' `[STATIC_DMA_ARENA]` `virtio` rings (staying in hot polling mode for 50 µs after any descriptor activity before sleeping). While polling, Partition 0 advances Virtio's `avail_event` threshold—suppressing `HvCall::DmaNotify` inside `virtio-guest` completely so streaming block and network I/O crosses between agent and Partition 0 with **zero hypercalls and zero interrupts**.
   * *Per-worker event state:* Partition 0 runs one worker per dedicated core (two in §7.3), and each worker has its own `VcpuSharedState`, with its own `pending_events` and `poll_active`. `cvm-hv` holds a static agent-to-worker routing table: each agent's queues are served by exactly one worker, and that agent's `DmaNotify` sets a bit in, and IPIs, only that worker. With a single shared `poll_active`, Core 1 could pass its recheck and halt while Core 0 set the flag for its own agents. A later `DmaNotify` for one of Core 1's agents would then see `poll_active == 1`, elide the IPI, and leave Core 1 asleep indefinitely.
   * *Poll-to-sleep transition (no lost doorbells):* A guest can publish its last descriptor just after the worker's final empty check, while a stale `avail_event` still suppresses the doorbell. If the worker then sleeps, no further traffic may ever wake it. Before sleeping, a worker therefore runs these steps:
     1. It takes (atomically swaps to zero) its own `pending_events`, and handles anything it found. It never clears `pending_events` after this step.
     2. For **every** queue it serves, it sets `avail_event` to the `avail.idx` it has consumed, arming a doorbell for the next descriptor. It also clears its own `poll_active`, so `cvm-hv` stops eliding IPIs to it.
     3. It issues a full fence (`MFENCE`).
     4. It re-reads every queue's `avail.idx`. If any queue advanced, it sets `poll_active` again and goes back to polling.
     5. Otherwise, it calls `PollOrHalt`.

     The guest mirrors the order: it publishes `avail.idx`, issues a full fence, then reads `avail_event` to decide whether to notify. `DmaNotify` atomically sets the worker's `pending_events` bit, issues a full fence, then reads that worker's `poll_active`, and sends an IPI only if it reads 0. `PollOrHalt` in `cvm-hv` executes `CLI`, checks `pending_events`, and returns if any bit is set; otherwise it executes `STI; HLT`, whose one-instruction interrupt shadow guarantees that an IPI arriving after the check wakes the `HLT` instead of being taken before it. A doorbell that arrives between step 4 and the halt therefore stays pending instead of being lost.
   * *Agent-side mirror:* Completions flow the other way through the same protocol. Before an agent calls `PollOrHalt`, it sets each queue's `used_event` to the `used.idx` it has consumed, issues a full fence, and re-reads `used.idx`, going back to work if any advanced. Partition 0 publishes `used.idx`, issues a full fence, reads `used_event`, and injects `EV_VIRTIO_BLK` or `EV_VIRTIO_NET` when the notification is due. Injection sets the agent's `pending_events` bit and, if the agent is running user code, interrupts it so that `RunUserAsid` returns to the kernel ASID (§3.2). Linux's [`vhost_enable_notify`](https://codebrowser.dev/linux/linux/drivers/vhost/vhost.c.html#3219) performs the same device-side recheck. The §4.3 progress check models the one-descriptor case: a single descriptor published concurrently with the sleep transition must be consumed with no further traffic.

3. **64 KiB L3 TCP GSO Super-Frames (Two Hops; the Second Is Offload-Dependent):**
   * *Bottleneck:* A 1-vCPU `smoltcp` stack processing 1,500-byte packets hits per-packet framing limits around 2–4 Gbps.
   * *Interface MTU vs. ring frame size:* The guest's IP interface MTU is `ext_mtu`, the external path MTU from the boot-info page (for example 1,500), *not* 64 KiB. UDP, QUIC, and ICMP stacks size their datagrams from the interface MTU, so they never emit a packet that the external path cannot carry; UDP segmentation offload is not negotiated in this draft. Only TCP uses large frames: the `virtio-net` ring carries TCP GSO/GRO super-frames of up to 64 KiB, the same way Linux TSO works behind a 1,500-byte interface.
   * *Hop 1 (guest ↔ Partition 0):* The guest-to-Partition-0 link is an in-memory L3 pipe: each frame is a `virtio_net_hdr` followed directly by the IPv4 header, with no Ethernet header. `net-core` emits and consumes TCP super-segments of up to 64 KiB, cutting guest packet-processing iterations by \~45$\times$. Each transmitted super-segment carries a `virtio_net_hdr` with `gso_type = VIRTIO_NET_HDR_GSO_TCPV4`; `hdr_len`, the length of the IPv4 and TCP headers, which [Virtio 1.2 §5.1.6.2](https://docs.oasis-open.org/virtio/virtio/v1.2/virtio-v1.2.html) requires whenever `gso_type` is not `NONE`; `gso_size` set to the connection's effective MSS; and `VIRTIO_NET_HDR_F_NEEDS_CSUM` with `csum_start`/`csum_offset` for the partial TCP checksum (the negotiated bits are in §5). The guest's effective MSS never exceeds `ext_mss` (`ext_mtu` − 40), and the guest advertises that value in its SYN. Partition 0 treats the header as untrusted and drops any super-segment that fails these checks:
     * `hdr_len` equals the parsed IPv4 `IHL` × 4 plus TCP data offset × 4;
     * `0 < gso_size <= ext_mss`;
     * the IPv4 header is unfragmented (`MF = 0`, fragment offset 0) and its total length matches the buffer;
     * `csum_start` equals `IHL` × 4 and `csum_offset` is 16, the TCP checksum field.

     Partition 0 also clamps the MSS option in SYN and SYN-ACK segments in both directions. On receive, it coalesces in-order external segments into super-segments (GRO) for the guest.
   * *Hop 2 (Partition 0 ↔ external NIC):* A 64 KiB TCP super-frame does not make the external NIC accept segmentation requests. Partition 0 prepends a 14-byte Ethernet header for the upstream device, so it adds 14 to `csum_start` and `hdr_len` when it rewrites the `virtio_net_hdr`. If the upstream `virtio-net` device negotiated `VIRTIO_NET_F_HOST_TSO4` and `VIRTIO_NET_F_CSUM` ([Virtio 1.2 §5.1.6](https://docs.oasis-open.org/virtio/virtio/v1.2/virtio-v1.2.html)), Partition 0 forwards each validated super-segment with a rewritten `virtio_net_hdr` and lets the device segment it. Otherwise, Partition 0 segments in software into `ext_mss`-sized segments and computes their checksums. The guest behaves identically either way; only Partition 0's CPU cost differs, and benchmarks report the two paths separately.

4. **Multi-Agent Group-Commit & Vectorized VAES DFA Pipelining:**
   * *Bottleneck:* Independent 4 KiB `fsync` calls across 64 concurrent agents trigger serialized L0 storage flushes and scalar AES stalls.
   * *Mechanism:* Inside the guest, `SnapFS` merges adjacent dirty cache blocks into contiguous 64–256 KiB extents and coalesces concurrent thread `fsync`s into one Intent Log append. Across agents, Partition 0's harvester drains pending block writes from *all* active agent rings in one sweep, interleaves 8 blocks wide across AVX-512 `VAES` registers (`Encrypt` pass immediately followed by in-register `Decrypt` + `vpxorq`/`vptestmq` DFA check before L1d cache eviction), and submits the writes as one coalesced `L0_SWIOTLB` scatter-gather batch to the L0 NVMe/EBS queue, followed by one flush per backing device as described next.
   * *Disk cipher mode:* SnapFS rewrites the same LBAs in place: the uberblock ring (blocks 0..31 and the mirror), the intent-log ring (blocks 32..2079), and reused CoW blocks. The local cipher is therefore XTS-AES-256, keyed per agent volume from the tenant's DEK (HKDF with the volume ID), with the 4 KiB block's LBA as the tweak. XTS has no nonce to reuse on an overwrite; its known limit is that an observer can tell which 16-byte units of an LBA changed between writes, which this design accepts. Integrity comes from SnapFS itself, not the cipher: `phys_blake3` for tree blocks (§6.1), the keyed intent-log MAC (§6.4), and the uberblock checksum. No CTR or GCM mode keyed by LBA is used anywhere, because in-place overwrites would reuse its nonces. The DFA dual check decrypts each XTS output and compares it with the plaintext.
   * *Durability contract:* A guest `fsync` succeeds only after two things have completed successfully: its intent-log append (or forced TXG commit, §6.4), and a `VIRTIO_BLK_T_FLUSH` that covers it. Partition 0 completes a guest write once the encrypted write has completed on the upstream device. That completion does not imply stability ([Virtio 1.2 §5.2.6](https://docs.oasis-open.org/virtio/virtio/v1.2/virtio-v1.2.html)). A guest `FLUSH` covers the writes the guest saw complete before it submitted the flush. Partition 0 group-commits flushes per backing device:
     1. It waits for every covered upstream write to complete.
     2. It issues one upstream flush (virtio-blk `FLUSH` or NVMe `Flush`) to each backing device those writes reached.
     3. It completes each covered guest `FLUSH` only after the corresponding upstream flushes succeed.

     A guest `FLUSH` that arrives after an upstream flush was issued waits for the next one, because its covered writes may postdate the in-flight flush. Partition 0 negotiates `VIRTIO_BLK_F_FLUSH` with upstream virtio-blk devices and refuses to attach one that does not offer it.
   * *Writes in flight:* The guest's driver copies the data of a write into its DMA buffers and returns before the device has completed it. The device may run requests in any order, so a later read or write of the same blocks first waits for that write, and a `FLUSH` is submitted only after all writes have completed. Once the device has reported that a write failed, the driver fails all later writes and flushes, and hands nothing more to the device. So no transaction commits without its data.
   * *Failure propagation:* A failed upstream write completes the corresponding guest write with `VIRTIO_BLK_S_IOERR`. A failed upstream flush completes every guest `FLUSH` coalesced into it with `VIRTIO_BLK_S_IOERR`, on every affected guest. SnapFS then returns `EIO` from the pending `fsync`s and fails the volume. It accepts no further writes until it recovers from the last durable uberblock, because the durability of every write since its last successful flush is now unknown. Phase 3 injects a crash between the write completions and the flush completion. After recovery, every operation whose `fsync` succeeded must be present.
   * *Static per-agent volume extents:* Partition 0 maps each agent's logical `virtio-blk` device to a static `VolumeExtent { device_id, start_sector, num_sectors }` on an upstream backing device. `start_sector` must be a multiple of 8 sectors and `num_sectors` must be a nonzero multiple of 8 sectors (4 KiB, matching SnapFS blocks and XTS LBA tweaks), `start_sector + num_sectors` must not overflow `u64`, and extents sharing a `device_id` must be pairwise disjoint across agents. Every guest read/write sector range is translated with checked arithmetic to `(device_id, start_sector + guest_sector)` and rejected with `VIRTIO_BLK_S_IOERR` if unaligned, overflowing, or outside the agent's extent. Guest writes and flushes complete on the guest `used` ring strictly after the corresponding upstream operation completes.

5. **Object-Store Packfile Bundling & Batched Control-Plane Fencing:**
   * *Bottleneck:* Uploading thousands of 4 KiB delta extents as individual S3 `PUT` requests and individual consensus transactions creates severe HTTP/TLS overhead and Raft amplification.
   * *Mechanism:* Partition 0 bundles compressed `SnapFS::send` extents into **content-indexed AEAD Packfiles of up to 16 MiB** (cutting S3 request costs and TLS framing overhead by $>1000\times$) and aggregates per-agent `(lineage_id, writer_epoch, expected_head, new_head)` compare-and-set operations for all agents checkpointed during a 10–50 ms tick into a **single batched RPC** to the control-plane Raft leader (§6.5). Only the pin RPC is shared across tenants.
   * *Per-tenant packfiles and keying:* Every packfile holds extents from exactly one tenant; no packfile ever mixes tenants. Partition 0 closes a tenant's packfile when it reaches 16 MiB or when the tick ends, whichever comes first. A low-rate tenant therefore uploads smaller objects rather than delaying its pin until a packfile fills, and 4–16 MiB is the size reached under load, not a floor. A packfile may hold extents from several lineages of the same tenant. Each packfile is sealed with AES-256-GCM in 64 KiB chunks under a per-packfile key derived with HKDF-SHA256 (`salt = "skyuos/pack/v1"`, `ikm = tenant_dek`, `info = "skyuos/pack/v1" ‖ pack_id ‖ u32_le(len(tenant_id)) ‖ tenant_id`). The pack ID is a fresh random 128-bit value that Partition 0 generates before encrypting; it is never derived from the plaintext. A pack ID is used for exactly one encryption: a retry re-uploads the same ciphertext, and any re-encryption draws a new pack ID. Each key therefore seals one plaintext, and the chunk index can serve as the GCM nonce without a key/nonce pair ever repeating. Per-chunk associated data (`"skyuos/pack-chunk-aad/v1"`) binds tenant, pack ID, chunk index, and chunk plaintext length; a trailing authenticated metadata frame (`"skyuos/pack-meta-aad/v1"`, reserved nonce `0xff^12`) binds tenant, pack ID, `chunk_count`, `stream_len`, and `BLAKE3(tag_0 ‖ … ‖ tag_{n-1})` so empty packs are authenticated and truncation or whole-chunk swaps fail verification. It does not bind a lineage, because a chunk may carry extents from several lineages; each extent's lineage is authenticated by the manifest and index that name it (§6.5). Pack index objects are likewise sealed with AES-256-GCM under a dedicated HKDF-SHA256 key (`"skyuos/index/v1"` + fresh random `index_id` + length-prefixed `tenant_id`, AAD binding `"skyuos/index-aad/v1"`, `tenant_id`, `index_id`, and `ct_len`), and per-extent integrity tags inside the index use keyed `BLAKE3-256` derived via `"skyuos/extent-mac/v1"` so neither extent keys nor raw plaintext hashes leak on object storage. `ObjectRef` stays content-addressed over the resulting stored ciphertext for both packfiles and index objects. Garbage collection works tenant by tenant without rewriting other tenants' data, and destroying a tenant's DEK crypto-shreds every packfile and index it ever wrote.

#### Upstream Device Discovery, `L0_SWIOTLB` Bounce Arena & Virtio Transport (`HV18`†)

* **`L0_SWIOTLB` confinement & lifecycle:** `L0_SWIOTLB` is the **sole** physical region eligible to be shared with L0 (SEV-SNP shared RMP / TDX shared GPA) or DMA-mapped by the IOMMU (§3.3 Invariant 4). `cvm-hv` tracks `L0_SWIOTLB` in 4 KiB page-aligned contiguous extents (default `64 MiB` = `16,384` frames) verified disjoint from `hv_reserved`, `pt_pool`, and every partition slice `R_0..=R_N`, exposing overflow-free `is_hpa_range_in_swiotlb(swiotlb, addr, len)` and `swiotlb_contains_pfn(swiotlb, pfn)` predicates for platform backends (`HV20`, `HV22`, `HV26`). Every freed extent is zeroized **before** its bitmap frames are released (zeroize failures leave the extent allocated). On device reset or timeout, `abort_device(device_id)` marks the device offline and transitions its in-flight data, header, status, and ring extents to `Quarantined` tagged by `device_id`; none can be reused, and the device cannot be brought back online, until upstream DMA quiesce is confirmed for that specific device.
* **Bounce I/O submission & completion contract:** Only `caller_partition_id == 0` may invoke `BounceIoSubmit` (`0x0102`) or `BounceIoPoll` (`0x0103`); agents receive `EPERM`. `BounceIoSubmit` copies and validates the full batch (bounded at `MAX_BOUNCE_SUBMIT_BATCH = 64` descriptors, `MAX_BOUNCE_TRANSFER_LEN = 1 MiB` per descriptor, `MAX_IN_FLIGHT_PER_DEVICE = 32`) before accepting any prefix `[0, n)`. Completion ring capacity is reserved at submit (`in_flight + comp_count <= MAX_BOUNCE_COMPLETIONS`) so `abort_device` never drops completions, and duplicate `req_id`s are rejected across both in-flight requests and unpolled completions. Every buffer is checked for overflow, containment inside Partition 0 private RAM (`>= p0_rodata_end` for `FromDevice`/`Bidirectional` writes), optional staging-range bounds, and disjointness from `hv_reserved`, `swiotlb`, `pt_pool`, and all agent slices. `device_id` must match an online registered device of compatible kind (`Blk` for `Read`/`Write`/`Flush`, requiring `VIRTIO_F_VERSION_1 | VIRTIO_BLK_F_FLUSH`, never negotiating `VIRTIO_BLK_F_CONFIG_WCE`, and enforcing 512 B alignment and `lba + sectors <= capacity_sectors`; `Net` for `NetTx`/`NetRx`). `ToDevice` payloads are copied once into `L0_SWIOTLB` before exposure to L0; `FromDevice` payloads undergo a single bounded copy-out on completion (rejecting `bytes_done > requested_len` and uninitialized/failed `virtio-blk` status bytes as `Eio`, mapping `UNSUPP` to `Enosys`). `BounceIoPoll` enforces `comp_gpa >= p0_rodata_end` and advances the completion ring strictly after `write_p0_bytes` succeeds.
* **Upstream virtio discovery, init & split-virtqueue transport:** Discovery supports modern **Virtio-PCI** (Virtio 1.2 §4.1.4, vendor `0x1AF4`, device IDs `0x1041`/`0x1042`) and **Virtio-MMIO v2** (Virtio 1.2 §4.2.2, magic `"virt"`, version `2`, device IDs `1`/`2`) behind host-testable `PciConfigSpace` / `MmioBus` traits. PCI capability walking enforces 4-byte alignment, offset `>= 0x40` within the 256-byte header, a visited-offset bitmap and `MAX_PCI_CAPS_WALKED = 48` cycle bound, first-wins duplicate handling, `cap_len` and register min-length bounds (`COMMON_CFG >= 56`, `NOTIFY_CFG >= 2`, `ISR_CFG >= 1`), non-I/O BAR bounds, disjointness from `hv_reserved`/`L0_SWIOTLB`/`pt_pool`/partition RAM, and all four required capabilities. Device init executes reset -> `ACKNOWLEDGE` -> `DRIVER` -> feature negotiation -> `FEATURES_OK` re-read -> `L0_SWIOTLB` queue programming -> `DRIVER_OK`. Attached devices frame `virtio-blk` (16 B header RO + optional data + 1 B status WO initialized to `0xFF`) and `virtio-net` chains in `L0_SWIOTLB`, push via `SplitVirtqueue` (`MAX_VIRTQ_SIZE = 256`, `used` ring on its own 4 KiB page, readable-before-writable order, rollback-safe free list, `compiler_fence` ordering, single-read `used.idx` / ID / `max_writable` checks), ring the doorbell (`notify_off_multiplier` / `QUEUE_NOTIFY`), and complete via `poll_upstream_completions`.

### 7.2 Estimated End-to-End Runtime Overhead Matrix

The estimates below model runtime overhead relative to native bare-metal Linux on a modern 3.0 GHz x86-64 core (AMD Zen 4/5 or Intel Emerald/Granite Rapids) with `PCID` enabled and Partition 0 pinned to dedicated physical cores. Ranges reflect workload variance across CPU models and cloud storage tiers:

| Workload Profile | Regular VM / Bare-Metal (Batched, No TEE/DFA) | Confidential VM (Unbatched Baseline) | Confidential VM (**With Cross-Layer Batching + DFA**) | Primary Remaining Cost Driver |
| :--- | :--- | :--- | :--- | :--- |
| **Pure Userspace Compute** (Python AST/numeric, V8 JS/Wasm, JSON) | \~0%–3% | \~3%–10% | **\~3%–10%** | Hardware SEV-SNP / TDX memory controller encryption on LLC misses |
| **LLM / Tool-Use Agent Loop** (HTTPS API calls, file edits, short CLI runs) | \~1%–4% | \~4%–10% | **\~2%–6%** | External WAN RTT (10–200 ms) masks \~15–30 µs Partition 0 L3 forwarding |
| **Build & Package Storms** (`pip`/`npm install`, `cargo`/`gcc`, heavy `fork`/`exec`) | \~6%–14% | \~20%–38% | **\~9%–18%** | `HvCall::MmuBatch` + 16-page fault-around cuts PV-MMU transitions by \~5–10$\times$ |
| **Cloud Networked Block I/O** (SQLite `fsync`, `git` on EBS `gp3` / GCP PD) | \~2%–6% | \~8%–18% | **\~3%–8%** | Multi-agent L0 flush group-commit + `EVENT_IDX` polling hides \~4 µs VAES+BLAKE3 cost |
| **Local PCIe 4/5 NVMe Bulk Writes** (Multi-GB sequential streams at 4–6 GB/s) | \~6%–12% | \~35%–50% (1 P0 core) | **\~10%–18%** (2 P0 VAES workers) | Interleaved AVX-512 `VAES` dual-check reaches \~3–3.5 GB/s/core; scales across P0 cores |
| **High-Rate Intra-VPC Networking** (10 Gbps TCP bulk transfer) | \~5%–12% | \~25%–40% | **\~8%–15%** | 64 KiB TCP GSO super-frames remove the 1,500B guest framing bottleneck; assumes upstream TSO (Partition 0 software segmentation without it is reported separately) |
| **Sub-Minute Agent Checkpoint** (`SnapFS` TXG commit + S3 packfile delta) | \~1–3 ms guest pause | \~2–5 ms guest pause | **\~1–3 ms guest pause** | Async Partition 0 `send` + packfile upload + batched Raft root pin runs off guest CPU |

### 7.3 Reference Host CPU & RAM Packing Budget (64-Agent CVM Node)

Because agent sandboxes run 1-vCPU cooperative partitions without duplicated guest Linux page caches, init daemons, or virtualized BIOS/ACPI tables, a single **16-physical-core / 64 GiB RAM Confidential VM** (`nosmt` enforced, e.g., a 32-vCPU cloud instance running with SMT disabled) comfortably packs **64 concurrent active AI agent microVMs** (at 4:1 vCPU oversubscription across 14 agent cores):

| Resource Component | Allocation on 16-Core / 64 GiB CVM | Architectural Notes |
| :--- | :--- | :--- |
| **Physical Core 0–1 (2 Cores Dedicated)** | `Partition 0` I/O Harvester, VAES DFA Engine & S3 `SnapFS` Streamer | Sustains \~6+ GB/s dual-checked storage I/O and 10+ Gbps TLS networking (with upstream TSO) without stealing agent time slices |
| **Physical Core 2–15 (14 Cores Shared)** | 64 $\times$ 1-vCPU Agent MicroVMs (\~4–5 partitions pinned per core pool) | Share-nothing per-core `cvm-hv` schedulers with a 2 ms host quantum (§4.2); zero cross-core page-table locks or TLB shootdown IPIs. An agent with $v$ vCPUs (§3.4) needs $v$ cores for itself instead |
| **`cvm-hv` Ring-0 + `L0_SWIOTLB`** | **592 MiB** static HPA (`0.9%` of RAM) | 64 MiB shared-RMP L0 bounce arena; 512 MiB agent page-table quotas (8 MiB $\times$ 64); 8 MiB Partition 0 page tables; 8 MiB `cvm-hv` code, data, per-core stacks, and supervisor entry area |
| **`Partition 0` Service Footprint** | **512 MiB** static HPA (`0.8%` of RAM) | `virtio` backend state, 4–16 MiB S3 packfile staging buffers, `rustls` sessions, and tenant DEK table |
| **Per-Agent Fixed Kernel + DMA Overhead** | **32 MiB $\times$ 64 = 2.0 GiB** (`3.1%` of RAM) | 16 MiB `[KERNEL_TYPED_MEM]` + 16 MiB `[STATIC_DMA_ARENA]` per agent microVM |
| **Usable Agent Payload & `SnapFS` Cache** | **\~60.9 GiB** (`95.2%` of RAM; \~974 MiB/agent) | Directly backs agent ELF processes (Python/Node/tools) and each agent's direct `SnapFS` block cache |

**Page-table budget and mapping limits.** Draft v3 left only 64 MiB beside the bounce arena for every page table, plus `cvm-hv` code and stacks, and that does not fit. With 4 KiB leaves and 8-byte x86-64 PTEs, densely mapping 512 MiB in one process per agent takes the whole remainder in leaf tables alone ($64 \times 512\,\text{MiB} / 4096 \times 8 = 64$ MiB). Mapping the full payload per agent would take about 120 MiB for leaves. Draft v4 budgets page tables explicitly:

* **Per-agent quota.** Each agent partition may use at most 2,048 page-table frames (8 MiB) from `cvm-hv`'s pool, counting every level across all of its ASIDs. Once the quota is exhausted, `MmuMap` and `MmuBatch` stop with `ENOMEM` (§3.2), and `linux-abi` returns that error to `mmap` or to the faulting process. No other partition is affected.
* **What the quota supports.** One leaf table maps 2 MiB. A densely mapped 974 MiB address space needs 487 leaf tables plus a few upper-level tables. The quota therefore covers roughly four times an agent's RAM in dense 4 KiB mappings across all ASIDs, which leaves room for pages shared after `fork`. Sparse layouts use more upper-level tables and reach the quota sooner. User mappings must lie below $2^{47}$, and each agent may have at most 63 user ASIDs.
* **Large-page policy.** The kernel ASID (`asid = 0`) maps its partition's RAM with 2 MiB leaves that `cvm-hv` builds at partition creation. Each slice $R_k$ is 2 MiB-aligned, so this costs one page directory per GiB. The exception is `[KERNEL_TYPED_MEM]`, which uses 4 KiB leaves (8 leaf tables) to separate code from data. User ASIDs use only 4 KiB leaves in this draft; large pages for user mappings are deferred.
* **Partition 0 and `cvm-hv` mappings.** Partition 0 maps its own 512 MiB plus every agent's 16 MiB DMA arena, 1.5 GiB in total, with 2 MiB leaves, so 8 MiB of tables leaves a large margin. The supervisor entry area (§3.3) is one subtree per physical core, shared by every root scheduled on that core. `cvm-hv` also has one private root per core, `hv_cr3[c]`, which maps that core's subtree at the same fixed address, so IST delivery works on `cvm-hv`'s own root too. All 16 subtrees and roots are counted in `cvm-hv`'s own 8 MiB.

## 8. Security & Confidential Computing Threat Model

| Adversary / Attack Vector | Capability & Trust Assumption | Architectural Mitigation |
| :--- | :--- | :--- |
| **Compromised / Prompt-Injected AI Agent** | Arbitrary native code execution and syscall/batch fuzzing inside Partition $k$ userspace. | Confined by safe-Rust `linux-abi` (\~130 syscalls), `cvm-hv` hardware `CR3` isolation (`U/S = 1` across `MmuMap` & `MmuBatch`, supervisor-only entry area), L3 egress filtering in Partition 0, and absence of DEKs or cloud credentials in Partition $k$. The isolation properties are Phase 2–3 verification targets (§9). |
| **Sibling Agent MicroVM Escape Attempt** | Malicious kernel/user payload attempting cross-partition memory, DMA ring, or register reads. | `cvm-hv` (\~4k LoC) is targeted for formal verification of spatial HPA disjointness (save explicit Partition 0 DMA windows) and full GPR/`XSAVE` context scrubbing on partition switch (Phase 2)—removing the multi-million-LoC L1 Linux host attack surface. |
| **Untrusted L0 Cloud Hypervisor** | Controls physical core scheduling, host page mappings, interrupts, and L0 storage/NIC buses. | Protected by SEV-SNP / TDX hardware memory encryption and RMP/SEPT integrity checks; L0 only sees `L0_SWIOTLB`-bounced AEAD/TLS packfiles and DFA-checked encrypted disk blocks. L0 can still deny service by withholding CPU time (§4.2). |
| **Physical DDR5 Bus Interposer & Differential Fault Analysis (DFA)** | Datacenter insider with physical DIMM interposer (e.g., `tee.fail`-class setups on Zen 4/5) attempting curve intermediate sniffing or AES round glitching (`(C, C*)` key recovery). | Partition 0 performs in-register AVX-512 `VAES` dual-execution verification (`Decrypt(K, Encrypt(K, P)) == P`; zeroize key and halt on mismatch before writing to `L0_SWIOTLB`) and uses scalar-blinded, verify-after-sign asymmetric crypto (`aws-lc-rs`) for KMS mTLS. |
| **Cross-Thread Microarchitectural Leakage (SMT)** | Host scheduling sibling hyperthreads to induce pipeline contention or execution faults. | `cvm-hv` boot measurement enforces single-thread core startup (`nosmt`); KMS verifies `POLICY[SMT] == 0` and the `cvm-hv` + Partition 0 launch digest in hardware attestation reports, and releases tenant DEKs only to the Partition 0 recipient key bound into a fresh report (§8.1). |
| **Untrusted Object Store Tampering or Rollback** | Corrupts stored packfiles, drops delta chunks, or replays stale snapshot manifests. | AEAD packfile tags + `SnapFS` end-to-end `BLAKE3` Merkle verification detect corrupted or forged blocks. The attested coordinator pins manifests that name every object a checkpoint needs, via epoch-fenced compare-and-set, which prevents whole-snapshot rollback and publication of incomplete checkpoints (§6.5). |
| **Duplicate Resumed Instances** | Two correctly attested instances open the same authentic checkpoint and both try to continue its lineage. | Only the holder of the lineage's current writer epoch (`AcquireWriter`) can advance its head; the other instance is read-only or forks a new lineage (§6.5). |

**Host console output (`test-console`).** Because the L0 host is untrusted, the Partition 0 `ConsoleWrite` call (`0x0106`, §3.2) exists only behind the default-off `test-console` feature for plain-VM development and CI. `test-console` **must** remain disabled in all confidential launch profiles (SEV-SNP, TDX), so agent stdout/stderr never reaches the host.

**Fail-closed L3 egress filter (`IO12`†).** Every outbound IPv4 packet from an agent is checked in Partition 0 before address translation or upstream transmission, in strict priority order:
1. Reject unregistered agents (`UnknownAgent`) and spoofed guest source addresses (`src_ip != 10.0.2.2`, `SpoofedSourceIp`).
2. Reject cross-agent and hairpin destinations unconditionally (`CrossAgentDestination`): the internal guest subnet `10.0.2.0/30` (including gateway `10.0.2.1` and broadcast `10.0.2.3`), Partition 0's shared NAPT external IP, and any other agent's static external IP.
3. Reject non-overridable metadata and special-purpose ranges unconditionally, even if matched by `allow_rules` (such as `0.0.0.0/0`): cloud instance metadata (`169.254.169.254/32`) and Azure WireServer (`168.63.129.16/32`) (`MetadataBlocked`), all of link-local (`169.254.0.0/16`, `LinkLocalBlocked`), loopback (`127.0.0.0/8`, `LoopbackBlocked`), multicast (`224.0.0.0/4`, `MulticastBlocked`), limited broadcast (`255.255.255.255/32`, `BroadcastBlocked`), unspecified (`0.0.0.0/8`), and reserved `240.0.0.0/4`.
4. Reject explicit per-agent `deny_rules` (`ExplicitDeny`).
5. Accept explicit per-agent `allow_rules` (enabling scoped overrides of private VPC endpoints such as a KMS or DNS proxy without weakening steps 1–4).
6. Default-deny RFC 1918 and CGNAT (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `100.64.0.0/10`), IETF protocol assignments (`192.0.0.0/24`), benchmarking (`198.18.0.0/15`), RFC 5737 TEST-NETs (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`), and 6to4 relay anycast (`192.88.99.0/24`).
7. The default `EgressPolicy` (`deny_all`) drops all remaining destinations (`DefaultDeny`); `public_internet_only` allows non-reserved public IPv4 destinations subject to optional protocol and destination-port allow-lists (ICMP echo is denied when `allowed_dst_ports` is set unless explicitly matched in `allow_rules`). Inbound packets are delivered only to an owning agent matching an active pinned NAT flow (or, in `StaticIp` mode, passing the agent's inbound policy check against the remote source IP/protocol/port).

### 8.1 Binding DEK Release to the Measured Partition 0

Hardware attestation identifies the outer CVM's launch image. An acceptable launch digest and SMT policy alone do not show that the peer on a KMS connection is *this boot's* Partition 0. That binding is part of this design, not something the firmware supplies; on SEV-SNP, for example, [`REPORT_DATA` is guest-supplied](https://www.amd.com/content/dam/amd/en/documents/developer/56860.pdf#page=58).

1. **Measured Partition 0 image.** The Partition 0 image is part of the initial image that the hardware measures at launch, together with `cvm-hv`. `cvm-hv` loads Partition 0 only from that measured region, so the launch digest identifies both.
2. **Who can request evidence.** Only `cvm-hv` holds the attestation channel: the SEV-SNP VM platform communication keys (VMPCKs) in the secrets page, or the TDX `TDG.MR.REPORT` call path. Neither is mapped into any partition. `cvm-hv` accepts report requests only through the Partition 0 interface (§3.2); no agent hypercall reaches this path. On TDX, the resulting TDREPORT is then converted into a signed quote by the Quoting Enclave through `GetQuote`; the host relays that request but cannot forge the quote.
3. **Recipient binding.** At boot, Partition 0 generates an ephemeral HPKE recipient key pair and an ephemeral signing key pair, and neither private key ever leaves its memory. For each KMS session, the KMS sends a fresh nonce $N$ over server-authenticated TLS. Partition 0 asks `cvm-hv` for a report over both public keys, $N$, and the session's TLS exporter value. `cvm-hv` sets `REPORT_DATA` = SHA-512(`"skyuos/p0-kms/v1"` ‖ `u32_le(len(HPKE public key))` ‖ HPKE public key ‖ `u32_le(len(signing public key))` ‖ signing public key ‖ $N$ ‖ TLS exporter value). Only `cvm-hv` produces reports, and it uses this domain tag only for Partition 0 requests, so a report with this tag speaks for Partition 0. Attestation to the coordinator (§6.5) uses the distinct tag `"skyuos/p0-coord/v1"`, so evidence produced for one protocol cannot be replayed into the other.
4. **KMS checks.** The KMS verifies the report's signature chain and minimum TCB, the allowed launch digest, `POLICY[SMT] == 0`, and that debugging is disabled. It checks that $N$ is its own unexpired, unused nonce and that `REPORT_DATA` recomputes from the presented public keys and the current session's exporter value. It verifies possession by checking a signature from the reported signing key over the session transcript. It then authorizes the tenant: the coordinator must have issued a short-lived placement grant that assigns this tenant's agents to the Partition 0 identified by these keys.
5. **Release.** The KMS returns each DEK encrypted to the HPKE recipient key, with the tenant and key identifiers as associated data.

Phase 3 acceptance criteria:

* evidence for an allowed image but a different recipient key does not authorize delivery;
* a replayed nonce, or a report bound to another TLS session, is rejected;
* a valid Partition 0 without a placement grant for the tenant receives nothing.

## 9. Phased Implementation & Verification Roadmap

### Phase 1: `snapfs-core` Implementation & Verus Refinement Proofs
* Build `#![no_std]`, `#![forbid(unsafe_code)]` `snapfs-core` (\~4,500 LoC) with extent coalescing and Intent Log group-commit over an abstract `BlockIo` trait in standard userspace test harnesses.
* Implement the 64-byte `BlkPtr` encoding (§6.1) and check the published test vector in both the guest and Partition 0 builds.
* Run crash-consistency differential fuzzing comparing `SnapFS` file, directory, and snapshot mutations against an in-memory POSIX oracle across every block-write *and flush* boundary. The fuzzing must include these fixed sequences:
  * **Deferred reuse (§6.2):** latest snapshot at TXG 100, durable root at 101, a block born in 101 overwritten in 102, and a crash before uberblock 102 is durable. Root 101 must read back intact.
  * **Intent-log wrap (§6.4):** on a tiny-ring fixture, every acknowledged operation appears exactly once after recovery.
  * **Flush ordering:** a crash between write completions and `FLUSH` completion. Every operation whose `fsync` succeeded must be present.
  * **Older hold vs. snapshot deletion (§6.2):** `bp` born at TXG 90, hold $H_{95}$, snapshot $S_{100}$, `bp` overwritten at 105, $S_{100}$ deleted at 106. `bp` must stay unallocatable until $H_{95}$ is released, and $H_{95}$'s stream must verify. A variant with two active holds checks that revocation proceeds oldest to newest until the reserve is met.
  * **Overlapping hold release (§6.2):** `bp` born at TXG 90 under $H_{95}$, overwritten at 105, and $H_{106}$ created before $H_{95}$ releases. On release, `bp` must skip $H_{106}$ and become allocatable once TXG 105 is durable; under a continuous chain of overlapping holds, retained blocks must drain rather than grow.
  * **Forged and gapped log records (§6.4):** crafted record headers planted in user file data, a crash before the record at `log_head_block` is rewritten, and an injected log-write failure. No forged record may replay, and no acknowledged record may be lost.
  * **Object lifecycle in `send`/`recv` (§6.3):** grow a file past a level boundary and truncate it back, unlink an object and reuse its dnode slot, punch holes, overwrite an object's highest block with zeros without changing `size` (collapsing `nlevels`), and unlink the highest-numbered objects so that the meta-dnode collapses. The receiver's logical digest must match the sender's after each incremental, and a pool restored from a manifest with a large `sender_txg` must still send all of its own later writes.
* **Checkpoint acceptance test:** pause `send` mid-stream, then drive the guest through a full 32-slot uberblock ring wrap with overwrites, and inject a crash at each write or flush boundary. Compare the state recovered after intent-log replay with the oracle's durable operations. Then restore each checkpoint published to a mock object store and compare its root `logical_blake3` with the pinned manifest's.
* **`recv` placement independence:** receive onto deliberately different free-space layouts, then apply a second incremental and compare logical digests. `recv` must reject a stream whose base does not match the receiver, and sibling branches must fall back to a common-ancestor or full send (§6.3).
* Complete Verus proofs for Deadlist block conservation (no leaks; no reuse of blocks reachable from the recovery root, a send hold, or a snapshot), atomic Uberblock ring recovery with exactly-once intent-log replay, and logical equivalence $L(\text{recv}(R, \text{send}(A, B))) = L(B)$ under the preconditions $L(R) = L(A)$ and $A \preceq B$ (§6.3).

### Phase 2: `cvm-hv` Micro-Hypervisor (`MmuBatch`), `ostd-hv` Frame & `EVENT_IDX` `virtio-guest`
* Implement `cvm-hv` (\~3,500–5,000 LoC) with per-core share-nothing static HPA pools, direct + batched PV-MMU (`MmuMap`/`MmuUnmap`/`MmuBatch`), `VcpuSharedState` event pages, and `L0_SWIOTLB` (plus static UEFI IOMMU setup for bare-metal targets).
* Complete Verus proofs for the four `cvm-hv` separation invariants: spatial HPA disjointness; inductive `CR3` `U/S = 1` PTE confinement over `MmuBatch` in the guest-installable range; GPR/`XSAVE` context non-interference; and `L0_SWIOTLB` RMP isolation. The confinement proof covers the supervisor-only entry area and entry and return through it from both the kernel and process ASIDs, including `SYSCALL`, page-fault, timer-interrupt, and `#VC`/`#VE` entry (§3.3).
* Prove the per-call MMU work bound (including holes and skipped upper-level entries), the partial-progress contract, one-ASID-per-call invalidation, immutability of the kernel ASID, and copy-before-validate for arena inputs (§3.2). Prove that the host quantum preempts every partition regardless of `evt_masked` or `SetTimer` (§4.2).
* Prove that every IST and `SYSCALL` entry reaches `hv_cr3[c]` without using `GSBASE` or raising a nested `#VC`/`#VE`, that IST handlers restore the interrupted `CR3` whether they arrived from CPL3, from `cvm-hv`, or from the `SYSCALL` prologue, and that every `SYSRET` sees a canonical `RIP` and sanitized `RFLAGS` (§3.3).
* Bring up `ostd-hv` (\~850 LoC) and verify `virtio-guest` 256-slot descriptor ring safety and `EVENT_IDX` wakeup soundness in Kani and Verus, including a single descriptor published during the device's poll-to-sleep transition (§7.1).

### Phase 3: Partition 0 Multi-Tenant Batcher & Guest `linux-abi` / 64 KiB `net-core`
* Implement Partition 0 adaptive-polling `virtio` backends, 64 KiB GSO segmentation bridge, 8-block interleaved `VAES` DFA storage engine, S3 AEAD packfile bundler, and batched Raft control-plane root pinning.
* Bring up the 1-vCPU run-to-completion `linux-abi` (\~130 syscalls with `MmuBatch` `execve`/fault-around integration) and 64 KiB L3 `net-core`, benchmarking unmodified Python, Node.js, and Rust build workloads against the Linux Test Project (LTP) conformance suite.
* Test the guest `FLUSH` group-commit and failure propagation (§7.1, pipeline 4) with injected upstream write and flush errors, and with crashes between write and flush completion.
* Check that identical TCP payloads arrive through a 1,500-byte external path with upstream TSO on and off; report throughput for each path separately (§7.1, pipeline 3). Check that UDP and QUIC datagrams never exceed `ext_mtu`, and fuzz `virtio_net_hdr` fields (`hdr_len`, `gso_size`, checksum offsets, fragmented IPv4) against the Partition 0 validator.
* Model-check the two-worker Partition 0 sleep protocol with agents routed to each worker, and the agent-side `used_event` mirror: no doorbell or completion may be lost (§7.1, pipeline 2).
* Check per-tenant packfile isolation: no packfile carries two tenants' extents, and destroying one tenant's DEK leaves every other tenant's checkpoints restorable (§7.1, pipeline 5).
* Exercise manifest publication, pinning, writer epochs, and `Fork` against a mock object store and coordinator (§6.5), including requests signed by a key other than the epoch's bound key and coordinator evidence replayed to the KMS. Meet the KMS recipient-binding acceptance criteria (§8.1).

## Appendix A: Changes Since Draft v3

Draft v4 answers the technical review of Draft v3. Each item names the section that changed.

* **Verification wording (§§2–4, 8).** Guarantees are described as verification targets until the Phase 2–3 proofs land.
* **Supervisor entry area (§3.3).** The confinement lemma now covers guest-installable leaves only, and a fixed supervisor-only entry area provides the Ring-0 entry path that x86-64 `SYSCALL`, interrupts, and exceptions need.
* **MMU work bound (§3.2, §7.1).** Each `MmuOp` covers one page, each call performs at most 64 leaf updates, and partial progress is reported through `MmuProgress`.
* **Host quantum (§4.2).** `cvm-hv` enforces a 2 ms per-core quantum that guests cannot postpone, with no nested guest event.
* **Block pointer (§6.1).** The on-disk `BlkPtr` is a 64-byte little-endian encoding with a logical digest, 64 pointers per indirect block, and a shared test vector. Draft v3 called it 32 bytes, but its fields totaled 40.
* **Root lifetimes and deferred reuse (§6.2).** A block freed in a TXG cannot be reused until that TXG's uberblock is durable, and send holds keep streamed roots readable.
* **`send`/`recv` (§6.3).** The birth-TXG fast path requires a verified ancestor. Streams name their exact base, and `recv` is a logical replay checked by logical digest.
* **Intent log (§6.4).** The uberblock records a replay watermark, and an `fsync` that finds the ring full forces a TXG commit.
* **Remote checkpoints (§§6.5–6.6).** Manifests name every object a checkpoint needs, pins are per-agent compare-and-set operations that are idempotent by manifest, writer epochs separate reading from resuming, and coordinator rollback is out of scope with its assumption stated.
* **Virtio profile and I/O contracts (§5, §7.1).** The profile pins `VIRTIO_BLK_F_FLUSH` and the `virtio-net` offload bits. The design now specifies the durability contract for `fsync`, the poll-to-sleep recheck, and both network hops, including the path without upstream TSO.
* **Page-table budget (§7.3).** Page tables have an explicit per-agent quota, mapping limits, and a large-page policy. The packing numbers changed to match.
* **DEK release (§8.1).** Tenant keys go only to a Partition 0 recipient key bound into fresh hardware evidence.

## Appendix B: Changes Since Draft v4

Draft v5 answers the second technical review, of Draft v4. Each item names the section that changed.

* **MMU ABI (§3.2).** The target ASID is a per-call argument, so one single-context `INVPCID` covers every change. The immutable 2 MiB kernel ASID (`asid = 0`) is rejected by every MMU hypercall. Holes and skipped upper-level entries count against the 64-unit work budget, and `MmuUnmap` reports `resume_vaddr`. `cvm-hv` copies arena inputs before validating them.
* **Partition 0 interface (§3.2, §8.1).** Partition 0 has a separate privileged interface for attestation, event injection, and bounce I/O. On TDX, quotes come from the Quoting Enclave via `GetQuote`.
* **Entry area (§3.3).** Each core has its own entry-area subtree at a fixed address, so the entry path never uses `SWAPGS`. `#NMI`, `#DB`, `#DF`, `#MC`, and `#VC`/`#VE` run on dedicated IST stacks. `SYSRET` requires a canonical `RIP` and sanitized `RFLAGS`, and the trampoline metadata page is part of the mapped inventory.
* **Event delivery (§3.2, §7.1).** `VcpuSharedState` is per vCPU, with one per Partition 0 worker and static agent-to-worker routing. The sleep protocol pins when `pending_events` is taken, and the `CLI`/`STI; HLT` halt sequence. The agent-side `used_event` mirror is specified, and `RunUserAsid` returns to the kernel on any pending event.
* **Snapshot deletion and holds (§6.2).** Every freed block, including blocks released by snapshot deletion, goes through one release path that checks every active hold. Revocation proceeds from the oldest hold to the newest until the reserve is met.
* **`send`/`recv` (§§6.1, 6.3).** Tree height is canonical, and object generations are excluded from the logical digest. Streams carry explicit `OBJECT`, `FREEOBJECTS`, and `FREE` records. `sender_txg` is informational only; the fast-path base is always the local pool's TXG.
* **Intent log (§6.4).** The uberblock records `log_head_block` and a per-session secret `log_key`, and records are MAC'd under that key. Any intent-log write failure fails the volume, so acknowledged records form a contiguous prefix.
* **Forks and coordinator authentication (§6.5).** `Fork` initializes the new lineage's head to the forked manifest, and `seq` is always `base.seq + 1`. Coordinator calls are authenticated by the bound `instance_key`, with a separate attestation domain tag.
* **Networking (§5, §7.1).** The guest interface MTU is the external path MTU; only TCP uses 64 KiB GSO super-frames. Partition 0 validates `hdr_len` and the other untrusted header fields, and adjusts offsets when it adds the Ethernet header.
* **Storage keying (§7.1).** Local disk encryption is XTS-AES-256 with an LBA tweak. Packfiles are per tenant and sealed under per-packfile keys derived from the tenant DEK.

## Appendix C: Changes Since Draft v5

Draft v6 answers the third technical review, of Draft v5. Each item names the section that changed.

* **Release path bound (§6.2).** A freed block enters a hold only if `bp.birth_txg <= hold.txg < freeing_txg`, and each `HeldForSend` entry keeps its `freeing_txg`. Released blocks can only move to older holds, so they drain under overlapping checkpoints instead of jumping forward.
* **Height collapse in `recv` (§6.3).** `recv` frees every block outside the span of the incoming `nlevels`, not only past a shrunken `size`. Holes among a rewritten dnode's root pointers are sent as `FREE` records. The meta-dnode follows the same rule for object IDs.
* **Per-core `cvm-hv` roots (§3.3, §7.3).** `cvm-hv` runs on one private root per core, `hv_cr3[c]`, mapping that core's entry area at the fixed address. IST handlers save and restore the interrupted `CR3` rather than inferring the context from `CS & 3`.
* **Packfile keying (§7.1).** Pack IDs are fresh random 128-bit values used for exactly one encryption. Chunk associated data binds tenant, pack ID, and chunk index; lineage is authenticated by the manifest and index.
