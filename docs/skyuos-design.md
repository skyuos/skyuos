# Technical Design Document: Full-Stack Verifiable Rust Micro-Hypervisor, MicroVM Kernel & SnapFS for Confidential Agent Workloads

**Status:** Draft v3 (Full-Stack Co-Design + Cross-Layer Batching & Packing Model) for External Review

**Date:** December 2026

**Target Environment:** Co-Designed Separation Micro-Hypervisor (`cvm-hv`) & Paravirtualized Agent MicroVMs across Attested Confidential VMs (AMD SEV-SNP / Intel TDX), Regular Cloud VMs, and Bare-Metal Hosts

## 1. Executive Summary

This document specifies a full-stack verifiable virtualization and storage architecture written in Rust and purpose-built for ephemeral AI agent workloads (code execution, tool sandboxing, rapid state checkpointing, and branching) running inside hardware Confidential VMs (CVMs), regular cloud VMs, or bare-metal servers.

Rather than layering microVMs atop an unverified, multi-million-line Linux host kernel, KVM module, and legacy device emulator inside the CVM boundary, the system co-designs the **in-CVM separation micro-hypervisor (`cvm-hv`)**, the **guest framekernel (`ostd-hv` + safe OS services)**, and a **single-device Copy-on-Write Merkle filesystem (`SnapFS`)** so that every component in the Trusted Computing Base (TCB) is small enough for formal verification while achieving near-native throughput via deterministic cross-layer batching:

1. **Co-Designed Separation Micro-Hypervisor (`cvm-hv`, \~3,500–5,000 LoC Rust):** Replaces the L1 Linux host kernel, KVM, and Firecracker inside the outer SEV-SNP / TDX boundary. By dropping x86 instruction/MMIO decoding, shadow page-table write-trap walkers, legacy boot modes, and virtual APIC/PIC controllers in favor of an 8-hypercall paravirtual ABI (including batched MMU updates) and static HPA memory slices, `cvm-hv` reduces Ring-0 / `VMPL0` verification to four hardware isolation invariants.

2. **Partition 0 Safe-Rust I/O, Batching & Crypto Service:** Cryptographic Data Encryption Keys (DEKs), KMS attestation clients, S3/GCS credentials, Differential Fault Analysis (DFA) dual-execution block encryption, and `SnapFS` incremental object-store streaming execute inside a dedicated `CPL3` service partition (Partition 0) pinned to dedicated physical cores. Under load, Partition 0 coalesces multi-agent block/network rings, amortizes L0 `SWIOTLB` flushes, and batches control-plane root-pinning commits.

3. **Verifiable Guest Framekernel (`ostd-hv` \~850 LoC + Safe OS Services \~16,000 LoC):** Inside each agent partition, privileged hypercall and user-space trap glue is isolated in a minimal `unsafe` Trusted Frame (`ostd-hv`), while `virtio` ring drivers, 64 KiB super-frame L3 TCP/IP networking, `SnapFS`, and the \~130-syscall Linux ABI layer are written in safe Rust (`#![forbid(unsafe_code)]`) under a 1-vCPU run-to-completion model.

4. **SnapFS (Single-Device ZFS-Style CoW Filesystem):** Provides `BLAKE3` Merkle-tree block integrity, atomic Transaction Group (TXG) commits, $O(1)$ snapshots via birth-TXG deadlists, and $O(\Delta)$ incremental `send`/`recv` streams over a single logical `virtio-blk` volume—omitting multi-device RAID-Z/`vdev` pool management.

## 2. System Topology & Multi-Platform Portability

Standard hardware nested virtualization (VT-x / AMD-V inside L1) is generally unavailable on cloud SEV-SNP and TDX instances because routing nested VM exits through an untrusted L0 cloud hypervisor exposes register and memory state, while hardware intra-CVM privilege slices (AMD VMPLs or Intel TD-Partitioning) only offer 3–4 partitions per CVM.

To host dozens to hundreds of isolated agent microVMs inside one outer CVM without keeping a monolithic Linux kernel in Ring 0, `cvm-hv` executes in Ring 0 (`VMPL0`) inside the CVM and multiplexes isolated `CPL3` address-space partitions—**Partition 0** (the I/O, crypto, and backup service) and **Partitions** $1 \dots N$ (individual agent microVMs, each with separate hardware `CR3` roots for its L2 guest kernel `ASID 0` and L2 guest user processes `ASID 1..K`).

```mermaid
flowchart TB
    subgraph Outer_CVM["Host / Outer Confidential VM Boundary (AMD SEV-SNP / Intel TDX / Regular VM / Bare Metal)"]
        direction TB

        subgraph Agents["CPL3 Agent MicroVM Partitions (Partitions 1..N, 1 vCPU Share-Nothing Pools)"]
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

        subgraph HV["Ring 0 / VMPL0: Verified Rust Separation Micro-Hypervisor (cvm-hv, ~3.5k–5k LoC)"]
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

| Dimension | Option A: Standalone CVM per Agent (1 MicroVM = 1 Hardware CVM) | Option B: Nested PVM MicroVMs on L1 Linux + Firecracker | Option C: Nested Partitions on Verified `cvm-hv` (Selected Design) |
| :--- | :--- | :--- | :--- |
| **In-CVM Ring-0 Privileged TCB** | \~20,000–25,000 LoC (Guest kernel + `#VC`/`#VE` + crypto in every VM). | \~Millions of LoC (Unverified L1 Linux UKI + `kvm-pvm.ko` + `dm-crypt.ko`). | **\~3,500–5,000 LoC** (`cvm-hv` in Ring 0, formally verified in Verus). |
| **Per-Agent `ostd` Frame TCB** | \~4,500–6,000 LoC (`unsafe` TEE exceptions, `PVALIDATE`, `SWIOTLB`). | \~800–1,200 LoC (`unsafe` PVM hypercalls + MMIO traps). | **\~800–900 LoC** (`unsafe` 8-hypercall PV ABI; zero MMIO traps). |
| **Cryptographic Key Isolation** | DEKs reside inside each agent kernel's Ring-0 memory. | DEKs isolated in L1 Linux, but exposed to any L1 Linux kernel vulnerability. | DEKs isolated in Partition 0 (`CPL3`), hardware-isolated by verified `cvm-hv` page tables. |
| **Spawn Latency & Density** | Typically \~200–500 ms boot; capped by socket hardware ASID limits. | Typically \~5–15 ms boot/clone; hundreds of agents share 1 CVM ASID. | **Typically \~2–10 ms boot/clone** into static pre-validated HPA slots; high density per CVM. |
| **Syscall & `fork`/`exec` Overhead** | Near-native (\~1%–5%). | Moderate (\~15%–40% on `fork`/`exec` storms via unbatched PVM exits). | **Low (\~6%–15% on `fork`/`exec` storms)** via \~80-cycle `LSTAR` bounce + `HvCall::MmuBatch`. |

### 2.2 Portability Across CVMs, Regular Cloud VMs, and Bare Metal

Because `cvm-hv` isolates partitions using architectural x86-64 `CR3`/`PCID` page tables rather than vendor-specific TEE partitioning primitives, the guest agent binaries (`ostd-hv` + safe OS crates) run **bit-for-bit unchanged** across three deployment substrates:

| Deployment Substrate | `cvm-hv` Ring-0 Footprint | Boot & DMA Isolation Mechanism | `Partition 0` Storage & NIC Mode |
| :--- | :--- | :--- | :--- |
| **1. Confidential VM (SEV-SNP / TDX)** | \~3.5k–5k LoC (includes `#VC`/`#VE`, GHCB/`TDCALL`, `PVALIDATE`) | Measured PVH/OVMF boot; `L0_SWIOTLB` shared-RMP bounce buffer | `virtio` (Variant C1) or deprivileged Linux `Partition D` (Variant C2); **VAES DFA dual-check ON** |
| **2. Regular Cloud VM (KVM / EC2 / GCP)** | **\~2.8k–4k LoC** (`--no-default-features` strips TEE glue) | PVH direct boot; software `L0_SWIOTLB` ring | Standard host `virtio-blk`/`net`; **DFA dual-check OFF** (recovers full \~5 GB/s/core AES-NI speed) |
| **3. Bare-Metal Server (x86-64)** | **\~4.5k–6k LoC** (adds static boot-time VT-d / AMD-Vi IOMMU pinning) | Discard-after-boot \~500-LoC UEFI/ACPI (`MADT`/`MCFG`/`DMAR`) loader; immutable IOMMU restricts PCIe DMA strictly to `Partition D` / bounce arena | Variant C2 deprivileged `Partition D` (or native Rust NVMe/NIC); share-nothing per-core `cvm-hv` schedulers |

## 3. Co-Designed Separation Micro-Hypervisor (`cvm-hv`)

General-purpose hypervisors (KVM + QEMU/Firecracker) exceed 100,000 LoC largely to emulate legacy x86 hardware quirks for unmodified guests. Controlling both `cvm-hv` and the guest's `ostd-hv` frame lets us replace implicit hardware traps with explicit, batched paravirtual hypercalls.

### 3.1 Co-Design Cuts Enabling Hypervisor Verification

| Hypervisor Subsystem | General-Purpose KVM + VMM (\~80k–130k LoC) | Co-Designed `cvm-hv` (\~3.5k–5k LoC) | Formal Verification Payoff |
| :--- | :--- | :--- | :--- |
| **MMIO & Instruction Decoding** | \~15,000+ LoC decoding variable-length x86 instructions on EPT/`#PF` traps to emulate `virtio-mmio` registers. | **0 LoC:** Guest invokes explicit `HvCall::DmaNotify(dev_queue_mask)` register hypercall. | Removes x86 instruction decoder and guest instruction-pointer page walks from proof scope. |
| **Virtual MMU / Shadow Paging** | \~12,000+ LoC write-protecting guest PTE frames, trapping PTE writes, and maintaining reverse maps (`rmap`). | **\~650 LoC Direct & Batched PV-MMU:** Guest calls `MmuMap`, `MmuUnmap`, or `MmuBatch`. `cvm-hv` owns all `CR3` frames exclusively. | Reduces MMU safety to a bounds check (`gpa < part.ram_len`) over a bounded loop ($\le 64$ entries) plus tree invariants. |
| **vCPU Boot & CPU Modes** | 16-bit Real Mode $\to$ 32-bit Protected Mode $\to$ 64-bit Long Mode, BIOS/ACPI, GDT/LDT/TSS emulation. | **\~250 LoC 64-Bit ELF Loader:** Copies validated 64-bit ELF segments into partition RAM and enters 64-bit `CPL3` directly. | Restricts architectural CPU specification to 64-bit Long Mode (`CPL3` guests, `CPL0` `cvm-hv`). |
| **Interrupts & Timers** | Virtual Local APIC, IOAPIC, 8259 PIC, PIT/HPET, MSI-X tables, IRR/ISR priority matrices. | **\~200 LoC Shared Event Page:** One 64-byte `VcpuSharedState` struct per partition (`pending_events`, `evt_masked`, `poll_active`). | Guest masks events during syscalls via a 1-cycle memory write; Partition 0 elides IPIs when `poll_active == 1`. |
| **Host Physical Memory & SMP** | Dynamic `memslot` interval trees, cross-core page-table locks, TLB shootdown IPI storms. | **\~350 LoC Static HPA Slices & Share-Nothing Cores:** Partition $i$ owns `[base_hpa_i, base_hpa_i + len_i)` pinned to one physical core's scheduler pool. | `GPA -> HPA` is `base_hpa_i + gpa`; zero cross-core locks or IPI shootdown proofs inside `cvm-hv`. |

### 3.2 The 8-Hypercall Guest-to-Hypervisor ABI (With Batching)

All interactions between an agent partition's `ostd-hv` frame (`ASID 0`) and `cvm-hv` occur through eight deterministic hypercalls:

```rust
#[repr(C)]
#[derive(Clone, Copy)]
pub struct MmuOp {
    pub vaddr: u64,
    pub gpa_or_len: u64, // Target GPA for Map/Protect; byte length for Unmap
    pub flags: u32,      // MAP | UNMAP | PROTECT + ProtFlags (R/W/X)
    pub asid: u16,
    pub pad: u16,
}

#[repr(u64)]
pub enum HvCall {
    /// Install or update a single 4 KiB leaf PTE in `asid` (0 = L2 Kernel, 1..K = L2 Processes).
    MmuMap { asid: u16, vaddr: u64, gpa: u64, prot: ProtFlags },

    /// Unmap `[vaddr, vaddr + len)` in `asid` and invalidate local PCID TLB entries.
    MmuUnmap { asid: u16, vaddr: u64, len: u64 },

    /// Apply up to 64 queued `MmuOp` entries from `[STATIC_DMA_ARENA]` offset `batch_dma_off`
    /// in a single Ring-0 transition and single `INVPCID` flush (amortizes fork/exec/mmap storms).
    MmuBatch { batch_dma_off: u32, count: u16 },

    /// Switch hardware CR3 to L2 user `asid` and resume user execution from `regs_gpa`.
    /// Any subsequent L2 SYSCALL, #PF, or timer interrupt restores `asid = 0` (L2 Kernel entry).
    RunUserAsid { asid: u16, regs_gpa: u64 },

    /// Bitmask doorbell notifying Partition 0 of queued descriptors across `virtio-blk` / `virtio-net`
    /// (invoked ONLY when `VIRTIO_RING_F_EVENT_IDX` indicates Partition 0 is sleeping).
    DmaNotify { dev_queue_mask: u32 },

    /// Arm per-vCPU TSC-deadline preemption timer (nanoseconds monotonic).
    SetTimer { deadline_ns: u64 },

    /// Yield vCPU until `VcpuSharedState.pending_events != 0` or timer deadline expires.
    PollOrHalt,

    /// Signal Partition 0 that `Uberblock[txg % 32]` is flushed and immutable for `SnapFS::send`.
    SnapCommitAck { txg: u64, root_blake3: [u8; 16] },
}
```

### 3.3 Four Machine Invariants Verified for `cvm-hv`

Because `cvm-hv` contains no dynamic general-purpose heap, filesystem, network stack, or instruction decoder, its formal specification in Verus targets four foundational separation properties:

1. **Spatial Partition Disjointness:**
   Each partition $i \in \{0 \dots N\}$ owns a static HPA slice $R_i = [\text{base}_i, \text{base}_i + \text{len}_i)$ such that $\forall i \neq j,\; R_i \cap R_j = \emptyset$. The sole cross-partition mapping window is each agent partition's explicit DMA sub-slice $D_k \subset R_k$ (`[STATIC_DMA_ARENA]`), which is additionally mapped read/write into Partition 0 and excluded from the agent's `TypedMem`.

2. **Hardware Page-Table & Static IOMMU Confinement:**
   Every valid leaf PTE installed in any hardware `CR3` root belonging to Partition $k$ ($k \ge 1$)—whether via `MmuMap` or `MmuBatch`—resolves exclusively to a physical frame $p \in R_k$, enforces user privilege (`U/S = 1`), and never aliases `cvm-hv` text, stacks, page-table pool frames, or `L0_SWIOTLB`. On bare metal, immutable boot-time IOMMU tables restrict PCIe DMA exclusively to `L0_SWIOTLB` / `Partition D`.

3. **Register & SIMD Context Non-Interference:**
   Switching execution from Partition $i$ to Partition $j$ deterministically saves and overwrites all general-purpose registers, `FSBASE`/`GSBASE`, and `XSAVE` FPU/AVX state from Partition $j$'s private descriptor before `SYSRET`/`IRETQ`.

4. **TEE Confidentiality Boundary (`L0_SWIOTLB` RMP Invariant):**
   Only frames inside `cvm-hv`'s L0 hypervisor bounce region (`L0_SWIOTLB`) carry the SEV-SNP shared RMP attribute (or TDX shared-GPA bit); all frames in `cvm-hv` and $R_0 \dots R_N$ remain validated private encrypted CVM pages after boot initialization.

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
        FRAME["crates/ostd-hv (~850 LoC)<br/>or crates/ostd-cvm (~4.5k LoC)<br/>8-Hypercall Glue, MmuBatch Staging,<br/>VcpuSharedState, Static DMA Arena"]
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
    fn ack_snapshot_commit(&mut self, txg: u64, root_blake3: [u8; 16]);
}
```

### 4.2 Core Invariants Simplifying Guest Verification

1. **Static GPA Partitioning (`TypedMem` vs. `UntypedMem`):**
   Each agent partition's GPA space `[0, ram_len)` is divided once at boot into three non-overlapping segments:
   * **`[KERNEL_TYPED_MEM]` (16 MiB):** Guest kernel code, stack, and safe Rust structs (`TypedMem`), mapped only in `asid = 0` and unmapped from Partition 0.
   * **`[STATIC_DMA_ARENA]` (16 MiB):** `UntypedMem` backing `virtio-blk` and `virtio-net` split rings, 64 KiB network super-frames, block I/O slots, and the 64-entry `MmuOp` staging array (shared with Partition 0 / `cvm-hv`).
   * **`[USER_AND_CACHE_UNTYPED]` (Remaining RAM):** `UntypedMem` backing user process `asid = 1..K` mappings and the fixed-capacity `SnapFS` direct block cache.

   $$
   \text{TypedMem} \cap \text{DmaArena} = \emptyset \quad \land \quad \text{UserUntyped} \cap \text{DmaArena} = \emptyset
   $$

2. **1-vCPU Run-to-Completion Kernel Mode:**
   Agent microVMs run 1 vCPU per sandbox. `VcpuSharedState.evt_masked` stays set (`1`) throughout L2 syscall execution and clears only upon `RunUserAsid`, `PollOrHalt`, or explicit cooperative preemption points in large `copy_from_user` loops. Avoiding kernel preemption eliminates spinlocks, IRQ lock-ordering deadlocks, and RCU grace periods, allowing Verus proofs over `SnapFS`, `FDTable`, and `Epoll` to use sequential Hoare logic (`&mut State`).

3. **Sans-I/O Functional Cores:**
   `snapfs-core` and `virtio-guest` execute as deterministic state transducers (`fn step(&mut self, event) -> SmallVec<Effect>`). Because `snapfs-core` is `#![no_std]` and `#![forbid(unsafe_code)]`, the identical verified crate is linked into both the L2 guest kernel and Partition 0's backup streamer.

### 4.3 Full-Stack Verification Matrix

| Layer / Crate | `unsafe` Allowed? | Approx. Size | Primary Verification Properties | Tooling |
| :--- | :--- | :--- | :--- | :--- |
| **`cvm-hv` (Micro-Hypervisor)** | Yes (Ring 0 / `VMPL0`) | \~3.5k–5k LoC | Spatial HPA partition disjointness, `CR3` leaf PTE confinement (`U/S = 1` across `MmuMap` & `MmuBatch`), GPR/`XSAVE` scrub/restore, `L0_SWIOTLB`-only shared RMP bit. | Verus (page-table & partition ghost state) + Kani (`#VC`/GHCB & batch bounds) |
| **`partition0-io` (Service)** | No (except thin crypto FFI) | \~9k–13k LoC | `virtio` backend ring & 64 KiB GSO bounds safety, batched DFA dual-execution (`Decrypt(Encrypt(P)) == P`) zeroize-and-halt invariant, monotonic root pinning before `recv`. | Verus (DFA & batch flush state machine) + Kani (ring/GSO parsers) + `aws-lc-rs` |
| **`ostd-hv` (Guest Frame)** | Yes (`CPL3` `asid = 0`) | \~850 LoC | Disjointness of `TypedMem`, `DmaArena`, and `UserSpace` mappings; `MmuBatch` array bounds (`count <= 64`); bounds-checked user copies. | Verus + Kani |
| **`virtio-guest`** | No | \~1.0k LoC | Fixed 256-slot descriptor index modular safety (`idx & 0xFF`), `EVENT_IDX` notification suppression soundness (no lost wakeups), no double-free. | Kani (bounded model checking) + Verus (ring progress & free-list) |
| **`snapfs-core`** | No | \~4.5k LoC | Crash atomicity across Uberblock commits & Intent Log group-commits, Merkle `blake3_128` integrity, Deadlist block conservation, `recv(A, send(A, B)) == B`. | Verus (tree-to-block refinement proof) + power-loss differential fuzzing |
| **`net-core`** | No | \~2.0k LoC | Panic-free L3/L4 parsing up to 64 KiB virtual MTU, bounded socket buffer memory allocation, TCP state compliance. | Kani (packet parser harnesses) + property testing |
| **`linux-abi`** | No | \~8k–10k LoC | FD capability isolation, deadlock-free `epoll`/`futex` wait queues, ELF loader `MmuBatch` population bounds, POSIX `errno` conformance. | Verus (FD & task isolation) + Linux Test Project (LTP) subset |

## 5. Pure-Guest Simplifications & Pruned Linux ABI

* **Direct 64-Bit ELF Load & No `initramfs`:** `cvm-hv` loads the 64-bit guest kernel ELF directly into Partition $k$ RAM alongside a static boot-info page and enters 64-bit `CPL3`. The guest mounts its `SnapFS` root device directly without BIOS/UEFI, ACPI, PCI, or an in-kernel `cpio`/gzip `initramfs` unpacker.
* **Shared-Page Paravirtual Time & 4 Event Bits:** Monotonic and wall clocks derive directly from `RDTSC` scaled by `VcpuSharedState` parameters without PIT/HPET calibration loops. Events use a 4-bit mask (`EV_TIMER`, `EV_VIRTIO_BLK`, `EV_VIRTIO_NET`, `EV_SNAP_DOORBELL`).
* **Pinned Virtio 1.2 Split-Ring Profile:** Hardcodes `QUEUE_SIZE = 256` with `VIRTIO_F_VERSION_1 | VIRTIO_RING_F_EVENT_IDX`, omitting legacy ring layouts, indirect descriptors, and trapped MMIO config probing.
* **Point-to-Point 64 KiB Super-Frame L3 Networking:** Guest IPv4 addressing (`10.0.2.2/30`, gateway `10.0.2.1`, virtual MTU `65535`) comes from the boot-info page. Operating at L3 omits ARP, Neighbor Discovery, DHCP, VLANs, multicast, raw sockets, and `iptables`/`nftables`.
* **Single Direct Block Cache (No Swap or Double Caching):** Memory management omits swap and `kswapd`. `SnapFS` owns one fixed-size array-backed Clock block cache; `read`/`write` syscalls copy straight between user buffers and cached `SnapFS` blocks, while `MAP_PRIVATE` executable faults populate frames in batches (up to 16 read-ahead pages via `MmuBatch`).
* **Pruned Syscall ABI (\~120–140 Syscalls):** Supports unmodified `glibc`/`musl` binaries for Python, Node.js, Go, Rust, and coreutils (`mmap`, `mprotect`, `munmap`, `brk`, `clone3`, `execve`, `wait4`, `futex`, `rseq`, `arch_prctl`, `openat`, `read`, `write`, `pread64`, `pwrite64`, `readv`, `writev`, `statx`, `getdents64`, `epoll_*`, `eventfd2`, `pipe2`, `socket`, `connect`, `bind`, `listen`, `accept4`, `sendto`, `recvfrom`, `clock_gettime`, `nanosleep`, `getrandom`), omitting `io_uring`, `bpf`, System V IPC, kernel modules, and nested `namespaces`/`cgroups`.

## 6. SnapFS: Single-Device CoW Merkle Filesystem

Targeting a **single logical `virtio-blk` volume** preserves OpenZFS's integrity and incremental streaming model inside \~4,500 lines of verifiable safe Rust.

### 6.1 On-Disk Layout & 32-Byte Block Pointer (`BlkPtr`)

Storage is addressed in 4 KiB logical blocks (`offset_blocks: u64`):

```
+--------------------+------------------------+----------------------------------------------+--------------------+
| Blocks 0..31       | Blocks 32..2079 (8MiB) | Blocks 2080 .. (N - 33)                      | Blocks (N-32)..N-1 |
| Primary Uberblocks | Circular Intent Log    | CoW Data, DNodes, Deadlists, Alloc Tree      | Mirror Uberblocks  |
+--------------------+------------------------+----------------------------------------------+--------------------+
```

```rust
#[repr(C)]
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct BlkPtr {
    pub offset_blocks: u64,    // 4 KiB logical block offset (0 = sparse hole)
    pub birth_txg: u64,        // TXG in which this block was allocated (max of subtree)
    pub phys_len_sectors: u16, // Compressed physical length in 512B sectors (1..=8)
    pub flags: u16,            // Compression (None/LZ4), tree level (0=leaf), object type
    pub pad: u32,
    pub blake3_128: [u8; 16],  // 128-bit truncated BLAKE3 digest of physical payload
}
```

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

1. **CoW Overwrite Rule in `curr_txg`:** When block `bp` is overwritten while $S_{\text{latest}}$ is the newest retained snapshot: if `bp.birth_txg > latest_snap_txg`, free `bp` directly to `alloc_tree`; if `bp.birth_txg <= latest_snap_txg`, append `bp` to `Deadlist[S_latest]`.
2. **$O(\vert\text{Deadlist}\vert)$ Snapshot Deletion Rule:** When deleting $S_k$ (with retained predecessor $S_{k-1}$): blocks in `Deadlist[S_k]` with `bp.birth_txg > S_{k-1}.txg` return to `alloc_tree`; older blocks merge into `Deadlist[S_{k-1}]`.
3. **Verus Set-Partition Invariant:** At every committed TXG boundary, every physical block $b \in [2080, N - 32)$ belongs to **exactly one** disjoint set: `LiveReachable`, `Deadlist[S_k]`, or `FreeAllocTree`.

### 6.3 Partition-0 Cooperative Incremental `send` / `recv` to Object Stores

Running `snapfs-core::send` and `recv` inside **Partition 0** keeps backup `ioctl`s, object-store TLS stacks, and DEKs completely outside agent microVMs. Subtrees with `bp.birth_txg <= base_txg` are pruned in $O(1)$.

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
    L2->>L2: Coalesce Dirty Cache -> CoW Tree Commit -> Write Uberblock[txg]
    L2->>HV: HvCall::SnapCommitAck(txg, root_blake3)
    HV-->>P0: Deliver Committed Roots for Agents 1..M

    P0->>P0: snapfs_core::send(@prev -> @txg) per Agent<br/>Pack compressed LZ4 extents into 4–16 MiB AEAD Packfiles
    P0->>P0: Vectorized VAES Encrypt + Decrypt Dual-Check before L0 egress
    P0->>S3: Concurrent Multipart PUT /packfiles/<batch_id>.pack
    P0->>Coord: Single Batched RPC: PinRoots([(agent_1, txg, root_1), ..., (agent_M, txg, root_M)])
    Coord-->>P0: Quorum Commit Ack (1 Raft Group-Commit for all M agents)
```

## 7. Runtime Performance Model, Cross-Layer Batching & Host Packing

Without batching, paravirtualized address-space switching and multi-layer storage encryption suffer under high-frequency event storms (`fork`/`exec` compiler bursts, small-packet TCP streams, and concurrent `fsync`s across dozens of agents). Because every layer from `linux-abi` down to `Partition 0` is co-designed, the stack implements **adaptive cross-layer batching**: zero-delay pass-through at queue depth 1 (preserving low single-request latency) and automatic coalescing as in-flight load rises.

### 7.1 Five Cross-Layer Batching Pipelines Under Load

```mermaid
flowchart LR
    subgraph L2Guest["Agent Partition k (CPL3 Guest)"]
        SysB["1. VM Batcher<br/>execve / fork / munmap<br/>(Up to 64 PTEs/call)"]
        BlkB["2. SnapFS TXG &<br/>Intent-Log Coalescer<br/>(64KiB–256KiB extents)"]
        NetB["3. 64KiB Virtual MTU<br/>TCP Super-Frames<br/>(~45x fewer ring ops)"]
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

    SysB -->|MmuOp[64]| MmuB
    BlkB & NetB -->|Shared DMA Rings| Poll
```

1. **PV-MMU Page-Table Batching (`HvCall::MmuBatch`):**
   * *Bottleneck:* Process lifecycle bursts (`fork`, `execve`, dynamic linker `.so` loading, `munmap`, and read-ahead page faults) modify hundreds of PTEs per millisecond. Issuing one `MmuMap` hypercall per 4 KiB page wastes tens of thousands of cycles in Ring-0 transitions and repeated TLB invalidations.
   * *Mechanism:* `linux-abi` stages PTE mutations into a 64-entry `MmuOp` array in `[STATIC_DMA_ARENA]` (e.g., pre-populating ELF code/data pages on `execve`, fault-around windows of 16 read-only executable pages from `SnapFS`, and full VMA tear-downs on `munmap`/`exit_group`) and flushes them in one `HvCall::MmuBatch`, executing a single `INVPCID` before returning.
   * *Verification Cost:* Adds \~45 lines of bounded loop code (`for i in 0..min(count, 64)`) in `cvm-hv`, reusing the exact single-PTE confinement lemma by induction.

2. **Lockless `EVENT_IDX` Adaptive Ring Polling & Doorbell Elision:**
   * *Bottleneck:* Under sustained I/O load, `HvCall::DmaNotify` transitions and cross-core IPIs between agent cores and Partition 0 cores dominate per-IOPS overhead.
   * *Mechanism:* Partition 0 workers run an adaptive poll loop over active agents' `[STATIC_DMA_ARENA]` `virtio` rings (staying in hot polling mode for 50 µs after any descriptor activity before sleeping). While polling, Partition 0 advances Virtio's `avail_event` threshold—suppressing `HvCall::DmaNotify` inside `virtio-guest` completely so streaming block and network I/O crosses between agent and Partition 0 with **zero hypercalls and zero interrupts**.

3. **64 KiB L3 Virtual Super-Frames (Software TSO/GRO Equivalence):**
   * *Bottleneck:* A 1-vCPU `smoltcp` stack processing 1,500-byte packets hits per-packet framing limits around 2–4 Gbps.
   * *Mechanism:* Because the guest-to-Partition-0 `virtio-net` link is an in-memory L3 pipe, its virtual MTU is fixed at **64 KiB**. `net-core` emits and consumes single 64 KiB TCP segments (cutting guest packet-processing iterations by \~45$\times$), while Partition 0 delegates 1,500-byte TCP segmentation (`virtio_net_hdr` GSO/GRO) directly to the L0 host NIC.

4. **Multi-Agent Group-Commit & Vectorized VAES DFA Pipelining:**
   * *Bottleneck:* Independent 4 KiB `fsync` calls across 64 concurrent agents trigger serialized L0 storage flushes and scalar AES stalls.
   * *Mechanism:* Inside the guest, `SnapFS` merges adjacent dirty cache blocks into contiguous 64–256 KiB extents and coalesces concurrent thread `fsync`s into one Intent Log append. Across agents, Partition 0's harvester drains pending block writes from *all* active agent rings in one sweep, interleaves 8 blocks wide across AVX-512 `VAES` registers (`Encrypt` pass immediately followed by in-register `Decrypt` + `vpcmpeqq` DFA check before L1d cache eviction), and submits a single coalesced `L0_SWIOTLB` scatter-gather flush (`FLUSH`) to the L0 NVMe/EBS queue.

5. **Object-Store Packfile Bundling & Batched Control-Plane Fencing:**
   * *Bottleneck:* Uploading thousands of 4 KiB delta extents as individual S3 `PUT` requests and individual consensus transactions creates severe HTTP/TLS overhead and Raft amplification.
   * *Mechanism:* Partition 0 bundles compressed `SnapFS::send` extents into **4–16 MiB content-indexed AEAD Packfiles** (cutting S3 request costs and TLS framing overhead by $>1000\times$) and aggregates `(agent_id, txg, root_blake3, fencing_epoch)` updates for all agents checkpointed during a 10–50 ms tick into a **single batched RPC** to the control-plane Raft leader.

### 7.2 Estimated End-to-End Runtime Overhead Matrix

The estimates below model runtime overhead relative to native bare-metal Linux on a modern 3.0 GHz x86-64 core (AMD Zen 4/5 or Intel Emerald/Granite Rapids) with `PCID` enabled and Partition 0 pinned to dedicated physical cores. Ranges reflect workload variance across CPU models and cloud storage tiers:

| Workload Profile | Regular VM / Bare-Metal (Batched, No TEE/DFA) | Confidential VM (Unbatched Baseline) | Confidential VM (**With Cross-Layer Batching + DFA**) | Primary Remaining Cost Driver |
| :--- | :--- | :--- | :--- | :--- |
| **Pure Userspace Compute** (Python AST/numeric, V8 JS/Wasm, JSON) | \~0%–3% | \~3%–10% | **\~3%–10%** | Hardware SEV-SNP / TDX memory controller encryption on LLC misses |
| **LLM / Tool-Use Agent Loop** (HTTPS API calls, file edits, short CLI runs) | \~1%–4% | \~4%–10% | **\~2%–6%** | External WAN RTT (10–200 ms) masks \~15–30 µs Partition 0 L3 forwarding |
| **Build & Package Storms** (`pip`/`npm install`, `cargo`/`gcc`, heavy `fork`/`exec`) | \~6%–14% | \~20%–38% | **\~9%–18%** | `HvCall::MmuBatch` + 16-page fault-around cuts PV-MMU transitions by \~5–10$\times$ |
| **Cloud Networked Block I/O** (SQLite `fsync`, `git` on EBS `gp3` / GCP PD) | \~2%–6% | \~8%–18% | **\~3%–8%** | Multi-agent L0 flush group-commit + `EVENT_IDX` polling hides \~4 µs VAES+BLAKE3 cost |
| **Local PCIe 4/5 NVMe Bulk Writes** (Multi-GB sequential streams at 4–6 GB/s) | \~6%–12% | \~35%–50% (1 P0 core) | **\~10%–18%** (2 P0 VAES workers) | Interleaved AVX-512 `VAES` dual-check reaches \~3–3.5 GB/s/core; scales across P0 cores |
| **High-Rate Intra-VPC Networking** (10 Gbps TCP bulk transfer) | \~5%–12% | \~25%–40% | **\~8%–15%** | 64 KiB virtual L3 MTU + Partition 0 GSO handoff eliminates 1,500B guest framing bottleneck |
| **Sub-Minute Agent Checkpoint** (`SnapFS` TXG commit + S3 packfile delta) | \~1–3 ms guest pause | \~2–5 ms guest pause | **\~1–3 ms guest pause** | Async Partition 0 `send` + packfile upload + batched Raft root pin runs off guest CPU |

### 7.3 Reference Host CPU & RAM Packing Budget (64-Agent CVM Node)

Because agent sandboxes run 1-vCPU cooperative partitions without duplicated guest Linux page caches, init daemons, or virtualized BIOS/ACPI tables, a single **16-physical-core / 64 GiB RAM Confidential VM** (`nosmt` enforced, e.g., a 32-vCPU cloud instance running with SMT disabled) comfortably packs **64 concurrent active AI agent microVMs** (at 4:1 vCPU oversubscription across 14 agent cores):

| Resource Component | Allocation on 16-Core / 64 GiB CVM | Architectural Notes |
| :--- | :--- | :--- |
| **Physical Core 0–1 (2 Cores Dedicated)** | `Partition 0` I/O Harvester, VAES DFA Engine & S3 `SnapFS` Streamer | Sustains \~6+ GB/s dual-checked storage I/O and 10+ Gbps TLS/GSO networking without stealing agent time slices |
| **Physical Core 2–15 (14 Cores Shared)** | 64 $\times$ 1-vCPU Agent MicroVMs (\~4–5 partitions pinned per core pool) | Share-nothing per-core `cvm-hv` schedulers; zero cross-core page-table locks or TLB shootdown IPIs |
| **`cvm-hv` Ring-0 + `L0_SWIOTLB`** | **128 MiB** static HPA (`0.2%` of RAM) | Micro-hypervisor code/stacks, all hardware `CR3` page-table pools, and 64 MiB shared-RMP L0 bounce arena |
| **`Partition 0` Service Footprint** | **512 MiB** static HPA (`0.8%` of RAM) | `virtio` backend state, 4–16 MiB S3 packfile staging buffers, `rustls` sessions, and tenant DEK table |
| **Per-Agent Fixed Kernel + DMA Overhead** | **32 MiB $\times$ 64 = 2.0 GiB** (`3.1%` of RAM) | 16 MiB `[KERNEL_TYPED_MEM]` + 16 MiB `[STATIC_DMA_ARENA]` per agent microVM |
| **Usable Agent Payload & `SnapFS` Cache** | **\~61.3 GiB** (`95.9%` of RAM; \~958 MiB/agent) | Directly backs agent ELF processes (Python/Node/tools) and each agent's direct `SnapFS` block cache |

## 8. Security & Confidential Computing Threat Model

| Adversary / Attack Vector | Capability & Trust Assumption | Architectural Mitigation |
| :--- | :--- | :--- |
| **Compromised / Prompt-Injected AI Agent** | Arbitrary native code execution and syscall/batch fuzzing inside Partition $k$ userspace. | Confined by verified safe-Rust `linux-abi` (\~130 syscalls), verified `cvm-hv` hardware `CR3` isolation (`U/S = 1` across `MmuMap` & `MmuBatch`), L3 egress filtering in Partition 0, and absence of DEKs or cloud credentials in Partition $k$. |
| **Sibling Agent MicroVM Escape Attempt** | Malicious kernel/user payload attempting cross-partition memory, DMA ring, or register reads. | `cvm-hv` (\~4k LoC) formally verified for spatial HPA disjointness (save explicit Partition 0 DMA windows) and full GPR/`XSAVE` context scrubbing on partition switch—removing the multi-million-LoC L1 Linux host attack surface. |
| **Untrusted L0 Cloud Hypervisor** | Controls physical core scheduling, host page mappings, interrupts, and L0 storage/NIC buses. | Protected by SEV-SNP / TDX hardware memory encryption and RMP/SEPT integrity checks; L0 only sees `L0_SWIOTLB`-bounced AEAD/TLS packfiles and DFA-checked encrypted disk blocks. |
| **Physical DDR5 Bus Interposer & Differential Fault Analysis (DFA)** | Datacenter insider with physical DIMM interposer (e.g., `tee.fail`-class setups on Zen 4/5) attempting curve intermediate sniffing or AES round glitching (`(C, C*)` key recovery). | Partition 0 performs in-register AVX-512 `VAES` dual-execution verification (`Decrypt(K, Encrypt(K, P)) == P`; zeroize key and halt on mismatch before writing to `L0_SWIOTLB`) and uses scalar-blinded, verify-after-sign asymmetric crypto (`aws-lc-rs`) for KMS mTLS. |
| **Cross-Thread Microarchitectural Leakage (SMT)** | Host scheduling sibling hyperthreads to induce pipeline contention or execution faults. | `cvm-hv` boot measurement enforces single-thread core startup (`nosmt`); KMS verifies `POLICY[SMT] == 0` and the `cvm-hv` + Partition 0 launch digest in hardware attestation reports before releasing tenant DEKs. |
| **Untrusted Object Store Tampering or Rollback** | Corrupts stored packfiles, drops delta chunks, or replays stale snapshot manifests. | AEAD packfile tags + `SnapFS` end-to-end `BLAKE3` Merkle verification detect corrupted or forged blocks; batched attested coordinator monotonic `(agent_id, txg, fencing_epoch, root_blake3)` pinning prevents whole-snapshot rollback. |

## 9. Phased Implementation & Verification Roadmap

### Phase 1: `snapfs-core` Implementation & Verus Refinement Proofs
* Build `#![no_std]`, `#![forbid(unsafe_code)]` `snapfs-core` (\~4,500 LoC) with extent coalescing and Intent Log group-commit over an abstract `BlockIo` trait in standard userspace test harnesses.
* Run crash-consistency differential fuzzing comparing `SnapFS` file, directory, and snapshot mutations against an in-memory POSIX oracle across every block-write boundary.
* Complete Verus proofs for Deadlist block conservation (no leaks, no overwrites of snapshot-reachable blocks), atomic Uberblock ring recovery, and `recv(A, send(A, B)) == B` dataset equivalence.

### Phase 2: `cvm-hv` Micro-Hypervisor (`MmuBatch`), `ostd-hv` Frame & `EVENT_IDX` `virtio-guest`
* Implement `cvm-hv` (\~3,500–5,000 LoC) with per-core share-nothing static HPA pools, direct + batched PV-MMU (`MmuMap`/`MmuUnmap`/`MmuBatch`), `VcpuSharedState` event pages, and `L0_SWIOTLB` (plus static UEFI IOMMU setup for bare-metal targets).
* Complete Verus proofs for the four `cvm-hv` separation invariants (spatial HPA disjointness, inductive `CR3` `U/S = 1` PTE confinement over `MmuBatch`, GPR/`XSAVE` context non-interference, and `L0_SWIOTLB` RMP isolation).
* Bring up `ostd-hv` (\~850 LoC) and verify `virtio-guest` 256-slot descriptor ring safety and `EVENT_IDX` wakeup soundness in Kani and Verus.

### Phase 3: Partition 0 Multi-Tenant Batcher & Guest `linux-abi` / 64 KiB `net-core`
* Implement Partition 0 adaptive-polling `virtio` backends, 64 KiB GSO segmentation bridge, 8-block interleaved `VAES` DFA storage engine, S3 AEAD packfile bundler, and batched Raft control-plane root pinning.
* Bring up the 1-vCPU run-to-completion `linux-abi` (\~130 syscalls with `MmuBatch` `execve`/fault-around integration) and 64 KiB L3 `net-core`, benchmarking unmodified Python, Node.js, and Rust build workloads against the Linux Test Project (LTP) conformance suite.