# SkyuOS Milestone M4 Notes

Shared implementation notes for Milestone M4 (*Agent workloads*). Each task owns its own section below so parallel PRs edit disjoint hunks.

## HV19

_Pending._

## IO11

- Branch: `gemini/IO11-upstream-net`
- Scope (`#![no_std]` + `extern crate alloc`, `#![forbid(unsafe_code)]`, zero `unsafe`, `Cargo.toml`/`Cargo.lock` untouched):
  - `crates/partition0-io/src/upstream_net.rs` (explicitly re-exported from `crates/partition0-io/src/lib.rs`):
    - **Feature negotiation (`negotiate_upstream_net_features`):** Negotiates `VIRTIO_NET_F_CSUM`, `VIRTIO_NET_F_GUEST_CSUM`, `VIRTIO_NET_F_HOST_TSO4`, `VIRTIO_NET_F_HOST_TSO6`, `VIRTIO_NET_F_GUEST_TSO4`, and `VIRTIO_NET_F_GUEST_TSO6`, enforcing Virtio 1.2 §5.1.3.1 dependencies (`HOST_TSO*` require `VIRTIO_NET_F_CSUM`; `GUEST_TSO*` require `VIRTIO_NET_F_GUEST_CSUM`).
    - **Ethernet framing & header offset adjustment:** `EthernetHdr` (`ETH_HDR_LEN = 14`, `ETH_TYPE_IPV4`, `ETH_TYPE_IPV6`), `raise_tx_hdr_offsets` (checked `+14` on active/non-zero `hdr_len` and `csum_start`, preserving zero unused fields symmetrically with Rx, rejecting `u16` overflow and zeroing `num_buffers`), `lower_rx_hdr_offsets` (checked `-14` on non-zero/required offsets, rejecting underflow), `MIN_UPSTREAM_NET_FRAME_LEN = 26`, `MAX_UPSTREAM_NET_FRAME_LEN = 65_562`.
    - **Validation & offload paths (`prepare_tx_frames`, `TxPath`):** Reuses `IO10`'s `validate_and_clamp_packet` for IPv4 and adds symmetric `validate_and_clamp_ipv6_packet` (fixed 40-byte header + TCP/UDP checks + bidirectional SYN/SYN-ACK MSS clamping). Passes through `GSO_TCPV4`/`GSO_TCPV6` when matching `HOST_TSO*` + `CSUM` are negotiated; otherwise falls back to `segment_tcp_ipv4` / `segment_tcp_ipv6` (splitting at `gso_size`, wrapping IPv4 ID increment, updating IPv4 `total_len` / IPv6 `payload_len`, advancing TCP `seq`, clearing `FIN`/`PSH` on non-final segments and `CWR` on subsequent segments, rejecting `SYN`/`RST` and empty GSO payloads) and `complete_needs_csum_in_place` (RFC 1071 IPv4 header and TCP/UDP pseudo-header checksums with `0x0000 -> 0xFFFF` for UDP; clears `NEEDS_CSUM`).
    - **Rx decode (`decode_rx_frame`, `decode_rx_frame_into`):** Strips/validates 14-byte Ethernet header (`0x0800`/`0x86DD` only), lowers offsets by `14`, and runs Hop 1 Rx validation + MSS clamping.
    - **Bounce I/O driver (`UpstreamNetDriver`):** Mirrors `upstream_blk` over `P0Frame::submit_bounce_io` / `poll_bounce_io` (`BounceIoOp::NetTx` / `NetRx`, `lba = 0`, device-ID encoded monotonic correlation IDs via `net_desc_id_device`, O(1) `estimate_tx_plan` preflight ahead of allocation, staging bounds & strict overlap rejection across all pending/in-flight `NetTx`/`NetRx` intervals, FIFO retry via `drain_pending`, `handle_completion`, `poll_completions`, `read_rx_completion_into`, `reset` preserving ID monotonicity, and `UpstreamNetStats`).
- Pointers for `IO12` / `IO13` / `IO14`:
  - Attach via `UpstreamNetDriver::attach(UpstreamNetConfig::new(device_id, offered_features, ext_mss, src_mac, dst_mac))`.
  - Use `submit_tx_frame` / `submit_tx_frame_with_macs` (or pure `prepare_tx_frames` / `decode_rx_frame_into` when managing custom staging pools), `submit_rx`, `poll_completions`, and `read_rx_completion_into`.
  - `net_backend.rs` was left untouched (zero conflict risk with `IO40`).

## IO12

- Branch: `gemini/IO12-l3-forwarder`
- Design amendment (`†`): Amended `docs/skyuos-design.md` §5 (NAPT + static IP-per-agent translation, fairness eviction, outbound-only refresh, policy-change flush, FIN/RST fast teardown, per-protocol idle timeouts, `NEEDS_CSUM`/GSO partial pseudo-header handling, ICMP error/PMTUD caveat, P0 ephemeral port demux rule, StaticIp proxy-ARP note, and anti-spoofed RFC 826 ARP gateway resolution with per-agent pending sub-quotas/TTL/proactive refresh) and §8 (non-overridable reserved tier including link-local `169.254.0.0/16` and Azure WireServer `168.63.129.16/32`, RFC 5737 TEST-NETs + `192.88.99.0/24`, and fail-closed per-agent egress filter policy order).
- Scope (`#![no_std]` + `extern crate alloc`, `#![forbid(unsafe_code)]`, zero `unsafe`, `Cargo.toml`/`Cargo.lock` untouched):
  - `crates/partition0-io/src/l3_forwarder.rs` (explicitly re-exported from `crates/partition0-io/src/lib.rs`):
    - **Constants & addressing:** `GUEST_IPV4_ADDR` (`10.0.2.2`), `GUEST_GATEWAY_IPV4` (`10.0.2.1`), `GUEST_IPV4_PREFIX_LEN` (`30`), `IP_PROTO_ICMP`, `ICMP_MIN_HDR_LEN`, `ICMP_ECHO_REQUEST`, `ICMP_ECHO_REPLY`, `IPV4_RF_AND_FRAG_MASK` (`0xBFFF`), `ETH_TYPE_ARP`, `ARP_PKT_LEN`, `ARP_FRAME_LEN`, `ARP_HTYPE_ETHERNET`, `ARP_PTYPE_IPV4`, `ARP_HLEN_ETHERNET`, `ARP_PLEN_IPV4`, `ARP_OP_REQUEST`, `ARP_OP_REPLY`, `BROADCAST_MAC`, `DROP_REASON_COUNT` (`22`), plus default NAT/ARP bounds (`DEFAULT_MAX_NAT_ENTRIES = 1024`, `DEFAULT_MAX_NAT_ENTRIES_PER_AGENT = 256`, `DEFAULT_NAT_IDLE_TIMEOUT_NS = 120 s`, `DEFAULT_NAT_UDP_IDLE_TIMEOUT_NS = 60 s`, `DEFAULT_NAT_ICMP_IDLE_TIMEOUT_NS = 30 s`, `DEFAULT_NAT_TCP_CLOSED_TIMEOUT_NS = 4 s`, `DEFAULT_NAT_TCP_RST_TIMEOUT_NS = 10 s`, `DEFAULT_PORT_RANGE_START..=END = 40000..=60000`, `DEFAULT_MAX_ARP_ENTRIES = 64`, `DEFAULT_ARP_TTL_NS = 60 s`, `DEFAULT_ARP_RETRY_INTERVAL_NS = 1 s`, `DEFAULT_MAX_PENDING_ARP_FRAMES = 64`, `DEFAULT_MAX_PENDING_PER_AGENT = 8`, `DEFAULT_PENDING_ARP_TTL_NS = 5 s`).
    - **Egress policy (`EgressPolicy`, `EgressRule`, `Ipv4Cidr`, `L4Proto`, `PortRange`):** Default constructor (`EgressPolicy::deny_all`) is strict allow-list-only; `EgressPolicy::public_internet_only` permits non-reserved public IPv4 while keeping default-denies. Unconditionally blocks (BEFORE `allow_rules`) spoofed source IP (`!= 10.0.2.2`), guest subnet `10.0.2.0/30` / hairpin NAPT IP / other agents' static IPs (`CrossAgentDestination`), cloud metadata `169.254.169.254/32` and Azure WireServer `168.63.129.16/32` (`MetadataBlocked`), all link-local `169.254.0.0/16` (`LinkLocalBlocked`), loopback `127.0.0.0/8`, multicast `224.0.0.0/4`, broadcast `255.255.255.255/32`, `0.0.0.0/8`, `240.0.0.0/4`, and explicit `deny_rules`. Explicit `allow_rules` can grant scoped overrides of RFC 1918/CGNAT/TEST-NET/private VPC endpoints without weakening the unconditional tier. Denies ICMP whenever `allowed_dst_ports` is configured unless matched by an explicit `allow_rules` entry.
    - **Per-agent L3 forwarder (`L3Forwarder`, `ForwarderConfig`, `ForwardingMode`, `AgentId`, `OutboundOutcome`, `OutboundArpOutcome`, `InboundOutcome`, `DropReason`, `RejectDetail`, `ForwarderStats`, `NatKey`, `NatEntry`):** Supports both `ForwardingMode::Napt` (bounded global + per-agent quotas, heaviest-agent fairness eviction requiring `nat_count > requester_count + 1` with `closing/unconfirmed -> ICMP/UDP -> TCP` victim priority and documented 0-flow lockout when every active agent holds `<= 1` flow, O(1) zero-allocation `expire_idle` fast path using explicit `expiry_ns`, separate `fin_out`/`fin_in` and `rst_out`/`rst_in` tracking with RFC 5961 §3.2 `RST` exact-seq and 16 MiB `FIN` window checks against `last_out_ack`, non-sticky `rst_in` cleared on non-`RST` outbound packets, `unconfirmed_non_syn` `4 s` timeout for stray non-`SYN` TCP entries, strict non-extending inbound deadlines, outbound-only `last_seen_ns` refresh, non-closing `SYN` reopening, policy-change flow flush, strict remote-tuple pinning, and nonzero timeout validation) and `ForwardingMode::StaticIp` (unique per-agent external IP bindings rejecting duplicates, inbound policy evaluation against remote source). Rejects IPv4 options (`IHL > 5`), fragments, reserved flag bit `0x8000` (`IPV4_RF_AND_FRAG_MASK = 0x8000 | 0x3FFF = 0xBFFF`, reporting `DropReason::MalformedHeader` for `0x8000`), trailing unchecksummed UDP bytes (`udp_len != l4.len()`), nonzero `gso_size` under `GSO_NONE` (matching `IO10`/`IO11`: TCP `GSO_NONE` permits `hdr_len == ip + tcp` outbound and zeroes untrusted inbound `hdr_len` hints), malformed/truncated headers, invalid `virtio_net_hdr` fields, unsupported protocols/ICMP types, `ttl <= 1`, bad IPv4 header checksums, and bad completed TCP/UDP/ICMP checksums when neither `NEEDS_CSUM` nor `DATA_VALID` is set (`DropReason::InvalidChecksum`, allowing IPv4 UDP `0x0000` checksum-absent per RFC 768) before touching policy/NAT state.
    - **Upstream ARP cache (`ArpCache`, `ArpConfig`, `ArpPacket`, `ArpCacheEntry`, `PendingArpFrame`, `ArpResolveOutcome`, `ArpProcessOutcome`, `ArpDropReason`, `ArpStats`, `build_arp_request_frame`, `build_arp_reply_frame`):** Handles cache hit/miss, proactive refresh (`poll_refresh_request` at 75% TTL), rate-limited requests, bounded global + per-agent pending queue (`resolve_gateway_for_agent`, `expire_pending`, `purge_agent`; avoid single-tenant `resolve_gateway` in multi-tenant paths because it tags entries as `AgentId(0)`), dynamic TTL expiry, static entries (`ForwarderError::CacheFull` when full), padded `>= 42 B` frames, and strict anti-spoofing (unicast `eth.dst`, `eth.src == arp.sha`, non-multicast/non-zero `sha`, `tpa`/`tha` match, `spa == gateway_ip`, reply-only-when-awaiting-request).
- Pointers for `IT04`:
  - Register agents with `fwd.register_agent(AgentId(k), EgressPolicy::public_internet_only())` (or `register_agent_static` in `StaticIp` mode, ensuring upstream routes bound external IPs to Partition 0's MAC or adding proxy-ARP).
  - Reserve Partition 0's own local ephemeral ports disjoint from `40000..=60000`, or demultiplex inbound packets matching `fwd.forward_inbound` ahead of Partition 0's host sockets.
  - Outbound path: `fwd.forward_outbound_with_arp(agent_id, hdr, l3_payload, now_ns, &mut arp)` checks pending-queue admission before allocating NAT state or bumping `tx_forwarded`; yields `OutboundArpOutcome::Send`, `AwaitingArp`, or `Dropped`. Call `arp.poll_refresh_request(now_ns)` periodically to avoid stalls at gateway TTL expiry, and `fwd.unregister_agent_with_arp(agent_id, &mut arp)` on teardown.
  - Upstream ARP Rx: feed `ETH_TYPE_ARP` frames to `arp.handle_frame(raw_eth, now_ns)` and transmit any `drained` `PendingArpFrame`s (or `ReplyFrame`).
  - Inbound IPv4 Rx: after `IO11::decode_rx_frame_into` (and `IO13` GRO coalescing), call `fwd.forward_inbound(hdr, l3_payload, now_ns)` to demux to `(agent_id, 10.0.2.2)`.
  - Known caveat: ICMP error messages (incl. Type 3 Code 4 Fragmentation Needed / PMTUD) are dropped in both directions.

## IO13

- Branch: `gemini/IO13-gro-receive`
- Status: Standalone module; datapath wiring into the Partition 0 Rx worker is deferred to `IT04`.
- Scope (`#![no_std]` + `extern crate alloc`, `#![forbid(unsafe_code)]`, zero `unsafe`, `Cargo.toml`/`Cargo.lock` untouched):
  - `crates/partition0-io/src/gro_receive.rs` (explicitly re-exported from `crates/partition0-io/src/lib.rs`):
    - **Bounded flow table (`GroTable`, `GroConfig`, `GroError`, `GroStats`, `GroFlowKey`, `GroPacket`):** Fixed global `max_flows` (default `64`), per-agent quota `max_flows_per_agent` (default `16`, effective `min(max_flows_per_agent, max_flows)` so one agent cannot starve others via cross-agent LRU eviction), `max_segments` (default `64`), `max_coalesced_bytes` (default/max `MAX_GRO_PACKET_BYTES = ARENA_NET_SLOT_SIZE - VIRTIO_NET_HDR_LEN = 65_524` so every Hop 1 frame fits IPv4 `u16` length, `IO10`, and `VG04`'s `NET_TOKEN_BUF_SIZE`), `idle_timeout_ns` (default `1_000_000`), and `max_age_ns` (default `5_000_000`, tracked from `first_ts_ns` so trickled traffic cannot hold buffered data past max age). Keyed by `(agent_id: u16, src_ip, dst_ip, src_port, dst_port)`.
    - **Checksum verification:** Always verifies the incoming IPv4 header checksum (`ipv4_header_checksum`) before accepting a segment into a flow, and verifies the incoming TCP checksum (`tcp_checksum_ipv4`) whenever `virtio_net_hdr.flags == 0` (neither `DATA_VALID` nor `NEEDS_CSUM`), accepting RFC 1071 `0x0000`/`0xFFFF` equivalence. Failing segments flush any matching buffered flow first and pass through completely untouched (never laundered into `GSO_TCPV4`).
    - **Strict coalescing preconditions:** Only unfragmented IPv4/TCP packets without IPv4 options carrying `ACK` or `ACK|PSH`, valid `GSO_NONE` `virtio_net_hdr` (`num_buffers <= 1`, no conflicting flags), non-zero TCP payload `<= ext_mss`, zero reserved TCP bits, matching `virtio_net_hdr.flags`, IPv4 `tos` (DSCP + ECN), `ttl`, `DF`, TCP `ack`, `window`, `urg_ptr`, exact TCP options bytes (flushes when `TSval`/`TSecr` or SACK bytes change), wrap-around-safe `u32` sequence contiguity (`next_seq == seg_seq`), and uniform segment size (`gso_size`).
    - **Ordering & flush triggers:** `PSH` (ORed into emitted tail header), `SYN`/`FIN`/`RST`/`URG`/`ECE`/`CWR` or missing `ACK` (flushes pending flow then passes through), short trailing segment (flushes uniform super-segment then emits short segment after), out-of-order/gap/duplicate seq, header/option/ECN/TTL mismatch, zero-payload/oversized packets, ineligible `virtio_net_hdr` / IPv4-option / bad-checksum same-flow packets, size/segment cap, idle timeout and max-age timeout (`flush_expired(now_ns)` + lazy per-key check on `ingest`), deterministic per-agent / heaviest-agent oldest-first eviction, and explicit `flush_flow` / `flush_agent` / `flush_all`.
    - **Emission & pass-through:** Single-segment flows emit untouched without GSO wrapping. Coalesced super-segments (`segment_count >= 2`) update IPv4 `total_len` and header checksum, preserve `PSH`, and always emit `VIRTIO_NET_HDR_GSO_TCPV4` with `VIRTIO_NET_HDR_F_NEEDS_CSUM`, `hdr_len = ip + tcp`, `gso_size`, `csum_start = ip_hdr_len`, `csum_offset = 16`, `num_buffers = 1`, and the uncomplemented IPv4 pseudo-header sum in the TCP checksum field (Virtio 1.2 §5.1.6.2 / §5.1.6.4.1). Passes `IO10::validate_and_clamp_frame`, `VG04::VirtioNetHdr::validate_rx`, and `IO11::segment_tcp_ipv4` round-trip.
    - **Hop 2 helper:** `ingest_upstream_eth_frame` reuses `IO11::decode_rx_frame` (strips 14-byte Ethernet header, calls `lower_rx_hdr_offsets`, validates and clamps MSS) before feeding into `ingest`.
- Documented limitations & `IT04` notes:
  - **Lenient key / Ethernet padding / fragments:** `parse_ipv4_tcp_key` requires `total_len == payload.len()` and unfragmented IPv4, so Ethernet-padded frames (`total_len != payload.len()`) or fragmented IPv4 packets passed directly to `ingest`/`ingest_hop1_frame` pass through without flushing a buffered same-4-tuple flow (`IO10` drops length-mismatched frames downstream).
  - **IPv4 ID:** IPv4 identification is not compared on coalesce; if `DF = 0` flows require Linux-style `ID + 1` continuity, callers should require `DF = 1` or extend matching.
  - **Short `PSH` tail:** A short trailing segment with `PSH` flushes the preceding uniform super-segment and emits the short tail as its own single packet (prioritizing uniform `gso_size` over merging the final sub-MSS segment).
  - **Buffer pooling:** Each buffered flow currently copies via `payload.to_vec()` and grows by doubling; `IT04` should consider pre-sized or pooled 64 KiB buffers when wiring GRO into the Partition 0 Rx path.
- Pointers for `IT04`:
  - Construct via `GroTable::new(GroConfig::new(ext_mss))`.
  - Feed decoded Hop 1 frames via `ingest` / `ingest_hop1_frame` (or raw Hop 2 Ethernet frames via `ingest_upstream_eth_frame`), and call `flush_expired(now_ns)` on worker timer ticks (and `flush_agent` on agent teardown).
  - Emit each returned `GroPacket` into `VirtioNetBackend::deliver_rx(arena, injector, pkt.hdr, &pkt.payload)`.

## NET01

_Pending._

## NET02

_Pending._

## NET03

_Pending._

## LX09

- Branch: `gemini/LX09-fork-exit-wait`
- Scope (`#![no_std]` + `extern crate alloc`, `#![forbid(unsafe_code)]`, zero `unsafe`, `Cargo.toml`/`Cargo.lock` untouched):
  - `crates/linux-abi/src/fd_table.rs`: Added `FDTable::unique_ofds()` (iterates once per unique `OpenFileDesc` regardless of intra-table `dup`) and `FDTable::close_all()` (closes every descriptor and returns unique OFDs for exit-time external backing release).
  - `crates/linux-abi/src/vm_mappings.rs`: Added `VmMapSet::teardown_step(space, alloc, asid) -> Result<bool, Errno>` issuing at most one `VmSpaceOps::unmap` call spanning at most `MMU_WORK_BUDGET` (64) pages and scrubbing at most 64 backing frames per step.
  - `crates/linux-abi/src/process.rs` (re-exported from `crates/linux-abi/src/lib.rs`):
    - **63-ASID allocator (`AsidAllocator`):** Zero-heap `u64` bitmap enforcing `1..=hv_abi::MAX_USER_ASIDS` (63); bit `0` (`KERNEL_ASID`) is permanently reserved; returns `Errno::EAGAIN` when all 63 ASIDs are live and rejects double-free/`0`/`> 63` with `Errno::EINVAL`.
    - **`clone3` (`CloneArgs`, `copy_clone_args_from_user`, `ProcessTable::clone3` / `clone3_with_hooks` / `fork_process`):**
      - Validates `VER0` (64 B)–`PAGE_SIZE` sizes (requiring trailing bytes beyond `VER2` 88 B to be zero), flag coupling (`CLONE_THREAD` → `CLONE_SIGHAND` → `CLONE_VM`, `exit_signal == 0` with `CLONE_THREAD`), `exit_signal <= 64`, paired `stack`/`stack_size` `< USER_VA_LIMIT`, and rejects unsupported flags (`CSIGNAL`, namespaces, `pidfd`, `vfork`, `ptrace`, `cgroup`) with `Errno::EINVAL`.
      - Process fork (`!CLONE_VM`) allocates a new ASID (`<= 63`), calls `VmMapSet::share_cow_into` (one resumable `MmuBatch` per ASID; neither `VmMapping` nor `VmMapSet` implements `Clone`), clones `FDTable` (invoking `OfdRefHook::retain_ofd` once per unique OFD when `!CLONE_FILES`), and inherits `Credentials`/`sigmask`/`exit_signal`.
      - Thread clone (`CLONE_VM | CLONE_THREAD | CLONE_FILES | CLONE_SIGHAND`) shares refcounted `AddrSpaceId`/`FdTableId`/`SighandId` slabs (no `Rc`/`RefCell`, sequential `&self`/`&mut self`), assigns a unique TID within the same TGID, and honors `CLONE_SETTLS`, `CLONE_PARENT_SETTID`, `CLONE_CHILD_SETTID`, and `CLONE_CHILD_CLEARTID` (breaking CoW/demand-zero safely on TID writes).
      - Full rollback of ASIDs, PIDs, refcounts, external OFD retains, and `CLONE_PARENT_SETTID` (pre-resolves both TID pages after `Task::new`, saving/restoring parent bytes if the child store fails) on error.
    - **Multi-task `exit` / `exit_group` with bounded tear-down:** `OfdRefHook` / `NoopOfdRefHook`, `exit`, `exit_with_hooks`, `exit_deferred`, `exit_group`, `exit_group_with_hooks`, `exit_group_deferred`, `exit_group_with_init_publish`, `terminate_by_signal`, `step_teardown`, `drain_teardowns`. Clears `clear_child_tid` while address spaces remain mapped (recording only successful writes in `cleared_child_tids`), frees ASIDs and tears down `VmMapSet` only when the last referencing task exits (quarantining ASIDs in `pending_teardowns` if a teardown/scrub step fails so dirty PTEs/frames cannot be reused), reparents surviving/zombie children to `init` (PID 1), and preserves `LX19`'s once-only `init` exit status publish via `ConsoleRingWriter`.
    - **`wait4` (`wait4`, `sys_wait4`, `WaitResult`, `ExitStatus`, `w_exitcode`, `w_termsig`, `wifexited`, `wexitstatus`, `wifsignaled`, `wtermsig`, `wcoredump`):** Supports `pid > 0`, `pid == -1`, `pid == 0`, `pid < -1`, `WNOHANG`, `ECHILD`, separates zombie selection (`peek_wait4`) from commit (`commit_reap`) so `sys_wait4` completes all fallible `wstatus`/`rusage` fault-resolution and user writes (restoring `wstatus` on `rusage` error) strictly before removing the zombie and freeing its PID.
- Exported APIs for `LX11` (`signals`) and `LX12` (`futex`/`rseq`):
  - `LX11`: `SighandId`, `ProcessTable::sighand_refcount`, `sigmask`, `set_sigmask`, `add_pending_signal`, `pending_signals`, `take_pending_signals`, `terminate_by_signal`, and `ExitOutcome::parent_notify_signal` (`Option<(TaskId, u32)>`).
  - `LX12`: `ProcessTable::set_tid_address`, `ExitOutcome::cleared_child_tids` (`Vec<(u16, u64)>` for `FUTEX_WAKE` on thread/group exit), and `ProcessTable::resolve_page_fault`.
- Gotchas:
  - `MockUserSpace::copy_to_user` checks `ProtFlags::WRITE`, so `CLONE_PARENT_SETTID`, `CLONE_CHILD_SETTID`, `CLONE_CHILD_CLEARTID`, and `sys_wait4` output writes resolve demand-zero/CoW faults via `write_user_bytes_with_cow` before calling `copy_to_user`.
  - Non-leader thread TIDs are freed immediately on `exit`, whereas TGIDs stay reserved in `PidAllocator` until reaped by `wait4`.
  - `AsidAllocator` asserts `hv_abi::MAX_USER_ASIDS == 63` at compile time and maps valid ASIDs `1..=63` directly to bits `1..=63` of a `u64` (never bit `0`).

## LX11

_Pending._

## LX12

- Branch: `gemini/LX12-futex-rseq`
- Scope (`#![no_std]` + `extern crate alloc`, `#![forbid(unsafe_code)]`, zero `unsafe`, `Cargo.toml`/`Cargo.lock` untouched):
  - `crates/linux-abi/src/process.rs`: widened `ensure_user_writable_with_cow`, `write_user_bytes_with_cow`, and `write_user_u32_with_cow` to `pub(crate)`.
  - `crates/linux-abi/src/scheduler.rs`: added `block_task` (returns a generation token in `sleep_meta` with `timeout_errno: None`), `sleep_gen`, `sleep_timeout` (recording a monotonic generation token and optional timeout errno written atomically into `task.regs.rax` on expiry), `cancel_sleep` (`pub`), and `cancel_sleep` cleanup in `block_current`.
  - `crates/linux-abi/src/futex_rseq.rs` (explicitly re-exported from `crates/linux-abi/src/lib.rs`; `errno.rs`, `task.rs`, and `syscall.rs` untouched):
    - **Syscall numbers:** Exports `SYS_SET_ROBUST_LIST` (`273`) and `SYS_GET_ROBUST_LIST` (`274`) alongside existing `SYS_ARCH_PRCTL` (`158`), `SYS_FUTEX` (`202`), `SYS_SET_TID_ADDRESS` (`218`), and `SYS_RSEQ` (`334`).
    - **`futex` (`202`):** `FutexKey::from_user` keys anonymous/private mappings as `Private { asid, uaddr }` **regardless** of `FUTEX_PRIVATE_FLAG` (preventing `pthread_join`/musl hangs and cross-ASID collisions); `Shared { backing_id, offset }` is used only when a resolver explicitly supplies a shared backing ID. `FutexTable` has no artificial global waiter cap (bounded by live tasks plus any unreaped stale entries), keeps an O(1) `tid_to_key` index, and provides `cancel_waiter`, `cancel_waiter_with_sched`, and `interrupt_waiter(tid, &mut sched) -> bool` (sets `task.regs.rax = -EINTR` on live waiters only). `task.regs.rax` is the **single authoritative result channel** (`0` on wake, `-ETIMEDOUT` on timeout, `-EINTR` on interrupt; no secondary `wait_results` map).
      - Operations: `FUTEX_WAIT` (relative timeout), `FUTEX_WAIT_BITSET` (absolute timeout, non-zero `bitset`), `FUTEX_WAKE`, `FUTEX_WAKE_BITSET` (non-zero `bitset`), `FUTEX_REQUEUE`, and `FUTEX_CMP_REQUEUE` (both return `woken + requeued`; negative `nr_requeue` returns `EINVAL`, negative `nr_wake` wakes `1`).
      - Single source of truth for wait/timeout state: `wait` calls `Scheduler::sleep_timeout(..., Errno::ETIMEDOUT)` (returning `ETIMEDOUT` immediately on `SleepOutcome::Immediate`) when timed and `Scheduler::block_task` when untimed; **every** `FutexWaiter` carries a generation token (`sleep_gen`) so `wake`, `requeue`, `interrupt_waiter`, and `expire_timeouts` discard any timed-out or externally-enqueued stale entry without overwriting `task.regs.rax`, losing wakes, or enqueuing unrelated tasks.
    - **`set_tid_address` (`218`):** `sys_set_tid_address`, `release_clear_child_tid` / `release_clear_child_tid_with_cow`, and `wake_cleared_child_tids` / `wake_cleared_child_tids_with_resolver` (all routing wakes through `FutexKey::from_user`). **Single owner:** when using `ProcessTable`, `ProcessTable::set_tid_address` / `exit*` is the sole owner of `clear_child_tid` (do not mirror it on a separate `Task` copy).
    - **Robust futex lists:** `RobustList`, `RobustListHead` (`ROBUST_LIST_HEAD_SIZE = 24`, LE codec), `ROBUST_LIST_LIMIT` (`2048`), `RobustWalkReport`, `sys_set_robust_list` (`273`, validates `len == 24`), `sys_get_robust_list` / `sys_get_robust_list_with_cow` / `sys_get_robust_list_from_table` (`274`, same thread group only else `EPERM`, `ESRCH`/`EFAULT` checks, validates both ranges and writes `len` before `head`), `walk_robust_list_on_exit` / `walk_robust_list_on_exit_with_resolver` / `walk_robust_list_on_exit_with_cow` (bounded walk, `BTreeSet` cycle detection, `pending` race handling waking 1 waiter when `list_op_pending` word is `0`, transitions held words to `(cur & FUTEX_WAITERS) | FUTEX_OWNER_DIED`, wakes 1 waiter when prior `FUTEX_WAITERS` bit was set, aborts cleanly on corrupt user pointers).
    - **`rseq` (`334`):** `RseqAbi` (`32` B, 32-byte aligned), `RseqCs` (`32` B, LE codec), `RseqRegistration`, `RseqTable` (with `inherit(parent, child)` for `fork` without `CLONE_VM`; call `remove_task` on `CLONE_VM`, `execve`, and exit), `sys_rseq` / `sys_rseq_with_cow` (register / `RSEQ_FLAG_UNREGISTER`, Linux `EBUSY`/`EPERM`/`EINVAL` rules, writes `cpu_id_start = cpu_id = 0`), and `rseq_preempt_abort_if_in_cs` / `rseq_preempt_abort_if_in_cs_with_cow` (validates alignment, `version == 0`, `flags == 0`, `< USER_VA_LIMIT`, `abort_ip` outside CS; lazily clears `rseq_cs = 0` when `rip` is outside CS; aborts `RIP` to `abort_ip` and clears `rseq_cs = 0` when inside CS with matching signature).
    - **`arch_prctl` (`158`):** `ARCH_SET_FS`, `ARCH_GET_FS`, `ARCH_SET_GS`, `ARCH_GET_GS`, `sys_arch_prctl` / `sys_arch_prctl_with_cow` (rejects `addr >= USER_VA_LIMIT` with `Errno::EPERM`, CoW-safe user copy).
- Pointers for `LX31` (agent runtime wiring) and `LX40` (Verus model):
  - `LX31`: use the `*_with_cow` variants whenever `FrameAllocator` + `VmMapSet` are available so demand-zero and post-`fork` CoW pages resolve cleanly. Use `ProcessTable::set_tid_address` + `wake_cleared_child_tids_with_resolver` as the single owner of `clear_child_tid`. Call `rseq_preempt_abort_if_in_cs_with_cow` on **both** preemption and signal delivery (`LX11`), delivering `SIGSEGV` if it returns `Err(_)`; call `rseqs.inherit(parent, child)` on `fork` without `CLONE_VM` and `rseqs.remove_task(tid)` on `CLONE_VM`, `execve`, and exit. Call `futexes.interrupt_waiter(tid, &mut sched)` on interrupting signal delivery, `futexes.expire_timeouts(frame.monotonic_ns(), &mut sched)` to reap expired entries promptly, and `futexes.cancel_waiter_with_sched(tid, &mut sched)` on task exit.
  - `LX40`: live waiters in `FutexTable` are bounded by live task count via `tid_to_key` (each task holds at most one slot; `total_waiters()`/`waiter_count()` also include unreaped stale entries until swept by `wake`, `requeue`, `interrupt_waiter`, or `expire_timeouts`); `Scheduler::sleep_meta` generation tokens guarantee no lost wakeups or stale `rax` on timeout or external enqueue; `walk_robust_list_on_exit*` terminates in at most `ROBUST_LIST_LIMIT` steps plus one `list_op_pending` check; `arch_prctl` enforces `fs_base`/`gs_base < USER_VA_LIMIT`.

## LX13

- Branch: `gemini/LX13-pipes-eventfd`
- Scope (`#![no_std]` + `extern crate alloc`, `#![forbid(unsafe_code)]`, zero `unsafe`, no `Cargo.toml`/`Cargo.lock` changes):
  - `crates/linux-abi/src/fd_table.rs`: Added `O_DIRECT` (`0o40000`), `OpenFlags::DIRECT` (included in `STATUS_FLAGS`, `OFD_FLAGS`, and `ALL_VALID`), and typed `OfdKind::Pipe(ObjectId)` / `OfdKind::EventFd(ObjectId)` variants preventing cross-subsystem FD collisions even when tables start at `ObjectId(1)`.
  - `crates/linux-abi/src/wait_queue.rs`: Shared wait queue and readiness primitives for `LX13`/`LX14`/`LX15` (sequential `&self`/`&mut self`, no `Rc`/`RefCell`):
    - Linux `poll`/`epoll` constants (`POLLIN`, `POLLPRI`, `POLLOUT`, `POLLERR`, `POLLHUP`, `POLLNVAL`, `POLLRDNORM`, `POLLRDBAND`, `POLLWRNORM`, `POLLWRBAND`, `POLLRDHUP`) and `PollEvents` bitmask (`READABLE`, `WRITABLE`, `ALWAYS_REPORTED`, `matches` where `ERR`/`HUP` always match and empty interest matches any non-empty readiness).
    - `WaitQueueKind` (`Pipe`, `EventFd`, `Socket`, `Epoll`, `Custom`), typed `WaitQueueId` (`(kind, raw)` so default `PipeTable::new()` and `EventFdTable::new()` never collide on queue IDs), `WatcherId`, `ObjectIdAlloc`, `WaitQueueIdAlloc`, `IpcIdAlloc` (shared bundle issuing globally unique `ObjectId` + `WaitQueueId` across multiple tables), `IoResult` (`Completed(usize)` / `Blocked`), `Waiter`, `ReadyWatcher`, `ReadyNotification`, `WakeSummary`, `ReadinessHook` / `NoopReadinessHook`.
    - `WaitQueue`: `add_waiter`, `remove_waiter`, `wait_current`, `attach_watcher`, `detach_watcher`, `take_matching_waiters`, `matching_watchers`, `wake_matching`, `wake_all`, `notify`, `notify_with_hook`.
  - `crates/linux-abi/src/pipe.rs`:
    - `DEFAULT_PIPE_CAPACITY` (`65_536`), `PIPE_BUF` (`4_096`), `PIPE_VALID_FLAGS` (`O_CLOEXEC | O_NONBLOCK | O_DIRECT`), `validate_pipe_flags`.
    - `PipeWriteError { errno, sigpipe }` (`broken_pipe()`, `again()`, `From<PipeWriteError> for Errno`, `Display`/`Error`).
    - `Pipe`: fixed-capacity ring buffer with wrap-around slice copies, `O_DIRECT` packet mode (`VecDeque<usize>` packet boundaries, truncating short reads), atomic writes up to `PIPE_BUF.min(capacity)` and partial writes above, EOF (`Ok(0)`) only when `write_refs == 0 && len == 0`, `EPIPE` + `sigpipe: true` only when `read_refs == 0` (zero-length write still returns `Ok(0)`), separate `read_queue` / `write_queue`, `read_readiness()` (`READABLE` when non-empty, `HUP` when `write_refs == 0`), `write_readiness()` (`WRITABLE` when space available, `ERR` when `read_refs == 0`), `retain_*`/`close_*` refcounting, and `*_and_wake` / `*_for_task` / `*_with_hook` methods.
    - `PipeTable`: exclusively stores/matches `OfdKind::Pipe(id)` and `WaitQueueKind::Pipe`; provides `pipe2`, `pipe2_with_alloc(&mut fds, &mut IpcIdAlloc, flags)`, `pipe2_with_id`, `pipe2_with_capacity` (rolls back on `EMFILE`), `retain_ofd` (for `fork`), `release_ofd` / `release_ofd_with_hook`, `close_fd` / `close_fd_with_hook` (validates ownership before closing `fd`), `read_fd*`, `write_fd*`, `readiness_for_fd`, `wait_queue_for_fd`, `wait_queue_mut_for_fd`, `attach_watcher`, `detach_watcher`.
  - `crates/linux-abi/src/eventfd.rs`:
    - `EFD_SEMAPHORE` (`1`), `EFD_NONBLOCK` (`O_NONBLOCK`), `EFD_CLOEXEC` (`O_CLOEXEC`), `EVENTFD_VALID_FLAGS`, `EVENTFD_MAX_VALUE` (`u64::MAX - 1`), `EVENTFD_VALUE_SIZE` (`8`), `EventFdFlags`, `validate_eventfd_flags`.
    - `EventFd`: 8-byte LE read/write (buffers `< 8` return `EINVAL`, `>= 8` return `8`), `u64::MAX` write returns `EINVAL`, overflow (`val > EVENTFD_MAX_VALUE - counter`) returns `EAGAIN` (or blocks), `0` write succeeds without spurious wake, `EFD_SEMAPHORE` decrements by `1` vs standard drain-to-`0`, single shared `wait_queue`, `readiness()` (`READABLE` if `> 0`, `WRITABLE` if `< EVENTFD_MAX_VALUE`), `retain`/`release`, and `*_and_wake` / `*_for_task` / `*_with_hook` methods.
    - `EventFdTable`: exclusively stores/matches `OfdKind::EventFd(id)` and `WaitQueueKind::EventFd`; mirrors `PipeTable` (`eventfd2`, `eventfd2_with_alloc(&mut fds, &mut IpcIdAlloc, initval, flags)`, `eventfd2_with_id`, `retain_ofd`, `release_ofd`, `close_fd` validating ownership before closing, `read_fd*`, `write_fd*`, `readiness_for_fd`, `wait_queue_for_fd`, `wait_queue_mut_for_fd`, `attach_watcher`, `detach_watcher`).
  - `crates/linux-abi/src/lib.rs`: Exports `wait_queue`, `pipe`, `eventfd` and re-exports all public items plus `O_DIRECT`.
- Exported hooks for `LX14` (`epoll`):
  - Register an `epoll` instance using `WatcherId` on any pipe or eventfd via `attach_watcher(fds, fd, watcher_id, interest)` / `detach_watcher(fds, fd, watcher_id)` (or directly on `WaitQueue`).
  - Query level-triggered readiness via `readiness_for_fd(fds, fd)`.
  - Consume returned `WakeSummary.notifications` (`ReadyNotification { queue_id, watcher_id, events }`) or supply a `ReadinessHook` to `*_with_hook` variants to push ready entries directly into `epoll`'s ready list.
  - Default `PipeTable::new()` and `EventFdTable::new()` never collide on `OfdKind` or `WaitQueueId`; use a shared `IpcIdAlloc` with `pipe2_with_alloc` / `eventfd2_with_alloc` when combining multiple instances of the same subsystem or sharing raw counter values across subsystems.
- Gotchas:
  - `EFD_SEMAPHORE` (`1`) equals `O_WRONLY` numerically; always decode `eventfd2` flags with `EventFdFlags::from_raw` (never `OpenFlags::from_bits_truncate`).
  - Intra-process `dup`/`dup2`/`dup3` share the same `OpenFileDesc` inside `FDTable`, so only call `release_ofd` when `FDTable::close`/`dup*_replacing`/`close_on_exec` returns `Some(ofd)`. Use `retain_ofd` only when duplicating an `FDTable` across processes (`fork`).

## LX14

- Branch: `gemini/LX14-epoll`
- Scope (`#![no_std]` + `extern crate alloc`, `#![forbid(unsafe_code)]`, zero `unsafe`, no `Cargo.toml`/`Cargo.lock` changes):
  - `crates/linux-abi/src/fd_table.rs`: Added typed `OfdKind::Epoll(ObjectId)` matching `LX13`'s `Pipe`/`EventFd` pattern plus read-only `FDTable::{ofd_by_id, find_fd_for_ofd}` helpers for OFD liveness tracking across `dup`/`close`.
  - `crates/linux-abi/src/pipe.rs` & `crates/linux-abi/src/eventfd.rs`: Added `detach_watcher_by_queue(queue_id, watcher_id)` on `PipeTable` and `EventFdTable` for safe close-time watcher detachment even after an FD slot is closed or reused in `FDTable`.
  - `crates/linux-abi/src/epoll.rs`:
    - Constants & ABI layout: `EPOLL_CLOEXEC`, `EPOLL_VALID_FLAGS`, `EPOLL_CTL_ADD`, `EPOLL_CTL_MOD`, `EPOLL_CTL_DEL`, `EPOLLIN`, `EPOLLPRI`, `EPOLLOUT`, `EPOLLERR`, `EPOLLHUP`, `EPOLLRDNORM`, `EPOLLRDBAND`, `EPOLLWRNORM`, `EPOLLWRBAND`, `EPOLLRDHUP`, `EPOLLET`, `EPOLLONESHOT`, `EPOLL_INTEREST_MASK`, `EPOLL_CONTROL_FLAGS`, `EPOLL_ALWAYS_REPORTED`, `EPOLL_EVENT_SIZE` (`12`), `MAX_EPOLL_EVENTS`, `MAX_EPOLL_NESTING_DEPTH` (`4`), `validate_epoll_create_flags`, `EpollEvent { events, data }` with `to_le_bytes`/`from_le_bytes` for the packed 12-byte x86-64 ABI layout.
    - `EpollSource` trait (+ `NoopEpollSource`, `impl EpollSource for PipeTable`, `EventFdTable`, and composable pairs `(&mut A, &mut B)`).
    - `EpollEntry`, `EpollInstance` (own `WaitQueue` with `WaitQueueKind::Epoll`, `WatcherId(id.get())`, interest map / reverse index / FIFO `ready_list` keyed by `(fd, ofd_id)` matching Linux `epoll` so closing/reusing the registered numeric `fd` keeps delivering events while any `dup` referencing `ofd_id` remains alive; `entry_for_ofd` for exact lookup).
    - `EpollTable` (implements `ReadinessHook` directly): `epoll_create1` / `_with_alloc` / `_with_id`, `retain_ofd`, `release_ofd`, `close_fd`, `detach_closed_fd`, `detach_closed_ofd`, `epoll_ctl`, `epoll_pwait`, `epoll_pwait_with_signals`, `notify_ready`, `apply_notifications`, `flush_wakeups`, `readiness_for_fd`, `wait_queue_for_fd`, `wait_queue_mut_for_fd`, `attach_watcher`, `detach_watcher`, `detach_watcher_by_queue`.
    - `EpollWaitOutcome` (`Ready(usize)`, `Blocked`, `BlockedUntil { deadline_ns }`).
    - Nested `epoll`: supported up to `MAX_EPOLL_NESTING_DEPTH = 4` with cycle detection (`EINVAL`), bounded non-destructive live-readiness checks (`has_live_ready_event`), and worklist propagation with a `visited` guard.
  - `crates/linux-abi/src/lib.rs`: Exports `epoll` and re-exports all public items.
- Exported APIs for `LX15` (sockets) and `LX40` (Verus FD/task model):
  - `LX15`: implement `EpollSource` for the socket table (using `WaitQueueKind::Socket`, `readiness_for_fd`, `attach_watcher`, `detach_watcher`, `detach_watcher_by_queue`) and compose sources as `(&mut pipes, &mut (&mut eventfds, &mut sockets))`. Report `EPOLLRDHUP` via `PollEvents::RDHUP`.
  - `LX40`: epoll interest entries are keyed by `(fd, ofd_id)` (checking `ofd.kind` equality on lookup) so FD reuse never aliases stale interests and a live `dup` preserves the registration until last close; nesting forms a strict DAG bounded by `MAX_EPOLL_NESTING_DEPTH = 4` (no self-monitoring including `dup` aliases, no cycles, guaranteed termination in `mark_queue_ready` / `has_live_ready_event`).
- Gotchas:
  - Pass `&mut epolls` as the `ReadinessHook` to `LX13`'s `*_with_hook` methods and call `epolls.flush_wakeups(&mut sched)` immediately after (avoids double-borrowing `&mut sched`). Alternatively call `epolls.apply_notifications(&summary.notifications, &mut sched)`.
  - `EPOLLERR | EPOLLHUP` are always monitored even when `event.events == 0`; `EpollEntry::effective_interest()` avoids `PollEvents::matches`'s empty-mask wildcard semantics.
  - Call `detach_closed_ofd(ofd_id, &mut source)` when the last descriptor for a watched `OpenFileDesc` closes; `epoll_pwait` also auto-detaches stale entries whose `(fd, ofd_id)` no longer matches `FDTable`.
  - `epoll_pwait_with_signals` accepts caller-supplied `pending_signals: u64` alongside `sigmask: Option<u64>` until `LX11` attaches signal state to `Task`.

## LX15

_Pending._

## LX16

- Branch: `gemini/LX16-misc-syscalls`
- Scope (`#![no_std]` + `extern crate alloc`, `#![forbid(unsafe_code)]`, zero `unsafe`, zero `Cargo.toml`/`Cargo.lock` changes; `snapfs-core` and `process.rs` untouched):
  - `crates/linux-abi/src/errno.rs`: Added `Errno::ENXIO` (`6`), `Errno::EROFS` (`30`), and `Errno::ELOOP` (`40`).
  - `crates/linux-abi/src/syscall.rs`: Added `SYS_UMASK` (`95`), `SYS_GETRLIMIT` (`97`), `SYS_SYSINFO` (`99`), `SYS_GETUID` (`102`), `SYS_GETGID` (`104`), `SYS_GETEUID` (`107`), `SYS_GETEGID` (`108`), `SYS_GETPPID` (`110`), `SYS_GETPGRP` (`111`), `SYS_SETSID` (`112`), `SYS_GETRESUID` (`118`), `SYS_GETRESGID` (`120`), `SYS_GETPGID` (`121`), `SYS_GETSID` (`124`), `SYS_SETRLIMIT` (`160`), `SYS_GETCPU` (`309`).
  - `crates/linux-abi/src/fd_table.rs`: Added `FDTable::open_fds()` iterator for O(`slots.len()`) `/proc/self/fd` directory listing.
  - `crates/linux-abi/src/misc_syscalls.rs` (re-exported from `crates/linux-abi/src/lib.rs`):
    - **`getrandom` (`318`) & `EntropySource`:** Ships **NO production entropy source** (`DeterministicEntropySource` is `#[cfg(test)]`-only with no `Default`, mandatory non-zero seed, `reseed()`, and `Drop` key erasure). Defines `EntropyMode::{Block, NonBlock, Insecure}`, `EntropyError::{WouldBlock, Errno}`, and `EntropyIoOutcome::{Copied(u64), WouldBlock}`, with **`EntropySource::reseed` required** (no default `ENOSYS` stub). Blocking `getrandom(0)` and blocking `/dev/random` reads return `EntropyIoOutcome::WouldBlock` when unready so the dispatcher parks the task instead of returning `EAGAIN` to userspace; `GRND_NONBLOCK` / `O_NONBLOCK` returns `Err(Errno::EAGAIN)`. `generate_boot_id` uses `EntropyMode::NonBlock` and fails cleanly on an unseeded pool. Validates `GRND_NONBLOCK`/`GRND_RANDOM`/`GRND_INSECURE` (`EINVAL` on unknown bits or `GRND_RANDOM | GRND_INSECURE`), clamps `len` to `GETRANDOM_MAX_LEN` (32 MiB) before `validate_user_range`, streams via shared `stream_to_user_with_preempt` (4 KiB stack-zeroized chunks, 64 KiB cooperative preempt points, partial byte count returned on late fault/interrupt/error).
    - **`uname` (`63`):** `#[repr(C)] UtsName` (6 × 65 = `390` B, compile-time size asserted), `copy_uts_field` (strict NUL termination), `UtsName::skyuos_default()`, `sys_uname`.
    - **Identity, session, `umask`, limits, `sysinfo`, `getcpu`:** `MiscProcessState` (requires explicit `boot_id: [u8; 16]` via `new(boot_id)` / `from_entropy(uts, entropy)` / `with_config(uts, boot_id)`; no `Default` or constant UUID), `inherit_on_fork(procs, parent_tgid, child_tgid)` (always persists parent's effective SID), `RLimit` (16 B), `ResourceLimits` (sane defaults for `RLIMIT_NOFILE = (1024, 4096)`, `RLIMIT_STACK = (8 MiB, inf)`, `RLIMIT_CORE = (0, inf)`, etc.; enforces `rlim_cur <= rlim_max`, `EINVAL` on invalid resource ID, `EPERM` when non-privileged callers raise hard limits), `SysInfo` (112 B, compile-time size asserted), `sys_getpid`, `sys_getppid`, `sys_gettid`, `sys_getuid`, `sys_geteuid`, `sys_getgid`, `sys_getegid`, `sys_getresuid` / `_with_saved`, `sys_getresgid` / `_with_saved`, `sys_getpgrp`, `sys_getpgid`, `sys_getsid`, `sys_setsid`, `sys_umask` (delegating to `LX06` `FsContext`), `sys_prlimit64` / `sys_getrlimit` (`&MiscProcessState`) / `sys_setrlimit`, `sys_sysinfo`, `sys_getcpu` / `_with_id`.
    - **Virtual `/dev/*` and `/proc/*` (`PseudoFs`):** `resolve_pseudo_path` classifies on the **first normalized component** before applying `PSEUDO_MAX_COMPONENTS` (`16`), normalized-length `PSEUDO_MAX_PATH_LEN` (`256`), or NUL checks (non-sticky depth overflow, so deep/long non-pseudo paths return `NotPseudo` and `/dev/a×17/..×17/null` or slash-padded `/dev///...///null` normalize cleanly to `DevNull`). Implements `/dev/{null,zero,random,urandom}` (`S_IFCHR | 0o666`, rdevs `1:3`, `1:5`, `1:8`, `1:9`; shared 64 KiB preempt + partial-return streaming via `try_read_fd_with_preempt`, unconditional entropy scrub in `try_pread64_fd`), `/proc/self/{cmdline,environ,exe,maps,stat,status,fd,fd/<n>}` (exact 52-field `/proc/self/stat` layout), `/proc/{meminfo,cpuinfo,uptime,version}`, `/proc/sys/kernel/random/boot_id`, `/proc/sys/vm/overcommit_memory`. Rejects `O_CREAT | O_EXCL` (`EEXIST`), `O_NOFOLLOW` on pseudo symlinks (`ELOOP`), direct symlink opens without `O_NOFOLLOW` (`ENXIO`), `readlink` with `buf_len == 0` (`EINVAL`), write-mode opens/writes on `/proc/*` (`EROFS`; `EBADF` first on non-writable FDs). `try_statx` checks `snap.fds.unwrap_or(fds).is_open(target_fd)`.
- Pointers & known limits for `LX18` / `LX30`:
  - **Production entropy (required):** `LX18`/`LX30` must inject an `RDRAND`/`RDSEED`/attested-boot-seeded `EntropySource` DRNG with key erasure, implement the required `reseed()` method and call it on checkpoint restore, and derive `boot_id` via `MiscProcessState::from_entropy` / `generate_boot_id` (which now fails with `EAGAIN` if unseeded).
  - **Pseudo OFD refcount cleanup:** `PseudoFs::release_ofd` must be called on **every** OFD-drop path (`try_close_fd`, `dup2_replacing` / `dup3_replacing` evictions, `close_on_exec`, and `FDTable::close_all` on exit) to prevent `open_files` leaks.
  - **Symlink following & relative paths:** `resolve_pseudo_path` handles absolute paths only with lexical `..` collapse (relative paths from `cwd=/dev|/proc` and `openat(dirfd=<pseudo dir>, ...)` are not yet intercepted). Direct opens on `/proc/self/exe` and `/proc/self/fd/<n>` return `ELOOP` with `O_NOFOLLOW` and `ENXIO` otherwise; `LX30` should follow `readlink_pseudo_node` targets with a redirect loop limit when full symlink-following semantics are desired.
  - **Session/PGID & limits integration:** Call `misc.inherit_on_fork(&procs, parent, child)` on `clone3`/`fork` and `misc.remove_thread_group(tgid)` on reap; propagate `setsid` PGID updates into `ProcessTable` when `wait4(0 / -pgid)` is needed; propagate `RLIMIT_NOFILE` soft changes to `FDTable.max_fds` (enforcing an `nr_open` cap for root) and wire `RLIMIT_STACK`/`RLIMIT_AS` enforcement in `LX30`.
  - **Deferred syscalls:** `getrusage`, `getgroups`, and `setuid`/`setgid`/`setresuid` are not yet included in `LX16` and should be added in `LX30` (or a follow-up PR).
  - **Borrow convenience:** Callers may leave `ProcSnapshot::fds = None` when calling `try_open_path`, `try_statx`, and `try_getdents64_fd` (verified: `try_getdents64_fd` passes `Some(fds)` directly to `pseudo_dir_entries` and ignores `_snap`); populate `fds: Some(&fds)` only for read-only `try_readlink` / `readlink_pseudo_node` calls.

## LX30

_Pending._

## LX31

_Pending._

## LX32

_Pending._

## IT03

_Pending._

## IT04

_Pending._

## IT05

_Pending._
