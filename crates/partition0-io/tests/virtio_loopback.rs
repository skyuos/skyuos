//! IT01 host loopback integration tests joining `virtio-guest` drivers to
//! Partition 0 `virtio-blk` and `virtio-net` backends over one shared
//! `[STATIC_DMA_ARENA]` buffer (`frame_mock::p0_mock::MockArenaView`).

#![forbid(unsafe_code)]

use std::cell::RefCell;
use std::collections::VecDeque;
use std::rc::Rc;

use frame_api::UntypedSliceOps;
use frame_mock::p0_mock::{MockArenaView, MockP0Frame};
use hv_abi::{
    ArenaRegion, EV_VIRTIO_BLK, EV_VIRTIO_NET, STATIC_DMA_ARENA_SIZE, VIRTIO_BLK_DATA,
    VIRTIO_BLK_RING, VIRTIO_NET_RX_DATA, VIRTIO_NET_RX_RING, VIRTIO_NET_TX_DATA,
    VIRTIO_NET_TX_RING, VRING_AVAIL_IDX_OFFSET, VRING_USED_IDX_OFFSET,
};
use partition0_io::{
    BlkBackend, BlkReqKind, BlkUpstreamOp, DeviceSplitRing, NetDropReason, P0FrameEventInjector,
    PollOutcome, RxDeliverResult, SyncRejectReason, TxPollResult, UpstreamBlkTarget,
    UpstreamHandle, UpstreamResult, VirtioNetBackend, VirtioNetHdr as P0NetHdr, VolumeExtent,
    VolumeTable, IP_PROTO_TCP, VIRTIO_BLK_S_IOERR, VIRTIO_NET_HDR_F_DATA_VALID,
    VIRTIO_NET_HDR_F_NEEDS_CSUM, VIRTIO_NET_HDR_GSO_NONE, VIRTIO_NET_HDR_GSO_TCPV4,
    VIRTIO_NET_HDR_LEN,
};
use snapfs_core::{BlockId, BlockIo, BlockIoError, ReadRequest, WriteRequest, BLOCK_SIZE};
use virtio_guest::{
    Desc, HaltCheck, NetError, SplitRing, VirtioBlk, VirtioNetDevice, VirtioNetHdr as GuestNetHdr,
    NET_MAX_PAYLOAD_LEN, NET_RX_SLOTS, NET_TOKEN_BUF_SIZE, NET_TX_SLOTS, REQUIRED_BLK_FEATURES,
    REQUIRED_NET_FEATURES, VIRTIO_NET_HDR_GSO_UDP,
};

const AGENT_ID: u16 = 1;
const BLK_DEVICE_ID: u16 = 7;
const BLK_START_SECTOR: u64 = 128; // Non-zero offset to prove guest->upstream translation.
const BLK_VOLUME_BLOCKS: u64 = 64;
const BLK_VOLUME_SECTORS: u64 = BLK_VOLUME_BLOCKS * 8;
const IP_PROTO_UDP: u8 = 17;
const SRC_IP: [u8; 4] = [10, 0, 2, 15];
const DST_IP: [u8; 4] = [93, 184, 216, 34];

// --- Shared helpers ---

fn new_shared_harness() -> (MockP0Frame, MockArenaView) {
    let frame = MockP0Frame::new(0, AGENT_ID);
    let arena = frame
        .clone_agent_arena(AGENT_ID)
        .expect("agent 1 arena exists");
    assert_eq!(arena.len(), STATIC_DMA_ARENA_SIZE);
    (frame, arena)
}

fn pattern_bytes(seed: u8, len: usize) -> Vec<u8> {
    (0..len)
        .map(|i| seed.wrapping_add((i as u8).wrapping_mul(37)) ^ ((i >> 8) as u8))
        .collect()
}

fn p0_hdr(h: GuestNetHdr) -> P0NetHdr {
    P0NetHdr {
        flags: h.flags,
        gso_type: h.gso_type,
        hdr_len: h.hdr_len,
        gso_size: h.gso_size,
        csum_start: h.csum_start,
        csum_offset: h.csum_offset,
        num_buffers: h.num_buffers,
    }
}

fn rfc1071_checksum(initial: u32, data: &[u8]) -> u16 {
    let mut sum = initial;
    let (chunks, rem) = data.as_chunks::<2>();
    for chunk in chunks {
        sum += u32::from(u16::from_be_bytes(*chunk));
    }
    if let [last] = rem {
        sum += u32::from(u16::from_be_bytes([*last, 0]));
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    !(sum as u16)
}

fn tcp_pseudo_sum(src_ip: [u8; 4], dst_ip: [u8; 4], tcp_len: usize) -> u32 {
    u32::from(u16::from_be_bytes([src_ip[0], src_ip[1]]))
        + u32::from(u16::from_be_bytes([src_ip[2], src_ip[3]]))
        + u32::from(u16::from_be_bytes([dst_ip[0], dst_ip[1]]))
        + u32::from(u16::from_be_bytes([dst_ip[2], dst_ip[3]]))
        + u32::from(IP_PROTO_TCP)
        + tcp_len as u32
}

fn compute_tcp_full_checksum(src_ip: [u8; 4], dst_ip: [u8; 4], tcp_seg: &[u8]) -> u16 {
    let mut tmp = tcp_seg.to_vec();
    tmp[16] = 0;
    tmp[17] = 0;
    rfc1071_checksum(tcp_pseudo_sum(src_ip, dst_ip, tmp.len()), &tmp)
}

fn compute_tcp_partial_checksum(src_ip: [u8; 4], dst_ip: [u8; 4], tcp_len: usize) -> u16 {
    let mut sum = tcp_pseudo_sum(src_ip, dst_ip, tcp_len);
    while (sum >> 16) != 0 {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    sum as u16
}

fn build_ipv4_packet(
    src_ip: [u8; 4],
    dst_ip: [u8; 4],
    proto: u8,
    flags_frag: u16,
    l4_payload: &[u8],
) -> Vec<u8> {
    let total_len = 20 + l4_payload.len();
    let mut pkt = Vec::with_capacity(total_len);
    pkt.push(0x45); // IPv4, IHL = 5 (20 bytes)
    pkt.push(0); // DSCP/ECN
    pkt.extend_from_slice(&(total_len as u16).to_be_bytes());
    pkt.extend_from_slice(&0x1234u16.to_be_bytes()); // Identification
    pkt.extend_from_slice(&flags_frag.to_be_bytes());
    pkt.push(64); // TTL
    pkt.push(proto);
    pkt.extend_from_slice(&[0, 0]); // Header checksum
    pkt.extend_from_slice(&src_ip);
    pkt.extend_from_slice(&dst_ip);
    let ip_csum = rfc1071_checksum(0, &pkt[..20]);
    pkt[10..12].copy_from_slice(&ip_csum.to_be_bytes());
    pkt.extend_from_slice(l4_payload);
    pkt
}

fn build_tcp_segment(
    src_ip: [u8; 4],
    dst_ip: [u8; 4],
    tcp_flags: u8,
    options: &[u8],
    payload: &[u8],
    needs_csum: bool,
) -> Vec<u8> {
    let opt_pad = (4 - (options.len() % 4)) % 4;
    let tcp_hdr_len = 20 + options.len() + opt_pad;
    assert_eq!(tcp_hdr_len % 4, 0);
    let data_offset_words = (tcp_hdr_len / 4) as u8;

    let mut seg = vec![0u8; tcp_hdr_len + payload.len()];
    seg[0..2].copy_from_slice(&12345u16.to_be_bytes()); // src port
    seg[2..4].copy_from_slice(&443u16.to_be_bytes()); // dst port
    seg[4..8].copy_from_slice(&0x0102_0304u32.to_be_bytes()); // seq
    seg[8..12].copy_from_slice(&0x0506_0708u32.to_be_bytes()); // ack
    seg[12] = data_offset_words << 4;
    seg[13] = tcp_flags;
    seg[14..16].copy_from_slice(&64240u16.to_be_bytes()); // window
    seg[20..20 + options.len()].copy_from_slice(options);
    seg[tcp_hdr_len..].copy_from_slice(payload);

    let csum = if needs_csum {
        compute_tcp_partial_checksum(src_ip, dst_ip, seg.len())
    } else {
        compute_tcp_full_checksum(src_ip, dst_ip, &seg)
    };
    seg[16..18].copy_from_slice(&csum.to_be_bytes());
    seg
}

fn build_udp_packet(src_ip: [u8; 4], dst_ip: [u8; 4], payload: &[u8]) -> (GuestNetHdr, Vec<u8>) {
    let udp_len = 8 + payload.len();
    let mut udp = vec![0u8; udp_len];
    udp[0..2].copy_from_slice(&5353u16.to_be_bytes());
    udp[2..4].copy_from_slice(&53u16.to_be_bytes());
    udp[4..6].copy_from_slice(&(udp_len as u16).to_be_bytes());
    udp[8..].copy_from_slice(payload);
    let pkt = build_ipv4_packet(src_ip, dst_ip, IP_PROTO_UDP, 0, &udp);
    let hdr = GuestNetHdr {
        flags: VIRTIO_NET_HDR_F_NEEDS_CSUM,
        gso_type: VIRTIO_NET_HDR_GSO_NONE,
        hdr_len: 0,
        gso_size: 0,
        csum_start: 20,
        csum_offset: 6,
        num_buffers: 0,
    };
    (hdr, pkt)
}

fn read_tcp_mss_option(ipv4_pkt: &[u8], mss_opt_offset_in_tcp: usize) -> u16 {
    let ip_hdr_len = usize::from(ipv4_pkt[0] & 0x0F) * 4;
    let tcp = &ipv4_pkt[ip_hdr_len..];
    assert_eq!(tcp[mss_opt_offset_in_tcp], 2);
    assert_eq!(tcp[mss_opt_offset_in_tcp + 1], 4);
    u16::from_be_bytes([
        tcp[mss_opt_offset_in_tcp + 2],
        tcp[mss_opt_offset_in_tcp + 3],
    ])
}

fn regions_overlap(a: ArenaRegion, b: ArenaRegion) -> bool {
    a.offset < b.end() && b.offset < a.end()
}

// --- Deferred async block upstream harness ---

#[derive(Clone, Debug)]
struct PendingBlkOp {
    handle: UpstreamHandle,
    op: BlkUpstreamOp,
    write_snapshot: Option<Vec<u8>>,
}

struct UpstreamBlkStore {
    disk: Vec<u8>,
    base_sector: u64,
    pending: VecDeque<PendingBlkOp>,
    submitted_ops: Vec<BlkUpstreamOp>,
    flush_count: u64,
    next_submit_err: Option<UpstreamResult>,
    next_complete_override: Option<UpstreamResult>,
    truncate_next_read_by: usize,
    reverse_completion: bool,
    assert_used_idx_deferred: bool,
}

impl UpstreamBlkStore {
    fn new(device_sectors: u64, base_sector: u64) -> Self {
        Self {
            disk: vec![0u8; (device_sectors as usize) * 512],
            base_sector,
            pending: VecDeque::new(),
            submitted_ops: Vec::new(),
            flush_count: 0,
            next_submit_err: None,
            next_complete_override: None,
            truncate_next_read_by: 0,
            reverse_completion: false,
            assert_used_idx_deferred: true,
        }
    }

    fn read_backing(&self, upstream_sector: u64, len: usize) -> &[u8] {
        let off = (upstream_sector as usize) * 512;
        &self.disk[off..off + len]
    }
}

impl UpstreamBlkTarget for UpstreamBlkStore {
    fn submit(
        &mut self,
        arena: &dyn UntypedSliceOps,
        handle: UpstreamHandle,
        op: BlkUpstreamOp,
    ) -> Result<(), UpstreamResult> {
        if let Some(err) = self.next_submit_err.take() {
            return Err(err);
        }
        self.submitted_ops.push(op);
        let write_snapshot = match op {
            BlkUpstreamOp::Write {
                location,
                data_offset,
                data_len,
                ..
            } => {
                assert_eq!(location.device_id, BLK_DEVICE_ID);
                assert!(location.sector >= self.base_sector);
                let mut buf = vec![0u8; data_len as usize];
                arena
                    .read_bytes(data_offset, &mut buf)
                    .expect("upstream single-copy write snapshot");
                Some(buf)
            }
            BlkUpstreamOp::Read { location, .. } => {
                assert_eq!(location.device_id, BLK_DEVICE_ID);
                assert!(location.sector >= self.base_sector);
                None
            }
            BlkUpstreamOp::Flush { device_id, .. } => {
                assert_eq!(device_id, BLK_DEVICE_ID);
                self.flush_count += 1;
                None
            }
        };
        self.pending.push_back(PendingBlkOp {
            handle,
            op,
            write_snapshot,
        });
        Ok(())
    }
}

struct LoopbackBlkState {
    arena: MockArenaView,
    frame: MockP0Frame,
    backend: BlkBackend,
    upstream: UpstreamBlkStore,
    notifications: u64,
    waits: u64,
    sync_rejections: Vec<(u16, u8, SyncRejectReason)>,
    used_idx_before_drain_checks: u64,
}

impl LoopbackBlkState {
    fn new(frame: MockP0Frame, arena: MockArenaView, extent: VolumeExtent) -> Self {
        let table = VolumeTable::new(vec![(AGENT_ID, extent)]).expect("valid volume table");
        let ring = DeviceSplitRing::from_regions(
            AGENT_ID,
            EV_VIRTIO_BLK,
            VIRTIO_BLK_RING,
            VIRTIO_BLK_DATA,
        )
        .expect("valid blk device ring");
        let backend = BlkBackend::from_volume_table(ring, &table).expect("valid blk backend");
        let total_sectors = extent.start_sector + extent.num_sectors;
        Self {
            arena,
            frame,
            backend,
            upstream: UpstreamBlkStore::new(total_sectors, extent.start_sector),
            notifications: 0,
            waits: 0,
            sync_rejections: Vec::new(),
            used_idx_before_drain_checks: 0,
        }
    }

    fn poll_p0(&mut self) {
        loop {
            let mut injector = P0FrameEventInjector(&mut self.frame);
            match self
                .backend
                .poll_one(&self.arena, &mut self.upstream, &mut injector)
                .expect("blk poll_one ok")
            {
                PollOutcome::Empty => break,
                PollOutcome::Submitted { .. } => {}
                PollOutcome::CompletedSync {
                    head,
                    status,
                    reason,
                    ..
                } => {
                    self.sync_rejections.push((head, status, reason));
                }
                PollOutcome::DroppedMalformedChain { head, error } => {
                    panic!("unexpected malformed chain at head {head}: {error}");
                }
            }
        }
    }

    fn drain_one_upstream(&mut self) -> bool {
        let pop_res = if self.upstream.reverse_completion {
            self.upstream.pending.pop_back()
        } else {
            self.upstream.pending.pop_front()
        };
        let Some(entry) = pop_res else {
            return false;
        };

        let result = self
            .upstream
            .next_complete_override
            .take()
            .unwrap_or(UpstreamResult::Ok);
        let mut injector = P0FrameEventInjector(&mut self.frame);

        match (entry.op, result) {
            (
                BlkUpstreamOp::Write {
                    location, data_len, ..
                },
                UpstreamResult::Ok,
            ) => {
                let off = (location.sector as usize) * 512;
                let data = entry.write_snapshot.expect("write snapshot exists");
                assert_eq!(data.len(), data_len as usize);
                self.upstream.disk[off..off + data.len()].copy_from_slice(&data);
                self.backend
                    .on_upstream_complete(&self.arena, &mut injector, entry.handle, result)
                    .expect("complete write ok");
            }
            (
                BlkUpstreamOp::Read {
                    location, data_len, ..
                },
                UpstreamResult::Ok,
            ) => {
                let off = (location.sector as usize) * 512;
                let trim = self.upstream.truncate_next_read_by;
                self.upstream.truncate_next_read_by = 0;
                let end = off + (data_len as usize).saturating_sub(trim);
                let data = &self.upstream.disk[off..end];
                self.backend
                    .on_upstream_complete_with_data(
                        &self.arena,
                        &mut injector,
                        entry.handle,
                        result,
                        Some(data),
                    )
                    .expect("complete read ok");
            }
            _ => {
                self.backend
                    .on_upstream_complete(&self.arena, &mut injector, entry.handle, result)
                    .expect("complete error/flush ok");
            }
        }
        true
    }
}

#[derive(Clone)]
struct LoopbackBlkTransport {
    state: Rc<RefCell<LoopbackBlkState>>,
}

impl virtio_guest::BlkTransport for LoopbackBlkTransport {
    fn notify(&mut self, dev_queue_mask: u32) {
        assert_eq!(dev_queue_mask, EV_VIRTIO_BLK);
        let mut st = self.state.borrow_mut();
        st.notifications += 1;
        st.poll_p0();
    }

    fn wait(&mut self) {
        let mut st = self.state.borrow_mut();
        st.waits += 1;
        // Also poll in case EVENT_IDX legitimately suppressed the doorbell.
        st.poll_p0();

        if st.upstream.assert_used_idx_deferred && !st.upstream.pending.is_empty() {
            // Verify deferred completion ordering: none of the still-pending
            // upstream ops may have advanced used.idx yet.
            let used_idx_now = st
                .arena
                .load_u16_acquire(VIRTIO_BLK_RING.offset + VRING_USED_IDX_OFFSET)
                .expect("read used.idx");
            let expected_used = st.backend.ring().used_idx();
            assert_eq!(
                used_idx_now, expected_used,
                "used.idx must not advance while upstream op is pending"
            );
            st.used_idx_before_drain_checks += 1;
        }

        // Complete one pending upstream op per wait() (out-of-order when configured).
        let _ = st.drain_one_upstream();
    }
}

/// Returns a guest driver for `guest_sectors`, and the other side, which grants it
/// [`BLK_VOLUME_SECTORS`].
fn new_loopback_blk(
    guest_sectors: u64,
) -> (
    VirtioBlk<MockArenaView, LoopbackBlkTransport>,
    Rc<RefCell<LoopbackBlkState>>,
    MockArenaView,
) {
    let (frame, arena) = new_shared_harness();
    let extent = VolumeExtent::new(BLK_DEVICE_ID, BLK_START_SECTOR, BLK_VOLUME_SECTORS).unwrap();
    let state = LoopbackBlkState::new(frame, arena.clone(), extent);
    let state = Rc::new(RefCell::new(state));
    let transport = LoopbackBlkTransport {
        state: Rc::clone(&state),
    };
    let blk = VirtioBlk::new(
        arena.clone(),
        transport,
        REQUIRED_BLK_FEATURES,
        guest_sectors,
    )
    .expect("init VirtioBlk");
    (blk, state, arena)
}

// --- Tests ---

#[test]
fn blk_read_write_batch_and_flush_deferred_ordering() {
    let (mut blk, state, _) = new_loopback_blk(BLK_VOLUME_SECTORS);

    assert_eq!(blk.num_blocks(), BLK_VOLUME_BLOCKS);
    assert_eq!(blk.negotiated_features(), REQUIRED_BLK_FEATURES);

    // 1. Single write + check upstream sector translation (guest block 0 -> upstream sector 128).
    let b0_data = pattern_bytes(0x11, BLOCK_SIZE);
    blk.write_blocks(BlockId(0), &b0_data)
        .expect("single write succeeds");
    blk.flush().expect("flush succeeds");
    {
        let st = state.borrow();
        assert_eq!(
            st.upstream.read_backing(BLK_START_SECTOR, BLOCK_SIZE),
            b0_data.as_slice()
        );
        assert!(st.used_idx_before_drain_checks >= 1);
        assert_eq!(st.backend.in_flight_count(), 0);
        assert_eq!(blk.in_flight_count(), 0);
    }

    // 2. Single read back matches byte-for-byte.
    let mut b0_read = vec![0u8; BLOCK_SIZE];
    blk.read_blocks(BlockId(0), &mut b0_read)
        .expect("single read succeeds");
    assert_eq!(b0_read, b0_data);

    // 3. Multi-request scatter-gather write_batch spanning >64 KiB (20 blocks = 80 KiB + 3 + 1)
    //    with out-of-order (reverse) upstream completions.
    state.borrow_mut().upstream.reverse_completion = true;
    let w_big = pattern_bytes(0x23, 20 * BLOCK_SIZE);
    let w_mid = pattern_bytes(0x55, 3 * BLOCK_SIZE);
    let w_one = pattern_bytes(0x9A, BLOCK_SIZE);
    let writes = [
        WriteRequest {
            start: BlockId(4),
            buf: &w_big,
        },
        WriteRequest {
            start: BlockId(30),
            buf: &w_mid,
        },
        WriteRequest {
            start: BlockId(63), // exact last block in extent
            buf: &w_one,
        },
    ];
    blk.write_batch(&writes).expect("write_batch succeeds");
    blk.flush().expect("flush succeeds");

    // Verify backing store holds every written byte at the translated sectors.
    {
        let st = state.borrow();
        assert_eq!(
            st.upstream
                .read_backing(BLK_START_SECTOR + 4 * 8, w_big.len()),
            w_big.as_slice()
        );
        assert_eq!(
            st.upstream
                .read_backing(BLK_START_SECTOR + 30 * 8, w_mid.len()),
            w_mid.as_slice()
        );
        assert_eq!(
            st.upstream
                .read_backing(BLK_START_SECTOR + 63 * 8, w_one.len()),
            w_one.as_slice()
        );
    }

    // 4. Multi-request scatter-gather read_batch (also completed out-of-order).
    let mut r_big = vec![0u8; 20 * BLOCK_SIZE];
    let mut r_mid = vec![0u8; 3 * BLOCK_SIZE];
    let mut r_one = vec![0u8; BLOCK_SIZE];
    {
        let mut reads = [
            ReadRequest {
                start: BlockId(4),
                buf: &mut r_big,
            },
            ReadRequest {
                start: BlockId(30),
                buf: &mut r_mid,
            },
            ReadRequest {
                start: BlockId(63),
                buf: &mut r_one,
            },
        ];
        blk.read_batch(&mut reads).expect("read_batch succeeds");
    }
    assert_eq!(r_big, w_big);
    assert_eq!(r_mid, w_mid);
    assert_eq!(r_one, w_one);

    // 5. FLUSH deferred completion ordering: used.idx stays held until upstream completes flush.
    let checks_before = state.borrow().used_idx_before_drain_checks;
    let flushes_before = state.borrow().upstream.flush_count;
    blk.flush().expect("flush succeeds");
    {
        let st = state.borrow();
        assert_eq!(st.upstream.flush_count, flushes_before + 1);
        assert!(
            st.used_idx_before_drain_checks > checks_before,
            "flush must wait for deferred upstream completion"
        );
        assert_eq!(st.backend.in_flight_count(), 0);
        assert_eq!(st.backend.ring().num_in_flight(), 0);
        assert_eq!(blk.in_flight_count(), 0);
        assert_eq!(blk.ring().num_in_flight(), 0);
        assert!(st.sync_rejections.is_empty());
        assert!(st
            .frame
            .injected_events
            .iter()
            .all(|&(pid, mask)| pid == AGENT_ID && mask == EV_VIRTIO_BLK));
    }
}

#[test]
fn blk_ioerr_unsupp_out_of_extent_and_boundary_checks() {
    // P0 only grants 64 blocks, while we intentionally configure the guest with 128 blocks
    // to exercise P0-side out-of-extent rejection directly.
    let guest_sectors = BLK_VOLUME_SECTORS * 2;
    let (mut blk, state, arena) = new_loopback_blk(guest_sectors);

    // Seed exact last valid block (63).
    let last_valid = pattern_bytes(0x7E, BLOCK_SIZE);
    blk.write_blocks(BlockId(BLK_VOLUME_BLOCKS - 1), &last_valid)
        .expect("last in-extent block succeeds");
    blk.flush().expect("flush succeeds");

    // 1. Out-of-extent at P0 (block 64, strictly past extent).
    let submitted_before = state.borrow().upstream.submitted_ops.len();
    let err = blk
        .read_blocks(BlockId(BLK_VOLUME_BLOCKS), &mut [0u8; BLOCK_SIZE])
        .unwrap_err();
    assert_eq!(err, BlockIoError::IoError);
    assert_eq!(
        state.borrow().upstream.submitted_ops.len(),
        submitted_before
    );
    assert!(matches!(
        state.borrow().sync_rejections.last(),
        Some(&(_, VIRTIO_BLK_S_IOERR, SyncRejectReason::Volume(_)))
    ));

    // 2. Straddling range (blocks 63..65).
    let err = blk
        .read_blocks(BlockId(BLK_VOLUME_BLOCKS - 1), &mut [0u8; 2 * BLOCK_SIZE])
        .unwrap_err();
    assert_eq!(err, BlockIoError::IoError);
    assert_eq!(
        state.borrow().upstream.submitted_ops.len(),
        submitted_before
    );

    // 3. Guest-side volume boundary and alignment checks emit zero ring traffic.
    let avail_before = arena
        .load_u16_acquire(VIRTIO_BLK_RING.offset + VRING_AVAIL_IDX_OFFSET)
        .unwrap();
    assert_eq!(
        blk.read_blocks(BlockId(guest_sectors / 8), &mut [0u8; BLOCK_SIZE]),
        Err(BlockIoError::OutOfBounds)
    );
    assert_eq!(
        blk.write_blocks(BlockId(guest_sectors / 8 - 1), &[0u8; 2 * BLOCK_SIZE]),
        Err(BlockIoError::OutOfBounds)
    );
    assert_eq!(
        blk.write_blocks(BlockId(0), &[0u8; 512]),
        Err(BlockIoError::UnalignedLength)
    );
    let avail_after = arena
        .load_u16_acquire(VIRTIO_BLK_RING.offset + VRING_AVAIL_IDX_OFFSET)
        .unwrap();
    assert_eq!(avail_after, avail_before);

    // 4. Upstream async IOERR on read and flush.
    state.borrow_mut().upstream.next_complete_override = Some(UpstreamResult::IoError);
    assert_eq!(
        blk.read_blocks(BlockId(1), &mut [0u8; BLOCK_SIZE]),
        Err(BlockIoError::IoError)
    );
    state.borrow_mut().upstream.next_complete_override = Some(UpstreamResult::IoError);
    assert_eq!(blk.flush(), Err(BlockIoError::IoError));

    // 5. Upstream UNSUPP -> BlockIoError::NotSupported.
    state.borrow_mut().upstream.next_complete_override = Some(UpstreamResult::Unsupported);
    assert_eq!(blk.flush(), Err(BlockIoError::NotSupported));

    // 6. Upstream synchronous submit rejection -> BlockIoError::IoError.
    state.borrow_mut().upstream.next_submit_err = Some(UpstreamResult::IoError);
    assert_eq!(
        blk.read_blocks(BlockId(2), &mut [0u8; BLOCK_SIZE]),
        Err(BlockIoError::IoError)
    );

    // 7. Upstream truncated read payload -> P0 completes with IOERR.
    state.borrow_mut().upstream.truncate_next_read_by = 512;
    assert_eq!(
        blk.read_blocks(BlockId(BLK_VOLUME_BLOCKS - 1), &mut [0u8; BLOCK_SIZE]),
        Err(BlockIoError::IoError)
    );

    // 8. Partial error inside read_batch drains cleanly with zero slot leak.
    let mut r0 = vec![0u8; BLOCK_SIZE];
    let mut r1 = vec![0u8; BLOCK_SIZE];
    let mut r2 = vec![0u8; BLOCK_SIZE];
    {
        let mut reqs = [
            ReadRequest {
                start: BlockId(BLK_VOLUME_BLOCKS - 1),
                buf: &mut r0,
            },
            ReadRequest {
                start: BlockId(BLK_VOLUME_BLOCKS), // P0 rejects with IOERR
                buf: &mut r1,
            },
            ReadRequest {
                start: BlockId(BLK_VOLUME_BLOCKS - 1),
                buf: &mut r2,
            },
        ];
        assert_eq!(blk.read_batch(&mut reqs), Err(BlockIoError::IoError));
    }

    // 9. Recovery: zero leaked slots on both guest and P0; valid readback still matches.
    let mut verify = vec![0u8; BLOCK_SIZE];
    blk.read_blocks(BlockId(BLK_VOLUME_BLOCKS - 1), &mut verify)
        .expect("recovery read succeeds");
    assert_eq!(verify, last_valid);
    assert_eq!(blk.in_flight_count(), 0);
    assert_eq!(blk.ring().num_in_flight(), 0);
    assert_eq!(state.borrow().backend.in_flight_count(), 0);
    assert_eq!(state.borrow().backend.ring().num_in_flight(), 0);
}

/// The call that writes doesn't wait, so the next flush has to report the error, and nothing may
/// become durable after it.
#[test]
fn blk_failed_writes_fail_the_next_flush() {
    type Fault = fn(&mut LoopbackBlkState);
    let last = BLK_VOLUME_BLOCKS - 1;
    let io_error = BlockIoError::IoError;
    let cases: [(&str, u64, Fault, BlockIoError); 4] = [
        ("partly outside of the extent", last, |_| {}, io_error),
        (
            "upstream error",
            1,
            |st| st.upstream.next_complete_override = Some(UpstreamResult::IoError),
            io_error,
        ),
        (
            "not supported upstream",
            1,
            |st| st.upstream.next_complete_override = Some(UpstreamResult::Unsupported),
            BlockIoError::NotSupported,
        ),
        (
            "not accepted upstream",
            2,
            |st| st.upstream.next_submit_err = Some(UpstreamResult::IoError),
            io_error,
        ),
    ];
    for (name, block, set_fault, error) in cases {
        let (mut blk, state, _) = new_loopback_blk(BLK_VOLUME_SECTORS * 2);
        set_fault(&mut state.borrow_mut());
        let data = [0xAA; 2 * BLOCK_SIZE];
        assert_eq!(blk.write_blocks(BlockId(block), &data), Ok(()), "{name}");

        assert_eq!(blk.flush(), Err(error), "{name}");
        assert_eq!(blk.write_blocks(BlockId(0), &data), Err(error), "{name}");
        assert_eq!(blk.flush(), Err(error), "{name}");
        let st = state.borrow();
        assert_eq!(st.upstream.flush_count, 0, "{name}");
        let written = st.upstream.read_backing(BLK_START_SECTOR, BLOCK_SIZE);
        assert!(written.iter().all(|&byte| byte == 0), "{name}");
        assert_eq!(blk.in_flight_count(), 0, "{name}");
        assert_eq!(st.backend.in_flight_count(), 0, "{name}");
    }
}

#[test]
fn net_tx_rx_64k_tokens_offload_checks_drops_and_token_generation() {
    const EXT_MSS: u16 = 1460;
    let (mut frame, arena) = new_shared_harness();
    let mut guest =
        VirtioNetDevice::init_default(REQUIRED_NET_FEATURES, &arena).expect("init VirtioNetDevice");
    let mut backend = VirtioNetBackend::from_regions(
        AGENT_ID,
        VIRTIO_NET_TX_RING,
        VIRTIO_NET_TX_DATA,
        VIRTIO_NET_RX_RING,
        VIRTIO_NET_RX_DATA,
        EXT_MSS,
    )
    .expect("init VirtioNetBackend");

    let fill = guest.fill_rx(&arena).expect("fill_rx");
    assert_eq!(fill.posted, NET_RX_SLOTS);
    assert_eq!(guest.rx_pool().in_flight_count(), NET_RX_SLOTS);

    // --- Valid TX frames ---
    let plain_tcp = build_ipv4_packet(
        SRC_IP,
        DST_IP,
        IP_PROTO_TCP,
        0,
        &build_tcp_segment(SRC_IP, DST_IP, 0x18, &[], b"hello-tcp", false),
    );
    let tx_plain_hdr = GuestNetHdr::plain();
    guest
        .submit_tx(&arena, &tx_plain_hdr, &plain_tcp)
        .expect("submit plain tcp");

    let csum_tcp = build_ipv4_packet(
        SRC_IP,
        DST_IP,
        IP_PROTO_TCP,
        0,
        &build_tcp_segment(SRC_IP, DST_IP, 0x18, &[], b"csum-offload", true),
    );
    let tx_csum_hdr = GuestNetHdr {
        flags: VIRTIO_NET_HDR_F_NEEDS_CSUM,
        gso_type: VIRTIO_NET_HDR_GSO_NONE,
        hdr_len: 40,
        gso_size: 0,
        csum_start: 20,
        csum_offset: 16,
        num_buffers: 0,
    };
    guest
        .submit_tx(&arena, &tx_csum_hdr, &csum_tcp)
        .expect("submit csum tcp");

    let (udp_hdr, udp_pkt) = build_udp_packet(SRC_IP, DST_IP, b"udp-offload");
    guest
        .submit_tx(&arena, &udp_hdr, &udp_pkt)
        .expect("submit udp needs_csum");

    // 16 KiB GSO_TCPV4 super-segment passing all 4 IO10 checks.
    let tso_payload = pattern_bytes(0x42, 16_384);
    let tso_pkt = build_ipv4_packet(
        SRC_IP,
        DST_IP,
        IP_PROTO_TCP,
        0,
        &build_tcp_segment(SRC_IP, DST_IP, 0x18, &[], &tso_payload, true),
    );
    let tso_hdr = GuestNetHdr::tcpv4_gso(40, EXT_MSS, 20, 16);
    guest
        .submit_tx(&arena, &tso_hdr, &tso_pkt)
        .expect("submit 16 KiB GSO_TCPV4");

    // Max-size 64 KiB token frame (12B hdr + 65,524B payload == 65,536B).
    let max_l4_len = NET_MAX_PAYLOAD_LEN - 40;
    let max_l4 = pattern_bytes(0xAB, max_l4_len);
    let max_pkt = build_ipv4_packet(
        SRC_IP,
        DST_IP,
        IP_PROTO_TCP,
        0,
        &build_tcp_segment(SRC_IP, DST_IP, 0x18, &[], &max_l4, true),
    );
    assert_eq!(VIRTIO_NET_HDR_LEN + max_pkt.len(), NET_TOKEN_BUF_SIZE);
    guest
        .submit_tx(&arena, &tso_hdr, &max_pkt)
        .expect("submit max 64 KiB GSO_TCPV4");

    let mut forwarded = Vec::new();
    for _ in 0..5 {
        let res = backend
            .poll_tx_with_frame(&arena, &mut frame, |hdr, pkt| {
                forwarded.push((hdr, pkt.to_vec()));
            })
            .expect("poll_tx ok");
        assert!(matches!(res, TxPollResult::Forwarded(_)));
    }
    assert_eq!(forwarded.len(), 5);
    assert_eq!(forwarded[0].1, plain_tcp);
    assert_eq!(forwarded[1].1, csum_tcp);
    assert_eq!(forwarded[2].1, udp_pkt);
    assert_eq!(forwarded[3].1, tso_pkt);
    assert_eq!(forwarded[4].1, max_pkt);
    assert_eq!(guest.reclaim_tx(&arena).unwrap(), 5);
    assert_eq!(guest.tx_pool().free_count(), NET_TX_SLOTS);

    // --- Invalid TX frames dropped by guest or P0 IO10 checks (zero leaks) ---
    // Guest rejects header-level invalid offloads upfront.
    assert!(matches!(
        guest.submit_tx(
            &arena,
            &GuestNetHdr {
                flags: VIRTIO_NET_HDR_F_DATA_VALID,
                ..GuestNetHdr::plain()
            },
            &plain_tcp,
        ),
        Err(NetError::InvalidHeaderFlags(_))
    ));
    assert!(matches!(
        guest.submit_tx(
            &arena,
            &GuestNetHdr {
                flags: VIRTIO_NET_HDR_F_NEEDS_CSUM,
                gso_type: VIRTIO_NET_HDR_GSO_UDP,
                hdr_len: 40,
                gso_size: 1400,
                csum_start: 20,
                csum_offset: 6,
                num_buffers: 0,
            },
            &plain_tcp,
        ),
        Err(NetError::UnsupportedGsoType(_))
    ));
    assert!(matches!(
        guest.submit_tx(
            &arena,
            &GuestNetHdr {
                flags: 0,
                gso_type: VIRTIO_NET_HDR_GSO_TCPV4,
                hdr_len: 40,
                gso_size: EXT_MSS,
                csum_start: 20,
                csum_offset: 16,
                num_buffers: 0,
            },
            &tso_pkt,
        ),
        Err(NetError::InvalidHeaderFlags(_))
    ));

    // P0 catches all 4 IO10 checks on guest-submitted frames whose headers passed syntax checks.
    // (a) gso_size > ext_mss
    guest
        .submit_tx(
            &arena,
            &GuestNetHdr::tcpv4_gso(40, EXT_MSS + 1, 20, 16),
            &tso_pkt,
        )
        .unwrap();
    // (b) mismatched hdr_len
    guest
        .submit_tx(
            &arena,
            &GuestNetHdr::tcpv4_gso(44, EXT_MSS, 20, 16),
            &tso_pkt,
        )
        .unwrap();
    // (c) fragmented IPv4 with GSO_TCPV4 (MF bit = 0x2000)
    let frag_pkt = build_ipv4_packet(
        SRC_IP,
        DST_IP,
        IP_PROTO_TCP,
        0x2000,
        &build_tcp_segment(SRC_IP, DST_IP, 0x18, &[], &tso_payload, true),
    );
    guest.submit_tx(&arena, &tso_hdr, &frag_pkt).unwrap();
    // (d) wrong csum_offset
    guest
        .submit_tx(
            &arena,
            &GuestNetHdr::tcpv4_gso(40, EXT_MSS, 20, 14),
            &tso_pkt,
        )
        .unwrap();
    // (e) IPv4 total_len mismatch
    let mut bad_len_pkt = tso_pkt.clone();
    let short_total = (bad_len_pkt.len() as u16) - 4;
    bad_len_pkt[2..4].copy_from_slice(&short_total.to_be_bytes());
    guest.submit_tx(&arena, &tso_hdr, &bad_len_pkt).unwrap();
    // (f) GSO_TCPV4 carrying UDP instead of TCP
    let udp_gso_pkt = build_ipv4_packet(SRC_IP, DST_IP, IP_PROTO_UDP, 0, &[0u8; 64]);
    guest.submit_tx(&arena, &tso_hdr, &udp_gso_pkt).unwrap();

    let expected_reasons = [
        NetDropReason::InvalidGsoSize,
        NetDropReason::BadHeaderLength,
        NetDropReason::FragmentedIpv4,
        NetDropReason::InvalidChecksumOffset,
        NetDropReason::Ipv4LengthMismatch,
        NetDropReason::NotTcp,
    ];
    for expected in expected_reasons {
        let mut called = false;
        let res = backend
            .poll_tx_with_frame(&arena, &mut frame, |_, _| called = true)
            .expect("drop completes cleanly");
        assert!(!called);
        assert_eq!(res, TxPollResult::Dropped(expected));
    }
    assert_eq!(guest.reclaim_tx(&arena).unwrap(), expected_reasons.len());
    assert_eq!(guest.tx_pool().free_count(), NET_TX_SLOTS);
    assert_eq!(backend.tx_ring().num_in_flight(), 0);

    // --- Valid RX frames & linear RxToken generation checks ---
    let rx_avail_consumed_before = backend.rx_ring().last_avail_idx();
    let rx_used_before = guest.rx_ring().read_used_idx(&arena).unwrap();
    // Invalid upstream RX frames drop BEFORE popping a guest RX descriptor.
    assert_eq!(
        backend
            .deliver_rx_with_frame(
                &arena,
                &mut frame,
                p0_hdr(GuestNetHdr::tcpv4_gso(40, EXT_MSS + 1, 20, 16)),
                &tso_pkt,
            )
            .unwrap(),
        RxDeliverResult::Dropped(NetDropReason::InvalidGsoSize)
    );
    assert_eq!(
        backend
            .deliver_rx_with_frame(
                &arena,
                &mut frame,
                P0NetHdr {
                    flags: VIRTIO_NET_HDR_F_NEEDS_CSUM | VIRTIO_NET_HDR_F_DATA_VALID,
                    gso_type: VIRTIO_NET_HDR_GSO_NONE,
                    ..P0NetHdr::default()
                },
                &plain_tcp,
            )
            .unwrap(),
        RxDeliverResult::Dropped(NetDropReason::InvalidFlags)
    );
    assert_eq!(backend.rx_ring().last_avail_idx(), rx_avail_consumed_before);
    assert_eq!(
        guest.rx_ring().read_used_idx(&arena).unwrap(),
        rx_used_before
    );

    // Deliver valid RX frames: DATA_VALID plain, 16 KiB GSO_TCPV4 (num_buffers = 1), max 64 KiB.
    let rx_valid_hdr = P0NetHdr {
        flags: VIRTIO_NET_HDR_F_DATA_VALID,
        gso_type: VIRTIO_NET_HDR_GSO_NONE,
        num_buffers: 1,
        ..P0NetHdr::default()
    };
    assert!(matches!(
        backend
            .deliver_rx_with_frame(&arena, &mut frame, rx_valid_hdr, &plain_tcp)
            .unwrap(),
        RxDeliverResult::Delivered(_)
    ));
    let mut rx_tso_hdr = p0_hdr(tso_hdr);
    rx_tso_hdr.num_buffers = 1;
    assert!(matches!(
        backend
            .deliver_rx_with_frame(&arena, &mut frame, rx_tso_hdr, &tso_pkt)
            .unwrap(),
        RxDeliverResult::Delivered(_)
    ));
    assert!(matches!(
        backend
            .deliver_rx_with_frame(&arena, &mut frame, rx_tso_hdr, &max_pkt)
            .unwrap(),
        RxDeliverResult::Delivered(_)
    ));

    // Poll first token, verify payload + OOB guard, then repost and track slot generation.
    let tok1 = guest
        .poll_rx_token(&arena)
        .expect("poll_rx_token")
        .expect("token 1 present");
    assert_eq!(tok1.header().flags, VIRTIO_NET_HDR_F_DATA_VALID);
    assert_eq!(tok1.header().num_buffers, 1);
    assert_eq!(tok1.payload_len(), plain_tcp.len());
    let mut rx_buf = vec![0u8; tok1.payload_len()];
    guest
        .read_rx_payload(&arena, &tok1, 0, &mut rx_buf)
        .unwrap();
    assert_eq!(rx_buf, plain_tcp);
    assert!(guest
        .read_rx_payload(&arena, &tok1, tok1.payload_len(), &mut [0u8; 1])
        .is_err());

    let tok1_slot = tok1.slot();
    let tok1_gen = tok1.generation();
    guest.repost_rx_token(&arena, tok1).expect("repost tok1");

    // Poll GSO_TCPV4 and release (returns slot to Free).
    let tok2 = guest.poll_rx_token(&arena).unwrap().unwrap();
    assert_eq!(tok2.header().gso_type, VIRTIO_NET_HDR_GSO_TCPV4);
    let mut rx_tso_buf = vec![0u8; tok2.payload_len()];
    guest
        .read_rx_payload(&arena, &tok2, 0, &mut rx_tso_buf)
        .unwrap();
    assert_eq!(rx_tso_buf, tso_pkt);
    guest.release_rx_token(tok2).unwrap();
    assert_eq!(guest.rx_pool().free_count(), 1);

    // Copy-out poll_rx for max-size 64 KiB token frame.
    let mut max_rx_dst = vec![0u8; NET_MAX_PAYLOAD_LEN];
    let rx_max = guest.poll_rx(&arena, &mut max_rx_dst).unwrap().unwrap();
    assert_eq!(rx_max.payload_len, max_pkt.len());
    assert_eq!(&max_rx_dst[..rx_max.payload_len], max_pkt.as_slice());
    assert_eq!(guest.rx_pool().free_count(), 2);

    // Re-fill and drain enough packets to wrap back to tok1_slot; verify generation changed.
    guest.fill_rx(&arena).unwrap();
    let mut saw_tok1_slot_again = false;
    for _ in 0..NET_RX_SLOTS {
        assert!(matches!(
            backend
                .deliver_rx_with_frame(&arena, &mut frame, rx_valid_hdr, &plain_tcp)
                .unwrap(),
            RxDeliverResult::Delivered(_)
        ));
        let tok = guest.poll_rx_token(&arena).unwrap().unwrap();
        if tok.slot() == tok1_slot {
            assert_ne!(tok.generation(), tok1_gen, "slot generation must advance");
            saw_tok1_slot_again = true;
        }
        guest.repost_rx_token(&arena, tok).unwrap();
        if saw_tok1_slot_again {
            break;
        }
    }
    assert!(saw_tok1_slot_again, "expected to recycle tok1's RX slot");

    // Oversized L3 payload (65,525B -> 65,537B total > 65,536B guest RX token):
    // P0 drops with BufferTooSmall (used.len = 0), guest rejects InvalidUsedLength without leaking.
    let over_l4 = vec![0x5Au8; NET_MAX_PAYLOAD_LEN + 1 - 40];
    let over_pkt = build_ipv4_packet(
        SRC_IP,
        DST_IP,
        IP_PROTO_TCP,
        0,
        &build_tcp_segment(SRC_IP, DST_IP, 0x18, &[], &over_l4, true),
    );
    assert_eq!(over_pkt.len(), NET_MAX_PAYLOAD_LEN + 1);
    assert_eq!(
        backend
            .deliver_rx_with_frame(&arena, &mut frame, rx_tso_hdr, &over_pkt)
            .unwrap(),
        RxDeliverResult::Dropped(NetDropReason::BufferTooSmall)
    );
    let free_before_bad_len = guest.rx_pool().free_count();
    assert!(matches!(
        guest.poll_rx_token(&arena),
        Err(NetError::InvalidUsedLength { observed: 0, .. })
    ));
    assert_eq!(guest.rx_pool().free_count(), free_before_bad_len + 1);

    // num_buffers = 2 delivered by upstream is rejected cleanly by guest validate_rx without leak.
    let bad_nb_hdr = P0NetHdr {
        flags: 0,
        gso_type: VIRTIO_NET_HDR_GSO_NONE,
        num_buffers: 2,
        ..P0NetHdr::default()
    };
    assert!(matches!(
        backend
            .deliver_rx_with_frame(&arena, &mut frame, bad_nb_hdr, &plain_tcp)
            .unwrap(),
        RxDeliverResult::Delivered(_)
    ));
    let free_before_nb = guest.rx_pool().free_count();
    assert!(matches!(
        guest.poll_rx_token(&arena),
        Err(NetError::InvalidNumBuffers(2))
    ));
    assert_eq!(guest.rx_pool().free_count(), free_before_nb + 1);
    assert_eq!(
        guest.rx_pool().in_flight_count() + guest.rx_pool().free_count(),
        NET_RX_SLOTS
    );
    assert_eq!(backend.rx_ring().num_in_flight(), 0);
}

#[test]
fn net_bidirectional_tcp_mss_clamping() {
    const EXT_MSS: u16 = 1400;
    let (mut frame, arena) = new_shared_harness();
    let mut guest = VirtioNetDevice::init_default(REQUIRED_NET_FEATURES, &arena).unwrap();
    let mut backend = VirtioNetBackend::from_regions(
        AGENT_ID,
        VIRTIO_NET_TX_RING,
        VIRTIO_NET_TX_DATA,
        VIRTIO_NET_RX_RING,
        VIRTIO_NET_RX_DATA,
        EXT_MSS,
    )
    .unwrap();
    guest.fill_rx(&arena).unwrap();

    // Even-aligned MSS option (kind=2, len=4, mss).
    let mss_opt = |mss: u16| -> Vec<u8> {
        let b = mss.to_be_bytes();
        vec![2, 4, b[0], b[1]]
    };
    // Odd-aligned MSS option shifted by a leading NOP.
    let nop_mss_opt = |mss: u16| -> Vec<u8> {
        let b = mss.to_be_bytes();
        vec![1, 2, 4, b[0], b[1], 1, 1, 0]
    };

    // 1. TX SYN (even MSS 1460 -> 1400, full checksum updated).
    let tx_syn = build_ipv4_packet(
        SRC_IP,
        DST_IP,
        IP_PROTO_TCP,
        0,
        &build_tcp_segment(SRC_IP, DST_IP, 0x02, &mss_opt(1460), &[], false),
    );
    guest
        .submit_tx(&arena, &GuestNetHdr::plain(), &tx_syn)
        .unwrap();

    // 2. TX SYN-ACK (odd NOP-aligned MSS 9000 -> 1400, full checksum updated).
    let tx_syn_ack = build_ipv4_packet(
        SRC_IP,
        DST_IP,
        IP_PROTO_TCP,
        0,
        &build_tcp_segment(SRC_IP, DST_IP, 0x12, &nop_mss_opt(9000), &[], false),
    );
    guest
        .submit_tx(&arena, &GuestNetHdr::plain(), &tx_syn_ack)
        .unwrap();

    // 3. TX SYN with NEEDS_CSUM (MSS 1460 -> 1400, partial checksum untouched).
    let tx_syn_partial = build_ipv4_packet(
        SRC_IP,
        DST_IP,
        IP_PROTO_TCP,
        0,
        &build_tcp_segment(SRC_IP, DST_IP, 0x02, &mss_opt(1460), &[], true),
    );
    let partial_csum_before = [tx_syn_partial[36], tx_syn_partial[37]];
    let partial_hdr = GuestNetHdr {
        flags: VIRTIO_NET_HDR_F_NEEDS_CSUM,
        gso_type: VIRTIO_NET_HDR_GSO_NONE,
        hdr_len: 44,
        gso_size: 0,
        csum_start: 20,
        csum_offset: 16,
        num_buffers: 0,
    };
    guest
        .submit_tx(&arena, &partial_hdr, &tx_syn_partial)
        .unwrap();

    // 4. TX SYN with MSS already <= ext_mss (1200) -> untouched.
    let tx_syn_small = build_ipv4_packet(
        SRC_IP,
        DST_IP,
        IP_PROTO_TCP,
        0,
        &build_tcp_segment(SRC_IP, DST_IP, 0x02, &mss_opt(1200), &[], false),
    );
    guest
        .submit_tx(&arena, &GuestNetHdr::plain(), &tx_syn_small)
        .unwrap();

    let mut out_tx = Vec::new();
    for _ in 0..4 {
        let res = backend
            .poll_tx_with_frame(&arena, &mut frame, |_, pkt| out_tx.push(pkt.to_vec()))
            .unwrap();
        assert!(matches!(res, TxPollResult::Forwarded(_)));
    }
    assert_eq!(guest.reclaim_tx(&arena).unwrap(), 4);
    assert_eq!(backend.stats().tx_mss_clamped, 3);

    assert_eq!(read_tcp_mss_option(&out_tx[0], 20), EXT_MSS);
    assert_eq!(
        u16::from_be_bytes([out_tx[0][36], out_tx[0][37]]),
        compute_tcp_full_checksum(SRC_IP, DST_IP, &out_tx[0][20..])
    );
    assert_eq!(read_tcp_mss_option(&out_tx[1], 21), EXT_MSS);
    assert_eq!(
        u16::from_be_bytes([out_tx[1][36], out_tx[1][37]]),
        compute_tcp_full_checksum(SRC_IP, DST_IP, &out_tx[1][20..])
    );
    assert_eq!(read_tcp_mss_option(&out_tx[2], 20), EXT_MSS);
    assert_eq!([out_tx[2][36], out_tx[2][37]], partial_csum_before);
    assert_eq!(read_tcp_mss_option(&out_tx[3], 20), 1200);
    assert_eq!(out_tx[3], tx_syn_small);

    // 5. RX SYN (even MSS 8960 -> 1400, full checksum updated).
    let rx_syn = build_ipv4_packet(
        DST_IP,
        SRC_IP,
        IP_PROTO_TCP,
        0,
        &build_tcp_segment(DST_IP, SRC_IP, 0x02, &mss_opt(8960), &[], false),
    );
    // 6. RX SYN-ACK (odd NOP-aligned MSS 1500 -> 1400, full checksum updated).
    let rx_syn_ack = build_ipv4_packet(
        DST_IP,
        SRC_IP,
        IP_PROTO_TCP,
        0,
        &build_tcp_segment(DST_IP, SRC_IP, 0x12, &nop_mss_opt(1500), &[], false),
    );
    // 7. RX SYN with DATA_VALID (MSS 1460 -> 1400, full checksum updated).
    let rx_syn_dv = build_ipv4_packet(
        DST_IP,
        SRC_IP,
        IP_PROTO_TCP,
        0,
        &build_tcp_segment(DST_IP, SRC_IP, 0x02, &mss_opt(1460), &[], false),
    );
    // 8. RX SYN with MSS <= ext_mss (1200) -> untouched.
    let rx_syn_small = build_ipv4_packet(
        DST_IP,
        SRC_IP,
        IP_PROTO_TCP,
        0,
        &build_tcp_segment(DST_IP, SRC_IP, 0x02, &mss_opt(1200), &[], false),
    );

    let dv_hdr = P0NetHdr {
        flags: VIRTIO_NET_HDR_F_DATA_VALID,
        gso_type: VIRTIO_NET_HDR_GSO_NONE,
        ..P0NetHdr::default()
    };
    for (hdr, pkt) in [
        (P0NetHdr::default(), &rx_syn),
        (P0NetHdr::default(), &rx_syn_ack),
        (dv_hdr, &rx_syn_dv),
        (P0NetHdr::default(), &rx_syn_small),
    ] {
        assert!(matches!(
            backend
                .deliver_rx_with_frame(&arena, &mut frame, hdr, pkt)
                .unwrap(),
            RxDeliverResult::Delivered(_)
        ));
    }
    assert_eq!(backend.stats().rx_mss_clamped, 3);

    let mut dst = vec![0u8; 256];
    let f0 = guest.poll_rx(&arena, &mut dst).unwrap().unwrap();
    let p0 = dst[..f0.payload_len].to_vec();
    let f1 = guest.poll_rx(&arena, &mut dst).unwrap().unwrap();
    let p1 = dst[..f1.payload_len].to_vec();
    let f2 = guest.poll_rx(&arena, &mut dst).unwrap().unwrap();
    let p2 = dst[..f2.payload_len].to_vec();
    let f3 = guest.poll_rx(&arena, &mut dst).unwrap().unwrap();
    let p3 = dst[..f3.payload_len].to_vec();

    assert_eq!(read_tcp_mss_option(&p0, 20), EXT_MSS);
    assert_eq!(
        u16::from_be_bytes([p0[36], p0[37]]),
        compute_tcp_full_checksum(DST_IP, SRC_IP, &p0[20..])
    );
    assert_eq!(read_tcp_mss_option(&p1, 21), EXT_MSS);
    assert_eq!(
        u16::from_be_bytes([p1[36], p1[37]]),
        compute_tcp_full_checksum(DST_IP, SRC_IP, &p1[20..])
    );
    assert_eq!(read_tcp_mss_option(&p2, 20), EXT_MSS);
    assert_eq!(f2.header.flags, VIRTIO_NET_HDR_F_DATA_VALID);
    assert_eq!(
        u16::from_be_bytes([p2[36], p2[37]]),
        compute_tcp_full_checksum(DST_IP, SRC_IP, &p2[20..])
    );
    assert_eq!(read_tcp_mss_option(&p3, 20), 1200);
    assert_eq!(p3, rx_syn_small);
}

#[test]
fn event_idx_wakeup_sleep_and_full_65536_wraparound() {
    let (mut frame, arena) = new_shared_harness();
    let mut guest_ring = SplitRing::init_from_region(VIRTIO_BLK_RING, &arena).unwrap();
    let mut dev_ring =
        DeviceSplitRing::from_regions(AGENT_ID, EV_VIRTIO_BLK, VIRTIO_BLK_RING, VIRTIO_BLK_DATA)
            .unwrap();

    // Verify guest & P0 agree on EVENT_IDX wakeup/sleep across >256 descriptors (600)
    // and then exercise full 65,536-entry wrap-around saturation on BOTH sides.
    let buf_off = VIRTIO_BLK_DATA.offset;
    for i in 0..600u32 {
        let id = guest_ring.alloc_desc().unwrap();
        guest_ring
            .write_desc(
                &arena,
                id,
                Desc {
                    addr: buf_off as u64,
                    len: 512,
                    flags: 0,
                    next: 0,
                },
            )
            .unwrap();
        guest_ring.push_avail(&arena, id).unwrap();

        // Device arms avail_event at current last_avail_idx (i) -> first push notifies.
        dev_ring.arm_avail_event(&arena).unwrap();
        let should_kick = guest_ring.publish_avail_and_should_notify(&arena).unwrap();
        assert!(should_kick, "expected wakeup at iteration {i}");

        // Quiet guest arms used_event and checks before halting -> WorkPending once device completes.
        assert_eq!(
            guest_ring.recheck_used_event_before_halt(&arena).unwrap(),
            HaltCheck::SafeToHalt
        );

        let chain = dev_ring
            .pop_avail(&arena)
            .unwrap()
            .expect("chain available");
        assert_eq!(chain.head(), id);
        let mut injector = P0FrameEventInjector(&mut frame);
        let notified = dev_ring
            .complete_used_and_notify(&arena, chain.head(), 512, &mut injector)
            .unwrap();
        assert!(notified, "expected completion event at iteration {i}");

        assert!(guest_ring
            .recheck_used_event_before_halt(&arena)
            .unwrap()
            .is_work_pending());

        let used = guest_ring.pop_used(&arena).unwrap().expect("used elem");
        assert_eq!(used.id, id);
        assert_eq!(used.len, 512);
        guest_ring.free_desc(id).unwrap();

        // No unchecked pushes remain -> suppressed with zero doorbell.
        assert!(!guest_ring.publish_avail_and_should_notify(&arena).unwrap());
    }

    // Verify full 65,536-entry wrap-around saturation forces a notification even when
    // new_idx == old_idx (mod 65,536) on both guest (VG02) and P0 (IO02).
    // Recycle 1 descriptor 65,536 times without calling publish_avail_and_should_notify
    // or flush_used_notifications.
    for _ in 0..65_536u32 {
        let id = guest_ring.alloc_desc().unwrap();
        guest_ring
            .write_desc(
                &arena,
                id,
                Desc {
                    addr: buf_off as u64,
                    len: 512,
                    flags: 0,
                    next: 0,
                },
            )
            .unwrap();
        guest_ring.push_avail(&arena, id).unwrap();
        let chain = dev_ring.pop_avail(&arena).unwrap().unwrap();
        dev_ring
            .complete_used_deferred(&arena, chain.head(), 512)
            .unwrap();
        let used = guest_ring.pop_used(&arena).unwrap().unwrap();
        guest_ring.free_desc(used.id).unwrap();
    }

    assert_eq!(guest_ring.avail_idx(), guest_ring.last_avail_notified());
    assert_eq!(dev_ring.used_idx(), dev_ring.last_used_notified());
    // Saturation MUST force notify == true on both sides even though indices wrapped cleanly to equal.
    assert!(
        guest_ring.publish_avail_and_should_notify(&arena).unwrap(),
        "guest must force kick after 65,536-entry wrap"
    );
    let mut injector = P0FrameEventInjector(&mut frame);
    assert!(
        dev_ring
            .flush_used_notifications(&arena, &mut injector)
            .unwrap(),
        "device must force event after 65,536-entry wrap"
    );
    // Subsequent idle checks return false.
    assert!(!guest_ring.publish_avail_and_should_notify(&arena).unwrap());
    assert!(!dev_ring
        .flush_used_notifications(&arena, &mut injector)
        .unwrap());
}

#[test]
fn blk_loopback_wraps_past_256_requests() {
    let (frame, arena) = new_shared_harness();
    let extent = VolumeExtent::new(BLK_DEVICE_ID, BLK_START_SECTOR, BLK_VOLUME_SECTORS).unwrap();
    let state = Rc::new(RefCell::new(LoopbackBlkState::new(
        frame,
        arena.clone(),
        extent,
    )));
    let transport = LoopbackBlkTransport {
        state: Rc::clone(&state),
    };
    let mut blk =
        VirtioBlk::new(arena, transport, REQUIRED_BLK_FEATURES, BLK_VOLUME_SECTORS).unwrap();

    // 300 full write/read cycles = 600 requests (>256 split-ring slots).
    let mut read_buf = vec![0u8; BLOCK_SIZE];
    for i in 0..300u32 {
        let block_id = BlockId(u64::from(i) % BLK_VOLUME_BLOCKS);
        let data = pattern_bytes(i as u8, BLOCK_SIZE);
        blk.write_blocks(block_id, &data).unwrap();
        blk.read_blocks(block_id, &mut read_buf).unwrap();
        assert_eq!(read_buf, data);
    }

    let st = state.borrow();
    assert_eq!(st.backend.ring().used_idx(), 600);
    assert_eq!(st.backend.in_flight_count(), 0);
    assert_eq!(blk.in_flight_count(), 0);
}

#[test]
fn cross_ring_isolation_blk_and_net_concurrent() {
    // 1. Verify all 6 canonical hv_abi ring & data regions are pairwise disjoint.
    let all_regions = [
        VIRTIO_BLK_RING,
        VIRTIO_BLK_DATA,
        VIRTIO_NET_RX_RING,
        VIRTIO_NET_RX_DATA,
        VIRTIO_NET_TX_RING,
        VIRTIO_NET_TX_DATA,
    ];
    for (i, &a) in all_regions.iter().enumerate() {
        assert!(a.end() <= STATIC_DMA_ARENA_SIZE);
        for &b in &all_regions[i + 1..] {
            assert!(!regions_overlap(a, b), "overlap between {a:?} and {b:?}");
        }
    }

    const EXT_MSS: u16 = 1460;
    let (mut frame, arena) = new_shared_harness();
    let extent = VolumeExtent::new(BLK_DEVICE_ID, BLK_START_SECTOR, BLK_VOLUME_SECTORS).unwrap();
    let table = VolumeTable::new(vec![(AGENT_ID, extent)]).unwrap();
    let blk_dev_ring =
        DeviceSplitRing::from_regions(AGENT_ID, EV_VIRTIO_BLK, VIRTIO_BLK_RING, VIRTIO_BLK_DATA)
            .unwrap();
    let mut blk_backend = BlkBackend::from_volume_table(blk_dev_ring, &table).unwrap();
    let mut blk_upstream =
        UpstreamBlkStore::new(BLK_START_SECTOR + BLK_VOLUME_SECTORS, BLK_START_SECTOR);

    let mut net_guest = VirtioNetDevice::init_default(REQUIRED_NET_FEATURES, &arena).unwrap();
    let mut net_backend = VirtioNetBackend::from_regions(
        AGENT_ID,
        VIRTIO_NET_TX_RING,
        VIRTIO_NET_TX_DATA,
        VIRTIO_NET_RX_RING,
        VIRTIO_NET_RX_DATA,
        EXT_MSS,
    )
    .unwrap();
    net_guest.fill_rx(&arena).unwrap();

    // Direct guest block ring alongside VirtioNetDevice so we can keep block + net TX + net RX
    // descriptors ALL concurrently in flight in the same shared arena!
    let mut blk_guest_ring = SplitRing::init_from_region(VIRTIO_BLK_RING, &arena).unwrap();
    let blk_hdr_off = VIRTIO_BLK_DATA.offset;
    let blk_status_off = blk_hdr_off + 16;
    let blk_payload_off = VIRTIO_BLK_DATA.offset + 4096;
    let blk_data = pattern_bytes(0xA5, 8 * BLOCK_SIZE);

    // Stage and publish a concurrent block WRITE (3-desc chain).
    let blk_hdr = virtio_guest::VirtioBlkReqHdr::new(virtio_guest::VIRTIO_BLK_T_OUT, 16);
    arena
        .write_bytes(blk_hdr_off, &blk_hdr.to_le_bytes())
        .unwrap();
    arena.write_bytes(blk_payload_off, &blk_data).unwrap();
    arena.write_bytes(blk_status_off, &[0xFF]).unwrap();
    let mut blk_ids = [0u16; 3];
    let blk_head = blk_guest_ring.alloc_chain(&mut blk_ids).unwrap();
    blk_guest_ring
        .write_desc(
            &arena,
            blk_ids[0],
            Desc {
                addr: blk_hdr_off as u64,
                len: 16,
                flags: virtio_guest::VRING_DESC_F_NEXT,
                next: blk_ids[1],
            },
        )
        .unwrap();
    blk_guest_ring
        .write_desc(
            &arena,
            blk_ids[1],
            Desc {
                addr: blk_payload_off as u64,
                len: blk_data.len() as u32,
                flags: virtio_guest::VRING_DESC_F_NEXT,
                next: blk_ids[2],
            },
        )
        .unwrap();
    blk_guest_ring
        .write_desc(
            &arena,
            blk_ids[2],
            Desc {
                addr: blk_status_off as u64,
                len: 1,
                flags: virtio_guest::VRING_DESC_F_WRITE,
                next: 0,
            },
        )
        .unwrap();
    blk_guest_ring.push_avail(&arena, blk_head).unwrap();

    // Concurrently submit net TX frames (plain + 16 KiB GSO_TCPV4 + SYN needing MSS clamp).
    let net_tx_plain = build_ipv4_packet(
        SRC_IP,
        DST_IP,
        IP_PROTO_TCP,
        0,
        &build_tcp_segment(SRC_IP, DST_IP, 0x18, &[], &pattern_bytes(0x5A, 1200), false),
    );
    let net_tx_gso = build_ipv4_packet(
        SRC_IP,
        DST_IP,
        IP_PROTO_TCP,
        0,
        &build_tcp_segment(
            SRC_IP,
            DST_IP,
            0x18,
            &[],
            &pattern_bytes(0xC3, 16_384),
            true,
        ),
    );
    let net_tx_syn = build_ipv4_packet(
        SRC_IP,
        DST_IP,
        IP_PROTO_TCP,
        0,
        &build_tcp_segment(SRC_IP, DST_IP, 0x02, &[2, 4, 0x23, 0x00], &[], false), // MSS 8960
    );
    net_guest
        .submit_tx(&arena, &GuestNetHdr::plain(), &net_tx_plain)
        .unwrap();
    net_guest
        .submit_tx(
            &arena,
            &GuestNetHdr::tcpv4_gso(40, EXT_MSS, 20, 16),
            &net_tx_gso,
        )
        .unwrap();
    net_guest
        .submit_tx(&arena, &GuestNetHdr::plain(), &net_tx_syn)
        .unwrap();

    // Concurrently deliver net RX frames (plain + max 64 KiB + SYN-ACK needing MSS clamp).
    let net_rx_plain = build_ipv4_packet(
        DST_IP,
        SRC_IP,
        IP_PROTO_TCP,
        0,
        &build_tcp_segment(DST_IP, SRC_IP, 0x18, &[], &pattern_bytes(0x3C, 1400), false),
    );
    let net_rx_max = build_ipv4_packet(
        DST_IP,
        SRC_IP,
        IP_PROTO_TCP,
        0,
        &build_tcp_segment(
            DST_IP,
            SRC_IP,
            0x18,
            &[],
            &pattern_bytes(0xF0, NET_MAX_PAYLOAD_LEN - 40),
            true,
        ),
    );
    let net_rx_syn_ack = build_ipv4_packet(
        DST_IP,
        SRC_IP,
        IP_PROTO_TCP,
        0,
        &build_tcp_segment(
            DST_IP,
            SRC_IP,
            0x12,
            &[1, 2, 4, 0x05, 0xDC, 1, 1, 0],
            &[],
            false,
        ), // MSS 1500
    );

    // Interleave P0 polling across all 3 rings while everything is live!
    let blk_handle = {
        let mut inj = P0FrameEventInjector(&mut frame);
        match blk_backend
            .poll_one(&arena, &mut blk_upstream, &mut inj)
            .unwrap()
        {
            PollOutcome::Submitted {
                handle,
                kind: BlkReqKind::Write,
                ..
            } => handle,
            other => panic!("expected blk write submit, got {other:?}"),
        }
    };

    // Deliver RX frames while block write is STILL pending in flight.
    let rx_gso_hdr = P0NetHdr {
        flags: VIRTIO_NET_HDR_F_NEEDS_CSUM,
        gso_type: VIRTIO_NET_HDR_GSO_TCPV4,
        hdr_len: 40,
        gso_size: EXT_MSS,
        csum_start: 20,
        csum_offset: 16,
        num_buffers: 1,
    };
    assert!(matches!(
        net_backend
            .deliver_rx_with_frame(&arena, &mut frame, P0NetHdr::default(), &net_rx_plain)
            .unwrap(),
        RxDeliverResult::Delivered(_)
    ));
    assert!(matches!(
        net_backend
            .deliver_rx_with_frame(&arena, &mut frame, rx_gso_hdr, &net_rx_max)
            .unwrap(),
        RxDeliverResult::Delivered(_)
    ));
    assert!(matches!(
        net_backend
            .deliver_rx_with_frame(&arena, &mut frame, P0NetHdr::default(), &net_rx_syn_ack)
            .unwrap(),
        RxDeliverResult::Delivered(_)
    ));

    // Poll net TX frames while block write is STILL pending in flight.
    let mut forwarded = Vec::new();
    for _ in 0..3 {
        let res = net_backend
            .poll_tx_with_frame(&arena, &mut frame, |_, pkt| forwarded.push(pkt.to_vec()))
            .unwrap();
        assert!(matches!(res, TxPollResult::Forwarded(_)));
    }
    assert_eq!(forwarded[0], net_tx_plain);
    assert_eq!(forwarded[1], net_tx_gso);
    assert_eq!(read_tcp_mss_option(&forwarded[2], 20), EXT_MSS);
    assert_eq!(
        u16::from_be_bytes([forwarded[2][36], forwarded[2][37]]),
        compute_tcp_full_checksum(SRC_IP, DST_IP, &forwarded[2][20..])
    );

    // Complete block write and verify upstream snapshot matches untouched.
    let pending_write = blk_upstream.pending.pop_front().unwrap();
    assert_eq!(pending_write.handle, blk_handle);
    let snap = pending_write.write_snapshot.unwrap();
    assert_eq!(snap, blk_data);
    {
        let mut inj = P0FrameEventInjector(&mut frame);
        blk_backend
            .on_upstream_complete(&arena, &mut inj, blk_handle, UpstreamResult::Ok)
            .unwrap();
    }
    let blk_used = blk_guest_ring.pop_used(&arena).unwrap().unwrap();
    assert_eq!(blk_used.id, blk_head);
    assert_eq!(blk_used.len, 1);
    let mut status_byte = [0xFFu8];
    arena.read_bytes(blk_status_off, &mut status_byte).unwrap();
    assert_eq!(status_byte[0], 0);
    blk_guest_ring.free_chain(blk_head).unwrap();

    // Verify all 3 net RX frames arrived intact alongside the block write.
    let mut rx_buf = vec![0u8; NET_MAX_PAYLOAD_LEN];
    let r0 = net_guest.poll_rx(&arena, &mut rx_buf).unwrap().unwrap();
    assert_eq!(&rx_buf[..r0.payload_len], net_rx_plain.as_slice());
    let r1 = net_guest.poll_rx(&arena, &mut rx_buf).unwrap().unwrap();
    assert_eq!(&rx_buf[..r1.payload_len], net_rx_max.as_slice());
    let r2 = net_guest.poll_rx(&arena, &mut rx_buf).unwrap().unwrap();
    assert_eq!(read_tcp_mss_option(&rx_buf[..r2.payload_len], 21), EXT_MSS);
    assert_eq!(
        u16::from_be_bytes([rx_buf[36], rx_buf[37]]),
        compute_tcp_full_checksum(DST_IP, SRC_IP, &rx_buf[20..r2.payload_len])
    );
    assert_eq!(net_guest.reclaim_tx(&arena).unwrap(), 3);

    // Quiesced reset of net rings must not touch block ring metadata or block data buffer.
    let mut blk_data_after = vec![0u8; blk_data.len()];
    arena
        .read_bytes(blk_payload_off, &mut blk_data_after)
        .unwrap();
    let blk_used_before_net_reset = blk_guest_ring.read_used_idx(&arena).unwrap();
    net_guest.reset(&arena).unwrap();
    assert_eq!(
        blk_guest_ring.read_used_idx(&arena).unwrap(),
        blk_used_before_net_reset
    );
    arena
        .read_bytes(blk_payload_off, &mut blk_data_after)
        .unwrap();
    assert_eq!(blk_data_after, blk_data);

    // Also verify block & net event injections stayed strictly on their own masks.
    assert!(frame
        .injected_events
        .iter()
        .any(|&(pid, mask)| pid == AGENT_ID && mask == EV_VIRTIO_BLK));
    assert!(frame
        .injected_events
        .iter()
        .any(|&(pid, mask)| pid == AGENT_ID && mask == EV_VIRTIO_NET));
    assert!(frame
        .injected_events
        .iter()
        .all(|&(pid, mask)| pid == AGENT_ID && (mask == EV_VIRTIO_BLK || mask == EV_VIRTIO_NET)));

    // Sanity-check raw TX ring injection of missing NEEDS_CSUM GSO_TCPV4 is rejected by P0
    // after net reset without leaking slots.
    let mut tx_raw_ring = SplitRing::init_from_region(VIRTIO_NET_TX_RING, &arena).unwrap();
    let tx_raw_dev = DeviceSplitRing::from_regions(
        AGENT_ID,
        EV_VIRTIO_NET,
        VIRTIO_NET_TX_RING,
        VIRTIO_NET_TX_DATA,
    )
    .unwrap();
    let raw_off = VIRTIO_NET_TX_DATA.offset;
    let bad_hdr = P0NetHdr {
        flags: 0, // missing NEEDS_CSUM
        gso_type: VIRTIO_NET_HDR_GSO_TCPV4,
        hdr_len: 40,
        gso_size: EXT_MSS,
        csum_start: 20,
        csum_offset: 16,
        num_buffers: 0,
    };
    arena.write_bytes(raw_off, &bad_hdr.encode()).unwrap();
    arena
        .write_bytes(raw_off + VIRTIO_NET_HDR_LEN, &net_tx_gso)
        .unwrap();
    let raw_desc = tx_raw_ring.alloc_desc().unwrap();
    tx_raw_ring
        .write_desc(
            &arena,
            raw_desc,
            Desc {
                addr: raw_off as u64,
                len: (VIRTIO_NET_HDR_LEN + net_tx_gso.len()) as u32,
                flags: 0,
                next: 0,
            },
        )
        .unwrap();
    tx_raw_ring.push_avail(&arena, raw_desc).unwrap();
    let rx_raw_dev = DeviceSplitRing::from_regions(
        AGENT_ID,
        EV_VIRTIO_NET,
        VIRTIO_NET_RX_RING,
        VIRTIO_NET_RX_DATA,
    )
    .unwrap();
    let mut fresh_net_backend = VirtioNetBackend::new(tx_raw_dev, rx_raw_dev, EXT_MSS).unwrap();
    let res = fresh_net_backend
        .poll_tx_with_frame(&arena, &mut frame, |_, _| panic!("must be dropped"))
        .unwrap();
    assert_eq!(res, TxPollResult::Dropped(NetDropReason::MissingNeedsCsum));
    let used = tx_raw_ring.pop_used(&arena).unwrap().unwrap();
    assert_eq!(used.id, raw_desc);
    assert_eq!(used.len, 0);
    tx_raw_ring.free_desc(raw_desc).unwrap();
}
