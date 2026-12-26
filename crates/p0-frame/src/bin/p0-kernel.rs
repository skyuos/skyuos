//! Bare-metal static `ET_EXEC` ELF64 entry binary for SkyuOS Partition 0 (`IT02`).
//!
//! Wires [`BareMetalP0Frame`], [`BlockHarvester`] with
//! `VolumeCrypto<FixedKeyTestProvider>`, [`UpstreamBlkDriver`], [`BlkBackend`],
//! and [`ConsoleDrainer`] into a cooperative single-worker loop.

#![cfg_attr(all(target_arch = "x86_64", target_os = "none"), no_std)]
#![cfg_attr(all(target_arch = "x86_64", target_os = "none"), no_main)]

#[cfg(all(target_arch = "x86_64", target_os = "none"))]
mod p0_entry {
    extern crate alloc;

    use alloc::vec;
    use core::alloc::{GlobalAlloc, Layout};
    use core::cell::UnsafeCell;
    use core::mem::{align_of, size_of};
    use core::panic::PanicInfo;
    use core::ptr;
    use core::sync::atomic::{AtomicBool, Ordering};

    use frame_api::{AgentArenaSlot, BounceStagingRange, P0Frame};
    use hv_abi::{P0BootInfo, VcpuSharedState, EV_VIRTIO_BLK, VIRTIO_BLK_DATA, VIRTIO_BLK_RING};
    use p0_frame::{BareMetalP0Frame, RawArenaView, RawBounceStagingView};
    #[cfg(feature = "test-console")]
    use partition0_io::FixedKeyTestProvider;
    #[cfg(not(feature = "test-console"))]
    use partition0_io::TenantDekTable;
    use partition0_io::{
        read_agent_exit_status, BlkBackend, BlockHarvester, ConsoleDrainer, DeviceSplitRing,
        HarvesterConfig, UpstreamBlkConfig, UpstreamBlkDriver, VolumeCrypto, VolumeExtent,
        VolumeTable, WorkerContext, REQUIRED_UPSTREAM_BLK_FEATURES,
    };

    // Track linker script as a build input so edits trigger a rebuild and relink.
    const _: &str = include_str!("../../p0-kernel.ld");

    /// Static heap size for `p0-kernel` (4 MiB).
    const P0_HEAP_SIZE: usize = 4 * 1024 * 1024;

    #[repr(C)]
    struct FreeBlock {
        size: usize,
        next: *mut FreeBlock,
    }

    const MIN_BLOCK_SIZE: usize = size_of::<FreeBlock>();
    const MIN_BLOCK_ALIGN: usize = align_of::<FreeBlock>();

    struct AllocState {
        cursor: usize,
        free_head: *mut FreeBlock,
    }

    /// Minimal single-vCPU bump + address-ordered coalescing free-list allocator.
    #[repr(C, align(4096))]
    struct P0Heap<const N: usize> {
        buf: UnsafeCell<[u8; N]>,
        state: UnsafeCell<AllocState>,
        in_use: AtomicBool,
    }

    // SAFETY: Access to `buf` and `state` is serialized by `in_use`.
    unsafe impl<const N: usize> Sync for P0Heap<N> {}

    impl<const N: usize> P0Heap<N> {
        const fn new() -> Self {
            Self {
                buf: UnsafeCell::new([0u8; N]),
                state: UnsafeCell::new(AllocState {
                    cursor: 0,
                    free_head: ptr::null_mut(),
                }),
                in_use: AtomicBool::new(false),
            }
        }

        fn block_size(layout: Layout) -> Option<usize> {
            let align = layout.align().max(MIN_BLOCK_ALIGN);
            let padded = layout.size().max(MIN_BLOCK_SIZE).checked_add(align - 1)?;
            let rounded = padded & !(align - 1);
            if rounded < MIN_BLOCK_SIZE {
                Some(MIN_BLOCK_SIZE)
            } else {
                Some(rounded)
            }
        }
    }

    // SAFETY: Single-vCPU allocator guarded by `in_use` Acquire/Release flag.
    unsafe impl<const N: usize> GlobalAlloc for P0Heap<N> {
        unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
            if self
                .in_use
                .compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
                .is_err()
            {
                return ptr::null_mut();
            }
            let ret = (|| {
                let Some(size) = Self::block_size(layout) else {
                    return ptr::null_mut();
                };
                let align = layout.align().max(MIN_BLOCK_ALIGN);
                // SAFETY: Exclusive access held via `in_use`.
                let state = unsafe { &mut *self.state.get() };
                // First-fit search on address-ordered free list.
                let mut prev: *mut FreeBlock = ptr::null_mut();
                let mut cur = state.free_head;
                while !cur.is_null() {
                    let cur_addr = cur as usize;
                    // SAFETY: `cur` is a valid free-list node inside `self.buf`.
                    let cur_size = unsafe { (*cur).size };
                    let cur_next = unsafe { (*cur).next };
                    if cur_addr.is_multiple_of(align) && cur_size >= size {
                        let rem = cur_size - size;
                        let next_node = if rem >= MIN_BLOCK_SIZE {
                            let tail = (cur_addr + size) as *mut FreeBlock;
                            // SAFETY: `tail` is aligned to `MIN_BLOCK_ALIGN` and inside `cur`.
                            unsafe {
                                (*tail).size = rem;
                                (*tail).next = cur_next;
                            }
                            tail
                        } else {
                            cur_next
                        };
                        if prev.is_null() {
                            state.free_head = next_node;
                        } else {
                            // SAFETY: `prev` is a valid free-list node.
                            unsafe { (*prev).next = next_node };
                        }
                        return cur as *mut u8;
                    }
                    prev = cur;
                    cur = cur_next;
                }
                // Fall back to bump tail.
                let base = self.buf.get() as usize;
                let Some(raw) = base.checked_add(state.cursor) else {
                    return ptr::null_mut();
                };
                let Some(aligned) = raw.checked_add(align - 1).map(|v| v & !(align - 1)) else {
                    return ptr::null_mut();
                };
                let Some(end) = aligned.checked_add(size) else {
                    return ptr::null_mut();
                };
                if end - base > N {
                    return ptr::null_mut();
                }
                state.cursor = end - base;
                aligned as *mut u8
            })();
            self.in_use.store(false, Ordering::Release);
            ret
        }

        unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
            if ptr.is_null() {
                return;
            }
            if self
                .in_use
                .compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
                .is_err()
            {
                return;
            }
            if let Some(size) = Self::block_size(layout) {
                let addr = ptr as usize;
                let base = self.buf.get() as usize;
                if addr >= base
                    && addr.is_multiple_of(MIN_BLOCK_ALIGN)
                    && addr.checked_add(size).is_some_and(|end| end - base <= N)
                {
                    let end = addr + size;
                    // SAFETY: Exclusive access held via `in_use`.
                    let state = unsafe { &mut *self.state.get() };
                    let mut prev: *mut FreeBlock = ptr::null_mut();
                    let mut cur = state.free_head;
                    while !cur.is_null() && (cur as usize) < addr {
                        prev = cur;
                        // SAFETY: `cur` is a valid free-list node.
                        cur = unsafe { (*cur).next };
                    }
                    let node = ptr as *mut FreeBlock;
                    // SAFETY: `ptr` is valid, aligned, and disjoint from live allocations.
                    unsafe {
                        (*node).size = size;
                        (*node).next = cur;
                        if !cur.is_null() && end == cur as usize {
                            (*node).size = (*node).size.saturating_add((*cur).size);
                            (*node).next = (*cur).next;
                        }
                        if !prev.is_null() {
                            let prev_end = (prev as usize).saturating_add((*prev).size);
                            if prev_end == addr {
                                (*prev).size = (*prev).size.saturating_add((*node).size);
                                (*prev).next = (*node).next;
                            } else {
                                (*prev).next = node;
                            }
                        } else {
                            state.free_head = node;
                        }
                    }
                }
            }
            self.in_use.store(false, Ordering::Release);
        }
    }

    #[global_allocator]
    static P0_HEAP: P0Heap<P0_HEAP_SIZE> = P0Heap::new();

    #[cfg(feature = "test-console")]
    fn emit_p0_msg(frame: &mut BareMetalP0Frame<'_>, msg: &[u8]) {
        let _ = frame.console_write(1, msg);
    }

    #[cfg(not(feature = "test-console"))]
    fn emit_p0_msg(_frame: &mut BareMetalP0Frame<'_>, _msg: &[u8]) {}

    #[cfg(feature = "test-console")]
    fn emit_p0_fmt(frame: &mut BareMetalP0Frame<'_>, args: core::fmt::Arguments<'_>) {
        use core::fmt::Write;
        struct FixedBuf {
            buf: [u8; 256],
            len: usize,
        }
        impl Write for FixedBuf {
            fn write_str(&mut self, s: &str) -> core::fmt::Result {
                let bytes = s.as_bytes();
                let take = bytes.len().min(self.buf.len().saturating_sub(self.len));
                self.buf[self.len..self.len + take].copy_from_slice(&bytes[..take]);
                self.len += take;
                Ok(())
            }
        }
        let mut out = FixedBuf {
            buf: [0u8; 256],
            len: 0,
        };
        let _ = out.write_fmt(args);
        if out.len > 0 {
            let _ = frame.console_write(1, &out.buf[..out.len]);
        }
    }

    #[cfg(not(feature = "test-console"))]
    fn emit_p0_fmt(_frame: &mut BareMetalP0Frame<'_>, _args: core::fmt::Arguments<'_>) {}

    #[cfg(feature = "test-console")]
    fn format_exit_line(code: i32, out: &mut [u8; 64]) -> usize {
        const PREFIX: &[u8] = b"p0-kernel: agent 1 exited with status ";
        let mut pos = PREFIX.len();
        out[..pos].copy_from_slice(PREFIX);
        let mut val = if code < 0 {
            out[pos] = b'-';
            pos += 1;
            code.unsigned_abs()
        } else {
            code as u32
        };
        let mut digits = [0u8; 10];
        let mut dlen = 0usize;
        if val == 0 {
            digits[0] = b'0';
            dlen = 1;
        } else {
            while val > 0 {
                digits[dlen] = b'0' + (val % 10) as u8;
                val /= 10;
                dlen += 1;
            }
        }
        while dlen > 0 {
            dlen -= 1;
            out[pos] = digits[dlen];
            pos += 1;
        }
        out[pos] = b'\n';
        pos += 1;
        pos
    }

    /// Bare-metal Partition 0 entry point invoked by `cvm-hv`.
    #[link_section = ".text.entry"]
    #[no_mangle]
    pub extern "C" fn _start(boot_info_ptr: *const P0BootInfo) -> ! {
        if boot_info_ptr.is_null() {
            halt_forever();
        }
        // SAFETY: `cvm-hv` maps `P0BootInfo` read-only at `boot_info_ptr` before entering P0.
        let info = unsafe { *boot_info_ptr };
        if info.validate().is_err() {
            halt_forever();
        }
        p0_main(info)
    }

    fn p0_main(info: P0BootInfo) -> ! {
        let arena_len = info.agent1_arena_len as usize;
        let staging_len = info.staging_len as usize;

        // SAFETY: `cvm-hv` maps agent 1's `[STATIC_DMA_ARENA]` at `agent1_arena_va`
        // and P0's dedicated untyped bounce-staging range at `staging_base_gpa`.
        let arena_view = unsafe { RawArenaView::new(info.agent1_arena_va as *mut u8, arena_len) }
            .unwrap_or_else(|_| halt_forever());
        let staging_view =
            unsafe { RawBounceStagingView::new(info.staging_base_gpa as *mut u8, staging_len) }
                .unwrap_or_else(|_| halt_forever());
        let staging_range = BounceStagingRange::new(info.staging_base_gpa, info.staging_len)
            .unwrap_or_else(|_| halt_forever());

        let arenas = [AgentArenaSlot::new(1, arena_view)];
        let agent_ids = [1u16];
        // SAFETY: `shared_state_gpa`, `arenas`, `agent_ids`, `staging_range`, and
        // `staging_view` are exclusively mapped by `cvm-hv` per `P0BootInfo`.
        let mut frame = unsafe {
            BareMetalP0Frame::new(
                info.worker_id,
                info.shared_state_gpa as *mut VcpuSharedState,
                &arenas,
                &agent_ids,
                0,
                staging_range,
                staging_view,
            )
        }
        .unwrap_or_else(|_| halt_forever());

        emit_p0_msg(&mut frame, b"p0-kernel: booted\n");

        // Configure IO07 VolumeCrypto:
        // - `test-console` builds load `info.fixture_dek` into `FixedKeyTestProvider` (`IT02`/`LX30`/`LX31`).
        // - Confidential builds NEVER load `info.fixture_dek` and start fail-closed with an empty
        //   `TenantDekTable` until attested KMS DEK release completes (`IT07b`/`IT08b`).
        #[cfg(feature = "test-console")]
        let crypto = {
            let mut key_table = FixedKeyTestProvider::empty();
            if key_table
                .insert_volume(info.blk_volume_id, info.fixture_dek)
                .is_err()
            {
                emit_p0_msg(&mut frame, b"p0-kernel: invalid fixture DEK\n");
                halt_with_frame(&mut frame);
            }
            VolumeCrypto::new(key_table)
        };
        #[cfg(not(feature = "test-console"))]
        let crypto = {
            let _ = info.fixture_dek;
            VolumeCrypto::new(TenantDekTable::new())
        };

        let extent = VolumeExtent::new(0, 0, info.blk_capacity_sectors)
            .unwrap_or_else(|_| halt_with_frame(&mut frame));
        let volume_table =
            VolumeTable::new(vec![(1u16, extent)]).unwrap_or_else(|_| halt_with_frame(&mut frame));

        let mut harvester = BlockHarvester::new(volume_table, crypto, HarvesterConfig::default())
            .unwrap_or_else(|_| halt_with_frame(&mut frame));
        let blk_cfg =
            UpstreamBlkConfig::new(0, REQUIRED_UPSTREAM_BLK_FEATURES, info.blk_capacity_sectors);
        let driver =
            UpstreamBlkDriver::attach(blk_cfg).unwrap_or_else(|_| halt_with_frame(&mut frame));
        harvester
            .add_device(driver)
            .unwrap_or_else(|_| halt_with_frame(&mut frame));
        harvester
            .bind_volume(1, info.blk_volume_id)
            .unwrap_or_else(|_| halt_with_frame(&mut frame));

        let ring = DeviceSplitRing::new(1, EV_VIRTIO_BLK, VIRTIO_BLK_RING.offset, VIRTIO_BLK_DATA)
            .unwrap_or_else(|_| halt_with_frame(&mut frame));
        let backend = BlkBackend::new(ring, extent).unwrap_or_else(|_| halt_with_frame(&mut frame));
        let mut backends = [backend];
        let mut ctx = WorkerContext::new(info.worker_id, vec![1u16])
            .unwrap_or_else(|_| halt_with_frame(&mut frame));
        let mut drainer = ConsoleDrainer::new();

        emit_p0_msg(&mut frame, b"p0-kernel: starting worker loop\n");

        let mut reported_exit = false;
        loop {
            if let Err(err) = harvester.harvest_sweep(&mut ctx, &mut frame, &mut backends) {
                emit_p0_fmt(
                    &mut frame,
                    format_args!("p0-kernel: harvest_sweep error: {err}\n"),
                );
                halt_with_frame(&mut frame);
            }
            let summary = drainer.drain_all(&mut frame);
            if summary.errors > 0 {
                emit_p0_fmt(
                    &mut frame,
                    format_args!(
                        "p0-kernel: console drain failed (errors={}, corrupt={})\n",
                        summary.errors, summary.corrupt_cursors_reset
                    ),
                );
                halt_with_frame(&mut frame);
            }

            if !reported_exit {
                let exit_status = frame
                    .agent_arena(1)
                    .and_then(|arena| read_agent_exit_status(arena).ok())
                    .flatten();
                if let Some(code) = exit_status {
                    // Drain any trailing bytes published before exit_status_valid = 1.
                    for _ in 0..16 {
                        let tail = drainer.drain_all(&mut frame);
                        if tail.errors > 0 {
                            emit_p0_fmt(
                                &mut frame,
                                format_args!(
                                    "p0-kernel: trailing console drain failed (errors={})\n",
                                    tail.errors
                                ),
                            );
                            halt_with_frame(&mut frame);
                        }
                        if tail.bytes_drained == 0 {
                            break;
                        }
                    }
                    #[cfg(feature = "test-console")]
                    {
                        let mut line = [0u8; 64];
                        let len = format_exit_line(code, &mut line);
                        let _ = frame.console_write(1, &line[..len]);
                    }
                    let _ = code;
                    reported_exit = true;
                }
            }

            frame.poll_or_halt();
        }
    }

    fn halt_with_frame(frame: &mut BareMetalP0Frame<'_>) -> ! {
        loop {
            frame.poll_or_halt();
        }
    }

    fn halt_forever() -> ! {
        loop {
            // SAFETY: Safe idle yield via `PollOrHalt` syscall with zero pointer args.
            unsafe {
                let _ =
                    p0_frame::p0_syscall([hv_abi::HvCallNumber::PollOrHalt.as_u64(), 0, 0, 0, 0]);
            }
        }
    }

    #[panic_handler]
    fn panic(_info: &PanicInfo) -> ! {
        halt_forever()
    }
}

#[cfg(not(all(target_arch = "x86_64", target_os = "none")))]
fn main() {}
