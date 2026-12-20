//! Bounds-checked, cooperative-preemption-aware user-memory copy helpers.

use alloc::vec::Vec;

use frame_api::{EventMask, VerifiedFrame, VmSpaceOps};
use hv_abi::{PAGE_SIZE, USER_VA_LIMIT};

use crate::errno::Errno;

/// Maximum number of bytes copied between cooperative preemption checks (64 KiB, design §4.2).
pub const PREEMPT_COPY_CHUNK: usize = 64 * 1024;

/// Internal stack buffer size used by [`copy_cstr_from_user`] while scanning within a page.
const CSTR_SCAN_CHUNK: usize = 256;

/// Validates that `[user_va, user_va + len)` does not overflow `u64` and satisfies
/// `user_va + len <= USER_VA_LIMIT`.
pub fn validate_user_range(user_va: u64, len: usize) -> Result<u64, Errno> {
    let len_u64 = u64::try_from(len).map_err(|_| Errno::EFAULT)?;
    let end = user_va.checked_add(len_u64).ok_or(Errno::EFAULT)?;
    if end > USER_VA_LIMIT {
        return Err(Errno::EFAULT);
    }
    Ok(end)
}

/// Temporarily unmasks guest events, drains pending bits via [`VerifiedFrame::take_pending_events`],
/// invokes `on_preempt_point`, and unconditionally re-masks guest events before returning.
fn drain_preempt_point<F, P>(frame: &mut F, on_preempt_point: &mut P) -> Result<(), Errno>
where
    F: VerifiedFrame,
    P: FnMut(&mut F, EventMask) -> Result<(), Errno>,
{
    frame.set_events_masked(false);
    let events = frame.take_pending_events();
    let res = on_preempt_point(frame, events);
    frame.set_events_masked(true);
    res
}

/// Copies `dst.len()` bytes from `user_va` in `asid` into `dst` in [`PREEMPT_COPY_CHUNK`] slices.
///
/// Validates `user_va + dst.len() <= USER_VA_LIMIT` with checked arithmetic before issuing any
/// copy. Between consecutive chunks (every [`PREEMPT_COPY_CHUNK`] bytes), temporarily unmasks
/// guest events, drains [`VerifiedFrame::take_pending_events`], invokes `on_preempt_point`, and
/// unconditionally re-masks events (including on error) per design §4.2.
pub fn copy_from_user_chunked<F, P>(
    frame: &mut F,
    asid: u16,
    user_va: u64,
    dst: &mut [u8],
    mut on_preempt_point: P,
) -> Result<(), Errno>
where
    F: VerifiedFrame,
    P: FnMut(&mut F, EventMask) -> Result<(), Errno>,
{
    validate_user_range(user_va, dst.len())?;
    let mut offset = 0usize;
    for chunk in dst.chunks_mut(PREEMPT_COPY_CHUNK) {
        if offset > 0 {
            drain_preempt_point(frame, &mut on_preempt_point)?;
        }
        let va = user_va.checked_add(offset as u64).ok_or(Errno::EFAULT)?;
        frame
            .user_space()
            .copy_from_user(asid, va, chunk)
            .map_err(Errno::from)?;
        offset += chunk.len();
    }
    Ok(())
}

/// Copies `src.len()` bytes from `src` into `user_va` in `asid` in [`PREEMPT_COPY_CHUNK`] slices.
///
/// Validates `user_va + src.len() <= USER_VA_LIMIT` with checked arithmetic before issuing any
/// copy. Between consecutive chunks (every [`PREEMPT_COPY_CHUNK`] bytes), temporarily unmasks
/// guest events, drains [`VerifiedFrame::take_pending_events`], invokes `on_preempt_point`, and
/// unconditionally re-masks events (including on error) per design §4.2.
pub fn copy_to_user_chunked<F, P>(
    frame: &mut F,
    asid: u16,
    user_va: u64,
    src: &[u8],
    mut on_preempt_point: P,
) -> Result<(), Errno>
where
    F: VerifiedFrame,
    P: FnMut(&mut F, EventMask) -> Result<(), Errno>,
{
    validate_user_range(user_va, src.len())?;
    let mut offset = 0usize;
    for chunk in src.chunks(PREEMPT_COPY_CHUNK) {
        if offset > 0 {
            drain_preempt_point(frame, &mut on_preempt_point)?;
        }
        let va = user_va.checked_add(offset as u64).ok_or(Errno::EFAULT)?;
        frame
            .user_space_mut()
            .copy_to_user(asid, va, chunk)
            .map_err(Errno::from)?;
        offset += chunk.len();
    }
    Ok(())
}

/// Reads a NUL-terminated byte string from `user_va` in `asid`, returning the bytes before the
/// first NUL terminator.
///
/// Reads are split at 4 KiB page boundaries and clamped to [`USER_VA_LIMIT`] so a string ending
/// near a page boundary or `USER_VA_LIMIT` never touches an adjacent unmapped page or crosses
/// the user VA ceiling.
///
/// Returns:
/// - [`Errno::EFAULT`] if `user_va >= USER_VA_LIMIT`, a page is unmapped/unreadable, or
///   [`USER_VA_LIMIT`] is reached before a NUL byte is observed.
/// - [`Errno::ENAMETOOLONG`] if more than `max_len` non-NUL bytes precede the terminator.
pub fn copy_cstr_from_user<V: VmSpaceOps>(
    vm: &V,
    asid: u16,
    user_va: u64,
    max_len: usize,
) -> Result<Vec<u8>, Errno> {
    if user_va >= USER_VA_LIMIT {
        return Err(Errno::EFAULT);
    }

    let mut out = Vec::new();
    let mut cur = user_va;
    let mut scratch = [0u8; CSTR_SCAN_CHUNK];

    loop {
        if cur >= USER_VA_LIMIT {
            return Err(Errno::EFAULT);
        }

        let remaining_content = max_len.saturating_sub(out.len());
        // Read up to 1 byte past `max_len` so we can distinguish exact-length strings from overflow.
        let bytes_left = remaining_content.saturating_add(1);
        let page_off = cur & (PAGE_SIZE - 1);
        let to_page_end = (PAGE_SIZE - page_off) as usize;
        let to_va_limit = usize::try_from(USER_VA_LIMIT - cur).unwrap_or(usize::MAX);
        let chunk_len = bytes_left
            .min(to_page_end)
            .min(to_va_limit)
            .min(scratch.len());

        vm.copy_from_user(asid, cur, &mut scratch[..chunk_len])
            .map_err(Errno::from)?;

        if let Some(nul_pos) = scratch[..chunk_len].iter().position(|&b| b == 0) {
            out.extend_from_slice(&scratch[..nul_pos]);
            return Ok(out);
        }

        out.extend_from_slice(&scratch[..chunk_len]);
        if out.len() > max_len {
            return Err(Errno::ENAMETOOLONG);
        }

        cur = cur.checked_add(chunk_len as u64).ok_or(Errno::EFAULT)?;
    }
}
