//! Copies to and from memory that other CPUs, guests or devices can change at the same time.
//!
//! `cvm-hv`, `ostd-hv` and `p0-frame` all compile this file. Rust references and
//! `ptr::copy` must not touch such memory, because a concurrent write would be a data race. String
//! instructions have no such rule, and copy a page many times faster than one atomic access per
//! byte.
//!
//! An aligned copy of 2, 4 or 8 bytes is a single load or store, so it never mixes an old and a
//! new value. A futex check depends on that. Longer copies can mix them.

use core::sync::atomic::{AtomicU16, AtomicU32, AtomicU64, AtomicU8, Ordering};

/// Copies shorter than this go byte by byte, because string instructions take a while to start.
const MIN_STRING_LEN: usize = 32;

/// Fills `dst` from shared memory at `src`.
///
/// # Safety
///
/// `[src, src + dst.len())` must be mapped and readable, and must not overlap `dst` or memory that
/// this program has a mutable reference to.
pub unsafe fn read_shared(src: *const u8, dst: &mut [u8]) {
    let src = src.cast_mut();
    // SAFETY: the caller guarantees the range, and the casts are to types of the same length whose
    // alignment `is_aligned` checks.
    unsafe {
        match dst.len() {
            2 if src.cast::<u16>().is_aligned() => {
                let word = AtomicU16::from_ptr(src.cast()).load(Ordering::Relaxed);
                dst.copy_from_slice(&word.to_ne_bytes());
            }
            4 if src.cast::<u32>().is_aligned() => {
                let word = AtomicU32::from_ptr(src.cast()).load(Ordering::Relaxed);
                dst.copy_from_slice(&word.to_ne_bytes());
            }
            8 if src.cast::<u64>().is_aligned() => {
                let word = AtomicU64::from_ptr(src.cast()).load(Ordering::Relaxed);
                dst.copy_from_slice(&word.to_ne_bytes());
            }
            len => {
                if !copy_string(src, dst.as_mut_ptr(), len) {
                    for (i, byte) in dst.iter_mut().enumerate() {
                        *byte = AtomicU8::from_ptr(src.add(i)).load(Ordering::Relaxed);
                    }
                }
            }
        }
    }
}

/// Copies `src` to shared memory at `dst`.
///
/// # Safety
///
/// `[dst, dst + src.len())` must be mapped and writable, and must not overlap `src` or memory that
/// this program has a reference to.
pub unsafe fn write_shared(dst: *mut u8, src: &[u8]) {
    // SAFETY: the caller guarantees the range, and the casts are to types of the same length whose
    // alignment `is_aligned` checks.
    unsafe {
        match *src {
            [a, b] if dst.cast::<u16>().is_aligned() => {
                let word = u16::from_ne_bytes([a, b]);
                AtomicU16::from_ptr(dst.cast()).store(word, Ordering::Relaxed);
            }
            [a, b, c, d] if dst.cast::<u32>().is_aligned() => {
                let word = u32::from_ne_bytes([a, b, c, d]);
                AtomicU32::from_ptr(dst.cast()).store(word, Ordering::Relaxed);
            }
            [a, b, c, d, e, f, g, h] if dst.cast::<u64>().is_aligned() => {
                let word = u64::from_ne_bytes([a, b, c, d, e, f, g, h]);
                AtomicU64::from_ptr(dst.cast()).store(word, Ordering::Relaxed);
            }
            _ => {
                if !copy_string(src.as_ptr(), dst, src.len()) {
                    for (i, &byte) in src.iter().enumerate() {
                        AtomicU8::from_ptr(dst.add(i)).store(byte, Ordering::Relaxed);
                    }
                }
            }
        }
    }
}

/// Copies `len` bytes of shared memory at `src` to other shared memory at `dst`.
///
/// # Safety
///
/// `[src, src + len)` must be mapped and readable and `[dst, dst + len)` mapped and writable. They
/// must not overlap each other, or memory that this program has a reference to.
pub unsafe fn copy_shared(src: *const u8, dst: *mut u8, len: usize) {
    // SAFETY: the caller guarantees both ranges.
    unsafe {
        if copy_string(src, dst, len) {
            return;
        }
        for i in 0..len {
            let byte = AtomicU8::from_ptr(src.add(i).cast_mut()).load(Ordering::Relaxed);
            AtomicU8::from_ptr(dst.add(i)).store(byte, Ordering::Relaxed);
        }
    }
}

/// Copies `len` bytes with string instructions, or returns `false` if the caller has to copy them.
///
/// # Safety
///
/// `[src, src + len)` must be mapped and readable and `[dst, dst + len)` mapped and writable. They
/// must not overlap. Each can be shared memory, or memory to which the caller has a reference that
/// allows this.
#[inline]
unsafe fn copy_string(src: *const u8, dst: *mut u8, len: usize) -> bool {
    #[cfg(all(target_arch = "x86_64", not(any(kani, miri))))]
    if len >= MIN_STRING_LEN {
        // SAFETY: the caller guarantees both ranges. Rust code always runs with the direction flag
        // clear, so the copy goes upwards.
        unsafe {
            core::arch::asm!(
                "rep movsq",
                "mov ecx, {tail:e}",
                "rep movsb",
                tail = in(reg) len % 8,
                inout("rcx") len / 8 => _,
                inout("rsi") src => _,
                inout("rdi") dst => _,
                options(nostack, preserves_flags)
            );
        }
        return true;
    }
    let _ = (src, dst, len);
    false
}

/// Sets `len` bytes of shared memory at `dst` to 0.
///
/// For private memory with secrets, use volatile writes instead. The compiler can remove this if
/// nothing reads the memory later.
///
/// # Safety
///
/// `[dst, dst + len)` must be mapped and writable, and must not overlap memory that this program
/// has a reference to.
pub unsafe fn zero_shared(dst: *mut u8, len: usize) {
    #[cfg(all(target_arch = "x86_64", not(any(kani, miri))))]
    if len >= MIN_STRING_LEN {
        // SAFETY: the caller guarantees the range. Rust code always runs with the direction flag
        // clear, so the instructions go upwards.
        unsafe {
            core::arch::asm!(
                "rep stosq",
                "mov ecx, {tail:e}",
                "rep stosb",
                tail = in(reg) len % 8,
                inout("rcx") len / 8 => _,
                inout("rdi") dst => _,
                in("rax") 0u64,
                options(nostack, preserves_flags)
            );
        }
        return;
    }
    for i in 0..len {
        // SAFETY: the caller guarantees the range.
        unsafe { AtomicU8::from_ptr(dst.add(i)) }.store(0, Ordering::Relaxed);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const LEN: usize = 80;

    fn pattern() -> [u8; LEN] {
        core::array::from_fn(|i| i as u8 + 1)
    }

    #[test]
    fn copies_change_just_their_range() {
        for len in 0..=LEN - 16 {
            for off in 0..8 {
                let src = pattern();
                let mut mem = src;
                let mut out = [0u8; LEN];
                // SAFETY: `off + len` is at most `LEN`.
                unsafe { read_shared(mem.as_mut_ptr().add(off), &mut out[..len]) };
                assert_eq!(out[..len], src[off..off + len]);
                assert!(out[len..].iter().all(|&b| b == 0));

                let mut mem = [0u8; LEN];
                // SAFETY: `off + len` is at most `LEN`.
                unsafe { write_shared(mem.as_mut_ptr().add(off), &src[..len]) };
                assert_eq!(mem[off..off + len], src[..len]);
                assert!(mem[..off].iter().chain(&mem[off + len..]).all(|&b| b == 0));
            }
        }
    }

    #[test]
    fn zeroing_changes_just_its_range() {
        for len in 0..=LEN - 16 {
            for off in 0..8 {
                let mut mem = pattern();
                // SAFETY: `off + len` is at most `LEN`.
                unsafe { zero_shared(mem.as_mut_ptr().add(off), len) };
                assert!(mem[off..off + len].iter().all(|&b| b == 0));
                assert_eq!(mem[..off], pattern()[..off]);
                assert_eq!(mem[off + len..], pattern()[off + len..]);
            }
        }
    }
}
