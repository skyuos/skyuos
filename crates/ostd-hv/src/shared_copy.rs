//! Copies to and from memory that other CPUs, guests or devices can change at the same time.
//!
//! `cvm-hv`, `ostd-hv` and `p0-frame` all compile this file. Rust references and
//! `ptr::copy` must not touch such memory, because a concurrent write would be a data race. Rust's
//! atomic types need accesses of the same width on both sides, but one side can copy a byte of a
//! word that the other side copies at once. The processor allows that, so on x86-64 each access
//! here is an instruction that the compiler doesn't see.
//!
//! An aligned copy of 2, 4 or 8 bytes is a single load and store, so it never mixes an old and a
//! new value. A futex check depends on that. Longer copies can mix them.

#[cfg(any(not(target_arch = "x86_64"), kani, miri))]
use core::sync::atomic::{AtomicU8, Ordering};

/// Fills `dst` from shared memory at `src`.
///
/// # Safety
///
/// `[src, src + dst.len())` must be mapped and readable, and must not overlap `dst` or memory that
/// this program has a mutable reference to.
pub unsafe fn read_shared(src: *const u8, dst: &mut [u8]) {
    // SAFETY: the caller guarantees `src`.
    #[cfg(all(target_arch = "x86_64", not(any(kani, miri))))]
    unsafe {
        copy(src, dst.as_mut_ptr(), dst.len());
    }
    #[cfg(any(not(target_arch = "x86_64"), kani, miri))]
    for (i, byte) in dst.iter_mut().enumerate() {
        // SAFETY: the caller guarantees `src`.
        *byte = unsafe { AtomicU8::from_ptr(src.add(i).cast_mut()) }.load(Ordering::Relaxed);
    }
}

/// Copies `src` to shared memory at `dst`.
///
/// # Safety
///
/// `[dst, dst + src.len())` must be mapped and writable, and must not overlap `src` or memory that
/// this program has a reference to.
pub unsafe fn write_shared(dst: *mut u8, src: &[u8]) {
    // SAFETY: the caller guarantees `dst`.
    #[cfg(all(target_arch = "x86_64", not(any(kani, miri))))]
    unsafe {
        copy(src.as_ptr(), dst, src.len());
    }
    #[cfg(any(not(target_arch = "x86_64"), kani, miri))]
    for (i, &byte) in src.iter().enumerate() {
        // SAFETY: the caller guarantees `dst`.
        unsafe { AtomicU8::from_ptr(dst.add(i)) }.store(byte, Ordering::Relaxed);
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
    #[cfg(all(target_arch = "x86_64", not(any(kani, miri))))]
    unsafe {
        copy(src, dst, len);
    }
    #[cfg(any(not(target_arch = "x86_64"), kani, miri))]
    for i in 0..len {
        // SAFETY: the caller guarantees both ranges.
        unsafe {
            let byte = AtomicU8::from_ptr(src.add(i).cast_mut()).load(Ordering::Relaxed);
            AtomicU8::from_ptr(dst.add(i)).store(byte, Ordering::Relaxed);
        }
    }
}

/// Copies `len` bytes.
///
/// # Safety
///
/// `[src, src + len)` must be mapped and readable and `[dst, dst + len)` mapped and writable. They
/// must not overlap. Each can be shared memory, or memory to which the caller has a reference that
/// allows this.
#[cfg(all(target_arch = "x86_64", not(any(kani, miri))))]
#[inline]
unsafe fn copy(src: *const u8, dst: *mut u8, len: usize) {
    /// String instructions take a while to start.
    const MIN_STRING_LEN: usize = 32;

    /// Loads one value and stores it. `$format` is the format of the register in `asm`.
    macro_rules! copy_one {
        ($src:expr, $dst:expr, $class:ident, $format:literal) => {
            core::arch::asm!(
                concat!("mov {value", $format, "}, [{src}]"),
                concat!("mov [{dst}], {value", $format, "}"),
                src = in(reg) $src,
                dst = in(reg) $dst,
                value = out($class) _,
                options(nostack, preserves_flags)
            )
        };
    }

    // SAFETY: the caller guarantees both ranges. Rust code always runs with the direction flag
    // clear, so the string instructions go upwards.
    unsafe {
        match len {
            2 => copy_one!(src, dst, reg, ":x"),
            4 => copy_one!(src, dst, reg, ":e"),
            8 => copy_one!(src, dst, reg, ":r"),
            0..MIN_STRING_LEN => {
                for i in 0..len {
                    copy_one!(src.add(i), dst.add(i), reg_byte, "");
                }
            }
            MIN_STRING_LEN.. => core::arch::asm!(
                "rep movsq",
                "mov ecx, {tail:e}",
                "rep movsb",
                tail = in(reg) len % 8,
                inout("rcx") len / 8 => _,
                inout("rsi") src => _,
                inout("rdi") dst => _,
                options(nostack, preserves_flags)
            ),
        }
    }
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
    // SAFETY: the caller guarantees the range. Rust code always runs with the direction flag
    // clear, so the instructions go upwards.
    #[cfg(all(target_arch = "x86_64", not(any(kani, miri))))]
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
    #[cfg(any(not(target_arch = "x86_64"), kani, miri))]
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
