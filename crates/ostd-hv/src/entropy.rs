//! Hardware entropy helper using x86-64 `RDSEED` with bounded fallback to
//! `RDRAND`, gated by `CPUID` feature checks (`LX18`).
//!
//! Fails closed when neither instruction is advertised or retries exhaust —
//! never synthesizes predictable bytes.

/// Default bounded retry count for `RDSEED` and `RDRAND` per 64-bit word.
pub const DEFAULT_HW_RNG_RETRIES: usize = 64;

/// Abstract backend for hardware entropy queries so retry/fallback logic can
/// be unit-tested deterministically on any host.
pub trait HwRngBackend {
    /// Returns `true` if the CPU advertises `RDSEED` (`CPUID.07H:EBX[18]`).
    fn has_rdseed(&self) -> bool;

    /// Returns `true` if the CPU advertises `RDRAND` (`CPUID.01H:ECX[30]`).
    fn has_rdrand(&self) -> bool;

    /// Attempts one `RDSEED` 64-bit read.
    fn try_rdseed64(&mut self) -> Option<u64>;

    /// Attempts one `RDRAND` 64-bit read.
    fn try_rdrand64(&mut self) -> Option<u64>;
}

/// Real x86-64 `CPUID` + `RDSEED` / `RDRAND` backend.
#[derive(Clone, Copy, Debug, Default)]
pub struct X86HwRngBackend;

#[cfg(target_arch = "x86_64")]
impl HwRngBackend for X86HwRngBackend {
    fn has_rdseed(&self) -> bool {
        let max_leaf = core::arch::x86_64::__cpuid(0).eax;
        if max_leaf < 7 {
            return false;
        }
        let leaf7 = core::arch::x86_64::__cpuid_count(7, 0);
        (leaf7.ebx & (1 << 18)) != 0
    }

    fn has_rdrand(&self) -> bool {
        let max_leaf = core::arch::x86_64::__cpuid(0).eax;
        if max_leaf < 1 {
            return false;
        }
        let leaf1 = core::arch::x86_64::__cpuid(1);
        (leaf1.ecx & (1 << 30)) != 0
    }

    fn try_rdseed64(&mut self) -> Option<u64> {
        let mut val = 0u64;
        // SAFETY: Caller verified `has_rdseed()` via `CPUID.07H:EBX[18]`.
        let ok = unsafe { core::arch::x86_64::_rdseed64_step(&mut val) };
        if ok != 0 {
            Some(val)
        } else {
            None
        }
    }

    fn try_rdrand64(&mut self) -> Option<u64> {
        let mut val = 0u64;
        // SAFETY: Caller verified `has_rdrand()` via `CPUID.01H:ECX[30]`.
        let ok = unsafe { core::arch::x86_64::_rdrand64_step(&mut val) };
        if ok != 0 {
            Some(val)
        } else {
            None
        }
    }
}

#[cfg(not(target_arch = "x86_64"))]
impl HwRngBackend for X86HwRngBackend {
    fn has_rdseed(&self) -> bool {
        false
    }

    fn has_rdrand(&self) -> bool {
        false
    }

    fn try_rdseed64(&mut self) -> Option<u64> {
        None
    }

    fn try_rdrand64(&mut self) -> Option<u64> {
        None
    }
}

/// Fills `dst` using `RDSEED` (with bounded retry), falling back to `RDRAND`
/// (with bounded retry). Returns `false` and leaves no partial caller claim if
/// neither instruction is available or retries exhaust.
pub fn fill_bytes_with_backend<B: HwRngBackend>(
    backend: &mut B,
    dst: &mut [u8],
    max_retries: usize,
) -> bool {
    if dst.is_empty() {
        return true;
    }
    let use_rdseed = backend.has_rdseed();
    let use_rdrand = backend.has_rdrand();
    if !use_rdseed && !use_rdrand {
        return false;
    }
    let retries = max_retries.max(1);
    let mut offset = 0usize;
    while offset < dst.len() {
        let mut word = None;
        if use_rdseed {
            for _ in 0..retries {
                if let Some(v) = backend.try_rdseed64() {
                    word = Some(v);
                    break;
                }
                core::hint::spin_loop();
            }
        }
        if word.is_none() && use_rdrand {
            for _ in 0..retries {
                if let Some(v) = backend.try_rdrand64() {
                    word = Some(v);
                    break;
                }
                core::hint::spin_loop();
            }
        }
        let Some(v) = word else {
            dst.fill(0);
            return false;
        };
        let bytes = v.to_le_bytes();
        let take = (dst.len() - offset).min(bytes.len());
        dst[offset..offset + take].copy_from_slice(&bytes[..take]);
        offset += take;
    }
    true
}

/// Hardware entropy generator backed by `RDSEED` with bounded `RDRAND` fallback.
#[derive(Clone, Copy, Debug)]
pub struct RdseedRdrandEntropy<B: HwRngBackend = X86HwRngBackend> {
    backend: B,
    max_retries: usize,
}

impl Default for RdseedRdrandEntropy<X86HwRngBackend> {
    fn default() -> Self {
        Self::new()
    }
}

impl RdseedRdrandEntropy<X86HwRngBackend> {
    /// Constructs a new x86-64 hardware entropy source using [`DEFAULT_HW_RNG_RETRIES`].
    pub const fn new() -> Self {
        Self {
            backend: X86HwRngBackend,
            max_retries: DEFAULT_HW_RNG_RETRIES,
        }
    }
}

impl<B: HwRngBackend> RdseedRdrandEntropy<B> {
    /// Constructs an entropy source over an explicit backend and retry limit.
    pub const fn with_backend(backend: B, max_retries: usize) -> Self {
        Self {
            backend,
            max_retries,
        }
    }

    /// Fills `dst` with hardware entropy, returning `false` on unavailability or exhaustion.
    pub fn try_fill_bytes(&mut self, dst: &mut [u8]) -> bool {
        fill_bytes_with_backend(&mut self.backend, dst, self.max_retries)
    }
}

#[cfg(feature = "agent-kernel")]
impl<B: HwRngBackend> linux_abi::misc_syscalls::EntropySource for RdseedRdrandEntropy<B> {
    fn fill_bytes(
        &mut self,
        dst: &mut [u8],
        _mode: linux_abi::misc_syscalls::EntropyMode,
    ) -> Result<(), linux_abi::misc_syscalls::EntropyError> {
        if self.try_fill_bytes(dst) {
            Ok(())
        } else {
            Err(linux_abi::misc_syscalls::EntropyError::WouldBlock)
        }
    }

    fn reseed(&mut self, _seed: [u8; 32]) -> Result<(), linux_abi::Errno> {
        // Hardware entropy generator cannot be overwritten with a caller-supplied seed.
        Err(linux_abi::Errno::ENOSYS)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct MockRng {
        rdseed_cap: bool,
        rdrand_cap: bool,
        rdseed_seq: &'static [Option<u64>],
        rdrand_seq: &'static [Option<u64>],
        rdseed_idx: usize,
        rdrand_idx: usize,
    }

    impl HwRngBackend for MockRng {
        fn has_rdseed(&self) -> bool {
            self.rdseed_cap
        }

        fn has_rdrand(&self) -> bool {
            self.rdrand_cap
        }

        fn try_rdseed64(&mut self) -> Option<u64> {
            let v = self.rdseed_seq.get(self.rdseed_idx).copied().flatten();
            self.rdseed_idx += 1;
            v
        }

        fn try_rdrand64(&mut self) -> Option<u64> {
            let v = self.rdrand_seq.get(self.rdrand_idx).copied().flatten();
            self.rdrand_idx += 1;
            v
        }
    }

    #[test]
    fn rdseed_preferred_and_rdrand_fallback_and_fail_closed() {
        // 1. RDSEED succeeds after 1 transient retry without touching RDRAND.
        let mut m = MockRng {
            rdseed_cap: true,
            rdrand_cap: true,
            rdseed_seq: &[None, Some(0x1122_3344_5566_7788)],
            rdrand_seq: &[Some(0xDEAD_BEEF_DEAD_BEEF)],
            rdseed_idx: 0,
            rdrand_idx: 0,
        };
        let mut buf = [0u8; 5];
        assert!(fill_bytes_with_backend(&mut m, &mut buf, 4));
        assert_eq!(buf, 0x1122_3344_5566_7788u64.to_le_bytes()[..5]);
        assert_eq!(m.rdrand_idx, 0);

        // 2. RDSEED exhausted -> falls back to RDRAND cleanly.
        let mut m = MockRng {
            rdseed_cap: true,
            rdrand_cap: true,
            rdseed_seq: &[None, None],
            rdrand_seq: &[None, Some(0x0102_0304_0506_0708)],
            rdseed_idx: 0,
            rdrand_idx: 0,
        };
        let mut buf = [0u8; 8];
        assert!(fill_bytes_with_backend(&mut m, &mut buf, 2));
        assert_eq!(buf, 0x0102_0304_0506_0708u64.to_le_bytes());

        // 3. Neither feature advertised -> fails closed.
        let mut m = MockRng {
            rdseed_cap: false,
            rdrand_cap: false,
            rdseed_seq: &[],
            rdrand_seq: &[],
            rdseed_idx: 0,
            rdrand_idx: 0,
        };
        let mut buf = [0xAAu8; 16];
        assert!(!fill_bytes_with_backend(&mut m, &mut buf, 4));

        // 4. Both exhausted on 2nd word -> scrubs partial output and returns false.
        let mut m = MockRng {
            rdseed_cap: true,
            rdrand_cap: true,
            rdseed_seq: &[Some(0x5555_5555_5555_5555), None, None],
            rdrand_seq: &[None, None],
            rdseed_idx: 0,
            rdrand_idx: 0,
        };
        let mut buf = [0u8; 16];
        assert!(!fill_bytes_with_backend(&mut m, &mut buf, 2));
        assert_eq!(buf, [0u8; 16]);

        // 5. Zero-length fill always succeeds.
        assert!(fill_bytes_with_backend(&mut m, &mut [], 1));
    }

    #[cfg(target_arch = "x86_64")]
    #[test]
    fn host_x86_cpuid_sanity() {
        let mut rng = RdseedRdrandEntropy::new();
        let backend = X86HwRngBackend;
        if backend.has_rdseed() || backend.has_rdrand() {
            let mut out = [0u8; 16];
            assert!(rng.try_fill_bytes(&mut out));
        }
    }
}
