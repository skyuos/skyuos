//! Shared hypercall, shared-page, and Partition 0 ABI definitions.

#![no_std]
#![forbid(unsafe_code)]

pub mod hypercall;
pub use hypercall::*;

pub mod p0;
pub use p0::*;

#[cfg(test)]
mod tests {
    #[test]
    fn crate_smoke() {}
}

#[cfg(kani)]
mod kani_proofs {
    #[kani::proof]
    fn smoke_kani_placeholder() {
        let x: u8 = kani::any();
        kani::assume(x < 64);
        assert!(x <= 63);
    }
}
