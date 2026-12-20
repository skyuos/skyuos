//! Shared hypercall, shared-page, and Partition 0 ABI definitions.

#![no_std]
#![forbid(unsafe_code)]

pub mod arena;
pub mod hypercall;
pub mod shared;
pub mod snap_ctrl;

pub use arena::*;
pub use hypercall::*;
pub use shared::*;
pub use snap_ctrl::*;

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
