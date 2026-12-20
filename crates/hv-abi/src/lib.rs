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

#[cfg(test)]
mod tests {
    #[test]
    fn crate_smoke() {}
}
