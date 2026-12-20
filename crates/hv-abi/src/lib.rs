//! Shared hypercall, shared-page, and Partition 0 ABI definitions.

#![no_std]
#![forbid(unsafe_code)]

pub mod hypercall;
pub use hypercall::*;

#[cfg(test)]
mod tests {
    #[test]
    fn crate_smoke() {}
}
