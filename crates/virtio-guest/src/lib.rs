//! Pinned Virtio 1.2 split-ring guest drivers with `EVENT_IDX` support.

#![no_std]
#![forbid(unsafe_code)]

pub mod split_ring;

pub use split_ring::*;

#[cfg(test)]
mod tests {
    #[test]
    fn crate_smoke() {}
}
