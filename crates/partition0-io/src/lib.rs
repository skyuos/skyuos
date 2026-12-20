//! Partition 0 multi-tenant I/O backends, checkpoint streamer, and attestation logic.

#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

pub mod object_store;

pub use object_store::{MockObjectStore, ObjectStore, ObjectStoreError};

#[cfg(test)]
mod tests {
    #[test]
    fn crate_smoke() {}
}
