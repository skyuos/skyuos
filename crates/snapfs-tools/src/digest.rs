//! Deterministic logical tree `BLAKE3-128` digest helpers.
//!
//! Uses [`snapfs_core::logical_blake3_with_domain`] directly so `snapfs-tools`
//! maintains zero external crate dependencies.

use snapfs_core::{logical_blake3_with_domain, ObjectType};

const DOMAIN_FILE_CHUNK: &[u8] = b"snapfs-tools/tree/chunk/v1\0";
const DOMAIN_FILE_FINAL: &[u8] = b"snapfs-tools/tree/file-final/v1\0";
const DOMAIN_TREE_NODE: &[u8] = b"snapfs-tools/tree/node/v1\0";
const DOMAIN_TREE_ROOT: &[u8] = b"snapfs-tools/tree/root/v1\0";

/// Streaming content hasher computing a deterministic `BLAKE3-128` digest over
/// ordered `<= 4 KiB` blocks and total byte length.
#[derive(Clone, Debug)]
pub struct ContentDigest {
    acc: [u8; 16],
    next_block_idx: u64,
    total_bytes: u64,
}

impl Default for ContentDigest {
    fn default() -> Self {
        Self::new()
    }
}

impl ContentDigest {
    /// Creates a new empty [`ContentDigest`] hasher.
    pub const fn new() -> Self {
        Self {
            acc: [0u8; 16],
            next_block_idx: 0,
            total_bytes: 0,
        }
    }

    /// Feeds one exact logical block slice (`<= BLOCK_SIZE` bytes; only the
    /// final slice may be shorter than `BLOCK_SIZE`).
    pub fn update_block(&mut self, data: &[u8]) {
        let mut buf = Vec::with_capacity(16 + 8 + 4 + data.len());
        buf.extend_from_slice(&self.acc);
        buf.extend_from_slice(&self.next_block_idx.to_le_bytes());
        buf.extend_from_slice(&(data.len() as u32).to_le_bytes());
        buf.extend_from_slice(data);
        self.acc = logical_blake3_with_domain(DOMAIN_FILE_CHUNK, &buf);
        self.next_block_idx += 1;
        self.total_bytes += data.len() as u64;
    }

    /// Finalizes the streaming content digest.
    pub fn finalize(self) -> [u8; 16] {
        let mut buf = [0u8; 16 + 8];
        buf[..16].copy_from_slice(&self.acc);
        buf[16..].copy_from_slice(&self.total_bytes.to_le_bytes());
        logical_blake3_with_domain(DOMAIN_FILE_FINAL, &buf)
    }
}

/// Computes the deterministic `ContentDigest` for an in-memory byte slice
/// (used for symlink targets and small buffers).
pub fn digest_bytes(bytes: &[u8], block_size: usize) -> [u8; 16] {
    let mut hasher = ContentDigest::new();
    for chunk in bytes.chunks(block_size) {
        hasher.update_block(chunk);
    }
    hasher.finalize()
}

/// Running deterministic `BLAKE3-128` digest over an entire filesystem tree
/// walked in strict raw-byte DFS lexicographical path order.
#[derive(Clone, Debug)]
pub struct TreeDigest {
    acc: [u8; 16],
    node_count: u64,
}

impl Default for TreeDigest {
    fn default() -> Self {
        Self::new()
    }
}

impl TreeDigest {
    /// Creates a new [`TreeDigest`] accumulator.
    pub const fn new() -> Self {
        Self {
            acc: [0u8; 16],
            node_count: 0,
        }
    }

    /// Folds a single node (root, directory, regular file, or symlink) into the
    /// digest.
    pub fn push_node(
        &mut self,
        rel_path: &[u8],
        obj_type: ObjectType,
        mode: u32,
        size: u64,
        content_digest: [u8; 16],
    ) {
        let mut buf = Vec::with_capacity(16 + 1 + 4 + 8 + 16 + 4 + rel_path.len());
        buf.extend_from_slice(&self.acc);
        buf.push(obj_type.as_u8());
        buf.extend_from_slice(&mode.to_le_bytes());
        buf.extend_from_slice(&size.to_le_bytes());
        buf.extend_from_slice(&content_digest);
        buf.extend_from_slice(&(rel_path.len() as u32).to_le_bytes());
        buf.extend_from_slice(rel_path);
        self.acc = logical_blake3_with_domain(DOMAIN_TREE_NODE, &buf);
        self.node_count += 1;
    }

    /// Finalizes the tree digest.
    pub fn finalize(self) -> [u8; 16] {
        let mut buf = [0u8; 16 + 8];
        buf[..16].copy_from_slice(&self.acc);
        buf[16..].copy_from_slice(&self.node_count.to_le_bytes());
        logical_blake3_with_domain(DOMAIN_TREE_ROOT, &buf)
    }
}

/// Formats a 16-byte `BLAKE3-128` digest as lowercase hexadecimal.
pub fn format_digest_hex(digest: &[u8; 16]) -> String {
    let mut out = String::with_capacity(32);
    for b in digest {
        use std::fmt::Write;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}
