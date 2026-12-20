//! Fixed-capacity, array-backed Clock replacement block cache (`docs/skyuos-design.md` §5).
//!
//! All backing storage (slot metadata, 4 KiB block buffers, free-slot stack, and the
//! open-addressed lookup table) is allocated once in [`BlockCache::new`]. Lookups,
//! updates, pins, invalidations, and evictions perform zero post-initialization heap
//! allocations and use no `unsafe` code.

use alloc::boxed::Box;
use alloc::vec::Vec;
use core::fmt;
use core::iter::FusedIterator;

use crate::blkptr::{BlkPtr, Compression};
use crate::types::{BlockId, BLOCK_SIZE};

/// Errors returned by [`BlockCache`] operations.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub enum CacheError {
    /// Requested cache capacity was zero.
    ZeroCapacity,
    /// Cache is full and every resident slot is currently pinned.
    CacheFullAllPinned,
    /// Requested block is not currently present in the cache.
    NotFound(BlockId),
    /// Pin count for the block reached `u32::MAX` and cannot be incremented further.
    AlreadyPinned(BlockId),
    /// Attempted to unpin a block whose pin count is zero.
    NotPinned(BlockId),
    /// Attempted to invalidate a block whose pin count is nonzero.
    EntryPinned(BlockId),
    /// Evicting the selected dirty victim requires a writeback buffer (`evicted_dirty_out`).
    NeedsWriteback(BlockId),
}

impl fmt::Display for CacheError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ZeroCapacity => f.write_str("block cache capacity must be nonzero"),
            Self::CacheFullAllPinned => {
                f.write_str("block cache is full and all entries are pinned")
            }
            Self::NotFound(key) => write!(f, "block {key:?} not found in cache"),
            Self::AlreadyPinned(key) => write!(f, "block {key:?} pin count overflow"),
            Self::NotPinned(key) => write!(f, "block {key:?} is not pinned"),
            Self::EntryPinned(key) => {
                write!(f, "block {key:?} is pinned and cannot be invalidated")
            }
            Self::NeedsWriteback(key) => {
                write!(
                    f,
                    "dirty block {key:?} requires writeback buffer before eviction"
                )
            }
        }
    }
}

/// Metadata describing an entry evicted during [`BlockCache::insert`].
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub struct EvictedEntry {
    /// Logical block offset that was evicted from the cache.
    pub key: BlockId,
    /// Whether the evicted block carried unsaved modifications.
    pub dirty: bool,
}

/// Cache activity counters tracked by [`BlockCache`].
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct CacheStats {
    /// Number of lookups that found a resident block.
    pub hits: u64,
    /// Number of lookups that missed the cache.
    pub misses: u64,
    /// Number of resident entries evicted by Clock replacement.
    pub evictions: u64,
}

/// Physical provenance metadata binding a decoded cached block to the
/// [`BlkPtr`] fields that authenticated it when loaded from disk.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub struct BlockProvenance {
    /// Truncated BLAKE3-128 digest of the stored physical payload.
    pub phys_blake3: [u8; 16],
    /// Stored physical length in 512-byte sectors.
    pub phys_len_sectors: u16,
    /// Compression algorithm used to decode the stored payload.
    pub compression: Compression,
}

impl BlockProvenance {
    /// Extracts provenance metadata from `bp`.
    #[inline]
    pub const fn from_blkptr(bp: &BlkPtr) -> Self {
        Self {
            phys_blake3: bp.phys_blake3,
            phys_len_sectors: bp.phys_len_sectors,
            compression: bp.compression,
        }
    }
}

#[derive(Copy, Clone, Debug, Default)]
struct SlotMeta {
    key: Option<BlockId>,
    ref_bit: bool,
    dirty: bool,
    pin_count: u32,
    verified: Option<BlockProvenance>,
}

/// Iterator over the [`BlockId`]s of all dirty entries currently held in a [`BlockCache`].
pub struct DirtyKeys<'a> {
    meta: &'a [SlotMeta],
    index: usize,
}

impl Iterator for DirtyKeys<'_> {
    type Item = BlockId;

    fn next(&mut self) -> Option<Self::Item> {
        while self.index < self.meta.len() {
            let slot = &self.meta[self.index];
            self.index += 1;
            if slot.dirty {
                if let Some(key) = slot.key {
                    return Some(key);
                }
            }
        }
        None
    }
}

impl FusedIterator for DirtyKeys<'_> {}

/// Fixed-capacity direct block cache with second-chance Clock replacement.
///
/// The cache stores `capacity` 4 KiB blocks in flat boxed slices allocated once at
/// construction time and indexes them with a fixed-size open-addressed hash table
/// (load factor strictly `<= 0.5`, using backward-shift deletion).
pub struct BlockCache {
    meta: Box<[SlotMeta]>,
    blocks: Box<[[u8; BLOCK_SIZE]]>,
    free_stack: Box<[u32]>,
    free_len: usize,
    table: Box<[u32]>,
    table_mask: usize,
    hand: usize,
    len: usize,
    pinned_entries: usize,
    stats: CacheStats,
}

impl BlockCache {
    /// Allocates a new block cache with space for exactly `capacity` 4 KiB blocks.
    ///
    /// Returns [`CacheError::ZeroCapacity`] if `capacity == 0`.
    ///
    /// # Panics
    ///
    /// Panics if `capacity` exceeds `u32::MAX - 1` or if the power-of-two hash table
    /// size overflows `usize`.
    pub fn new(capacity: usize) -> Result<Self, CacheError> {
        if capacity == 0 {
            return Err(CacheError::ZeroCapacity);
        }
        assert!(
            capacity < u32::MAX as usize,
            "block cache capacity must fit in u32 slot index + 1"
        );

        let table_len = capacity
            .checked_mul(2)
            .and_then(usize::checked_next_power_of_two)
            .expect("block cache hash table length overflow");

        let mut meta_vec = Vec::with_capacity(capacity);
        meta_vec.resize_with(capacity, SlotMeta::default);

        let mut blocks_vec = Vec::with_capacity(capacity);
        blocks_vec.resize_with(capacity, || [0u8; BLOCK_SIZE]);

        let mut free_vec = Vec::with_capacity(capacity);
        for slot in (0..capacity).rev() {
            free_vec.push(slot as u32);
        }

        let table_vec = alloc::vec![0u32; table_len];

        Ok(Self {
            meta: meta_vec.into_boxed_slice(),
            blocks: blocks_vec.into_boxed_slice(),
            free_stack: free_vec.into_boxed_slice(),
            free_len: capacity,
            table: table_vec.into_boxed_slice(),
            table_mask: table_len - 1,
            hand: 0,
            len: 0,
            pinned_entries: 0,
            stats: CacheStats::default(),
        })
    }

    /// Returns the maximum number of 4 KiB blocks this cache can hold.
    #[inline]
    pub fn capacity(&self) -> usize {
        self.meta.len()
    }

    /// Returns the number of resident blocks currently in the cache.
    #[inline]
    pub fn len(&self) -> usize {
        self.len
    }

    /// Returns `true` if no blocks are currently cached.
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Returns `true` if `key` is currently resident in the cache.
    ///
    /// This inspection does not update `ref_bit` or hit/miss statistics.
    #[inline]
    pub fn contains(&self, key: BlockId) -> bool {
        self.find_entry(key).is_some()
    }

    /// Returns a shared reference to the cached block for `key`, setting `ref_bit`.
    ///
    /// Updates `hits` or `misses` in [`Self::stats`].
    pub fn get(&mut self, key: BlockId) -> Option<&[u8; BLOCK_SIZE]> {
        let Some((_, slot)) = self.find_entry(key) else {
            self.stats.misses += 1;
            return None;
        };
        self.stats.hits += 1;
        self.meta[slot].ref_bit = true;
        Some(&self.blocks[slot])
    }

    /// Returns a shared reference to the cached block for `key` only if it is
    /// resident and its stored provenance matches `provenance` exactly.
    ///
    /// Entries inserted without provenance (via [`Self::insert`]), invalidated
    /// by mutation (via [`Self::get_mut_dirty`]), or carrying different
    /// provenance are treated as cache misses without touching `ref_bit`.
    /// Updates `hits` or `misses` in [`Self::stats`].
    pub fn get_verified(
        &mut self,
        key: BlockId,
        provenance: BlockProvenance,
    ) -> Option<&[u8; BLOCK_SIZE]> {
        let Some((_, slot)) = self.find_entry(key) else {
            self.stats.misses += 1;
            return None;
        };
        if self.meta[slot].verified != Some(provenance) {
            self.stats.misses += 1;
            return None;
        }
        self.stats.hits += 1;
        self.meta[slot].ref_bit = true;
        Some(&self.blocks[slot])
    }

    /// Returns a mutable reference to the cached block for `key`, marking it both
    /// recently referenced and dirty and clearing any verified provenance.
    ///
    /// Updates `hits` or `misses` in [`Self::stats`].
    pub fn get_mut_dirty(&mut self, key: BlockId) -> Option<&mut [u8; BLOCK_SIZE]> {
        let Some((_, slot)) = self.find_entry(key) else {
            self.stats.misses += 1;
            return None;
        };
        self.stats.hits += 1;
        let meta = &mut self.meta[slot];
        meta.ref_bit = true;
        meta.dirty = true;
        meta.verified = None;
        Some(&mut self.blocks[slot])
    }

    /// Increments the pin count for `key`, sets `ref_bit`, and returns a reference to its data.
    ///
    /// Multiple concurrent pins are supported on the same block. Returns
    /// [`CacheError::NotFound`] if `key` is absent or [`CacheError::AlreadyPinned`] if
    /// `pin_count` would overflow `u32::MAX`.
    pub fn pin(&mut self, key: BlockId) -> Result<&[u8; BLOCK_SIZE], CacheError> {
        let Some((_, slot)) = self.find_entry(key) else {
            self.stats.misses += 1;
            return Err(CacheError::NotFound(key));
        };
        let meta = &mut self.meta[slot];
        let new_count = meta
            .pin_count
            .checked_add(1)
            .ok_or(CacheError::AlreadyPinned(key))?;
        self.stats.hits += 1;
        if meta.pin_count == 0 {
            self.pinned_entries += 1;
        }
        meta.pin_count = new_count;
        meta.ref_bit = true;
        Ok(&self.blocks[slot])
    }

    /// Decrements the pin count for `key`.
    ///
    /// Returns [`CacheError::NotFound`] if `key` is absent or [`CacheError::NotPinned`]
    /// if its pin count is already zero.
    pub fn unpin(&mut self, key: BlockId) -> Result<(), CacheError> {
        let (_, slot) = self.find_entry(key).ok_or(CacheError::NotFound(key))?;
        let meta = &mut self.meta[slot];
        if meta.pin_count == 0 {
            return Err(CacheError::NotPinned(key));
        }
        meta.pin_count -= 1;
        if meta.pin_count == 0 {
            self.pinned_entries -= 1;
        }
        Ok(())
    }

    /// Clears the dirty flag for `key`.
    ///
    /// Returns [`CacheError::NotFound`] if `key` is not resident.
    pub fn mark_clean(&mut self, key: BlockId) -> Result<(), CacheError> {
        let (_, slot) = self.find_entry(key).ok_or(CacheError::NotFound(key))?;
        self.meta[slot].dirty = false;
        Ok(())
    }

    /// Returns `true` if `key` is resident and marked dirty.
    #[inline]
    pub fn is_dirty(&self, key: BlockId) -> bool {
        self.find_entry(key)
            .is_some_and(|(_, slot)| self.meta[slot].dirty)
    }

    /// Returns the current pin count for `key`, or `0` if it is not resident.
    #[inline]
    pub fn pin_count(&self, key: BlockId) -> u32 {
        self.find_entry(key)
            .map_or(0, |(_, slot)| self.meta[slot].pin_count)
    }

    /// Inserts or updates `key` with `data` and dirty status `dirty`.
    ///
    /// - If `key` is already cached, overwrites its data, ORs `dirty` into its existing
    ///   dirty bit, sets `ref_bit = true`, clears any verified provenance, and returns
    ///   `Ok(None)`.
    /// - If a free slot is available, stores the block there and returns `Ok(None)`.
    /// - Otherwise checks the next unpinned Clock victim starting at the current hand. If
    ///   every slot is pinned, returns [`CacheError::CacheFullAllPinned`] without altering
    ///   cache state or `ref_bit`s. If the selected victim is dirty and `evicted_dirty_out`
    ///   is `None`, returns [`CacheError::NeedsWriteback`] without modifying `self.hand`,
    ///   any `ref_bit`, slot metadata, index entries, or stats. When an unpinned victim is
    ///   evicted, its 4 KiB payload is copied into `evicted_dirty_out` only if the victim
    ///   is dirty, and its metadata is returned as `Ok(Some(EvictedEntry { key, dirty }))`.
    pub fn insert(
        &mut self,
        key: BlockId,
        data: &[u8; BLOCK_SIZE],
        dirty: bool,
        evicted_dirty_out: Option<&mut [u8; BLOCK_SIZE]>,
    ) -> Result<Option<EvictedEntry>, CacheError> {
        self.insert_inner(key, data, dirty, None, evicted_dirty_out)
    }

    /// Inserts or updates a clean block `key` bound to `provenance`.
    ///
    /// If `key` is already resident and marked dirty, returns
    /// [`CacheError::NeedsWriteback`] without modifying the dirty block or its
    /// metadata. Otherwise behaves like [`Self::insert`] with `dirty = false`
    /// and records `Some(provenance)`.
    pub(crate) fn insert_verified(
        &mut self,
        key: BlockId,
        data: &[u8; BLOCK_SIZE],
        provenance: BlockProvenance,
        evicted_dirty_out: Option<&mut [u8; BLOCK_SIZE]>,
    ) -> Result<Option<EvictedEntry>, CacheError> {
        self.insert_inner(key, data, false, Some(provenance), evicted_dirty_out)
    }

    fn insert_inner(
        &mut self,
        key: BlockId,
        data: &[u8; BLOCK_SIZE],
        dirty: bool,
        verified: Option<BlockProvenance>,
        evicted_dirty_out: Option<&mut [u8; BLOCK_SIZE]>,
    ) -> Result<Option<EvictedEntry>, CacheError> {
        if let Some((_, slot)) = self.find_entry(key) {
            if verified.is_some() && self.meta[slot].dirty {
                return Err(CacheError::NeedsWriteback(key));
            }
            self.blocks[slot].copy_from_slice(data);
            let meta = &mut self.meta[slot];
            meta.dirty |= dirty;
            meta.ref_bit = true;
            meta.verified = verified;
            return Ok(None);
        }

        if let Some(slot) = self.pop_free_slot() {
            self.blocks[slot].copy_from_slice(data);
            self.meta[slot] = SlotMeta {
                key: Some(key),
                ref_bit: true,
                dirty,
                pin_count: 0,
                verified,
            };
            self.table_insert(key, slot);
            self.len += 1;
            return Ok(None);
        }

        if self.pinned_entries == self.capacity() {
            return Err(CacheError::CacheFullAllPinned);
        }

        let candidate = self.peek_victim();
        let victim_key = self.meta[candidate]
            .key
            .expect("full cache slot must have a key");
        let victim_dirty = self.meta[candidate].dirty;
        if victim_dirty && evicted_dirty_out.is_none() {
            return Err(CacheError::NeedsWriteback(victim_key));
        }

        let victim = self.select_victim();
        debug_assert_eq!(victim, candidate);
        if victim_dirty {
            if let Some(out) = evicted_dirty_out {
                out.copy_from_slice(&self.blocks[victim]);
            }
        }

        let (victim_table_idx, _) = self
            .find_entry(victim_key)
            .expect("resident victim must exist in hash table");
        self.table_remove_at(victim_table_idx);

        self.blocks[victim].copy_from_slice(data);
        self.meta[victim] = SlotMeta {
            key: Some(key),
            ref_bit: true,
            dirty,
            pin_count: 0,
            verified,
        };
        self.table_insert(key, victim);
        self.stats.evictions += 1;

        Ok(Some(EvictedEntry {
            key: victim_key,
            dirty: victim_dirty,
        }))
    }

    /// Returns an iterator yielding the [`BlockId`] of every dirty entry in the cache.
    pub fn dirty_keys(&self) -> DirtyKeys<'_> {
        DirtyKeys {
            meta: &self.meta,
            index: 0,
        }
    }

    /// Removes `key` from the cache if it is not pinned.
    ///
    /// Uses backward-shift deletion to preserve open-addressed probe chains without
    /// tombstones. Returns [`CacheError::NotFound`] if absent or [`CacheError::EntryPinned`]
    /// if `pin_count > 0`.
    pub fn invalidate(&mut self, key: BlockId) -> Result<(), CacheError> {
        let (table_idx, slot) = self.find_entry(key).ok_or(CacheError::NotFound(key))?;
        if self.meta[slot].pin_count > 0 {
            return Err(CacheError::EntryPinned(key));
        }

        self.table_remove_at(table_idx);
        self.meta[slot] = SlotMeta::default();
        self.push_free_slot(slot);
        self.len -= 1;
        Ok(())
    }

    /// Drops all unpinned entries while preserving pinned entries and index invariants.
    pub fn clear_unpinned(&mut self) {
        self.table.fill(0);
        self.free_len = 0;
        let mut remaining = 0usize;

        for slot in (0..self.capacity()).rev() {
            if self.meta[slot].pin_count > 0 {
                if let Some(key) = self.meta[slot].key {
                    self.table_insert(key, slot);
                    remaining += 1;
                    continue;
                }
            }
            self.meta[slot] = SlotMeta::default();
            self.push_free_slot(slot);
        }

        self.len = remaining;
    }

    /// Returns current cache hit, miss, and eviction counters.
    #[inline]
    pub fn stats(&self) -> CacheStats {
        self.stats
    }

    /// Resets all cache statistics counters to zero.
    #[inline]
    pub fn reset_stats(&mut self) {
        self.stats = CacheStats::default();
    }

    fn peek_victim(&self) -> usize {
        let cap = self.capacity();
        let mut first_unpinned = None;
        for step in 0..cap {
            let idx = (self.hand + step) % cap;
            let meta = &self.meta[idx];
            if meta.pin_count == 0 {
                if !meta.ref_bit {
                    return idx;
                }
                if first_unpinned.is_none() {
                    first_unpinned = Some(idx);
                }
            }
        }
        first_unpinned.expect("at least one slot must be unpinned before peeking victim")
    }

    fn select_victim(&mut self) -> usize {
        let cap = self.capacity();
        let mut idx = self.hand;
        loop {
            let meta = &mut self.meta[idx];
            if meta.pin_count == 0 {
                if meta.ref_bit {
                    meta.ref_bit = false;
                } else {
                    self.hand = (idx + 1) % cap;
                    return idx;
                }
            }
            idx = (idx + 1) % cap;
        }
    }

    #[inline]
    fn pop_free_slot(&mut self) -> Option<usize> {
        if self.free_len == 0 {
            return None;
        }
        self.free_len -= 1;
        Some(self.free_stack[self.free_len] as usize)
    }

    #[inline]
    fn push_free_slot(&mut self, slot: usize) {
        self.free_stack[self.free_len] = slot as u32;
        self.free_len += 1;
    }

    #[inline]
    fn hash_index(&self, key: BlockId) -> usize {
        // SplitMix64 finalizer spreads sequential and power-of-two-strided block IDs.
        let mut x = key.get();
        x = (x ^ (x >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        x = (x ^ (x >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        x ^= x >> 31;
        (x as usize) & self.table_mask
    }

    fn find_entry(&self, key: BlockId) -> Option<(usize, usize)> {
        let mut idx = self.hash_index(key);
        loop {
            let entry = self.table[idx];
            if entry == 0 {
                return None;
            }
            let slot = (entry - 1) as usize;
            if self.meta[slot].key == Some(key) {
                return Some((idx, slot));
            }
            idx = (idx + 1) & self.table_mask;
        }
    }

    fn table_insert(&mut self, key: BlockId, slot: usize) {
        let encoded = (slot as u32) + 1;
        let mut idx = self.hash_index(key);
        while self.table[idx] != 0 {
            idx = (idx + 1) & self.table_mask;
        }
        self.table[idx] = encoded;
    }

    fn table_remove_at(&mut self, start_idx: usize) {
        let mut hole = start_idx;
        let mut probe = (hole + 1) & self.table_mask;
        loop {
            let entry = self.table[probe];
            if entry == 0 {
                self.table[hole] = 0;
                break;
            }
            let slot = (entry - 1) as usize;
            let ideal = self.hash_index(
                self.meta[slot]
                    .key
                    .expect("occupied hash table entry must reference a resident slot"),
            );
            let dist_to_hole = hole.wrapping_sub(ideal) & self.table_mask;
            let dist_to_probe = probe.wrapping_sub(ideal) & self.table_mask;
            if dist_to_hole < dist_to_probe {
                self.table[hole] = entry;
                hole = probe;
            }
            probe = (probe + 1) & self.table_mask;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::collections::BTreeMap;
    use alloc::collections::BTreeSet;
    use alloc::vec::Vec;

    fn pattern_block(seed: u64) -> [u8; BLOCK_SIZE] {
        let mut buf = [0u8; BLOCK_SIZE];
        let bytes = seed.to_le_bytes();
        for (i, b) in buf.iter_mut().enumerate() {
            *b = bytes[i % bytes.len()] ^ (i as u8);
        }
        buf
    }

    fn assert_invariants(cache: &BlockCache) {
        assert_eq!(cache.len + cache.free_len, cache.capacity());

        let mut seen_slots = BTreeSet::new();
        for &slot_u32 in &cache.free_stack[..cache.free_len] {
            let slot = slot_u32 as usize;
            assert!(slot < cache.capacity());
            assert!(seen_slots.insert(slot));
            let meta = cache.meta[slot];
            assert!(meta.key.is_none());
            assert!(!meta.dirty);
            assert_eq!(meta.pin_count, 0);
        }

        let mut occupied = 0usize;
        let mut pinned = 0usize;
        for (slot, meta) in cache.meta.iter().enumerate() {
            if let Some(key) = meta.key {
                occupied += 1;
                if meta.pin_count > 0 {
                    pinned += 1;
                }
                assert!(seen_slots.insert(slot));
                let found = cache
                    .find_entry(key)
                    .expect("occupied slot missing from index");
                assert_eq!(found.1, slot);
            } else {
                assert!(seen_slots.contains(&slot));
            }
        }
        assert_eq!(occupied, cache.len);
        assert_eq!(pinned, cache.pinned_entries);

        let mut table_entries = 0usize;
        for &entry in cache.table.iter() {
            if entry != 0 {
                table_entries += 1;
                let slot = (entry - 1) as usize;
                assert!(cache.meta[slot].key.is_some());
            }
        }
        assert_eq!(table_entries, cache.len);
    }

    fn find_colliding_keys(cache: &BlockCache, bucket: usize, count: usize) -> Vec<BlockId> {
        let mut keys = Vec::with_capacity(count);
        let mut raw = 1u64;
        while keys.len() < count {
            let key = BlockId::new(raw);
            if cache.hash_index(key) == bucket {
                keys.push(key);
            }
            raw += 1;
        }
        keys
    }

    #[test]
    fn zero_capacity_is_rejected() {
        assert_eq!(BlockCache::new(0).err(), Some(CacheError::ZeroCapacity));
    }

    #[test]
    fn insert_hit_miss_update_and_invalidate() {
        let mut cache = BlockCache::new(4).unwrap();
        assert_eq!(cache.capacity(), 4);
        assert_eq!(cache.len(), 0);
        assert!(cache.is_empty());

        let k1 = BlockId::new(10);
        let k2 = BlockId::new(20);
        let b1 = pattern_block(1);
        let b1_updated = pattern_block(101);
        let b2 = pattern_block(2);

        assert!(!cache.contains(k1));
        assert!(cache.get(k1).is_none());
        assert_eq!(
            cache.stats(),
            CacheStats {
                hits: 0,
                misses: 1,
                evictions: 0
            }
        );

        assert_eq!(cache.insert(k1, &b1, false, None).unwrap(), None);
        assert_eq!(cache.insert(k2, &b2, true, None).unwrap(), None);
        assert_eq!(cache.len(), 2);
        assert!(!cache.is_empty());
        assert!(cache.contains(k1));
        assert!(!cache.is_dirty(k1));
        assert!(cache.is_dirty(k2));

        assert_eq!(cache.get(k1), Some(&b1));
        assert_eq!(
            cache.stats(),
            CacheStats {
                hits: 1,
                misses: 1,
                evictions: 0
            }
        );

        // Updating an existing clean key with dirty=true marks it dirty and keeps len unchanged.
        assert_eq!(cache.insert(k1, &b1_updated, true, None).unwrap(), None);
        assert_eq!(cache.len(), 2);
        assert!(cache.is_dirty(k1));
        assert_eq!(cache.get(k1), Some(&b1_updated));

        // Updating an existing dirty key with dirty=false preserves the dirty bit.
        assert_eq!(cache.insert(k1, &b1, false, None).unwrap(), None);
        assert!(cache.is_dirty(k1));

        // Invalidating missing key fails cleanly.
        assert_eq!(
            cache.invalidate(BlockId::new(999)),
            Err(CacheError::NotFound(BlockId::new(999)))
        );

        // Invalidating k1 removes it and allows re-insertion.
        cache.invalidate(k1).unwrap();
        assert_eq!(cache.len(), 1);
        assert!(!cache.contains(k1));
        assert!(cache.get(k1).is_none());
        assert_invariants(&cache);

        cache.reset_stats();
        assert_eq!(cache.stats(), CacheStats::default());
    }

    #[test]
    fn hash_collision_and_backward_shift_deletion_wraparound() {
        let mut cache = BlockCache::new(8).unwrap();
        let last_bucket = cache.table_mask;
        let colliding = find_colliding_keys(&cache, last_bucket, 5);
        let neighbor = find_colliding_keys(&cache, 0, 2);

        // Insert colliding chain that wraps from `table_mask` into indices 0, 1, 2, 3.
        for (i, &k) in colliding.iter().enumerate() {
            cache
                .insert(k, &pattern_block(i as u64 + 1), false, None)
                .unwrap();
        }
        // Mix in keys whose ideal bucket is `0` (strictly inside the wrapped probe chain).
        for (i, &k) in neighbor.iter().enumerate() {
            cache
                .insert(k, &pattern_block(100 + i as u64), false, None)
                .unwrap();
        }
        assert_invariants(&cache);

        // Delete head, middle, and wrapped entries in adversarial order.
        for &rm in &[colliding[0], neighbor[0], colliding[2], colliding[1]] {
            cache.invalidate(rm).unwrap();
            assert!(!cache.contains(rm));
            assert_invariants(&cache);
        }

        // Remaining keys must still resolve with intact payloads.
        assert_eq!(cache.get(colliding[3]), Some(&pattern_block(4)));
        assert_eq!(cache.get(colliding[4]), Some(&pattern_block(5)));
        assert_eq!(cache.get(neighbor[1]), Some(&pattern_block(101)));

        // Re-insert removed keys and stress repeated invalidate cycles.
        for (i, &k) in colliding.iter().enumerate() {
            cache
                .insert(k, &pattern_block(200 + i as u64), false, None)
                .unwrap();
            assert_invariants(&cache);
        }
        for &k in &colliding {
            cache.invalidate(k).unwrap();
            assert_invariants(&cache);
        }
    }

    #[test]
    fn clock_eviction_order_respects_second_chance() {
        let mut cache = BlockCache::new(3).unwrap();
        let (a, b, c, d, e) = (
            BlockId::new(1),
            BlockId::new(2),
            BlockId::new(3),
            BlockId::new(4),
            BlockId::new(5),
        );

        // Fills slots 0=A, 1=B, 2=C, all with ref_bit=true, hand=0.
        assert_eq!(
            cache.insert(a, &pattern_block(1), false, None).unwrap(),
            None
        );
        assert_eq!(
            cache.insert(b, &pattern_block(2), false, None).unwrap(),
            None
        );
        assert_eq!(
            cache.insert(c, &pattern_block(3), false, None).unwrap(),
            None
        );

        // First eviction clears ref_bit on A, B, C, then evicts A (slot 0); hand moves to 1.
        let ev1 = cache.insert(d, &pattern_block(4), false, None).unwrap();
        assert_eq!(
            ev1,
            Some(EvictedEntry {
                key: a,
                dirty: false
            })
        );
        assert!(!cache.contains(a));
        assert!(cache.contains(d));

        // State: [D(ref=1), B(ref=0), C(ref=0)], hand=1.
        // Touch B so it receives a second chance; C should be evicted instead of B.
        assert_eq!(cache.get(b), Some(&pattern_block(2)));
        let ev2 = cache.insert(e, &pattern_block(5), false, None).unwrap();
        assert_eq!(
            ev2,
            Some(EvictedEntry {
                key: c,
                dirty: false
            })
        );
        assert!(cache.contains(b));
        assert!(cache.contains(d));
        assert!(cache.contains(e));
        assert_eq!(cache.stats().evictions, 2);
        assert_invariants(&cache);
    }

    #[test]
    fn pinned_entries_block_eviction_and_invalidation() {
        let mut cache = BlockCache::new(3).unwrap();
        let (a, b, c, d) = (
            BlockId::new(1),
            BlockId::new(2),
            BlockId::new(3),
            BlockId::new(4),
        );

        cache.insert(a, &pattern_block(1), false, None).unwrap();
        cache.insert(b, &pattern_block(2), false, None).unwrap();
        cache.insert(c, &pattern_block(3), false, None).unwrap();

        // Support multiple concurrent pins on the same block.
        assert_eq!(cache.pin(a).unwrap(), &pattern_block(1));
        assert_eq!(cache.pin(a).unwrap(), &pattern_block(1));
        assert_eq!(cache.pin_count(a), 2);
        assert_eq!(cache.invalidate(a), Err(CacheError::EntryPinned(a)));

        cache.pin(b).unwrap();
        cache.pin(c).unwrap();
        assert_eq!(
            cache.pin(BlockId::new(99)),
            Err(CacheError::NotFound(BlockId::new(99)))
        );
        assert_eq!(
            cache.unpin(BlockId::new(99)),
            Err(CacheError::NotFound(BlockId::new(99)))
        );

        // All slots pinned -> eviction fails without modifying cache contents.
        assert_eq!(
            cache.insert(d, &pattern_block(4), false, None),
            Err(CacheError::CacheFullAllPinned)
        );
        assert_eq!(cache.len(), 3);
        assert!(cache.contains(a) && cache.contains(b) && cache.contains(c));
        assert!(!cache.contains(d));
        assert_eq!(cache.stats().evictions, 0);

        // Unpinning A only once leaves pin_count=1, so A is still protected; unpin B instead.
        cache.unpin(a).unwrap();
        assert_eq!(cache.pin_count(a), 1);
        cache.unpin(b).unwrap();
        assert_eq!(cache.pin_count(b), 0);
        assert_eq!(cache.unpin(b), Err(CacheError::NotPinned(b)));

        // Only B is unpinned, so B must be evicted even though hand starts at A.
        let ev = cache.insert(d, &pattern_block(4), false, None).unwrap();
        assert_eq!(
            ev,
            Some(EvictedEntry {
                key: b,
                dirty: false
            })
        );
        assert!(cache.contains(a) && cache.contains(c) && cache.contains(d));
        assert_invariants(&cache);

        // clear_unpinned removes D while preserving pinned A and C.
        cache.clear_unpinned();
        assert_eq!(cache.len(), 2);
        assert!(cache.contains(a) && cache.contains(c));
        assert!(!cache.contains(d));
        assert_invariants(&cache);
    }

    #[test]
    fn dirty_tracking_and_eviction_buffer_preservation() {
        let mut cache = BlockCache::new(2).unwrap();
        let (k1, k2, k3) = (BlockId::new(10), BlockId::new(20), BlockId::new(30));

        cache.insert(k1, &pattern_block(10), false, None).unwrap();
        cache.insert(k2, &pattern_block(20), false, None).unwrap();

        let modified = pattern_block(777);
        cache.get_mut_dirty(k1).unwrap().copy_from_slice(&modified);
        assert!(cache.is_dirty(k1));
        assert!(!cache.is_dirty(k2));

        let dirty: BTreeSet<BlockId> = cache.dirty_keys().collect();
        assert_eq!(dirty, BTreeSet::from([k1]));

        // Evicting dirty k1 copies its modified contents into evicted_buf.
        let mut evicted_buf = [0u8; BLOCK_SIZE];
        let ev = cache
            .insert(k3, &pattern_block(30), true, Some(&mut evicted_buf))
            .unwrap();
        assert_eq!(
            ev,
            Some(EvictedEntry {
                key: k1,
                dirty: true
            })
        );
        assert_eq!(evicted_buf, modified);

        // mark_clean clears dirty status and removes key from dirty_keys().
        assert!(cache.is_dirty(k3));
        cache.mark_clean(k3).unwrap();
        assert!(!cache.is_dirty(k3));
        assert!(cache.dirty_keys().next().is_none());
        assert_eq!(cache.mark_clean(k1), Err(CacheError::NotFound(k1)));
        assert_invariants(&cache);
    }

    #[test]
    fn verified_provenance_lifecycle() {
        let mut cache = BlockCache::new(2).unwrap();
        let k = BlockId::new(42);
        let data = pattern_block(42);
        let prov = BlockProvenance {
            phys_blake3: [0x11; 16],
            phys_len_sectors: 4,
            compression: Compression::Lz4,
        };
        let other_prov = BlockProvenance {
            phys_blake3: [0x22; 16],
            phys_len_sectors: 4,
            compression: Compression::Lz4,
        };

        // Insert without provenance -> get_verified misses.
        cache.insert(k, &data, false, None).unwrap();
        assert_eq!(cache.get_verified(k, prov), None);

        // insert_verified binds provenance to clean slot.
        cache.insert_verified(k, &data, prov, None).unwrap();
        assert_eq!(cache.get_verified(k, prov), Some(&data));
        assert_eq!(cache.get_verified(k, other_prov), None);

        // get_mut_dirty clears provenance and makes insert_verified refuse overwrite.
        let modified = pattern_block(99);
        cache.get_mut_dirty(k).unwrap().copy_from_slice(&modified);
        assert_eq!(cache.get_verified(k, prov), None);
        assert_eq!(
            cache.insert_verified(k, &data, prov, None),
            Err(CacheError::NeedsWriteback(k))
        );
        assert!(cache.is_dirty(k));
        assert_eq!(cache.get(k), Some(&modified));

        // Regular insert clears provenance even on a clean slot.
        cache.mark_clean(k).unwrap();
        cache.insert_verified(k, &data, prov, None).unwrap();
        assert_eq!(cache.get_verified(k, prov), Some(&data));
        cache.insert(k, &modified, false, None).unwrap();
        assert_eq!(cache.get_verified(k, prov), None);
        assert_invariants(&cache);
    }

    #[test]
    fn dirty_eviction_without_buffer_returns_needs_writeback_without_mutating() {
        let mut cache = BlockCache::new(1).unwrap();
        let (a, b) = (BlockId::new(10), BlockId::new(20));

        cache.insert(a, &pattern_block(10), false, None).unwrap();
        let modified = pattern_block(4242);
        cache.get_mut_dirty(a).unwrap().copy_from_slice(&modified);

        // Attempting to evict dirty A without a writeback buffer fails atomically.
        let before_stats = cache.stats();
        let before_hand = cache.hand;
        let before_ref = cache.meta[0].ref_bit;
        assert_eq!(
            cache.insert(b, &pattern_block(20), false, None),
            Err(CacheError::NeedsWriteback(a))
        );
        assert_eq!(cache.len(), 1);
        assert!(cache.contains(a));
        assert!(!cache.contains(b));
        assert!(cache.is_dirty(a));
        assert_eq!(cache.stats(), before_stats);
        assert_eq!(cache.hand, before_hand);
        assert_eq!(cache.meta[0].ref_bit, before_ref);
        assert_eq!(cache.get(a), Some(&modified));
        assert_invariants(&cache);

        // Retrying with a writeback buffer succeeds and preserves A's modified bytes.
        let mut evicted_buf = [0u8; BLOCK_SIZE];
        let ev = cache
            .insert(b, &pattern_block(20), false, Some(&mut evicted_buf))
            .unwrap();
        assert_eq!(
            ev,
            Some(EvictedEntry {
                key: a,
                dirty: true
            })
        );
        assert_eq!(evicted_buf, modified);
        assert!(!cache.contains(a));
        assert_eq!(cache.get(b), Some(&pattern_block(20)));
        assert_invariants(&cache);
    }

    #[test]
    fn scale_churn_matches_reference_btreemap() {
        const CAP: usize = 16;
        const TOTAL_KEYS: u64 = 500;

        let mut cache = BlockCache::new(CAP).unwrap();
        let mut reference: BTreeMap<BlockId, ([u8; BLOCK_SIZE], bool)> = BTreeMap::new();
        let mut evicted_buf = [0u8; BLOCK_SIZE];

        for i in 0..TOTAL_KEYS {
            let key = BlockId::new(i * 3 + 1);
            let data = pattern_block(i + 1000);
            let dirty = i % 3 == 0;

            evicted_buf.fill(0xAA);
            let evicted = cache
                .insert(key, &data, dirty, Some(&mut evicted_buf))
                .unwrap();

            if let Some(ev) = evicted {
                let (expected_data, expected_dirty) = reference
                    .remove(&ev.key)
                    .expect("evicted key must be in reference map");
                assert_eq!(ev.dirty, expected_dirty);
                if ev.dirty {
                    assert_eq!(evicted_buf, expected_data);
                } else {
                    // Clean evictions must not copy payload bytes into the output buffer.
                    assert!(evicted_buf.iter().all(|&b| b == 0xAA));
                }
            }
            reference.insert(key, (data, dirty));

            assert_eq!(cache.len(), reference.len());
            assert!(cache.len() <= CAP);
        }

        assert_eq!(cache.len(), CAP);
        assert_eq!(reference.len(), CAP);
        assert_eq!(cache.stats().evictions, TOTAL_KEYS - CAP as u64);
        assert_invariants(&cache);

        let dirty_set: BTreeSet<BlockId> = cache.dirty_keys().collect();
        let ref_dirty: BTreeSet<BlockId> = reference
            .iter()
            .filter_map(|(&k, &(_, d))| d.then_some(k))
            .collect();
        assert_eq!(dirty_set, ref_dirty);

        for i in 0..TOTAL_KEYS {
            let key = BlockId::new(i * 3 + 1);
            match reference.get(&key) {
                Some((expected_data, expected_dirty)) => {
                    assert!(cache.contains(key));
                    assert_eq!(cache.is_dirty(key), *expected_dirty);
                    assert_eq!(cache.get(key), Some(expected_data));
                }
                None => {
                    assert!(!cache.contains(key));
                    assert_eq!(cache.get(key), None);
                }
            }
        }
    }

    #[test]
    fn cache_error_display_is_non_empty() {
        let k = BlockId::new(7);
        let errs = [
            CacheError::ZeroCapacity,
            CacheError::CacheFullAllPinned,
            CacheError::NotFound(k),
            CacheError::AlreadyPinned(k),
            CacheError::NotPinned(k),
            CacheError::EntryPinned(k),
            CacheError::NeedsWriteback(k),
        ];
        for err in errs {
            let mut buf = [0u8; 96];
            let mut w = FixedBufWriter {
                buf: &mut buf,
                len: 0,
            };
            core::fmt::write(&mut w, format_args!("{err}")).unwrap();
            assert!(w.len > 0);
        }
    }

    struct FixedBufWriter<'a> {
        buf: &'a mut [u8],
        len: usize,
    }

    impl core::fmt::Write for FixedBufWriter<'_> {
        fn write_str(&mut self, s: &str) -> core::fmt::Result {
            let bytes = s.as_bytes();
            let end = self.len.checked_add(bytes.len()).ok_or(core::fmt::Error)?;
            if end > self.buf.len() {
                return Err(core::fmt::Error);
            }
            self.buf[self.len..end].copy_from_slice(bytes);
            self.len = end;
            Ok(())
        }
    }
}
