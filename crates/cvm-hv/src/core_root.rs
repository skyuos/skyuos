//! The top-level page tables with which a core enters the address spaces of an agent.
//!
//! The entry area is at the same address on each core, but with other memory behind it. So two
//! cores can't use the same top-level table. The tables of an agent exist once, and each core
//! enters them through its own copy of the top level.

use core::sync::atomic::{AtomicU64, Ordering};

use crate::address_space::USER_PML4_ENTRIES;
use crate::entry_area::ENTRY_AREA_PML4_INDEX;
use crate::page_table::{encode_intermediate, FrameId, ENTRIES_PER_TABLE};

/// The entries of a table. The processor can set the accessed bit of an entry at any time.
pub type TableEntries = [AtomicU64; ENTRIES_PER_TABLE];

/// A top-level table of one core, in memory that is mapped at its physical address.
#[repr(C, align(4096))]
pub struct CoreRoot(TableEntries);

impl Default for CoreRoot {
    fn default() -> Self {
        Self::new()
    }
}

impl CoreRoot {
    /// A table without any memory.
    #[must_use]
    pub const fn new() -> Self {
        Self([const { AtomicU64::new(0) }; ENTRIES_PER_TABLE])
    }

    /// Maps the entry area of the core, which every copy keeps.
    pub fn link_entry_area(&self, pdpt_hpa: FrameId) {
        let entry = encode_intermediate(pdpt_hpa, false);
        self.0[ENTRY_AREA_PML4_INDEX].store(entry, Ordering::Relaxed);
    }

    /// Takes over what the guest has in its own half of the address space, from the top-level
    /// table `root`. The core must not run on this table meanwhile.
    pub fn copy_guest_half(&self, root: &TableEntries) {
        for (to, from) in self.0.iter().zip(root).take(USER_PML4_ENTRIES) {
            to.store(from.load(Ordering::Relaxed), Ordering::Relaxed);
        }
    }

    /// The physical address.
    #[must_use]
    pub fn hpa(&self) -> FrameId {
        self as *const Self as FrameId
    }
}

const _: () = assert!(ENTRY_AREA_PML4_INDEX >= USER_PML4_ENTRIES);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_copy_has_the_memory_of_the_guest_and_the_entry_area_of_its_core() {
        let master = CoreRoot::new();
        master.link_entry_area(0x1000);
        master.0[0].store(0x5007, Ordering::Relaxed);
        master.0[USER_PML4_ENTRIES - 1].store(0x6007, Ordering::Relaxed);

        let copy = CoreRoot::new();
        copy.link_entry_area(0x2000);
        copy.0[3].store(0x9007, Ordering::Relaxed);
        copy.copy_guest_half(&master.0);
        for (i, entry) in copy.0.iter().enumerate() {
            let expected = match i {
                0 => 0x5007,
                ENTRY_AREA_PML4_INDEX => encode_intermediate(0x2000, false),
                _ if i == USER_PML4_ENTRIES - 1 => 0x6007,
                _ => 0,
            };
            assert_eq!(entry.load(Ordering::Relaxed), expected, "entry {i}");
        }
        assert_eq!(copy.hpa() % 4096, 0);
    }
}
