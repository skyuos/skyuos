//! Remembers which directory each directory is in, so that `..` can be followed.
//!
//! SnapFS directories store no `..` entry. A path walk that starts at an open
//! directory therefore can't step above it unless something kept its parent.
//! Every directory handle comes from a lookup or a `mkdir` in the parent, which
//! is when [`SnapFs`](crate::fs::SnapFs) records the pair here.

use alloc::collections::BTreeMap;

use crate::objset::ObjHandle;

/// Most directories whose parent is remembered.
///
/// Full, this takes less than 100 KiB of heap. The least recently used entry
/// makes room for a new one, and [`SnapFs`](crate::fs::SnapFs) searches the volume
/// for a parent that is no longer here.
pub(crate) const MAX_KNOWN_PARENTS: usize = 1024;

#[derive(Copy, Clone, Debug)]
struct KnownParent {
    parent: ObjHandle,
    last_used: u64,
}

/// Bounded map from a directory to the directory it is in.
///
/// Handles carry a generation, so an entry for a removed directory can never be
/// mistaken for a new one with the same object ID.
#[derive(Debug, Default)]
pub(crate) struct DirParents {
    known: BTreeMap<ObjHandle, KnownParent>,
    clock: u64,
}

impl DirParents {
    /// Records that `dir` is in `parent`, replacing what was known about `dir`.
    pub(crate) fn record(&mut self, dir: ObjHandle, parent: ObjHandle) {
        let last_used = self.tick();
        if self.known.len() >= MAX_KNOWN_PARENTS && !self.known.contains_key(&dir) {
            let oldest = self
                .known
                .iter()
                .min_by_key(|(_, known)| known.last_used)
                .map(|(&dir, _)| dir);
            if let Some(oldest) = oldest {
                self.known.remove(&oldest);
            }
        }
        self.known.insert(dir, KnownParent { parent, last_used });
    }

    /// Returns the directory that `dir` is in, if it is remembered.
    pub(crate) fn get(&mut self, dir: ObjHandle) -> Option<ObjHandle> {
        let last_used = self.tick();
        let known = self.known.get_mut(&dir)?;
        known.last_used = last_used;
        Some(known.parent)
    }

    fn tick(&mut self) -> u64 {
        self.clock += 1;
        self.clock
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::ObjectId;

    fn handle(id: u64) -> ObjHandle {
        ObjHandle::new(ObjectId::new(id), 1)
    }

    #[test]
    fn the_least_recently_used_parent_makes_room() {
        let mut parents = DirParents::default();
        let max = MAX_KNOWN_PARENTS as u64;
        for id in 0..max {
            parents.record(handle(id), handle(id + 1));
        }
        assert_eq!(parents.get(handle(0)), Some(handle(1)));

        // Recording a directory again needs no room.
        parents.record(handle(2), handle(9));
        assert_eq!(parents.known.len(), MAX_KNOWN_PARENTS);
        assert_eq!(parents.get(handle(2)), Some(handle(9)));

        parents.record(handle(max), handle(5));
        assert_eq!(parents.known.len(), MAX_KNOWN_PARENTS);
        assert_eq!(parents.get(handle(1)), None);
        assert_eq!(parents.get(handle(0)), Some(handle(1)));
        assert_eq!(parents.get(handle(max)), Some(handle(5)));
    }
}
