//! The objects of a volume that no directory names any more but that are not freed yet.

use alloc::collections::BTreeMap;
use alloc::vec::Vec;
use core::ops::Bound;

use crate::objset::ObjHandle;
use crate::types::ObjectId;

/// Live objects with `nlink == 0`.
///
/// An agent can have as many of them as open files, so this needs no copies of the whole set.
#[derive(Debug, Default)]
pub(crate) struct UnlinkedObjects {
    /// `true` for those that are in use, see [`Self::mark_used`].
    objects: BTreeMap<ObjHandle, bool>,
    /// The changes since [`Self::start_changes`], with `true` for an object that was added.
    changes: Vec<(ObjHandle, bool)>,
}

impl UnlinkedObjects {
    pub(crate) fn is_empty(&self) -> bool {
        self.objects.is_empty()
    }

    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        self.objects.len()
    }

    /// Returns the object in slot `id`, if it is one of these.
    pub(crate) fn in_slot(&self, id: ObjectId) -> Option<ObjHandle> {
        self.objects.keys().copied().find(|handle| handle.id == id)
    }

    pub(crate) fn insert(&mut self, handle: ObjHandle) {
        if self.objects.insert(handle, false).is_none() {
            self.changes.push((handle, true));
        }
    }

    pub(crate) fn remove(&mut self, handle: ObjHandle) {
        if self.objects.remove(&handle).is_some() {
            self.changes.push((handle, false));
        }
    }

    /// Starts to note changes, for [`Self::has_new`] and [`Self::undo_changes`].
    pub(crate) fn start_changes(&mut self) {
        self.changes.clear();
    }

    /// Returns `true` if an object was added since [`Self::start_changes`].
    pub(crate) fn has_new(&self) -> bool {
        self.changes.iter().any(|&(_, is_added)| is_added)
    }

    /// Takes back all changes since [`Self::start_changes`].
    pub(crate) fn undo_changes(&mut self) {
        while let Some((handle, is_added)) = self.changes.pop() {
            if is_added {
                self.objects.remove(&handle);
            } else {
                self.objects.insert(handle, false);
            }
        }
    }

    /// Marks no object as used.
    pub(crate) fn clear_marks(&mut self) {
        self.objects
            .values_mut()
            .for_each(|is_used| *is_used = false);
    }

    /// Marks `handle` as used, if it is one of these.
    pub(crate) fn mark_used(&mut self, handle: ObjHandle) {
        if let Some(is_used) = self.objects.get_mut(&handle) {
            *is_used = true;
        }
    }

    /// Returns the next object after `last` that is not marked. Without `last`, it starts from the
    /// first.
    pub(crate) fn next_unused(&self, last: Option<ObjHandle>) -> Option<ObjHandle> {
        let from = last.map_or(Bound::Unbounded, Bound::Excluded);
        let mut objects = self.objects.range((from, Bound::Unbounded));
        objects
            .find(|(_, is_used)| !**is_used)
            .map(|(&handle, _)| handle)
    }
}

impl Extend<ObjHandle> for UnlinkedObjects {
    fn extend<I: IntoIterator<Item = ObjHandle>>(&mut self, handles: I) {
        self.objects
            .extend(handles.into_iter().map(|handle| (handle, false)));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn object(id: u64) -> ObjHandle {
        ObjHandle::new(ObjectId(id), 1)
    }

    #[test]
    fn changes_can_be_undone() {
        let mut set = UnlinkedObjects::default();
        set.extend([1, 2, 3].map(object));
        set.remove(object(1));
        set.insert(object(4));

        set.start_changes();
        assert!(!set.has_new());
        set.insert(object(2));
        set.remove(object(2));
        set.remove(object(9));
        assert!(!set.has_new());
        set.insert(object(5));
        set.insert(object(2));
        set.remove(object(5));
        assert!(set.has_new());
        set.undo_changes();
        assert!(!set.has_new());
        let ids: Vec<u64> = set.objects.keys().map(|handle| handle.id.0).collect();
        assert_eq!(ids, [2, 3, 4]);
        assert_eq!(set.in_slot(ObjectId(3)), Some(object(3)));
        assert_eq!(set.in_slot(ObjectId(5)), None);
    }

    #[test]
    fn used_objects_are_skipped() {
        let mut set = UnlinkedObjects::default();
        set.extend([1, 2, 3, 4].map(object));
        for id in [1, 3, 7] {
            set.mark_used(object(id));
        }
        assert_eq!(set.next_unused(None), Some(object(2)));
        assert_eq!(set.next_unused(Some(object(2))), Some(object(4)));
        // That one may be gone by then.
        set.remove(object(4));
        assert_eq!(set.next_unused(Some(object(4))), None);
        set.clear_marks();
        assert_eq!(set.next_unused(None), Some(object(1)));
        assert_eq!(set.len(), 3);
    }
}
