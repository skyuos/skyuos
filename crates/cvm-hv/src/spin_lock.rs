//! A lock for state that several cores use.

use core::cell::UnsafeCell;
use core::marker::PhantomData;
use core::ops::{Deref, DerefMut};
use core::sync::atomic::{AtomicBool, Ordering};

/// A value that one core at a time can use, while others wait in a loop.
///
/// Those that wait get the lock in no particular order. The host can stop a
/// virtual core at any time, and in a fair lock everyone behind it in the queue
/// would then wait for it too.
pub struct SpinLock<T> {
    locked: AtomicBool,
    value: UnsafeCell<T>,
}

// SAFETY: the lock gives out one reference at a time, so this only moves the
// value between cores.
unsafe impl<T: Send> Sync for SpinLock<T> {}

impl<T> SpinLock<T> {
    #[must_use]
    pub const fn new(value: T) -> Self {
        Self {
            locked: AtomicBool::new(false),
            value: UnsafeCell::new(value),
        }
    }

    /// Waits until no other core uses the value.
    ///
    /// A core that already holds the lock would wait forever.
    pub fn lock(&self) -> SpinGuard<'_, T> {
        while self.locked.swap(true, Ordering::Acquire) {
            while self.locked.load(Ordering::Relaxed) {
                core::hint::spin_loop();
            }
        }
        SpinGuard {
            lock: self,
            value: PhantomData,
        }
    }
}

/// The value of a [`SpinLock`], until this is dropped.
///
/// Like a `&mut T`, it can only be shared between threads if `T` can:
///
/// ```compile_fail,E0277
/// fn share<T: Sync>(_: T) {}
/// let lock = cvm_hv::spin_lock::SpinLock::new(core::cell::Cell::new(0));
/// share(lock.lock());
/// ```
///
/// ```
/// fn share<T: Sync>(_: T) {}
/// let lock = cvm_hv::spin_lock::SpinLock::new(0);
/// share(lock.lock());
/// ```
pub struct SpinGuard<'a, T> {
    lock: &'a SpinLock<T>,
    value: PhantomData<&'a mut T>,
}

impl<T> Deref for SpinGuard<'_, T> {
    type Target = T;

    fn deref(&self) -> &T {
        // SAFETY: this guard holds the lock.
        unsafe { &*self.lock.value.get() }
    }
}

impl<T> DerefMut for SpinGuard<'_, T> {
    fn deref_mut(&mut self) -> &mut T {
        // SAFETY: this guard holds the lock.
        unsafe { &mut *self.lock.value.get() }
    }
}

impl<T> Drop for SpinGuard<'_, T> {
    fn drop(&mut self) {
        self.lock.locked.store(false, Ordering::Release);
    }
}

#[cfg(test)]
mod tests {
    extern crate std;

    use super::*;

    #[test]
    fn threads_take_turns() {
        let counter = SpinLock::new(0u64);
        std::thread::scope(|s| {
            for _ in 0..4 {
                s.spawn(|| {
                    for _ in 0..10_000 {
                        let mut value = counter.lock();
                        let old = *value;
                        core::hint::spin_loop();
                        *value = old + 1;
                    }
                });
            }
        });
        assert_eq!(*counter.lock(), 40_000);
    }
}
