//! Guest frame initialization and bare-metal entry glue (`ostd-hv`).
//!
//! Downstream guest kernel binaries (such as `LX18`) define their own
//! `#[no_mangle] pub extern "C" fn _start(boot_info_ptr: *const BootInfo) -> !`
//! and pass their Rust entry callback directly to `boot_with_entry`. Keeping
//! both `_start` and `#[panic_handler]` out of this library crate avoids symbol
//! conflicts across tests and guest binaries, and avoids any global mutable
//! entry-hook state or function-pointer transmutation.

use hv_abi::BootInfo;

use crate::layout::{FrameBootError, GpaSplit};

/// Initialized trusted guest frame holding the validated [`BootInfo`] page and
/// its derived [`GpaSplit`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OstdFrame {
    boot_info: BootInfo,
    gpa_split: GpaSplit,
}

impl OstdFrame {
    /// Returns the validated [`BootInfo`] page copied during initialization.
    pub const fn boot_info(&self) -> &BootInfo {
        &self.boot_info
    }

    /// Returns the validated three-way static [`GpaSplit`].
    pub const fn gpa_split(&self) -> &GpaSplit {
        &self.gpa_split
    }
}

/// Validates `boot_info` and constructs an [`OstdFrame`].
///
/// This helper is pure safe Rust and testable on the host.
pub fn init_from_boot_info(boot_info: &BootInfo) -> Result<OstdFrame, FrameBootError> {
    let gpa_split = GpaSplit::from_boot_info(boot_info)?;
    Ok(OstdFrame {
        boot_info: *boot_info,
        gpa_split,
    })
}

/// Validates `boot_info`, initializes [`OstdFrame`], and invokes `entry`.
///
/// If `boot_info` fails validation, returns the [`FrameBootError`] without
/// invoking `entry`. This helper is pure safe Rust and testable on the host.
pub fn boot_from_ref(
    boot_info: &BootInfo,
    entry: fn(&mut OstdFrame) -> Result<(), FrameBootError>,
) -> Result<(), FrameBootError> {
    let mut frame = init_from_boot_info(boot_info)?;
    entry(&mut frame)
}

/// Function pointer type invoked by `boot_with_entry` once [`BootInfo`]
/// validation succeeds on bare metal.
pub type GuestEntryFn = fn(OstdFrame) -> !;

/// Bare-metal guest boot helper invoked from a binary's own
/// `#[no_mangle] pub extern "C" fn _start(boot_info_ptr: *const BootInfo) -> !`.
///
/// Validates alignment and non-nullness of `boot_info_ptr`, initializes
/// [`OstdFrame`] via [`init_from_boot_info`], and transfers control directly to
/// `entry`. If `boot_info_ptr` is null, misaligned, or fails validation, yields
/// indefinitely via [`crate::hypercalls::hv_poll_or_halt`].
///
/// # Safety
///
/// If non-null and properly aligned, `boot_info_ptr` must point to a valid,
/// initialized, readable [`BootInfo`] page for the duration of the initial read.
#[cfg(all(target_arch = "x86_64", target_os = "none"))]
pub unsafe fn boot_with_entry(boot_info_ptr: *const BootInfo, entry: GuestEntryFn) -> ! {
    if !boot_info_ptr.is_null() && boot_info_ptr.is_aligned() {
        // SAFETY: Caller guarantees a non-null, aligned `boot_info_ptr` references
        // a live, initialized, readable `BootInfo` page.
        let boot_info = unsafe { &*boot_info_ptr };
        if let Ok(frame) = init_from_boot_info(boot_info) {
            entry(frame);
        }
    }
    idle_halt_loop()
}

#[cfg(all(target_arch = "x86_64", target_os = "none"))]
fn idle_halt_loop() -> ! {
    loop {
        let _ = crate::hypercalls::hv_poll_or_halt();
        core::hint::spin_loop();
    }
}

#[cfg(test)]
mod tests {
    use core::sync::atomic::{AtomicBool, Ordering};

    use hv_abi::BootInfoError;

    use crate::layout::test_helpers::valid_boot_info;

    use super::*;

    static ENTRY_CALLED: AtomicBool = AtomicBool::new(false);

    fn record_entry(frame: &mut OstdFrame) -> Result<(), FrameBootError> {
        ENTRY_CALLED.store(true, Ordering::SeqCst);
        assert_eq!(frame.gpa_split().dma_arena().1, 16 * 1024 * 1024);
        Ok(())
    }

    fn forbid_entry(_frame: &mut OstdFrame) -> Result<(), FrameBootError> {
        panic!("entry callback must not run on invalid BootInfo");
    }

    #[test]
    fn init_from_boot_info_succeeds_for_valid_page() {
        let bi = valid_boot_info();
        let frame = init_from_boot_info(&bi).expect("valid boot info");
        assert_eq!(frame.boot_info(), &bi);
        assert_eq!(
            frame.gpa_split().kernel_typed(),
            (bi.kernel_typed_base, bi.kernel_typed_len)
        );
        assert_eq!(
            frame.gpa_split().dma_arena(),
            (bi.dma_arena_base, bi.dma_arena_len)
        );
        assert_eq!(
            frame.gpa_split().user_untyped(),
            (bi.user_untyped_base, bi.user_untyped_len)
        );
        assert_eq!(
            frame.gpa_split().vcpu_shared_state_gpa(),
            bi.vcpu_shared_state_gpa
        );
    }

    #[test]
    fn init_from_boot_info_propagates_validation_error() {
        let mut bi = valid_boot_info();
        bi.version = 99;
        assert_eq!(
            init_from_boot_info(&bi),
            Err(FrameBootError::BootInfo(BootInfoError::BadVersion))
        );
    }

    #[test]
    fn boot_from_ref_invokes_entry_only_for_valid_boot_info() {
        ENTRY_CALLED.store(false, Ordering::SeqCst);
        let valid = valid_boot_info();
        assert_eq!(boot_from_ref(&valid, record_entry), Ok(()));
        assert!(ENTRY_CALLED.load(Ordering::SeqCst));

        let mut invalid = valid_boot_info();
        invalid.magic = 0;
        assert_eq!(
            boot_from_ref(&invalid, forbid_entry),
            Err(FrameBootError::BootInfo(BootInfoError::BadMagic))
        );
    }
}
