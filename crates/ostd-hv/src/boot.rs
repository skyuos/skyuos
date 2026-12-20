//! Guest frame initialization and bare-metal entry glue (`ostd-hv`).
//!
//! Keeps `#[panic_handler]` out of this library crate so downstream tests and
//! guest kernel binaries can link without symbol conflicts.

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

/// Function pointer type invoked by the bare-metal `_start` entry stub once
/// [`BootInfo`] validation succeeds.
pub type GuestEntryFn = fn(OstdFrame) -> !;

#[cfg(all(target_arch = "x86_64", target_os = "none"))]
static GUEST_ENTRY: core::sync::atomic::AtomicPtr<()> =
    core::sync::atomic::AtomicPtr::new(core::ptr::null_mut());

/// Registers the guest kernel entry hook invoked by [`_start`] on bare metal.
#[cfg(all(target_arch = "x86_64", target_os = "none"))]
pub fn register_guest_entry(entry: GuestEntryFn) {
    GUEST_ENTRY.store(entry as *mut (), core::sync::atomic::Ordering::Release);
}

/// Bare-metal guest entry glue called with a pointer to the mapped [`BootInfo`] page.
///
/// Validates alignment and non-nullness, initializes [`OstdFrame`] via
/// [`init_from_boot_info`], and transfers control to the hook registered via
/// [`register_guest_entry`]. If `boot_info_ptr` is invalid or no hook is registered,
/// yields indefinitely via [`crate::hypercalls::hv_poll_or_halt`].
///
/// # Safety
///
/// If non-null and properly aligned, `boot_info_ptr` must point to a valid,
/// initialized, readable [`BootInfo`] page for the duration of the initial read.
#[cfg(all(target_arch = "x86_64", target_os = "none"))]
pub unsafe extern "C" fn _start(boot_info_ptr: *const BootInfo) -> ! {
    if !boot_info_ptr.is_null() && boot_info_ptr.is_aligned() {
        // SAFETY: Caller guarantees a non-null, aligned `boot_info_ptr` references
        // a live, initialized, readable `BootInfo` page.
        let boot_info = unsafe { &*boot_info_ptr };
        if let Ok(frame) = init_from_boot_info(boot_info) {
            let raw = GUEST_ENTRY.load(core::sync::atomic::Ordering::Acquire);
            if !raw.is_null() {
                // SAFETY: `raw` is only written by `register_guest_entry` from a
                // valid `GuestEntryFn`.
                let entry = unsafe { core::mem::transmute::<*mut (), GuestEntryFn>(raw) };
                entry(frame);
            }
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
    use hv_abi::BootInfoError;

    use crate::layout::test_helpers::valid_boot_info;

    use super::*;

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
}
