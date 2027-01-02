//! The vCPUs of the guest, and the lock that lets one of them at a time into the kernel.
//!
//! `vCPU 0` boots the kernel and starts the others with [`start_vcpu`]. A vCPU holds the
//! [`KernelMutex`] while it is in the kernel, and gives it back while it runs user code or waits
//! ([`OstdVcpu`]). [`VcpuStates`] and [`UserAsids`] are for the one that holds the lock.

use core::cell::UnsafeCell;
use core::marker::PhantomData;
use core::sync::atomic::{AtomicBool, AtomicU16, AtomicU32, Ordering};

use frame_api::{EventMask, FrameError, KernelLock, UserRun, Vcpu};
use hv_abi::{BootInfo, HvStatus, UserExitInfo, UserRegs, VcpuSharedState, MAX_AGENT_VCPUS};

use crate::events_time::{halt_until_event, VcpuStateView};
use crate::hypercalls::{hv_interrupt_vcpu, hv_run_user_asid_with_xsave, hv_start_vcpu};
use crate::layout::GpaSplit;

/// The states that the vCPUs share with the hypervisor, one after the other.
///
/// The state of vCPU 0 names the vCPU that gets the events of devices. That is the one that holds
/// the kernel lock, which may wait for a device. So the lock holder finds its own state there too.
#[derive(Clone, Copy, Debug)]
pub struct VcpuStates<'a> {
    first: *mut VcpuSharedState,
    count: usize,
    _marker: PhantomData<&'a VcpuSharedState>,
}

// SAFETY: all accesses to the states are atomic.
unsafe impl Send for VcpuStates<'_> {}
unsafe impl Sync for VcpuStates<'_> {}

impl<'a> VcpuStates<'a> {
    /// # Safety
    ///
    /// `first` must point to the states of `count` vCPUs, at least one. They must be valid for
    /// `'a`, and everyone must access them with atomic operations of the same width.
    pub unsafe fn from_ptr(first: *mut VcpuSharedState, count: usize) -> Self {
        Self {
            first,
            count: count.clamp(1, MAX_AGENT_VCPUS),
            _marker: PhantomData,
        }
    }

    /// Number of vCPUs.
    pub const fn count(&self) -> usize {
        self.count
    }

    /// Returns the state of `vcpu`, or that of vCPU 0 if there is no such vCPU.
    pub fn get(&self, vcpu: usize) -> VcpuStateView<'a> {
        let vcpu = if vcpu < self.count { vcpu } else { 0 };
        // SAFETY: there are `count` states, and `from_ptr` says that they are valid for `'a`.
        unsafe { VcpuStateView::from_ptr_unchecked(self.first.add(vcpu)) }
    }

    /// Number of the vCPU that holds the kernel lock.
    pub fn current_index(&self) -> usize {
        self.get(0).device_event_vcpu()
    }

    /// Returns the state of the vCPU that holds the kernel lock.
    pub fn current(&self) -> VcpuStateView<'a> {
        self.get(self.current_index())
    }

    /// Makes `vcpu` get the events of devices. The lock holder has to do that for itself first,
    /// and may choose another vCPU when it gives the lock back.
    pub fn set_current(&self, vcpu: usize) {
        self.get(0).set_device_event_vcpu(vcpu);
    }
}

impl VcpuStates<'static> {
    /// Returns the states that [`BootInfo`] describes.
    ///
    /// # Safety
    ///
    /// Same contract as [`VcpuStateView::from_gpa_split`], for the states of all vCPUs.
    pub unsafe fn from_boot_info(
        boot_info: &BootInfo,
        split: &GpaSplit,
    ) -> Result<Self, FrameError> {
        // SAFETY: Caller guarantees that the states are mapped and only accessed atomically.
        unsafe {
            let first = VcpuStateView::from_gpa_split(split)?;
            Ok(Self::from_ptr(first.as_ptr(), boot_info.vcpu_count()))
        }
    }
}

/// Which user address space each vCPU runs.
#[derive(Debug, Default)]
pub struct UserAsids([AtomicU16; MAX_AGENT_VCPUS]);

impl UserAsids {
    /// No vCPU runs user code.
    pub const fn new() -> Self {
        Self([const { AtomicU16::new(0) }; MAX_AGENT_VCPUS])
    }

    /// Notes that `vcpu`, which holds the kernel lock, will run user code of `asid` after it.
    pub fn enter(&self, vcpu: usize, asid: u16) {
        self.0[vcpu].store(asid, Ordering::Release);
    }

    /// Notes that `vcpu` has left user code. What it changed there is now visible to
    /// [`Self::stop`].
    fn leave(&self, vcpu: usize) {
        self.0[vcpu].store(0, Ordering::Release);
    }

    /// Makes all vCPUs leave user code of `asid`, and waits for that. `interrupt` is called with
    /// the number of each one.
    ///
    /// The caller holds the kernel lock, so nobody can enter it in the meantime.
    pub fn stop(&self, asid: u16, mut interrupt: impl FnMut(usize)) {
        if asid == 0 {
            return; // That is the kernel, and stands for vCPUs that run no user code.
        }
        let runs = |state: &AtomicU16| state.load(Ordering::Acquire) == asid;
        for (vcpu, _) in (self.0.iter().enumerate()).filter(|(_, state)| runs(state)) {
            interrupt(vcpu);
        }
        for state in &self.0 {
            while runs(state) {
                core::hint::spin_loop();
            }
        }
    }
}

/// A vCPU that runs user code and waits without the kernel lock.
#[derive(Debug)]
pub struct OstdVcpu {
    index: usize,
    state: VcpuStateView<'static>,
    asids: &'static UserAsids,
}

impl OstdVcpu {
    /// Returns the handle of `vcpu`. Only code that runs on that vCPU may use it.
    pub fn new(vcpu: usize, states: &VcpuStates<'static>, asids: &'static UserAsids) -> Self {
        Self {
            index: vcpu,
            state: states.get(vcpu),
            asids,
        }
    }

    fn run_user_with(
        &mut self,
        regs: &mut UserRegs,
        run: impl FnOnce(u64) -> Result<UserExitInfo, HvStatus>,
    ) -> Result<UserExitInfo, FrameError> {
        let frame = UnsafeCell::new(*regs);
        self.state.set_evt_masked(false);
        let exit = run(frame.get() as u64);
        self.state.set_evt_masked(true);
        self.asids.leave(self.index);
        let exit = exit.map_err(FrameError::from)?;
        *regs = frame.into_inner();
        Ok(exit)
    }
}

impl Vcpu for OstdVcpu {
    fn index(&self) -> usize {
        self.index
    }

    fn run_user(&mut self, run: &UserRun, regs: &mut UserRegs) -> Result<UserExitInfo, FrameError> {
        self.run_user_with(regs, |regs_gpa| {
            // SAFETY: `regs_gpa` is the address of a live, aligned `UserRegs` in kernel memory,
            // which nobody else accesses during the call.
            unsafe { hv_run_user_asid_with_xsave(run.asid, regs_gpa, run.xsave) }
        })
    }

    fn monotonic_ns(&self) -> u64 {
        self.state.monotonic_ns()
    }

    fn halt_until_event(&mut self) {
        // The kernel looks at the events after this, so it doesn't matter why it ends.
        let _ = halt_until_event(&self.state);
    }

    fn wait_for_interrupt(&mut self) {
        self.state.wait_only_for(EventMask::VCPU, || {
            let _ = halt_until_event(&self.state);
        });
        self.state.drop_events(EventMask::VCPU);
    }

    fn interrupt(&mut self, vcpu: usize) {
        interrupt_vcpu(vcpu);
    }
}

/// Sends [`hv_abi::EV_VCPU`] to `vcpu`. It enters the kernel then, or stays there.
pub fn interrupt_vcpu(vcpu: usize) {
    if let Ok(vcpu) = u16::try_from(vcpu) {
        // It fails only if there is no such vCPU, and then nobody has to be told.
        let _ = hv_interrupt_vcpu(vcpu);
    }
}

/// The stack of a vCPU in the kernel.
#[repr(C, align(4096))]
pub struct VcpuStack<const SIZE: usize>(UnsafeCell<[u8; SIZE]>);

// SAFETY: only the vCPU that runs on the stack accesses it, and `start_vcpu` asks for that.
unsafe impl<const SIZE: usize> Sync for VcpuStack<SIZE> {}

impl<const SIZE: usize> VcpuStack<SIZE> {
    /// An empty stack.
    pub const fn new() -> Self {
        const { assert!(SIZE >= 16 && SIZE.is_multiple_of(16)) };
        Self(UnsafeCell::new([0; SIZE]))
    }

    /// The first stack pointer, as if somebody had called a function there.
    fn top(&'static self) -> u64 {
        (self.0.get() as u64 + SIZE as u64) - 8
    }
}

impl<const SIZE: usize> Default for VcpuStack<SIZE> {
    fn default() -> Self {
        Self::new()
    }
}

/// Starts `vcpu` at `entry`, which gets `arg`.
///
/// # Safety
///
/// Nobody else may use `stack`, now or later. `entry` must accept `arg`.
pub unsafe fn start_vcpu<const SIZE: usize>(
    vcpu: usize,
    stack: &'static VcpuStack<SIZE>,
    entry: extern "C" fn(u64) -> !,
    arg: u64,
) -> Result<(), HvStatus> {
    let vcpu = u16::try_from(vcpu).map_err(|_| HvStatus::Einval)?;
    // SAFETY: `entry` never returns, and `stack` is a whole stack that only this vCPU uses.
    unsafe { hv_start_vcpu(vcpu, entry as usize as u64, stack.top(), arg) }
}

/// A lock around the kernel.
///
/// A vCPU that waits for it halts if that takes long, for example while the one that has the lock
/// waits for storage. A host that runs several vCPUs on a core can use the time then.
#[derive(Debug)]
pub struct KernelMutex<K> {
    is_locked: AtomicBool,
    /// The vCPUs that halt until they get an interrupt, as a mask. They may have to.
    halted: AtomicU32,
    kernel: UnsafeCell<K>,
}

/// How often a vCPU looks at the lock before it halts. This takes a few microseconds, like the
/// halt itself.
const SPINS_BEFORE_HALT: u32 = 200;

// SAFETY: the lock gives the kernel to one vCPU at a time. It may hold an `Rc`, because all clones
// are behind the same lock: `new` asks for that, and only `Send` types go through
// `KernelLock::with`.
unsafe impl<K> Sync for KernelMutex<K> {}

impl<K> KernelMutex<K> {
    /// Puts `kernel` behind a lock.
    ///
    /// # Safety
    ///
    /// If `kernel` isn't `Send`, then nothing outside of it may share data with it, such as another
    /// clone of an `Rc`. What it points to must be valid on all vCPUs.
    pub const unsafe fn new(kernel: K) -> Self {
        Self {
            is_locked: AtomicBool::new(false),
            halted: AtomicU32::new(0),
            kernel: UnsafeCell::new(kernel),
        }
    }

    fn lock(&self, vcpu: &mut impl Vcpu) {
        let this_vcpu = 1 << vcpu.index();
        while self.is_locked.swap(true, Ordering::Acquire) {
            // Waiting vCPUs only read, so that they don't take the cache line from each other.
            let mut spins = 0;
            while self.is_locked.load(Ordering::Relaxed) && spins < SPINS_BEFORE_HALT {
                core::hint::spin_loop();
                spins += 1;
            }
            if spins == SPINS_BEFORE_HALT {
                // Either this sees that the lock is free, or `unlock` sees who waits for it. So
                // both sides need `SeqCst`.
                self.halted.fetch_or(this_vcpu, Ordering::SeqCst);
                if self.is_locked.load(Ordering::SeqCst) {
                    vcpu.wait_for_interrupt();
                }
                self.halted.fetch_and(!this_vcpu, Ordering::Relaxed);
            }
        }
    }

    fn unlock(&self, vcpu: &mut impl Vcpu) {
        self.is_locked.store(false, Ordering::SeqCst);
        let halted = self.halted.load(Ordering::SeqCst);
        if halted != 0 {
            // One is enough, because it wakes the next one. Start after this vCPU, so that all get
            // their turn.
            let after = halted & (!0 << vcpu.index());
            let next = if after == 0 { halted } else { after }.trailing_zeros();
            // Nobody else has to wake it.
            self.halted.fetch_and(!(1 << next), Ordering::Relaxed);
            vcpu.interrupt(next as usize);
        }
    }
}

/// Gives a [`KernelMutex`] back, also if the kernel panics in a test.
struct Unlock<'a, K, V: Vcpu>(&'a KernelMutex<K>, &'a mut V);

impl<K, V: Vcpu> Drop for Unlock<'_, K, V> {
    fn drop(&mut self) {
        self.0.unlock(self.1);
    }
}

impl<K> KernelLock<K> for KernelMutex<K> {
    fn with<R: Send>(&self, vcpu: &mut impl Vcpu, call: impl FnOnce(&mut K) -> R + Send) -> R {
        self.lock(vcpu);
        let _unlock = Unlock(self, vcpu);
        // SAFETY: this vCPU has the lock, so there is no other reference.
        call(unsafe { &mut *self.kernel.get() })
    }
}

#[cfg(test)]
mod tests {
    extern crate std;
    use std::thread;
    use std::vec::Vec;

    use hv_abi::{UserExitReason, EV_TIMER, EV_VCPU, EV_VIRTIO_BLK};

    use super::*;
    use crate::events_time::VcpuStateBacking;

    fn states(backing: &'static [VcpuStateBacking; 1], count: usize) -> VcpuStates<'static> {
        // SAFETY: the backing is static and only accessed through atomic operations.
        unsafe { VcpuStates::from_ptr(backing[0].as_ptr(), count) }
    }

    #[repr(C, align(64))]
    struct FourStates([VcpuSharedState; 4]);

    fn four_states() -> VcpuStates<'static> {
        let four = std::boxed::Box::new(FourStates([const { VcpuSharedState::new() }; 4]));
        let first = std::boxed::Box::into_raw(four).cast();
        // SAFETY: the memory is never freed, and only accessed through the returned states.
        unsafe { VcpuStates::from_ptr(first, 4) }
    }

    #[test]
    fn the_lock_holder_finds_its_own_state() {
        let states = four_states();
        assert_eq!(states.current_index(), 0);
        for vcpu in 0..4 {
            states.set_current(vcpu);
            assert_eq!(states.current_index(), vcpu);
            states.current().set_evt_masked(true);
            let masked: Vec<_> = (0..4).map(|i| states.get(i).evt_masked()).collect();
            assert_eq!(masked, (0..4).map(|i| i <= vcpu).collect::<Vec<_>>());
        }
    }

    #[test]
    fn there_is_no_state_behind_the_last_vcpu() {
        static ONE: [VcpuStateBacking; 1] = [VcpuStateBacking::new()];
        assert_eq!(states(&ONE, 0).count(), 1, "zero is no possible count");
        let states = states(&ONE, 1);
        states.set_current(3);
        states.current().set_evt_masked(true);
        assert!(states.get(0).evt_masked());
        assert!(states.get(3).evt_masked());
    }

    #[test]
    fn user_code_runs_with_events_and_gets_its_registers_back() {
        static ASIDS: UserAsids = UserAsids::new();
        let states = four_states();
        let mut vcpu = OstdVcpu::new(2, &states, &ASIDS);
        assert_eq!(vcpu.index(), 2);
        states.get(2).set_evt_masked(true);
        let mut regs = UserRegs {
            rax: 1,
            ..UserRegs::default()
        };

        ASIDS.enter(2, 7);
        let exit = vcpu.run_user_with(&mut regs, |regs_gpa| {
            assert!(!states.get(2).evt_masked());
            assert_eq!(ASIDS.0[2].load(Ordering::Relaxed), 7);
            // SAFETY: the address of the copy of the registers.
            unsafe { (*(regs_gpa as *mut UserRegs)).rax += 1 };
            Ok(UserExitInfo {
                reason: UserExitReason::Syscall as u32,
                vector: 0,
                fault_addr: 0,
                error_code: 0,
            })
        });
        assert_eq!(exit.unwrap().exit_reason(), Ok(UserExitReason::Syscall));
        assert_eq!(regs.rax, 2);
        assert!(states.get(2).evt_masked());
        assert_eq!(ASIDS.0[2].load(Ordering::Relaxed), 0);

        ASIDS.enter(2, 7);
        let failed = vcpu.run_user_with(&mut regs, |regs_gpa| {
            // SAFETY: the address of the copy of the registers.
            unsafe { (*(regs_gpa as *mut UserRegs)).rax += 1 };
            Err(HvStatus::Efault)
        });
        assert_eq!(failed, Err(FrameError::Fault));
        assert_eq!(regs.rax, 2, "a failed call changes no registers");
        assert!(states.get(2).evt_masked());
        assert_eq!(ASIDS.0[2].load(Ordering::Relaxed), 0);
    }

    #[test]
    fn stopping_waits_for_those_in_the_address_space() {
        static ASIDS: UserAsids = UserAsids::new();
        static INTERRUPTS: [AtomicBool; 4] = [const { AtomicBool::new(false) }; 4];
        static CHANGED: [AtomicBool; 4] = [const { AtomicBool::new(false) }; 4];
        for (vcpu, asid) in [(1, 5), (2, 6), (3, 5)] {
            ASIDS.enter(vcpu, asid);
        }
        thread::scope(|threads| {
            for vcpu in [1, 3] {
                threads.spawn(move || {
                    while !INTERRUPTS[vcpu].load(Ordering::Acquire) {
                        thread::yield_now();
                    }
                    CHANGED[vcpu].store(true, Ordering::Relaxed);
                    ASIDS.leave(vcpu);
                });
            }
            ASIDS.stop(5, |vcpu| INTERRUPTS[vcpu].store(true, Ordering::Release));
            let changed = CHANGED.each_ref().map(|c| c.load(Ordering::Relaxed));
            assert_eq!(changed, [false, true, false, true]);
        });
        assert!(!INTERRUPTS[2].load(Ordering::Relaxed));
        // Nobody is left there.
        ASIDS.stop(5, |vcpu| panic!("vCPU {vcpu} has left"));
        ASIDS.stop(0, |vcpu| panic!("vCPU {vcpu} runs no user code"));
    }

    /// Waits for real interrupts, without a hypervisor.
    struct ThreadVcpu {
        index: usize,
        interrupts: &'static [AtomicBool; 4],
        waits: &'static AtomicU32,
    }

    impl Vcpu for ThreadVcpu {
        fn index(&self) -> usize {
            self.index
        }

        fn run_user(&mut self, _: &UserRun, _: &mut UserRegs) -> Result<UserExitInfo, FrameError> {
            unreachable!()
        }

        fn monotonic_ns(&self) -> u64 {
            unreachable!()
        }

        fn halt_until_event(&mut self) {
            unreachable!()
        }

        fn wait_for_interrupt(&mut self) {
            self.waits.fetch_add(1, Ordering::Relaxed);
            while !self.interrupts[self.index].swap(false, Ordering::AcqRel) {
                thread::yield_now();
            }
        }

        fn interrupt(&mut self, vcpu: usize) {
            self.interrupts[vcpu].store(true, Ordering::Release);
        }
    }

    #[test]
    fn one_vcpu_at_a_time_is_in_the_kernel() {
        const ROUNDS: u64 = 2_000;
        static INTERRUPTS: [AtomicBool; 4] = [const { AtomicBool::new(false) }; 4];
        static WAITS: AtomicU32 = AtomicU32::new(0);
        // SAFETY: numbers are `Send`.
        static KERNEL: KernelMutex<(u64, u64)> = unsafe { KernelMutex::new((0, 0)) };
        let vcpu = |index| ThreadVcpu {
            index,
            interrupts: &INTERRUPTS,
            waits: &WAITS,
        };
        thread::scope(|threads| {
            for index in 0..4 {
                threads.spawn(move || {
                    let mut vcpu = vcpu(index);
                    for _ in 0..ROUNDS {
                        KERNEL.with(&mut vcpu, |(first, second)| {
                            assert_eq!(first, second);
                            *first += 1;
                            core::hint::spin_loop();
                            *second += 1;
                        });
                    }
                });
            }
        });
        let counts = KERNEL.with(&mut vcpu(0), |&mut counts| counts);
        assert_eq!(counts, (4 * ROUNDS, 4 * ROUNDS));
    }

    #[test]
    fn all_vcpus_that_halt_for_the_lock_get_it() {
        static INTERRUPTS: [AtomicBool; 4] = [const { AtomicBool::new(false) }; 4];
        static WAITS: AtomicU32 = AtomicU32::new(0);
        // SAFETY: lists of numbers are `Send`.
        static KERNEL: KernelMutex<Vec<usize>> = unsafe { KernelMutex::new(Vec::new()) };
        let vcpu = |index| ThreadVcpu {
            index,
            interrupts: &INTERRUPTS,
            waits: &WAITS,
        };
        thread::scope(|threads| {
            KERNEL.with(&mut vcpu(2), |visitors| {
                visitors.push(2);
                for index in [0, 1, 3] {
                    threads.spawn(move || {
                        KERNEL.with(&mut vcpu(index), |visitors| visitors.push(index));
                    });
                }
                while WAITS.load(Ordering::Relaxed) < 3 {
                    thread::yield_now();
                }
            });
        });
        let order = KERNEL.with(&mut vcpu(0), |visitors| visitors.clone());
        assert_eq!(order, [2, 3, 0, 1], "the next one after each gets the lock");
        assert_eq!(WAITS.load(Ordering::Relaxed), 3, "nobody wakes up in vain");
    }

    #[test]
    fn waiting_for_an_interrupt_keeps_other_events() {
        static ASIDS: UserAsids = UserAsids::new();
        let states = four_states();
        let mut vcpu = OstdVcpu::new(1, &states, &ASIDS);
        let state = states.get(1);
        let all = EventMask::VCPU | EventMask::TIMER | EventMask::VIRTIO_NET;
        state.wait_only_for(EventMask::EMPTY, || ());
        assert!(state.take_pending_events().is_empty());

        state.pending_events().store(all.bits(), Ordering::Relaxed);
        state.wait_only_for(EventMask::VCPU, || {
            assert_eq!(state.pending_events().load(Ordering::Relaxed), EV_VCPU);
            // Another one comes meanwhile.
            state
                .pending_events()
                .fetch_or(EV_VIRTIO_BLK, Ordering::Relaxed);
        });
        vcpu.wait_for_interrupt();
        let events = EventMask::TIMER | EventMask::VIRTIO_NET | EventMask::VIRTIO_BLK;
        assert_eq!(state.take_pending_events(), events);
    }

    #[test]
    fn a_vcpu_can_drop_one_of_its_events() {
        let states = four_states();
        let state = states.get(1);
        let backing = VcpuStateBacking::new();
        backing.raise_events(EventMask::VCPU | EventMask::TIMER);
        let view = backing.view();
        view.drop_events(EventMask::VCPU);
        assert_eq!(view.take_pending_events().bits(), EV_TIMER);
        state.drop_events(EventMask::VCPU);
        assert!(state.take_pending_events().is_empty());
    }
}
