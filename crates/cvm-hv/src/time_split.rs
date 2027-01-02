//! Splits the time of a boot between agent user code, the agent kernel,
//! `cvm-hv` and Partition 0.
//!
//! The split answers how much a guest can gain from a second vCPU: under one
//! kernel lock only user code runs in parallel. [`TimeSplit`] is a single clock
//! that is always charged to exactly one [`Bucket`], so the buckets add up to
//! the elapsed time. It holds no `unsafe` code and reads no clock itself.

use core::fmt;

/// Who the processor is working for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Bucket {
    /// Agent user code.
    User,
    /// The agent kernel (`ASID 0` of the agent).
    Kernel,
    /// `cvm-hv`, for the switches into and out of agent user code.
    HvRunUser,
    /// `cvm-hv`, for any other call of the agent, such as page-table updates.
    HvAgent,
    /// Partition 0, and `cvm-hv` on its behalf.
    P0,
}

const BUCKETS: usize = 5;

/// What the agent kernel is working on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Cause {
    /// A system call with this number.
    Syscall(u64),
    PageFault,
    /// Any other exit from user code, and everything before the first one.
    Other,
}

/// System call numbers from here on share the slot of [`Cause::Other`].
const SYSCALL_SLOTS: usize = 462;
const PAGE_FAULT_SLOT: usize = SYSCALL_SLOTS;
const OTHER_SLOT: usize = SYSCALL_SLOTS + 1;
const CAUSE_SLOTS: usize = SYSCALL_SLOTS + 2;

/// How many causes a report lists.
const TOP_CAUSES: usize = 12;

#[derive(Clone, Copy)]
struct CauseTotal {
    cycles: u64,
    count: u64,
}

const NO_CAUSE: CauseTotal = CauseTotal {
    cycles: 0,
    count: 0,
};

/// Time split since the last [`TimeSplit::restart`], in TSC cycles.
pub struct TimeSplit {
    last_tsc: u64,
    bucket: Bucket,
    totals: [u64; BUCKETS],
    /// Kernel time since the agent last halted or ran user code.
    since_halt: u64,
    /// Kernel time between two halts without user code in between.
    waiting: u64,
    ran_user_since_halt: bool,
    cause: usize,
    causes: [CauseTotal; CAUSE_SLOTS],
    label: [u8; 32],
    label_len: usize,
}

impl Default for TimeSplit {
    fn default() -> Self {
        Self::new()
    }
}

impl TimeSplit {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            last_tsc: 0,
            bucket: Bucket::P0,
            totals: [0; BUCKETS],
            since_halt: 0,
            waiting: 0,
            ran_user_since_halt: false,
            cause: OTHER_SLOT,
            causes: [NO_CAUSE; CAUSE_SLOTS],
            label: [0; 32],
            label_len: 0,
        }
    }

    /// Starts a new phase named `label` at `tsc`. The current bucket and cause
    /// stay, because a phase can begin in the middle of a system call.
    pub fn restart(&mut self, label: &[u8], tsc: u64) {
        self.last_tsc = tsc;
        self.totals = [0; BUCKETS];
        self.since_halt = 0;
        self.waiting = 0;
        self.causes.fill(NO_CAUSE);
        self.label_len = label.len().min(self.label.len());
        self.label[..self.label_len].copy_from_slice(&label[..self.label_len]);
    }

    /// Charges the time since the last call to the current bucket, and the time
    /// from `tsc` on to `bucket`.
    pub fn switch_to(&mut self, bucket: Bucket, tsc: u64) {
        let elapsed = tsc.saturating_sub(self.last_tsc);
        self.last_tsc = self.last_tsc.max(tsc);
        self.totals[self.bucket as usize] += elapsed;
        if matches!(self.bucket, Bucket::Kernel | Bucket::HvAgent) {
            self.since_halt += elapsed;
            self.causes[self.cause].cycles += elapsed;
        }
        self.bucket = bucket;
    }

    /// Records why user code stopped. Kernel time is charged to `cause` from
    /// here on.
    pub fn user_exit(&mut self, cause: Cause) {
        self.cause = match cause {
            Cause::Syscall(nr) => usize::try_from(nr)
                .ok()
                .filter(|&nr| nr < SYSCALL_SLOTS)
                .unwrap_or(OTHER_SLOT),
            Cause::PageFault => PAGE_FAULT_SLOT,
            Cause::Other => OTHER_SLOT,
        };
        self.causes[self.cause].count += 1;
        self.since_halt = 0;
        self.ran_user_since_halt = true;
    }

    /// Records that the agent kernel waits for an event.
    pub fn agent_halts(&mut self) {
        if !self.ran_user_since_halt {
            self.waiting += self.since_halt;
        }
        self.since_halt = 0;
        self.ran_user_since_halt = false;
    }

    /// Time charged to `bucket`.
    #[must_use]
    pub const fn total(&self, bucket: Bucket) -> u64 {
        self.totals[bucket as usize]
    }

    /// The part of the agent's kernel time that it spent between two halts
    /// without running user code: it was waiting for I/O or for a timer.
    #[must_use]
    pub const fn waiting(&self) -> u64 {
        self.waiting
    }

    /// The agent's own time that a kernel lock would cover, without the time
    /// that it waited.
    #[must_use]
    pub const fn serial(&self) -> u64 {
        (self.total(Bucket::Kernel) + self.total(Bucket::HvAgent)).saturating_sub(self.waiting)
    }

    /// The share of [`Self::serial`] in the agent's busy time, in tenths of a
    /// percent. The switches into and out of user code don't need the lock.
    #[must_use]
    pub fn serial_permille(&self) -> u64 {
        let serial = self.serial();
        let busy = serial + self.total(Bucket::User) + self.total(Bucket::HvRunUser);
        (serial * 1000).checked_div(busy).unwrap_or(0)
    }

    /// A report with times in microseconds.
    #[must_use]
    pub const fn report(&self, tsc_khz: u64) -> Report<'_> {
        Report {
            split: self,
            tsc_khz,
        }
    }

    fn label(&self) -> &str {
        core::str::from_utf8(&self.label[..self.label_len]).unwrap_or("?")
    }
}

/// Prints a [`TimeSplit`], one line for the buckets and one for each of the
/// causes that took the most kernel time.
pub struct Report<'a> {
    split: &'a TimeSplit,
    tsc_khz: u64,
}

impl Report<'_> {
    fn us(&self, cycles: u64) -> u64 {
        let us = u128::from(cycles) * 1000 / u128::from(self.tsc_khz.max(1));
        u64::try_from(us).unwrap_or(u64::MAX)
    }
}

impl fmt::Display for Report<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let s = self.split;
        let permille = s.serial_permille();
        let exits: u64 = s.causes.iter().map(|c| c.count).sum();
        writeln!(
            f,
            "TIME_SPLIT {} user={} run_user={} kernel={} mmu={} waiting={} p0={} us exits={} serial={}.{}%",
            s.label(),
            self.us(s.total(Bucket::User)),
            self.us(s.total(Bucket::HvRunUser)),
            self.us(s.total(Bucket::Kernel)),
            self.us(s.total(Bucket::HvAgent)),
            self.us(s.waiting),
            self.us(s.total(Bucket::P0)),
            exits,
            permille / 10,
            permille % 10,
        )?;
        let mut shown = [usize::MAX; TOP_CAUSES];
        for rank in 0..TOP_CAUSES {
            let next = (0..CAUSE_SLOTS)
                .filter(|slot| s.causes[*slot].cycles > 0 && !shown[..rank].contains(slot))
                .max_by_key(|&slot| s.causes[slot].cycles);
            let Some(slot) = next else { break };
            shown[rank] = slot;
            let CauseTotal { cycles, count } = s.causes[slot];
            write!(f, "TIME_SPLIT {} ", s.label())?;
            match slot {
                PAGE_FAULT_SLOT => write!(f, "page_fault")?,
                OTHER_SLOT => write!(f, "other")?,
                nr => write!(f, "syscall_{nr}")?,
            }
            writeln!(f, " us={} count={count}", self.us(cycles))?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    extern crate std;
    use std::string::ToString;

    use super::*;

    #[test]
    fn buckets_add_up_to_the_elapsed_time() {
        let mut s = TimeSplit::new();
        s.restart(b"run", 100);
        s.switch_to(Bucket::Kernel, 110);
        s.switch_to(Bucket::HvRunUser, 140);
        s.switch_to(Bucket::User, 145);
        s.user_exit(Cause::Syscall(1));
        s.switch_to(Bucket::HvRunUser, 245);
        s.switch_to(Bucket::Kernel, 250);
        s.switch_to(Bucket::HvAgent, 270);
        s.switch_to(Bucket::Kernel, 275);
        s.switch_to(Bucket::P0, 280);

        assert_eq!(s.total(Bucket::P0), 10);
        assert_eq!(s.total(Bucket::Kernel), 30 + 20 + 5);
        assert_eq!(s.total(Bucket::HvRunUser), 5 + 5);
        assert_eq!(s.total(Bucket::User), 100);
        assert_eq!(s.total(Bucket::HvAgent), 5);
        let sum: u64 = s.totals.iter().sum();
        assert_eq!(sum, 280 - 100);
        // 60 of 170 cycles of the agent.
        assert_eq!(s.serial(), 60);
        assert_eq!(s.serial_permille(), 352);
    }

    #[test]
    fn waiting_is_only_kernel_time_between_halts_without_user_code() {
        let mut s = TimeSplit::new();
        s.switch_to(Bucket::Kernel, 0);
        s.user_exit(Cause::Syscall(0));
        // Work for a system call, and then the first halt.
        s.switch_to(Bucket::HvAgent, 50);
        s.agent_halts();
        assert_eq!(s.waiting(), 0);
        // Two rounds of looking for a completion.
        s.switch_to(Bucket::Kernel, 50);
        s.switch_to(Bucket::HvAgent, 57);
        s.agent_halts();
        s.switch_to(Bucket::P0, 57);
        s.switch_to(Bucket::Kernel, 90);
        s.switch_to(Bucket::HvAgent, 93);
        s.agent_halts();
        assert_eq!(s.waiting(), 7 + 3);
        // The rest of the system call ends with user code, so it is work.
        s.switch_to(Bucket::Kernel, 93);
        s.switch_to(Bucket::User, 113);
        s.user_exit(Cause::PageFault);
        s.agent_halts();
        assert_eq!(s.waiting(), 10);
        assert_eq!(s.serial(), 50 + 20);
    }

    #[test]
    fn report_lists_the_causes_by_time() {
        let mut s = TimeSplit::new();
        s.restart(b"gcc", 0);
        for (cause, cycles) in [
            (Cause::Syscall(9), 3_000),
            (Cause::PageFault, 9_000),
            (Cause::Syscall(9), 2_000),
            (Cause::Syscall(u64::MAX), 1_000),
        ] {
            s.switch_to(Bucket::User, s.last_tsc);
            s.user_exit(cause);
            s.switch_to(Bucket::Kernel, s.last_tsc + 5_000);
            s.switch_to(Bucket::HvRunUser, s.last_tsc + cycles);
        }
        assert_eq!(
            s.report(1_000).to_string(),
            "TIME_SPLIT gcc user=20000 run_user=0 kernel=15000 mmu=0 waiting=0 p0=0 us exits=4 serial=42.8%\n\
             TIME_SPLIT gcc page_fault us=9000 count=1\n\
             TIME_SPLIT gcc syscall_9 us=5000 count=2\n\
             TIME_SPLIT gcc other us=1000 count=1\n"
        );
    }

    #[test]
    fn restart_keeps_what_is_running() {
        let mut s = TimeSplit::new();
        s.user_exit(Cause::Syscall(61));
        s.switch_to(Bucket::Kernel, 10);
        s.restart(b"a label that is longer than the buffer for it", 20);
        s.switch_to(Bucket::User, 25);
        assert_eq!(s.total(Bucket::Kernel), 5);
        assert_eq!(s.causes[61].cycles, 5);
        assert_eq!(s.label().len(), 32);
    }

    #[test]
    fn a_clock_that_steps_back_adds_nothing() {
        let mut s = TimeSplit::new();
        s.switch_to(Bucket::User, 100);
        s.switch_to(Bucket::Kernel, 90);
        s.switch_to(Bucket::User, 105);
        assert_eq!(s.total(Bucket::User), 0);
        assert_eq!(s.total(Bucket::Kernel), 5);
    }
}
