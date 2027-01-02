//! Splits the time of a boot between agent user code, the agent kernel,
//! `cvm-hv` and Partition 0.
//!
//! The split answers how much a guest can gain from a second vCPU: under one
//! kernel lock only user code runs in parallel. [`TimeSplit`] is a single clock
//! that is always charged to exactly one [`Bucket`], so the buckets add up to
//! the elapsed time. It holds no `unsafe` code and reads no clock itself.

use core::fmt;

/// Number of the system call with which a benchmark names its next phase, in
/// the 24 bytes of its first three arguments.
///
/// Linux has no such call, so the agent kernel just fails it with `ENOSYS`.
/// `cvm-hv` sees it at once, unlike a line on the console, which Partition 0
/// prints later. `tests/lx32-builds/init_launcher.c` makes the call.
pub const PHASE_SYSCALL: u64 = 0x4c58_3332;

/// Returns the name of the phase that a system call starts, padded with zeros,
/// or `None` if it starts none.
#[must_use]
pub fn phase_name(nr: u64, args: [u64; 3]) -> Option<[u8; 24]> {
    if nr != PHASE_SYSCALL {
        return None;
    }
    let mut name = [0; 24];
    for (bytes, arg) in name.as_chunks_mut::<8>().0.iter_mut().zip(args) {
        *bytes = arg.to_le_bytes();
    }
    Some(name)
}

/// Who the processor is working for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Bucket {
    /// Agent user code, and the switch into and out of it: registers, `XSAVE`
    /// state, segment bases and page tables.
    User,
    /// The agent kernel (`ASID 0` of the agent).
    Kernel,
    /// `cvm-hv`, for the rest of a call that runs agent user code.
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
    /// All kernel time, also the waiting part.
    cycles: u64,
    waiting: u64,
    /// Time of Partition 0 while the kernel was at this.
    p0: u64,
    count: u64,
}

impl CauseTotal {
    /// The time in which the kernel did something for this cause.
    const fn work(&self) -> u64 {
        self.cycles.saturating_sub(self.waiting)
    }
}

const NO_CAUSE: CauseTotal = CauseTotal {
    cycles: 0,
    waiting: 0,
    p0: 0,
    count: 0,
};

/// Time split since the last [`TimeSplit::restart`], in TSC cycles.
pub struct TimeSplit {
    last_tsc: u64,
    bucket: Bucket,
    /// User code has run since the agent kernel did.
    ran_user: bool,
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
            ran_user: false,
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

    /// Charges the time up to `tsc` to the current bucket, which goes on.
    ///
    /// A report needs this, or the time since the last switch is missing.
    pub fn charge_until(&mut self, tsc: u64) {
        self.switch_to(self.bucket, tsc);
    }

    /// Starts a new phase named `label` at `tsc`. The current bucket and cause
    /// stay, because a phase can begin in the middle of a system call.
    pub fn restart(&mut self, label: &[u8], tsc: u64) {
        self.last_tsc = tsc;
        self.totals = [0; BUCKETS];
        self.since_halt = 0;
        self.waiting = 0;
        self.causes.fill(NO_CAUSE);
        let label = label.split(|&b| b == 0).next().unwrap_or_default();
        self.label_len = label.len().min(self.label.len());
        self.label[..self.label_len].copy_from_slice(&label[..self.label_len]);
    }

    /// Charges the time since the last call to the current bucket, and the time
    /// from `tsc` on to `bucket`.
    ///
    /// [`Bucket::HvRunUser`] becomes [`Bucket::HvAgent`] if the call ends before
    /// any user code has run, for example because an event is pending.
    pub fn switch_to(&mut self, bucket: Bucket, tsc: u64) {
        let elapsed = tsc.saturating_sub(self.last_tsc);
        self.last_tsc = self.last_tsc.max(tsc);
        let last = match (self.bucket, bucket) {
            (Bucket::HvRunUser, Bucket::Kernel | Bucket::P0) if !self.ran_user => Bucket::HvAgent,
            (last, _) => last,
        };
        match bucket {
            Bucket::User => self.ran_user = true,
            Bucket::Kernel => self.ran_user = false,
            _ => {}
        }
        self.totals[last as usize] += elapsed;
        let cause = &mut self.causes[self.cause];
        match last {
            Bucket::Kernel | Bucket::HvAgent => {
                self.since_halt += elapsed;
                cause.cycles += elapsed;
            }
            Bucket::P0 => cause.p0 += elapsed,
            Bucket::User | Bucket::HvRunUser => {}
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
            self.causes[self.cause].waiting += self.since_halt;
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
    /// percent. Switching into and out of user code doesn't need the lock.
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
/// causes that gave the kernel the most work. The time in which the kernel
/// waited is separate, as is that of Partition 0 meanwhile.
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
                .max_by_key(|&slot| (s.causes[slot].work(), s.causes[slot].cycles));
            let Some(slot) = next else { break };
            shown[rank] = slot;
            let cause = s.causes[slot];
            write!(f, "TIME_SPLIT {} ", s.label())?;
            match slot {
                PAGE_FAULT_SLOT => write!(f, "page_fault")?,
                OTHER_SLOT => write!(f, "other")?,
                nr => write!(f, "syscall_{nr}")?,
            }
            writeln!(
                f,
                " us={} waiting={} p0={} count={}",
                self.us(cause.work()),
                self.us(cause.waiting),
                self.us(cause.p0),
                cause.count
            )?;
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
    fn a_call_that_runs_no_user_code_counts_as_kernel_work() {
        let mut s = TimeSplit::new();
        s.restart(b"run", 0);
        s.switch_to(Bucket::Kernel, 0);
        s.switch_to(Bucket::HvRunUser, 10);
        s.switch_to(Bucket::User, 13);
        s.switch_to(Bucket::HvRunUser, 20);
        s.user_exit(Cause::Syscall(1));
        s.switch_to(Bucket::Kernel, 24);
        assert_eq!(s.total(Bucket::HvRunUser), 3 + 4);

        // An event is pending, so this one returns at once.
        s.switch_to(Bucket::HvRunUser, 30);
        s.switch_to(Bucket::Kernel, 35);
        assert_eq!(s.total(Bucket::HvRunUser), 3 + 4);
        assert_eq!(s.total(Bucket::HvAgent), 5);
        assert_eq!(s.causes[1].cycles, 6 + 5);
        assert_eq!(s.serial(), 10 + 6 + 5);
    }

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
        assert_eq!(s.causes[0].waiting, 10);
        assert_eq!(s.causes[0].p0, 90 - 57);
        assert_eq!(s.causes[0].work(), 50 + 20);
        assert_eq!(s.causes[PAGE_FAULT_SLOT].waiting, 0);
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
        // The most time of all, but the kernel waits.
        s.switch_to(Bucket::User, s.last_tsc);
        s.user_exit(Cause::Syscall(0));
        s.agent_halts();
        s.switch_to(Bucket::Kernel, s.last_tsc);
        s.switch_to(Bucket::P0, s.last_tsc + 10_000);
        s.agent_halts();
        s.switch_to(Bucket::Kernel, s.last_tsc + 30_000);
        assert_eq!(
            s.report(1_000).to_string(),
            "TIME_SPLIT gcc user=20000 run_user=0 kernel=25000 mmu=0 waiting=10000 p0=30000 us exits=5 serial=42.8%\n\
             TIME_SPLIT gcc page_fault us=9000 waiting=0 p0=0 count=1\n\
             TIME_SPLIT gcc syscall_9 us=5000 waiting=0 p0=0 count=2\n\
             TIME_SPLIT gcc other us=1000 waiting=0 p0=0 count=1\n\
             TIME_SPLIT gcc syscall_0 us=0 waiting=10000 p0=30000 count=1\n"
        );
    }

    #[test]
    fn charging_until_a_report_completes_the_last_interval() {
        let mut s = TimeSplit::new();
        s.restart(b"run", 100);
        s.switch_to(Bucket::Kernel, 110);
        s.switch_to(Bucket::P0, 130);
        // The last interval is Partition 0's, and it switches to nothing after it.
        s.charge_until(190);
        assert_eq!(s.total(Bucket::P0), 10 + 60);
        assert_eq!(s.totals.iter().sum::<u64>(), 190 - 100);

        // What the report itself takes counts for no phase.
        s.restart(b"next", 500);
        s.switch_to(Bucket::Kernel, 520);
        assert_eq!(s.total(Bucket::P0), 20);
        assert_eq!(s.totals.iter().sum::<u64>(), 20);
    }

    #[test]
    fn a_phase_starts_before_the_console_shows_it() {
        let word = |bytes: &[u8; 8]| u64::from_le_bytes(*bytes);
        let args = [word(b"cargo-bu"), word(b"ild\0\0\0\0\0"), 0];
        assert_eq!(phase_name(1, args), None);

        let mut s = TimeSplit::new();
        s.restart(b"boot", 0);
        let mut now = 0;
        // The launcher writes a line, names the phase and starts the command. Partition 0 prints
        // the line only after that.
        for nr in [1, PHASE_SYSCALL, 57, 59] {
            s.switch_to(Bucket::HvRunUser, now + 1);
            let nr_args = if nr == PHASE_SYSCALL { args } else { [0; 3] };
            if let Some(name) = phase_name(nr, nr_args) {
                assert_eq!(s.causes[1].count, 1);
                s.restart(&name, now + 1);
            }
            s.user_exit(Cause::Syscall(nr));
            s.switch_to(Bucket::Kernel, now + 2);
            s.switch_to(Bucket::User, now + 5);
            now += 5;
        }
        s.switch_to(Bucket::P0, now);
        assert_eq!(s.label(), "cargo-build");
        let counts = [1, 57, 59].map(|nr| s.causes[nr].count);
        assert_eq!(counts, [0, 1, 1]);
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
