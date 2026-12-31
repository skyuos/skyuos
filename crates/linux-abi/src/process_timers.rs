//! Timers that send signals: `alarm`, `setitimer(ITIMER_REAL)` and `timer_create`.
//!
//! Timers belong to a process and are kept per thread group. The run loop calls
//! [`ProcessTimers::expire`] and arms the hardware timer for
//! [`ProcessTimers::next_deadline_ns`].
//!
//! Only clocks that measure real time are supported. `ITIMER_VIRTUAL`, `ITIMER_PROF` and the CPU
//! clocks of `timer_create` would need a timer that runs only while the process does.

use alloc::collections::BTreeMap;
use alloc::vec::Vec;

use crate::errno::Errno;
use crate::process::ProcessTable;
use crate::scheduler::{TimeSpec, CLOCK_MONOTONIC, CLOCK_REALTIME};
use crate::signals::{
    is_valid_signal, send_signal_group, send_signal_task, SigInfo, SignalSendOutcome, SignalTable,
    SignalTarget, SIGALRM,
};
use crate::task::TaskId;
use crate::timerfd::{ITimerSpec, IntervalTimer, CLOCK_BOOTTIME, TFD_TIMER_ABSTIME};

/// `setitimer` timer that measures real time and sends `SIGALRM`.
pub const ITIMER_REAL: i32 = 0;
/// `timer_settime` flag: `it_value` is an absolute time.
pub const TIMER_ABSTIME: u32 = 1;

/// `sigev_notify`: send the signal to the process.
pub const SIGEV_SIGNAL: i32 = 0;
/// `sigev_notify`: send nothing. The program asks for the remaining time.
pub const SIGEV_NONE: i32 = 1;
/// `sigev_notify`: start a thread, which is up to libc. The kernel sends the signal.
pub const SIGEV_THREAD: i32 = 2;
/// `sigev_notify` flag: send the signal to the thread `sigev_notify_thread_id`.
pub const SIGEV_THREAD_ID: i32 = 4;

/// Size in bytes of `struct sigevent`.
pub const SIGEVENT_SIZE: usize = 64;
/// Size in bytes of `struct itimerval`.
pub const ITIMERVAL_SIZE: usize = 32;

/// Most `timer_create` timers of all processes together. Each takes about 100 bytes of heap.
pub const MAX_POSIX_TIMERS: usize = 1024;

/// Shortest time from one signal of a periodic timer to its next. Expirations in between count
/// as overruns. Without it, a timer that fires faster than its handler runs would leave the
/// program no time at all.
pub const MIN_TICK_NS: u64 = 100_000;

const NSEC_PER_USEC: i64 = 1_000;

/// What a `timer_create` timer does when it expires.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TimerEvent {
    target: Option<SignalTarget>,
    signo: u32,
    /// `sigev_value`, or `None` for the ID of the timer.
    value: Option<u64>,
}

impl TimerEvent {
    /// The event of a timer that was created without a `struct sigevent`.
    pub const fn default_for(tgid: TaskId) -> Self {
        Self {
            target: Some(SignalTarget::Group(tgid)),
            signo: SIGALRM,
            value: None,
        }
    }

    /// Parses a `struct sigevent` from a thread of `tgid`.
    pub fn from_le_bytes(
        raw: &[u8; SIGEVENT_SIZE],
        procs: &ProcessTable,
        tgid: TaskId,
    ) -> Result<Self, Errno> {
        let int = |at: usize| i32::from_le_bytes([raw[at], raw[at + 1], raw[at + 2], raw[at + 3]]);
        let (value, _) = raw.split_first_chunk::<8>().ok_or(Errno::EINVAL)?;
        let (signo, notify, tid) = (int(8), int(12), int(16));
        let target = match notify {
            SIGEV_NONE => None,
            SIGEV_SIGNAL | SIGEV_THREAD => Some(SignalTarget::Group(tgid)),
            SIGEV_THREAD_ID => {
                let tid = u32::try_from(tid).ok().and_then(TaskId::new);
                let tid = tid.filter(|&tid| is_thread_of(procs, tid, tgid));
                Some(SignalTarget::Task(tid.ok_or(Errno::EINVAL)?))
            }
            _ => return Err(Errno::EINVAL),
        };
        let signo = signo as u32;
        if target.is_some() && !is_valid_signal(signo) {
            return Err(Errno::EINVAL);
        }
        Ok(Self {
            target,
            signo,
            value: Some(u64::from_le_bytes(*value)),
        })
    }
}

fn is_thread_of(procs: &ProcessTable, tid: TaskId, tgid: TaskId) -> bool {
    procs
        .process(tid)
        .is_some_and(|rec| rec.task.tgid == tgid && !rec.task.is_terminal())
}

/// Checks the clock of a `timer_create` call.
pub const fn validate_timer_clock(clock_id: i32) -> Result<(), Errno> {
    match clock_id {
        CLOCK_REALTIME | CLOCK_MONOTONIC | CLOCK_BOOTTIME => Ok(()),
        // The CPU, raw, coarse and alarm clocks exist, but no timer can use them here.
        2..=6 | 8 | 9 => Err(Errno::EOPNOTSUPP),
        _ => Err(Errno::EINVAL),
    }
}

/// Parses a `struct itimerval`.
pub fn itimerval_from_le_bytes(raw: &[u8; ITIMERVAL_SIZE]) -> Result<ITimerSpec, Errno> {
    let mut spec = ITimerSpec::from_le_bytes(raw);
    for time in [&mut spec.it_interval, &mut spec.it_value] {
        if time.tv_sec < 0 || !(0..1_000_000).contains(&time.tv_nsec) {
            return Err(Errno::EINVAL);
        }
        time.tv_nsec *= NSEC_PER_USEC;
    }
    Ok(spec)
}

/// Serializes to a `struct itimerval`. A timer with less than 1 µs left still shows 1 µs,
/// because 0 means that it is not armed.
pub fn itimerval_to_le_bytes(mut spec: ITimerSpec) -> [u8; ITIMERVAL_SIZE] {
    let armed = !spec.it_value.is_zero();
    for time in [&mut spec.it_interval, &mut spec.it_value] {
        time.tv_nsec /= NSEC_PER_USEC;
    }
    if armed && spec.it_value.is_zero() {
        spec.it_value.tv_nsec = 1;
    }
    spec.to_le_bytes()
}

/// Returns the whole seconds that `alarm` reports for `left`: rounded to the nearest second, but
/// never 0 for an armed timer.
pub const fn alarm_seconds(left: TimeSpec) -> u64 {
    let secs = left.tv_sec as u64;
    if (secs == 0 && left.tv_nsec > 0) || left.tv_nsec >= 500_000_000 {
        secs + 1
    } else {
        secs
    }
}

/// A timer that sends a signal, at most once per [`MIN_TICK_NS`].
#[derive(Clone, Copy, Debug)]
struct SignalTimer {
    timer: IntervalTimer,
    /// Earliest time of the next signal. Expirations before it count as overruns.
    not_before_ns: u64,
}

impl SignalTimer {
    const fn new(clock_id: i32) -> Self {
        Self {
            timer: IntervalTimer::new(clock_id),
            not_before_ns: 0,
        }
    }

    /// Arms or disarms the timer like [`IntervalTimer::settime`].
    fn settime(
        &mut self,
        flags: u32,
        spec: ITimerSpec,
        now_ns: u64,
        wall_offset_ns: i64,
    ) -> Result<ITimerSpec, Errno> {
        let old = self.timer.settime(flags, spec, now_ns, wall_offset_ns)?;
        self.not_before_ns = 0;
        Ok(old)
    }

    /// Takes the expirations up to `now_ns`, or none if it is too early for another signal.
    fn take_due(&mut self, now_ns: u64) -> u64 {
        if now_ns < self.not_before_ns {
            return 0;
        }
        self.timer.advance(now_ns);
        let ticks = self.timer.take_expirations();
        if ticks > 0 {
            self.not_before_ns = now_ns.saturating_add(MIN_TICK_NS);
        }
        ticks
    }

    /// Returns when the timer needs service: as soon as it may send a signal if it has expirations
    /// that nobody took yet.
    fn due_ns(&self) -> Option<u64> {
        let due_ns = if self.timer.expirations() > 0 {
            0
        } else {
            self.timer.deadline_ns()?
        };
        Some(due_ns.max(self.not_before_ns))
    }
}

#[derive(Clone, Copy, Debug)]
struct PosixTimer {
    timer: SignalTimer,
    event: TimerEvent,
    /// Overruns of the last signal that this timer sent.
    overrun: i32,
    /// Overruns of the signal before it, which is the last one that was delivered while the last
    /// one sent is still pending.
    previous_overrun: i32,
}

#[derive(Debug)]
struct GroupTimers {
    real: SignalTimer,
    posix: BTreeMap<i32, PosixTimer>,
    next_id: i32,
}

/// The timers of all processes.
#[derive(Debug, Default)]
pub struct ProcessTimers {
    groups: BTreeMap<TaskId, GroupTimers>,
    /// Earliest deadline of all timers that send a signal.
    next_deadline_ns: Option<u64>,
}

fn add_overrun(overrun: i32, ticks: u64) -> i32 {
    overrun.saturating_add(i32::try_from(ticks).unwrap_or(i32::MAX))
}

impl ProcessTimers {
    /// Returns the earliest deadline of all timers that send a signal.
    pub const fn next_deadline_ns(&self) -> Option<u64> {
        self.next_deadline_ns
    }

    fn update_next_deadline(&mut self) {
        self.next_deadline_ns = self
            .groups
            .values()
            .flat_map(|group| {
                let posix = group.posix.values().filter(|t| t.event.target.is_some());
                posix.map(|t| &t.timer).chain([&group.real])
            })
            .filter_map(SignalTimer::due_ns)
            .min();
    }

    fn group_mut(&mut self, tgid: TaskId) -> &mut GroupTimers {
        self.groups.entry(tgid).or_insert_with(|| GroupTimers {
            real: SignalTimer::new(CLOCK_MONOTONIC),
            posix: BTreeMap::new(),
            next_id: 0,
        })
    }

    fn posix(&self, tgid: TaskId, id: i32) -> Result<&PosixTimer, Errno> {
        let group = self.groups.get(&tgid).ok_or(Errno::EINVAL)?;
        group.posix.get(&id).ok_or(Errno::EINVAL)
    }

    /// Returns the `ITIMER_REAL` timer of `tgid`.
    pub fn real(&self, tgid: TaskId, now_ns: u64) -> ITimerSpec {
        self.groups
            .get(&tgid)
            .map_or(ITimerSpec::ZERO, |group| group.real.timer.gettime(now_ns))
    }

    /// Sets the `ITIMER_REAL` timer of `tgid`, and returns the old setting.
    pub fn set_real(
        &mut self,
        tgid: TaskId,
        spec: ITimerSpec,
        now_ns: u64,
    ) -> Result<ITimerSpec, Errno> {
        let old = self.group_mut(tgid).real.settime(0, spec, now_ns, 0);
        self.update_next_deadline();
        old
    }

    /// Creates a timer for `tgid` and returns its ID.
    pub fn create(&mut self, tgid: TaskId, clock_id: i32, event: TimerEvent) -> Result<i32, Errno> {
        validate_timer_clock(clock_id)?;
        let count: usize = self.groups.values().map(|group| group.posix.len()).sum();
        if count >= MAX_POSIX_TIMERS {
            return Err(Errno::EAGAIN);
        }
        let group = self.group_mut(tgid);
        while group.posix.contains_key(&group.next_id) {
            group.next_id = group.next_id.checked_add(1).unwrap_or(0);
        }
        let id = group.next_id;
        group.next_id = id.checked_add(1).unwrap_or(0);
        let timer = PosixTimer {
            timer: SignalTimer::new(clock_id),
            event,
            overrun: 0,
            previous_overrun: 0,
        };
        group.posix.insert(id, timer);
        Ok(id)
    }

    /// Arms or disarms timer `id` of `tgid`, and returns the old setting. The caller discards the
    /// signal that the timer may have pending.
    pub fn settime(
        &mut self,
        tgid: TaskId,
        id: i32,
        flags: u32,
        spec: ITimerSpec,
        now_ns: u64,
        wall_offset_ns: i64,
    ) -> Result<ITimerSpec, Errno> {
        let group = self.groups.get_mut(&tgid).ok_or(Errno::EINVAL)?;
        let timer = group.posix.get_mut(&id).ok_or(Errno::EINVAL)?;
        // Linux ignores all other flags.
        let flags = if (flags & TIMER_ABSTIME) != 0 {
            TFD_TIMER_ABSTIME
        } else {
            0
        };
        let old = timer.timer.settime(flags, spec, now_ns, wall_offset_ns)?;
        timer.overrun = 0;
        timer.previous_overrun = 0;
        self.update_next_deadline();
        Ok(old)
    }

    /// Returns the remaining time and the interval of timer `id` of `tgid`.
    pub fn gettime(&self, tgid: TaskId, id: i32, now_ns: u64) -> Result<ITimerSpec, Errno> {
        Ok(self.posix(tgid, id)?.timer.timer.gettime(now_ns))
    }

    /// Returns how many expirations the last delivered signal of timer `id` stands for, in
    /// addition to its own.
    pub fn overrun(&self, tgid: TaskId, id: i32, signals: &mut SignalTable) -> Result<i32, Errno> {
        let timer = self.posix(tgid, id)?;
        let is_pending = timer.event.target.is_some_and(|target| {
            signals
                .timer_overrun_mut(target, timer.event.signo, id)
                .is_some()
        });
        Ok(if is_pending {
            timer.previous_overrun
        } else {
            timer.overrun
        })
    }

    /// Deletes timer `id` of `tgid`. The caller discards the signal that it may have pending.
    pub fn delete(&mut self, tgid: TaskId, id: i32) -> Result<(), Errno> {
        let group = self.groups.get_mut(&tgid).ok_or(Errno::EINVAL)?;
        group.posix.remove(&id).ok_or(Errno::EINVAL)?;
        self.update_next_deadline();
        Ok(())
    }

    /// Deletes the `timer_create` timers of `tgid`, as `execve` does. `ITIMER_REAL` runs on.
    pub fn delete_on_exec(&mut self, tgid: TaskId) {
        if let Some(group) = self.groups.get_mut(&tgid) {
            group.posix.clear();
            self.update_next_deadline();
        }
    }

    /// Deletes all timers of a process that has exited.
    pub fn remove_group(&mut self, tgid: TaskId) {
        if self.groups.remove(&tgid).is_some() {
            self.update_next_deadline();
        }
    }

    /// Sends the signals of all timers that have expired by `now_ns`. The caller wakes the
    /// threads in the returned outcomes.
    pub fn expire(
        &mut self,
        now_ns: u64,
        procs: &mut ProcessTable,
        signals: &mut SignalTable,
    ) -> Vec<SignalSendOutcome> {
        let mut sent = Vec::new();
        if self.next_deadline_ns.is_none_or(|next| next > now_ns) {
            return sent;
        }
        for (&tgid, group) in &mut self.groups {
            if group.real.take_due(now_ns) > 0 {
                let info = SigInfo::for_kernel(SIGALRM);
                sent.extend(send_signal_group(procs, signals, tgid, SIGALRM, info));
            }
            for (&id, timer) in &mut group.posix {
                let Some(target) = timer.event.target else {
                    continue;
                };
                let ticks = timer.timer.take_due(now_ns);
                if ticks == 0 {
                    continue;
                }
                let signo = timer.event.signo;
                if let Some(pending) = signals.timer_overrun_mut(target, signo, id) {
                    timer.overrun = add_overrun(timer.overrun, ticks);
                    *pending = timer.overrun as u32;
                    continue;
                }
                timer.previous_overrun = timer.overrun;
                timer.overrun = add_overrun(0, ticks - 1);
                let value = timer.event.value.unwrap_or(id as u32 as u64);
                let info = SigInfo::for_timer(signo, id, timer.overrun, value);
                // The signal is lost if the thread is gone.
                sent.extend(match target {
                    SignalTarget::Group(tgid) => {
                        send_signal_group(procs, signals, tgid, signo, info).ok()
                    }
                    SignalTarget::Task(tid) if is_thread_of(procs, tid, tgid) => {
                        send_signal_task(procs, signals, tid, signo, info).ok()
                    }
                    SignalTarget::Task(_) => None,
                });
            }
        }
        self.update_next_deadline();
        sent
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fd_table::{FDTable, DEFAULT_MAX_FDS};
    use crate::process::init_pid;
    use crate::signals::{discard_timer_signals, SigSet, SI_KERNEL, SI_TIMER};
    use crate::vm_mappings::VmMapSet;
    use hv_abi::UserRegs;

    const MS: u64 = 1_000_000;

    /// Makes an init that blocks all signals.
    fn setup() -> (ProcessTable, SignalTable, ProcessTimers, TaskId) {
        let mut procs = ProcessTable::new();
        let fds = FDTable::new(DEFAULT_MAX_FDS);
        let tid = procs
            .register_init(1, VmMapSet::new(), fds, UserRegs::default())
            .unwrap();
        procs.set_sigmask(tid, u64::MAX).unwrap();
        (procs, SignalTable::new(), ProcessTimers::default(), tid)
    }

    fn every(value_ns: u64, interval_ns: u64) -> ITimerSpec {
        ITimerSpec {
            it_interval: TimeSpec::from_ns(interval_ns),
            it_value: TimeSpec::from_ns(value_ns),
        }
    }

    fn event(signo: i32, notify: i32, tid: i32) -> [u8; SIGEVENT_SIZE] {
        let mut raw = [0u8; SIGEVENT_SIZE];
        raw[..8].copy_from_slice(&77u64.to_le_bytes());
        raw[8..12].copy_from_slice(&signo.to_le_bytes());
        raw[12..16].copy_from_slice(&notify.to_le_bytes());
        raw[16..20].copy_from_slice(&tid.to_le_bytes());
        raw
    }

    fn take(signals: &mut SignalTable, tid: TaskId) -> Option<SigInfo> {
        let taken = signals.dequeue_for_task(tid, init_pid(), SigSet::EMPTY);
        taken.map(|sig| sig.info)
    }

    #[test]
    fn itimerval_and_alarm_round_as_on_linux() {
        let mut raw = [0u8; ITIMERVAL_SIZE];
        raw[8..16].copy_from_slice(&999_999u64.to_le_bytes());
        raw[16..24].copy_from_slice(&3u64.to_le_bytes());
        let spec = itimerval_from_le_bytes(&raw).unwrap();
        assert_eq!(spec, every(3_000 * MS, 999_999_000));
        assert_eq!(itimerval_to_le_bytes(spec), raw);
        for (at, bad) in [(8, 1_000_000i64), (24, -1), (0, -1)] {
            let mut raw = raw;
            raw[at..at + 8].copy_from_slice(&bad.to_le_bytes());
            assert_eq!(itimerval_from_le_bytes(&raw), Err(Errno::EINVAL));
        }
        // An armed timer never looks like one that is not.
        assert_eq!(itimerval_to_le_bytes(every(999, 0))[24], 1);
        assert_eq!(itimerval_to_le_bytes(ITimerSpec::ZERO), [0; 32]);
        for (left_ms, secs) in [(0, 0), (1, 1), (1_499, 1), (1_500, 2), (2_000, 2)] {
            assert_eq!(alarm_seconds(TimeSpec::from_ns(left_ms * MS)), secs);
        }
    }

    #[test]
    fn sigevent_names_the_signal_and_the_thread() {
        let (procs, _, _, tid) = setup();
        let parse = |raw| TimerEvent::from_le_bytes(&raw, &procs, tid);
        let expected = |target, signo| {
            Ok(TimerEvent {
                target,
                signo,
                value: Some(77),
            })
        };
        let group = Some(SignalTarget::Group(tid));
        assert_eq!(parse(event(10, SIGEV_SIGNAL, 0)), expected(group, 10));
        assert_eq!(parse(event(32, SIGEV_THREAD, 0)), expected(group, 32));
        assert_eq!(parse(event(0, SIGEV_NONE, 0)), expected(None, 0));
        let task = Some(SignalTarget::Task(tid));
        assert_eq!(parse(event(32, SIGEV_THREAD_ID, 1)), expected(task, 32));
        for (signo, notify, tid) in [
            (0, SIGEV_SIGNAL, 0),
            (65, SIGEV_SIGNAL, 0),
            (-1, SIGEV_THREAD_ID, 1),
            (10, 3, 0),
            (10, SIGEV_THREAD_ID, 0),
            (10, SIGEV_THREAD_ID, 9),
        ] {
            assert_eq!(parse(event(signo, notify, tid)), Err(Errno::EINVAL));
        }
    }

    #[test]
    fn expirations_become_one_signal_until_it_is_taken() {
        let (mut procs, mut signals, mut timers, tid) = setup();
        for signo in [10, 40] {
            let event = TimerEvent::from_le_bytes(&event(signo, 0, 0), &procs, tid).unwrap();
            let id = timers.create(tid, CLOCK_MONOTONIC, event).unwrap();
            let settime = timers.settime(tid, id, 0, every(MS, MS), 0, 0);
            assert_eq!(settime, Ok(ITimerSpec::ZERO));
            assert_eq!(timers.next_deadline_ns(), Some(MS));
            assert!(timers.expire(MS - 1, &mut procs, &mut signals).is_empty());

            // Three expirations at once, and one more while the signal is pending.
            assert_eq!(timers.expire(3 * MS, &mut procs, &mut signals).len(), 1);
            assert_eq!(timers.overrun(tid, id, &mut signals), Ok(0));
            assert!(timers.expire(4 * MS, &mut procs, &mut signals).is_empty());
            let info = take(&mut signals, tid).unwrap();
            assert_eq!((info.si_signo, info.si_code), (signo, SI_TIMER));
            assert_eq!((info.si_pid, info.si_uid, info.si_value), (id, 3, 77));
            assert_eq!(timers.overrun(tid, id, &mut signals), Ok(3));
            assert_eq!(take(&mut signals, tid), None);

            // The next signal has a count of its own. Until it is taken, the old one counts.
            timers.expire(5 * MS, &mut procs, &mut signals);
            assert_eq!(timers.overrun(tid, id, &mut signals), Ok(3));
            assert_eq!(take(&mut signals, tid).unwrap().si_uid, 0);
            assert_eq!(timers.overrun(tid, id, &mut signals), Ok(0));
            assert_eq!(timers.delete(tid, id), Ok(()));
            assert_eq!(timers.next_deadline_ns(), None);
        }
    }

    #[test]
    fn no_signal_of_a_timer_is_lost() {
        let (mut procs, mut signals, mut timers, tid) = setup();
        for signo in [10, 40] {
            // The signal is already pending, as often as possible.
            let info = SigInfo::for_kill(signo, tid, 0);
            let from_kill = (0..100)
                .filter(|_| signals.enqueue_group(tid, signo, info) == Ok(true))
                .count();
            let ids: Vec<i32> = (0..50)
                .map(|_| {
                    let event = event(signo as i32, SIGEV_SIGNAL, 0);
                    let event = TimerEvent::from_le_bytes(&event, &procs, tid).unwrap();
                    let id = timers.create(tid, CLOCK_MONOTONIC, event).unwrap();
                    timers.settime(tid, id, 0, every(MS, 0), 0, 0).unwrap();
                    id
                })
                .collect();
            assert_eq!(timers.expire(MS, &mut procs, &mut signals).len(), 50);
            // One is deleted before its signal is delivered.
            timers.delete(tid, ids[7]).unwrap();
            discard_timer_signals(&mut procs, &mut signals, tid, Some(ids[7]));
            for _ in 0..from_kill {
                assert!(signals.pending_mask(tid, tid).contains(signo));
                assert_eq!(take(&mut signals, tid), Some(info));
            }
            for id in ids.iter().filter(|&&id| id != ids[7]) {
                assert!(signals.pending_mask(tid, tid).contains(signo));
                assert_eq!(take(&mut signals, tid).unwrap().si_pid, *id);
            }
            assert!(signals.pending_mask(tid, tid).is_empty());
            assert_eq!(take(&mut signals, tid), None);
        }
    }

    #[test]
    fn a_fast_timer_leaves_time_for_the_program() {
        let (mut procs, mut signals, mut timers, tid) = setup();
        let event = TimerEvent::default_for(tid);
        let id = timers.create(tid, CLOCK_MONOTONIC, event).unwrap();
        timers.settime(tid, id, 0, every(1, 1), 0, 0).unwrap();
        timers.expire(MS, &mut procs, &mut signals);
        let next = MS + MIN_TICK_NS;
        assert_eq!(timers.next_deadline_ns(), Some(next));
        let info = take(&mut signals, tid).unwrap();
        assert_eq!(u64::from(info.si_uid), MS - 1);
        assert_eq!((info.si_signo, info.si_value), (14, id as u64));
        // Other timers don't make it fire earlier.
        timers.set_real(tid, every(1, 0), MS).unwrap();
        timers.expire(next - 1, &mut procs, &mut signals);
        assert_eq!(take(&mut signals, tid).unwrap().si_code, SI_KERNEL);
        assert_eq!(take(&mut signals, tid), None);
        timers.expire(next, &mut procs, &mut signals);
        assert_eq!(
            u64::from(take(&mut signals, tid).unwrap().si_uid),
            MIN_TICK_NS - 1
        );
        // A new setting starts at once.
        timers.settime(tid, id, 0, every(1, 0), next, 0).unwrap();
        assert_eq!(timers.next_deadline_ns(), Some(next + 1));
    }

    #[test]
    fn a_timer_never_fires_ahead_of_its_time() {
        let (mut procs, mut signals, mut timers, tid) = setup();
        let event = TimerEvent::from_le_bytes(&event(10, 0, 0), &procs, tid).unwrap();
        let id = timers.create(tid, CLOCK_MONOTONIC, event).unwrap();
        for (interval, late) in [(MIN_TICK_NS, 0), (MS, MS - 1), (MS, MS - MIN_TICK_NS / 2)] {
            let spec = every(interval, interval);
            timers.settime(tid, id, 0, spec, 0, 0).unwrap();
            timers.set_real(tid, spec, 0).unwrap();
            for tick in 1..=5 {
                // Both send a signal for each expiration, however late the last one was.
                let now = tick * interval + if tick % 2 == 1 { late } else { 0 };
                let now = now.max(timers.next_deadline_ns().unwrap());
                assert!(now < (tick + 1) * interval, "tick {tick} at {now}");
                assert_eq!(timers.expire(now, &mut procs, &mut signals).len(), 2);
                assert_eq!(take(&mut signals, tid).unwrap().si_signo, 10);
                assert_eq!(take(&mut signals, tid).unwrap().si_signo, 14);
                assert_eq!(timers.overrun(tid, id, &mut signals), Ok(0));
                let left = every((tick + 1) * interval - now, interval);
                assert_eq!(timers.gettime(tid, id, now), Ok(left));
                assert_eq!(timers.real(tid, now), left);
            }
        }
    }

    #[test]
    fn absolute_times_and_timers_without_a_signal() {
        let (mut procs, mut signals, mut timers, tid) = setup();
        let none = TimerEvent::from_le_bytes(&event(0, SIGEV_NONE, 0), &procs, tid).unwrap();
        let quiet = timers.create(tid, CLOCK_BOOTTIME, none).unwrap();
        timers
            .settime(tid, quiet, 0, every(5 * MS, 0), 0, 0)
            .unwrap();
        assert_eq!(timers.next_deadline_ns(), None);
        assert_eq!(timers.gettime(tid, quiet, 2 * MS), Ok(every(3 * MS, 0)));
        assert_eq!(timers.gettime(tid, quiet, 6 * MS), Ok(ITimerSpec::ZERO));

        // The wall clock is 10 ms ahead, so 12 ms on it are 2 ms after boot. Other flags than
        // `TIMER_ABSTIME` have no effect.
        let id = timers
            .create(tid, CLOCK_REALTIME, TimerEvent::default_for(tid))
            .unwrap();
        let at = every(12 * MS, 0);
        timers
            .settime(tid, id, TIMER_ABSTIME | 8, at, MS, 10 * MS as i64)
            .unwrap();
        assert_eq!(timers.next_deadline_ns(), Some(2 * MS));
        assert_eq!(timers.gettime(tid, id, MS), Ok(every(MS, 0)));
        // One that is already over fires at once.
        timers
            .settime(tid, id, TIMER_ABSTIME, at, 3 * MS, 10 * MS as i64)
            .unwrap();
        assert_eq!(timers.expire(3 * MS, &mut procs, &mut signals).len(), 1);
        assert_eq!(timers.next_deadline_ns(), None);
    }

    #[test]
    fn exec_and_exit_delete_timers() {
        let (mut procs, mut signals, mut timers, tid) = setup();
        let event = TimerEvent::default_for(tid);
        let id = timers.create(tid, CLOCK_MONOTONIC, event).unwrap();
        timers.settime(tid, id, 0, every(MS, 0), 0, 0).unwrap();
        assert_eq!(
            timers.set_real(tid, every(9 * MS, 0), 0),
            Ok(ITimerSpec::ZERO)
        );
        assert_eq!(timers.next_deadline_ns(), Some(MS));
        timers.expire(MS, &mut procs, &mut signals);
        assert!(signals.pending_mask(tid, tid).contains(SIGALRM));

        timers.delete_on_exec(tid);
        discard_timer_signals(&mut procs, &mut signals, tid, None);
        assert!(signals.pending_mask(tid, tid).is_empty());
        assert_eq!(timers.gettime(tid, id, MS), Err(Errno::EINVAL));
        assert_eq!(timers.real(tid, 2 * MS), every(7 * MS, 0));

        timers.remove_group(tid);
        assert_eq!(timers.next_deadline_ns(), None);
        assert_eq!(timers.real(tid, 2 * MS), ITimerSpec::ZERO);
    }

    #[test]
    fn the_number_of_timers_is_limited() {
        let (_, _, mut timers, tid) = setup();
        let event = TimerEvent::default_for(tid);
        for id in 0..MAX_POSIX_TIMERS as i32 {
            assert_eq!(timers.create(tid, CLOCK_MONOTONIC, event), Ok(id));
        }
        let more = timers.create(tid, CLOCK_MONOTONIC, event);
        assert_eq!(more, Err(Errno::EAGAIN));
        timers.delete(tid, 5).unwrap();
        // IDs are not used again soon, so that a stale one does not hit a new timer.
        let next = timers.create(tid, CLOCK_MONOTONIC, event);
        assert_eq!(next, Ok(MAX_POSIX_TIMERS as i32));
    }
}
