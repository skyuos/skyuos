//! FIFO round-robin scheduler for one or more CPUs, POSIX clocks, `nanosleep`, `EV_TIMER` preemption,
//! and race-free idle halt (design §4.2, §5).

use alloc::collections::{BTreeMap, BTreeSet, VecDeque};
use alloc::vec;
use alloc::vec::Vec;

use frame_api::{EventMask, FrameError, VerifiedFrame};

use crate::errno::Errno;
use crate::run_loop::{
    EventDisposition, EventHandler, KernelLoop, PageFaultHandler, RunStopReason,
};
use crate::syscall::SyscallHandler;
use crate::task::{Task, TaskId, TaskState};

/// Nanoseconds per second (`1_000_000_000`).
pub const NSEC_PER_SEC: u64 = 1_000_000_000;

/// Linux `CLOCK_REALTIME` identifier (`0`).
pub const CLOCK_REALTIME: i32 = 0;

/// Linux `CLOCK_MONOTONIC` identifier (`1`).
pub const CLOCK_MONOTONIC: i32 = 1;

/// Linux `CLOCK_PROCESS_CPUTIME_ID` identifier (`2`).
pub const CLOCK_PROCESS_CPUTIME_ID: i32 = 2;

/// Linux `CLOCK_THREAD_CPUTIME_ID` identifier (`3`).
pub const CLOCK_THREAD_CPUTIME_ID: i32 = 3;

/// Linux `CLOCK_MONOTONIC_RAW` identifier (`4`).
pub const CLOCK_MONOTONIC_RAW: i32 = 4;

/// Default per-task preemption quantum in nanoseconds (2 ms, matching design §4.2 `HOST_QUANTUM`).
pub const DEFAULT_QUANTUM_NS: u64 = 2_000_000;

// Compile-time proof that `TimeSpec::from_ns(u64)` can never overflow signed `i64` seconds.
const _: () = assert!((u64::MAX / NSEC_PER_SEC) <= i64::MAX as u64);

/// Linux x86-64 `struct timespec` (`tv_sec` seconds + `tv_nsec` nanoseconds in `[0, 10^9)`).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct TimeSpec {
    /// Whole seconds component (must be `>= 0` for durations and timestamps).
    pub tv_sec: i64,
    /// Sub-second nanoseconds component (must satisfy `0 <= tv_nsec < 1_000_000_000`).
    pub tv_nsec: i64,
}

impl TimeSpec {
    /// Zero duration / epoch timestamp.
    pub const ZERO: Self = Self {
        tv_sec: 0,
        tv_nsec: 0,
    };

    /// Creates a raw [`TimeSpec`] without validating its fields.
    pub const fn new(tv_sec: i64, tv_nsec: i64) -> Self {
        Self { tv_sec, tv_nsec }
    }

    /// Validates that `tv_sec >= 0` and `0 <= tv_nsec < NSEC_PER_SEC`, returning
    /// [`Errno::EINVAL`] otherwise.
    pub const fn validate(self) -> Result<(), Errno> {
        if self.tv_sec < 0 || self.tv_nsec < 0 || self.tv_nsec >= NSEC_PER_SEC as i64 {
            return Err(Errno::EINVAL);
        }
        Ok(())
    }

    /// Returns `true` if `self` passes [`Self::validate`].
    pub const fn is_valid(self) -> bool {
        self.validate().is_ok()
    }

    /// Returns `true` if both `tv_sec` and `tv_nsec` are zero.
    pub const fn is_zero(self) -> bool {
        self.tv_sec == 0 && self.tv_nsec == 0
    }

    /// Validates and converts `self` to nanoseconds as a `u128`.
    ///
    /// Never overflows because `i64::MAX * 1_000_000_000 + 999_999_999 < u128::MAX`.
    pub const fn to_ns_u128(self) -> Result<u128, Errno> {
        if let Err(err) = self.validate() {
            return Err(err);
        }
        let secs = self.tv_sec as u128;
        let nsec = self.tv_nsec as u128;
        Ok(secs * (NSEC_PER_SEC as u128) + nsec)
    }

    /// Validates and converts `self` to nanoseconds as a `u64`, returning [`Errno::EOVERFLOW`]
    /// if the result exceeds `u64::MAX`.
    pub const fn to_ns(self) -> Result<u64, Errno> {
        if let Err(err) = self.validate() {
            return Err(err);
        }
        let secs = self.tv_sec as u64;
        let nsec = self.tv_nsec as u64;
        let Some(sec_ns) = secs.checked_mul(NSEC_PER_SEC) else {
            return Err(Errno::EOVERFLOW);
        };
        let Some(total) = sec_ns.checked_add(nsec) else {
            return Err(Errno::EOVERFLOW);
        };
        Ok(total)
    }

    /// Converts a `u64` nanosecond count into a normalized [`TimeSpec`].
    pub const fn from_ns(ns: u64) -> Self {
        Self {
            tv_sec: (ns / NSEC_PER_SEC) as i64,
            tv_nsec: (ns % NSEC_PER_SEC) as i64,
        }
    }

    /// Converts a `u128` nanosecond count into a normalized [`TimeSpec`], returning
    /// [`Errno::EOVERFLOW`] if whole seconds exceed `i64::MAX`.
    pub const fn from_ns_u128(ns: u128) -> Result<Self, Errno> {
        let secs = ns / (NSEC_PER_SEC as u128);
        let nsec = ns % (NSEC_PER_SEC as u128);
        if secs > i64::MAX as u128 {
            return Err(Errno::EOVERFLOW);
        }
        Ok(Self {
            tv_sec: secs as i64,
            tv_nsec: nsec as i64,
        })
    }

    /// Encodes `self` into 16 little-endian bytes matching the x86-64 Linux ABI layout.
    pub const fn to_le_bytes(self) -> [u8; 16] {
        let s = self.tv_sec.to_le_bytes();
        let n = self.tv_nsec.to_le_bytes();
        [
            s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7], n[0], n[1], n[2], n[3], n[4], n[5],
            n[6], n[7],
        ]
    }

    /// Decodes a [`TimeSpec`] from 16 little-endian bytes without validating its fields.
    pub const fn from_le_bytes(bytes: [u8; 16]) -> Self {
        let tv_sec = i64::from_le_bytes([
            bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
        ]);
        let tv_nsec = i64::from_le_bytes([
            bytes[8], bytes[9], bytes[10], bytes[11], bytes[12], bytes[13], bytes[14], bytes[15],
        ]);
        Self { tv_sec, tv_nsec }
    }
}

/// Reads the clock identified by Linux `clockid_t` from `frame`.
///
/// Supports [`CLOCK_REALTIME`], [`CLOCK_MONOTONIC`], and [`CLOCK_MONOTONIC_RAW`].
/// Any other clock identifier returns [`Errno::EINVAL`].
pub fn clock_gettime<F: VerifiedFrame>(frame: &F, clock_id: i32) -> Result<TimeSpec, Errno> {
    match clock_id {
        CLOCK_REALTIME | 5 => Ok(TimeSpec::from_ns(frame.wall_clock_ns())),
        CLOCK_MONOTONIC | CLOCK_MONOTONIC_RAW | 6 | 7 => {
            Ok(TimeSpec::from_ns(frame.monotonic_ns()))
        }
        _ => Err(Errno::EINVAL),
    }
}

/// Reads the clock identified by Linux `clockid_t` using `frame.monotonic_ns()` plus an explicit
/// signed monotonic-to-realtime offset for [`CLOCK_REALTIME`].
///
/// Negative realtime results saturate to `TimeSpec::ZERO`, matching [`VerifiedFrame::wall_clock_ns`].
/// Positive sums exceeding `u64::MAX` remain exact via `i128` -> `u128` conversion.
pub fn clock_gettime_with_offset<F: VerifiedFrame>(
    frame: &F,
    clock_id: i32,
    realtime_offset_ns: i64,
) -> Result<TimeSpec, Errno> {
    match clock_id {
        CLOCK_REALTIME | 5 => {
            let sum = i128::from(frame.monotonic_ns()) + i128::from(realtime_offset_ns);
            if sum <= 0 {
                Ok(TimeSpec::ZERO)
            } else {
                TimeSpec::from_ns_u128(sum as u128)
            }
        }
        CLOCK_MONOTONIC | CLOCK_MONOTONIC_RAW | 6 | 7 => {
            Ok(TimeSpec::from_ns(frame.monotonic_ns()))
        }
        _ => Err(Errno::EINVAL),
    }
}

/// Outcome of a [`Scheduler::nanosleep`] request.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum SleepOutcome {
    /// Duration was zero (or deadline could not advance beyond `now`); task stays runnable.
    Immediate,
    /// Task transitioned to [`TaskState::Blocked`] until monotonic `deadline_ns`.
    Sleeping { deadline_ns: u64 },
}

/// Result of a single [`Scheduler::idle_step`] or bounded [`Scheduler::idle_halt_until_runnable`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum IdleResult {
    /// At least one task is runnable and ready to be picked.
    TaskRunnable,
    /// Woke from idle (or observed pending events before halting) with drained `events` and
    /// `woken_tasks` sleepers transitioned back to [`TaskState::Runnable`].
    Woken {
        events: EventMask,
        woken_tasks: usize,
    },
    /// Exhausted `max_halts` without any runnable task or non-empty event mask.
    StillIdle,
}

/// Stateless [`EventHandler`] that preempts user mode whenever [`EventMask::TIMER`] is set.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TimerPreemptHandler;

impl<F: VerifiedFrame> EventHandler<F> for TimerPreemptHandler {
    fn handle_events(
        &mut self,
        _frame: &mut F,
        _task: &mut Task,
        events: EventMask,
    ) -> EventDisposition {
        if events.contains(EventMask::TIMER) {
            EventDisposition::Preempt
        } else {
            EventDisposition::Continue
        }
    }
}

/// What one CPU does.
#[derive(Clone, Copy, Debug, Default)]
struct Cpu {
    /// The task that it runs. Only this CPU chooses another one, but others can remove the task or
    /// mark it as blocked.
    current: Option<TaskId>,
    current_deadline_ns: Option<u64>,
    timer_armed_ns: Option<u64>,
    /// It waits for an event.
    is_idle: bool,
    /// It has to enter the kernel as soon as the kernel is free.
    needs_interrupt: bool,
}

/// FIFO round-robin task scheduler with monotonic sleep timers and idle halt.
///
/// All CPUs take their tasks from the same queue. [`Self::enter_cpu`] says which of them is in the
/// kernel, and the functions about the current task and the timer mean that one.
///
/// Tracks all registered [`Task`]s in a `BTreeMap`, keeps runnable tasks in a duplicate-free FIFO
/// queue, and indexes sleepers by `(deadline_ns, tid)` so the earliest deadline is always at the
/// front for timer programming and waking.
#[derive(Clone, Debug)]
pub struct Scheduler {
    quantum_ns: u64,
    tasks: BTreeMap<TaskId, Task>,
    run_queue: VecDeque<TaskId>,
    in_run_queue: BTreeSet<TaskId>,
    sleep_queue: BTreeSet<(u64, TaskId)>,
    sleep_deadlines: BTreeMap<TaskId, u64>,
    sleep_meta: BTreeMap<TaskId, (u64, Option<Errno>)>,
    next_sleep_gen: u64,
    cpus: Vec<Cpu>,
    /// The CPU that is in the kernel.
    cpu: usize,
    /// Tasks that only some CPUs may run, with one bit for each of these.
    affinity: BTreeMap<TaskId, u32>,
    extra_timer_deadline_ns: Option<u64>,
}

impl Default for Scheduler {
    fn default() -> Self {
        Self::new(DEFAULT_QUANTUM_NS)
    }
}

impl Scheduler {
    /// Creates an empty scheduler with the given per-task quantum in nanoseconds.
    ///
    /// A `quantum_ns` of `0` falls back to [`DEFAULT_QUANTUM_NS`] so tasks cannot trigger
    /// zero-length preemption loops.
    pub fn new(quantum_ns: u64) -> Self {
        let effective = if quantum_ns == 0 {
            DEFAULT_QUANTUM_NS
        } else {
            quantum_ns
        };
        Self {
            quantum_ns: effective,
            tasks: BTreeMap::new(),
            run_queue: VecDeque::new(),
            in_run_queue: BTreeSet::new(),
            sleep_queue: BTreeSet::new(),
            sleep_deadlines: BTreeMap::new(),
            sleep_meta: BTreeMap::new(),
            next_sleep_gen: 1,
            cpus: vec![Cpu::default()],
            cpu: 0,
            affinity: BTreeMap::new(),
            extra_timer_deadline_ns: None,
        }
    }

    /// Sets the number of CPUs, before any but the first one has run a task.
    pub fn set_cpu_count(&mut self, count: usize) {
        self.cpus.resize(count.clamp(1, 32), Cpu::default());
    }

    /// Returns the number of CPUs.
    pub fn cpu_count(&self) -> usize {
        self.cpus.len()
    }

    /// Returns a mask with one bit for each CPU.
    pub fn all_cpus(&self) -> u32 {
        u32::MAX >> (32 - self.cpus.len())
    }

    /// Notes that `cpu` is in the kernel now.
    pub fn enter_cpu(&mut self, cpu: usize) {
        self.cpu = cpu;
        let cpu = self.this_cpu_mut();
        cpu.is_idle = false;
        cpu.needs_interrupt = false;
    }

    /// Returns the CPU that is in the kernel.
    pub const fn cpu(&self) -> usize {
        self.cpu
    }

    fn this_cpu(&self) -> &Cpu {
        &self.cpus[self.cpu]
    }

    fn this_cpu_mut(&mut self) -> &mut Cpu {
        &mut self.cpus[self.cpu]
    }

    /// Takes the current task away from this CPU.
    fn take_current(&mut self) -> Option<TaskId> {
        let cpu = self.this_cpu_mut();
        cpu.current_deadline_ns = None;
        cpu.current.take()
    }

    fn cpu_running(&self, tid: TaskId) -> Option<usize> {
        self.cpus.iter().position(|cpu| cpu.current == Some(tid))
    }

    /// Returns the tasks that other CPUs run.
    pub fn running_elsewhere(&self) -> impl Iterator<Item = TaskId> + '_ {
        let cpus = self.cpus.iter().enumerate();
        cpus.filter(|&(i, _)| i != self.cpu)
            .filter_map(|(_, cpu)| cpu.current)
    }

    /// Makes `tid` enter the kernel soon if another CPU runs it.
    pub fn interrupt_task(&mut self, tid: TaskId) {
        if let Some(cpu) = self.cpu_running(tid).filter(|&cpu| cpu != self.cpu) {
            self.cpus[cpu].needs_interrupt = true;
        }
    }

    /// Makes all other CPUs enter the kernel soon.
    pub fn interrupt_all(&mut self) {
        for (i, cpu) in self.cpus.iter_mut().enumerate() {
            cpu.needs_interrupt = i != self.cpu;
        }
    }

    /// Returns the CPUs that have to be interrupted when this one leaves the kernel, as a mask:
    /// those from [`Self::interrupt_task`], and an idle one for each task that waits for a CPU.
    pub fn take_interrupts(&mut self) -> u32 {
        let waiting = self.run_queue.iter();
        for &tid in waiting.filter(|tid| self.tasks.get(tid).is_some_and(Task::is_runnable)) {
            let allowed = self.affinity.get(&tid).copied().unwrap_or(u32::MAX);
            let mut cpus = self.cpus.iter_mut().enumerate();
            let idle = cpus.find(|(i, cpu)| {
                *i != self.cpu && cpu.is_idle && !cpu.needs_interrupt && allowed >> i & 1 != 0
            });
            if let Some((_, cpu)) = idle {
                cpu.needs_interrupt = true;
            }
        }
        let mut mask = 0;
        for (i, cpu) in self.cpus.iter_mut().enumerate() {
            if i != self.cpu && core::mem::take(&mut cpu.needs_interrupt) {
                // Nobody else has to wake it up.
                cpu.is_idle = false;
                mask |= 1 << i;
            }
        }
        mask
    }

    /// Returns a CPU that waits for an event, if there is one.
    pub fn idle_cpu(&self) -> Option<usize> {
        self.cpus.iter().position(|cpu| cpu.is_idle)
    }

    /// Returns the CPUs that may run `tid`, as a mask.
    pub fn affinity(&self, tid: TaskId) -> u32 {
        let all = self.all_cpus();
        self.affinity.get(&tid).copied().unwrap_or(all)
    }

    /// Lets only the CPUs in `mask` run `tid`.
    ///
    /// Returns [`Errno::EINVAL`] if there are none.
    pub fn set_affinity(&mut self, tid: TaskId, mask: u32) -> Result<(), Errno> {
        let all = self.all_cpus();
        let mask = mask & all;
        if mask == 0 {
            return Err(Errno::EINVAL);
        }
        if mask == all {
            self.affinity.remove(&tid);
        } else {
            self.affinity.insert(tid, mask);
        }
        if let Some(cpu) = self.cpu_running(tid).filter(|&cpu| mask >> cpu & 1 == 0) {
            // Its time is over.
            self.cpus[cpu].current_deadline_ns = Some(0);
            self.cpus[cpu].needs_interrupt = cpu != self.cpu;
        }
        Ok(())
    }

    /// Returns `true` if the current task may not stay on this CPU.
    pub fn current_must_move(&self) -> bool {
        let current = self.this_cpu().current;
        current.is_some_and(|tid| self.affinity(tid) >> self.cpu & 1 == 0)
    }

    /// Registers an optional external monotonic timer deadline (e.g., `net-core` poll timer)
    /// folded into `pick_next`, `idle_step`, and `reprogram_timer`.
    pub fn set_extra_timer_deadline(&mut self, deadline_ns: Option<u64>) {
        self.extra_timer_deadline_ns = deadline_ns;
    }

    /// Returns the currently registered external monotonic timer deadline, if any.
    pub const fn extra_timer_deadline(&self) -> Option<u64> {
        self.extra_timer_deadline_ns
    }

    /// Returns the effective per-task preemption quantum in nanoseconds.
    pub const fn quantum_ns(&self) -> u64 {
        self.quantum_ns
    }

    /// Returns the total number of registered tasks (running, runnable, blocked, or terminal).
    pub fn task_count(&self) -> usize {
        self.tasks.len()
    }

    /// Returns the number of currently runnable tasks (including `current` if runnable).
    pub fn runnable_count(&self) -> usize {
        let cur_runnable = self.current().is_some_and(Task::is_runnable);
        let queued = self.run_queue.iter();
        queued.filter(|&&tid| self.can_run(tid)).count() + usize::from(cur_runnable)
    }

    /// Returns `true` if this CPU may run the queued task `tid`.
    fn can_run(&self, tid: TaskId) -> bool {
        self.tasks.get(&tid).is_some_and(Task::is_runnable)
            && self.affinity(tid) >> self.cpu & 1 != 0
    }

    /// Returns `true` when the currently selected task's monotonic quantum deadline has elapsed.
    pub fn current_quantum_expired(&self, now_ns: u64) -> bool {
        matches!(self.this_cpu().current_deadline_ns, Some(dl) if now_ns >= dl)
    }

    /// Returns the number of tasks currently sleeping with a monotonic deadline.
    pub fn sleeper_count(&self) -> usize {
        self.sleep_deadlines.len()
    }

    /// Returns the earliest pending sleep deadline, if any task is sleeping.
    pub fn earliest_sleep_deadline(&self) -> Option<u64> {
        self.sleep_queue.first().map(|(deadline, _)| *deadline)
    }

    /// Returns the monotonic deadline most recently passed to [`VerifiedFrame::arm_timer`].
    pub fn timer_armed_ns(&self) -> Option<u64> {
        self.this_cpu().timer_armed_ns
    }

    /// Returns the currently selected task ID, if any.
    pub fn current_id(&self) -> Option<TaskId> {
        self.this_cpu().current
    }

    /// Borrows the currently selected task, if any.
    pub fn current(&self) -> Option<&Task> {
        self.current_id().and_then(|tid| self.tasks.get(&tid))
    }

    /// Mutably borrows the currently selected task, if any.
    pub fn current_mut(&mut self) -> Option<&mut Task> {
        self.current_id().and_then(|tid| self.tasks.get_mut(&tid))
    }

    /// Borrows a task by ID.
    pub fn task(&self, tid: TaskId) -> Option<&Task> {
        self.tasks.get(&tid)
    }

    /// Mutably borrows a task by ID.
    pub fn task_mut(&mut self, tid: TaskId) -> Option<&mut Task> {
        self.tasks.get_mut(&tid)
    }

    /// Promotes a live task's scheduler key from `old_tid` to `new_tid` (used when a non-leader
    /// thread executes `execve` and assumes the thread group's `tgid` as its TID).
    pub fn promote_task_id(&mut self, old_tid: TaskId, new_tid: TaskId, new_task: Task) {
        if old_tid == new_tid {
            self.tasks.insert(new_tid, new_task);
            return;
        }
        self.tasks.remove(&old_tid);
        self.tasks.insert(new_tid, new_task);
        if let Some(cpu) = self.cpu_running(old_tid) {
            self.cpus[cpu].current = Some(new_tid);
        }
        self.affinity.remove(&new_tid);
        if let Some(mask) = self.affinity.remove(&old_tid) {
            self.affinity.insert(new_tid, mask);
        }
        if self.in_run_queue.remove(&old_tid) {
            self.in_run_queue.insert(new_tid);
            for slot in &mut self.run_queue {
                if *slot == old_tid {
                    *slot = new_tid;
                }
            }
        }
        if let Some(dl) = self.sleep_deadlines.remove(&old_tid) {
            self.sleep_queue.remove(&(dl, old_tid));
            self.sleep_queue.insert((dl, new_tid));
            self.sleep_deadlines.insert(new_tid, dl);
        }
        if let Some(meta) = self.sleep_meta.remove(&old_tid) {
            self.sleep_meta.insert(new_tid, meta);
        }
    }

    /// Registers a new task in the scheduler.
    ///
    /// Returns [`Errno::EEXIST`] if `task.tid` is already present. Runnable tasks are appended
    /// to the FIFO run queue immediately.
    pub fn spawn(&mut self, task: Task) -> Result<TaskId, Errno> {
        let tid = task.tid;
        if self.tasks.contains_key(&tid) {
            return Err(Errno::EEXIST);
        }
        let runnable = task.is_runnable();
        self.tasks.insert(tid, task);
        if runnable {
            self.push_runnable(tid);
        }
        Ok(tid)
    }

    /// Like [`Self::spawn`], for a task that `parent` has started. The same CPUs may run it.
    pub fn spawn_child(&mut self, parent: TaskId, task: Task) -> Result<TaskId, Errno> {
        let mask = self.affinity.get(&parent).copied();
        let tid = self.spawn(task)?;
        if let Some(mask) = mask {
            self.affinity.insert(tid, mask);
        }
        Ok(tid)
    }

    /// Marks `tid` runnable, cancels any pending sleep timer for it, and appends it to the FIFO
    /// run queue if it is not already queued or currently executing.
    ///
    /// Returns [`Errno::ESRCH`] if `tid` is unknown, or [`Errno::EINVAL`] if the task is already
    /// in a terminal state ([`TaskState::Exited`] or [`TaskState::Faulted`]).
    pub fn enqueue(&mut self, tid: TaskId) -> Result<(), Errno> {
        let Some(task) = self.tasks.get_mut(&tid) else {
            return Err(Errno::ESRCH);
        };
        if task.is_terminal() {
            return Err(Errno::EINVAL);
        }
        task.state = TaskState::Runnable;
        self.cancel_sleep(tid);
        if self.cpu_running(tid).is_none() {
            self.push_runnable(tid);
        }
        Ok(())
    }

    /// Preempts the current task, rotating it to the back of the FIFO run queue if still runnable.
    pub fn preempt_current(&mut self) -> Option<TaskId> {
        let tid = self.take_current()?;
        if self.tasks.get(&tid).is_some_and(Task::is_runnable) {
            self.push_runnable(tid);
        }
        Some(tid)
    }

    /// Cooperatively yields the current task to the back of the FIFO run queue if still runnable.
    pub fn yield_current(&mut self) -> Option<TaskId> {
        self.preempt_current()
    }

    /// Removes the current task from execution and marks it [`TaskState::Blocked`] (unless terminal).
    pub fn block_current(&mut self) -> Option<TaskId> {
        let tid = self.take_current()?;
        if let Some(task) = self.tasks.get_mut(&tid) {
            if !task.is_terminal() {
                task.state = TaskState::Blocked;
            }
        }
        self.remove_from_run_queue(tid);
        self.cancel_sleep(tid);
        Some(tid)
    }

    /// Removes `tid` from execution and the run queue, cancels any pending sleep, marks it
    /// [`TaskState::Blocked`], and returns a fresh generation token tracked by [`Self::sleep_gen`].
    ///
    /// If another CPU runs `tid`, that one is interrupted and then finds the task blocked.
    pub fn block_task(&mut self, tid: TaskId) -> Result<u64, Errno> {
        let Some(task) = self.tasks.get_mut(&tid) else {
            return Err(Errno::ESRCH);
        };
        if task.is_terminal() {
            return Err(Errno::EINVAL);
        }
        task.state = TaskState::Blocked;
        if self.current_id() == Some(tid) {
            self.take_current();
        }
        self.interrupt_task(tid);
        self.remove_from_run_queue(tid);
        self.cancel_sleep(tid);
        let gen = self.alloc_sleep_gen();
        self.sleep_meta.insert(tid, (gen, None));
        Ok(gen)
    }

    /// Returns the active wait/sleep generation token for `tid`, or `None` if `tid` is not
    /// currently blocked via [`Self::block_task`] or sleeping with an armed deadline.
    pub fn sleep_gen(&self, tid: TaskId) -> Option<u64> {
        self.sleep_meta.get(&tid).map(|&(gen, _)| gen)
    }

    /// Terminates the current task with `exit_code`, removes it from the scheduler, and returns it.
    pub fn exit_current(&mut self, exit_code: i32) -> Option<Task> {
        let tid = self.take_current()?;
        self.affinity.remove(&tid);
        self.cancel_sleep(tid);
        self.remove_from_run_queue(tid);
        let mut task = self.tasks.remove(&tid)?;
        task.state = TaskState::Exited(exit_code);
        Some(task)
    }

    /// Removes a task by ID from the scheduler (run queue, sleep queue, current slot, and table).
    ///
    /// If another CPU has run `tid`, it no longer finds it as its current task.
    pub fn remove_task(&mut self, tid: TaskId) -> Option<Task> {
        self.interrupt_task(tid);
        if let Some(cpu) = self.cpu_running(tid) {
            self.cpus[cpu].current = None;
            self.cpus[cpu].current_deadline_ns = None;
        }
        self.affinity.remove(&tid);
        self.cancel_sleep(tid);
        self.remove_from_run_queue(tid);
        self.tasks.remove(&tid)
    }

    /// Wakes all sleeping tasks whose deadline is `<= now_ns`, transitioning them to
    /// [`TaskState::Runnable`] and appending them to the FIFO run queue.
    ///
    /// If a sleep was armed via [`Self::sleep_timeout`], writes its negated timeout errno to
    /// `task.regs.rax` atomically before marking the task runnable.
    ///
    /// Returns the number of tasks woken.
    pub fn wake_expired(&mut self, now_ns: u64) -> usize {
        let mut woken = 0usize;
        while let Some(&(deadline, tid)) = self.sleep_queue.first() {
            if deadline > now_ns {
                break;
            }
            self.sleep_queue.remove(&(deadline, tid));
            self.sleep_deadlines.remove(&tid);
            let timeout_errno = self.sleep_meta.remove(&tid).and_then(|(_, err)| err);
            if let Some(task) = self.tasks.get_mut(&tid) {
                if task.state == TaskState::Blocked {
                    if let Some(errno) = timeout_errno {
                        task.regs.rax = errno.to_linux_ret();
                    }
                    task.state = TaskState::Runnable;
                    if self.cpu_running(tid).is_none() {
                        self.push_runnable(tid);
                    }
                    woken += 1;
                }
            }
        }
        woken
    }

    /// Picks the next runnable task (waking expired sleepers first) and arms `frame`'s timer
    /// to `min(quantum_deadline, earliest_sleep_deadline)`.
    ///
    /// If `current` is already selected and runnable, keeps it selected and refreshes its quantum
    /// deadline. If no task is runnable, reprograms the timer to the earliest sleeper deadline
    /// (if any) and returns `None`.
    pub fn pick_next<F: VerifiedFrame>(&mut self, frame: &mut F) -> Option<TaskId> {
        let now = frame.monotonic_ns();
        self.wake_expired(now);

        if self.current_id().is_some() && !self.current().is_some_and(Task::is_runnable) {
            self.take_current();
        }

        if self.current_id().is_none() {
            let next = self.run_queue.iter().position(|&tid| self.can_run(tid));
            if let Some(tid) = next.and_then(|next| self.run_queue.remove(next)) {
                self.in_run_queue.remove(&tid);
                self.this_cpu_mut().current = Some(tid);
            }
        }

        if let Some(tid) = self.current_id() {
            let quantum_deadline = now.saturating_add(self.quantum_ns);
            self.this_cpu_mut().current_deadline_ns = Some(quantum_deadline);
            let mut deadline = self
                .earliest_sleep_deadline()
                .map_or(quantum_deadline, |sleep_dl| sleep_dl.min(quantum_deadline));
            if let Some(extra_dl) = self.extra_timer_deadline_ns.filter(|&e| e > now) {
                deadline = deadline.min(extra_dl);
            }
            frame.arm_timer(deadline);
            self.this_cpu_mut().timer_armed_ns = Some(deadline);
            Some(tid)
        } else {
            self.reprogram_timer_with_now(frame, now);
            None
        }
    }

    /// Puts `tid` to sleep for duration `req`, validating `req` and reprogramming `frame`'s timer
    /// to the earliest active deadline.
    ///
    /// - Negative `tv_sec`/`tv_nsec` or `tv_nsec >= 1_000_000_000` returns [`Errno::EINVAL`].
    /// - Zero duration returns `Ok(SleepOutcome::Immediate)` without blocking.
    /// - Overflowing `now_ns + dur_ns` saturates to `u64::MAX`; if `deadline <= now_ns` (only
    ///   possible when `now_ns == u64::MAX`), returns `Ok(SleepOutcome::Immediate)` so the task
    ///   never sleeps forever.
    /// - Unknown `tid` returns [`Errno::ESRCH`]; terminal tasks return [`Errno::EINVAL`].
    pub fn nanosleep<F: VerifiedFrame>(
        &mut self,
        frame: &mut F,
        tid: TaskId,
        req: TimeSpec,
    ) -> Result<SleepOutcome, Errno> {
        let (outcome, _) = self.sleep_with_timeout_errno(frame, tid, req, None)?;
        Ok(outcome)
    }

    /// Like [`Self::nanosleep`], but records `timeout_errno` to be written into `task.regs.rax`
    /// atomically when the sleep deadline expires, and returns the monotonic sleep generation token.
    pub fn sleep_timeout<F: VerifiedFrame>(
        &mut self,
        frame: &mut F,
        tid: TaskId,
        req: TimeSpec,
        timeout_errno: Errno,
    ) -> Result<(SleepOutcome, Option<u64>), Errno> {
        self.sleep_with_timeout_errno(frame, tid, req, Some(timeout_errno))
    }

    fn sleep_with_timeout_errno<F: VerifiedFrame>(
        &mut self,
        frame: &mut F,
        tid: TaskId,
        req: TimeSpec,
        timeout_errno: Option<Errno>,
    ) -> Result<(SleepOutcome, Option<u64>), Errno> {
        let dur_u128 = req.to_ns_u128()?;
        let Some(task) = self.tasks.get(&tid) else {
            return Err(Errno::ESRCH);
        };
        if task.is_terminal() {
            return Err(Errno::EINVAL);
        }
        if dur_u128 == 0 {
            return Ok((SleepOutcome::Immediate, None));
        }

        let now = frame.monotonic_ns();
        let deadline = u64::try_from(dur_u128)
            .ok()
            .and_then(|d| now.checked_add(d))
            .unwrap_or(u64::MAX);
        if deadline <= now {
            return Ok((SleepOutcome::Immediate, None));
        }

        if self.current_id() == Some(tid) {
            self.take_current();
        }
        self.remove_from_run_queue(tid);
        self.cancel_sleep(tid);

        if let Some(task) = self.tasks.get_mut(&tid) {
            task.state = TaskState::Blocked;
        }
        let gen = self.alloc_sleep_gen();
        self.sleep_deadlines.insert(tid, deadline);
        self.sleep_queue.insert((deadline, tid));
        self.sleep_meta.insert(tid, (gen, timeout_errno));
        self.reprogram_timer_with_now(frame, now);
        Ok((
            SleepOutcome::Sleeping {
                deadline_ns: deadline,
            },
            Some(gen),
        ))
    }

    /// Reprograms `frame`'s timer to `min(current_quantum_deadline, earliest_sleep_deadline)`.
    pub fn reprogram_timer<F: VerifiedFrame>(&mut self, frame: &mut F) -> Option<u64> {
        let now = frame.monotonic_ns();
        self.reprogram_timer_with_now(frame, now)
    }

    /// Runs the currently selected task inside `kloop` for at most `max_steps` transitions.
    ///
    /// Returns `Ok(None)` if no task is currently selected. If the task is preempted by
    /// [`EventMask::TIMER`], wakes expired sleepers against `frame.monotonic_ns()` before
    /// returning.
    pub fn run_current<F, S, P, E>(
        &mut self,
        frame: &mut F,
        kloop: &mut KernelLoop<S, P, E>,
        max_steps: usize,
    ) -> Result<Option<RunStopReason>, FrameError>
    where
        F: VerifiedFrame,
        S: SyscallHandler<F>,
        P: PageFaultHandler<F>,
        E: EventHandler<F>,
    {
        let Some(tid) = self.current_id() else {
            return Ok(None);
        };
        let Some(task) = self.tasks.get_mut(&tid) else {
            self.take_current();
            return Ok(None);
        };
        let reason = kloop.run_until_stop(frame, task, max_steps)?;
        if matches!(
            reason,
            RunStopReason::Preempted { events, .. } if events.contains(EventMask::TIMER)
        ) {
            self.wake_expired(frame.monotonic_ns());
        }
        Ok(Some(reason))
    }

    /// Performs one race-free idle-halt transition per design §4.2.
    ///
    /// 1. Wakes expired sleepers; returns [`IdleResult::TaskRunnable`] immediately if any task
    ///    is runnable.
    /// 2. If sleepers exist, checks `deadline > now` (so past deadlines never sleep forever) and
    ///    arms `frame.arm_timer(deadline)`.
    /// 3. Unmasks events and re-checks `frame.take_pending_events()` before halting so no wakeup
    ///    is lost between the check and `halt_until_event`.
    /// 4. Halts via `frame.halt_until_event()`, immediately re-masks events, drains pending
    ///    events, and wakes expired sleepers.
    pub fn idle_step<F: VerifiedFrame>(&mut self, frame: &mut F) -> IdleResult {
        if let Some(result) = self.start_idle(frame) {
            return result;
        }
        let events = Self::halt(frame);
        self.end_idle(frame, events)
    }

    /// Steps 1 and 2 of [`Self::idle_step`]. Returns `None` if this CPU has to halt now.
    pub fn start_idle<F: VerifiedFrame>(&mut self, frame: &mut F) -> Option<IdleResult> {
        let now = frame.monotonic_ns();
        self.wake_expired(now);
        if self.runnable_count() > 0 {
            return Some(IdleResult::TaskRunnable);
        }

        let next_idle_dl = match (self.earliest_sleep_deadline(), self.extra_timer_deadline_ns) {
            (Some(s), Some(e)) => Some(s.min(e)),
            (Some(s), None) => Some(s),
            (None, Some(e)) => Some(e),
            (None, None) => None,
        };
        if let Some(deadline) = next_idle_dl {
            if deadline <= now {
                let pending = frame.take_pending_events();
                let woken_tasks = self.wake_expired(now);
                if self.runnable_count() > 0 && pending.is_empty() {
                    return Some(IdleResult::TaskRunnable);
                }
                return Some(IdleResult::Woken {
                    events: EventMask::TIMER.union(pending),
                    woken_tasks,
                });
            }
            // One idle CPU is enough to notice the time.
            let is_armed = |cpu: &Cpu| {
                let armed_ns = cpu.timer_armed_ns.filter(|&armed_ns| armed_ns > now);
                cpu.is_idle && armed_ns.is_some_and(|armed_ns| armed_ns <= deadline)
            };
            if !self.cpus.iter().any(is_armed) {
                frame.arm_timer(deadline);
                self.this_cpu_mut().timer_armed_ns = Some(deadline);
            }
        }
        self.this_cpu_mut().is_idle = true;
        None
    }

    /// Steps 3 and 4 of [`Self::idle_step`]. Returns the events that came.
    pub fn halt<F: VerifiedFrame>(frame: &mut F) -> EventMask {
        // Design §4.2 race-free idle halt: unmask, re-check pending events, halt, re-mask.
        frame.set_events_masked(false);
        let pending = frame.take_pending_events();
        if !pending.is_empty() {
            frame.set_events_masked(true);
            return pending;
        }
        frame.halt_until_event();
        frame.set_events_masked(true);
        frame.take_pending_events()
    }

    /// Goes on after a halt that `events` ended.
    pub fn end_idle<F: VerifiedFrame>(&mut self, frame: &mut F, events: EventMask) -> IdleResult {
        self.this_cpu_mut().is_idle = false;
        let woken_tasks = self.wake_expired(frame.monotonic_ns());
        IdleResult::Woken {
            events,
            woken_tasks,
        }
    }

    /// Repeats [`Self::idle_step`] up to `max_halts` times until a task becomes runnable or a
    /// non-empty event mask is observed.
    pub fn idle_halt_until_runnable<F: VerifiedFrame>(
        &mut self,
        frame: &mut F,
        max_halts: usize,
    ) -> IdleResult {
        self.wake_expired(frame.monotonic_ns());
        if self.runnable_count() > 0 {
            return IdleResult::TaskRunnable;
        }
        for _ in 0..max_halts {
            match self.idle_step(frame) {
                IdleResult::TaskRunnable => return IdleResult::TaskRunnable,
                IdleResult::Woken {
                    events,
                    woken_tasks,
                } if woken_tasks > 0 || self.runnable_count() > 0 || !events.is_empty() => {
                    return IdleResult::Woken {
                        events,
                        woken_tasks,
                    };
                }
                IdleResult::Woken { .. } | IdleResult::StillIdle => {}
            }
        }
        if self.runnable_count() > 0 {
            IdleResult::TaskRunnable
        } else {
            IdleResult::StillIdle
        }
    }

    fn push_runnable(&mut self, tid: TaskId) {
        if self.in_run_queue.insert(tid) {
            self.run_queue.push_back(tid);
        }
    }

    fn remove_from_run_queue(&mut self, tid: TaskId) {
        if self.in_run_queue.remove(&tid) {
            self.run_queue.retain(|&queued| queued != tid);
        }
    }

    fn alloc_sleep_gen(&mut self) -> u64 {
        let gen = self.next_sleep_gen;
        self.next_sleep_gen = self.next_sleep_gen.wrapping_add(1);
        gen
    }

    /// Cancels any pending sleep timer / block generation and associated timeout metadata for `tid`.
    pub fn cancel_sleep(&mut self, tid: TaskId) {
        self.sleep_meta.remove(&tid);
        if let Some(old_deadline) = self.sleep_deadlines.remove(&tid) {
            self.sleep_queue.remove(&(old_deadline, tid));
        }
    }

    fn reprogram_timer_with_now<F: VerifiedFrame>(
        &mut self,
        frame: &mut F,
        now_ns: u64,
    ) -> Option<u64> {
        let sleep_dl = self.earliest_sleep_deadline().filter(|&s| s > now_ns);
        let quantum_ns = self.quantum_ns;
        let cpu = self.this_cpu_mut();
        let quantum_dl = if cpu.current.is_some() {
            match cpu.current_deadline_ns {
                Some(q) if q <= now_ns => {
                    cpu.current_deadline_ns = None;
                    None
                }
                Some(q) => Some(q),
                None => Some(now_ns.saturating_add(quantum_ns)).filter(|&q| q > now_ns),
            }
        } else {
            cpu.current_deadline_ns = None;
            None
        };
        // One that has just passed still needs a timer event.
        let extra_dl = self
            .extra_timer_deadline_ns
            .map(|e| e.max(now_ns.saturating_add(1)));
        let mut next = match (quantum_dl, sleep_dl) {
            (Some(q), Some(s)) => Some(q.min(s)),
            (Some(q), None) => Some(q),
            (None, Some(s)) => Some(s),
            (None, None) => None,
        };
        if let Some(e) = extra_dl {
            next = Some(next.map_or(e, |cur| cur.min(e)));
        }
        if let Some(deadline) = next {
            frame.arm_timer(deadline);
        }
        self.this_cpu_mut().timer_armed_ns = next;
        next
    }
}

impl<F: VerifiedFrame> EventHandler<F> for Scheduler {
    fn handle_events(
        &mut self,
        frame: &mut F,
        _task: &mut Task,
        events: EventMask,
    ) -> EventDisposition {
        if events.contains(EventMask::TIMER) {
            self.wake_expired(frame.monotonic_ns());
            self.reprogram_timer(frame);
            EventDisposition::Preempt
        } else {
            EventDisposition::Continue
        }
    }
}

#[cfg(test)]
mod tests {
    extern crate std;
    use std::vec;
    use std::vec::Vec;

    use frame_api::{EventMask, VerifiedFrame};
    use frame_mock::{MockConfig, MockFrame};
    use hv_abi::{UserExitInfo, UserExitReason, UserRegs};

    use super::*;
    use crate::run_loop::{DefaultPageFaultHandler, KernelLoop};
    use crate::syscall::DefaultSyscallHandler;

    fn make_task(id: u32) -> Task {
        let tid = TaskId::new(id).unwrap();
        Task::new(tid, tid, 1, UserRegs::default()).unwrap()
    }

    #[test]
    fn timespec_validation_overflow_and_round_trip() {
        assert!(TimeSpec::ZERO.is_valid());
        assert!(TimeSpec::ZERO.is_zero());
        assert_eq!(TimeSpec::ZERO.to_ns(), Ok(0));
        assert_eq!(TimeSpec::ZERO.to_ns_u128(), Ok(0));

        let ts = TimeSpec::new(12, 345_678_901);
        assert!(ts.is_valid());
        assert!(!ts.is_zero());
        assert_eq!(ts.to_ns(), Ok(12_345_678_901));
        assert_eq!(TimeSpec::from_ns(12_345_678_901), ts);
        assert_eq!(TimeSpec::from_le_bytes(ts.to_le_bytes()), ts);

        // Negative seconds, negative nsec, and nsec >= 1e9 fail with EINVAL.
        assert_eq!(TimeSpec::new(-1, 0).validate(), Err(Errno::EINVAL));
        assert_eq!(TimeSpec::new(0, -1).validate(), Err(Errno::EINVAL));
        assert_eq!(
            TimeSpec::new(0, NSEC_PER_SEC as i64).validate(),
            Err(Errno::EINVAL)
        );
        assert_eq!(
            TimeSpec::new(5, NSEC_PER_SEC as i64 + 1).to_ns(),
            Err(Errno::EINVAL)
        );
        assert_eq!(TimeSpec::new(-5, 0).to_ns_u128(), Err(Errno::EINVAL));

        // Upper boundary of valid tv_nsec succeeds.
        let edge = TimeSpec::new(1, (NSEC_PER_SEC - 1) as i64);
        assert_eq!(edge.to_ns(), Ok(1_999_999_999));

        // Large valid TimeSpec overflows u64 but remains exact in u128.
        let huge = TimeSpec::new(i64::MAX, (NSEC_PER_SEC - 1) as i64);
        assert_eq!(huge.to_ns(), Err(Errno::EOVERFLOW));
        assert_eq!(
            huge.to_ns_u128(),
            Ok(i64::MAX as u128 * NSEC_PER_SEC as u128 + (NSEC_PER_SEC - 1) as u128)
        );
        assert_eq!(TimeSpec::from_ns_u128(huge.to_ns_u128().unwrap()), Ok(huge));

        // u128 exceeding i64::MAX seconds returns EOVERFLOW.
        let too_huge = (i64::MAX as u128 + 1) * NSEC_PER_SEC as u128;
        assert_eq!(TimeSpec::from_ns_u128(too_huge), Err(Errno::EOVERFLOW));
        assert_eq!(TimeSpec::from_ns(u64::MAX).to_ns(), Ok(u64::MAX));
    }

    #[test]
    fn clock_gettime_supports_monotonic_realtime_offset_and_rejects_invalid() {
        let mut frame = MockFrame::new(MockConfig {
            wall_offset_ns: 1_700_000_000_000_000_000,
            ..MockConfig::default()
        });
        frame.advance_ns(2_500_000_123);

        assert_eq!(
            clock_gettime(&frame, CLOCK_MONOTONIC),
            Ok(TimeSpec::new(2, 500_000_123))
        );
        assert_eq!(
            clock_gettime(&frame, CLOCK_MONOTONIC_RAW),
            Ok(TimeSpec::new(2, 500_000_123))
        );
        assert_eq!(
            clock_gettime(&frame, CLOCK_REALTIME),
            Ok(TimeSpec::new(1_700_000_002, 500_000_123))
        );
        assert_eq!(clock_gettime(&frame, 99), Err(Errno::EINVAL));
        assert_eq!(clock_gettime(&frame, -1), Err(Errno::EINVAL));

        // Explicit offset helper: positive offset and negative offset saturating to ZERO.
        assert_eq!(
            clock_gettime_with_offset(&frame, CLOCK_REALTIME, 500_000_000),
            Ok(TimeSpec::new(3, 123))
        );
        assert_eq!(
            clock_gettime_with_offset(&frame, CLOCK_REALTIME, -5_000_000_000),
            Ok(TimeSpec::ZERO)
        );
        assert_eq!(
            clock_gettime_with_offset(&frame, CLOCK_MONOTONIC, 999_999),
            Ok(TimeSpec::new(2, 500_000_123))
        );
        assert_eq!(clock_gettime_with_offset(&frame, 42, 0), Err(Errno::EINVAL));

        // Positive sum above u64::MAX remains representable without overflow.
        let mut max_frame = MockFrame::default();
        max_frame.advance_ns(u64::MAX);
        let ts = clock_gettime_with_offset(&max_frame, CLOCK_REALTIME, 1_000_000_000).unwrap();
        assert_eq!(ts.to_ns_u128(), Ok(u64::MAX as u128 + 1_000_000_000));
    }

    #[test]
    fn round_robin_fairness_across_three_tasks_on_timer_preemption() {
        let mut frame = MockFrame::default();
        let mut sched = Scheduler::new(DEFAULT_QUANTUM_NS);
        let t1 = sched.spawn(make_task(1)).unwrap();
        let t2 = sched.spawn(make_task(2)).unwrap();
        let t3 = sched.spawn(make_task(3)).unwrap();
        assert_eq!(sched.task_count(), 3);
        assert_eq!(sched.runnable_count(), 3);

        // Duplicate spawn and invalid/missing enqueue return typed errors without panicking.
        assert_eq!(sched.spawn(make_task(1)), Err(Errno::EEXIST));
        assert_eq!(sched.enqueue(TaskId::new(99).unwrap()), Err(Errno::ESRCH));
        assert_eq!(sched.enqueue(t1), Ok(())); // idempotent: must not duplicate
        assert_eq!(sched.runnable_count(), 3);

        let mut kloop = KernelLoop::new(
            DefaultSyscallHandler,
            DefaultPageFaultHandler,
            TimerPreemptHandler,
        );

        let mut order = Vec::new();
        for round in 0..6u64 {
            let tid = sched.pick_next(&mut frame).unwrap();
            let expected_deadline = round * DEFAULT_QUANTUM_NS + DEFAULT_QUANTUM_NS;
            assert_eq!(frame.armed_timer_ns(), Some(expected_deadline));
            order.push(tid);

            frame.advance_ns(DEFAULT_QUANTUM_NS);
            let stop = sched
                .run_current(&mut frame, &mut kloop, 4)
                .unwrap()
                .unwrap();
            assert_eq!(
                stop,
                RunStopReason::Preempted {
                    events: EventMask::TIMER,
                    steps: 1,
                }
            );
            assert!(frame.events_masked());
            assert_eq!(sched.preempt_current(), Some(tid));
        }

        assert_eq!(order, vec![t1, t2, t3, t1, t2, t3]);
        assert_eq!(sched.runnable_count(), 3);
    }

    fn tid(id: u32) -> TaskId {
        TaskId::new(id).unwrap()
    }

    /// A scheduler with `cpus` CPUs and the tasks 1 to `tasks`.
    fn with_cpus(cpus: usize, tasks: u32) -> (Scheduler, MockFrame) {
        let mut sched = Scheduler::new(1_000);
        sched.set_cpu_count(cpus);
        for id in 1..=tasks {
            sched.spawn(make_task(id)).unwrap();
        }
        (sched, MockFrame::new(MockConfig::default()))
    }

    fn pick_on(sched: &mut Scheduler, frame: &mut MockFrame, cpu: usize) -> Option<u32> {
        sched.enter_cpu(cpu);
        sched.pick_next(frame).map(TaskId::get)
    }

    #[test]
    fn each_cpu_runs_another_task_of_the_queue() {
        let (mut sched, mut frame) = with_cpus(2, 3);
        assert_eq!(pick_on(&mut sched, &mut frame, 0), Some(1));
        assert_eq!(pick_on(&mut sched, &mut frame, 1), Some(2));
        let elsewhere: Vec<_> = sched.running_elsewhere().collect();
        assert_eq!(elsewhere, [tid(1)]);

        // A task that runs elsewhere doesn't get into the queue.
        sched.enqueue(tid(1)).unwrap();
        assert_eq!(sched.yield_current(), Some(tid(2)));
        assert_eq!(pick_on(&mut sched, &mut frame, 1), Some(3));
        assert_eq!(pick_on(&mut sched, &mut frame, 0), Some(1));
        sched.block_current();
        assert_eq!(pick_on(&mut sched, &mut frame, 0), Some(2));
        sched.block_current();
        assert_eq!(pick_on(&mut sched, &mut frame, 0), None);
        sched.enter_cpu(1);
        assert_eq!(sched.current_id(), Some(tid(3)));
    }

    #[test]
    fn a_waiting_task_wakes_one_idle_cpu_that_may_run_it() {
        let (mut sched, mut frame) = with_cpus(4, 1);
        for cpu in 1..4 {
            sched.enter_cpu(cpu);
            sched.set_affinity(tid(1), 1).unwrap();
            assert_eq!(sched.start_idle(&mut frame), None);
        }
        assert_eq!(pick_on(&mut sched, &mut frame, 0), Some(1));
        assert_eq!(sched.take_interrupts(), 0);

        sched.spawn_child(tid(1), make_task(2)).unwrap();
        assert_eq!(sched.take_interrupts(), 0, "only CPU 0 may run it");
        sched.set_affinity(tid(2), 0b1100).unwrap();
        assert_eq!(sched.take_interrupts(), 0b0100);
        assert_eq!(sched.idle_cpu(), Some(1));
        sched.spawn(make_task(3)).unwrap();
        assert_eq!(pick_on(&mut sched, &mut frame, 2), Some(2));
        assert_eq!(sched.take_interrupts(), 0b0010);
        assert_eq!(sched.idle_cpu(), Some(3));
        assert_eq!(pick_on(&mut sched, &mut frame, 1), Some(3));
        assert_eq!(sched.take_interrupts(), 0);
    }

    #[test]
    fn a_cpu_notices_that_another_one_took_its_task() {
        let (mut sched, mut frame) = with_cpus(2, 4);
        assert_eq!(pick_on(&mut sched, &mut frame, 1), Some(1));
        assert_eq!(pick_on(&mut sched, &mut frame, 0), Some(2));
        sched.block_task(tid(1)).unwrap();
        assert_eq!(sched.take_interrupts(), 0b10);
        assert_eq!(sched.take_interrupts(), 0);
        // It can become runnable before its CPU has come into the kernel, and stays there then.
        sched.enqueue(tid(1)).unwrap();
        assert_eq!(pick_on(&mut sched, &mut frame, 1), Some(1));
        sched.enter_cpu(0);
        sched.block_task(tid(1)).unwrap();
        assert_eq!(pick_on(&mut sched, &mut frame, 1), Some(3));

        sched.enter_cpu(0);
        assert!(sched.remove_task(tid(3)).is_some());
        assert_eq!(sched.take_interrupts(), 0b10);
        sched.enter_cpu(1);
        assert_eq!(sched.current_id(), None);
        assert_eq!(pick_on(&mut sched, &mut frame, 1), Some(4));
    }

    #[test]
    fn a_task_leaves_a_cpu_that_may_no_longer_run_it() {
        let (mut sched, mut frame) = with_cpus(2, 1);
        assert_eq!(sched.affinity(tid(1)), 0b11);
        assert_eq!(sched.set_affinity(tid(1), 0b100), Err(Errno::EINVAL));
        assert_eq!(pick_on(&mut sched, &mut frame, 0), Some(1));
        sched.enter_cpu(1);
        assert_eq!(sched.start_idle(&mut frame), None);

        sched.enter_cpu(0);
        assert!(!sched.current_must_move());
        sched.set_affinity(tid(1), 0b1110).unwrap();
        assert_eq!(sched.affinity(tid(1)), 0b10);
        assert!(sched.current_must_move());
        assert!(sched.current_quantum_expired(0));
        sched.preempt_current();
        assert_eq!(sched.runnable_count(), 0);
        assert_eq!(pick_on(&mut sched, &mut frame, 0), None);
        assert_eq!(sched.take_interrupts(), 0b10);
        assert_eq!(pick_on(&mut sched, &mut frame, 1), Some(1));

        // Another CPU can move it, too.
        sched.enter_cpu(0);
        sched.set_affinity(tid(1), 0b01).unwrap();
        assert_eq!(sched.take_interrupts(), 0b10);
        sched.enter_cpu(1);
        assert!(sched.current_must_move());
    }

    #[test]
    fn one_idle_cpu_waits_for_the_next_deadline() {
        let (mut sched, mut frame) = with_cpus(3, 0);
        sched.set_extra_timer_deadline(Some(1_000));
        for cpu in 0..2 {
            sched.enter_cpu(cpu);
            assert_eq!(sched.start_idle(&mut frame), None);
        }
        assert_eq!(sched.cpus[0].timer_armed_ns, Some(1_000));
        assert_eq!(sched.cpus[1].timer_armed_ns, None);
        // An earlier deadline needs a timer of its own.
        sched.enter_cpu(2);
        sched.set_extra_timer_deadline(Some(500));
        assert_eq!(sched.start_idle(&mut frame), None);
        assert_eq!(sched.timer_armed_ns(), Some(500));
    }

    #[test]
    fn yield_block_exit_and_empty_queue_edge_cases() {
        let mut frame = MockFrame::default();
        let mut sched = Scheduler::new(0); // falls back to DEFAULT_QUANTUM_NS
        assert_eq!(sched.quantum_ns(), DEFAULT_QUANTUM_NS);
        assert_eq!(sched.pick_next(&mut frame), None);
        assert_eq!(sched.preempt_current(), None);
        assert_eq!(sched.yield_current(), None);
        assert_eq!(sched.block_current(), None);
        assert_eq!(sched.exit_current(0), None);

        let t1 = sched.spawn(make_task(1)).unwrap();
        let t2 = sched.spawn(make_task(2)).unwrap();

        // Yield rotates t1 behind t2.
        assert_eq!(sched.pick_next(&mut frame), Some(t1));
        assert_eq!(sched.yield_current(), Some(t1));
        assert_eq!(sched.pick_next(&mut frame), Some(t2));

        // Block t2 -> only t1 remains runnable.
        assert_eq!(sched.block_current(), Some(t2));
        assert_eq!(sched.task(t2).unwrap().state, TaskState::Blocked);
        assert_eq!(sched.runnable_count(), 1);
        assert_eq!(sched.pick_next(&mut frame), Some(t1));

        // Exit t1 -> removed from scheduler; only blocked t2 remains.
        let exited = sched.exit_current(42).unwrap();
        assert_eq!(exited.tid, t1);
        assert_eq!(exited.state, TaskState::Exited(42));
        assert_eq!(sched.task_count(), 1);
        assert_eq!(sched.runnable_count(), 0);
        assert_eq!(sched.pick_next(&mut frame), None);

        // Re-enqueue blocked t2 -> becomes runnable again.
        assert_eq!(sched.enqueue(t2), Ok(()));
        assert_eq!(sched.runnable_count(), 1);
        assert_eq!(sched.pick_next(&mut frame), Some(t2));

        // Faulted tasks cannot be re-enqueued.
        sched.task_mut(t2).unwrap().state = TaskState::Faulted {
            fault_addr: 0xDEAD,
            error_code: 4,
        };
        assert_eq!(sched.enqueue(t2), Err(Errno::EINVAL));
    }

    #[test]
    fn nanosleep_validation_zero_multiple_sleepers_and_earliest_deadline() {
        let mut frame = MockFrame::default();
        let mut sched = Scheduler::new(10_000_000);
        let t1 = sched.spawn(make_task(1)).unwrap();
        let t2 = sched.spawn(make_task(2)).unwrap();
        let t3 = sched.spawn(make_task(3)).unwrap();

        // Missing task and invalid timespecs return typed errors without modifying state.
        assert_eq!(
            sched.nanosleep(&mut frame, TaskId::new(99).unwrap(), TimeSpec::new(1, 0)),
            Err(Errno::ESRCH)
        );
        assert_eq!(
            sched.nanosleep(&mut frame, t1, TimeSpec::new(-1, 0)),
            Err(Errno::EINVAL)
        );
        assert_eq!(
            sched.nanosleep(&mut frame, t1, TimeSpec::new(0, -10)),
            Err(Errno::EINVAL)
        );
        assert_eq!(
            sched.nanosleep(&mut frame, t1, TimeSpec::new(0, NSEC_PER_SEC as i64)),
            Err(Errno::EINVAL)
        );
        assert_eq!(sched.sleeper_count(), 0);

        // Zero duration completes immediately without blocking.
        assert_eq!(sched.pick_next(&mut frame), Some(t1));
        assert_eq!(
            sched.nanosleep(&mut frame, t1, TimeSpec::ZERO),
            Ok(SleepOutcome::Immediate)
        );
        assert_eq!(sched.current_id(), Some(t1));
        assert_eq!(sched.sleeper_count(), 0);

        // Multiple sleepers added out of deadline order: timer tracks earliest deadline.
        assert_eq!(
            sched.nanosleep(&mut frame, t1, TimeSpec::new(0, 50_000_000)),
            Ok(SleepOutcome::Sleeping {
                deadline_ns: 50_000_000
            })
        );
        assert_eq!(sched.earliest_sleep_deadline(), Some(50_000_000));
        assert_eq!(frame.armed_timer_ns(), Some(50_000_000));

        assert_eq!(
            sched.nanosleep(&mut frame, t2, TimeSpec::new(0, 15_000_000)),
            Ok(SleepOutcome::Sleeping {
                deadline_ns: 15_000_000
            })
        );
        assert_eq!(sched.earliest_sleep_deadline(), Some(15_000_000));
        assert_eq!(frame.armed_timer_ns(), Some(15_000_000));

        assert_eq!(
            sched.nanosleep(&mut frame, t3, TimeSpec::new(0, 30_000_000)),
            Ok(SleepOutcome::Sleeping {
                deadline_ns: 30_000_000
            })
        );
        assert_eq!(sched.earliest_sleep_deadline(), Some(15_000_000));
        assert_eq!(frame.armed_timer_ns(), Some(15_000_000));
        assert_eq!(sched.runnable_count(), 0);
        assert_eq!(sched.sleeper_count(), 3);

        // Advancing clock wakes sleepers in exact deadline order: t2 (15ms), t3 (30ms), t1 (50ms).
        frame.advance_ns(14_999_999);
        assert_eq!(sched.wake_expired(frame.monotonic_ns()), 0);

        frame.advance_ns(1);
        assert_eq!(sched.wake_expired(frame.monotonic_ns()), 1);
        assert_eq!(sched.earliest_sleep_deadline(), Some(30_000_000));
        assert_eq!(sched.pick_next(&mut frame), Some(t2));
        // Quantum is 10ms -> 25ms < 30ms sleeper deadline.
        assert_eq!(frame.armed_timer_ns(), Some(25_000_000));

        frame.advance_ns(20_000_000); // now = 35ms
        assert_eq!(sched.wake_expired(frame.monotonic_ns()), 1);
        assert_eq!(sched.earliest_sleep_deadline(), Some(50_000_000));
        assert_eq!(sched.preempt_current(), Some(t2));
        assert_eq!(sched.pick_next(&mut frame), Some(t3));

        frame.advance_ns(15_000_000); // now = 50ms
        assert_eq!(sched.wake_expired(frame.monotonic_ns()), 1);
        assert_eq!(sched.sleeper_count(), 0);
        assert_eq!(sched.earliest_sleep_deadline(), None);
        assert_eq!(sched.runnable_count(), 3);

        // Huge duration saturates to u64::MAX without panicking.
        assert_eq!(
            sched.nanosleep(&mut frame, t1, TimeSpec::new(i64::MAX, 0)),
            Ok(SleepOutcome::Sleeping {
                deadline_ns: u64::MAX
            })
        );
        assert_eq!(sched.task(t1).unwrap().state, TaskState::Blocked);
    }

    #[test]
    fn nanosleep_at_u64_max_returns_immediate_instead_of_sleeping_forever() {
        let mut frame = MockFrame::default();
        frame.advance_ns(u64::MAX);
        let mut sched = Scheduler::new(DEFAULT_QUANTUM_NS);
        let t1 = sched.spawn(make_task(1)).unwrap();

        assert_eq!(
            sched.nanosleep(&mut frame, t1, TimeSpec::new(1, 0)),
            Ok(SleepOutcome::Immediate)
        );
        assert_eq!(sched.sleeper_count(), 0);
        assert!(sched.task(t1).unwrap().is_runnable());
    }

    #[test]
    fn idle_halt_arms_earliest_timer_and_wakes_immediately_on_past_or_pending_events() {
        let mut frame = MockFrame::default();
        frame.set_events_masked(true);
        let mut sched = Scheduler::new(DEFAULT_QUANTUM_NS);
        let t1 = sched.spawn(make_task(1)).unwrap();
        let t2 = sched.spawn(make_task(2)).unwrap();

        // t1 sleeps 20ms, t2 sleeps 5ms -> idle_step arms 5ms and halts until 5ms.
        sched
            .nanosleep(&mut frame, t1, TimeSpec::new(0, 20_000_000))
            .unwrap();
        sched
            .nanosleep(&mut frame, t2, TimeSpec::new(0, 5_000_000))
            .unwrap();

        let woke = sched.idle_step(&mut frame);
        assert_eq!(
            woke,
            IdleResult::Woken {
                events: EventMask::TIMER,
                woken_tasks: 1,
            }
        );
        assert_eq!(frame.halt_count(), 1);
        assert_eq!(frame.monotonic_ns(), 5_000_000);
        assert!(frame.events_masked());
        assert_eq!(sched.runnable_count(), 1);
        assert_eq!(sched.pick_next(&mut frame), Some(t2));

        // Past deadline (clock already passed t1's 20ms deadline): wakes without halting.
        sched.block_current();
        frame.advance_ns(20_000_000); // now = 25ms > 20ms
        assert_eq!(sched.idle_step(&mut frame), IdleResult::TaskRunnable);
        assert_eq!(frame.halt_count(), 1);
        assert!(sched.task(t1).unwrap().is_runnable());
        assert_eq!(sched.pick_next(&mut frame), Some(t1));

        // Non-timer event pending before halt skips halt_until_event and returns event mask.
        sched
            .nanosleep(&mut frame, t1, TimeSpec::new(0, 10_000_000))
            .unwrap();
        let _ = frame.take_pending_events();
        frame.inject_events(EventMask::VIRTIO_BLK);
        let res = sched.idle_step(&mut frame);
        assert_eq!(
            res,
            IdleResult::Woken {
                events: EventMask::VIRTIO_BLK,
                woken_tasks: 0,
            }
        );
        assert_eq!(frame.halt_count(), 1);
        assert!(frame.events_masked());

        // idle_halt_until_runnable halts once and wakes t1 at 35ms.
        let res = sched.idle_halt_until_runnable(&mut frame, 4);
        assert_eq!(
            res,
            IdleResult::Woken {
                events: EventMask::TIMER,
                woken_tasks: 1,
            }
        );
        assert_eq!(frame.halt_count(), 2);
        assert_eq!(frame.monotonic_ns(), 35_000_000);
        assert_eq!(sched.pick_next(&mut frame), Some(t1));
    }

    #[test]
    fn scheduler_implements_event_handler_preempting_and_waking_sleepers() {
        let mut frame = MockFrame::default();
        let mut sched = Scheduler::new(DEFAULT_QUANTUM_NS);
        let sleeper = sched.spawn(make_task(2)).unwrap();
        sched
            .nanosleep(&mut frame, sleeper, TimeSpec::new(0, 1_000_000))
            .unwrap();
        assert_eq!(sched.runnable_count(), 0);

        // Non-timer event returns Continue without waking the sleeper.
        let mut running = make_task(1);
        frame.inject_events(EventMask::VIRTIO_NET);
        let mut kloop = KernelLoop::new(DefaultSyscallHandler, DefaultPageFaultHandler, sched);
        frame
            .user_space_mut()
            .set_run_user_callback(Some(std::boxed::Box::new(|_asid, regs| {
                regs.rax = crate::syscall::SYS_GETTID;
                UserExitInfo {
                    reason: UserExitReason::Syscall as u32,
                    vector: 0,
                    fault_addr: 0,
                    error_code: 0,
                }
            })));

        // Step 1 handles VIRTIO_NET (Continue), step 2 runs callback (ENOSYS -> Return).
        let stop = kloop.run_until_stop(&mut frame, &mut running, 2).unwrap();
        assert_eq!(stop, RunStopReason::StepLimitReached { steps: 2 });
        assert_eq!(kloop.events.sleeper_count(), 1);

        // Advance past sleeper deadline -> EV_TIMER preempts and wakes sleeper.
        frame.advance_ns(1_000_000);
        let stop = kloop.run_until_stop(&mut frame, &mut running, 5).unwrap();
        assert_eq!(
            stop,
            RunStopReason::Preempted {
                events: EventMask::TIMER,
                steps: 1,
            }
        );
        assert_eq!(kloop.events.sleeper_count(), 0);
        assert_eq!(kloop.events.runnable_count(), 1);
        assert!(kloop.events.task(sleeper).unwrap().is_runnable());
        assert!(frame.events_masked());
    }

    #[test]
    fn handle_events_and_nanosleep_never_rearm_expired_quantum_deadline() {
        let mut frame = MockFrame::default();
        let mut sched = Scheduler::new(DEFAULT_QUANTUM_NS);
        let t1 = sched.spawn(make_task(1)).unwrap();
        assert_eq!(sched.pick_next(&mut frame), Some(t1));
        assert_eq!(frame.armed_timer_ns(), Some(DEFAULT_QUANTUM_NS));

        // Quantum expires: KernelLoop drains TIMER and invokes Scheduler::handle_events.
        frame.advance_ns(DEFAULT_QUANTUM_NS);
        let events = frame.take_pending_events();
        assert_eq!(events, EventMask::TIMER);
        let mut external_task = make_task(99);
        assert_eq!(
            sched.handle_events(&mut frame, &mut external_task, events),
            EventDisposition::Preempt
        );
        assert_eq!(frame.take_pending_events(), EventMask::EMPTY);
        assert_eq!(frame.armed_timer_ns(), None);
        assert_eq!(sched.timer_armed_ns(), None);

        // With a future sleeper and an expired quantum deadline, handle_events arms only the
        // future sleeper deadline and leaves pending events empty.
        let t2 = sched.spawn(make_task(2)).unwrap();
        assert_eq!(sched.pick_next(&mut frame), Some(t1));
        let quantum_dl = frame.armed_timer_ns().unwrap();
        assert_eq!(quantum_dl, 2 * DEFAULT_QUANTUM_NS);
        let sleep_res = sched
            .nanosleep(&mut frame, t2, TimeSpec::new(0, 10_000_000))
            .unwrap();
        let SleepOutcome::Sleeping {
            deadline_ns: sleep_dl,
        } = sleep_res
        else {
            panic!("expected Sleeping");
        };
        frame.advance_ns(DEFAULT_QUANTUM_NS);
        let events = frame.take_pending_events();
        assert_eq!(events, EventMask::TIMER);
        assert_eq!(
            sched.handle_events(&mut frame, &mut external_task, events),
            EventDisposition::Preempt
        );
        assert_eq!(frame.take_pending_events(), EventMask::EMPTY);
        assert_eq!(frame.armed_timer_ns(), Some(sleep_dl));
        assert_eq!(sched.timer_armed_ns(), Some(sleep_dl));

        // Calling nanosleep while current_deadline_ns is already expired discards the expired
        // quantum deadline and arms only the new future sleeper deadline.
        let t3 = sched.spawn(make_task(3)).unwrap();
        assert_eq!(sched.pick_next(&mut frame), Some(t1));
        frame.advance_ns(DEFAULT_QUANTUM_NS + 1_000_000);
        let _ = frame.take_pending_events();
        let sleep_res = sched
            .nanosleep(&mut frame, t3, TimeSpec::new(0, 2_000_000))
            .unwrap();
        let SleepOutcome::Sleeping { deadline_ns: t3_dl } = sleep_res else {
            panic!("expected Sleeping");
        };
        assert_eq!(frame.take_pending_events(), EventMask::EMPTY);
        assert_eq!(frame.armed_timer_ns(), Some(t3_dl));
        assert_eq!(sched.timer_armed_ns(), Some(t3_dl));
    }

    #[test]
    fn runnable_count_and_idle_step_ignore_stale_non_runnable_queued_tasks() {
        let mut frame = MockFrame::default();
        frame.set_events_masked(true);
        let mut sched = Scheduler::new(DEFAULT_QUANTUM_NS);
        let t1 = sched.spawn(make_task(1)).unwrap();
        let t2 = sched.spawn(make_task(2)).unwrap();
        assert_eq!(sched.runnable_count(), 2);

        // Mutate queued tasks to non-runnable states behind the run queue.
        sched.task_mut(t1).unwrap().state = TaskState::Blocked;
        assert_eq!(sched.runnable_count(), 1);
        sched.task_mut(t2).unwrap().state = TaskState::Exited(0);
        assert_eq!(sched.runnable_count(), 0);

        // idle_step agrees with runnable_count and halts instead of returning TaskRunnable.
        assert_eq!(
            sched.idle_step(&mut frame),
            IdleResult::Woken {
                events: EventMask::EMPTY,
                woken_tasks: 0,
            }
        );
        assert_eq!(frame.halt_count(), 1);
        assert!(frame.events_masked());

        // Adding a sleeper wakes it via idle_step, and pick_next skips stale queued entries.
        let t3 = sched.spawn(make_task(3)).unwrap();
        sched
            .nanosleep(&mut frame, t3, TimeSpec::new(0, 5_000_000))
            .unwrap();
        assert_eq!(sched.runnable_count(), 0);
        assert_eq!(
            sched.idle_step(&mut frame),
            IdleResult::Woken {
                events: EventMask::TIMER,
                woken_tasks: 1,
            }
        );
        assert_eq!(frame.halt_count(), 2);
        assert_eq!(frame.monotonic_ns(), 5_000_000);
        assert_eq!(sched.pick_next(&mut frame), Some(t3));
    }
}
