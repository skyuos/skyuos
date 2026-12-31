//! Pseudo-terminals: `/dev/ptmx`, `/dev/pts/N`, and controlling terminals.
//!
//! A pseudo-terminal has two ends. A terminal emulator, `tmux` or `pexpect` holds the master.
//! Programs use the other end, the slave, like any terminal. The [`LineDiscipline`] is between
//! them.
//!
//! The functions here change only the [`PtyTable`] and the controlling terminals in the
//! [`ProcessTable`]. They note the signals to send and the tasks to wake. The kernel does that
//! after the call, see [`PtyTable::take_effects`] and [`PtyTable::wake`].

use alloc::collections::{BTreeMap, VecDeque};
use alloc::vec::Vec;

use crate::errno::Errno;
use crate::line_discipline::{
    fixed_queue, LineDiscipline, Termios, OUTPUT_SENT_SIZE, TERMIOS2_SIZE, TERMIOS_SIZE, TOSTOP,
};
use crate::process::{ProcessTable, ThreadGroup};
use crate::scheduler::Scheduler;
use crate::signals::{
    SigSet, SignalTable, SIGCONT, SIGHUP, SIGINT, SIGQUIT, SIGTSTP, SIGTTIN, SIGTTOU, SIGWINCH,
};
use crate::task::TaskId;
use crate::wait_queue::{
    PollEvents, ReadinessHook, WaitQueue, WaitQueueId, WaitQueueIdAlloc, WaitQueueKind, WatcherId,
};

/// Most pseudo-terminals at a time. The buffers of each take 33 KiB.
pub const MAX_PTYS: u32 = 32;
/// Major device number of slaves. The minor number is the number of the pseudo-terminal.
pub const PTS_MAJOR: u32 = 136;

/// Typed characters that wait until there is room for them in the input.
const TYPED_SIZE: usize = 8192;
/// The most bytes that a read waits for. A larger `VMIN` counts as this many, as in Linux.
const LONGEST_MIN: usize = 64;
const WINSIZE_SIZE: usize = 8;

pub const TCGETS: u32 = 0x5401;
pub const TCSETS: u32 = 0x5402;
pub const TCSETSW: u32 = 0x5403;
pub const TCSETSF: u32 = 0x5404;
pub const TCSBRK: u32 = 0x5409;
pub const TCXONC: u32 = 0x540a;
pub const TCFLSH: u32 = 0x540b;
pub const TIOCEXCL: u32 = 0x540c;
pub const TIOCNXCL: u32 = 0x540d;
pub const TIOCSCTTY: u32 = 0x540e;
pub const TIOCGPGRP: u32 = 0x540f;
pub const TIOCSPGRP: u32 = 0x5410;
pub const TIOCOUTQ: u32 = 0x5411;
pub const TIOCSTI: u32 = 0x5412;
pub const TIOCGWINSZ: u32 = 0x5413;
pub const TIOCSWINSZ: u32 = 0x5414;
/// Also `FIONREAD`.
pub const TIOCINQ: u32 = 0x541b;
pub const TIOCPKT: u32 = 0x5420;
pub const TIOCNOTTY: u32 = 0x5422;
pub const TIOCSETD: u32 = 0x5423;
pub const TIOCGETD: u32 = 0x5424;
pub const TCSBRKP: u32 = 0x5425;
pub const TIOCGSID: u32 = 0x5429;
pub const TIOCGPTPEER: u32 = 0x5441;
pub const TCGETS2: u32 = 0x802c_542a;
pub const TCSETS2: u32 = 0x402c_542b;
pub const TCSETSW2: u32 = 0x402c_542c;
pub const TCSETSF2: u32 = 0x402c_542d;
pub const TIOCGPTN: u32 = 0x8004_5430;
pub const TIOCSPTLCK: u32 = 0x4004_5431;
pub const TIOCGDEV: u32 = 0x8004_5432;
pub const TIOCSIG: u32 = 0x4004_5436;
pub const TIOCGPKT: u32 = 0x8004_5438;
pub const TIOCGPTLCK: u32 = 0x8004_5439;
pub const TIOCGEXCL: u32 = 0x8004_5440;

/// `TCFLSH`: discards input.
const TCIFLUSH: u64 = 0;
/// `TCFLSH`: discards output.
const TCOFLUSH: u64 = 1;
/// `TCFLSH`: discards both.
const TCIOFLUSH: u64 = 2;
/// `TCXONC`: stops the output.
const TCOOFF: u64 = 0;
/// `TCXONC`: starts it again.
const TCOON: u64 = 1;
/// `TCXONC`: asks the other end to stop.
const TCIOFF: u64 = 2;
/// `TCXONC`: asks it to go on.
const TCION: u64 = 3;

/// One of the two ends of a pseudo-terminal.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum PtySide {
    /// The end that shows the output and types the input.
    Master,
    /// The end that programs run on.
    Slave,
}

/// The end of a pseudo-terminal that an open file refers to.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct PtyEnd {
    /// The number in `/dev/pts/<n>`. It stays in use until both ends are closed.
    pub index: u32,
    pub side: PtySide,
}

/// Something that the kernel does after a call on a terminal.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PtyEffect {
    /// Sends the signal `sig` to the process group `group`.
    Signal { group: TaskId, sig: u32 },
    /// The master is closed. `/dev/pts/N` disappears, and `session`, which had this controlling
    /// terminal, loses it.
    HangUp {
        index: u32,
        session: Option<TaskId>,
        foreground: Option<TaskId>,
    },
}

/// What a blocked read of a terminal waits for.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ReadWait {
    /// When the read ends without more input.
    pub deadline_ns: Option<u64>,
    /// The number of bytes that were there when `deadline_ns` was set.
    seen: usize,
}

/// Whether a read or write can happen now.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Readiness {
    Ready,
    Wait,
}

#[derive(Debug)]
struct Pty {
    line: LineDiscipline,
    /// Characters from the master that the line discipline has no room for yet.
    typed: VecDeque<u8>,
    /// Set if `tcflow` has stopped what the master types.
    master_paused: bool,
    master_files: usize,
    slave_files: usize,
    /// Set once the last slave is closed, until another is opened.
    slaves_closed: bool,
    /// Set until `unlockpt`. Slaves can't be opened before.
    locked: bool,
    /// Set by `TIOCEXCL`. Then only privileged processes can open another slave.
    exclusive: bool,
    /// `struct winsize`.
    window_size: [u8; WINSIZE_SIZE],
    /// The session that has this controlling terminal.
    session: Option<TaskId>,
    /// The process group that may read and gets the signals of keys.
    foreground: Option<TaskId>,
    /// Tasks waiting for the master.
    master_queue: WaitQueue,
    /// Tasks waiting for a slave.
    slave_queue: WaitQueue,
}

impl Pty {
    fn queue_mut(&mut self, side: PtySide) -> &mut WaitQueue {
        match side {
            PtySide::Master => &mut self.master_queue,
            PtySide::Slave => &mut self.slave_queue,
        }
    }

    const fn is_hung_up(&self) -> bool {
        self.master_files == 0
    }

    fn typed_room(&self) -> usize {
        if self.master_paused {
            0
        } else {
            TYPED_SIZE.saturating_sub(self.typed.len())
        }
    }

    /// Types `c`, but only if there is room. Linux drops it otherwise too.
    fn type_byte(&mut self, c: u8, effects: &mut Vec<PtyEffect>) {
        if self.typed.len() < TYPED_SIZE {
            self.typed.push_back(c);
        }
        self.process_typed(effects);
    }

    /// Gives typed characters to the line discipline.
    fn process_typed(&mut self, effects: &mut Vec<PtyEffect>) {
        let room = self.typed_room();
        self.line.receive(&mut self.typed);
        if room == 0 && self.typed_room() > 0 {
            self.line.wake_other_side |= PollEvents::WRITABLE;
        }
        for sig in self.line.take_signals() {
            let signal = self
                .foreground
                .map(|group| PtyEffect::Signal { group, sig });
            // One call can type a key many times.
            effects.extend(signal.filter(|signal| !effects.contains(signal)));
        }
    }

    fn readiness(&self, side: PtySide) -> PollEvents {
        let mut events = PollEvents::EMPTY;
        match side {
            PtySide::Slave if self.is_hung_up() => {
                return PollEvents::READABLE
                    | PollEvents::WRITABLE
                    | PollEvents::ERR
                    | PollEvents::HUP;
            }
            PtySide::Slave => {
                if self.line.is_readable() {
                    events |= PollEvents::READABLE;
                }
                if self.line.output_room() > 0 {
                    events |= PollEvents::WRITABLE;
                }
            }
            PtySide::Master => {
                if self.line.output_len() > 0 {
                    events |= PollEvents::READABLE;
                }
                if self.line.has_packet_status() {
                    events |= PollEvents::READABLE | PollEvents::PRI;
                }
                if self.slaves_closed {
                    events |= PollEvents::HUP;
                }
                if self.typed_room() > 0 {
                    events |= PollEvents::WRITABLE;
                }
            }
        }
        events
    }
}

/// Every pseudo-terminal.
#[derive(Debug)]
pub struct PtyTable {
    ptys: BTreeMap<u32, Pty>,
    queue_ids: WaitQueueIdAlloc,
    effects: Vec<PtyEffect>,
}

impl Default for PtyTable {
    fn default() -> Self {
        Self::new()
    }
}

impl PtyTable {
    /// Creates an empty table.
    pub const fn new() -> Self {
        Self {
            ptys: BTreeMap::new(),
            queue_ids: WaitQueueIdAlloc::for_kind(WaitQueueKind::Pty),
            effects: Vec::new(),
        }
    }

    fn pty(&self, index: u32) -> Result<&Pty, Errno> {
        self.ptys.get(&index).ok_or(Errno::EIO)
    }

    fn pty_mut(&mut self, index: u32) -> Result<&mut Pty, Errno> {
        self.ptys.get_mut(&index).ok_or(Errno::EIO)
    }

    // --- Opening and closing ---

    /// Creates a pseudo-terminal, and returns its number. The caller has opened its master.
    pub fn open_master(&mut self) -> Result<u32, Errno> {
        let free = (0..MAX_PTYS).find(|index| !self.ptys.contains_key(index));
        let index = free.ok_or(Errno::ENOSPC)?;
        let pty = Pty {
            line: LineDiscipline::new().map_err(|_| Errno::ENOMEM)?,
            typed: fixed_queue(TYPED_SIZE).map_err(|_| Errno::ENOMEM)?,
            master_paused: false,
            master_files: 1,
            slave_files: 0,
            slaves_closed: false,
            locked: true,
            exclusive: false,
            window_size: [0; WINSIZE_SIZE],
            session: None,
            foreground: None,
            master_queue: WaitQueue::new(self.queue_ids.next_id()?),
            slave_queue: WaitQueue::new(self.queue_ids.next_id()?),
        };
        self.ptys.insert(index, pty);
        Ok(index)
    }

    /// Opens the slave of a pseudo-terminal.
    pub fn open_slave(&mut self, index: u32, privileged: bool) -> Result<(), Errno> {
        let pty = self.pty_mut(index)?;
        if pty.exclusive && !privileged {
            return Err(Errno::EBUSY);
        }
        if pty.locked || pty.is_hung_up() {
            return Err(Errno::EIO);
        }
        pty.slave_files += 1;
        pty.slaves_closed = false;
        Ok(())
    }

    /// Makes the slave that `tgid` has just opened its controlling terminal, if it is a session
    /// leader without one and the terminal is free.
    pub fn adopt_opened_slave(&mut self, procs: &mut ProcessTable, tgid: TaskId, index: u32) {
        let Some(tg) = procs.thread_group_mut(tgid) else {
            return;
        };
        if let Some(pty) = self.ptys.get_mut(&index) {
            if tg.sid == tgid && tg.terminal.is_none() && pty.session.is_none() {
                set_controlling_terminal(pty, index, tg);
            }
        }
    }

    /// Counts one more process that has an open file of this end.
    pub fn retain(&mut self, end: PtyEnd) -> Result<(), Errno> {
        let pty = self.pty_mut(end.index)?;
        let files = match end.side {
            PtySide::Master => &mut pty.master_files,
            PtySide::Slave => &mut pty.slave_files,
        };
        *files = files.checked_add(1).ok_or(Errno::EMFILE)?;
        Ok(())
    }

    /// Counts one process less that has an open file of this end.
    pub fn release(&mut self, end: PtyEnd) {
        let Some(pty) = self.ptys.get_mut(&end.index) else {
            return;
        };
        match end.side {
            PtySide::Slave => {
                pty.slave_files = pty.slave_files.saturating_sub(1);
                if pty.slave_files == 0 {
                    pty.slaves_closed = true;
                    pty.line.wake_other_side |= PollEvents::HUP;
                }
            }
            PtySide::Master => {
                pty.master_files = pty.master_files.saturating_sub(1);
                if pty.master_files == 0 {
                    pty.typed.clear();
                    pty.line.wake_programs |= PollEvents::HUP;
                    self.effects.push(PtyEffect::HangUp {
                        index: end.index,
                        session: pty.session.take(),
                        foreground: pty.foreground.take(),
                    });
                }
            }
        }
    }

    // --- Sessions ---

    /// Returns the foreground process group of the terminal `index`.
    pub fn foreground(&self, index: u32) -> Option<TaskId> {
        self.ptys.get(&index)?.foreground
    }

    /// Takes the controlling terminal away from all processes of a session.
    fn release_session(&mut self, procs: &mut ProcessTable, index: u32) {
        if let Some(pty) = self.ptys.get_mut(&index) {
            if let Some(sid) = pty.session.take() {
                clear_terminals(procs, sid, index);
            }
            pty.foreground = None;
        }
    }

    /// Does what the end of the process `tgid` means for its terminal: if the leader of a session
    /// exits, the foreground group gets `SIGHUP`, and the terminal is free for others.
    pub fn leave_session(&mut self, procs: &mut ProcessTable, tgid: TaskId) {
        let Some(tg) = procs.thread_group_mut(tgid) else {
            return;
        };
        if tg.sid != tgid {
            return;
        }
        let old_group = tg.hung_up_group.take();
        if let Some(index) = tg.terminal {
            if let Some(group) = self.foreground(index) {
                self.effects.push(PtyEffect::Signal { group, sig: SIGHUP });
            }
            self.release_session(procs, index);
        } else if let Some(group) = old_group {
            for sig in [SIGHUP, SIGCONT] {
                self.effects.push(PtyEffect::Signal { group, sig });
            }
        }
    }

    /// Checks that the caller may use its controlling terminal like a foreground process.
    ///
    /// If it is in the background, its process group gets `sig`, and the result is
    /// [`Errno::EINTR`]. The call starts over once the group is continued. If that signal has no
    /// effect, a read fails with [`Errno::EIO`], and other calls go on.
    fn check_foreground(
        &mut self,
        procs: &ProcessTable,
        signals: &SignalTable,
        tid: TaskId,
        index: u32,
        sig: u32,
    ) -> Result<(), Errno> {
        let rec = procs.process(tid).ok_or(Errno::ESRCH)?;
        let tg = procs.thread_group(rec.task.tgid).ok_or(Errno::ESRCH)?;
        if tg.terminal != Some(index) {
            return Ok(());
        }
        match self.pty(index)?.foreground {
            Some(group) if group != tg.pgid => {}
            _ => return Ok(()),
        }
        let is_blocked = SigSet::from_raw(rec.sigmask).contains(sig);
        if is_blocked || signals.action(rec.sighand, sig)?.is_ignored() {
            return if sig == SIGTTIN {
                Err(Errno::EIO)
            } else {
                Ok(())
            };
        }
        if procs.is_orphaned_group(tg.pgid) {
            return Err(Errno::EIO);
        }
        self.effects.push(PtyEffect::Signal {
            group: tg.pgid,
            sig,
        });
        Err(Errno::EINTR)
    }

    // --- Reading and writing ---

    /// Checks that the caller may start to read from this end or write to it. See
    /// [`Self::check_foreground`].
    pub fn check_access(
        &mut self,
        procs: &ProcessTable,
        signals: &SignalTable,
        tid: TaskId,
        end: PtyEnd,
        is_read: bool,
    ) -> Result<(), Errno> {
        let pty = self.pty(end.index)?;
        if end.side == PtySide::Master {
            return Ok(());
        }
        if pty.is_hung_up() {
            // Even a write of no bytes fails.
            return if is_read { Ok(()) } else { Err(Errno::EIO) };
        }
        if is_read {
            self.check_foreground(procs, signals, tid, end.index, SIGTTIN)
        } else if pty.line.termios().lflag & TOSTOP != 0 {
            self.check_foreground(procs, signals, tid, end.index, SIGTTOU)
        } else {
            Ok(())
        }
    }

    /// Checks if a read of up to `max` bytes can happen. `interrupted` is set if a signal ends the
    /// wait, and `nonblock` if there is none.
    pub fn prepare_read(
        &self,
        end: PtyEnd,
        max: usize,
        wait: &mut ReadWait,
        now_ns: u64,
        nonblock: bool,
        interrupted: bool,
    ) -> Result<Readiness, Errno> {
        let blocked = if interrupted {
            Err(Errno::EINTR)
        } else if nonblock {
            Err(Errno::EAGAIN)
        } else {
            Ok(Readiness::Wait)
        };
        if end.side == PtySide::Master {
            let pty = self.pty(end.index)?;
            return if max == 0 || pty.line.output_len() > 0 || pty.line.has_packet_status() {
                Ok(Readiness::Ready)
            } else if pty.slaves_closed {
                Err(Errno::EIO)
            } else {
                blocked
            };
        }
        let pty = self.pty(end.index)?;
        if pty.is_hung_up() {
            return Ok(Readiness::Ready);
        }
        let line = &pty.line;
        let Some((min, time)) = line.min_and_time() else {
            return if max == 0 || line.has_input() {
                Ok(Readiness::Ready)
            } else {
                blocked
            };
        };
        let (min, len) = (min.min(LONGEST_MIN), line.input_len());
        if len >= max || (min == 0 && (len > 0 || time == 0)) || (min > 0 && len >= min) {
            return Ok(Readiness::Ready);
        }
        // With a minimum, the time starts over with each byte, and only once there is one.
        let restarts = min > 0 && len > wait.seen;
        if time > 0 && (restarts || (min == 0 && wait.deadline_ns.is_none())) {
            wait.deadline_ns = Some(now_ns.saturating_add(u64::from(time) * 100_000_000));
            wait.seen = len;
        }
        let timed_out = wait.deadline_ns.is_some_and(|deadline| now_ns >= deadline);
        match blocked {
            Ok(_) if timed_out => Ok(Readiness::Ready),
            Err(_) if len > 0 => Ok(Readiness::Ready),
            blocked => blocked,
        }
    }

    /// Returns the most bytes that [`Self::read`] can give.
    pub fn readable_len(&self, end: PtyEnd) -> usize {
        self.ptys.get(&end.index).map_or(0, |pty| match end.side {
            PtySide::Slave if pty.is_hung_up() => 0,
            PtySide::Slave => pty.line.input_len(),
            PtySide::Master => pty.line.output_len() + usize::from(pty.line.packet_mode()),
        })
    }

    /// Takes up to `max` bytes. [`Self::prepare_read`] tells if there are any.
    pub fn read(&mut self, end: PtyEnd, max: usize) -> Vec<u8> {
        let Some(pty) = self.ptys.get_mut(&end.index) else {
            return Vec::new();
        };
        if max == 0 || (end.side == PtySide::Slave && pty.is_hung_up()) {
            return Vec::new();
        }
        match end.side {
            PtySide::Master => pty.line.read_output(max),
            PtySide::Slave => {
                let data = pty.line.read(max);
                pty.process_typed(&mut self.effects);
                data
            }
        }
    }

    /// Writes as much of `data` as there is room for. Returns how much that was.
    pub fn write(&mut self, end: PtyEnd, data: &[u8]) -> Result<usize, Errno> {
        let pty = self.ptys.get_mut(&end.index).ok_or(Errno::EIO)?;
        match end.side {
            PtySide::Slave if pty.is_hung_up() => Err(Errno::EIO),
            PtySide::Slave => Ok(pty.line.write(data)),
            PtySide::Master => {
                let count = data.len().min(pty.typed_room());
                pty.typed.extend(&data[..count]);
                pty.process_typed(&mut self.effects);
                Ok(count)
            }
        }
    }

    // --- Waiting ---

    /// Returns what `poll` reports for this end now.
    pub fn readiness(&self, end: PtyEnd) -> Result<PollEvents, Errno> {
        Ok(self.pty(end.index)?.readiness(end.side))
    }

    /// Returns the queue of tasks that wait for this end.
    pub fn wait_queue_mut(&mut self, end: PtyEnd) -> Result<&mut WaitQueue, Errno> {
        Ok(self.pty_mut(end.index)?.queue_mut(end.side))
    }

    fn queues_mut(&mut self) -> impl Iterator<Item = &mut WaitQueue> {
        let ptys = self.ptys.values_mut();
        ptys.flat_map(|pty| [&mut pty.master_queue, &mut pty.slave_queue])
    }

    /// Makes the task `tid` stop waiting for any terminal.
    pub fn remove_waiter(&mut self, tid: TaskId) {
        for queue in self.queues_mut() {
            queue.remove_waiter(tid);
        }
    }

    /// Makes an `epoll` set stop hearing about the queue `queue_id`.
    pub fn detach_watcher_by_queue(
        &mut self,
        queue_id: WaitQueueId,
        watcher_id: WatcherId,
    ) -> bool {
        let queue = self.queues_mut().find(|queue| queue.id() == queue_id);
        queue.is_some_and(|queue| queue.detach_watcher(watcher_id))
    }

    /// Takes the signals that the last calls have caused.
    pub fn take_effects(&mut self) -> Vec<PtyEffect> {
        core::mem::take(&mut self.effects)
    }

    /// Returns `true` if there is nothing for [`Self::take_effects`] and [`Self::wake`] to do.
    pub fn is_empty(&self) -> bool {
        self.ptys.is_empty() && self.effects.is_empty()
    }

    /// Returns `true` if [`Self::take_effects`] and [`Self::wake`] have done everything.
    #[cfg(test)]
    pub(crate) fn is_settled(&self) -> bool {
        self.effects.is_empty()
            && self.ptys.values().all(|pty| {
                let is_open = pty.master_files > 0 || pty.slave_files > 0;
                is_open && (pty.line.wake_other_side | pty.line.wake_programs).is_empty()
            })
    }

    /// Wakes the tasks that can go on after the last calls, and forgets terminals that are closed
    /// at both ends.
    pub fn wake<H: ReadinessHook + ?Sized>(&mut self, sched: &mut Scheduler, hook: &mut H) {
        for pty in self.ptys.values_mut() {
            let events = core::mem::take(&mut pty.line.wake_other_side);
            // A reader has to see an `epoll` event only if there still is something to read.
            let events = events & pty.readiness(PtySide::Master);
            if !events.is_empty() {
                pty.master_queue.notify_with_hook(sched, events, hook);
            }
            let mut events = core::mem::take(&mut pty.line.wake_programs);
            if pty.is_hung_up() && !events.is_empty() {
                events = pty.readiness(PtySide::Slave);
            }
            if !events.is_empty() {
                pty.slave_queue.notify_with_hook(sched, events, hook);
            }
        }
        self.ptys
            .retain(|_, pty| pty.master_files > 0 || pty.slave_files > 0);
    }

    // --- ioctl ---

    /// Runs the ioctl `cmd` for the task `tid`. Before the call, `data` has the bytes that `arg`
    /// points to, and after it, those to copy back. [`ioctl_sizes`] tells how many.
    ///
    /// Fails with [`Errno::EINTR`] if the caller is in the background. See
    /// [`Self::check_foreground`].
    #[allow(clippy::too_many_arguments)]
    pub fn ioctl(
        &mut self,
        procs: &mut ProcessTable,
        signals: &SignalTable,
        tid: TaskId,
        end: PtyEnd,
        readable: bool,
        cmd: u32,
        arg: u64,
        data: &mut [u8; TERMIOS2_SIZE],
    ) -> Result<(), Errno> {
        let index = end.index;
        let is_master = end.side == PtySide::Master;
        if !is_master && self.pty(index)?.is_hung_up() {
            return Err(if cmd == TIOCSPGRP {
                Errno::ENOTTY
            } else {
                Errno::EIO
            });
        }
        // Calls on the master that change its own state work in the background, because it is
        // nobody's controlling terminal. The others change the slave.
        let changes_slave = matches!(
            cmd,
            TCSETS | TCSETSW | TCSETSF | TCSETS2 | TCSETSW2 | TCSETSF2 | TIOCSPGRP
        );
        let changes_end = matches!(cmd, TCSBRK | TCSBRKP | TCXONC | TCFLSH | TIOCSETD);
        if changes_slave || (changes_end && !is_master) {
            let checked = self.check_foreground(procs, signals, tid, index, SIGTTOU);
            if cmd == TIOCSPGRP && checked == Err(Errno::EIO) {
                return Err(Errno::ENOTTY);
            }
            checked?;
        }

        let rec = procs.process(tid).ok_or(Errno::ESRCH)?;
        let (tgid, privileged) = (rec.task.tgid, rec.creds.euid == 0);
        let tg = procs.thread_group(tgid).ok_or(Errno::ESRCH)?;
        let (sid, terminal) = (tg.sid, tg.terminal);
        let is_own = terminal == Some(index);
        let word = u32::from_le_bytes([data[0], data[1], data[2], data[3]]);
        let effects = &mut self.effects;
        let pty = self.ptys.get_mut(&index).ok_or(Errno::EIO)?;
        let mut result = None;
        match cmd {
            TCGETS | TCGETS2 => *data = pty.line.termios().to_bytes(),
            TCSETS | TCSETSW | TCSETSF | TCSETS2 | TCSETSW2 | TCSETSF2 => {
                let len = if matches!(cmd, TCSETS | TCSETSW | TCSETSF) {
                    TERMIOS_SIZE
                } else {
                    TERMIOS2_SIZE
                };
                if matches!(cmd, TCSETSF | TCSETSF2) {
                    pty.line.discard_input();
                }
                let new: Termios = pty.line.termios().with_bytes(&data[..len]);
                pty.line.set_termios(new);
                pty.process_typed(effects);
            }
            // There is no break on a pseudo-terminal, and nothing to wait for.
            TCSBRK | TCSBRKP => {}
            TCXONC => match (arg, end.side) {
                (TCOOFF, PtySide::Slave) => pty.line.pause(),
                (TCOON, PtySide::Slave) => pty.line.resume(),
                (TCOOFF, PtySide::Master) => pty.master_paused = true,
                (TCOON, PtySide::Master) => {
                    if core::mem::take(&mut pty.master_paused) {
                        pty.line.wake_other_side |= PollEvents::WRITABLE;
                    }
                }
                (TCIOFF | TCION, PtySide::Slave) => {
                    let c = pty.line.flow_character(arg == TCION);
                    if c != 0 {
                        pty.line.write_urgent(c);
                    }
                }
                (TCIOFF | TCION, PtySide::Master) if pty.master_paused => {}
                (TCIOFF | TCION, PtySide::Master) => {
                    pty.type_byte(if arg == TCION { 0x11 } else { 0x13 }, effects);
                }
                _ => return Err(Errno::EINVAL),
            },
            TCFLSH => {
                let (input, output) = match arg {
                    TCIFLUSH => (true, false),
                    TCOFLUSH => (false, true),
                    TCIOFLUSH => (true, true),
                    _ => return Err(Errno::EINVAL),
                };
                match end.side {
                    PtySide::Slave => {
                        if input {
                            pty.typed.clear();
                            pty.line.discard_input();
                            pty.line.wake_other_side |= PollEvents::WRITABLE;
                        }
                        if output {
                            pty.line.discard_output();
                        }
                    }
                    PtySide::Master => {
                        if input {
                            pty.line.discard_unread_output();
                        }
                        if output {
                            pty.typed.clear();
                            pty.line.wake_other_side |= PollEvents::WRITABLE;
                        }
                    }
                }
            }
            // Nobody can open the master twice.
            TIOCEXCL | TIOCNXCL if is_master => {}
            TIOCEXCL => pty.exclusive = true,
            TIOCNXCL => pty.exclusive = false,
            TIOCGEXCL => result = Some(u32::from(pty.exclusive && !is_master)),
            TIOCSCTTY => {
                if sid == tgid && pty.session == Some(sid) {
                    return Ok(());
                }
                let may_take = pty.session.is_none() || (arg == 1 && privileged);
                if sid != tgid || terminal.is_some() || !may_take || !(readable || privileged) {
                    return Err(Errno::EPERM);
                }
                self.release_session(procs, index);
                let pty = self.pty_mut(index)?;
                let tg = procs.thread_group_mut(tgid).ok_or(Errno::ESRCH)?;
                set_controlling_terminal(pty, index, tg);
            }
            TIOCNOTTY => {
                if is_master || !is_own {
                    return Err(Errno::ENOTTY);
                }
                if sid == tgid {
                    if let Some(group) = pty.foreground {
                        for sig in [SIGHUP, SIGCONT] {
                            effects.push(PtyEffect::Signal { group, sig });
                        }
                    }
                    self.release_session(procs, index);
                }
                if let Some(tg) = procs.thread_group_mut(tgid) {
                    tg.terminal = None;
                }
            }
            TIOCGPGRP => {
                if !is_master && !is_own {
                    return Err(Errno::ENOTTY);
                }
                result = Some(pty.foreground.map_or(0, TaskId::get));
            }
            TIOCSPGRP => {
                if (word as i32) < 0 {
                    return Err(Errno::EINVAL);
                }
                if !is_own || pty.session != Some(sid) {
                    return Err(Errno::ENOTTY);
                }
                let group = TaskId::new(word).ok_or(Errno::ESRCH)?;
                let mut members = procs.thread_groups().filter(|(_, tg)| tg.pgid == group);
                let member = members.next().map(|(_, tg)| tg);
                // Linux also takes a process that leads no group.
                let member = member.or_else(|| procs.thread_group(group));
                if member.ok_or(Errno::ESRCH)?.sid != sid {
                    return Err(Errno::EPERM);
                }
                pty.foreground = Some(group);
            }
            TIOCGSID => {
                if !is_master && !is_own {
                    return Err(Errno::ENOTTY);
                }
                result = Some(pty.session.ok_or(Errno::ENOTTY)?.get());
            }
            TIOCOUTQ => result = Some(0),
            TIOCINQ => {
                result = Some(match end.side {
                    PtySide::Slave => pty.line.input_len(),
                    PtySide::Master => pty.line.output_len().min(OUTPUT_SENT_SIZE),
                } as u32);
            }
            TIOCSTI => {
                if !privileged {
                    return Err(Errno::EIO);
                }
                if is_master {
                    return Err(Errno::EINVAL);
                }
                pty.type_byte(data[0], effects);
            }
            TIOCGWINSZ => data[..WINSIZE_SIZE].copy_from_slice(&pty.window_size),
            TIOCSWINSZ => {
                if pty.window_size != data[..WINSIZE_SIZE] {
                    pty.window_size.copy_from_slice(&data[..WINSIZE_SIZE]);
                    let sig = SIGWINCH;
                    effects.extend(pty.foreground.map(|group| PtyEffect::Signal { group, sig }));
                }
            }
            TIOCSETD if word != 0 => return Err(Errno::EINVAL),
            TIOCSETD => {}
            TIOCGETD => result = Some(0),
            TIOCGDEV => result = Some(slave_device(index)),
            TIOCGPTN if is_master => result = Some(index),
            TIOCSPTLCK if is_master => pty.locked = word != 0,
            TIOCGPTLCK if is_master => result = Some(u32::from(pty.locked)),
            TIOCPKT if is_master => pty.line.set_packet_mode(word != 0),
            TIOCGPKT if is_master => result = Some(u32::from(pty.line.packet_mode())),
            TIOCSIG if is_master => {
                let sig = arg as u32;
                if ![SIGINT, SIGQUIT, SIGTSTP].contains(&sig) {
                    return Err(Errno::EINVAL);
                }
                effects.extend(pty.foreground.map(|group| PtyEffect::Signal { group, sig }));
            }
            _ => return Err(Errno::ENOTTY),
        }
        if let Some(result) = result {
            data[..4].copy_from_slice(&result.to_le_bytes());
        }
        Ok(())
    }
}

/// Returns the device number of `/dev/pts/index`, as `TIOCGDEV` and `/proc/self/stat` have it.
pub const fn slave_device(index: u32) -> u32 {
    PTS_MAJOR << 8 | index
}

/// Returns how many bytes the ioctl `cmd` reads from user memory, and how many it writes there.
pub const fn ioctl_sizes(cmd: u32) -> (usize, usize) {
    match cmd {
        TCGETS => (0, TERMIOS_SIZE),
        TCGETS2 => (0, TERMIOS2_SIZE),
        TCSETS | TCSETSW | TCSETSF => (TERMIOS_SIZE, 0),
        TCSETS2 | TCSETSW2 | TCSETSF2 => (TERMIOS2_SIZE, 0),
        TIOCGWINSZ => (0, WINSIZE_SIZE),
        TIOCSWINSZ => (WINSIZE_SIZE, 0),
        TIOCSTI => (1, 0),
        TIOCSPGRP | TIOCSETD | TIOCSPTLCK | TIOCPKT => (4, 0),
        TIOCGPGRP | TIOCGSID | TIOCOUTQ | TIOCINQ | TIOCGETD | TIOCGPTN | TIOCGDEV | TIOCGPKT
        | TIOCGPTLCK | TIOCGEXCL => (0, 4),
        _ => (0, 0),
    }
}

fn set_controlling_terminal(pty: &mut Pty, index: u32, tg: &mut ThreadGroup) {
    pty.session = Some(tg.sid);
    pty.foreground = Some(tg.pgid);
    tg.terminal = Some(index);
    tg.hung_up_group = None;
}

/// Takes the terminal `index` away from all processes of the session `sid`.
pub fn clear_terminals(procs: &mut ProcessTable, sid: TaskId, index: u32) {
    for tg in procs.thread_groups_mut() {
        if tg.sid == sid && tg.terminal == Some(index) {
            tg.terminal = None;
        }
    }
}
