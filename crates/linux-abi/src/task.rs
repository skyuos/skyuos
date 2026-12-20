//! Task identity, lifecycle state, and per-task metadata.

use core::fmt;

use frame_api::EventMask;
use hv_abi::{UserRegs, MAX_USER_ASIDS};

use crate::errno::Errno;

/// Returns `true` if `asid` is a valid user-mode address-space identifier (`1..=MAX_USER_ASIDS`).
pub const fn is_valid_user_asid(asid: u16) -> bool {
    asid >= 1 && asid <= MAX_USER_ASIDS
}

/// Nonzero Linux thread or thread-group identifier (`>= 1`).
#[repr(transparent)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct TaskId(u32);

impl TaskId {
    /// Constructs a [`TaskId`] if `raw >= 1`, returning `None` for `0`.
    pub const fn new(raw: u32) -> Option<Self> {
        if raw >= 1 {
            Some(Self(raw))
        } else {
            None
        }
    }

    /// Returns the raw nonzero `u32` identifier.
    pub const fn get(self) -> u32 {
        self.0
    }
}

impl fmt::Display for TaskId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

/// Scheduling and termination state of a [`Task`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum TaskState {
    /// Eligible to resume user execution via `RunUserAsid`.
    Runnable,
    /// Waiting on a timer, I/O event, futex, epoll, or child status change.
    Blocked,
    /// Terminated normally with the given exit status.
    Exited(i32),
    /// Terminated due to an unhandled page fault, architectural exception, or invalid exit.
    Faulted {
        /// Faulting linear address (`CR2`) when applicable; `0` otherwise.
        fault_addr: u64,
        /// Architectural error code when supplied; `0` otherwise.
        error_code: u64,
    },
}

impl TaskState {
    /// Returns `true` if the task is in [`TaskState::Runnable`].
    pub const fn is_runnable(self) -> bool {
        matches!(self, Self::Runnable)
    }

    /// Returns `true` if the task has exited or faulted.
    pub const fn is_terminal(self) -> bool {
        matches!(self, Self::Exited(_) | Self::Faulted { .. })
    }
}

/// Per-task execution context and Linux thread metadata.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Task {
    /// Thread identifier (`>= 1`).
    pub tid: TaskId,
    /// Thread group (process) identifier (`>= 1`).
    pub tgid: TaskId,
    /// Validated user ASID (`1..=hv_abi::MAX_USER_ASIDS`).
    asid: u16,
    /// Saved x86-64 user-mode register frame for `RunUserAsid`.
    pub regs: UserRegs,
    /// Current lifecycle state.
    pub state: TaskState,
    /// User-space address registered by `set_tid_address` (`clear_child_tid`).
    pub clear_child_tid: u64,
    /// User-space address registered by `set_robust_list`.
    pub robust_list_head: u64,
    /// Guest events pending delivery to this task.
    pub pending_events: EventMask,
}

impl Task {
    /// Creates a new runnable [`Task`], validating that `asid` lies in `1..=MAX_USER_ASIDS`.
    pub fn new(tid: TaskId, tgid: TaskId, asid: u16, regs: UserRegs) -> Result<Self, Errno> {
        if !is_valid_user_asid(asid) {
            return Err(Errno::EINVAL);
        }
        Ok(Self {
            tid,
            tgid,
            asid,
            regs,
            state: TaskState::Runnable,
            clear_child_tid: 0,
            robust_list_head: 0,
            pending_events: EventMask::EMPTY,
        })
    }

    /// Returns this task's validated user ASID (`1..=MAX_USER_ASIDS`).
    pub const fn asid(&self) -> u16 {
        self.asid
    }

    /// Updates this task's user ASID, rejecting values outside `1..=MAX_USER_ASIDS`.
    pub fn set_asid(&mut self, asid: u16) -> Result<(), Errno> {
        if !is_valid_user_asid(asid) {
            return Err(Errno::EINVAL);
        }
        self.asid = asid;
        Ok(())
    }

    /// Returns `true` if the task is currently [`TaskState::Runnable`].
    pub const fn is_runnable(&self) -> bool {
        self.state.is_runnable()
    }

    /// Returns `true` if the task has reached a terminal state ([`TaskState::Exited`] or [`TaskState::Faulted`]).
    pub const fn is_terminal(&self) -> bool {
        self.state.is_terminal()
    }
}
