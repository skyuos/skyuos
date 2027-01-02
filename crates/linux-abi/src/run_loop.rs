//! Cooperative user execution loop wrapping [`VerifiedFrame`].

use frame_api::{EventMask, FrameError, VerifiedFrame, VmSpaceOps};
use hv_abi::{HvStatus, UserExitInfo, UserExitReason};

use crate::errno::Errno;
use crate::syscall::{SyscallArgs, SyscallHandler, SyscallOutcome};
use crate::task::{is_valid_user_asid, Task, TaskState};

/// Handler invoked when user mode exits with [`UserExitReason::PageFault`].
pub trait PageFaultHandler<F: VerifiedFrame> {
    /// Attempts to resolve a page fault at `fault_addr` with architectural `error_code`.
    ///
    /// Returning `Ok(())` leaves the task [`TaskState::Runnable`] so execution can resume.
    /// Returning `Err(_)` marks the task [`TaskState::Faulted`].
    fn handle_page_fault(
        &mut self,
        frame: &mut F,
        task: &mut Task,
        fault_addr: u64,
        error_code: u64,
    ) -> Result<(), Errno> {
        let _ = (frame, task, fault_addr, error_code);
        Err(Errno::EFAULT)
    }
}

/// Default page-fault handler that fails every fault with [`Errno::EFAULT`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DefaultPageFaultHandler;

impl<F: VerifiedFrame> PageFaultHandler<F> for DefaultPageFaultHandler {}

/// Scheduling disposition returned by [`EventHandler::handle_events`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum EventDisposition {
    /// Continue executing the current task if it remains [`TaskState::Runnable`].
    Continue,
    /// Preempt the current task and return control to the scheduler.
    Preempt,
}

/// Handler invoked when user mode is preempted by unmasked pending guest events.
pub trait EventHandler<F: VerifiedFrame> {
    /// Processes guest events drained from `frame.take_pending_events()`.
    fn handle_events(
        &mut self,
        frame: &mut F,
        task: &mut Task,
        events: EventMask,
    ) -> EventDisposition {
        let _ = (frame, task, events);
        EventDisposition::Continue
    }
}

/// Default event handler that ignores drained events and continues execution.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct NoopEventHandler;

impl<F: VerifiedFrame> EventHandler<F> for NoopEventHandler {}

/// Result of executing a single [`KernelLoop::step_once`] transition.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StepOutcome {
    /// A syscall completed and wrote `ret` to `task.regs.rax`.
    Syscall { nr: u64, ret: u64 },
    /// A syscall wrote its return value to `task.regs.rax` and yielded to the scheduler.
    Yield,
    /// A syscall requested terminating the entire thread group with the given exit status.
    ExitGroup(i32),
    /// A page fault was resolved by the [`PageFaultHandler`].
    PageFaultHandled { fault_addr: u64, error_code: u64 },
    /// A page fault could not be resolved; the task is now [`TaskState::Faulted`].
    PageFaultFatal {
        fault_addr: u64,
        error_code: u64,
        errno: Errno,
    },
    /// Unmasked guest events were drained and passed to the [`EventHandler`].
    EventsHandled {
        events: EventMask,
        disposition: EventDisposition,
    },
    /// An unhandled architectural exception faulted the task.
    Exception {
        vector: u32,
        fault_addr: u64,
        error_code: u64,
    },
    /// The task was not runnable, exited via `SYS_EXIT`, or was faulted by `RunUserAsid` returning
    /// `HvStatus::Einval` (e.g., invalid canonical `RIP` or `RFLAGS`).
    Stopped(TaskState),
}

/// Termination reason returned by [`KernelLoop::run_until_stop`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RunStopReason {
    /// The task entered a non-runnable state ([`TaskState::Blocked`], [`TaskState::Exited`], or
    /// [`TaskState::Faulted`]).
    TaskStopped { state: TaskState, steps: usize },
    /// A syscall requested terminating the entire thread group.
    ExitGroup { code: i32, steps: usize },
    /// A syscall yielded control back to the caller/scheduler.
    Yielded { steps: usize },
    /// An event handler requested preempting the current task back to the scheduler.
    Preempted { events: EventMask, steps: usize },
    /// The loop executed `max_steps` transitions while the task remained runnable.
    StepLimitReached { steps: usize },
}

/// Run-to-completion dispatch loop driving a [`Task`] through [`VerifiedFrame::user_space_mut`].
///
/// Enforces the design §4.2 event-masking invariant: guest events are unmasked immediately before
/// calling `run_user` and masked again immediately on return into kernel mode.
#[derive(Clone, Debug)]
pub struct KernelLoop<S, P, E> {
    /// Syscall dispatcher invoked on [`UserExitReason::Syscall`].
    pub syscalls: S,
    /// Page-fault handler invoked on [`UserExitReason::PageFault`].
    pub page_faults: P,
    /// Event handler invoked on [`UserExitReason::PendingEvent`].
    pub events: E,
}

impl<S, P, E> KernelLoop<S, P, E> {
    /// Creates a new [`KernelLoop`] with the given syscall, page-fault, and event handlers.
    pub const fn new(syscalls: S, page_faults: P, events: E) -> Self {
        Self {
            syscalls,
            page_faults,
            events,
        }
    }

    /// Executes one user-mode transition and handles its exit in masked kernel mode.
    ///
    /// On [`UserExitReason::Syscall`], `task.regs.rip` is left unchanged because x86-64 `SYSCALL`
    /// hardware saves the address of the next instruction into `RCX` prior to trapping.
    ///
    /// If `run_user` returns `Err(FrameError::InvalidRange)` (the mapping produced by
    /// `From<HvStatus> for FrameError` for [`HvStatus::Einval`]) or
    /// `Err(FrameError::Hypercall(HvStatus::Einval))` (for example, a user register frame failing
    /// `SYSRET` validation per design §3.3), the task is marked [`TaskState::Faulted`] and
    /// `Ok(StepOutcome::Stopped(task.state))` is returned with events re-masked. Unrecognized
    /// [`hv_abi::UserExitInfo::reason`] values return `Err(FrameError::InvalidState)`.
    ///
    /// Note that `VmSpaceOps::run_user` takes no memory range argument (invalid ASIDs return
    /// [`FrameError::InvalidAsid`]), so [`FrameError::InvalidRange`] unambiguously represents a
    /// rejected user register/entry state.
    pub fn step_once<F: VerifiedFrame>(
        &mut self,
        frame: &mut F,
        task: &mut Task,
    ) -> Result<StepOutcome, FrameError>
    where
        S: SyscallHandler<F>,
        P: PageFaultHandler<F>,
        E: EventHandler<F>,
    {
        if !task.is_runnable() {
            return Ok(StepOutcome::Stopped(task.state));
        }
        if !is_valid_user_asid(task.asid()) {
            return Err(FrameError::InvalidAsid);
        }

        frame.set_events_masked(false);
        let exit_res = frame.user_space_mut().run_user(task.asid(), &mut task.regs);
        frame.set_events_masked(true);
        self.handle_exit(frame, task, exit_res)
    }

    /// Handles what `run_user` has returned for `task`, like the second half of
    /// [`Self::step_once`].
    pub fn handle_exit<F: VerifiedFrame>(
        &mut self,
        frame: &mut F,
        task: &mut Task,
        exit_res: Result<UserExitInfo, FrameError>,
    ) -> Result<StepOutcome, FrameError>
    where
        S: SyscallHandler<F>,
        P: PageFaultHandler<F>,
        E: EventHandler<F>,
    {
        let exit_info = match exit_res {
            Ok(info) => info,
            Err(FrameError::Hypercall(HvStatus::Einval) | FrameError::InvalidRange) => {
                task.state = TaskState::Faulted {
                    fault_addr: task.regs.rip,
                    error_code: HvStatus::Einval.as_u64(),
                };
                return Ok(StepOutcome::Stopped(task.state));
            }
            Err(err) => return Err(err),
        };

        match exit_info.exit_reason() {
            Ok(UserExitReason::Syscall) => {
                let args = SyscallArgs::from_user_regs(&task.regs);
                let outcome =
                    SyscallOutcome::from_result(self.syscalls.handle_syscall(frame, task, &args));
                match outcome {
                    SyscallOutcome::Return(ret) => {
                        task.regs.rax = ret;
                        Ok(StepOutcome::Syscall { nr: args.nr, ret })
                    }
                    SyscallOutcome::Yield(ret) => {
                        task.regs.rax = ret;
                        Ok(StepOutcome::Yield)
                    }
                    SyscallOutcome::Exit(code) => {
                        task.state = TaskState::Exited(code);
                        Ok(StepOutcome::Stopped(task.state))
                    }
                    SyscallOutcome::ExitGroup(code) => {
                        task.state = TaskState::Exited(code);
                        Ok(StepOutcome::ExitGroup(code))
                    }
                }
            }
            Ok(UserExitReason::PageFault) => {
                match self.page_faults.handle_page_fault(
                    frame,
                    task,
                    exit_info.fault_addr,
                    exit_info.error_code,
                ) {
                    Ok(()) => Ok(StepOutcome::PageFaultHandled {
                        fault_addr: exit_info.fault_addr,
                        error_code: exit_info.error_code,
                    }),
                    Err(errno) => {
                        task.state = TaskState::Faulted {
                            fault_addr: exit_info.fault_addr,
                            error_code: exit_info.error_code,
                        };
                        Ok(StepOutcome::PageFaultFatal {
                            fault_addr: exit_info.fault_addr,
                            error_code: exit_info.error_code,
                            errno,
                        })
                    }
                }
            }
            Ok(UserExitReason::PendingEvent) => {
                let drained = frame.take_pending_events();
                task.pending_events.insert(drained);
                let events = task.pending_events;
                task.pending_events = EventMask::EMPTY;
                let disposition = self.events.handle_events(frame, task, events);
                Ok(StepOutcome::EventsHandled {
                    events,
                    disposition,
                })
            }
            Ok(UserExitReason::Exception) => {
                task.state = TaskState::Faulted {
                    fault_addr: exit_info.fault_addr,
                    error_code: exit_info.error_code,
                };
                Ok(StepOutcome::Exception {
                    vector: exit_info.vector,
                    fault_addr: exit_info.fault_addr,
                    error_code: exit_info.error_code,
                })
            }
            Err(_) => Err(FrameError::InvalidState),
        }
    }

    /// Runs [`Self::step_once`] up to `max_steps` times until the task stops, yields, is preempted
    /// by an [`EventHandler`], calls `exit_group`, or exhausts the step budget.
    pub fn run_until_stop<F: VerifiedFrame>(
        &mut self,
        frame: &mut F,
        task: &mut Task,
        max_steps: usize,
    ) -> Result<RunStopReason, FrameError>
    where
        S: SyscallHandler<F>,
        P: PageFaultHandler<F>,
        E: EventHandler<F>,
    {
        for step in 0..max_steps {
            if !task.is_runnable() {
                return Ok(RunStopReason::TaskStopped {
                    state: task.state,
                    steps: step,
                });
            }

            let outcome = self.step_once(frame, task)?;
            let steps = step + 1;
            match outcome {
                StepOutcome::ExitGroup(code) => {
                    return Ok(RunStopReason::ExitGroup { code, steps });
                }
                StepOutcome::Stopped(state) => {
                    return Ok(RunStopReason::TaskStopped { state, steps });
                }
                StepOutcome::Yield => {
                    return Ok(RunStopReason::Yielded { steps });
                }
                StepOutcome::EventsHandled {
                    events,
                    disposition: EventDisposition::Preempt,
                } => {
                    return Ok(RunStopReason::Preempted { events, steps });
                }
                StepOutcome::PageFaultFatal { .. } | StepOutcome::Exception { .. } => {
                    return Ok(RunStopReason::TaskStopped {
                        state: task.state,
                        steps,
                    });
                }
                StepOutcome::Syscall { .. }
                | StepOutcome::PageFaultHandled { .. }
                | StepOutcome::EventsHandled {
                    disposition: EventDisposition::Continue,
                    ..
                } => {
                    if !task.is_runnable() {
                        return Ok(RunStopReason::TaskStopped {
                            state: task.state,
                            steps,
                        });
                    }
                }
            }
        }

        if !task.is_runnable() {
            Ok(RunStopReason::TaskStopped {
                state: task.state,
                steps: max_steps,
            })
        } else {
            Ok(RunStopReason::StepLimitReached { steps: max_steps })
        }
    }
}
