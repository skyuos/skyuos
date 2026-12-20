//! Pruned Linux syscall ABI, task/FD tables, VMA management, and ELF loading.

#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

pub mod errno;
pub mod run_loop;
pub mod syscall;
pub mod task;
pub mod user_copy;

pub use errno::Errno;
pub use run_loop::{
    DefaultPageFaultHandler, EventHandler, KernelLoop, NoopEventHandler, PageFaultHandler,
    RunStopReason, StepOutcome,
};
pub use syscall::*;
pub use task::{is_valid_user_asid, Task, TaskId, TaskState};
pub use user_copy::{
    copy_cstr_from_user, copy_from_user_chunked, copy_to_user_chunked, validate_user_range,
    PREEMPT_COPY_CHUNK,
};

#[cfg(test)]
mod tests {
    extern crate std;
    use std::boxed::Box;
    use std::cell::Cell;
    use std::string::ToString;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;
    use std::vec;
    use std::vec::Vec;

    use frame_api::{EventMask, FrameError, VerifiedFrame, VmSpaceOps};
    use frame_mock::MockFrame;
    use hv_abi::{
        HvStatus, ProtFlags, UserExitInfo, UserExitReason, UserRegs, MAX_USER_ASIDS, PAGE_SIZE,
        USER_VA_LIMIT,
    };

    use super::*;

    fn test_task(asid: u16) -> Task {
        let tid = TaskId::new(1).unwrap();
        Task::new(tid, tid, asid, UserRegs::default()).unwrap()
    }

    fn map_rw(frame: &mut MockFrame, asid: u16, va: u64, gpa: u64) {
        let prot = ProtFlags::READ.union(ProtFlags::WRITE);
        let p = frame
            .user_space_mut()
            .map_untyped(asid, va, gpa, prot)
            .unwrap();
        assert_eq!(p.status_code(), Ok(HvStatus::Ok));
    }

    #[test]
    fn errno_linux_ret_display_and_conversions() {
        assert_eq!(Errno::EPERM.to_linux_ret(), (-1i64) as u64);
        assert_eq!(Errno::ENOENT.to_linux_ret(), (-2i64) as u64);
        assert_eq!(Errno::EAGAIN.to_linux_ret(), (-11i64) as u64);
        assert_eq!(Errno::ENOMEM.to_linux_ret(), (-12i64) as u64);
        assert_eq!(Errno::EFAULT.to_linux_ret(), (-14i64) as u64);
        assert_eq!(Errno::EINVAL.to_linux_ret(), (-22i64) as u64);
        assert_eq!(Errno::ENAMETOOLONG.to_linux_ret(), (-36i64) as u64);
        assert_eq!(Errno::ENOSYS.to_linux_ret(), (-38i64) as u64);
        assert_eq!(Errno::EINPROGRESS.to_linux_ret(), (-115i64) as u64);
        assert_eq!(Errno::EFAULT.to_string(), "EFAULT (14)");

        assert_eq!(Errno::from(HvStatus::Ok), Errno::EINVAL);
        assert_eq!(Errno::from(HvStatus::Eperm), Errno::EPERM);
        assert_eq!(Errno::from(HvStatus::Eio), Errno::EIO);
        assert_eq!(Errno::from(HvStatus::Enomem), Errno::ENOMEM);
        assert_eq!(Errno::from(HvStatus::Efault), Errno::EFAULT);
        assert_eq!(Errno::from(HvStatus::Ebusy), Errno::EBUSY);
        assert_eq!(Errno::from(HvStatus::Einval), Errno::EINVAL);
        assert_eq!(Errno::from(HvStatus::Enosys), Errno::ENOSYS);

        assert_eq!(
            Errno::from(FrameError::Hypercall(HvStatus::Eio)),
            Errno::EIO
        );
        assert_eq!(Errno::from(FrameError::OutOfBounds), Errno::EFAULT);
        assert_eq!(Errno::from(FrameError::Fault), Errno::EFAULT);
        assert_eq!(Errno::from(FrameError::Unaligned), Errno::EINVAL);
        assert_eq!(Errno::from(FrameError::InvalidAsid), Errno::EINVAL);
        assert_eq!(Errno::from(FrameError::InvalidRange), Errno::EINVAL);
        assert_eq!(Errno::from(FrameError::InvalidRecord), Errno::EINVAL);
        assert_eq!(Errno::from(FrameError::NoMemory), Errno::ENOMEM);
        assert_eq!(Errno::from(FrameError::InvalidState), Errno::EAGAIN);
    }

    #[test]
    fn syscall_args_uses_r10_and_default_handler_returns_enosys() {
        let regs = UserRegs {
            rax: SYS_MMAP,
            rdi: 1,
            rsi: 2,
            rdx: 3,
            rcx: 0xDEAD_BEEF, // clobbered by SYSCALL; must NOT be used as arg3
            r10: 4,
            r8: 5,
            r9: 6,
            ..UserRegs::default()
        };
        let args = SyscallArgs::from_user_regs(&regs);
        assert_eq!(args.nr, SYS_MMAP);
        assert_eq!(args.args, [1, 2, 3, 4, 5, 6]);
        assert_eq!(args.arg(3), Some(4));
        assert_eq!(args.arg(6), None);

        let mut frame = MockFrame::default();
        let mut task = test_task(1);
        let mut handler = DefaultSyscallHandler;
        assert_eq!(
            handler.handle_syscall(&mut frame, &mut task, &args),
            Err(Errno::ENOSYS)
        );
    }

    #[test]
    fn task_validates_tid_and_asid() {
        assert_eq!(TaskId::new(0), None);
        let tid = TaskId::new(42).unwrap();
        assert_eq!(tid.get(), 42);
        assert_eq!(tid.to_string(), "42");

        assert_eq!(
            Task::new(tid, tid, 0, UserRegs::default()),
            Err(Errno::EINVAL)
        );
        assert_eq!(
            Task::new(tid, tid, MAX_USER_ASIDS + 1, UserRegs::default()),
            Err(Errno::EINVAL)
        );

        let mut task = Task::new(tid, tid, MAX_USER_ASIDS, UserRegs::default()).unwrap();
        assert_eq!(task.asid(), MAX_USER_ASIDS);
        assert!(task.is_runnable());
        assert!(!task.is_terminal());
        assert_eq!(task.set_asid(0), Err(Errno::EINVAL));
        assert_eq!(task.asid(), MAX_USER_ASIDS);
        task.set_asid(1).unwrap();
        assert_eq!(task.asid(), 1);
    }

    #[test]
    fn chunked_user_copy_invokes_preempt_and_checks_bounds() {
        let mut frame = MockFrame::default();
        let (ram_base, _) = frame.user_space().untyped_ram_range();
        let asid = 1;
        let base_va = 0x4000_0000u64;
        let total = 2 * PREEMPT_COPY_CHUNK + 17;
        let page_count = (total as u64).div_ceil(PAGE_SIZE);
        for i in 0..page_count {
            map_rw(
                &mut frame,
                asid,
                base_va + i * PAGE_SIZE,
                ram_base + i * PAGE_SIZE,
            );
        }

        let payload: Vec<u8> = (0..total).map(|i| (i % 251) as u8).collect();
        let write_preempts = Cell::new(0usize);
        copy_to_user_chunked(frame.user_space_mut(), asid, base_va, &payload, || {
            write_preempts.set(write_preempts.get() + 1);
            Ok(())
        })
        .unwrap();
        assert_eq!(write_preempts.get(), 2);

        let mut out = vec![0u8; total];
        let read_preempts = Cell::new(0usize);
        copy_from_user_chunked(frame.user_space(), asid, base_va, &mut out, || {
            read_preempts.set(read_preempts.get() + 1);
            Ok(())
        })
        .unwrap();
        assert_eq!(read_preempts.get(), 2);
        assert_eq!(out, payload);

        // Preemption callback returning EINTR stops the copy immediately.
        let mut interrupted = vec![0u8; total];
        let calls = Cell::new(0usize);
        assert_eq!(
            copy_from_user_chunked(frame.user_space(), asid, base_va, &mut interrupted, || {
                calls.set(calls.get() + 1);
                Err(Errno::EINTR)
            }),
            Err(Errno::EINTR)
        );
        assert_eq!(calls.get(), 1);

        // Bounds checks: unmapped page, USER_VA_LIMIT ceiling, and u64 overflow.
        let mut small = [0u8; 8];
        assert_eq!(
            copy_from_user_chunked(frame.user_space(), asid, 0x5000_0000, &mut small, || Ok(())),
            Err(Errno::EFAULT)
        );
        assert_eq!(
            copy_from_user_chunked(
                frame.user_space(),
                asid,
                USER_VA_LIMIT - 4,
                &mut small,
                || Ok(())
            ),
            Err(Errno::EFAULT)
        );
        assert_eq!(
            copy_to_user_chunked(
                frame.user_space_mut(),
                asid,
                u64::MAX - 2,
                &small,
                || Ok(())
            ),
            Err(Errno::EFAULT)
        );
        assert_eq!(
            copy_from_user_chunked(frame.user_space(), asid, USER_VA_LIMIT, &mut small, || Ok(
                ()
            )),
            Err(Errno::EFAULT)
        );

        // Zero-length copy within range is a no-op with zero preemption callbacks.
        let zero_calls = Cell::new(0usize);
        copy_from_user_chunked(frame.user_space(), asid, base_va, &mut [], || {
            zero_calls.set(zero_calls.get() + 1);
            Ok(())
        })
        .unwrap();
        assert_eq!(zero_calls.get(), 0);
    }

    #[test]
    fn copy_cstr_from_user_handles_cross_page_limit_and_faults() {
        let mut frame = MockFrame::default();
        let (ram_base, _) = frame.user_space().untyped_ram_range();
        let asid = 2;
        let va0 = 0x2000_0000u64;
        let va1 = va0 + PAGE_SIZE;
        map_rw(&mut frame, asid, va0, ram_base);
        map_rw(&mut frame, asid, va1, ram_base + PAGE_SIZE);

        // Cross-page NUL-terminated string spanning page 0 -> page 1 (page 2 stays unmapped).
        frame
            .user_space_mut()
            .copy_to_user(asid, va0 + PAGE_SIZE - 5, b"hello, world\0")
            .unwrap();
        let s = copy_cstr_from_user(frame.user_space(), asid, va0 + PAGE_SIZE - 5, 64).unwrap();
        assert_eq!(s, b"hello, world");

        // Exact max_len succeeds; max_len - 1 returns ENAMETOOLONG.
        assert_eq!(
            copy_cstr_from_user(frame.user_space(), asid, va0 + PAGE_SIZE - 5, 12).unwrap(),
            b"hello, world"
        );
        assert_eq!(
            copy_cstr_from_user(frame.user_space(), asid, va0 + PAGE_SIZE - 5, 11),
            Err(Errno::ENAMETOOLONG)
        );

        // Missing NUL within max_len returns ENAMETOOLONG.
        frame
            .user_space_mut()
            .copy_to_user(asid, va0, b"abcdef")
            .unwrap();
        assert_eq!(
            copy_cstr_from_user(frame.user_space(), asid, va0, 4),
            Err(Errno::ENAMETOOLONG)
        );

        // Unmapped address returns EFAULT.
        assert_eq!(
            copy_cstr_from_user(frame.user_space(), asid, 0x3000_0000, 16),
            Err(Errno::EFAULT)
        );

        // String right below USER_VA_LIMIT succeeds without reading past the limit.
        let top_page = USER_VA_LIMIT - PAGE_SIZE;
        map_rw(&mut frame, asid, top_page, ram_base + 2 * PAGE_SIZE);
        frame
            .user_space_mut()
            .copy_to_user(asid, USER_VA_LIMIT - 4, b"ok!\0")
            .unwrap();
        assert_eq!(
            copy_cstr_from_user(frame.user_space(), asid, USER_VA_LIMIT - 4, 128).unwrap(),
            b"ok!"
        );

        // Unterminated string hitting USER_VA_LIMIT returns EFAULT.
        frame
            .user_space_mut()
            .copy_to_user(asid, USER_VA_LIMIT - 4, b"nope")
            .unwrap();
        assert_eq!(
            copy_cstr_from_user(frame.user_space(), asid, USER_VA_LIMIT - 4, 128),
            Err(Errno::EFAULT)
        );
        assert_eq!(
            copy_cstr_from_user(frame.user_space(), asid, USER_VA_LIMIT, 128),
            Err(Errno::EFAULT)
        );
    }

    struct TestSyscalls {
        last_args: Option<SyscallArgs>,
        seen_masked: bool,
    }

    impl SyscallHandler<MockFrame> for TestSyscalls {
        fn handle_syscall(
            &mut self,
            frame: &mut MockFrame,
            task: &mut Task,
            args: &SyscallArgs,
        ) -> Result<SyscallOutcome, Errno> {
            self.last_args = Some(*args);
            self.seen_masked = frame.events_masked();
            match args.nr {
                SYS_GETTID => Ok(SyscallOutcome::Return(u64::from(task.tid.get()))),
                SYS_EXIT_GROUP => Ok(SyscallOutcome::ExitGroup(args.args[0] as i32)),
                SYS_EXIT => Ok(SyscallOutcome::Exit(args.args[0] as i32)),
                SYS_NANOSLEEP => Ok(SyscallOutcome::Yield),
                _ => Err(Errno::ENOSYS),
            }
        }
    }

    struct TestFaults {
        resolve: bool,
        last_fault: Option<(u64, u64)>,
    }

    impl PageFaultHandler<MockFrame> for TestFaults {
        fn handle_page_fault(
            &mut self,
            _frame: &mut MockFrame,
            _task: &mut Task,
            fault_addr: u64,
            error_code: u64,
        ) -> Result<(), Errno> {
            self.last_fault = Some((fault_addr, error_code));
            if self.resolve {
                Ok(())
            } else {
                Err(Errno::EFAULT)
            }
        }
    }

    struct TestEvents {
        seen: Vec<EventMask>,
    }

    impl EventHandler<MockFrame> for TestEvents {
        fn handle_events(&mut self, _frame: &mut MockFrame, _task: &mut Task, events: EventMask) {
            self.seen.push(events);
        }
    }

    #[test]
    fn kernel_loop_handles_syscall_exit_group_and_event_masking() {
        let mut frame = MockFrame::default();
        let step = Arc::new(AtomicUsize::new(0));
        let step_cb = Arc::clone(&step);

        frame
            .user_space_mut()
            .set_run_user_callback(Some(Box::new(move |_asid, regs| {
                let n = step_cb.fetch_add(1, Ordering::Relaxed);
                match n {
                    0 => {
                        regs.rax = SYS_GETTID;
                        regs.rip = 0x1002;
                        UserExitInfo {
                            reason: UserExitReason::Syscall as u32,
                            vector: 0,
                            fault_addr: 0,
                            error_code: 0,
                        }
                    }
                    1 => {
                        assert_eq!(regs.rax, 1);
                        regs.rax = 999; // unknown syscall -> -ENOSYS
                        UserExitInfo {
                            reason: UserExitReason::Syscall as u32,
                            vector: 0,
                            fault_addr: 0,
                            error_code: 0,
                        }
                    }
                    2 => {
                        assert_eq!(regs.rax, Errno::ENOSYS.to_linux_ret());
                        regs.rax = SYS_NANOSLEEP;
                        UserExitInfo {
                            reason: UserExitReason::Syscall as u32,
                            vector: 0,
                            fault_addr: 0,
                            error_code: 0,
                        }
                    }
                    3 => {
                        regs.rax = SYS_EXIT_GROUP;
                        regs.rdi = 7;
                        UserExitInfo {
                            reason: UserExitReason::Syscall as u32,
                            vector: 0,
                            fault_addr: 0,
                            error_code: 0,
                        }
                    }
                    _ => {
                        regs.rax = SYS_EXIT;
                        regs.rdi = 3;
                        UserExitInfo {
                            reason: UserExitReason::Syscall as u32,
                            vector: 0,
                            fault_addr: 0,
                            error_code: 0,
                        }
                    }
                }
            })));

        let mut task = test_task(1);
        let mut kloop = KernelLoop::new(
            TestSyscalls {
                last_args: None,
                seen_masked: false,
            },
            TestFaults {
                resolve: true,
                last_fault: None,
            },
            TestEvents { seen: Vec::new() },
        );

        let yielded = kloop.run_until_stop(&mut frame, &mut task, 10).unwrap();
        assert_eq!(yielded, RunStopReason::Yielded { steps: 3 });
        assert!(task.is_runnable());

        let stop = kloop.run_until_stop(&mut frame, &mut task, 10).unwrap();
        assert_eq!(stop, RunStopReason::ExitGroup { code: 7, steps: 1 });
        assert_eq!(task.state, TaskState::Exited(7));
        assert_eq!(task.regs.rip, 0x1002);
        assert!(kloop.syscalls.seen_masked);
        assert!(frame.events_masked());

        // Subsequent step_once on an exited task returns Stopped without entering run_user.
        assert_eq!(
            kloop.step_once(&mut frame, &mut task).unwrap(),
            StepOutcome::Stopped(TaskState::Exited(7))
        );
        assert_eq!(step.load(Ordering::Relaxed), 4);

        // SYS_EXIT marks the calling thread Exited and stops the loop.
        task.state = TaskState::Runnable;
        assert_eq!(
            kloop.run_until_stop(&mut frame, &mut task, 10).unwrap(),
            RunStopReason::TaskStopped {
                state: TaskState::Exited(3),
                steps: 1,
            }
        );
    }

    #[test]
    fn kernel_loop_unmasks_events_before_run_user_and_drains_on_preempt() {
        let mut frame = MockFrame::default();
        frame.set_events_masked(true);
        frame.inject_events(EventMask::TIMER | EventMask::VIRTIO_BLK);

        let mut task = test_task(1);
        let mut kloop = KernelLoop::new(
            DefaultSyscallHandler,
            DefaultPageFaultHandler,
            TestEvents { seen: Vec::new() },
        );

        let outcome = kloop.step_once(&mut frame, &mut task).unwrap();
        assert_eq!(
            outcome,
            StepOutcome::EventsHandled(EventMask::TIMER | EventMask::VIRTIO_BLK)
        );
        assert_eq!(
            kloop.events.seen,
            vec![EventMask::TIMER | EventMask::VIRTIO_BLK]
        );
        assert!(frame.events_masked());
        assert!(frame.take_pending_events().is_empty());
        assert!(task.is_runnable());
    }

    #[test]
    fn kernel_loop_handles_page_faults_exceptions_and_step_limit() {
        let mut frame = MockFrame::default();
        let seq = Arc::new(AtomicUsize::new(0));
        let seq_cb = Arc::clone(&seq);
        frame
            .user_space_mut()
            .set_run_user_callback(Some(Box::new(move |_asid, regs| {
                match seq_cb.fetch_add(1, Ordering::Relaxed) {
                    0 => UserExitInfo {
                        reason: UserExitReason::PageFault as u32,
                        vector: 14,
                        fault_addr: 0x1234_5000,
                        error_code: 0x6,
                    },
                    1 => UserExitInfo {
                        reason: UserExitReason::PageFault as u32,
                        vector: 14,
                        fault_addr: 0xDEAD_0000,
                        error_code: 0x4,
                    },
                    2 => UserExitInfo {
                        reason: UserExitReason::Exception as u32,
                        vector: 6, // #UD
                        fault_addr: 0,
                        error_code: 0,
                    },
                    3 => UserExitInfo {
                        reason: 99, // unknown exit reason
                        vector: 0,
                        fault_addr: 0,
                        error_code: 0,
                    },
                    _ => {
                        regs.rax = SYS_GETTID;
                        UserExitInfo {
                            reason: UserExitReason::Syscall as u32,
                            vector: 0,
                            fault_addr: 0,
                            error_code: 0,
                        }
                    }
                }
            })));

        let mut task = test_task(1);
        let mut kloop = KernelLoop::new(
            TestSyscalls {
                last_args: None,
                seen_masked: false,
            },
            TestFaults {
                resolve: true,
                last_fault: None,
            },
            NoopEventHandler,
        );

        // Handled page fault leaves task runnable.
        assert_eq!(
            kloop.step_once(&mut frame, &mut task).unwrap(),
            StepOutcome::PageFaultHandled {
                fault_addr: 0x1234_5000,
                error_code: 0x6,
            }
        );
        assert!(task.is_runnable());
        assert_eq!(kloop.page_faults.last_fault, Some((0x1234_5000, 0x6)));

        // Fatal page fault marks task Faulted.
        kloop.page_faults.resolve = false;
        assert_eq!(
            kloop.step_once(&mut frame, &mut task).unwrap(),
            StepOutcome::PageFaultFatal {
                fault_addr: 0xDEAD_0000,
                error_code: 0x4,
                errno: Errno::EFAULT,
            }
        );
        assert_eq!(
            task.state,
            TaskState::Faulted {
                fault_addr: 0xDEAD_0000,
                error_code: 0x4,
            }
        );

        // Architectural exception faults task safely.
        task.state = TaskState::Runnable;
        assert_eq!(
            kloop.step_once(&mut frame, &mut task).unwrap(),
            StepOutcome::Exception {
                vector: 6,
                fault_addr: 0,
                error_code: 0,
            }
        );
        assert!(task.is_terminal());

        // Unknown exit reason faults task safely without panicking.
        task.state = TaskState::Runnable;
        assert_eq!(
            kloop.step_once(&mut frame, &mut task).unwrap(),
            StepOutcome::UnknownExit {
                reason: 99,
                vector: 0,
                fault_addr: 0,
                error_code: 0,
            }
        );
        assert!(task.is_terminal());

        // Step limit terminates bounded loop cleanly.
        task.state = TaskState::Runnable;
        assert_eq!(
            kloop.run_until_stop(&mut frame, &mut task, 3).unwrap(),
            RunStopReason::StepLimitReached { steps: 3 }
        );
    }
}
