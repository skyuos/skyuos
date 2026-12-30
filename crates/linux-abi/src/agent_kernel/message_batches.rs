//! `sendmmsg` and `recvmmsg`, which transfer several messages at once.
//!
//! Only the first message waits, so on a blocking socket a call may return fewer messages than
//! asked for where Linux would wait for the others. Programs have to expect that, because on
//! Linux a signal does the same. The timeout of `recvmmsg` has no effect: Linux looks at it only
//! after a message has come, when a call here returns anyway.

use super::*;
use crate::socket_syscalls::{MAX_MMSG, MMSGHDR_SIZE, MSG_DONTWAIT};

/// Asks `recvmmsg` to wait for the first message only, which it always does here.
const MSG_WAITFORONE: u32 = 0x1_0000;

/// Where `struct mmsghdr` has the number of bytes transferred.
const MSG_LEN_OFFSET: u64 = MSGHDR_SIZE as u64;

impl<B: BlockIo, E: EntropySource> KernelSyscallDispatch<'_, B, E> {
    /// Runs `sendmmsg` or `recvmmsg` as one `sendmsg` or `recvmsg` after another.
    pub(super) fn transfer_messages<F: VerifiedFrame>(
        &mut self,
        frame: &mut F,
        task: &mut Task,
        args: &SyscallArgs,
    ) -> Result<SyscallOutcome, Errno> {
        let [fd, messages_va, count, flags, timeout_va, _] = args.args;
        let rec = self.procs.process(task.tid).ok_or(Errno::ESRCH)?;
        let (as_id, fd_table, asid) = (rec.addr_space, rec.fd_table, task.asid());
        let is_send = args.nr == SYS_SENDMMSG;
        let nr = if is_send { SYS_SENDMSG } else { SYS_RECVMSG };
        if !is_send && timeout_va != 0 {
            let raw = self.read_user(frame, as_id, asid, timeout_va)?;
            TimeSpec::from_le_bytes(raw).validate()?;
        }
        if self.unix_socket(fd_table, fd)?.is_none() {
            let sockets = self.sockets.as_deref().ok_or(Errno::ENODEV)?;
            let (fds, _) = self.procs.fd_table(fd_table).ok_or(Errno::EBADF)?;
            sockets.sock_type_for_fd(fds, fd as i32)?;
        }

        let mut flags = flags as u32 & !MSG_WAITFORONE;
        let mut done = 0;
        for index in 0..(count as u32 as usize).min(MAX_MMSG) {
            let va = messages_va.checked_add((index * MMSGHDR_SIZE) as u64);
            let va = va.ok_or(Errno::EFAULT)?;
            let result = self.transfer_message(frame, task, nr, [fd, va, u64::from(flags)]);
            *self.last_syscall_nr = args.nr;
            match result {
                Ok(Transfer::Whole) => done += 1,
                Ok(Transfer::Partial) => {
                    done += 1;
                    break;
                }
                // `AgentKernel::finish_message` goes on once the first message is transferred.
                Ok(Transfer::Waits) => return Ok(SyscallOutcome::Yield(0)),
                Err(errno) if done == 0 => return Err(errno),
                Err(_) => break,
            }
            flags |= MSG_DONTWAIT;
        }
        Ok(SyscallOutcome::Return(done))
    }

    /// Transfers one message with the call `nr`, `sendmsg` or `recvmsg`.
    fn transfer_message<F: VerifiedFrame>(
        &mut self,
        frame: &mut F,
        task: &mut Task,
        nr: u64,
        [fd, va, flags]: [u64; 3],
    ) -> Result<Transfer, Errno> {
        let args = [fd, va, flags, 0, 0, 0];
        let outcome = self.run_syscall(frame, task, &SyscallArgs { nr, args })?;
        let SyscallOutcome::Return(len) = outcome else {
            return Ok(Transfer::Waits);
        };
        let as_id = self.procs.process(task.tid).ok_or(Errno::ESRCH)?.addr_space;
        let asid = task.asid();
        self.write_user(
            frame,
            as_id,
            asid,
            va + MSG_LEN_OFFSET,
            &(len as u32).to_le_bytes(),
        )?;
        if nr == SYS_RECVMSG {
            return Ok(Transfer::Whole);
        }
        let header = MsgHdr::from_le_bytes(self.read_user(frame, as_id, asid, va)?);
        let iovs = read_msg_iovecs(frame, asid, header.msg_iov, header.msg_iovlen)?;
        let size = iovs
            .iter()
            .fold(0u64, |sum, iov| sum.saturating_add(iov.iov_len));
        Ok(if len < size {
            Transfer::Partial
        } else {
            Transfer::Whole
        })
    }
}

/// What happened to one message.
enum Transfer {
    Whole,
    /// Only some of its bytes were sent, so that no other message may follow.
    Partial,
    Waits,
}

impl<S: VerifiedFrame, B: BlockIo, E: EntropySource> AgentKernel<S, B, E> {
    /// Returns the result of a call that had to wait for a socket and has now transferred `len`
    /// bytes. For `sendmmsg` and `recvmmsg` that was the first message.
    pub(super) fn finish_message(&mut self, task: &Task, len: u64) -> Result<u64, Errno> {
        let runtime = self.task_runtime.get(&task.tid);
        let nr = runtime.and_then(|rt| rt.blocked_syscall);
        if !matches!(nr, Some(SYS_SENDMMSG | SYS_RECVMMSG)) {
            return Ok(len);
        }
        let va = task.regs.rsi.checked_add(MSG_LEN_OFFSET);
        let va = va.ok_or(Errno::EFAULT)?;
        let raw = (len as u32).to_le_bytes();
        let as_id = self.procs.process(task.tid).ok_or(Errno::ESRCH)?.addr_space;
        ensure_user_writable_any(
            &mut self.frame,
            &mut self.procs,
            &mut self.frame_alloc,
            &mut self.file_cache,
            &mut self.fs,
            as_id,
            task.asid(),
            va,
            raw.len(),
        )?;
        let mut latch = EventLatchingFrame {
            inner: &mut self.frame,
            deferred_events: &mut self.deferred_events,
        };
        copy_to_user_chunked(&mut latch, task.asid(), va, &raw, |_, _| Ok(()))?;
        Ok(1)
    }
}
