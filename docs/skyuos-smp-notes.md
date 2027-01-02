# Notes on more than one vCPU per guest

Implementation notes for [#247](https://github.com/skyuos/skyuos/issues/247). Each change writes only in its own section.

## Where the time goes with one vCPU

Under one kernel lock, only user code runs in parallel. So the kernel's share of the guest's own time limits what more vCPUs can gain. `cvm-hv` measures it in the LX32 build guests (`crates/cvm-hv/src/time_split.rs`) and prints it at the end of each command as `TIME_SPLIT` lines. The launcher in the guest names each command with a system call that Linux doesn't have (`PHASE_SYSCALL`), just before it starts the command. The summary of the *Benchmarks (KVM)* workflow shows them as a table.

Every TSC cycle counts for exactly one of these:

| Name | Who runs |
| :--- | :--- |
| `user` | Agent user code, with the switch into and out of it (registers, `XSAVE` state, segment bases, page tables) |
| `run_user` | `cvm-hv`, for the rest of a call that runs user code |
| `kernel` | The agent kernel |
| `mmu` | `cvm-hv`, for the other calls of the agent kernel, mostly page-table updates |
| `p0` | Partition 0, or nothing while a device works |

`waiting` is the part of `kernel` and `mmu` between two halts without user code in between. That includes the kernel's own work for a file read that takes several steps, which needs the lock too. `serial` leaves it out:

> `serial` = (`kernel` + `mmu` − `waiting`) / (`kernel` + `mmu` − `waiting` + `user` + `run_user`)

Results for 3947244, release build, on a GitHub runner with KVM (AMD EPYC 7763, [run 53232551229](https://github.com/skyuos/skyuos/actions/runs/53232551229)):

| Command | `user` | `kernel` + `mmu`, not waiting | `waiting` | `p0` | `serial` |
| :--- | ---: | ---: | ---: | ---: | ---: |
| `gcc` compile | 2.9% | 6.2% | 11.9% | 78.8% | 66.7% |
| `npm install` | 10.0% | 19.7% | 8.9% | 61.0% | 65.5% |
| `cargo build` | 1.2% | 5.6% | 12.8% | 80.4% | 81.5% |
| `pip install` | 36.0% | 14.5% | 5.3% | 43.7% | 28.5% |

`run_user` is the rest, at most 0.4%.

What follows from this:

- **The kernel has to get faster first.** For three of the four builds, `serial` is far above the 40% that #247 names as the limit. With 65%, four vCPUs would be at most 1.4 times as fast as one, even if storage took no time.
- **Most of the time is storage, not the kernel.** These small builds mostly wait for Partition 0 to read and decrypt programs and libraries. The agent kernel drops all unmapped file pages whenever a process exits, so each `rustc` or `cc1` is read again.
- **Page faults are the largest cost in the kernel** for `gcc` and `cargo`, and `statx` is for `npm`.

The `TIME_SPLIT` lines also name the system calls and faults that took the most time, each with its own `waiting` and `p0`. These are the kernel's working times, without them, for 5b98ec9 on an AMD EPYC 9V45 ([run 53262676872](https://github.com/skyuos/skyuos/actions/runs/53262676872)):

| Command | All | Largest | Second |
| :--- | ---: | ---: | ---: |
| `gcc` compile | 145 ms | page faults, 87 ms | `readlink`, 16 ms |
| `npm install` | 718 ms | `statx`, 312 ms | page faults, 148 ms |
| `cargo build` | 1,065 ms | page faults, 777 ms | `exit_group`, 92 ms |
| `pip install` | 282 ms | `newfstatat`, 94 ms | `openat`, 54 ms |

Every cycle is counted, but two things limit what the numbers say. The switches into and out of user code count as `user`, and those into and out of the kernel as `kernel`, so both are less than that and `serial` can be wrong in either direction. And the times in the report can be off. Where the processor doesn't report its TSC frequency, as on this runner, `cvm-hv` assumed 2 GHz when this was measured. Here the real one is about 2.4 GHz, so the report shows 37 s for a `cargo` guest that ran for 31 s.

A report comes when the next command starts or the guest ends. So the last one of each guest includes the end of the launcher and the shutdown, and a command that fails or runs out of time has none.

GitHub gives the runs different processors, so compare only runs with the same one. The log of each run names it. With the input `compare_ref`, the *Benchmarks (KVM)* workflow runs the builds of two versions on the same machine, in turns, three times each.

## No VM exit per partition switch

While a guest waits for a block, `cvm-hv` switches between Partition 0 and the agent all the time, and each system call and page fault of user code switches too. Profiles on KVM showed 33–49% of all samples at one instruction of the switch: reading `CR4`, to find out whether PCIDs are on. KVM intercepts every read of `CR4`, so each switch cost a VM exit. Now a core reads `CR4` at its first switch and remembers the answer.

Both runs are on a GitHub runner with an AMD EPYC 9V74 ([before](https://github.com/skyuos/skyuos/actions/runs/53229883735), [after](https://github.com/skyuos/skyuos/actions/runs/53232942331)). Times are as reported, about 1.3 times too long:

| Command | Before | After | `user` per exit, before | After |
| :--- | ---: | ---: | ---: | ---: |
| `gcc` compile | 4.3 s | 3.3 s | 23 µs | 12 µs |
| `npm install` | 8.6 s | 6.4 s | 29 µs | 17 µs |
| `cargo build` | 31.0 s | 24.0 s | 17 µs | 7 µs |
| `pip install` | 5.2 s | 4.0 s | 103 µs | 82 µs |

## Storage decryption in batches

Partition 0 decrypts every block that a guest reads from its disk, and it took most of the time of each build. Its software AES works on 4 blocks at once, but XTS gave it one 16-byte block at a time. Now `volume_crypto.rs` prepares the tweaks of 32 blocks and encrypts or decrypts them together. The fault checks still look at every block.

`scripts/profile-guest.py` found this. It samples a running guest through QEMU and shows which functions take the time. `run-qemu-lx32.sh --profile-guest` and the workflow input `profile_guest` use it.

Times on KVM, AMD EPYC 9V45, medians of three ([run 53233952027](https://github.com/skyuos/skyuos/actions/runs/53233952027)):

| Command | Before | After | Change |
| :--- | ---: | ---: | ---: |
| `gcc` compile | 2.8 s | 1.6 s | −44% |
| `npm install` | 5.3 s | 3.5 s | −34% |
| `cargo build` | 20.4 s | 11.1 s | −46% |
| `pip install` | 3.4 s | 2.6 s | −23% |

## Copies of shared memory in words

The kernels copied and cleared memory that others can change at the same time byte by byte, with one volatile access each. `shared_copy.rs` in `ostd-hv` now does this for all of them, with the string instructions of the processor (`rep movs` and `rep stos`) from 32 bytes on.

Aligned values of 2, 4 and 8 bytes are one load and one store. This matters for several vCPUs: a futex check must not see half of a value that another thread is writing. These accesses are `mov` instructions in `asm!` and not atomic types, because Rust doesn't allow overlapping atomic accesses of different widths, and one side can write a byte of a word that the other reads.

Times on KVM, AMD EPYC 9V45, medians of three ([run 53233956600](https://github.com/skyuos/skyuos/actions/runs/53233956600)):

| Command | Before | After | Change |
| :--- | ---: | ---: | ---: |
| `gcc` compile | 1.6 s | 1.4 s | −8% |
| `npm install` | 3.5 s | 3.3 s | −7% |
| `cargo build` | 11.1 s | 10.1 s | −9% |
| `pip install` | 2.4 s | 2.3 s | −4% |

## One request for the pages around a fault

A fault on a file page maps up to 16 pages around it. Each page that was not in memory took its own request to Partition 0, and the agent waited for each before it sent the next one. Now SnapFS gets told the whole window first (`FsOps::will_read`). It joins blocks that are neighbors on the device and sends all requests at once. Large `read` calls do the same.

Times on KVM, Intel Xeon 6975P-C, medians of three ([run 53233958613](https://github.com/skyuos/skyuos/actions/runs/53233958613)):

| Command | Before | After | Change |
| :--- | ---: | ---: | ---: |
| `gcc` compile | 1.7 s | 1.0 s | −42% |
| `npm install` | 4.2 s | 3.3 s | −23% |
| `cargo build` | 11.8 s | 6.7 s | −43% |
| `pip install` | 3.0 s | 2.7 s | −11% |

## The TSC frequency without CPUID

`cvm-hv` reads the frequency of the TSC from CPUID leaves `0x15` and `0x16`. AMD processors don't have them, so there it assumed 2 GHz, and the clock of every guest ran up to 1.3 times too fast. Now it measures the TSC for about 10 ms with channel 2 of the PIT, and repeats that if the host stopped it for longer than the PIT counts. It assumes 2 GHz only if that fails too, for example in a machine without a PIT. The boot log of the IT02 guests shows the frequency.

## File pages that outlive their last mapping

When a program exited, the agent kernel dropped the file pages that no other program had mapped. The next program read them again from the disk, for example the C library or the compiler. Now `file_pages.rs` keeps them until an allocation finds no free page. Then the kernel takes back the pages that nobody has used for the longest time. `/proc/meminfo` counts them as `Cached` and as part of `MemAvailable`.

Times on KVM, Intel Xeon 6975P-C, medians of three ([run 53234931280](https://github.com/skyuos/skyuos/actions/runs/53234931280)):

| Command | Before | After | Change |
| :--- | ---: | ---: | ---: |
| `gcc` compile | 1.0 s | 0.7 s | −28% |
| `npm install` | 3.3 s | 3.3 s | −2% |
| `cargo build` | 6.8 s | 4.5 s | −34% |
| `pip install` | 2.7 s | 2.7 s | −2% |

## A heap with short searches

The heap of the agent kernel kept its free blocks in one list in the order of their addresses, and searched it for each allocation and each free. In a `cargo` build that took about a fifth of the whole time. Now `allocator.rs` has lists by size, and bitmaps that show which lists have blocks and where free blocks begin and end. So each call takes the same few steps, and a freed block still joins its free neighbors. Only when the heap is almost full, an allocation looks at all blocks that could be large enough before it fails. The bitmaps take 1/64 of the heap.

A vCPU now waits while another one is in the heap. Before, its allocation failed, or its freed block was lost.

Times on KVM, AMD EPYC 7763, medians of three ([run 53236204924](https://github.com/skyuos/skyuos/actions/runs/53236204924)):

| Command | Before | After | Change |
| :--- | ---: | ---: | ---: |
| `gcc` compile | 0.8 s | 0.8 s | −3% |
| `npm install` | 3.7 s | 3.4 s | −10% |
| `cargo build` | 5.3 s | 4.5 s | −15% |
| `pip install` | 3.2 s | 3.1 s | −2% |

## Partition 0 on its own core

With two cores, core 0 runs Partition 0 and core 1 runs the agent at the same time. Before, both took turns on core 0. With one core they still do. The guests see no difference, and the boot log says how many cores are in use.

- **Waiting:** `PollOrHalt` halts the core until an event arrives. It first looks for one in a loop for up to 100 µs, because a halt costs an exit to a hypervisor below.
- **Events:** a doorbell or a device event interrupts the other core if that one halts or runs user code.
- **Timer:** the LAPIC timer ends user code and halts at the time that the guest has set. So a thread in a busy loop without system calls can't keep the others from running any more, with one core too.
- **Locks:** the calls of the two partitions don't wait for each other. Only the console and the memory state have a lock.
- **Console:** Partition 0 sends an event when it makes room in a full ring, because the agent halts until then.
- **Lost interrupts:** the LAPIC can fail to take an interrupt for another core. So a halted core looks for events at least every 100 ms.
- **Flags:** user code can set `AC`, `NT` and `TF` in `RFLAGS`, which `RunUserAsid` rejects. So every exit clears them. Before, such a program was ended at its next exit, and now the timer can cause one anywhere.

With two cores, `p0` in the `TIME_SPLIT` lines is the whole time of the agent's `PollOrHalt` calls, also the part in which they look for an event in a loop. With one core it is the time in which Partition 0 runs.

It makes these builds no faster, because one process at a time waits for one read at a time. But it is needed for guests with several vCPUs, which otherwise would all stop while Partition 0 works.

Times on KVM, Intel Xeon 6975P-C, medians of three ([run 53240976550](https://github.com/skyuos/skyuos/actions/runs/53240976550)):

| Command | Before | After | Change |
| :--- | ---: | ---: | ---: |
| `gcc` compile | 0.7 s | 0.7 s | −1% |
| `npm install` | 2.8 s | 2.8 s | 1% |
| `cargo build` | 3.5 s | 3.5 s | 0% |
| `pip install` | 2.6 s | 2.5 s | −4% |

## Several vCPUs in the hypervisor

An agent can now have up to four vCPUs, each on a core of its own (design §3.4). With `QEMU_CORES=n`, the scripts give it `n - 1`, but never more than four. The agent kernel doesn't start the additional ones yet, so guests behave as before.

- **Calls:** `StartVcpu` starts a vCPU, once. `InterruptVcpu` sends the event `EV_VCPU`, which stays pending until the vCPU takes it. It costs an interrupt only if the vCPU halts or runs user code.
- **Events of devices:** they go to one vCPU, which the guest chooses in `device_event_vcpu`. If it chooses one that doesn't exist, vCPU 0 gets them.
- **Top-level page tables:** the entry area is at the same address on each core, but with other memory behind it. So each core has its own copy of the top level, and takes it again at each entry to user code.
- **TLB:** before a call removes or changes an entry, it makes the other cores that run the same address space leave user mode, and waits for that. `CR4.PCIDE` is off, so their next entry drops the TLB, and they can't enter before the call has ended. The wait has to come first. Otherwise, a core could write to the new copy of a page and still run code from the old one. A new entry interrupts nobody, so a guest can get a page fault for a page that another vCPU has just mapped, and has to accept that.
- **Freed page-table frames** can be used again at once, because no TLB holds a pointer to them after that wait.
- **Locks:** one lock protects the page tables and the list of `XSAVE` states. A core that has shown which address space it runs never waits for that lock before it has left user mode, so the one that holds the lock doesn't wait for ever.
- **`XSAVE` states:** there are 256 instead of 64, one for each thread. A call for the state of a thread that runs on another vCPU returns `EBUSY`. A clone for which there is no state left now returns `ENOMEM`. Before, the new thread silently began with clean registers.
- **Stop, scrub and restart** of an agent with several vCPUs return `ENOSYS`.

[`hv_tlb_shootdown.rs`](../verify/verus/hv_tlb_shootdown.rs) proves the part with the TLB. The map of the partitions now refuses two agents on one core if one of them has several vCPUs, and [`hv_disjointness.rs`](../verify/verus/hv_disjointness.rs) proves that no such map is accepted.

## The kernel lock and the frame

The guest frame (`ostd-hv`) can now start vCPUs, and has the lock that lets one of them at a time into the kernel (design §4.2). The agent kernel doesn't use the lock yet.

- **`KernelMutex`** hands out the kernel for the time of one call. A vCPU that waits for it halts after a few microseconds, and whoever gives the lock back wakes one of them. The lock doesn't pass from one to the other, though: a vCPU that is already awake can take it first. At first, waiting vCPUs only spun. With as many vCPUs as the host had CPUs, they took the CPU from the vCPU that had the lock and from Partition 0, and the parallel build took twice as long with 4 vCPUs as with one.
- **Without the lock** (`OstdVcpu`), a vCPU can only run user code and wait. `prepare_user_run` puts together all that the run needs while the lock is still held. That includes the calls that copy `XSAVE` states for clones, because another vCPU can run the parent or the child as soon as the lock is free.
- **Whose events:** `VcpuStates::current` is the state of the vCPU that holds the lock. The frame needs no number of its own for that: it is in `device_event_vcpu`, since the lock holder also gets the events of devices.
- **`stop_user_code`** makes the other vCPUs leave an address space and waits for that. The kernel needs this before it reads memory that user code may still change, for example for the value of a futex.
- **Waiting for the disk:** the block driver never cleared the event of a completed request. So after the first one, each wait returned at once, and the driver polled with one hypercall per round. It now clears the event before it looks at the ring, and other pending events don't end the wait either. This is the second part of [#259](https://github.com/skyuos/skyuos/issues/259).

## Writes that don't wait for the disk

Each `write` of a file waited until Partition 0 had encrypted the blocks and written them, one block after the other. With several vCPUs, this also kept all others out of the kernel.

Now the block driver returns as soon as the device has the requests. They hold copies of the data, so the caller can reuse its buffer. There are 61 slots for requests, and the driver waits only if all are taken.

- **Order:** the device may run requests in any order. So reads and writes of the same blocks wait for earlier writes, and a flush first waits for all writes.
- **Crashes:** nothing changes for SnapFS. A write was never safe before the next flush, and the crash tests of `snapfs-sim` already keep only some of these writes, in any order.
- **Errors:** once the device has reported that a write failed, all later writes and flushes fail, so the volume stops at its last complete transaction. Before, only the one write failed.

Times on KVM with one vCPU, AMD EPYC 9V74, medians of three ([run 53274389982](https://github.com/skyuos/skyuos/actions/runs/53274389982)):

| Command | `main` | This change | Change |
| :--- | ---: | ---: | ---: |
| `gcc` compile | 749 ms | 740 ms | −1% |
| `npm install` | 3061 ms | 2866 ms | −6% |
| `cargo build` | 4825 ms | 4632 ms | −4% |
| `pip install` | 2775 ms | 2868 ms | +3% |

## Several CPUs in the agent kernel

The agent kernel now runs on all vCPUs of its guest. One is still the default. `QEMU_CORES=3` gives the guests of the QEMU scripts 2 vCPUs, and `QEMU_CORES=5` gives them 4.

- **One entry, one hold of the lock:** a vCPU that leaves user code takes the lock, finishes what the thread asked for, chooses its next thread, and gives the lock back (`AgentKernel::visit`). So no call ever sees another one half done, and no code inside the kernel had to change for that.
- **Scheduler:** all CPUs take their threads from one queue. A thread that becomes runnable wakes an idle CPU that may run it. One idle CPU keeps the timer, and one gets the events of devices. `sched_setaffinity` works now.
- **User memory can change during a call.** The kernel reads each value once and then uses its copy. Words that user code also changes in atomic steps, like robust mutexes, get a compare-and-exchange.
- **Ending threads:** `execve`, `exit_group`, fatal signals and the end of an address space first make the other CPUs leave the threads in question, and wait for that. Otherwise a thread could take a robust mutex after the kernel has released those of its process, or write to memory that already belongs to somebody else.
- **Signals:** a signal for a thread that runs on another CPU interrupts that CPU. If the thread has made a blocking call meanwhile, the end of that call looks for signals again.
- **Page faults:** two CPUs can fault on the same page. The second one finds it mapped and just goes on. With one CPU, a fault on a page that allows the access still ends the program, because then something is wrong. A page that is both writable and executable, as JIT compilers use, has only one of these rights at a time. So a fault there always sets the right that the access needs. For pages of files, the kernel knows exactly which right they have.
- **CPU time:** a thread is not charged for the time in which its CPU waits for the kernel lock.
- **CPU numbers** are in `getcpu`, the `rseq` area, `/proc/cpuinfo` and `/proc/stat`.
- **Limits:** a guest can have 256 threads instead of 64. `membarrier` is still missing, as before.
- **Memory:** the stacks are at the end of the kernel's memory, 1.5 MiB for each vCPU. Debug builds use up to 0.9 MiB of that, and release builds 0.3 MiB. There are no guard pages between them. The kernel checks at boot that they all fit behind its image. With four vCPUs, a release build of the small guest still fits into the 16 MiB of the design, and a debug build needs 20 MiB. So all guests have 4 to 8 MiB more for their kernel now.

[`run-qemu-smp.sh`](../scripts/run-qemu-smp.sh) boots guests with 1, 2 and 4 vCPUs and runs [`stress.c`](../tests/smp-stress/stress.c) in them: programs that map, unmap, fork, signal, lock and exit on all CPUs at once. In CI, the job `several-vcpus` of `qemu.yml` does this on KVM, because without it races are rare. It also runs the LTP subset and LX31 with 2 and 4 vCPUs. If someone starts the workflow by hand, it also runs Python and Node (LX31b, LX31c) and a `gcc` build (LX32) with 1 and 4 vCPUs.

## A parallel build as the benchmark

`run-qemu-lx32.sh --only parallel` builds a generated workspace with `cargo`: eight crates that don't depend on each other, and a program that uses them, with one job per CPU of the guest. It builds it twice. The first build reads the compiler from the disk, and the second one finds it in memory. The input `run_parallel_build` of the *Benchmarks (KVM)* workflow does this three times each with 1 to 4 vCPUs, in turns on the same machine.

The build guest now keeps up to 512 MiB of file pages in memory instead of 128 MiB. With less, the compiler didn't stay there from one process to the next. The list of these pages needs a larger heap, so that has 64 MiB instead of 32.

Times on KVM, AMD EPYC 9V74 with 4 CPUs, medians of three ([run 53271713452](https://github.com/skyuos/skyuos/actions/runs/53271713452)):

| vCPUs | First build | Speed | Second build | Speed |
| ---: | ---: | ---: | ---: | ---: |
| 1 | 18.7 s | 1.00x | 15.1 s | 1.00x |
| 2 | 18.1 s | 1.04x | 14.1 s | 1.07x |
| 3 | 18.0 s | 1.04x | 14.1 s | 1.07x |
| 4 | 17.6 s | 1.06x | 13.1 s | 1.15x |

The user code does run in parallel: with one vCPU it takes 5.5 s of the first build, and with four, vCPU 0 spends 2.3 s on it. But most of the time goes to the disk. While the kernel waits for a read or write, it keeps its lock, so no other vCPU can enter it. With 4 vCPUs, Partition 0 also has to share the 4 CPUs of the machine with them.

## Reads that let other threads run

A page fault or a `read` whose blocks weren't in memory kept the kernel until the disk had delivered them. So no other thread could enter it. Now the kernel starts the read, blocks the thread and lets others run. Once the blocks are there, the thread repeats its page fault, or the kernel goes on with its call.

- **Only for file contents:** these are the blocks of the file and the indirect blocks that point to them. Directories and inodes are still read in the kernel. Writes don't wait anyway, and a flush still does.
- **Open files:** a waiting `read` keeps its file open. So other threads can close or replace the descriptor meanwhile, or delete the file. The file's locks also stay until the read is over, and `inotify` reports the end of the read before it reports that the file was closed. If a signal comes, the kernel finishes the read without waiting again, and then the handler runs.
- **Many buffers:** a `readv` with more than 8 buffers reads in the kernel. The program could change its array of buffers during a wait, and the kernel doesn't keep a copy of a long one.
- **Large reads:** the kernel lets others run for the first 256 KiB of a call. If more of it isn't in memory, it reads the rest in the kernel.
- **Slots of the driver:** these reads take at most half of them, so other requests always find one.
- **Errors:** SnapFS checks these blocks like all others. If one is corrupt or can't be read, the thread finds that out when it goes on, and gets the error.
- **Limit:** after 8 waits in a row, a thread reads in the kernel. So it gets further even if others always push its blocks out of memory.

Times of the parallel build on KVM, AMD EPYC 9V74 with 4 CPUs, medians of three ([run 53272348600](https://github.com/skyuos/skyuos/actions/runs/53272348600)). They include the writes that don't wait:

| vCPUs | First build | Speed | Second build | Speed |
| ---: | ---: | ---: | ---: | ---: |
| 1 | 13.5 s | 1.00x | 10.8 s | 1.00x |
| 2 | 11.4 s | 1.18x | 8.3 s | 1.29x |
| 3 | 11.4 s | 1.19x | 8.2 s | 1.33x |
| 4 | 11.6 s | 1.17x | 7.7 s | 1.41x |
