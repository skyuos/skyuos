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

`waiting` is the part of `kernel` and `mmu` between two halts without user code in between. That includes the kernel's own work for a file read that takes several steps, which needs the lock too. `serial` leaves it out and is therefore a lower limit:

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
- **Page faults are the largest cost in the kernel** for `gcc`, `npm` and `cargo`: 85% of its time in the `cargo` build.

Every cycle is counted, but two things limit what the numbers say. `user` includes the switches, so user code itself takes less than that, and `serial` would be higher without them. And the times in the report can be off. Where the processor doesn't report its TSC frequency, as on this runner, `cvm-hv` assumed 2 GHz when this was measured. Here the real one is about 2.4 GHz, so the report shows 37 s for a `cargo` guest that ran for 31 s.

## The TSC frequency without CPUID

`cvm-hv` reads the frequency of the TSC from CPUID leaves `0x15` and `0x16`. AMD processors don't have them, so there it assumed 2 GHz, and the clock of every guest ran up to 1.3 times too fast. Now it measures the TSC for about 10 ms with channel 2 of the PIT, and repeats that if the host stopped it for longer than the PIT counts. It assumes 2 GHz only if that fails too, for example in a machine without a PIT. The boot log of the IT02 guests shows the frequency.
