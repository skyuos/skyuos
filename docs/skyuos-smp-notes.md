# Notes on more than one vCPU per guest

Implementation notes for [#247](https://github.com/skyuos/skyuos/issues/247). Each change writes only in its own section.

## Where the time goes with one vCPU

Under one kernel lock, only user code runs in parallel. So the kernel's share of the guest's own time limits what more vCPUs can gain. `cvm-hv` measures it in the LX32 build guests (`crates/cvm-hv/src/time_split.rs`) and prints it at the end of each command as `TIME_SPLIT` lines. The summary of the *Benchmarks (KVM)* workflow shows them as a table.

Every TSC cycle counts for exactly one of these:

| Name | Who runs |
| :--- | :--- |
| `user` | Agent user code |
| `run_user` | `cvm-hv`, to enter and leave user code |
| `kernel` | The agent kernel |
| `mmu` | `cvm-hv`, for the other calls of the agent kernel, mostly page-table updates |
| `p0` | Partition 0, or nothing while a device works |

`waiting` is the part of `kernel` and `mmu` between two halts without user code in between. That includes the kernel's own work for a file read that takes several steps, which needs the lock too. `serial` leaves it out and is therefore a lower limit:

> `serial` = (`kernel` + `mmu` − `waiting`) / (`kernel` + `mmu` − `waiting` + `user` + `run_user`)

Results for 9474e28, release build, on a GitHub runner with KVM (AMD EPYC 9V74, [run 53229883735](https://github.com/skyuos/skyuos/actions/runs/53229883735)):

| Command | `user` | `kernel` + `mmu`, not waiting | `waiting` | `p0` | `serial` |
| :--- | ---: | ---: | ---: | ---: | ---: |
| `gcc` compile | 3.5% | 6.6% | 11.3% | 78.5% | 64.6% |
| `npm install` | 11.0% | 20.4% | 8.3% | 59.9% | 64.1% |
| `cargo build` | 1.3% | 6.1% | 12.4% | 80.1% | 80.9% |
| `pip install` | 40.1% | 13.8% | 4.9% | 40.9% | 25.4% |

`run_user` is the rest, at most 0.4%.

What follows from this:

- **The kernel has to get faster first.** For three of the four builds, `serial` is far above the 40% that #247 names as the limit. With 65%, four vCPUs would be at most 1.4 times as fast as one, even if storage took no time.
- **Most of the time is storage, not the kernel.** These small builds mostly wait for Partition 0 to read and decrypt programs and libraries. The agent kernel drops all unmapped file pages whenever a process exits, so each `rustc` or `cc1` is read again.
- **Page faults are the largest cost in the kernel** for `gcc`, `npm` and `cargo`: 81% of its time in the `cargo` build.

The shares are exact, but the times in the report can be off. Where the processor doesn't report its TSC frequency, as on this runner, `cvm-hv` assumes 2 GHz. Here the real one is about 2.6 GHz, so the report shows 31 s for a `cargo` build that took 24 s.
