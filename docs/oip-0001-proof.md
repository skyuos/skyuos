# OIP-0001: Evidence That Holds for the Code That Ships

| | |
| :--- | :--- |
| **Status** | Draft, for review |
| **Created** | 2027-01-02 |
| **Scope** | Tests, proofs and CI. No change to product behaviour. |
| **Baseline** | All measurements are from `main` at `a9b961d`, unless stated otherwise |

OIP stands for skyuOS Improvement Proposal. This is the first one.

## 1. Summary

skyuOS has many tests and proofs, but some of them say less about the shipped code than they seem to. The Verus proofs cover models that match the Rust code by inspection only. Most host tests run only in debug builds. Kani checks real code, but not the page tables, SnapFS or the Linux ABI.

This proposal doesn't aim for more proof lines or higher line coverage. It aims for evidence that fails when the shipped code is wrong. It has six work items:

1. Run all host tests in release mode too.
2. Make room in the `verify` job, which is close to its time limit.
3. Add about 20 Kani harnesses for page tables, SnapFS decoders and pure Linux ABI logic.
4. Test the real code against executable copies of the Verus models.
5. Report when code changes under a model that mirrors it.
6. Check the lock and TLB protocols of the multi-vCPU code under many interleavings.

Mutation testing measures whether this works. Reviewers are asked to decide the five questions in [section 9](#9-questions-for-reviewers).

## 2. Motivation

### 2.1 A proven property that the release build didn't have

Partition 0 must complete a guest's flush only after the writes before it are durable. `io_dual_check_flush.rs` proves this for a model of `DeviceFlushGroup`. The proof assumes that each write is registered with `track_write` before submission, and its header says so.

The harvester made that call inside a `debug_assert!`. Release builds leave out the whole expression, so they registered no writes and a flush didn't wait for them[^246].

| Evidence | Why it stayed green |
| :--- | :--- |
| Verus proof | The assumption was written down, but nothing checked it against the caller |
| Host tests | CI ran them only in debug builds, where the call was made |
| Kani | No harness covered this path. Kani also enables debug assertions by default, so it would have seen the debug behaviour |
| Line coverage | The line was covered, in a debug build |

Four existing tests failed as soon as they ran in release mode. The tests were good, but they tested another program. The bug is fixed, and CI now runs the `partition0-io` tests in release mode as well[^248].

### 2.2 Where the evidence is weak today

**Proofs and code can drift apart.** Of the 16 Verus models (without `smoke.rs`), four have a check in `run-verus.sh` that compares constants or enum values with the code. None has a check that compares behaviour. This table shows how much some mirrored files have changed since the commit that the model names:

| Model | Mirrored commit | Commits since | Lines added / removed |
| :--- | :--- | ---: | ---: |
| `snapfs_crash_atomicity` | `55c3890` | 14 | 3,136 / 217 |
| `linux_abi_fd_task` | `359f2ea` | 29 | 2,502 / 275 |
| `hv_p0_gate_lifecycle` | `a415925` | 4 | 1,088 / 255 |
| `hv_context_quantum` | `68c9f8d` | 17 | 952 / 43 |
| `hv_pte_confinement` | `d696299` | 2 | 9 / 1 |
| `io_dual_check_flush` (flush part) | `b0ef45d` | 1 | 2 / 2 |

These numbers include inline tests and comments, and they don't show that any model is wrong. Some models were edited after the commit they name. The point is that nobody can tell from the repository which changes were compared with the model.[^drift]

**Kani misses important code.** It checks real functions for all inputs within a bound. Its 86 harnesses are distributed like this:

| Crate | Harnesses | Not covered |
| :--- | ---: | :--- |
| `cvm-hv` | 27 | Page tables. All 27 are for confidential-computing code |
| `net-core` | 17 | |
| `ostd-hv` | 16 | The kernel lock and vCPU code |
| `partition0-io` | 15 | Flush group, harvester |
| `virtio-guest` | 10 | |
| `hv-abi` | 1 | It is a placeholder |
| `snapfs-core` | 0 | All on-disk decoders |
| `linux-abi` | 0 | ELF parsing, address arithmetic |

**Some tests can't fail.** [#184](https://github.com/skyuos/skyuos/issues/184) lists durability and isolation tests that pass even if the behaviour they check is broken.

**Races are only sampled.** The agent kernel now runs on up to four vCPUs. The evidence is one Verus model of the TLB protocol, host tests with real threads, and a stress test on KVM. No tool explores the interleavings of the real lock code.

### 2.3 Two experiments for this proposal

**Release mode:** all host tests outside `partition0-io` also pass in release mode today. These are 39 test binaries, plus the doc tests of `linux-abi`. On a 4-core machine, they took 24 seconds to run and 4¼ minutes to build without a cache. So work item 1 finds no new bug now, and is cheap.

**Mutation testing:** `cargo-mutants` changes one expression at a time and checks whether a test fails. A sample of three files, with only the unit tests of each crate:

| File | Viable mutants | Detected | Missed |
| :--- | ---: | ---: | ---: |
| `cvm-hv/src/page_table.rs` | 29 | 26 | 3 |
| `partition0-io/src/flush_group.rs` | 21 | 16 | 5 |
| `snapfs-core/src/blkptr.rs` | 24 | 24 | 0 |

"Detected" includes three timeouts. The misses were not all weaknesses. One changes `|` to `^` between bits that don't overlap, which gives the same result. Most of those in `flush_group.rs` are in accessors and error text. But two are in checks that matter, where an **or** can become an **and** without any unit test failing. In `unmap_4k`, it is the check for a bad root or a bad user address. In `protect_4k`, it is the check that a page-directory-pointer entry is present and a user entry. This doesn't show that an attacker can get there with such input. It shows that the unit tests wouldn't notice if the check broke.

## 3. Goals and non-goals

**Effective coverage** is the share of safety-critical properties with at least one automatic check that:

1. runs the code that ships, with the semantics of the release build,
2. fails if the property is broken, which a seeded bug has shown, and
3. runs on each pull request, or at least each night.

**Goals**

- Each property in the table of [section 5](#5-which-property-gets-which-evidence) has such a check, except the three about concurrency. Section 7 explains why those are reported separately.
- Assumptions of a Verus model that the code must fulfil are tested.
- A pull request that changes mirrored code shows which models it may affect.
- The required checks on a pull request don't take longer than today.

**Non-goals**

- A target for line coverage, or for the number of proofs.
- Replacing the Verus models. They are the only evidence for unbounded, design-level properties such as crash atomicity, and stay.
- Verified compilation, or proofs about the hardware, QEMU or the cryptographic primitives.
- Fixing the tests in #184. That issue tracks them, but its fixes should meet criterion 2.

## 4. Approach

Each tool covers what another leaves open. The labels show what is new or extended.

```mermaid
flowchart TD
    D["Design property"] --> V["Verus model<br/>all states, no bound"]
    V -->|"new: conformance tests"| R["Real Rust code"]
    V -->|"new: drift report"| R
    K["Kani harnesses<br/>all inputs within a bound"] -->|"extended"| R
    L["Interleaving checks"] -->|"new"| R
    R --> B["Release build"]
    T["Host tests"] -->|"extended to all crates"| B
    M["Mutation tests"] -.->|"new: measure"| T
    M -.->|"new: measure"| K
```

Which tool fits depends on the code:

| Tool | Good for | Weak for |
| :--- | :--- | :--- |
| Kani | Decoders, bounds checks, bit and address arithmetic, small state machines | `BTreeMap` and growing `Vec`, long loops, hashing, concurrency |
| Conformance tests | State machines with collections and long histories | They sample, so they prove nothing |
| Verus | Properties over all states and any length of history | The link to the code |
| Loom or Shuttle | Atomics and locks | Large state, code that isn't generic over its atomics |

## 5. Which property gets which evidence

The table lists the properties with the largest gaps, not all that are checked today.

| Property | Today | Added by this proposal |
| :--- | :--- | :--- |
| A user mapping can't reach memory outside the partition | Verus model, unit tests | Kani on `page_table.rs` and `mmu_batch.rs` |
| One MMU call does a bounded amount of work | Verus model, unit tests | Kani on `unmap_range_bounded` |
| No stale TLB entry after a change | Verus model, stress test | Interleaving check of `UserCores` |
| One vCPU at a time is in the kernel | Host tests with threads, stress test | Interleaving check of `KernelMutex` |
| No vCPU that waits for the kernel sleeps forever | Host tests with threads, stress test | Separate wake-up check of `KernelMutex` |
| A flush completes only after the writes before it | Verus model, unit tests in both modes | Conformance tests of the flush group **and** the harvester |
| A corrupt or hostile disk block can't cause a panic | Unit tests, random tests | Kani on the decoders |
| A crash leaves the last committed state | Verus model, crash tests with random operations | Release mode, then conformance tests |
| A hostile ELF file can't cause a panic or bad mapping | Verus model of batch bounds, unit tests | Kani on header parsing and range arithmetic |
| A closed descriptor can't be used | Verus model, unit tests | Conformance tests of `FDTable` |
| A guest program can't stop its kernel by filling the heap | Unit tests. The fix for known cases is open ([#280](https://github.com/skyuos/skyuos/pull/280)) | Random calls with a small heap (6.4) |

The confinement of shared pages to the SWIOTLB is not in the table, because its gap is smaller: it has a Verus model with a check of its constants, and Kani harnesses on the real functions. It gets an entry in the drift report like all models.

## 6. Work items

Sizes are those of the [task plan](skyuos-task-pr-plan.md): S is up to about 300 changed lines, M 300–700, L 700–1,200. They are estimates. Task IDs follow when the proposal is accepted.

### 6.1 Release-mode tests for all crates (S)

- Run `cargo test --workspace --release` in CI, in a job parallel to the debug tests. Keep the debug run, because it checks overflow and the assertions themselves.
- Turn on Clippy's `debug_assert_with_mut_call`. It reports nothing in the workspace today. But it is only a partial guard: it finds `debug_assert!(g.track(x))`, and not `debug_assert!(slot.g.track(x))`, where the receiver is a field. With the bug of section 2.1 put back, it stays silent.
- So also add a rule to the review checklist in `AGENTS.md`: nothing inside a `debug_assert!` may have a side effect. The release tests are what enforces it.

**Done when:** both modes are required for all crates. For `partition0-io`, this already works: with the bug put back at `a9b961d`, four of its 378 unit tests fail in release mode.

### 6.2 Room in the `verify` job (S)

The job has a limit of 45 minutes. Six recent runs on `main` took 27 to 39 minutes from start to end, including the wait for a runner. In the latest, Verus took 6¾ minutes and Kani 19¾. Kani checks one package after another:

| Package | Time |
| :--- | ---: |
| `net-core` | 8 min 20 s |
| `ostd-hv` | 6 min 0 s |
| `partition0-io` | 3 min 16 s |
| `cvm-hv` | 1 min 4 s |
| `virtio-guest` | 1 min 3 s |
| `hv-abi` | 2 s |

- Split the job, and run several proofs at a time. [#281](https://github.com/skyuos/skyuos/pull/281) is open and does this: Verus, `ostd-hv` and the other Kani packages each get a job, and `verify` collects the results. This item builds on it.
- Limit memory as well as time. In #281, two harnesses of `ostd-hv` needed 9.4 and 6.5 GiB, and the runner has 16 GB. So a new harness should need at most 2 GiB, like those of the other packages. Otherwise it can't run beside others.
- Give each harness a budget of 60 seconds on a pull request. Six harnesses are above that today, and the slowest takes 110 seconds. Slower ones get a smaller bound there, and run with the full bound at night.

**Done when:** the slowest job takes at most 15 minutes, and a nightly workflow exists that opens an issue when it fails. This has to come before 6.3.

### 6.3 Kani harnesses for real code (three pull requests, M each)

**Page tables, about 8 harnesses.** The functions are generic over the trait `PageTableMemory`, so a harness can use a small array of tables instead of physical memory.

- Encoding and decoding of entries: flags and address survive, and no address sets a flag bit.
- `map_4k`, `protect_4k`, `unmap_4k`: bad input changes nothing. Success changes only the translation of the given address. The entries above it, and their live counts, may change: mapping the first page of a table links up to three parents, and unmapping the last one can unlink them. User and supervisor bits are as required.
- `unmap_range_bounded`: never more work than the budget. Five cases are checked separately:
  - Nonempty range, budget above 0, success: the cursor moves forward, and not past the end.
  - Budget 0: `Ok`, the cursor stays, and nothing changes.
  - Length 0: `Ok`, and the cursor is at the start, which is also the end.
  - Invalid arguments: `Einval`, the cursor is 0, and nothing changes.
  - A bad entry on the way: `Einval`, and the cursor is where the walk stopped. Pages before it may already be unmapped.
- `PtQuota`: never above the limit.

**SnapFS decoders, about 8 harnesses.** `BlkPtr`, `Dnode`, `ObjSetRoot`, `Uberblock`, snapshot slots, intent-log record headers, stream headers and directory entries. Each one shows that no input causes a panic, and that decoding an encoded value gives the same value. BLAKE3 is replaced by a stub, because a model checker can't handle it. So these harnesses say nothing about checksums.

**Linux ABI, about 5 harnesses.** ELF header and program header parsing, and the range arithmetic of `vm_mappings.rs`.

**Main risk:** a page is 4 KiB, and a table has 512 entries. That may be too much for Kani. Start with a trial of at most two days on `map_4k` and `Uberblock::decode`. If these don't finish in the budget, limit the symbolic bytes to the fields that are read, as some existing harnesses do with their inputs, and record the limit in the harness.

**Done when:** each harness has a `kani::cover!` for its success path, and fails for at least one seeded bug. The two missed mutants in `protect_4k` and `unmap_4k` are among them.

### 6.4 Conformance tests between models and code (M for the pilot)

The header of `io_dual_check_flush.rs` already recommends a differential test for the flush group. The pilot does that, and adds the caller:

1. Write the model's transitions as plain Rust in test code, with the names of the Verus functions.
2. Generate random sequences of operations: writes, flushes, completions in any order, errors, resets.
3. Run them on the model and on the real `DeviceFlushGroup`. Compare the visible state after each step.
4. Do the same through the harvester with the mock device. The check is the property itself: no flush completes before the writes that it covers.

Step 4 is the one that would have found the bug in section 2.1. A test of the flush group alone would have passed, because that code was right and its caller was wrong.

```mermaid
sequenceDiagram
    participant G as Generator
    participant M as Executable model
    participant C as Real code
    G->>M: operation
    G->>C: same operation
    M-->>G: expected state and completions
    C-->>G: actual state and completions
    Note over G: Compare. On a difference,<br/>shrink the sequence and report it
```

Pull requests use fixed seeds, so they give the same result each time. The nightly run uses new seeds and prints the one that failed.

If the pilot works, the next candidates are `FDTable` with epoll and futex, then SnapFS transactions and intent-log replay. These are the models with the most changes under them. The same generator can also send random calls to the agent kernel with a small heap. There is no model to compare with in that case. The check is that each call returns, with an error if need be, and that the kernel doesn't panic.

The executable model is a third copy of the logic, and can itself differ from the Verus one. To limit that, both use the same names and order of cases, and live under one entry of the drift report.

**Done when:** in release mode, the test finds the bug of section 2.1 after it is put back, and reduces it to at most five operations.

### 6.5 Drift report for mirrored code (S)

A file `verify/mirrors.toml` lists, for each model, the files that it depends on and the commit at which someone last compared them. These are not only the mirrored files. The bug of section 2.1 was in `harvester.rs`, a caller that broke an assumption, and its fix didn't touch `flush_group.rs`. So callers that must fulfil an assumption are listed too, and so is the executable model of 6.4:

```toml
[[mirror]]
model = "verify/verus/io_dual_check_flush.rs"
sources = ["crates/partition0-io/src/flush_group.rs"]
executable_model = "crates/partition0-io/tests/flush_model.rs"
reviewed = "<commit of the last comparison>"

[[mirror.assumption]]
text = "each write is registered before submission"
callers = ["crates/partition0-io/src/harvester.rs"]
test = "harvester_flush_conformance"
```

The names of the executable model and the test are examples, as neither exists yet.

A script compares all files of an entry with that commit and lists the affected models in the summary of the pull request. Whoever checks the model updates `reviewed`, in the same pull request or a later one.

It reports, and doesn't block. SnapFS and the Linux ABI change daily, and a required check would be confirmed without reading. An assumption with no test is listed too. The script does fail if a model has no entry, or if a listed file or test doesn't exist.

**Done when:** all 16 models have an entry, and the script has a test in which a change to `harvester.rs` alone flags `io_dual_check_flush`. Setting the first `reviewed` commits needs an actual comparison for the models with many changes. That is the larger part of this item, and can take several pull requests.

### 6.6 Interleavings of the multi-vCPU code (M)

Three small pieces carry the protocol: `SpinLock` and `UserCores` in `cvm-hv`, and `KernelMutex` in `ostd-hv`.

- Put their atomics behind a small module that uses `core` in normal builds. Test builds use an adapter for Loom (`SpinLock`, `UserCores`) or for Shuttle (`KernelMutex`). The release build must not change.
- Check four things: mutual exclusion in `SpinLock`, mutual exclusion in `KernelMutex`, no lost wake-up in `KernelMutex`, and that `stop_others` returns only after each core has left. Exclusion and wake-up are separate tests, because a lock that nobody ever gets is also exclusive.
- Use two or three threads. Loom explores all of their interleavings within its bounds, and includes the effects of weak memory ordering, with some limits.

`KernelMutex` is the most interesting one. A vCPU announces that it will halt, looks at the lock again, and halts. The one that unlocks looks for halted vCPUs. This is correct only with the right ordering on both sides.

Loom has two limits here. Spin loops need a `yield`. And it treats `SeqCst` loads and stores as `AcqRel`, so it would probably report a lost wake-up in `KernelMutex` that can't happen. So use Loom for `SpinLock` and `UserCores`, and Shuttle for `KernelMutex`. Shuttle assumes sequential consistency and samples schedules. It can find a missing step there, but not an ordering that is too weak. Pull requests use fixed seeds, and a failure prints its schedule, so that it can be replayed.

**Done when:** the four checks run on each pull request. Both Loom checks fail if an `Acquire`/`Release` pair is relaxed. The wake-up check fails if the second look at the lock is removed, and the exclusion check of `KernelMutex` fails if `lock` doesn't wait.

### 6.7 Later: Verus on real functions

Verus can also verify the Rust function itself, which removes the gap between model and code. It needs annotations in product code, and the pinned Verus version must accept that code. `flush_group.rs` is a good first candidate, because it is small and has a finished model. Decide this after the pilot of 6.4, and not as part of this proposal.

## 7. Order and measures

```mermaid
flowchart LR
    A["6.1 Release tests"] --> D["6.4 Conformance pilot"]
    B["6.2 Split verify job"] --> C["6.3 Kani harnesses"]
    B --> F["6.6 Interleavings"]
    E["6.5 Drift report"] --> D2["6.4 More models"]
    D --> D2
    D --> G["6.7 Verus on code<br/>separate decision"]
```

6.1, 6.2 and 6.5 are independent and can start at once.

| Measure | Today | Target |
| :--- | :--- | :--- |
| Crates whose host tests also run in release mode in CI | 1 | all |
| Properties in section 5 with an entry in the evidence table | 0 of 11 | 11 |
| Of the 8 sequential properties, those with effective coverage | not assessed | 8 |
| Of the 3 concurrency properties, those with a check that a seeded bug has shown to work, counted separately | not assessed | 3 |
| Kani harnesses for page tables, SnapFS and Linux ABI | 0 | about 20 |
| Models with an entry in `verify/mirrors.toml` | 0 of 16 | 16 |
| Model assumptions with a test, or marked as untestable | not listed | all |
| Missed mutants in the critical files that nobody has explained | 8 in a sample of 74 | 0 |
| Slowest verification job | 27 to 39 min | 15 min |

**How a property counts.** `docs/verification.md` gets an evidence table with one row per property:

| Column | Content |
| :--- | :--- |
| Check | The test or harness, by name |
| Semantics | What it runs: the release build, a debug build, Kani, or a build with replaced atomics |
| Seeded bug | The change that makes this check fail |
| Runs | On each pull request, or each night |
| Remaining gap | What only a model shows, and what is only sampled |

A property has effective coverage only if one check meets all three criteria of section 3. Some tools don't meet the first one alone:

- **Kani** enables debug assertions by default, so it can miss code that release builds leave out. A property that relies on Kani also needs a release-mode test that fails for a seeded bug in the same property. If Kani can run with debug assertions off, a harness in that mode counts by itself. That still has to be tried.
- **Loom and Shuttle** replace the atomics, and Shuttle doesn't model weak ordering. They don't count as release evidence. The stress test does run a real build, but can't be relied on to hit a given race. So the three concurrency properties are listed separately, with this gap named, and not added to the others.
- **Conformance tests** in release mode can count, but they sample. The table says so.

**Mutation tests** run each week, not on pull requests: the 85 mutants of the sample took 3 to 12 minutes per file, and `page_table.rs` alone has 388. The critical files are `page_table.rs`, `mmu_batch.rs`, `shootdown.rs`, `flush_group.rs`, `uberblock.rs`, `alloc_tree.rs` and `fd_table.rs`. Each missed mutant gets a test, or a line that explains why it doesn't matter. The number is for finding gaps. It should not become a gate.

## 8. Alternatives and risks

| Alternative | Why not |
| :--- | :--- |
| More Verus models | They widen the part that is matched by inspection only |
| Only property tests | They sample. For decoders and address arithmetic, Kani covers all inputs within the bound at a similar effort |
| Only Kani | It can't handle the collections and long histories in the harvester, SnapFS and the Linux ABI |
| A higher line-coverage target | The faulty line of section 2.1 was covered |
| A drift check that blocks | See 6.5 |
| Turn on debug assertions in release builds | It would have hidden the bug instead of showing it, and has a cost at run time |

| Risk | Response |
| :--- | :--- |
| Kani doesn't finish on page-sized inputs | Trial first, with a fixed limit (6.3) |
| CI gets slower or costs more | Split first, a budget for each harness, heavy runs at night |
| Random tests make CI flaky | Fixed seeds on pull requests |
| The executable model copies a mistake of the code | Write it from the Verus model, and check the property itself as well |
| The drift report is ignored | Keep it short, and look at the list before each milestone |
| A bounded check is taken for a full proof | Each harness states its bounds, and `docs/verification.md` lists them |

## 9. Questions for reviewers

1. **May tests depend on `proptest`?** It would be used in `[dev-dependencies]` only, never in the product. It brings shrinking and saved failures. The alternative is to extend the existing hand-written generators, which means writing and maintaining the shrinking ourselves. *Recommendation: allow it for the pilot, in `partition0-io` only.*
2. **May `cvm-hv` and `ostd-hv` get a test-only switch for their atomics, to Loom or Shuttle?** It touches the import lines of `unsafe` code. *Recommendation: yes, for the three types in 6.6.*
3. **Which checks block a merge?** *Recommendation: release tests, Verus, Kani within its budget, conformance tests with fixed seeds, and interleaving checks that are exhaustive within their bounds or have fixed seeds. Not blocking: drift report, nightly runs, mutation tests.*
4. **Who compares the models with the changed code for the first entries of 6.5?** *Recommendation: one pull request per subsystem. The owner of the subsystem and a reviewer of the model do it together. Start with `io_dual_check_flush` and `hv_pte_confinement`, which have few changes. `snapfs_crash_atomicity` and `linux_abi_fd_task` need the most work, and get one each.*
5. **Is the list in section 5 right?** A missing property matters more than any detail of the tools.

## References

[^246]: The bug is [#246](https://github.com/skyuos/skyuos/issues/246). The same four tests fail at `a9b961d` when the fix is reverted.

[^248]: [#248](https://github.com/skyuos/skyuos/pull/248).

[^drift]: Measured with `git log --no-merges` and `git diff --shortstat` from the named commit to `a9b961d`. Only the main source files of each model are counted: `snapfs_crash_atomicity`: `uberblock.rs`, `intent_log.rs`, `intent_log_replay.rs`, `txg.rs`, `fs.rs`. `linux_abi_fd_task`: the six `linux-abi` files in its header. `hv_p0_gate_lifecycle`: `p0_gate.rs`, `partition_lifecycle.rs`. `hv_context_quantum`: the eight source files in its header. `hv_pte_confinement`: `page_table.rs`, `mmu_map.rs`, `mmu_batch.rs`. `io_dual_check_flush`: `flush_group.rs`.
