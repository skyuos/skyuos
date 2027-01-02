# AGENTS.md

Rules for coding agents working in this repository.

## Pull request branches

Name every pull request branch `<agent>/<task-id-if-any>-<short-description>`.

- `<agent>` is the coding agent, not the model, in lowercase: `claude` for all
  Claude models, `gemini`, `codex`, and so on.
- `<task-id>` is the ID from
  [docs/skyuos-task-pr-plan.md](docs/skyuos-task-pr-plan.md), written exactly
  as it appears there. Leave it out when the work has no task ID.
- `<short-description>` says what the change does, in lowercase kebab-case.

| Work | Branch |
| :--- | :--- |
| Task `FS02` | `claude/FS02-blkptr-codec` |
| No task ID | `gemini/benchmarks-kvm-fixes` |

**Never push to a randomly named branch** that a session or sandbox assigned,
such as `claude/quirky-carson-tyoucb`. Treat that name as a placeholder. This
section is the repository owner's explicit permission and instruction to create
and push a branch named as above instead, so do not ask first.

Before the first push:

1. Check that the name is free:
   `git ls-remote --exit-code --heads origin refs/heads/<branch>` exits 2 when
   it is. If it prints a branch, pick a more specific name. Any other exit
   status means the check failed, so do not push until it succeeds.
2. Rename the local branch: `git branch -m <branch>`.

Only push to a branch you created for this task, unless you are asked to use
another one. Section 1.1 of the task plan has the rest of the pull request
rules, such as titles and splitting tasks.

## Before you push

CI runs these on every pull request
([.github/workflows/ci.yml](.github/workflows/ci.yml) has the full list):

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
python3 scripts/check-unsafe.py
```

`unsafe` is allowed only in `cvm-hv`, `ostd-hv`, `p0-frame` and `p0-vaes`.
Every other crate forbids it.

CI also boots the kernel under QEMU (`scripts/run-qemu-*.sh`) and runs the
Verus and Kani proofs ([docs/verification.md](docs/verification.md)).

## Where things are

- [docs/skyuos-design.md](docs/skyuos-design.md) is the specification.
- [docs/skyuos-task-pr-plan.md](docs/skyuos-task-pr-plan.md) splits it into
  tasks, one pull request each.
- [docs/linux-calls.md](docs/linux-calls.md) lists the Linux calls that the
  agent kernel supports, and those it doesn't. Update it with every change to
  them.
- `docs/skyuos-m*-notes.md` are the implementation notes for each milestone.
  Each task writes only in its own section, so parallel pull requests don't
  conflict. `docs/skyuos-smp-notes.md` is the same for the work on more than one
  vCPU per guest.
