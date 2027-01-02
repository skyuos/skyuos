#!/usr/bin/env python3
"""Formats SkyuOS benchmark logs into GitHub-Flavored Markdown for $GITHUB_STEP_SUMMARY."""

import argparse
import glob
import os
import re
import statistics
import sys
from typing import Dict, List, Optional, Tuple


LIBTEST_PREFIX_RE = re.compile(r"^test \S+ \.\.\. ")
SUITE_KEYS = (
    ("it09a", "IT09a Host Component Microbenchmarks", "it09a.log"),
    ("lx32", "Live QEMU LX32 Build Suite", "qemu-lx32-kvm.log"),
    ("gvisor_systrap", "Native Linux vs gVisor (systrap)", "gvisor-systrap.log"),
    ("gvisor_kvm", "Native Linux vs gVisor (kvm)", "gvisor-kvm.log"),
)
REFERENCE_MARKERS = ("QEMU TCG Plain-VM Reference", "Reference from LX32")


def read_text(path: str) -> Optional[str]:
    if not os.path.isfile(path):
        return None
    with open(path, "r", encoding="utf-8", errors="replace") as f:
        return f.read()


def format_host_info(text: str) -> str:
    lines = ["### Host & Environment", "", "```text", text.strip(), "```"]
    return "\n".join(lines)


def is_reference_section(section: str) -> bool:
    first_line = section.splitlines()[0] if section else ""
    return any(marker in first_line for marker in REFERENCE_MARKERS)


def extract_it09a_sections(text: str) -> List[str]:
    """Extracts every '=== IT09a ... ===' block, stripping libtest 'test <name> ... ' prefixes."""
    lines = text.splitlines()
    sections: List[str] = []
    current: List[str] = []
    stop_prefixes = (
        "test ",
        "running ",
        ">>> ",
        "IT09a benchmark run completed",
        "test result:",
    )

    for raw_line in lines:
        normalized = LIBTEST_PREFIX_RE.sub("", raw_line)
        if normalized.startswith("=== IT09a"):
            if current:
                sections.append("\n".join(current).rstrip())
            current = [normalized]
            continue
        if current:
            stripped = raw_line.strip()
            if not stripped or stripped in ("ok", "FAILED") or raw_line.startswith(stop_prefixes):
                sections.append("\n".join(current).rstrip())
                current = []
            else:
                current.append(raw_line)

    if current:
        sections.append("\n".join(current).rstrip())
    return sections


def it09a_log_passed(text: str) -> bool:
    if "test result: FAILED" in text or "panicked at" in text:
        return False
    return "IT09a benchmark run completed successfully." in text


def format_it09a(text: str, status_override: Optional[str] = None) -> str:
    sections = extract_it09a_sections(text)
    measured = [s for s in sections if not is_reference_section(s)]
    reference = [s for s in sections if is_reference_section(s)]
    passed = it09a_log_passed(text)
    if status_override is not None:
        norm = status_override.strip().lower()
        if norm in ("failure", "failed", "cancelled", "canceled"):
            passed = False

    out = ["### IT09a Host Component Microbenchmarks", ""]
    if not passed:
        out.append("**Status: FAIL**")
        out.append("")

    if measured:
        out.append("```text")
        out.append("\n\n".join(measured))
        out.append("```")
        if not passed:
            tail = "\n".join(text.strip().splitlines()[-25:])
            out.extend(["", "#### Failure Tail", "", "```text", tail, "```"])
    else:
        tail = "\n".join(text.strip().splitlines()[-30:])
        out.extend(["```text", tail, "```"])

    if reference:
        out.extend(
            [
                "",
                "#### Static Historical QEMU TCG Reference (Not Measured in This Run)",
                "",
                "```text",
                "\n\n".join(reference),
                "```",
            ]
        )
    return "\n".join(out)


def _evaluate_lx32_case(
    label: str, exit_code: str, case_lines: List[str], truncated: bool = False
) -> Tuple[str, str]:
    summary_re = re.compile(
        r"(LX32_C_APP_RESULT=\S+|Successfully installed \S+|added \d+ packages? in \S+|Finished .+target\(s\).*|LX32_SUITE_OK)"
    )
    failure_lines: List[str] = []
    highlights: List[str] = []
    has_suite_ok = False
    has_suite_fail = False
    has_panic = False
    expected_pass_marker = f"LX32_{label.upper()}_PASS" if label in ("gcc", "pip", "npm", "cargo") else None
    has_case_pass = expected_pass_marker is None

    for cl in case_lines:
        if "LX32_SUITE_OK" in cl:
            has_suite_ok = True
        if expected_pass_marker and expected_pass_marker in cl:
            has_case_pass = True
        if "LX32_SUITE_FAIL" in cl:
            has_suite_fail = True
            failure_lines.append(cl)
        if "agent-kernel: panic" in cl:
            has_panic = True
            failure_lines.append(cl)
        m_sum = summary_re.search(cl)
        if m_sum:
            val = m_sum.group(1).strip()
            if val not in highlights:
                highlights.append(val)

    reasons: List[str] = []
    if truncated:
        reasons.append("truncated / no end marker")
    if exit_code == "124":
        reasons.append("TIMEOUT (exit=124)")
    elif not truncated and exit_code != "33":
        reasons.append(f"exit={exit_code}")
    if has_panic:
        reasons.append("agent-kernel panic")
    if has_suite_fail:
        reasons.append("LX32_SUITE_FAIL")
    if not has_suite_ok:
        reasons.append("missing LX32_SUITE_OK")
    if expected_pass_marker and not has_case_pass:
        reasons.append(f"missing {expected_pass_marker}")

    status = "PASS" if (not truncated and exit_code == "33" and has_suite_ok and has_case_pass and not has_suite_fail and not has_panic) else "FAIL"
    details: List[str] = []
    if status == "FAIL":
        details.extend(reasons)
        for fl in failure_lines:
            if fl not in details:
                details.append(fl)
    details.extend(highlights)
    result = "; ".join(details) if details else f"exit={exit_code}"
    result = result.replace("|", "\\|")
    return status, result


CASE_START_RE = re.compile(r"^--- QEMU COM1 output \(([^)]+)\) ---$")
CASE_END_RE = re.compile(
    r"^--- end QEMU COM1 output \(([^,]+),\s*exit=([0-9-]+)(?:,\s*elapsed=([^)]+))?\) ---$"
)
CASE_PASSED_RE = re.compile(
    r"^==> LX32 case passed \(([^,]+),\s*exit=([0-9-]+),\s*elapsed=([^,]+),\s*marker=([^)]+)\)$"
)


def parse_lx32_cases(text: str) -> Tuple[str, List[Tuple[str, str, str, str, str]]]:
    """Parses acceleration mode and per-case (label, status, elapsed, exit, result)."""
    if "Running QEMU with KVM acceleration" in text:
        accel = "KVM"
    elif "/dev/kvm unavailable; falling back to TCG" in text:
        accel = "TCG"
    else:
        accel = "unknown"

    rows: List[Tuple[str, str, str, str, str]] = []
    in_case = False
    case_label = ""
    case_lines: List[str] = []

    for raw_line in text.splitlines():
        line = raw_line.replace("\r", "").strip()
        m_auth = CASE_PASSED_RE.match(line)
        if m_auth:
            auth_label, auth_exit, auth_elapsed, auth_marker = m_auth.groups()
            if auth_exit == "33" and rows and rows[-1][0] == auth_label and rows[-1][1] == "FAIL":
                prev_exit = rows[-1][3]
                prev_result = rows[-1][4]
                if prev_exit == "33" and "agent-kernel panic" not in prev_result and "LX32_SUITE_FAIL" not in prev_result:
                    rows[-1] = (auth_label, "PASS", auth_elapsed, auth_exit, f"{auth_marker}; LX32_SUITE_OK")
            continue
        m_start = CASE_START_RE.match(line)
        if m_start:
            if in_case:
                status, result = _evaluate_lx32_case(case_label, "n/a", case_lines, truncated=True)
                rows.append((case_label, status, "n/a", "n/a", result))
            in_case = True
            case_label = m_start.group(1)
            case_lines = []
            continue
        m_end = CASE_END_RE.match(line)
        if m_end and in_case:
            label = m_end.group(1) or case_label
            exit_code = m_end.group(2)
            elapsed = m_end.group(3) or "n/a"
            status, result = _evaluate_lx32_case(label, exit_code, case_lines, truncated=False)
            rows.append((label, status, elapsed, exit_code, result))
            in_case = False
            case_label = ""
            case_lines = []
            continue
        if in_case:
            case_lines.append(line)

    if in_case:
        status, result = _evaluate_lx32_case(case_label, "n/a", case_lines, truncated=True)
        rows.append((case_label, status, "n/a", "n/a", result))

    return accel, rows


def lx32_log_passed(text: str) -> bool:
    _, rows = parse_lx32_cases(text)
    if not rows:
        return False
    if any(status != "PASS" for _, status, _, _, _ in rows):
        return False
    return "LX32-runtime-builds QEMU checks passed" in text


TIME_SPLIT_RE = re.compile(
    r"TIME_SPLIT (\S+) user=(\d+) run_user=(\d+) kernel=(\d+) mmu=(\d+) waiting=(\d+)"
    r" p0=(\d+) us exits=(\d+) serial=(\S+)%"
)


def format_time_split(text: str) -> List[str]:
    """Formats the TIME_SPLIT lines of cvm-hv: one row per command of a build."""
    # Older versions print no `p0`, or not how long the kernel waited either. Then `us` is both.
    cause_re = re.compile(
        r"TIME_SPLIT (\S+) (\S+) us=(\d+)(?: waiting=(\d+)(?: p0=(\d+))?)? count=(\d+)"
    )
    out: List[str] = []
    causes: List[str] = []
    work_is_total = False
    for line in text.splitlines():
        m = TIME_SPLIT_RE.search(line)
        if m:
            label, *times, exits, serial = m.groups()
            cells = [f"{int(t) / 1000:.1f}" for t in times]
            out.append(f"| `{label}` | {' | '.join(cells)} | {exits} | {serial}% |")
            continue
        m = cause_re.search(line)
        if m:
            label, cause, *times, count = m.groups()
            cells = [f"{int(t) / 1000:.1f} ms" if t else "?" for t in times]
            if times[1] is None:
                cells[0] += "*"
                work_is_total = True
            causes.append(f"{label:<12} {cause:<12} {''.join(f'{c:>13}' for c in cells)} {count:>8}")
    if not out:
        return []
    header = [
        "",
        "#### Where the time goes (ms)",
        "",
        "`kernel` and `mmu` need the kernel lock, less the part that is `waiting`."
        " `serial` is that share of the agent's busy time.",
        "",
        "| Command | user | run_user | kernel | mmu | waiting | p0 | exits | serial |",
        "| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |",
    ]
    names = "".join(f"{name:>13}" for name in ("Work", "Waiting", "P0"))
    title = f"{'Command':<12} {'Cause':<12} {names} {'Count':>8}"
    if work_is_total:
        causes.append("* includes the time in which the kernel waited")
    return header + out + ["", "```text", title, *causes, "```"]


def times_of_passed_cases(text: str) -> Dict[str, int]:
    """Returns the time in us of each command in a log of `run-qemu-lx32.sh`.

    Only the live output of cases that the script reports as passed counts. After a failure, the
    script prints the whole output again.
    """
    times: Dict[str, int] = {}
    case: Dict[str, int] = {}
    in_case = False
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if CASE_START_RE.match(line):
            case = {}
            in_case = True
        elif CASE_END_RE.match(line):
            in_case = False
        elif CASE_PASSED_RE.match(line):
            times.update(case)
            case = {}
        elif in_case:
            m = TIME_SPLIT_RE.search(line)
            if m and m.group(1) != "boot":
                user, run_user, kernel, mmu, _waiting, p0 = (int(t) for t in m.groups()[1:7])
                case[m.group(1)] = user + run_user + kernel + mmu + p0
    return times


def command_times(logs: List[str]) -> Dict[str, Tuple[float, int]]:
    """Returns the median time in ms of each command in `logs`, and its number of runs."""
    times: Dict[str, List[int]] = {}
    for text in logs:
        for label, us in times_of_passed_cases(text).items():
            times.setdefault(label, []).append(us)
    return {label: (statistics.median(t) / 1000, len(t)) for label, t in times.items()}


def format_comparison(compare_dir: str) -> Optional[str]:
    """Compares the commands of the LX32 builds in two versions that ran on the same machine."""
    base = read_text(os.path.join(compare_dir, "base.txt"))
    if base is None:
        return None
    logs = {
        version: [
            read_text(path) or ""
            for path in sorted(glob.glob(os.path.join(compare_dir, f"{version}-*.log")))
        ]
        for version in ("base", "head")
    }
    before, after = command_times(logs["base"]), command_times(logs["head"])
    out = [
        f"### Comparison of the LX32 builds with {base.strip()}",
        "",
    ]
    for version, name, times in (
        ("base", base.strip(), before),
        ("head", "this version", after),
    ):
        if not times:
            out += [
                f"**No times for {name}**, runs: {len(logs[version])}. Either no build passed,"
                " or this version prints no `TIME_SPLIT` lines.",
                "",
            ]
    if not before and not after:
        return "\n".join(out)
    out += [
        "Medians on the same machine, of the builds that passed. `–` means that none did.",
        "",
        "| Command | Before (ms) | After (ms) | Change | Runs |",
        "| :--- | ---: | ---: | ---: | ---: |",
    ]
    for label in [*before, *(label for label in after if label not in before)]:
        old, old_runs = before.get(label, (None, 0))
        new, new_runs = after.get(label, (None, 0))
        change = f"{(new / old - 1) * 100:+.1f}%" if old and new is not None else "–"
        cells = ["–" if t is None else f"{t:.0f}" for t in (old, new)]
        out.append(f"| `{label}` | {' | '.join(cells)} | {change} | {old_runs} + {new_runs} |")
    return "\n".join(out)


def format_parallel_build(logs_dir: str) -> Optional[str]:
    """Shows how long the parallel `cargo` build takes with 1 to 4 vCPUs on one machine."""
    # The first build of each boot, and the second one.
    times: List[Dict[int, List[float]]] = [{}, {}]
    runs: Dict[int, int] = {}
    for path in sorted(glob.glob(os.path.join(logs_dir, "vcpus-*.log"))):
        vcpus = int(os.path.basename(path).split("-")[1])
        text = read_text(path) or ""
        runs[vcpus] = runs.get(vcpus, 0) + 1
        if "==> LX32 case passed (parallel," not in text:
            continue
        # How long `cargo` says that the builds took.
        finished = re.finditer(r"Finished `dev` profile .* in (?:(\d+)m )?([\d.]+)s", text)
        for build, m in zip(times, finished):
            build.setdefault(vcpus, []).append(60 * int(m.group(1) or 0) + float(m.group(2)))
    if not runs:
        return None
    out = [
        "### Parallel `cargo` build with several vCPUs",
        "",
        "Medians on the same machine, of the builds that passed. The first build of each boot reads"
        " the compiler from storage, and the second one has it in memory.",
        "",
        "| vCPUs | First build (s) | Speed | Second build (s) | Speed | Passed |",
        "| ---: | ---: | ---: | ---: | ---: | ---: |",
    ]
    medians = [{vcpus: statistics.median(t) for vcpus, t in build.items()} for build in times]
    for vcpus, count in sorted(runs.items()):
        cells = [str(vcpus)]
        for build in medians:
            time, one = build.get(vcpus), build.get(1)
            cells.append("–" if time is None else f"{time:.1f}")
            cells.append(f"{one / time:.2f}x" if time and one else "–")
        out.append(f"| {' | '.join(cells)} | {len(times[0].get(vcpus, []))} of {count} |")
    return "\n".join(out)


def format_lx32(text: str, status_override: Optional[str] = None) -> str:
    accel, rows = parse_lx32_cases(text)
    passed = lx32_log_passed(text)
    if status_override is not None:
        norm = status_override.strip().lower()
        if norm in ("failure", "failed", "cancelled", "canceled"):
            passed = False

    out = [f"### Live QEMU LX32 Build Suite ({accel})", ""]
    if not passed:
        out.append("**Status: FAIL**")
        out.append("")
    if not rows:
        tail = "\n".join(text.strip().splitlines()[-30:])
        out.extend(["```text", tail, "```"])
        return "\n".join(out)
    out.append("| Workload | Acceleration | Status | Elapsed | Exit | Result |")
    out.append("| :--- | :--- | :--- | :--- | :--- | :--- |")
    seen = set()
    for label, status, elapsed, exit_code, result in rows:
        seen.add(label)
        out.append(
            f"| `{label}` | `{accel}` | **`{status}`** | `{elapsed}` | `{exit_code}` | `{result}` |"
        )
    if not passed:
        for workload in ("gcc", "pip", "npm", "cargo"):
            if workload not in seen:
                out.append(
                    f"| `{workload}` | `{accel}` | **`NOT RUN`** | `n/a` | `n/a` | `skipped after earlier failure` |"
                )
    out.extend(format_time_split(text))
    return "\n".join(out)


def gvisor_log_passed(text: str) -> bool:
    has_summary = "### Measured Summary" in text
    has_mem = "Idle per-sandbox" in text
    return has_summary and has_mem


def format_gvisor_log(label: str, text: str, status_override: Optional[str] = None) -> str:
    passed = gvisor_log_passed(text)
    if status_override is not None:
        norm = status_override.strip().lower()
        if norm in ("failure", "failed", "cancelled", "canceled"):
            passed = False

    meta_lines = [
        line.strip()
        for line in text.splitlines()
        if line.startswith("runsc:") or line.startswith("Flags:") or line.startswith("Samples:")
    ]
    out = [f"### Native Linux vs gVisor (`{label}`)", ""]
    if not passed:
        out.append("**Status: FAIL**")
        out.append("")
    if meta_lines:
        for ml in meta_lines:
            key, _, val = ml.partition(":")
            out.append(f"- **{key}:** `{val.strip()}`")
        out.append("")

    idx = text.find("### Measured Summary")
    if idx != -1:
        summary_body = text[idx:].strip()
        summary_lines = summary_body.splitlines()
        if summary_lines and summary_lines[0].startswith("### "):
            summary_lines[0] = "#### " + summary_lines[0][4:]
        out.append("\n".join(summary_lines))
    else:
        tail = "\n".join(text.strip().splitlines()[-25:])
        out.extend(["```text", tail, "```"])
    return "\n".join(out)


def resolve_suite_status(
    key: str,
    text: Optional[str],
    status_override: Optional[str],
) -> Tuple[str, str]:
    override = status_override.strip().lower() if status_override else None
    if override == "skipped":
        return "SKIPPED", "skipped by workflow input"
    if override in ("cancelled", "canceled"):
        return "FAIL", "step cancelled"
    if text is None:
        if override in ("failure", "failed"):
            return "FAIL", "step failed before writing log"
        return "NOT RUN", "log not present"

    if key == "it09a":
        log_ok = it09a_log_passed(text)
    elif key == "lx32":
        log_ok = lx32_log_passed(text)
    else:
        log_ok = gvisor_log_passed(text)

    if override in ("failure", "failed"):
        return "FAIL", "step reported failure"
    if not log_ok:
        return "FAIL", "log missing completion marker or reported error"
    return "PASS", "completed"


def format_suite_status_table(
    texts: Dict[str, Optional[str]],
    suite_statuses: Dict[str, str],
) -> str:
    out = [
        "### Suite Status",
        "",
        "| Suite | Status | Detail |",
        "| :--- | :--- | :--- |",
    ]
    for key, title, _fname in SUITE_KEYS:
        status, detail = resolve_suite_status(key, texts.get(key), suite_statuses.get(key))
        out.append(f"| {title} | **`{status}`** | {detail} |")
    return "\n".join(out)


def build_summary(
    bench_dir: str,
    suite_statuses: Optional[Dict[str, str]] = None,
) -> str:
    statuses = suite_statuses or {}
    parts = ["## SkyuOS Benchmark Results"]

    host = read_text(os.path.join(bench_dir, "host-info.txt"))
    if host is not None:
        parts.append(format_host_info(host))

    texts: Dict[str, Optional[str]] = {
        key: read_text(os.path.join(bench_dir, fname))
        for key, _title, fname in SUITE_KEYS
    }
    parts.append(format_suite_status_table(texts, statuses))

    if texts["it09a"] is not None:
        parts.append(format_it09a(texts["it09a"], statuses.get("it09a")))

    if texts["lx32"] is not None:
        parts.append(format_lx32(texts["lx32"], statuses.get("lx32")))

    comparison = format_comparison(os.path.join(bench_dir, "compare"))
    if comparison is not None:
        parts.append(comparison)

    parallel_build = format_parallel_build(os.path.join(bench_dir, "parallel"))
    if parallel_build is not None:
        parts.append(parallel_build)

    for key, platform in (("gvisor_systrap", "systrap"), ("gvisor_kvm", "kvm")):
        if texts[key] is not None:
            parts.append(format_gvisor_log(platform, texts[key], statuses.get(key)))

    return "\n\n".join(parts) + "\n"


def parse_suite_status_args(entries: List[str]) -> Dict[str, str]:
    valid_keys = {key for key, _title, _fname in SUITE_KEYS}
    out: Dict[str, str] = {}
    for entry in entries:
        key, sep, val = entry.partition("=")
        key = key.strip()
        val = val.strip()
        if not sep or key not in valid_keys:
            raise ValueError(
                f"invalid --suite-status {entry!r}; expected NAME=STATUS with NAME in {sorted(valid_keys)}"
            )
        if val:
            out[key] = val
    return out


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--bench-dir",
        required=True,
        help="Directory containing benchmark log files (host-info.txt, it09a.log, etc.)",
    )
    parser.add_argument(
        "--suite-status",
        action="append",
        default=[],
        help="Optional NAME=STATUS override (repeatable; NAME in it09a, lx32, gvisor_systrap, gvisor_kvm)",
    )
    args = parser.parse_args(argv)
    if not os.path.isdir(args.bench_dir):
        print(f"error: benchmark directory does not exist: {args.bench_dir}", file=sys.stderr)
        return 2
    try:
        suite_statuses = parse_suite_status_args(args.suite_status)
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    sys.stdout.write(build_summary(args.bench_dir, suite_statuses))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
