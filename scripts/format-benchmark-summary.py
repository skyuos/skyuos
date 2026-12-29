#!/usr/bin/env python3
"""Formats SkyuOS benchmark logs into GitHub-Flavored Markdown for $GITHUB_STEP_SUMMARY."""

import argparse
import os
import re
import sys
from typing import List, Optional, Tuple


def read_text(path: str) -> Optional[str]:
    if not os.path.isfile(path):
        return None
    with open(path, "r", encoding="utf-8", errors="replace") as f:
        return f.read()


def format_host_info(text: str) -> str:
    lines = ["### Host & Environment", "", "```text", text.strip(), "```"]
    return "\n".join(lines)


def extract_it09a_sections(text: str) -> List[str]:
    """Extracts every '=== IT09a ... ===' block verbatim."""
    lines = text.splitlines()
    sections: List[str] = []
    current: List[str] = []
    stop_prefixes = ("test ", "running ", ">>> ", "IT09a benchmark run completed")

    for line in lines:
        if line.startswith("=== IT09a"):
            if current:
                sections.append("\n".join(current).rstrip())
            current = [line]
            continue
        if current:
            stripped = line.strip()
            if not stripped or line.startswith(stop_prefixes):
                sections.append("\n".join(current).rstrip())
                current = []
            else:
                current.append(line)

    if current:
        sections.append("\n".join(current).rstrip())
    return sections


def format_it09a(text: str) -> str:
    sections = extract_it09a_sections(text)
    out = ["### IT09a Host Component Microbenchmarks", ""]
    if not sections:
        tail = "\n".join(text.strip().splitlines()[-30:])
        out.extend(["```text", tail, "```"])
        return "\n".join(out)
    out.append("```text")
    out.append("\n\n".join(sections))
    out.append("```")
    return "\n".join(out)


def parse_lx32_cases(text: str) -> Tuple[str, List[Tuple[str, str, str, str]]]:
    """Parses acceleration mode and per-case (label, elapsed, exit, result) from run-qemu-lx32.sh output."""
    if "Running QEMU with KVM acceleration" in text:
        accel = "KVM"
    elif "/dev/kvm unavailable; falling back to TCG" in text:
        accel = "TCG"
    else:
        accel = "unknown"

    rows: List[Tuple[str, str, str, str]] = []
    in_case = False
    case_label = ""
    case_lines: List[str] = []

    start_re = re.compile(r"^--- QEMU COM1 output \(([^)]+)\) ---$")
    end_re = re.compile(
        r"^--- end QEMU COM1 output \(([^,]+),\s*exit=([0-9-]+)(?:,\s*elapsed=([^)]+))?\) ---$"
    )
    summary_re = re.compile(
        r"(LX32_C_APP_RESULT=\S+|Successfully installed \S+|added \d+ packages? in \S+|Finished .+target\(s\).*|LX32_SUITE_OK)"
    )

    for raw_line in text.splitlines():
        line = raw_line.replace("\r", "").strip()
        m_start = start_re.match(line)
        if m_start:
            in_case = True
            case_label = m_start.group(1)
            case_lines = []
            continue
        m_end = end_re.match(line)
        if m_end and in_case:
            label = m_end.group(1)
            exit_code = m_end.group(2)
            elapsed = m_end.group(3) or "n/a"
            highlights: List[str] = []
            for cl in case_lines:
                m_sum = summary_re.search(cl)
                if m_sum:
                    val = m_sum.group(1).strip()
                    if val not in highlights:
                        highlights.append(val)
            result = "; ".join(highlights) if highlights else (f"exit={exit_code}")
            result = result.replace("|", "\\|")
            rows.append((label or case_label, elapsed, exit_code, result))
            in_case = False
            case_label = ""
            case_lines = []
            continue
        if in_case:
            case_lines.append(line)

    return accel, rows


def format_lx32(text: str) -> str:
    accel, rows = parse_lx32_cases(text)
    out = [f"### Live QEMU LX32 Build Suite ({accel})", ""]
    if not rows:
        tail = "\n".join(text.strip().splitlines()[-30:])
        out.extend(["```text", tail, "```"])
        return "\n".join(out)
    out.append("| Workload | Acceleration | Elapsed | Exit | Result |")
    out.append("| :--- | :--- | :--- | :--- | :--- |")
    for label, elapsed, exit_code, result in rows:
        out.append(f"| `{label}` | `{accel}` | `{elapsed}` | `{exit_code}` | `{result}` |")
    return "\n".join(out)


def format_gvisor_log(label: str, text: str) -> str:
    meta_lines = [
        line.strip()
        for line in text.splitlines()
        if line.startswith("runsc:") or line.startswith("Flags:") or line.startswith("Samples:")
    ]
    out = [f"### Native Linux vs gVisor (`{label}`)", ""]
    if meta_lines:
        for ml in meta_lines:
            key, _, val = ml.partition(":")
            out.append(f"- **{key}:** `{val.strip()}`")
        out.append("")

    idx = text.find("### Measured Summary")
    if idx != -1:
        summary_body = text[idx:].strip()
        # Demote heading level so it nests cleanly under this section.
        summary_lines = summary_body.splitlines()
        if summary_lines and summary_lines[0].startswith("### "):
            summary_lines[0] = "#### " + summary_lines[0][4:]
        out.append("\n".join(summary_lines))
    else:
        tail = "\n".join(text.strip().splitlines()[-25:])
        out.extend(["```text", tail, "```"])
    return "\n".join(out)


def build_summary(bench_dir: str) -> str:
    parts = ["## SkyuOS Benchmark Results (GitHub Actions KVM)"]

    host = read_text(os.path.join(bench_dir, "host-info.txt"))
    if host is not None:
        parts.append(format_host_info(host))

    it09a = read_text(os.path.join(bench_dir, "it09a.log"))
    if it09a is not None:
        parts.append(format_it09a(it09a))

    lx32 = read_text(os.path.join(bench_dir, "qemu-lx32-kvm.log"))
    if lx32 is not None:
        parts.append(format_lx32(lx32))

    for platform, fname in (("systrap", "gvisor-systrap.log"), ("kvm", "gvisor-kvm.log")):
        gv = read_text(os.path.join(bench_dir, fname))
        if gv is not None:
            parts.append(format_gvisor_log(platform, gv))

    return "\n\n".join(parts) + "\n"


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--bench-dir",
        required=True,
        help="Directory containing benchmark log files (host-info.txt, it09a.log, etc.)",
    )
    args = parser.parse_args(argv)
    if not os.path.isdir(args.bench_dir):
        print(f"error: benchmark directory does not exist: {args.bench_dir}", file=sys.stderr)
        return 2
    sys.stdout.write(build_summary(args.bench_dir))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
