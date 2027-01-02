#!/usr/bin/env python3
"""Shows where a guest in QEMU spends its time, by sampling its instruction pointer.

Start QEMU with `-qmp unix:<socket>,server=on,wait=off`, then run this script until
QEMU exits. It asks QEMU for the registers of each CPU about `--hz` times a second, finds
the function that ran, and prints the functions and the instructions with the most samples. With
two CPUs, the first one runs Partition 0 and the second one runs the agent.
Works with KVM and TCG. TCG shows how many instructions a function takes rather
than how long it runs.
"""

from __future__ import annotations

import argparse
import bisect
import collections
import json
import re
import socket
import subprocess
import sys
import time
from pathlib import Path


class Image:
    """An ELF file with its function symbols."""

    def __init__(self, label: str, path: str) -> None:
        self.label = label
        out = subprocess.run(
            ["nm", "--defined-only", "-C", path], check=True, capture_output=True, text=True
        ).stdout
        symbols = {}
        for line in out.splitlines():
            addr, kind, name = line.split(" ", 2)
            if kind in "tTwW":
                symbols[int(addr, 16)] = re.sub(r"::h[0-9a-f]{16}$", "", name)
        self.addrs = sorted(symbols)
        self.names = [symbols[a] for a in self.addrs]
        data = Path(path).read_bytes()
        # The first loaded segment of all images starts at the entry point.
        phoff = int.from_bytes(data[32:40], "little")
        phentsize = int.from_bytes(data[54:56], "little")
        phnum = int.from_bytes(data[56:58], "little")
        for i in range(phnum):
            ph = data[phoff + i * phentsize :][:phentsize]
            kind, flags = (int.from_bytes(ph[o : o + 4], "little") for o in (0, 4))
            offset, vaddr = (int.from_bytes(ph[o : o + 8], "little") for o in (8, 16))
            if kind == 1 and flags & 1:
                self.start = vaddr
                self.end = vaddr + int.from_bytes(ph[32:40], "little")
                self.head = data[offset : offset + 64]
                break
        else:
            raise ValueError(f"{path} has no code")

    def function(self, rip: int) -> tuple[str, int]:
        """Returns the name of the function at `rip`, and how far into it `rip` is."""
        i = bisect.bisect_right(self.addrs, rip) - 1
        if i < 0 or not self.start <= rip < self.end:
            return "?", rip
        return self.names[i], rip - self.addrs[i]


class Qmp:
    """A connection to QEMU's monitor."""

    def __init__(self, path: str, patience: float) -> None:
        deadline = time.monotonic() + patience
        while True:
            self.sock = socket.socket(socket.AF_UNIX)
            try:
                self.sock.connect(path)
                break
            except OSError:  # QEMU does not listen yet.
                self.sock.close()
                if time.monotonic() > deadline:
                    raise
                time.sleep(0.05)
        self.file = self.sock.makefile("rw")
        self.file.readline()
        self.run("qmp_capabilities")

    def run(self, command: str, **arguments: object) -> object:
        self.file.write(json.dumps({"execute": command, "arguments": arguments}) + "\n")
        self.file.flush()
        while True:
            line = self.file.readline()
            if not line:
                raise EOFError
            reply = json.loads(line)
            if "return" in reply:
                return reply["return"]
            if "error" in reply:
                raise RuntimeError(reply["error"])

    def monitor(self, cpu: int, line: str) -> str:
        return str(
            self.run("human-monitor-command", **{"command-line": line, "cpu-index": cpu})
        )


def parse_registers(text: str) -> tuple[int, int, int]:
    """Returns the instruction pointer, the privilege level and `CR3`."""
    rip = re.search(r"\b[RE]IP=([0-9a-f]+)", text)
    cpl = re.search(r"\bCPL=(\d)", text)
    cr3 = re.search(r"\bCR3=([0-9a-f]+)", text)
    if not (rip and cpl and cr3):
        raise ValueError(f"no registers in {text!r}")
    return int(rip[1], 16), int(cpl[1]), int(cr3[1], 16)


def parse_memory(text: str) -> bytes:
    """Returns the bytes that the monitor's `x /<n>gx` printed."""
    words = re.findall(r"0x([0-9a-f]{16})\b", text)
    return b"".join(int(w, 16).to_bytes(8, "little") for w in words)


def sample(
    qmp: Qmp, hv: Image, guests: list[Image], hz: float
) -> dict[int, collections.Counter]:
    """Returns the samples of each CPU."""
    cpus = [int(cpu["cpu-index"]) for cpu in qmp.run("query-cpus-fast")]
    counts: dict[int, collections.Counter] = {cpu: collections.Counter() for cpu in cpus}
    spaces: dict[int, Image | None] = {}
    interval = 1 / hz
    try:
        while True:
            started = time.monotonic()
            for cpu in cpus:
                counts[cpu][sample_cpu(qmp, cpu, hv, guests, spaces)] += 1
            time.sleep(max(0.0, interval - (time.monotonic() - started)))
    except (EOFError, OSError):
        return counts


def sample_cpu(
    qmp: Qmp, cpu: int, hv: Image, guests: list[Image], spaces: dict[int, Image | None]
) -> tuple[str, str, int]:
    """Returns the image and the function that the CPU runs, and where in it."""
    rip, cpl, cr3 = parse_registers(qmp.monitor(cpu, "info registers"))
    if cpl != 0 and cr3 not in spaces:
        # See which program this address space has, with the guest stopped.
        qmp.run("stop")
        rip, cpl, cr3 = parse_registers(qmp.monitor(cpu, "info registers"))
        if cpl != 0:
            spaces[cr3] = None
            for guest in guests:
                words = len(guest.head) // 8
                found = parse_memory(qmp.monitor(cpu, f"x /{words}gx {guest.start:#x}"))
                if found == guest.head:
                    spaces[cr3] = guest
        qmp.run("cont")
    image = hv if cpl == 0 else spaces[cr3]
    if image is None:
        return "user", "(user code)", 0
    return image.label, *image.function(rip)


def report(counts: collections.Counter, top: int) -> str:
    total = sum(counts.values())
    if total == 0:
        return "no samples"
    images: collections.Counter = collections.Counter()
    functions: collections.Counter = collections.Counter()
    for (image, function, _), n in counts.items():
        images[image] += n
        functions[image, function] += n
    lines = [f"{total} samples", ""]
    for image, n in images.most_common():
        lines.append(f"{100 * n / total:6.1f}%  {image}")
    lines.append("")
    for (image, function), n in functions.most_common(top):
        lines.append(f"{100 * n / total:6.1f}%  {image:6} {function}")
    lines.append("")
    for (image, function, offset), n in counts.most_common(top // 2):
        lines.append(f"{100 * n / total:6.1f}%  {image:6} {function}+{offset:#x}")
    return "\n".join(lines)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--qmp", required=True, help="path of QEMU's QMP socket")
    parser.add_argument("--hv", required=True, help="ELF file of cvm-hv")
    parser.add_argument("--p0", required=True, help="ELF file of p0-kernel")
    parser.add_argument("--agent", required=True, help="ELF file of agent-kernel")
    parser.add_argument("--hz", type=float, default=500)
    parser.add_argument("--top", type=int, default=40)
    args = parser.parse_args()
    # Connect first, because loading the symbols can take longer than a short run.
    qmp = Qmp(args.qmp, 30)
    hv = Image("hv", args.hv)
    guests = [Image("p0", args.p0), Image("kernel", args.agent)]
    for cpu, counts in sample(qmp, hv, guests, args.hz).items():
        print(f"CPU {cpu}: {report(counts, args.top)}\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
