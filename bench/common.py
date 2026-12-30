"""Helpers for local diagnostic measurements. No performance assertions."""

import hashlib
import math
import os
import platform
import subprocess
import sys
from pathlib import Path


def version(*args):
    return subprocess.check_output(args, text=True).splitlines()[0]


def environment():
    cpu = Path("/proc/cpuinfo").read_text()
    first = lambda name: next(
        row.split(":", 1)[1].strip() for row in cpu.splitlines() if row.startswith(name)
    )
    return {
        "cpu": first("model name"),
        "logical_cpus": os.cpu_count(),
        "cores_per_socket": first("cpu cores"),
        "affinity": sorted(os.sched_getaffinity(0)),
        "memory": Path("/proc/meminfo")
        .read_text()
        .splitlines()[0]
        .split(":")[1]
        .strip(),
        "kernel": platform.release(),
        "machine": platform.machine(),
        "python": sys.version.split()[0],
        "rustc": version("rustc", "-V"),
        "dedicated_runner": os.environ.get("PYLARTES_DEDICATED") == "1",
    }


def digest(paths):
    result = hashlib.sha256()
    for path in sorted(paths):
        result.update(path.name.encode() + b"\0" + path.read_bytes())
    return result.hexdigest()


def distribution(values):
    raw = sorted(values)
    if not raw:
        return None
    return {
        f"p{p}": round(raw[math.ceil(p * len(raw) / 100) - 1], 4)
        for p in (50, 95, 99, 99.9)
    }
