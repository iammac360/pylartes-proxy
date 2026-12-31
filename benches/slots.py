"""Paired lab controls. Uses v2 cells, never an authoritative matrix."""

import contextlib
import sys
import time
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "bench"), str(ROOT / "tests")]
from common import digest, environment
from evidence import validate_cell
from lab import BIN, FILES, PDF, Lab, stop
from run import measure, proc_stats, reporting
from workers import Slot


def main():
    if not __debug__:
        raise SystemExit("requires assertions")
    FILES["/small"] = PDF + b"x" * (1024 - len(PDF))
    FILES["/large"] = PDF + b"x" * ((1 << 20) - len(PDF))
    result = {
        "environment": environment(),
        "binary_sha256": digest([BIN]),
        "harness_sha256": digest(
            [Path(__file__), ROOT / "tests/workers.py", *(ROOT / "bench").glob("*.py")]
        ),
        "runs": [],
    }
    with reporting(result):
        for i in range(3):
            for mode in ("yara", "av"):
                for isolated in [False, True] if i % 2 == 0 else [True, False]:
                    with Lab(mode == "av") as lab, contextlib.ExitStack() as stack:
                        lab.origin.record = False
                        row = {
                            "mode": mode,
                            "isolated": isolated,
                            "repeat": i + 1,
                            "cells": [],
                        }
                        result["runs"].append(row)
                        if mode == "av":
                            row["clamd"] = lab.av_version
                        if isolated:
                            if lab.daemon:
                                stop(lab.daemon)
                            slot = Slot(lab, mode, av=mode == "av", deadline=3000)
                            config = slot.bind(lab.config([mode], isolation="required"))
                            stack.enter_context(
                                patch.object(lab, "config", return_value=config)
                            )
                            started = time.monotonic()
                            stack.enter_context(slot.running())
                            row["ready_ms"] = (time.monotonic() - started) * 1000
                            worker = SimpleNamespace(pid=slot.ready())
                            if mode == "av":
                                stack.enter_context(patch.object(lab, "daemon", worker))
                            before = [proc_stats(p) for p in (slot.proc, worker)]
                        for path, count in (("/small", 100), ("/large", 10)):
                            result["failure"] = {}
                            cell = measure(
                                lab, mode, path, count, 1, progress=result["failure"]
                            )
                            validate_cell(cell, current=True)
                            row["cells"].append(cell)
                            del result["failure"]
                        if isolated:
                            for name, proc, base in zip(
                                ("supervisor", "worker"),
                                (slot.proc, worker),
                                before,
                                strict=True,
                            ):
                                end = proc_stats(proc)
                                row[name] = {
                                    "peak_kib": end["VmHWM"],
                                    "trial_cpu_ns": end["cpu_ns"] - base["cpu_ns"],
                                }


if __name__ == "__main__":
    main()
