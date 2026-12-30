"""Linux lab trial. Restrict proxy threads after Tokio starts. Leave clients alone."""

import contextlib
import json
import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "bench"))
from common import digest, environment
from lab import BIN, FILES, PDF, Lab
from run import measure


class PlacementLab(Lab):
    mask = None

    @contextlib.contextmanager
    def proxy(self, config):
        with super().proxy(config) as proc:
            if self.mask:
                for entry in Path(f"/proc/{proc.pid}/task").iterdir():
                    os.sched_setaffinity(int(entry.name), self.mask)
            yield proc


if __name__ == "__main__":
    original = sorted(os.sched_getaffinity(0))
    if len(original) <= 4:
        raise SystemExit("requires at least five eligible CPUs")
    FILES["/small"] = PDF + b"x" * (1024 - len(PDF))
    result = {
        "environment": environment(),
        "binary_sha256": digest([BIN]),
        "subset": original[:4],
        "runs": [],
    }
    with PlacementLab() as lab:
        lab.origin.record = False
        for i in range(4):
            rows = {}
            for mode in ["default", "subset"] if i % 2 == 0 else ["subset", "default"]:
                lab.mask = original[:4] if mode == "subset" else None
                rows[mode] = [
                    measure(lab, "http", "/small", n, c)
                    for n, c in [(1000, 1), (200, 8)]
                ]
            result["runs"].append(rows)
    print(json.dumps(result, separators=(",", ":")))
