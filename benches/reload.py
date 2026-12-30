"""Measure YARA rule publication under clean load in a private lab."""

import concurrent.futures
import http.client
import json
import signal
import sys
import threading
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "bench"))
from common import digest, distribution, environment
from lab import BIN, FILES, YARA, Lab, wait_until
from run import proc_stats, sample


def rules(lab, count):
    old = lab.config(["yara"])
    more = "".join(
        f',{{id="rule{i}",pattern="PYLARTES-SYNTH-{i:03}",severity=5}}'
        for i in range(1, count)
    )
    return old.replace("severity=7}]", "severity=7}" + more + "]")


def trial(lab, count, concurrency=4, per_worker=200):
    start = threading.Barrier(concurrency + 1, timeout=30)
    config = rules(lab, count)
    with lab.proxy(config) as proc:

        def load():
            times = []
            closed = 0
            denied = 0
            with lab.connect("yara") as first:
                c = first
                try:
                    if c.request("/image.png") != (200, FILES["/image.png"]):
                        raise AssertionError("warmup")
                    start.wait()
                    for _ in range(per_worker):
                        t = time.perf_counter_ns()
                        try:
                            code, data = c.request("/image.png")
                        except (ConnectionError, http.client.RemoteDisconnected):
                            closed += 1
                        else:
                            if (code, data) == (200, FILES["/image.png"]):
                                times.append((time.perf_counter_ns() - t) / 1000)
                                continue
                            if (code, data) != (403, b""):
                                raise AssertionError((code, data))
                            denied += 1
                        c.close()
                        c = lab.connect("yara")
                finally:
                    c.close()
            return times, closed, denied

        with concurrent.futures.ThreadPoolExecutor(concurrency) as pool:
            workers = [pool.submit(load) for _ in range(concurrency)]
            lab.write(config.replace(YARA.decode(), "PYLARTES-NEW-RULE"))
            start.wait()
            wait_until(lambda: sample(lab)["counts"]["completed"] >= 2 * concurrency)
            t = time.perf_counter_ns()
            proc.send_signal(signal.SIGHUP)
            wait_until(
                lambda: "reload activated" in lab.log.read_text(), interval=0.001
            )
            activation = (time.perf_counter_ns() - t) / 1e6
            overlapping = sum(not f.done() for f in workers)
            if not overlapping:
                raise RuntimeError("increase load duration")
            with lab.connect("yara") as c:
                if c.request("/clean") != (403, b""):
                    raise AssertionError("updated rule missing")
            rows = [f.result() for f in workers]
        times = [x for row in rows for x in row[0]]
        counts = sample(lab)["counts"]
        if counts["shed"] or counts["lost"] or counts["yara_failed"]:
            raise AssertionError(counts)
        return {
            "rules_per_snapshot": count,
            "clients": concurrency,
            "attempts": concurrency * per_worker,
            "startup_ms": lab.start_ms,
            "activation_ms": activation,
            "overlapping_clients": overlapping,
            "completed": len(times),
            "closed": sum(r[1] for r in rows),
            "revoked_403": sum(r[2] for r in rows),
            "success_us": distribution(times),
            "peak_kib": proc_stats(proc)["VmHWM"],
            "new_rule_blocked": True,
        }


if __name__ == "__main__":
    with Lab() as lab:
        lab.origin.record = False
        print(
            json.dumps(
                {
                    "environment": environment(),
                    "binary_sha256": digest([BIN]),
                    "runs": [[trial(lab, n) for n in (1, 32)] for _ in range(3)],
                },
                indent=2,
            )
        )
