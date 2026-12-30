"""Control for contention between the threaded HTTP client and the test origin."""

import argparse
import concurrent.futures
import contextlib
import json
import multiprocessing
import sys
import threading
import time
from pathlib import Path
from types import SimpleNamespace

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "bench"))
from common import digest, distribution, environment
from lab import BIN, FILES, PDF, ROOT, Lab, Origin, OriginServer
from run import CLOCK, proc_stats, request, sample

FILES["/small"] = PDF + (b"synthetic-content-" * 60)[: 1024 - len(PDF)]


def serve(pipe):
    with pipe, OriginServer(("127.0.0.1", 0), Origin) as server:
        server.tls = None
        server.record = False
        pipe.send(server.server_port)
        server.serve_forever()


@contextlib.contextmanager
def separate_origin():
    ctx = multiprocessing.get_context("spawn")
    parent, child = ctx.Pipe(duplex=False)
    process = ctx.Process(target=serve, args=(child,))
    process.start()
    child.close()
    try:
        with parent:
            if not parent.poll(15):
                raise TimeoutError("origin startup")
            yield SimpleNamespace(server_port=parent.recv())
    finally:
        process.terminate()
        process.join(5)
        if process.is_alive():
            process.kill()
            process.join()


def measure(lab, direct, clients, count, rate):
    ready = threading.Barrier(clients + 1, timeout=30)
    release = threading.Event()

    def worker(index):
        try:
            with lab.connect("http", direct=direct) as client:
                for _ in range(3):
                    request(client, "/small")
                ready.wait()
                if not release.wait(30):
                    raise TimeoutError("start barrier")
                timing = []
                for seq in range(count):
                    # A late completion does not shift any subsequent deadline.
                    if rate:
                        due = start + (seq * clients + index) * 10**9 // rate
                        delay = due - CLOCK()
                        if delay > 0:
                            time.sleep(delay / 1e9)
                    sent = CLOCK()
                    request(client, "/small")
                    end = CLOCK()
                    timing.append(
                        ((end - sent) / 1000, (sent - due) / 1000 if rate else 0)
                    )
                return end, timing
        except BaseException:
            ready.abort()
            raise

    with concurrent.futures.ThreadPoolExecutor(clients) as pool:
        futures = [pool.submit(worker, i) for i in range(clients)]
        ready.wait()
        if not direct:
            before = sample(lab)["counts"]
            cpu = proc_stats(lab.proc)
        start = CLOCK()
        release.set()
        rows = [future.result() for future in futures]
        if not direct:
            stats = proc_stats(lab.proc)
            after = sample(lab)["counts"]
    times = [pair for _, row in rows for pair in row]
    seconds = (max(end for end, _ in rows) - start) / 1e9
    result = {
        "completed": len(times),
        "load_seconds": round(seconds, 6),
        "rps": round(len(times) / seconds, 2),
        "latency_us": distribution([service for service, _ in times]),
    }
    if rate:
        result["scheduled_us"] = distribution([service + lag for service, lag in times])
        result["dispatch_lag_us"] = distribution([lag for _, lag in times])
    if not direct:
        if after["completed"] - before["completed"] != len(times) or any(
            after[key] != before[key] for key in ("denied", "lost", "shed", "expired")
        ):
            raise AssertionError("proxy count mismatch or load loss")
        result["cpu_us_req"] = round(
            (stats["cpu_ns"] - cpu["cpu_ns"]) / len(times) / 1000, 3
        )
        result["peak_kib"] = stats["VmHWM"]
    return result


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--clients", type=int, default=32)
    parser.add_argument("--requests", type=int, default=200)
    parser.add_argument(
        "--rate", type=int, default=0, help="total requests/s, 0 for closed loop"
    )
    parser.add_argument("--repeats", type=int, default=4)
    opt = parser.parse_args()
    if (
        not 1 <= opt.clients <= 128
        or min(opt.requests, opt.repeats) < 1
        or opt.rate < 0
    ):
        parser.error("invalid counts or arrival rate")
    report = {
        "environment": environment(),
        "binary_sha256": digest([BIN]),
        "source_sha256": digest(
            [*ROOT.glob("src/*.rs"), ROOT / "Cargo.toml", ROOT / "Cargo.lock"]
        ),
        "harness_sha256": digest(
            [
                Path(__file__),
                *(
                    ROOT / "bench" / p
                    for p in ("lab.py", "run.py", "common.py", "counters.py")
                ),
            ]
        ),
        "gil_enabled": getattr(sys, "_is_gil_enabled", lambda: True)(),
        "options": vars(opt),
        "runs": [],
    }
    with Lab() as lab, separate_origin() as separate:
        shared = lab.origin
        shared.record = False
        order = [
            ("shared", shared, True),
            ("shared", shared, False),
            ("separate", separate, False),
            ("separate", separate, True),
        ]
        for i in range(opt.repeats):
            row = {}
            for where, origin, direct in order if i % 2 == 0 else reversed(order):
                lab.origin = origin
                key = where + ("_direct" if direct else "_proxy")
                with (
                    contextlib.nullcontext()
                    if direct
                    else lab.proxy(lab.config(["http"]))
                ):
                    row[key] = measure(lab, direct, opt.clients, opt.requests, opt.rate)
            report["runs"].append(row)
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
