"""Measure the real lab daemon's command boundaries without changing the proxy."""

import concurrent.futures
import contextlib
import json
import socket
import struct
import sys
import threading
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "bench"))
from common import digest, distribution, environment
from lab import PDF, ROOT, Lab
from run import CLOCK, proc_stats


@contextlib.contextmanager
def command(lab, wire):
    with socket.socket(socket.AF_UNIX) as stream:
        stream.settimeout(3)
        stream.connect(lab.socket_path)
        stream.sendall(wire)
        yield stream


def verify(stream, expected):
    data = bytearray()
    while len(data) < len(expected):
        part = stream.recv(len(expected) - len(data))
        if not part:
            raise RuntimeError("incomplete daemon response")
        data.extend(part)
    received = CLOCK()
    if data != expected or stream.recv(1):
        raise RuntimeError("unexpected daemon response")
    return received


def scan(lab, body):
    version = lab.av_version.encode() + b"\0"
    start = CLOCK()
    with command(lab, b"zPING\0") as ping, command(lab, b"zVERSION\0") as prior:
        verify(ping, b"PONG\0")
        verify(prior, version)
    ready = CLOCK()
    with command(lab, b"zINSTREAM\0") as stream:
        for offset in range(0, len(body), 65536):
            chunk = body[offset : offset + 65536]
            stream.sendall(struct.pack("!I", len(chunk)))
            stream.sendall(chunk)
        stream.sendall(bytes(4))
        sent = CLOCK()
        received = verify(stream, b"stream: OK\0")
    closed = CLOCK()
    with command(lab, b"zVERSION\0") as after:
        verify(after, version)
    end = CLOCK()
    return {
        "ready": ready - start,
        "send": sent - ready,
        "reply": received - sent,
        "eof": closed - received,
        "recheck": end - closed,
        "total": end - start,
    }


def trial(lab, size, clients, count):
    body = memoryview(PDF + b"x" * (size - len(PDF)))
    ready = threading.Barrier(clients + 1, timeout=10)
    release = threading.Event()

    def worker():
        scan(lab, body)
        ready.wait()
        if not release.wait(10):
            raise TimeoutError("start barrier")
        rows = [scan(lab, body) for _ in range(count // clients)]
        return CLOCK(), rows

    with concurrent.futures.ThreadPoolExecutor(clients) as pool:
        tasks = [pool.submit(worker) for _ in range(clients)]
        ready.wait()
        cpu = proc_stats(lab.daemon)
        start = CLOCK()
        release.set()
        results = [task.result() for task in tasks]
        stats = proc_stats(lab.daemon)
    elapsed = (max(end for end, _ in results) - start) / 1e9
    rows = [r for _, batch in results for r in batch]
    return {
        "bytes": size,
        "clients": clients,
        "completed": len(rows),
        "seconds": round(elapsed, 6),
        "MB_s": round(len(rows) * size / elapsed / 1e6, 3),
        "daemon_cpu_us_scan": round(
            (stats["cpu_ns"] - cpu["cpu_ns"]) / len(rows) / 1000, 3
        ),
        "daemon_peak_kib": stats["VmHWM"],
        "stage_us": {k: distribution([r[k] / 1000 for r in rows]) for k in rows[0]},
    }


if __name__ == "__main__":
    with Lab(True) as lab:
        cases = [
            (size, c, n) for size, n in [(1024, 400), (1 << 20, 160)] for c in [1, 4]
        ]
        report = {
            "environment": environment(),
            "clamd": lab.av_version,
            "harness_sha256": digest(
                [
                    Path(__file__),
                    *(
                        ROOT / "bench" / p
                        for p in ("lab.py", "run.py", "common.py", "counters.py")
                    ),
                ]
            ),
            "runs": [],
        }
        for i in range(8):
            report["runs"].append(
                [
                    trial(lab, *args)
                    for args in (cases if i % 2 == 0 else reversed(cases))
                ]
            )
        print(json.dumps(report, separators=(",", ":")))
