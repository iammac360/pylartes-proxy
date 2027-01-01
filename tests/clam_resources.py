"""Diagnostic only. Exercise the real AV sandbox as an isolated worker and through the proxy."""

import argparse
import concurrent.futures
import hashlib
import json
import math
import os
import select
import shutil
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import time
from pathlib import Path

from custody import LIMITS, OWNER, Lab, Shard, custodian, reserve, stop, wait_until
from lab import AV, PDF

clock = time.monotonic


def fields(path):
    return {
        k: int(v) for k, v in (line.split() for line in path.read_text().splitlines())
    }


def run_worker(root, limit, graceful):
    base = (
        Path("/sys/fs/cgroup") / Path("/proc/self/cgroup").read_text().strip()[4:]
    ).parent
    assert (
        os.getuid() and base.stat().st_uid == os.getuid() and (root / "ipc").is_mount()
    )
    group = Path(tempfile.mkdtemp(prefix="pylartes-diagnostic-", dir=base))
    job = custodian.Job(root, custodian.load_state(root), group, os.getpid())
    job.events = os.open(group / "cgroup.events", os.O_RDONLY)
    out = {"limit_mib": limit, "ready": False, "timeout": False, "peak_rss_kib": 0}
    try:
        for key, value in {
            "memory.max": limit << 20,
            "memory.swap.max": 0,
            "pids.max": 64,
            "cpu.max": "100000 100000",
            "memory.oom.group": 1,
        }.items():
            (group / key).write_text(str(value))
            assert (group / key).read_text().strip() == str(value)
        job.ipc.mkdir(mode=0o700)
        start = clock()
        pid = job.start(
            "--av-worker", ["/av/clamd.conf"], subprocess.DEVNULL, subprocess.DEVNULL
        )

        def rss():
            status = Path(f"/proc/{pid}/status")
            try:
                data = {
                    s.split()[0]: int(s.split()[1])
                    for s in status.read_text().splitlines()
                    if s.startswith(("VmRSS:", "VmHWM:"))
                }
            except (FileNotFoundError, ProcessLookupError):
                return 0
            out["peak_rss_kib"] = max(out["peak_rss_kib"], data.get("VmHWM:", 0))
            return data.get("VmRSS:", 0)

        def command(frame):
            with socket.socket(socket.AF_UNIX) as sock:
                sock.settimeout(3)
                sock.connect(str(job.ipc / "clam"))
                assert (
                    struct.unpack(
                        "iII",
                        sock.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12),
                    )[0]
                    == pid
                )
                sock.sendall(frame)
                with sock.makefile("rb") as f:
                    reply = f.read(1025)
                assert reply.endswith(b"\0") and b"\0" not in reply[:-1]
                return reply[:-1]

        while not select.select(job.handles, [], [], 0.01)[0]:
            rss()
            if clock() - start > 120:
                out["timeout"] = True
                break
            try:
                if command(b"zPING\0") == b"PONG":
                    out.update(
                        ready=True,
                        ready_at=clock(),
                        startup_ms=round(1000 * (clock() - start), 2),
                        version=command(b"zVERSION\0").decode(),
                    )
                    break
            except (FileNotFoundError, ConnectionRefusedError):
                continue
        if out["ready"]:
            times = []
            clean = PDF + b" " * (65536 - len(PDF))
            before = fields(group / "cpu.stat")["usage_usec"]
            t0 = clock()
            for i in range(100):
                data = AV if i % 5 == 0 else clean
                frame = b"zINSTREAM\0" + struct.pack("!I", len(data)) + data + bytes(4)
                t = clock()
                reply = command(frame)
                times.append((clock() - t) * 1000)
                assert (
                    reply.endswith(b" FOUND") if i % 5 == 0 else reply == b"stream: OK"
                )
                rss()
            elapsed = clock() - t0
            times.sort()
            out.update(
                steady_rss_kib=rss(),
                clean=80,
                blocked=20,
                scan_ms=[
                    round(times[math.ceil(n * len(times)) - 1], 3)
                    for n in (0.5, 0.95, 0.99)
                ],
                scans_sec=round(len(times) / elapsed, 1),
                scan_cpu_pct=round(
                    (fields(group / "cpu.stat")["usage_usec"] - before) / 1e4 / elapsed,
                    1,
                ),
            )
        out["elapsed_ms"] = round(1000 * (clock() - start), 2)
        if out["ready"] and graceful:
            signal.pidfd_send_signal(job.handles[0], signal.SIGTERM)
            out["graceful_exit"] = bool(select.select(job.handles, [], [], 5)[0])
    finally:
        t = clock()
        job.drain()
        out["drain_at"] = t
        out.update(
            drain_ms=round((clock() - t) * 1000, 2),
            exit_code=job.children[0].returncode,
            peak_bytes=int((group / "memory.peak").read_text()),
            memory=fields(group / "memory.events"),
            pids=fields(group / "pids.events"),
            cpu_usec=fields(group / "cpu.stat")["usage_usec"],
            remaining=int((group / "pids.current").read_text()),
        )
        assert out["remaining"] == 0
        group.rmdir()
    print(json.dumps(out))


def paired(source, version):
    """Concurrent upload inspection through two reserved lab tenants."""
    with Lab(True) as lab:
        stop(lab.daemon)
        if source:
            lab.av_version = version
            shutil.copytree(source, lab.tmp / "db", dirs_exist_ok=True)
        names = ["av", "av_unknown"]
        slots = [Shard(lab, n, True) for n in names]
        config = lab.config(
            names, LIMITS.replace("scan_ms=1500", "scan_ms=8000"), "custodied"
        )
        for shard in slots:
            config = reserve(shard.slot.bind(config), shard.name, clam=1, yara=0)

        def attempt(name):
            with lab.connect(name) as client:
                return client.request(data=PDF)[0]

        outcomes = []
        with (
            lab.proxy(config),
            slots[0].running(),
            slots[1].running(),
            concurrent.futures.ThreadPoolExecutor(2) as pool,
        ):
            started = clock()
            statuses = list(pool.map(attempt, names))
            elapsed = clock() - started
            for shard in slots:
                wait_until(lambda shard=shard: not shard.state()["occupied"])
                stop(shard.proc)
                events = [json.loads(line) for line in shard.pipe]
                reaped = [event for event in events if event["event"] == "reaped"]
                assert reaped and all(event["children"] == 2 for event in reaped)
                outcomes.append(
                    {
                        k: sum(event[k] for event in reaped)
                        for k in ("memory_oom_kill", "pids_max", "killed", "overdue")
                    }
                )
        for status, audit in zip(statuses, outcomes, strict=True):
            if audit["memory_oom_kill"]:
                assert status in (503, 504)
            else:
                assert status == 200
        assert len(lab.origin.received) == statuses.count(200)
        return {
            "profile": "full" if source else "fixture",
            "status": statuses,
            "audit": outcomes,
            "origin_requests": len(lab.origin.received),
            "elapsed_ms": round(elapsed * 1000, 2),
        }


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--disposable", action="store_true", required=True)
    parser.add_argument("--db", type=Path, required=True)
    parser.add_argument("--certs", type=Path, required=True)
    args = parser.parse_args()
    results = []
    with Lab(True) as lab:
        stop(lab.daemon)
        shard = Shard(lab, "av", True)
        db = shard.root / "av/db"
        shutil.copy(args.certs / "clamav.crt", db)
        for profile, limits in (
            ("fixture", [256, 256]),
            ("daily", [1024]),
            ("full", [256, 1024, 1024]),
        ):
            for name in {
                "fixture": [],
                "daily": ["daily"],
                "full": ["main", "bytecode"],
            }[profile]:
                for path in [
                    args.db / (name + ".cvd"),
                    *args.db.glob(name + "-*.cvd.sign"),
                ]:
                    shutil.copy(path, db)
            previous = None
            for i, limit in enumerate(limits):
                cmd = [
                    "sh",
                    OWNER.with_name("serve.sh"),
                    shard.root,
                    sys.executable,
                    "-B",
                    __file__,
                    "--worker",
                    shard.root,
                    str(limit),
                    str(i % 2),
                ]
                r = subprocess.run(cmd, capture_output=True, text=True, check=False)
                if r.returncode:
                    raise RuntimeError(r.stderr)
                row = json.loads(r.stdout)
                ready_at = row.pop("ready_at", None)
                if previous and previous[0] == limit and ready_at:
                    row["recovery_ms"] = round(1000 * (ready_at - previous[1]), 2)
                previous = (limit, row.pop("drain_at"))
                row["profile"] = profile
                print(json.dumps(row), file=sys.stderr, flush=True)
                results.append(row)
        files = {}
        for p in sorted(db.glob("*.cvd")):
            with p.open("rb") as stream:
                header = stream.read(512).decode("ascii").split(":")
                stream.seek(0)
                files[p.name] = {
                    "bytes": p.stat().st_size,
                    "version": int(header[2]),
                    "signatures": int(header[3]),
                    "sha256": hashlib.file_digest(stream, "sha256").hexdigest(),
                }
        version = next(
            (
                row["version"]
                for row in results
                if row["profile"] == "full" and row["ready"]
            ),
            None,
        )
        pairs = [paired(db, version)] if version else []
        pairs.append(paired(None, None))
        print(
            json.dumps({"database": files, "runs": results, "pairs": pairs}, indent=2)
        )


if __name__ == "__main__":
    if not __debug__ or not os.getuid():
        raise SystemExit("requires assertions and unprivileged delegated Linux")
    if sys.argv[1:2] == ["--worker"]:
        run_worker(Path(sys.argv[2]), int(sys.argv[3]), sys.argv[4] == "0")
    else:
        main()
