"""Optional cgroup v2 pressure test. Only move the newly spawned slot process."""

import os
import signal
import socket
import subprocess as sp
import sys
import tempfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from unittest.mock import patch

from workers import BIN, PDF, Lab, Slot, sample, stop, wait_until

# An optional second argument names a --no-default-features build to probe.
if not __debug__ or __name__ != "__main__" or sys.argv[1:2] != ["--disposable"]:
    raise SystemExit("requires assertions and --disposable in a delegated user slice")
membership = Path("/proc/self/cgroup").read_text().strip()
if not membership.startswith("0::/") or ".." in membership:
    raise SystemExit("requires a unified cgroup v2 hierarchy")
parent = (Path("/sys/fs/cgroup") / membership[4:]).parent
if parent.stat().st_uid != os.getuid() or not os.getuid():
    raise SystemExit("requires an unprivileged delegated parent")
group = Path(tempfile.mkdtemp(prefix="pylartes-test-", dir=parent))
spawn = sp.Popen


def launch(args, *a, **kw):
    if "--slot" in args:
        args = [
            "sh",
            "-ec",
            'echo $$ > "$1/cgroup.procs"; shift; exec "$@"',
            "sh",
            group,
            *args,
        ]
    return spawn(args, *a, **kw)


try:
    for f, v in [
        ("memory.max", "134217728"),
        ("cpu.max", "100000 100000"),
        ("pids.max", "64"),
        ("memory.swap.max", "0"),
    ]:
        (group / f).write_text(v)
        assert (group / f).read_text().strip() == v
    with Lab() as lab:
        (group / "pids.max").write_text("1")
        slot = Slot(lab, "yara")
        with patch.object(sp, "Popen", launch):
            try:
                with slot.running():
                    raise AssertionError("started despite PID limit")
            except RuntimeError:
                assert "max 0" not in (group / "pids.events").read_text()
                print("PID exhaustion: startup refused")
        (group / "pids.max").write_text("64")
    for av in (False, True):
        with Lab(av) as lab:
            if av:
                stop(lab.daemon)
            name = "av" if av else "yara"
            slot = Slot(lab, name, av=av)
            with (
                patch.object(sp, "Popen", launch),
                slot.running(),
                lab.proxy(slot.bind(lab.config([name], "scan_ms=250", "required"))),
            ):
                pid = slot.ready()
                assert {pid, slot.proc.pid} == set(
                    map(int, (group / "cgroup.procs").read_text().split())
                )
                os.kill(pid, signal.SIGSTOP)
                with lab.connect(name) as c:
                    assert c.request() == (504, b"")
                new = slot.ready(pid)
                assert {new, slot.proc.pid} == set(
                    map(int, (group / "cgroup.procs").read_text().split())
                )
                with lab.connect(name) as c:
                    assert c.request()[0] == 200
                print(
                    name,
                    "memory.peak",
                    (group / "memory.peak").read_text().strip(),
                    "pids.current",
                    (group / "pids.current").read_text().strip(),
                )
            wait_until(
                lambda: "populated 0" in (group / "cgroup.events").read_text(),
                seconds=2,
            )
            print(name, "empty cgroup confirmed")
            # A killed supervisor cannot run Drop. Check the kernel backstop
            # directly, without relying on the production service manager.
            with slot.log.open("w") as log:
                slot.proc = launch([BIN, "--slot", slot.conf], stderr=log)
                try:
                    pid = slot.ready()
                    os.kill(pid, signal.SIGSTOP)
                    slot.proc.kill()
                    slot.proc.wait(2)
                    wait_until(
                        lambda: "populated 0" in (group / "cgroup.events").read_text(),
                        seconds=2,
                    )
                    print(name, "supervisor killed, empty cgroup confirmed")
                finally:
                    stop(slot.proc)
    if production := sys.argv[2:]:
        with Lab() as lab:
            slot = Slot(lab, "yara")
            own = f"proxy_uid={os.getuid()}"
            text = slot.conf.read_text()

            def refused(command, reason):
                done = command([*production, "--slot", slot.conf], stderr=sp.PIPE)
                _, error = done.communicate(timeout=5)
                assert done.returncode and reason in error, error
                assert not slot.socket.exists()

            # A service may not share the proxy's identity or run without ceilings.
            refused(launch, b"proxy_uid")
            slot.conf.write_text(text.replace(own, f"proxy_uid={os.getuid() + 1}"))
            for bound, limited in (
                ("memory.max", "134217728"),
                ("cpu.max", "100000 100000"),
                ("pids.max", "64"),
                ("memory.swap.max", "0"),
            ):
                (group / bound).write_text("max")
                refused(launch, b"")
                (group / bound).write_text(limited)
            with slot.log.open("w") as log:
                slot.proc = launch([*production, "--slot", slot.conf], stderr=log)
                try:
                    pid = slot.ready()
                    environ = Path(f"/proc/{pid}/environ").read_bytes()
                    assert environ == b"TMPDIR=/tmp\0", "inherited environment"
                    with socket.socket(socket.AF_UNIX) as peer:
                        peer.settimeout(2)
                        peer.connect(str(slot.socket))
                        assert peer.recv(1) == b"", "foreign peer accepted"
                    assert slot.ready() == pid
                finally:
                    stop(slot.proc)
            wait_until(lambda: "populated 0" in (group / "cgroup.events").read_text())
            print("production slot: identity, ceilings, environment and peer checked")
    # Apply pressure only to our disposable group, during an inspected upload.
    (group / "memory.oom.group").write_text("1")
    with Lab() as lab, ThreadPoolExecutor(1) as pool:
        slot = Slot(lab, "yara", deadline=5000)
        with slot.log.open("w") as log:
            slot.proc = launch([BIN, "--slot", slot.conf], stderr=log)
            try:
                pid = slot.ready()
                os.kill(pid, signal.SIGSTOP)
                with (
                    lab.proxy(
                        slot.bind(lab.config(["yara"], "scan_ms=5000", "required"))
                    ),
                    lab.connect("yara") as client,
                ):
                    result = pool.submit(client.request, data=PDF)
                    wait_until(
                        lambda: sample(lab)["gauges"]["buffered_bytes"] == len(PDF)
                    )
                    (group / "memory.max").write_text("1")
                    assert result.result(4) == (503, b"")
                    assert not lab.origin.received
                    assert sample(lab)["gauges"]["buffered_bytes"] == 0
                    wait_until(
                        lambda: "populated 0" in (group / "cgroup.events").read_text()
                    )
                    events = dict(
                        line.split()
                        for line in (group / "memory.events").read_text().splitlines()
                    )
                    assert int(events["oom_kill"]) > 0
                    print("OOM during upload, empty 503 and group evacuated", events)
            finally:
                stop(slot.proc)
finally:
    group.rmdir()
