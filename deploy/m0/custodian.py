"""Controlled, unprivileged M0 owner. One immutable tenant/engine reservation.

The listener serializes claims and completion queries. The only scan channel
the parent creates is a socketpair whose ends it hands to its children.
"""

import argparse
import contextlib
import fcntl
import hashlib
import json
import os
import re
import resource
import secrets
import select
import shutil
import signal
import socket
import stat
import struct
import subprocess
import sys
import time
from pathlib import Path

BOOT = Path("/proc/sys/kernel/random/boot_id")
HOST = Path("/etc/machine-id")
ENTER = Path(__file__).resolve().with_name("enter.sh")


def require(ok, message):
    if not ok:
        raise ValueError(message)


stopping = False
audit_failed = False


def shutdown(*_):
    global stopping
    stopping = True


def audit(state, event, **details):
    # One atomic nonblocking pipe write. Never allow the collector to
    # interrupt termination or persistence, even in the error path.
    global audit_failed
    record = {
        "event": event,
        **details,
        "generation": state["generation"],
        "engine": state["engine"],
        "serial": state["serial"],
        "epoch": state["epoch"],
        "occupied": state["occupied"],
        "degraded": event.startswith("ALERT"),
        "time_ns": time.time_ns(),
    }
    data = (json.dumps(record) + "\n").encode()
    try:
        if os.write(1, data) == len(data):
            return
    except OSError:
        pass
    audit_failed = True
    shutdown()


def report(state, event):
    # One-shot commands must fail visibly if their event was lost.
    audit(state, event)
    if audit_failed:
        raise RuntimeError("audit unavailable")


def store(root, state):
    # The directory lock survives file replacement. A failed sync stops service.
    tmp = root / "next"
    with tmp.open("w") as stream:
        json.dump(state, stream)
        stream.flush()
        os.fsync(stream.fileno())
    tmp.replace(root / "state")
    fd = os.open(root, os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def provision(root, args):
    for name in (args.tenant, args.generation):
        require(re.fullmatch(r"[a-zA-Z0-9_]{1,48}", name), "invalid binding")
    root.mkdir(mode=0o700)
    (root / "ipc").mkdir(mode=0o700)
    state = {
        "tenant": args.tenant,
        "generation": args.generation,
        "engine": args.engine,
        "serial": secrets.token_hex(16),
        "epoch": 0,
        "occupied": False,
        "boot": BOOT.read_text().strip(),
        "host": HOST.read_text().strip(),
    }
    store(root, state)
    report(state, "provisioned")


def restart_proof(state, receipt, host, boot):
    fields = ("serial", "epoch", "tenant", "generation", "engine", "host", "boot")
    return (
        re.fullmatch(r"[0-9a-f-]{36}", boot) is not None
        and re.fullmatch(r"[0-9a-f-]{36}", state["boot"]) is not None
        and type(receipt) is dict
        and type(receipt.get("epoch")) is int
        and state["occupied"]
        and host == state["host"]
        and boot != state["boot"]
        and receipt
        == {
            **{k: state[k] for k in fields},
            "new_boot": boot,
            "action": "confirmed-power-cycle",
        }
    )


def recover(root, state, witness):
    # The independent platform authority installs this file outside the slot.
    fd = os.open(witness, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd) as f:
        info = os.fstat(fd)
        require(
            stat.S_ISREG(info.st_mode)
            and info.st_uid == 0
            and info.st_mode & 0o222 == 0
            and info.st_size <= 2048,
            "untrusted witness",
        )
        receipt = json.load(f)
    boot = BOOT.read_text().strip()
    require(
        restart_proof(state, receipt, HOST.read_text().strip(), boot),
        "restart unconfirmed",
    )
    store(root, state | {"occupied": False, "boot": boot})
    state.update(occupied=False, boot=boot)
    report(state, "verified_restart")


def recv(s, n):
    data = b""
    end = time.monotonic() + 1
    while len(data) < n:
        s.settimeout(max(0, end - time.monotonic()))
        chunk = s.recv(n - len(data))
        require(chunk, "missing field")
        data += chunk
    s.settimeout(1)
    return data


def empty(events):
    fields = [
        line.split()
        for line in os.pread(events, 4096, 0).splitlines()
        if line.split()[:1] == [b"populated"]
    ]
    return fields == [[b"populated", b"0"]]


class Job:
    def __init__(self, root, state, group, proxy):
        self.root, self.state, self.group, self.proxy = root, state, group, proxy
        self.children = []
        self.handles = []
        self.events = None
        self.ipc = root / "ipc" / str(os.getpid())

    def start(self, role, args, stdin, stdout):
        require(not stopping, "shutting down")
        # No callbacks after fork. The trusted stub moves itself first.
        join = 'echo 0 > "$1/cgroup.procs"; shift; exec "$@"'
        proc = subprocess.Popen(
            [
                "/bin/sh",
                "-ec",
                join,
                "join",
                self.group,
                "/usr/bin/unshare",
                "-Urnm",
                "--propagation",
                "private",
                "/bin/sh",
                ENTER,
                self.root,
                role,
                str(os.getpid()),
                *args,
            ],
            stdin=stdin,
            stdout=stdout,
            stderr=subprocess.DEVNULL,
            env={
                "PATH": "/usr/sbin:/usr/bin:/bin:/av",
                "TMPDIR": "/tmp",
            },
            close_fds=True,
        )
        self.children.append(proc)
        self.handles.append(os.pidfd_open(proc.pid))
        stop = time.monotonic() + 1
        while str(proc.pid) not in (self.group / "cgroup.procs").read_text().split():
            require(
                time.monotonic() < stop
                and not select.select([self.handles[-1]], [], [], 0.001)[0],
                "child failed to enter leaf",
            )
        return proc.pid

    def wait(self, control, setup, deadline, expected):
        while not stopping:
            left = (deadline - time.monotonic_ns()) / 1e9
            require(left > 0, "expired")
            readable, _, _ = select.select(
                [control, setup, *self.handles], [], [], min(0.1, left)
            )
            if readable:
                require(
                    readable == [setup]
                    and recv(setup, 1) == expected
                    and not stopping
                    and time.monotonic_ns() < deadline,
                    "cancelled or failed",
                )
                return
        raise ValueError("shutting down")

    def run(self, control, deadline):
        self.group.mkdir()
        self.events = os.open(self.group / "cgroup.events", os.O_RDONLY)
        for name, value in (
            ("memory.max", "268435456"),
            ("memory.swap.max", "0"),
            ("cpu.max", "100000 100000"),
            ("pids.max", "64"),
            ("memory.oom.group", "1"),
        ):
            (self.group / name).write_text(value)
            require((self.group / name).read_text().strip() == value, "missing ceiling")
        self.ipc.mkdir(mode=0o700)
        parent, child = socket.socketpair()
        with parent, child:
            a, b = socket.socketpair()
            with a, b:
                supervisor = self.start("--job-supervisor", [str(self.proxy)], child, a)
                child.close()
                a.close()
                if self.state["engine"] == "yara":
                    worker = self.start("--yara-worker", [], b, b)
                else:
                    worker = self.start(
                        "--av-worker",
                        ["/av/clamd.conf"],
                        subprocess.DEVNULL,
                        subprocess.DEVNULL,
                    )
            parent.sendall(struct.pack("!I", worker))
            self.wait(control, parent, deadline, b"R")
            control.sendall(struct.pack("!I", supervisor))
            audit(self.state, "running")
            self.wait(control, parent, deadline, b"E")

    def drain(self):
        # No further starts can race this point. Never release on failed proof.
        if self.events is None:
            require(not self.children and not self.group.exists(), "unknown group")
            return
        # Also cover a stopped launcher that has not joined the leaf yet.
        for fd in self.handles:
            with contextlib.suppress(ProcessLookupError):
                signal.pidfd_send_signal(fd, signal.SIGKILL)
        # An unreaped direct child cannot have its PID reused. Best-effort
        # termination is still required when acquiring its pidfd failed.
        for child in self.children[len(self.handles) :]:
            with contextlib.suppress(ProcessLookupError):
                os.kill(child.pid, signal.SIGKILL)
        (self.group / "cgroup.kill").write_text("1")
        require(len(self.handles) == len(self.children), "missing process handle")
        for p, fd in zip(self.children, self.handles, strict=True):
            while not select.select([fd], [], [], 2)[0]:
                audit(self.state, "ALERT_pending_exit")
            status = os.waitid(os.P_PIDFD, fd, os.WEXITED | os.WNOWAIT)
            require(status.si_pid == p.pid, "wrong reaped child")
            p.wait(timeout=1)
            os.close(fd)
        end = time.monotonic() + 2
        while not empty(self.events):
            if time.monotonic() >= end:
                audit(self.state, "ALERT_pending_empty")
                end = time.monotonic() + 2
            time.sleep(0.005)
        os.close(self.events)

    def commit(self, *, sole_owner=False):
        self.drain()
        if sole_owner:
            # The service owns only this job. Include non-SIGCHLD children
            # (__WALL) and never certify a job with an unaccounted live child.
            try:
                while True:
                    pid, _ = os.waitpid(-1, os.WNOHANG | 0x40000000)
                    require(pid > 0, "unexpected live child")
                    audit(self.state, "ALERT_unexpected_child")
            except ChildProcessError:
                pass
        store(self.root, self.state | {"occupied": False})
        self.state["occupied"] = False
        details = {
            "children": len(self.children),
            "killed": sum(p.returncode == -signal.SIGKILL for p in self.children),
            "overdue": time.monotonic_ns() >= self.state.get("deadline", 2**64),
        }
        if self.events is not None:
            try:
                for name, key in (("memory", "oom_kill"), ("pids", "max")):
                    raw = (self.group / (name + ".events")).read_text()
                    details[name + "_" + key] = int(
                        dict(line.split() for line in raw.splitlines())[key]
                    )
            except (OSError, KeyError, ValueError):
                audit(self.state, "ALERT_missing_limits")
        audit(self.state, "reaped" if self.children else "never_started", **details)
        try:
            if self.events is not None:
                self.group.rmdir()
            if self.ipc.exists():
                shutil.rmtree(self.ipc)
        except OSError:
            audit(self.state, "ALERT_cleanup_failed")
            raise


def serve(root, state, proxy):
    require(not state["occupied"], "quarantined: outstanding epoch")
    require(stat.S_ISFIFO(os.fstat(1).st_mode), "audit pipe required")
    os.set_blocking(1, False)
    signal.signal(signal.SIGTERM, shutdown)
    signal.signal(signal.SIGINT, shutdown)
    signal.signal(signal.SIGHUP, shutdown)
    ipc = root / "ipc"
    cap_fields = [
        line
        for line in Path("/proc/self/status").read_text().splitlines()
        if line.startswith("Cap")
    ]
    require(
        cap_fields and all(int(line.split()[1], 16) == 0 for line in cap_fields),
        "owner retained capabilities",
    )
    require(
        ipc.is_mount()
        and ipc.stat().st_uid == os.getuid()
        and os.statvfs(ipc).f_blocks * os.statvfs(ipc).f_frsize <= 1 << 20
        and os.statvfs(ipc).f_files <= 64,
        "private bounded IPC required",
    )

    peer = os.pidfd_open(proxy)
    require(
        proxy > 1 and os.stat(f"/proc/{proxy}").st_uid == os.getuid(), "wrong proxy"
    )
    for binary in [root / "pylartes"] + (
        [root / "av/clamd"] if state["engine"] == "clam" else []
    ):
        mode = binary.lstat().st_mode
        require(
            stat.S_ISREG(mode)
            and mode & 0o6022 == 0
            and "security.capability" not in os.listxattr(binary),
            "unsafe executable",
        )
    owner = hashlib.sha256(
        "{tenant}/{generation}/{engine}".format(**state).encode()
    ).digest()
    serial = bytes.fromhex(state["serial"])
    membership = Path("/proc/self/cgroup").read_text().strip()
    require(
        membership.startswith("0::/") and ".." not in membership, "requires cgroup v2"
    )
    base = (Path("/sys/fs/cgroup") / membership[4:]).parent
    require(base.stat().st_uid == os.getuid(), "requires delegated parent")
    path = root / "control"
    path.unlink(missing_ok=True)
    with socket.socket(socket.AF_UNIX) as listener:
        listener.bind(str(path))
        listener.listen(4)
        audit(state, "ready")
        while not stopping:
            ready = select.select([listener, peer], [], [], 0.1)[0]
            if peer in ready or stopping:
                break
            if not ready:
                continue
            s, _ = listener.accept()
            with s:
                s.settimeout(1)
                try:
                    pid, uid, _ = struct.unpack(
                        "iII", s.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12)
                    )
                    op = recv(s, 1)
                    if op == b"H" and uid == os.getuid():
                        s.sendall(b"I" + serial)
                        continue
                    require(
                        pid == proxy
                        and uid == os.getuid()
                        and not select.select([peer], [], [], 0)[0],
                        "unauthorized peer",
                    )
                    if recv(s, 32) != owner:
                        audit(state, "owner_mismatch")
                        continue
                    if op == b"Q":
                        ticket = recv(s, 24)
                        require(
                            ticket[:16] == serial
                            and 0
                            < int.from_bytes(ticket[16:], "big")
                            == state["epoch"],
                            "wrong epoch",
                        )
                        audit(state, "confirmed")
                        s.sendall(b"F" + ticket)
                        continue
                    require(op == b"A", "bad operation")
                    deadline = int.from_bytes(recv(s, 8), "big")
                    require(
                        0 < deadline - time.monotonic_ns() <= 30_000_000_000,
                        "bad deadline",
                    )
                except (OSError, ValueError):
                    audit(state, "refused")
                    continue
                state.update(
                    epoch=state["epoch"] + 1,
                    occupied=True,
                    deadline=deadline,
                    boot=BOOT.read_text().strip(),
                )
                store(root, state)
                audit(state, "reserved")
                ticket = serial + struct.pack("!Q", state["epoch"])
                group = base / ("pylartes-" + ticket.hex())
                job = Job(root, state, group, proxy)
                finished = False
                try:
                    require(not stopping, "stopping")
                    s.sendall(ticket)
                    require(
                        recv(s, 1) == b"G" and time.monotonic_ns() < deadline,
                        "no grant",
                    )
                    job.run(s, deadline)
                    finished = True
                except (OSError, ValueError, subprocess.SubprocessError):
                    audit(state, "cancelled")
                finally:
                    job.commit(sole_owner=True)
                if finished and not stopping:
                    with contextlib.suppress(OSError):
                        s.sendall(b"D" + ticket)


def load_state(root):
    state = json.loads((root / "state").read_text())
    require(
        type(state["occupied"]) is bool
        and state["host"] == HOST.read_text().strip()
        and re.fullmatch("[0-9a-f]{32}", state["host"])
        and re.fullmatch("[0-9a-f]{32}", state["serial"])
        and re.fullmatch(r"[0-9a-f-]{36}", state["boot"])
        and type(state["epoch"]) is int
        and 0 <= state["epoch"] < 2**64 - 1
        and state["engine"] in ("yara", "clam")
        and all(
            re.fullmatch("[a-zA-Z0-9_]{1,48}", state[k])
            for k in ("tenant", "generation")
        ),
        "invalid state",
    )
    return state


def main():
    require(os.getuid() == os.geteuid() != 0, "requires ordinary account")
    os.umask(0o077)
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    signal.signal(signal.SIGCHLD, signal.SIG_DFL)
    parser = argparse.ArgumentParser()
    parser.add_argument("root", type=Path)
    cmd = parser.add_subparsers(dest="action", required=True)
    init = cmd.add_parser("init")
    init.add_argument("tenant")
    init.add_argument("engine", choices=["yara", "clam"])
    init.add_argument("generation")
    cmd.add_parser("serve").add_argument("proxy", type=int)
    cmd.add_parser("recover").add_argument("witness", type=Path)
    cmd.add_parser("health")
    args = parser.parse_args()
    root = args.root.resolve()
    if args.action == "init":
        provision(root, args)
        return
    require(
        root.stat().st_uid == os.getuid() and root.stat().st_mode & 0o077 == 0,
        "unsafe state directory",
    )
    lock = os.open(root, os.O_DIRECTORY)
    if args.action != "health":
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    state = load_state(root)
    if args.action == "health":
        if not state["occupied"]:
            with (
                socket.socket(socket.AF_UNIX) as s,
                contextlib.suppress(OSError, ValueError),
            ):
                s.settimeout(1)
                s.connect(str(root / "control"))
                s.sendall(b"H")
                if recv(s, 17) == b"I" + bytes.fromhex(state["serial"]):
                    report(state, "idle")
                    return
            # Admission may have raced our idle probe. Check the new
            # reservation against its own deadline before raising an alert.
            state = load_state(root)
        if (
            state["occupied"]
            and state["boot"] == BOOT.read_text().strip()
            and time.monotonic_ns() < state["deadline"]
            and (root / "control").is_socket()
        ):
            # A dead owner's stale socket refuses connections.
            with socket.socket(socket.AF_UNIX) as s, contextlib.suppress(OSError):
                s.settimeout(0.1)
                s.connect(str(root / "control"))
                report(state, "busy")
                return
        audit(state, "ALERT_quarantine" if state["occupied"] else "ALERT_unavailable")
        sys.exit(1)
    if args.action == "recover":
        report(state, "recovery_attempt")
        try:
            recover(root, state, args.witness)
        except Exception:
            audit(state, "ALERT_recovery_failed")
            raise
    else:
        try:
            serve(root, state, args.proxy)
            audit(state, "stopped")
            require(not audit_failed, "audit unavailable")
        except Exception:
            audit(
                state, "ALERT_quarantine" if state["occupied"] else "ALERT_unavailable"
            )
            raise


if __name__ == "__main__":
    main()
