"""Disposable Linux process, restart, evidence and policy regressions."""

import concurrent.futures
import contextlib
import hashlib
import json
import os
import signal
import socket
import struct
import subprocess
import sys
import time
import unittest
from pathlib import Path

from custody import (
    BIN,
    OWNER,
    PDF,
    Lab,
    Shard,
    Slot,
    custodian,
    sample,
    stop,
    wait_until,
)
from metrics import export

OWNER_KEY = hashlib.sha256(b"yara/one/yara").digest()
CGROUP = Path("/sys/fs/cgroup")


def channel(slot, frame):
    sock = socket.socket(socket.AF_UNIX)
    try:
        sock.settimeout(3)
        sock.connect(str(slot.slot.socket))
        sock.sendall(frame)
        return sock
    except BaseException:
        sock.close()
        raise


def query(slot, ticket):
    with channel(slot, b"Q" + OWNER_KEY + ticket) as stream:
        return stream.makefile("rb").read(26)


def reserve_job(slot):
    return channel(
        slot, b"A" + OWNER_KEY + struct.pack("!Q", time.monotonic_ns() + 5_000_000_000)
    )


def state(pid):
    return dict(
        line.split(":\t", 1)
        for line in Path(f"/proc/{pid}/status").read_text().splitlines()
        if ":\t" in line
    )


class Deployment(unittest.TestCase):
    def test_generation_and_stale_receipts(self):
        with Lab() as lab:
            slot = Shard(lab)
            with slot.running(proxy=os.getpid()):
                with reserve_job(slot) as s:
                    first = custodian.recv(s, 24)
                self.assertEqual(query(slot, first), b"F" + first)
                with reserve_job(slot) as s:
                    current = custodian.recv(s, 24)
                    s.sendall(b"G")
                    supervisor = int.from_bytes(custodian.recv(s, 4), "big")
                    with channel(slot, b"Q" + OWNER_KEY + current) as pending:
                        pending.settimeout(0.15)
                        with self.assertRaises(TimeoutError):
                            pending.recv(1)
                        self.assertTrue(slot.state()["occupied"])
                        s.close()
                        self.assertEqual(custodian.recv(pending, 25), b"F" + current)
                    self.assertFalse(Path(f"/proc/{supervisor}").exists())
            with slot.running(proxy=os.getpid()):
                for bad in (
                    first,
                    current[:16] + struct.pack("!Q", 3),
                    bytes(16) + current[16:],
                ):
                    self.assertEqual(query(slot, bad), b"")
                for _ in range(2):
                    self.assertEqual(query(slot, current), b"F" + current)
                self.assertEqual(slot.state()["epoch"], 2)
                with (
                    channel(
                        slot, b"Q" + hashlib.sha256(b"yara/two/yara").digest() + current
                    ) as stream,
                    contextlib.suppress(ConnectionResetError),
                ):
                    self.assertFalse(stream.recv(1))
                self.assertFalse(slot.state()["occupied"])

                stop(slot.proc)
                events = [json.loads(line) for line in slot.pipe]
                self.assertIn("owner_mismatch", [v["event"] for v in events])
                self.assertTrue(all("tenant" not in v for v in events))

    def test_process_filter(self):
        # Invalid thread combinations cannot create children even without the filter.
        # EPERM here (instead of EINVAL) verifies both clone rules separately.
        script = """
import ctypes,errno,os,sys,threading
sys.path.insert(0,sys.argv[1])
import restrict
lib=ctypes.CDLL(None,use_errno=True)
restrict.restrict()
for flags in (0x18000,0x800): # CLONE_PARENT|THREAD and SIGHAND without VM
    assert lib.syscall(56,flags,0,0,0,0)==-1 and ctypes.get_errno()==errno.EPERM
assert lib.syscall(435,0,0)==-1 and ctypes.get_errno()==errno.ENOSYS
done=threading.Event()
t=threading.Thread(target=done.set)
t.start()
t.join()
assert done.is_set()
"""
        subprocess.run(
            [
                "unshare",
                "-Urnm",
                "setpriv",
                "--bounding-set=-all",
                "--no-new-privs",
                "/usr/bin/python3",
                "-I",
                "-c",
                script,
                OWNER.parent,
            ],
            check=True,
            timeout=4,
        )

    def test_additional_children(self):
        # Exercise the service-only sweep in a disposable parent.
        script = """
import os,sys,signal
from pathlib import Path
sys.path.insert(0,sys.argv[1])
import custodian
root=Path(sys.argv[2])
job=custodian.Job(root,custodian.load_state(root),root/'absent',os.getpid())
job.state['occupied']=True
custodian.store(root,job.state)
pid=os.fork()
if not pid:
    signal.pause()
    os._exit(0)
try:
    try: job.commit(sole_owner=True)
    except ValueError: pass
    else: raise AssertionError('credited live child')
    assert custodian.load_state(root)['occupied']
finally:
    os.kill(pid,signal.SIGKILL)
    os.waitid(os.P_PID,pid,os.WEXITED|os.WNOWAIT)
job.commit(sole_owner=True)
assert not custodian.load_state(root)['occupied']
try: os.waitpid(pid,os.WNOHANG)
except ChildProcessError: pass
else: raise AssertionError('unreaped child')
"""
        with Lab() as lab:
            slot = Shard(lab)
            r = subprocess.run(
                [sys.executable, "-I", "-c", script, OWNER.parent, slot.root],
                check=True,
                timeout=5,
                stdout=subprocess.PIPE,
            )
            self.assertIn(b"ALERT_unexpected_child", r.stdout)

    def test_same_slot_restart(self):
        with Lab() as lab:
            slot = Shard(lab)
            cfg = slot.slot.bind(lab.config(["yara"], "yara=1\nclam=1", "custodied"))
            serial = slot.state()["serial"]
            for cycle in range(3):
                with lab.proxy(cfg), slot.running(), lab.connect("yara") as client:
                    self.assertEqual(client.request(data=PDF)[0], 200)
                    self.assertEqual(client.request("/yara"), (403, b""))
                    self.assertFalse(slot.state()["occupied"])
                    self.assertEqual(slot.state()["serial"], serial)
                    self.assertEqual(slot.state()["epoch"], 3 * (cycle + 1))
                    slot.proc.kill()
                    slot.proc.wait(3)
                    lab.proc.kill()
                    lab.proc.wait(3)

    def test_loss_during_launch(self):
        # Stop the disposable owner after the supervisor joined but before
        # the second launch. This is a real process loss, with no cleanup handler.
        script = """
import os,sys
from pathlib import Path
sys.path.insert(0,sys.argv.pop(1))
import custodian
start=custodian.Job.start
def interrupt(job,*args):
    start(job,*args)
    (job.root/'leaf').write_text(job.group.name)
    os._exit(67)
custodian.Job.start=interrupt
custodian.main()
"""
        with Lab() as lab:
            slot = Shard(lab)
            slot.command = [sys.executable, "-I", "-c", script, OWNER.parent, slot.root]
            with slot.running(proxy=os.getpid()), reserve_job(slot) as s:
                ticket = custodian.recv(s, 24)
                s.sendall(b"G")
                self.assertEqual(slot.proc.wait(5), 67)
            group = (
                CGROUP / Path("/proc/self/cgroup").read_text().strip()[4:]
            ).parent / ("pylartes-" + ticket.hex())
            self.assertEqual((slot.root / "leaf").read_text(), group.name)
            try:
                wait_until(
                    lambda: "populated 0" in (group / "cgroup.events").read_text()
                )
                slot.command = [sys.executable, "-I", OWNER, slot.root]
                self.refused_restart(slot)
            finally:
                (group / "cgroup.kill").write_text("1")
                wait_until(
                    lambda: "populated 0" in (group / "cgroup.events").read_text()
                )
                group.rmdir()

    def test_interrupted_store(self):
        # A process exit, not a storage power loss. Interrupt real writes at
        # the file sync, rename and directory sync boundaries.
        script = """
import os,sys
from pathlib import Path
sys.path.insert(0,sys.argv[1])
import custodian
root=Path(sys.argv[2])
old=custodian.load_state(root)
real=os.fsync
n=0
def sync(fd):
    global n
    n+=1
    if n==1 and sys.argv[3]=="file": os._exit(71)
    real(fd)
    if n==1 and sys.argv[3]=="rename": os._exit(71)
    if n==2: os._exit(72)
os.fsync=sync
replace=os.replace
def swap(*args,**kwargs):
    replace(*args,**kwargs)
    if sys.argv[3]=="directory": os._exit(71)
os.replace=swap
custodian.store(root, old | {"occupied":False})
"""
        for phase in ("file", "rename", "directory", "done"):
            with self.subTest(phase=phase), Lab() as lab:
                slot = Shard(lab)
                occupied = slot.state() | {
                    "epoch": 1,
                    "occupied": True,
                    "deadline": time.monotonic_ns(),
                }
                custodian.store(slot.root, occupied)
                result = subprocess.run(
                    [
                        sys.executable,
                        "-I",
                        "-c",
                        script,
                        OWNER.parent,
                        slot.root,
                        phase,
                    ],
                    timeout=5,
                    check=False,
                )
                self.assertEqual(result.returncode, 72 if phase == "done" else 71)
                held = phase in ("file", "rename")
                self.assertEqual(slot.state(), occupied | {"occupied": held})
                if held:
                    self.refused_restart(slot)
                else:
                    with slot.running(proxy=os.getpid()), reserve_job(slot) as stream:
                        self.assertEqual(
                            custodian.recv(stream, 24)[16:], struct.pack("!Q", 2)
                        )

    def refused_restart(self, slot):
        for _ in range(2):
            r = subprocess.run(
                [
                    "sh",
                    OWNER.with_name("serve.sh"),
                    slot.root,
                    *slot.command,
                    "serve",
                    str(os.getpid()),
                ],
                capture_output=True,
                check=False,
                timeout=5,
            )
            self.assertNotEqual(r.returncode, 0)
            self.assertIn(b"ALERT_quarantine", r.stdout)
            self.assertTrue(slot.state()["occupied"])

    def test_privileges_and_worker_loss(self):
        for av in (False, True):
            with self.subTest(av=av):
                self.loss(av, "worker")

    def test_repeated_proxy_crash(self):
        for _ in range(3):
            self.loss(False, "proxy")

    def test_owner_and_proxy_crash(self):
        self.loss(True, "both")

    def loss(self, av, fault):
        with Lab(av) as lab:
            name = "av" if av else "yara"
            if av:
                stop(lab.daemon)
            slot = Shard(lab, name, av)
            cfg = slot.slot.bind(
                lab.config([name], "yara=1\nclam=1\nscan_ms=5000", "custodied")
            )

            def request():
                with lab.connect(name) as client:
                    return client.request(data=PDF)

            with (
                lab.proxy(cfg),
                slot.running(barrier=True),
                concurrent.futures.ThreadPoolExecutor(1) as pool,
            ):
                future = pool.submit(request)
                owner = slot.proc
                wait_until(lambda: state(owner.pid)["State"].startswith("T"))
                supervisor, worker = json.loads((slot.root / "children").read_text())
                group = CGROUP / Path(f"/proc/{worker}/cgroup").read_text().strip()[4:]
                self.assertEqual(
                    set((group / "cgroup.procs").read_text().split()),
                    {str(supervisor), str(worker)},
                )
                self.assertEqual(group.stat().st_uid, os.getuid())
                for key, value in {
                    "memory.max": "268435456",
                    "memory.swap.max": "0",
                    "cpu.max": "100000 100000",
                    "pids.max": "64",
                    "memory.oom.group": "1",
                }.items():
                    self.assertEqual((group / key).read_text().strip(), value)
                for pid in (owner.pid, supervisor, worker):
                    status = state(pid)
                    for key in ("CapEff", "CapBnd", "CapAmb", "CapPrm", "CapInh"):
                        self.assertEqual(int(status[key], 16), 0)
                    self.assertEqual(status["NoNewPrivs"], "1")
                    self.assertEqual(int(status["Uid"].split()[1]), os.getuid())
                    self.assertEqual(int(status["Gid"].split()[1]), os.getgid())
                    for ns in ("pid", "mnt", "user", "net"):
                        shared = ns == "pid" or (pid == owner.pid and ns == "net")
                        self.assertEqual(
                            os.path.samefile(
                                f"/proc/self/ns/{ns}", f"/proc/{pid}/ns/{ns}"
                            ),
                            shared,
                        )
                    if pid != owner.pid:
                        self.assertEqual(status["Seccomp"], "2")
                        root = Path(f"/proc/{pid}/root")
                        self.assertTrue((root / "bin/pylartes").is_file())
                        self.assertTrue(os.statvfs(root).f_flag & os.ST_RDONLY)
                        self.assertTrue(os.statvfs(root / "tmp").f_flag & os.ST_NOEXEC)
                        self.assertLessEqual(
                            os.statvfs(root / "tmp").f_blocks
                            * os.statvfs(root / "tmp").f_frsize,
                            64 << 20,
                        )
                        for path in ("proc", "sys", "run/control", "state", "etc"):
                            self.assertFalse((root / path).exists())
                self.assertEqual(slot.slot.socket.stat().st_mode & 0o077, 0)
                if fault == "worker":
                    os.kill(worker, signal.SIGKILL)
                    owner.send_signal(signal.SIGCONT)
                    self.assertIn(future.result(6), [(503, b""), (504, b"")])
                    wait_until(lambda: not slot.state()["occupied"])
                else:
                    lab.proc.kill()
                    lab.proc.wait(3)
                    with self.assertRaises(OSError):
                        future.result(3)
                    if fault == "both":
                        owner.kill()
                    else:
                        owner.send_signal(signal.SIGCONT)
                    owner.wait(4)
                self.assertFalse(lab.origin.received)
                if fault == "both":
                    try:
                        wait_until(
                            lambda: (
                                "populated 0" in (group / "cgroup.events").read_text()
                            )
                        )
                        self.refused_restart(slot)
                    finally:
                        (group / "cgroup.kill").write_text("1")
                        wait_until(
                            lambda: (
                                "populated 0" in (group / "cgroup.events").read_text()
                            )
                        )
                        group.rmdir()
                else:
                    wait_until(lambda: not group.exists())
                    self.assertFalse(slot.state()["occupied"])
                    for pid in (supervisor, worker):
                        self.assertFalse(Path(f"/proc/{pid}").exists())
            with lab.proxy(cfg):
                if fault == "both":
                    self.assertEqual(request(), (503, b""))
                    self.assertTrue(slot.state()["occupied"])
                    return
                with slot.running():
                    self.assertEqual(request()[0], 200)
                    self.assertEqual(slot.state()["epoch"], 3)
                    with lab.connect(name) as c:
                        self.assertEqual(
                            c.request("/virus" if av else "/yara"), (403, b"")
                        )

    def test_profile_rejection(self):
        with Lab() as lab:
            for mode in ("required", "custodied"):
                for name in ("av", "yara"):
                    cfg = lab.config([name], "", mode)
                    for body in [cfg, cfg.replace('isolation="required"', "")]:
                        r = subprocess.run(
                            [BIN, lab.write(body)],
                            capture_output=True,
                            timeout=3,
                            check=False,
                        )
                        self.assertNotEqual(r.returncode, 0)
                        self.assertIn(
                            b"shared scanner"
                            if name == "av"
                            else b"supervised scanner",
                            r.stderr,
                        )

    def test_no_reload_downgrade(self):
        with Lab() as lab:
            slot = Slot(lab, "yara")
            for mode in ("required", "custodied"):
                cfg = slot.bind(lab.config(["yara"], "yara=1\nclam=1", mode))
                with lab.proxy(cfg):
                    modes = [
                        "preview",
                        "required" if mode == "custodied" else "custodied",
                    ]
                    for i, other in enumerate(modes, 1):
                        lab.write(cfg.replace(mode, other))
                        lab.proc.send_signal(signal.SIGHUP)
                        wait_until(
                            lambda i=i: sample(lab)["counts"]["reload_failed"] == i
                        )
                        s = sample(lab)
                        self.assertEqual(s["isolation"], mode)
                        self.assertIn(
                            f'pylartes_isolation_info{{mode="{mode}"}} 1',
                            list(export(s)),
                        )
                        with lab.connect("yara") as c:
                            self.assertEqual(c.request(data=PDF), (503, b""))
                        self.assertFalse(lab.origin.received)


if __name__ == "__main__":
    unittest.main(verbosity=2)
