"""Disposable Linux tests for the controlled one-job profile."""

import concurrent.futures
import contextlib
import hashlib
import json
import os
import select
import shutil
import signal
import socket
import struct
import subprocess
import sys
import time
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from workers import BIN, PDF, Lab, Slot, sample, stop, wait_until

OWNER = BIN.parents[2] / "deploy/m0/custodian.py"


sys.path.insert(0, str(OWNER.parent))
import custodian
from tenants import LIMITS, reserve


def controlled_owner():
    # Stop only test processes. Freeze the worker before dispatch and the
    # parent immediately after dispatch, leaving proof deliberately unavailable.
    original = custodian.Job.wait

    def barrier(job, control, setup, deadline, expected):
        if job.state["epoch"] == 1:
            if expected == b"E":
                os.kill(os.getpid(), signal.SIGSTOP)
            else:
                original(job, control, setup, deadline, expected)
                os.kill(job.children[1].pid, signal.SIGSTOP)
                (job.root / "children").write_text(
                    json.dumps([p.pid for p in job.children])
                )
                return
        original(job, control, setup, deadline, expected)

    with patch.object(custodian.Job, "wait", barrier):
        custodian.main()


class Shard:
    def __init__(self, lab, name="yara", av=False):
        self.lab, self.name = lab, name
        self.engine = "clam" if av else "yara"
        root = self.root = lab.tmp / (name + self.engine)
        self.command = [sys.executable, "-I", OWNER, root]
        provision = subprocess.run(
            [*self.command, "init", name, self.engine, "one"],
            stdout=subprocess.PIPE,
            check=True,
        )
        assert json.loads(provision.stdout)["event"] == "provisioned"
        shutil.copy(BIN, root / "pylartes")
        (root / "pylartes").chmod(0o500)
        self.slot = Slot(lab, name, av=av, deadline=3000)
        self.slot.socket = root / "control"
        (root / "slot.toml").write_text(
            self.slot.conf.read_text()
            .replace(str(lab.tmp / (name + self.engine + ".sock")), "/run/data")
            .replace(str(lab.socket_path), "/run/clam")
        )
        if av:
            avdir = root / "av"
            avdir.mkdir()
            clamd = Path(shutil.which("clamd"))
            shutil.copy(clamd, avdir)
            for lib in (clamd.parent.parent / "lib/x86_64-linux-gnu").glob("lib*.so.*"):
                if lib.name.startswith(("libclamav.", "libmspack.")):
                    shutil.copy(lib, avdir)
            shutil.copytree(lab.tmp / "db", avdir / "db")
            (avdir / "clamd.conf").write_text(
                (lab.tmp / "clamd.conf")
                .read_text()
                .replace(str(lab.tmp / "db"), "/av/db")
                .replace(str(lab.socket_path), "/run/clam")
            )

    def state(self):
        return json.loads((self.root / "state").read_text())

    @contextlib.contextmanager
    def running(self, barrier=False, proxy=None):
        path = self.root / "audit"
        with path.open("w") as log:
            cmd = (
                [sys.executable, __file__, "--barrier", self.root]
                if barrier
                else self.command
            )
            proc = self.proc = subprocess.Popen(
                [
                    "/bin/sh",
                    OWNER.with_name("serve.sh"),
                    self.root,
                    *cmd,
                    "serve",
                    str(proxy or self.lab.proc.pid),
                ],
                stdout=subprocess.PIPE,
                stderr=log,
            )
            try:
                pipe = self.pipe = proc.stdout
                assert select.select([self.pipe], [], [], 4)[0], (
                    "owner readiness timeout"
                )
                assert b'"ready"' in self.pipe.readline(), path.read_text()
                yield self
            finally:
                if sys.exc_info()[0]:
                    print(path.read_text()[-1600:])
                if proc.poll() is None:
                    proc.send_signal(signal.SIGCONT)
                stop(proc)
                pipe.close()


class Custody(unittest.TestCase):
    def test_control_authority(self):
        with Lab() as lab:
            slot = Shard(lab)
            with slot.running(proxy=os.getpid()):
                identity = hashlib.sha256(b"yara/one/yara").digest()

                def attempt(frame):
                    with socket.socket(socket.AF_UNIX) as s:
                        s.settimeout(2)
                        s.connect(str(slot.slot.socket))
                        with contextlib.suppress(ConnectionError):
                            s.sendall(frame)
                            self.assertFalse(s.recv(64))

                end = struct.pack("!Q", time.monotonic_ns() + 1_000_000_000)
                for wrong in (b"other/one/yara", b"yara/two/yara", b"yara/one/clam"):
                    attempt(b"A" + hashlib.sha256(wrong).digest() + end)
                attempt(b"Q" + identity + b"X" * 24)
                self.assertEqual(slot.state()["epoch"], 0)
                with socket.socket(socket.AF_UNIX) as s:
                    s.settimeout(2)
                    s.connect(str(slot.slot.socket))
                    s.sendall(b"A" + identity + end)
                    self.assertEqual(len(s.recv(24)), 24)
                wait_until(lambda: not slot.state()["occupied"])
                self.assertEqual(slot.state()["epoch"], 1)

    def test_restart_witness(self):
        with Lab() as lab:
            slot = Shard(lab)
            state = slot.state() | {"occupied": True, "epoch": 7}
            boot = "12345678-1234-1234-1234-123456789012"
            receipt = {k: v for k, v in state.items() if k != "occupied"}
            receipt.update(new_boot=boot, action="confirmed-power-cycle")
            check = custodian.restart_proof
            self.assertTrue(check(state, receipt, state["host"], boot))
            for k in receipt:
                self.assertFalse(
                    check(state, receipt | {k: "different"}, state["host"], boot)
                )
            self.assertFalse(check(state, receipt, "other", boot))
            self.assertFalse(check(state, receipt, state["host"], state["boot"]))
            self.assertFalse(
                check(state | {"occupied": False}, receipt, state["host"], boot)
            )
            fake = slot.root / "receipt"
            fake.write_text(json.dumps(receipt))
            fake.chmod(0o400)
            with self.assertRaises(ValueError):
                custodian.recover(slot.root, state, fake)

            # Simulate the platform inputs only. Exercise real persistence
            # and replay rejection without a reboot or elevated privileges.
            custodian.store(slot.root, state)
            kernel = slot.root / "simulated-boot"
            kernel.write_text(boot)
            info = fake.stat()
            authority = SimpleNamespace(
                st_uid=0, st_mode=info.st_mode, st_size=info.st_size
            )
            with (
                patch.object(custodian, "BOOT", kernel),
                patch.object(os, "fstat", return_value=authority),
            ):
                custodian.recover(slot.root, slot.state(), fake)
                self.assertEqual(
                    slot.state(), state | {"occupied": False, "boot": boot}
                )
                with self.assertRaises(ValueError):
                    custodian.recover(slot.root, slot.state(), fake)

    def loss(self, av, lose_custodian=False):
        with Lab(av) as lab:
            if av:
                stop(lab.daemon)
            name = "av" if av else "yara"
            shard = Shard(lab, name, av)
            limits = "yara=1\nclam=1\nscan_ms=1200\nqueue_ms=50"
            config = shard.slot.bind(lab.config([name], limits, "custodied"))
            with (
                lab.proxy(config),
                shard.running(barrier=True),
                concurrent.futures.ThreadPoolExecutor(1) as pool,
            ):

                def request():
                    with lab.connect(name) as client:
                        return client.request(data=PDF)

                before = len(lab.origin.received)
                future = pool.submit(request)
                proc = shard.proc

                def stopped():
                    stat = Path(f"/proc/{proc.pid}/stat").read_text()
                    return stat.rpartition(")")[2].split()[0] == "T"

                wait_until(stopped)
                supervisor, worker = json.loads((shard.root / "children").read_text())
                group = (
                    Path("/sys/fs/cgroup")
                    / Path(f"/proc/{worker}/cgroup").read_text().strip()[4:]
                )
                self.assertTrue(group.name.startswith("pylartes-"))
                for pid in (supervisor, worker):
                    fields = Path(f"/proc/{pid}/status").read_text().splitlines()
                    for field in ("CapEff", "CapBnd", "CapPrm"):
                        self.assertIn(field + ":\t" + "0" * 16, fields)
                    self.assertIn("NoNewPrivs:\t1", fields)
                    self.assertIn("Seccomp:\t2", fields)
                    self.assertFalse(Path(f"/proc/{pid}/root/proc/self").exists())
                try:
                    if lose_custodian:
                        proc.kill()
                        proc.wait(2)
                    else:
                        os.kill(supervisor, signal.SIGKILL)
                    self.assertIn(future.result(3), [(503, b""), (504, b"")])
                    gauges = wait_until(
                        lambda: (
                            g
                            if (g := sample(lab)["gauges"])["scanner_degraded"]
                            else None
                        )
                    )
                    self.assertEqual(gauges[shard.engine + "_quarantined"], 1)
                    self.assertEqual(gauges[shard.engine + "_overdue"], 1)
                    self.assertEqual(gauges[shard.engine + "_occupied"], 1)
                    self.assertEqual(request(), (503, b""))
                    self.assertEqual(len(lab.origin.received), before)
                    self.assertTrue(shard.state()["occupied"])
                    self.assertEqual(shard.state()["epoch"], 1)
                    lab.write(
                        config.replace(str(shard.slot.socket), str(shard.root / "new"))
                    )
                    lab.proc.send_signal(signal.SIGHUP)
                    wait_until(lambda: sample(lab)["counts"]["reload_failed"])
                    self.assertEqual(request(), (503, b""))
                    if lose_custodian:
                        wait_until(
                            lambda: (
                                "populated 0" in (group / "cgroup.events").read_text()
                            )
                        )
                        for cmd in [["health"], ["serve", str(lab.proc.pid)]]:
                            check = subprocess.run(
                                [*shard.command, *cmd],
                                check=False,
                                capture_output=True,
                                timeout=3,
                            )
                            self.assertNotEqual(check.returncode, 0)
                        self.assertTrue(shard.state()["occupied"])
                        self.assertEqual(request(), (503, b""))
                        return
                    self.assertTrue(Path(f"/proc/{worker}").exists())
                    proc.send_signal(signal.SIGCONT)
                    wait_until(lambda: not sample(lab)["gauges"]["scanner_degraded"])
                    self.assertFalse(group.exists())
                    self.assertFalse(Path(f"/proc/{worker}").exists())
                    self.assertEqual(request()[0], 200)
                finally:
                    if lose_custodian and group.exists():
                        (group / "cgroup.kill").write_text("1")
                        wait_until(
                            lambda: (
                                "populated 0" in (group / "cgroup.events").read_text()
                            )
                        )
                        group.rmdir()

    def test_supervisor_loss(self):
        for av in (False, True):
            with self.subTest(av=av):
                self.loss(av)

    def test_custodian_loss(self):
        for av in (False, True):
            with self.subTest(av=av):
                self.loss(av, True)

    def test_two_tenants(self):
        with Lab() as lab:
            a, b = Shard(lab), Shard(lab, "unknown")
            config = lab.config(["yara", "unknown"], LIMITS, "custodied")
            for shard in (a, b):
                config = reserve(shard.slot.bind(config), shard.name)
            with lab.proxy(config), a.running(), b.running():
                # Same host UID, different PID. Never accept its controls.
                with socket.socket(socket.AF_UNIX) as s:
                    s.connect(str(a.slot.socket))
                    with contextlib.suppress(ConnectionError):
                        s.sendall(
                            b"A"
                            + hashlib.sha256(b"yara/one/yara").digest()
                            + struct.pack("!Q", time.monotonic_ns() + 1_000_000_000)
                        )
                        self.assertFalse(s.recv(24))
                with lab.connect("unknown") as client:
                    self.assertEqual(client.request(data=PDF)[0], 200)
                self.assertEqual(a.state()["epoch"], 0)
                self.assertGreater(b.state()["epoch"], 0)

    def exercise(self, av):
        with Lab(av) as lab:
            if av:
                stop(lab.daemon)
            name = "av" if av else "yara"
            slot = Shard(lab, name, av)
            config = slot.slot.bind(lab.config([name], "yara=1\nclam=1", "custodied"))
            with lab.proxy(config), slot.running(), lab.connect(name) as client:
                self.assertEqual(client.request(data=PDF)[0], 200)
                self.assertEqual(slot.state()["epoch"], 2)
                self.assertFalse(slot.state()["occupied"])
                self.assertEqual(
                    client.request("/virus" if av else "/yara"), (403, b"")
                )

    def test_timeout_keeps_other_tenant_available(self):
        with Lab() as lab:
            a, b = Shard(lab), Shard(lab, "unknown")
            config = lab.config(["yara", "unknown"], LIMITS, "custodied")
            for shard in (a, b):
                config = reserve(shard.slot.bind(config), shard.name)
            with lab.proxy(config), a.running(barrier=True), b.running():
                with lab.connect("yara") as client:
                    self.assertEqual(client.request(data=PDF), (504, b""))
                self.assertTrue(a.state()["occupied"])
                wait_until(lambda: sample(lab)["gauges"]["yara_quarantined"] == 1)
                health = subprocess.run(
                    [*a.command, "health"], check=False, capture_output=True, timeout=3
                )
                self.assertEqual(health.returncode, 1)
                self.assertIn(b"ALERT_quarantine", health.stdout)
                with lab.connect("unknown") as client:
                    self.assertEqual(client.request(data=PDF)[0], 200)
                self.assertEqual(a.state()["epoch"], 1)
                a.proc.send_signal(signal.SIGCONT)
                wait_until(lambda: not sample(lab)["gauges"]["scanner_degraded"])
                self.assertEqual(sample(lab)["counts"]["yara_slot"]["recovered"], 1)
                with lab.connect("yara") as client:
                    self.assertEqual(client.request(data=PDF)[0], 200)

    def test_combined_tls(self):
        with Lab(True) as lab:
            stop(lab.daemon)
            name = "tls_both"
            a, b = Shard(lab, name), Shard(lab, name, True)
            config = a.slot.bind(
                lab.config([name], "yara=1\nclam=1", "custodied")
            ).replace(
                f'yara="{a.slot.socket}"',
                f'yara="{a.slot.socket}",clam="{b.slot.socket}"',
            )
            with lab.proxy(config), a.running(), b.running():
                for path, status in (("/clean", 200), ("/virus", 403), ("/yara", 403)):
                    with lab.connect(name) as client:
                        self.assertEqual(client.request(path, data=PDF)[0], status)
                self.assertFalse(a.state()["occupied"])
                self.assertFalse(b.state()["occupied"])

    def test_partial_launch_reaped(self):
        with Lab() as lab:
            slot = Shard(lab)
            group = (
                Path("/sys/fs/cgroup")
                / Path("/proc/self/cgroup").read_text().strip()[4:]
            ).parent / ("pylartes-test-" + slot.state()["serial"])
            job = custodian.Job(slot.root, slot.state(), group, os.getpid())
            start = job.start

            def fail_worker(role, *args):
                if role == "--yara-worker":
                    raise OSError("injected worker creation failure")
                return start(role, *args)

            with patch.object(job, "start", fail_worker):
                try:
                    with self.assertRaisesRegex(OSError, "injected"):
                        job.run(None, time.monotonic_ns() + 2_000_000_000)
                    self.assertEqual(len(job.children), 1)
                finally:
                    job.commit()
            self.assertIsNotNone(job.children[0].returncode)
            self.assertFalse(group.exists())

    def test_missing_proof_holds_reservation(self):
        for fault in ("pidfd", "durable", "empty", "wait"):
            with self.subTest(fault=fault), Lab() as lab:
                slot = Shard(lab)
                state = slot.state() | {"epoch": 1, "occupied": True}
                custodian.store(slot.root, state)
                group = (
                    Path("/sys/fs/cgroup")
                    / Path("/proc/self/cgroup").read_text().strip()[4:]
                ).parent / ("pylartes-test-" + state["serial"])
                job = custodian.Job(slot.root, state, group, os.getpid())
                # Stop after supervisor creation, before the second child.
                start = job.start

                def partial(role, *args, start=start):
                    if role == "--yara-worker":
                        raise OSError("worker uncreated")
                    return start(role, *args)

                try:
                    with contextlib.ExitStack() as stack:
                        stack.enter_context(patch.object(job, "start", partial))
                        if fault == "pidfd":
                            stack.enter_context(
                                patch.object(
                                    os, "pidfd_open", side_effect=OSError("injected")
                                )
                            )
                        with self.assertRaises(OSError):
                            job.run(None, time.monotonic_ns() + 2_000_000_000)
                    self.assertEqual(len(job.children), 1)
                    with contextlib.ExitStack() as stack:
                        if fault != "pidfd":
                            mod, method = {
                                "durable": (custodian, "store"),
                                "empty": (custodian, "empty"),
                                "wait": (os, "waitid"),
                            }[fault]
                            stack.enter_context(
                                patch.object(
                                    mod, method, side_effect=OSError("injected")
                                )
                            )
                        with self.assertRaises((OSError, ValueError)):
                            job.commit()
                    self.assertTrue(slot.state()["occupied"])
                    self.assertTrue(job.state["occupied"])
                    self.assertTrue(group.exists())
                    job.children[0].wait(timeout=2)
                finally:
                    # Destroy only this disposable fixture after the assertion.
                    for child in job.children:
                        stop(child)
                    # Only close descriptors still owned at the injected fault.
                    if fault == "wait":
                        for fd in job.handles:
                            os.close(fd)
                    if fault != "durable" and job.events is not None:
                        os.close(job.events)
                    if group.exists():
                        (group / "cgroup.kill").write_text("1")
                        wait_until(
                            lambda group=group: (
                                "populated 0" in (group / "cgroup.events").read_text()
                            )
                        )
                        group.rmdir()

    def test_signal_boundary(self):
        # A harmless existence check succeeds outside and is denied inside.
        os.kill(os.getpid(), 0)
        script = """
import os, resource, sys
sys.path.insert(0, sys.argv[1])
import restrict
peer = os.getppid()
limits = resource.prlimit(peer, resource.RLIMIT_NOFILE)
priority = os.getpriority(os.PRIO_PROCESS, peer)
affinity = os.sched_getaffinity(peer)
restrict.restrict()
resource.prlimit(0, resource.RLIMIT_NOFILE)
for call in (
    lambda: os.kill(peer, 0),
    lambda: resource.prlimit(peer, resource.RLIMIT_NOFILE, limits),
    lambda: os.setpriority(os.PRIO_PROCESS, peer, priority),
    lambda: os.sched_setaffinity(peer, affinity),
):
    try:
        call()
    except PermissionError:
        continue
    sys.exit("unexpected access to peer")
"""
        subprocess.run(
            ["/usr/bin/python3", "-I", "-c", script, OWNER.parent], check=True
        )

    def test_command_audit_failure(self):
        with Lab() as lab:
            slot = Shard(lab)
            with slot.running(proxy=os.getpid()), open("/dev/full", "wb") as full:
                check = subprocess.run(
                    [*slot.command, "health"],
                    stdout=full,
                    stderr=subprocess.PIPE,
                    check=False,
                    timeout=3,
                )
                self.assertNotEqual(check.returncode, 0)
                self.assertIn(b"audit unavailable", check.stderr)

    def test_health_racing_admission(self):
        with Lab() as lab, socket.socket(socket.AF_UNIX) as listener:
            slot = Shard(lab)
            listener.bind(str(slot.slot.socket))
            listener.listen(2)
            listener.settimeout(3)
            with subprocess.Popen(
                [*slot.command, "health"], stdout=subprocess.PIPE
            ) as check:
                conn, _ = listener.accept()
                with conn:
                    conn.settimeout(2)
                    self.assertEqual(conn.recv(1), b"H")
                    # A job has started since health read the idle snapshot.
                    custodian.store(
                        slot.root,
                        slot.state()
                        | {
                            "occupied": True,
                            "epoch": 1,
                            "deadline": time.monotonic_ns() + 3_000_000_000,
                        },
                    )
                output, _ = check.communicate(timeout=3)
                self.assertEqual(check.returncode, 0)
                self.assertEqual(json.loads(output)["event"], "busy")

    def test_stalled_idle_owner(self):
        with Lab() as lab:
            slot = Shard(lab)
            with slot.running(proxy=os.getpid()):

                def health():
                    return subprocess.run(
                        [*slot.command, "health"],
                        check=False,
                        capture_output=True,
                        timeout=3,
                    ).returncode

                self.assertEqual(health(), 0)
                slot.proc.send_signal(signal.SIGSTOP)
                self.assertEqual(health(), 1)
                slot.proc.send_signal(signal.SIGCONT)

    def test_audit_loss_before_launch(self):
        for full in (False, True):
            with self.subTest(full=full), Lab() as lab:
                self.audit_unavailable(Shard(lab), full)

    def audit_unavailable(self, slot, full):
        with slot.running(proxy=os.getpid()):
            if full:
                fd = os.open(
                    f"/proc/self/fd/{slot.pipe.fileno()}", os.O_WRONLY | os.O_NONBLOCK
                )
                try:
                    with self.assertRaises(BlockingIOError):
                        while True:
                            os.write(fd, b"x" * 4096)
                finally:
                    os.close(fd)
            else:
                slot.pipe.close()
            with socket.socket(socket.AF_UNIX) as s:
                s.settimeout(3)
                s.connect(str(slot.slot.socket))
                s.sendall(
                    b"A"
                    + hashlib.sha256(b"yara/one/yara").digest()
                    + struct.pack("!Q", time.monotonic_ns() + 2_000_000_000)
                )
                self.assertFalse(s.recv(24))
            self.assertNotEqual(slot.proc.wait(3), 0)
            self.assertEqual(slot.state()["epoch"], 1)
            self.assertFalse(slot.state()["occupied"])

    def test_active_stop(self):
        for case in ("term", "int", "hup", "collector"):
            with self.subTest(case=case), Lab() as lab:
                slot = Shard(lab)
                cfg = slot.slot.bind(
                    lab.config(["yara"], "yara=1\nclam=1\nscan_ms=2500", "custodied")
                )
                with (
                    lab.proxy(cfg),
                    slot.running(barrier=True),
                    concurrent.futures.ThreadPoolExecutor(1) as pool,
                ):

                    def request():
                        with lab.connect("yara") as client:
                            return client.request(data=PDF)

                    future = pool.submit(request)
                    proc = slot.proc
                    wait_until(
                        lambda proc=proc: (
                            Path(f"/proc/{proc.pid}/stat")
                            .read_text()
                            .rpartition(")")[2]
                            .split()[0]
                            == "T"
                        )
                    )
                    supervisor, worker = json.loads(
                        (slot.root / "children").read_text()
                    )
                    if case == "collector":
                        slot.pipe.close()
                        os.kill(supervisor, signal.SIGKILL)
                    else:
                        proc.send_signal(
                            {
                                "term": signal.SIGTERM,
                                "int": signal.SIGINT,
                                "hup": signal.SIGHUP,
                            }[case]
                        )
                    proc.send_signal(signal.SIGCONT)
                    self.assertIn(future.result(4), [(503, b""), (504, b"")])
                    self.assertEqual(proc.wait(3), 1 if case == "collector" else 0)
                    self.assertFalse(slot.state()["occupied"])
                    for pid in (supervisor, worker):
                        self.assertFalse(Path(f"/proc/{pid}").exists())
                    with slot.running(proxy=lab.proc.pid):
                        wait_until(lambda: not sample(lab)["gauges"]["yara_occupied"])
                        self.assertEqual(request()[0], 200)

    def test_yara(self):
        self.exercise(False)

    def test_av(self):
        self.exercise(True)


if __name__ == "__main__":
    if sys.argv[1:2] == ["--barrier"]:
        del sys.argv[1]
        controlled_owner()
    elif sys.argv[1:] == ["--stress"]:

        def repeat(av):
            for _ in range(100):
                Custody().loss(av)
            print(f"100 supervisor losses and recoveries passed (av={av})", flush=True)

        with concurrent.futures.ThreadPoolExecutor(2) as pool:
            list(pool.map(repeat, [False, True]))
    else:
        unittest.main(verbosity=2)
