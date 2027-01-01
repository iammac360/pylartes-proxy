"""Linux-only owned scanner lifecycle tests, using disposable loopback fixtures."""

import concurrent.futures
import contextlib
import hashlib
import json
import os
import re
import signal
import socket
import struct
import subprocess
import sys
import time
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "bench"))
from lab import BIN, FILES, PDF, YARA, Lab, stop, wait_until
from run import sample


class Slot:
    def __init__(self, lab, name, *, av=False, generation="one", deadline=250):
        self.name = name
        self.engine = "clam" if av else "yara"
        self.socket = lab.tmp / (name + self.engine + ".sock")
        self.log = self.socket.with_suffix(".log")
        self.conf = self.socket.with_suffix(".toml")
        self.conf.write_text(
            f'socket="{self.socket}"\nproxy_uid={os.getuid()}\ntenant="{name}"\n'
            f'generation="{generation}"\nscan_ms={deadline}\nbody_bytes=2097152\n'
            + (
                f'clamd_config="{lab.tmp}/clamd.conf"\n'
                f'clam={{socket="{lab.socket_path}",version="{lab.av_version}"}}\n'
                if av
                else f'rule=[{{id="fixture",pattern="{YARA.decode()}",severity=7}}]\n'
            )
        )

    def bind(self, config):
        marker = f'name="{self.name}"\n'
        assert config.count(marker) == 1
        return config.replace(
            marker,
            marker
            + f'workers={{uid={os.getuid()},generation="one",{self.engine}="{self.socket}"}}\n',
        )

    def ready(self, old=None):
        def current():
            if self.proc.poll() is not None:
                raise RuntimeError(self.log.read_text())
            matches = re.findall(r"slot ready pid=(\d+)", self.log.read_text())
            if matches and int(matches[-1]) != old:
                return int(matches[-1])

        return wait_until(current, seconds=6)

    @contextlib.contextmanager
    def running(self):
        with self.log.open("w") as log:
            self.proc = subprocess.Popen([BIN, "--slot", self.conf], stderr=log)
            try:
                self.ready()
                yield self
            finally:
                stop(self.proc)
                for pid in re.findall(r"slot ready pid=(\d+)", self.log.read_text()):
                    assert not Path("/proc", pid).exists(), "worker not reaped"
                assert not self.socket.exists(), "listener leaked"


def observed(lab, engine="yara"):
    """Slot counters with the number of releases and recoveries."""
    state = sample(lab)
    counts = state["counts"]
    return {k: v for k, v in counts[f"{engine}_slot"].items() if v} | {
        k: n
        for k in ("release", "recovery")
        if (n := sum(counts[f"{engine}_{k}"]["bins"]))
    }, state["gauges"][f"{engine}_overdue"]


class Workers(unittest.TestCase):
    def attempt(self, lab, name, status):
        with lab.connect(name) as client:
            self.assertEqual(
                client.request(data=PDF),
                (status, FILES["/clean"] if status == 200 else b""),
            )

    def exercise(self, av):
        name = "av" if av else "yara"
        with Lab(av) as lab:
            if av:
                # Reuse only the synthetic database and foreground configuration.
                stop(lab.daemon)
            slot = Slot(lab, name, av=av)
            config = slot.bind(lab.config([name], "scan_ms=250", "required"))
            with slot.running(), lab.proxy(config):
                failures = [signal.SIGSTOP, signal.SIGKILL, signal.SIGSTOP]
                if "--stress" in sys.argv:
                    failures = [signal.SIGSTOP, signal.SIGKILL] * 50
                recoveries = []
                for sig in failures:
                    pid = slot.ready()
                    before = len(lab.origin.received)
                    os.kill(pid, sig)
                    self.attempt(lab, name, 504 if sig == signal.SIGSTOP else 503)
                    start = time.monotonic()
                    slot.ready(pid)
                    self.assertFalse(Path(f"/proc/{pid}").exists())
                    self.assertEqual(len(lab.origin.received), before)
                    self.assertEqual(sample(lab)["gauges"]["buffered_bytes"], 0)
                    self.attempt(lab, name, 200)
                    recoveries.append(time.monotonic() - start)
                    with lab.connect(name) as client:
                        self.assertEqual(
                            client.request("/virus" if av else "/yara"), (403, b"")
                        )
                counts, held = observed(lab, slot.engine)
                # Both ends race at the deadline, so only some slots become overdue.
                overdue = counts.pop("overdue", 0)
                self.assertEqual(counts.pop("release", 0), overdue)
                stops = failures.count(signal.SIGSTOP)
                self.assertEqual(
                    (counts, held),
                    (
                        {
                            "timeouts": stops,
                            "killed": stops,
                            "crashed": len(failures) - stops,
                            "recovery": len(failures),
                        },
                        0,
                    ),
                )
                print(
                    name,
                    "recovered",
                    len(recoveries),
                    "max seconds after denial",
                    max(recoveries),
                )

    def test_yara(self):
        self.exercise(False)

    @unittest.skipUnless("--clamd" in sys.argv, "needs disposable clamd")
    def test_clam(self):
        self.exercise(True)

    @unittest.skipUnless("--clamd" in sys.argv, "needs disposable clamd")
    def test_tls_combined_requires_both_slots(self):
        with Lab(True) as lab:
            stop(lab.daemon)
            mode = "tls_both"
            yara, av = Slot(lab, mode), Slot(lab, mode, av=True)
            config = yara.bind(lab.config([mode], "scan_ms=250", "required")).replace(
                f'yara="{yara.socket}"', f'yara="{yara.socket}",clam="{av.socket}"'
            )
            with yara.running(), av.running(), lab.proxy(config):
                self.attempt(lab, mode, 200)
                for path in ("/yara", "/virus"):
                    with lab.connect(mode) as client:
                        self.assertEqual(client.request(path), (403, b""))
                for slot in (av, yara):
                    before = len(lab.secure.received)
                    pid = slot.ready()
                    os.kill(pid, signal.SIGSTOP)
                    self.attempt(lab, mode, 504)
                    slot.ready(pid)
                    self.assertEqual(len(lab.secure.received), before)
                    self.attempt(lab, mode, 200)

    def test_cancelled_lease(self):
        with Lab() as lab:
            slot = Slot(lab, "yara", deadline=5000)
            with (
                slot.running(),
                lab.proxy(
                    slot.bind(lab.config(["yara"], "scan_ms=5000", "required"))
                ) as proxy,
            ):
                pid = slot.ready()
                os.kill(pid, signal.SIGSTOP)
                with lab.connect("yara") as client:
                    self.upload(lab, client, len(PDF))
                    wait_until(
                        lambda: sample(lab)["gauges"]["buffered_bytes"] == len(PDF)
                    )
                    proxy.kill()
                    proxy.wait(2)
                    self.assertEqual(client.sock.recv(1), b"")
                    wait_until(lambda: not Path(f"/proc/{pid}").exists(), seconds=2)
                    self.assertFalse(lab.origin.received)

    def test_mismatched_generation(self):
        with Lab() as lab:
            slot = Slot(lab, "yara", generation="old")
            with (
                slot.running(),
                lab.proxy(slot.bind(lab.config(["yara"], isolation="required"))),
            ):
                self.attempt(lab, "yara", 503)
                self.assertFalse(lab.origin.received)
                wait_until(lambda: observed(lab)[1] == 0)
                self.assertEqual(
                    observed(lab)[0], {"overdue": 1, "unreported": 1, "release": 1}
                )

    def test_missing_listener_is_counted_until_recovery(self):
        with Lab() as lab:
            slot = Slot(lab, "yara")
            config = slot.bind(lab.config(["yara"], isolation="required"))
            with lab.proxy(config):
                for _ in range(3):
                    self.attempt(lab, "yara", 503)
                self.assertEqual(observed(lab), ({"unavailable": 3}, 0))
                self.assertFalse(lab.origin.received)
                with slot.running():
                    self.attempt(lab, "yara", 200)
                    self.assertEqual(
                        observed(lab), ({"unavailable": 3, "recovery": 1}, 0)
                    )

    def test_retired_scan_is_released_and_reported(self):
        with Lab() as lab:
            slot = Slot(lab, "yara", deadline=5000)
            config = slot.bind(lab.config(["yara"], "scan_ms=5000", "required"))
            with slot.running(), lab.proxy(config) as proxy:
                pid = slot.ready()
                os.kill(pid, signal.SIGSTOP)
                with lab.connect("yara") as client:
                    self.upload(lab, client, len(PDF))
                    wait_until(lambda: sample(lab)["gauges"]["yara_occupied"])
                    proxy.send_signal(signal.SIGHUP)
                    self.assertIn(b" 403 ", client.sock.recv(256))
                # A retirement is no detection.
                self.assertNotIn("block engine", lab.log.read_text())
                slot.ready(pid)
                wait_until(lambda: observed(lab)[1] == 0, seconds=2)
                self.assertEqual(
                    observed(lab)[0], {"overdue": 1, "killed": 1, "release": 1}
                )
                self.assertFalse(lab.origin.received)

    def test_stale_and_extra_responses_never_authorize(self):
        with Lab() as lab, socket.socket(socket.AF_UNIX) as peer:
            slot = Slot(lab, "yara")
            peer.bind(str(slot.socket))
            peer.listen()
            peer.settimeout(3)
            with (
                lab.proxy(slot.bind(lab.config(["yara"], "scan_ms=500", "required"))),
                concurrent.futures.ThreadPoolExecutor(1) as pool,
            ):
                for kind, status in (
                    ("wrong-id", 503),
                    ("extra", 503),
                    ("truncated", 503),
                    ("old-binding", 503),
                    ("late", 504),
                    ("killed", 504),
                    ("crashed", 503),
                    ("reported-then-held", 504),
                    ("valid", 200),
                ):
                    self.assertFalse(lab.origin.received)
                    pending = pool.submit(self.attempt, lab, "yara", status)
                    with peer.accept()[0] as s, s.makefile("rb") as reader:
                        s.settimeout(2)
                        frame = reader.read(52)
                        self.assertEqual(len(frame), 52)
                        if kind == "old-binding":
                            s.sendall(bytes(32))
                            self.assertEqual(reader.read(1), b"")
                        else:
                            s.sendall(frame[:32])
                            self.assertEqual(reader.read(len(PDF)), PDF)
                            reply = frame[32:40] + bytes([0, 200])
                            if kind == "late":
                                pending.result(3)
                            s.sendall(
                                {
                                    "wrong-id": bytes(8) + reply[8:],
                                    "extra": reply + b"x",
                                    "truncated": reply[:-1],
                                    "late": reply,
                                    "killed": reply[:8] + (504).to_bytes(2),
                                    "crashed": reply[:8] + (503).to_bytes(2),
                                    "reported-then-held": reply[:8] + (504).to_bytes(2),
                                    "valid": reply,
                                }[kind]
                            )
                            if kind == "reported-then-held":
                                pending.result(3)
                    if kind == "valid":
                        # The response body needs its own verdict.
                        with peer.accept()[0] as s, s.makefile("rb") as reader:
                            frame = reader.read(52)
                            s.sendall(frame[:32])
                            self.assertEqual(
                                reader.read(int.from_bytes(frame[48:])), FILES["/clean"]
                            )
                            s.sendall(frame[32:40] + bytes([0, 200]))
                    pending.result(3)
                self.assertEqual(len(lab.origin.received), 1)
                wait_until(lambda: observed(lab)[1] == 0)
                self.assertEqual(
                    observed(lab)[0],
                    # A late clean reply is neither a kill nor a crash. The wrong ID,
                    # extra byte, truncation and old binding report no outcome.
                    {
                        "timeouts": 3,
                        "overdue": 4,
                        "release": 4,
                        "killed": 2,
                        "crashed": 1,
                        "unreported": 4,
                        "recovery": 1,
                    },
                )

    def test_suspended_proxy_cannot_extend_lease(self):
        with Lab() as lab:
            slot = Slot(lab, "yara", deadline=500)
            with (
                slot.running(),
                lab.proxy(
                    slot.bind(lab.config(["yara"], "scan_ms=500", "required"))
                ) as proxy,
                concurrent.futures.ThreadPoolExecutor(1) as pool,
            ):
                pid = slot.ready()
                os.kill(pid, signal.SIGSTOP)
                pending = pool.submit(self.attempt, lab, "yara", 504)
                wait_until(lambda: sample(lab)["gauges"]["buffered_bytes"] == len(PDF))
                try:
                    proxy.send_signal(signal.SIGSTOP)
                    wait_until(lambda: not Path(f"/proc/{pid}").exists(), seconds=2)
                finally:
                    proxy.send_signal(signal.SIGCONT)
                pending.result(2)
                self.assertFalse(lab.origin.received)
                slot.ready(pid)
                self.attempt(lab, "yara", 200)

    def upload(self, lab, client, length):
        name = (
            f"POST http://{client.authority}/clean HTTP/1.1\r\nHost: {client.authority}"
        )
        client.sock.sendall(
            f"{name}\r\n{lab.auth('yara')}Content-Length: {length}\r\n\r\n".encode()
            + PDF
        )

    def test_unconfirmed_reap_keeps_slot_quarantined(self):
        limits = "scan_ms=300\nyara=1\nqueue_ms=50"
        with Lab() as lab:
            slot = Slot(lab, "yara", deadline=300)
            config = slot.bind(lab.config(["yara"], limits, "required"))
            with slot.running(), lab.proxy(config):
                old = slot.ready()

                def occupied():
                    return sample(lab)["gauges"]["yara_occupied"]

                try:
                    # The proxy cannot learn whether the scan ended.
                    slot.proc.send_signal(signal.SIGSTOP)
                    self.attempt(lab, "yara", 504)
                    for _ in range(3):
                        self.attempt(lab, "yara", 503)
                    self.assertEqual(occupied(), 1)
                    self.assertEqual(observed(lab), ({"timeouts": 1, "overdue": 1}, 1))
                    self.assertEqual(sample(lab)["gauges"]["buffered_bytes"], 0)
                finally:
                    slot.proc.send_signal(signal.SIGCONT)
                wait_until(lambda: occupied() == 0, seconds=2)
                self.assertEqual(observed(lab)[1], 0)
                self.assertEqual(observed(lab)[0]["unreported"], 1)
                self.assertFalse(lab.origin.received)
                # The expired frame never reached the engine, so it stays warm.
                self.assertEqual(slot.ready(), old)
                self.attempt(lab, "yara", 200)

    def test_abandoned_frames_do_not_restart_an_idle_worker(self):
        with Lab() as lab:
            slot = Slot(lab, "yara")
            with (
                slot.running(),
                lab.proxy(slot.bind(lab.config(["yara"], isolation="required"))),
            ):
                pid = slot.ready()
                for frame in (b"", b"x", bytes(52)):
                    with socket.socket(socket.AF_UNIX) as peer:
                        peer.connect(str(slot.socket))
                        peer.sendall(frame)
                        peer.shutdown(socket.SHUT_WR)
                        peer.settimeout(3)
                        self.assertEqual(peer.recv(1), b"")
                self.assertEqual(slot.log.read_text().count("slot refused frame"), 3)
                self.attempt(lab, "yara", 200)
                self.assertEqual(slot.ready(), pid)
                self.assertTrue(Path(f"/proc/{pid}").exists())

    def test_required_isolation_rejects_shared_and_inline_scanners(self):
        with Lab() as lab:
            for modes, bind, message in (
                (["av"], False, b"shared scanner socket"),
                (["yara"], False, b"supervised scanner required"),
                # A YARA slot must not legitimize the tenant's shared daemon.
                (["both"], True, b"missing or conflicting worker endpoints"),
            ):
                for isolation in ("required", None):
                    config = lab.config(modes, isolation="required")
                    if isolation is None:
                        config = config.replace('isolation="required"\n', "")
                    if bind:
                        config = Slot(lab, modes[0]).bind(config)
                    result = subprocess.run(
                        [BIN, lab.write(config)],
                        check=False,
                        capture_output=True,
                        timeout=5,
                    )
                    self.assertNotEqual(result.returncode, 0)
                    self.assertIn(message, result.stderr)
            # Preview keeps the operator socket beside a supervised YARA slot.
            slot = Slot(lab, "both")
            preview = slot.bind(lab.config(["both"]))
            with slot.running(), lab.proxy(preview) as proxy:
                self.attempt(lab, "both", 200)
                for path in ("/yara", "/virus"):
                    with lab.connect("both") as client:
                        self.assertEqual(client.request(path), (403, b""))
                # Isolation cannot change without a restart.
                lab.write(lab.config(["http"], isolation="required"))
                proxy.send_signal(signal.SIGHUP)
                wait_until(lambda: "reload rejected" in lab.log.read_text())
                self.attempt(lab, "both", 200)

    def test_connection_closes_only_after_reaping(self):
        with Lab() as lab:
            slot = Slot(lab, "yara", deadline=300)
            rule = {"id": "fixture", "pattern": YARA.decode(), "severity": 7}
            material = json.dumps(["yara", "one", [rule], None], separators=(",", ":"))
            key = hashlib.sha256(material.encode()).digest()
            with slot.running():
                for cause in ("deadline", "cancel", "crash") * 3:
                    pid = slot.ready()
                    os.kill(pid, signal.SIGSTOP)
                    with socket.socket(socket.AF_UNIX) as peer:
                        peer.settimeout(3)
                        peer.connect(str(slot.socket))
                        end = time.clock_gettime_ns(time.CLOCK_MONOTONIC) + 10**10
                        peer.sendall(
                            key + struct.pack(">QQI", 1, end, len(PDF)),
                        )
                        self.assertEqual(peer.recv(32), key)
                        peer.sendall(PDF)
                        if cause == "cancel":
                            peer.shutdown(socket.SHUT_WR)
                        elif cause == "crash":
                            os.kill(pid, signal.SIGKILL)
                        first = peer.recv(1)
                        self.assertFalse(Path(f"/proc/{pid}").exists(), cause)
                        with peer.makefile("rb") as rest:
                            frame = first + rest.read()
                        code = 503 if cause == "crash" else 504
                        self.assertEqual(frame, struct.pack(">QH", 1, code), cause)
                    slot.ready(pid)

    def test_stopped_supervisor_reaps_before_closing(self):
        with Lab() as lab:
            slot = Slot(lab, "yara", deadline=5000)
            rule = {"id": "fixture", "pattern": YARA.decode(), "severity": 7}
            material = json.dumps(["yara", "one", [rule], None], separators=(",", ":"))
            key = hashlib.sha256(material.encode()).digest()
            for _ in range(20):
                with slot.running(), socket.socket(socket.AF_UNIX) as peer:
                    pid = slot.ready()
                    os.kill(pid, signal.SIGSTOP)
                    peer.settimeout(3)
                    peer.connect(str(slot.socket))
                    end = time.clock_gettime_ns(time.CLOCK_MONOTONIC) + 10**10
                    peer.sendall(key + struct.pack(">QQI", 1, end, len(PDF)))
                    self.assertEqual(peer.recv(32), key)
                    peer.sendall(PDF)
                    time.sleep(0.02)
                    slot.proc.send_signal(signal.SIGTERM)
                    # The proxy frees the slot's permit on this close.
                    self.assertEqual(peer.recv(1), b"")
                    self.assertFalse(Path(f"/proc/{pid}").exists())

    def test_cold_start_refuses_without_holding_capacity(self):
        with Lab() as lab:
            # A scanner that never becomes ready.
            fake = lab.tmp / "bin/clamd"
            fake.parent.mkdir()
            fake.write_text("#!/bin/sh\nexec sleep 60\n")
            fake.chmod(0o700)
            path = f"{fake.parent}:{os.environ['PATH']}"
            slot = Slot(lab, "av", av=True)
            config = slot.bind(lab.config(["av"], "clam=1", "required"))
            with lab.proxy(config), slot.log.open("w") as log:
                proc = subprocess.Popen(
                    [BIN, "--slot", slot.conf],
                    stderr=log,
                    env=os.environ | {"PATH": path},
                )
                children = Path(f"/proc/{proc.pid}/task/{proc.pid}/children")
                try:
                    pid = wait_until(lambda: children.read_text().strip())
                    for _ in range(3):
                        start = time.monotonic()
                        self.attempt(lab, "av", 503)
                        self.assertLess(time.monotonic() - start, 0.5)
                        self.assertEqual(sample(lab)["gauges"]["clam_occupied"], 0)
                finally:
                    stop(proc)
                self.assertFalse(Path(f"/proc/{pid}").exists())
                self.assertFalse(slot.socket.exists())

    def test_invalid_rule_fails_startup(self):
        with Lab() as lab:
            slot = Slot(lab, "yara")
            slot.conf.write_text(slot.conf.read_text().replace(YARA.decode(), "bad"))
            result = subprocess.run(
                [BIN, "--slot", slot.conf], check=False, capture_output=True, timeout=5
            )
            self.assertNotEqual(result.returncode, 0)
            self.assertIn(b"slot reaped pid=", result.stderr)
            self.assertFalse(slot.socket.exists())


if __name__ == "__main__":
    if not __debug__:
        raise SystemExit("tests require assertions")
    unittest.main(argv=[sys.argv[0]], verbosity=2)
