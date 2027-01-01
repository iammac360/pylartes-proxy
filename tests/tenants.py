"""Tenant reservations under contention, using disposable loopback fixtures."""

import concurrent.futures
import contextlib
import hashlib
import http.client
import json
import os
import random
import re
import resource
import signal
import socket
import struct
import subprocess
import sys
import threading
import time
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "bench"))
from metrics import export
from run import proc_stats
from workers import BIN, FILES, PDF, Lab, Slot, observed, sample, wait_until
from workers import stop as stop_process

BODY = 2 << 20
LIMITS = """connections=40
unauthenticated=8
auth_ms=1000
requests=16
dns=8
handshakes=2
buffered_bytes=8388608
yara=2
clam=2
waiters=2
queue_ms=100
scan_ms=1500"""
HALF = {
    "connections": 16,
    "requests": 8,
    "dns": 4,
    "buffered_bytes": 2 * BODY,
    "yara": 1,
    "waiters": 1,
}
A, B = "yara", "unknown"


def queued(budget=2, waiters=4, auth_ms=1000, queue_ms=3000):
    """A small unauthenticated budget with a bounded queue in front of it."""
    limits = LIMITS.replace("unauthenticated=8", f"unauthenticated={budget}")
    limits = limits.replace("auth_ms=1000", f"auth_ms={auth_ms}")
    return f"{limits}\nauth_waiters={waiters}\nauth_queue_ms={queue_ms}"


def reserve(config, name, **changes):
    values = ",".join(f"{k}={v}" for k, v in (HALF | changes).items())
    marker = f'name="{name}"\n'
    assert config.count(marker) == 1
    return config.replace(marker, f"{marker}reserve={{{values}}}\n")


def tenant(lab, name):
    return next(t for t in sample(lab)["tenants"] if t["name"] == name)


def used(row):
    gates = ("connections", "requests", "dns", "handshakes", "buffered_bytes")
    pools = ((p, k) for p in ("yara", "clam") for k in ("active", "waiting"))
    return {k: row[k]["used"] for k in gates} | {
        f"{p}_{k}": row[p][k]["used"] for p, k in pools
    }


def refusals(row):
    pools = ((p, k) for p in ("yara", "clam") for k in ("active", "waiting"))
    gates = ("connections", "requests", "dns", "handshakes", "buffered_bytes")
    return sum(row[k]["refused"] for k in gates) + sum(
        row[p][k]["refused"] for p, k in pools
    )


def idle(lab):
    state = sample(lab)
    counted = {k: v for k, v in state["gauges"].items() if k != "buffer_limit_bytes"}
    return not any(counted.values()) and not any(
        any(used(t).values()) for t in state["tenants"]
    )


def head(lab, name, length, path="/clean"):
    host = f"origin.test:{lab.port(name)}"
    return (
        f"POST http://{host}{path} HTTP/1.1\r\nHost: {host}\r\n"
        f"{lab.auth(name)}Content-Length: {length}\r\n\r\n"
    ).encode()


def door(lab):
    return sample(lab)["global"]["unauthenticated"]


def silent(lab, stack, count):
    """Sockets that never send a byte. Returns once the proxy holds them all."""
    before = door(lab)
    for _ in range(count):
        stack.enter_context(socket.create_connection(("127.0.0.1", lab.proxy_port)))
    total = before["used"] + before["waiting"] + count
    wait_until(lambda: (row := door(lab))["used"] + row["waiting"] == total)


def stopped(pid):
    tasks = Path(f"/proc/{pid}/task").iterdir()
    return all(
        (t / "stat").read_text().rpartition(")")[2].split()[0] == "T" for t in tasks
    )


def once(lab, name, path="/clean", data=PDF):
    with lab.connect(name) as client:
        status, body = client.request(path, data=data)
        assert body == (FILES[path] if status == 200 else b""), "partial delivery"
        return status


def private_daemon(lab, slot):
    """Reuse only the synthetic database. Each slot owns its own daemon."""
    own = lab.tmp / f"{slot.name}.clamd.conf"
    socket_path = f"{lab.tmp}/{slot.name}.clamd.sock"
    text = (lab.tmp / "clamd.conf").read_text()
    own.write_text(text.replace(lab.socket_path, socket_path))
    text = slot.conf.read_text().replace(lab.socket_path, socket_path)
    slot.conf.write_text(text.replace(f"{lab.tmp}/clamd.conf", str(own)))


@contextlib.contextmanager
def pair(limits=LIMITS, deadline=1500, names=(A, B), av=False):
    """One supervised slot and half of every global limit per tenant."""
    with Lab(av) as lab, contextlib.ExitStack() as stack:
        slots = {n: Slot(lab, n, av=av, deadline=deadline) for n in names}
        config = lab.config(names, limits, "required")
        if av:
            stop_process(lab.daemon)
        for name, slot in slots.items():
            if av:
                private_daemon(lab, slot)
            config = reserve(slot.bind(config), name, yara=int(not av), clam=int(av))
            stack.enter_context(slot.running())
        lab.proc = stack.enter_context(lab.proxy(config))
        lab.active = config
        yield lab, slots
        if lab.proc.poll() is not None:
            return
        # The sum of reservations fits, so the ceiling itself may never refuse.
        assert refusals(sample(lab)["global"]) == 0, sample(lab)["global"]


class Tenants(unittest.TestCase):
    def rejected(self, lab, config, reason, files=None):
        limit = files and (lambda: resource.setrlimit(resource.RLIMIT_NOFILE, files))
        result = subprocess.run(
            [BIN, lab.write(config)],
            check=False,
            capture_output=True,
            timeout=5,
            preexec_fn=limit,
        )
        self.assertNotEqual(result.returncode, 0)
        self.assertIn(reason, result.stderr)

    def test_configuration_must_guarantee_capacity(self):
        with Lab() as lab:
            config = lab.config([A, B], LIMITS, "required")
            for name in (A, B):
                config = Slot(lab, name).bind(config)
            self.rejected(lab, config, b"multiple tenants require reserve")
            self.rejected(lab, reserve(config, A), b"every tenant or none")
            both = reserve(reserve(config, A), B)
            self.assertIn("dns=8\n", both)
            many = both.replace("dns=8\n", "dns=257\n")
            self.rejected(lab, many, b"invalid limits")
            # Waiting sockets count against the connection ceiling: 8 + 1 + 32 > 40.
            waiters = LIMITS + "\nauth_waiters=1"
            self.rejected(lab, both.replace(LIMITS, waiters), b"exceed global limits")
            shared = lab.config([A], waiters, "required")
            self.rejected(
                lab, Slot(lab, A).bind(shared), b"auth_waiters requires reserve"
            )
            unbounded = both.replace(LIMITS, LIMITS + "\nauth_queue_ms=10001")
            self.rejected(lab, unbounded, b"invalid limits")
            limits = {k: int(v) for k, v in (x.split("=") for x in LIMITS.split())}
            scans = limits["yara"] + limits["clam"]
            files = 2 * (limits["connections"] + scans) + limits["dns"] + 64
            short = (files - 1, files - 1)
            self.rejected(lab, both, b"file descriptor limit of at least", short)
            for change, reason in (
                ({"connections": 17}, b"exceed global limits"),
                ({"requests": 9}, b"exceed global limits"),
                ({"connections": 2**62}, b"exceed global limits"),
                ({"dns": 5}, b"exceed global limits"),
                ({"buffered_bytes": 2 * BODY + 1 + BODY}, b""),
                ({"waiters": 2}, b"exceed global limits"),
                ({"requests": 0}, b"cannot serve"),
                ({"buffered_bytes": BODY - 1}, b"cannot serve"),
                ({"yara": 0}, b"cannot serve"),
                ({"yara": 2}, b"cannot serve"),
                ({"waiters": 0}, b"cannot serve"),
            ):
                if not reason:
                    # Only the sum is invalid. The individual value would fit.
                    config_b = reserve(config, B, buffered_bytes=3 * BODY)
                    self.rejected(
                        lab, reserve(config_b, A, **change), b"exceed global limits"
                    )
                    continue
                with self.subTest(change):
                    self.rejected(lab, reserve(reserve(config, B), A, **change), reason)

    def test_held_scanner_and_queue_do_not_delay_the_other_tenant(self):
        with pair() as (lab, slots), concurrent.futures.ThreadPoolExecutor(2) as pool:
            for busy, other in ((A, B), (B, A)):
                pid = slots[busy].ready()
                before = tenant(lab, other)
                os.kill(pid, signal.SIGSTOP)
                held = pool.submit(once, lab, busy)
                wait_until(lambda b=busy: used(tenant(lab, b))["yara_active"])
                served = 0
                excess = []
                while not held.done():
                    # Overload the held tenant, then require immediate peer service.
                    excess.append(pool.submit(once, lab, busy))
                    self.assertEqual(once(lab, other), 200)
                    self.assertEqual(once(lab, other, "/yara"), 403)
                    served += 1
                self.assertEqual(held.result(), 504)
                self.assertGreater(served, 20)
                self.assertTrue({f.result(5) for f in excess} <= {200, 503, 504})
                self.assertIn(503, {f.result() for f in excess})
                after = tenant(lab, other)
                for gate in ("connections", "requests", "dns", "buffered_bytes"):
                    self.assertEqual(after[gate]["refused"], before[gate]["refused"])
                self.assertEqual(
                    after["yara"]["waiting"]["refused"] + after["yara"]["expired"],
                    before["yara"]["waiting"]["refused"] + before["yara"]["expired"],
                )
                slots[busy].ready(pid)
                wait_until(lambda b=busy: once(lab, b) == 200, seconds=3)
            wait_until(lambda: idle(lab), seconds=3)

    def test_partial_uploads_cannot_take_another_tenants_bytes(self):
        with pair() as (lab, _), contextlib.ExitStack() as stack:
            before = len(lab.origin.received)
            for _ in range(2):
                slow = stack.enter_context(lab.connect(A))
                slow.sock.sendall(head(lab, A, BODY) + PDF)
            wait_until(lambda: used(tenant(lab, A))["buffered_bytes"] == 2 * BODY)
            for _ in range(20):
                self.assertEqual(once(lab, A), 503)
                self.assertEqual(once(lab, B), 200)
            large = PDF + b"x" * (BODY - len(PDF))
            self.assertEqual(once(lab, B, data=large), 200)
            self.assertEqual(len(lab.origin.received), before + 21)
            stack.close()
            wait_until(lambda: idle(lab))
            self.assertEqual(once(lab, A), 200)

    def test_stalled_origin_holds_only_its_own_tenant(self):
        with pair() as (lab, _), contextlib.ExitStack() as stack:
            lab.origin.resume.clear()
            stack.callback(lab.origin.resume.set)
            for count in range(1, HALF["requests"] + 1):
                client = stack.enter_context(lab.connect(A))
                client.sock.sendall(head(lab, A, 0, "/slow"))
                # Stay below the tenant's own limit on simultaneous lookups.
                wait_until(
                    lambda n=count: (
                        used(tenant(lab, A))["requests"] == n
                        and not used(tenant(lab, A))["dns"]
                    )
                )
            for _ in range(5):
                self.assertEqual(once(lab, A), 503)
                self.assertEqual(once(lab, B), 200)
            stack.close()
            wait_until(lambda: idle(lab), seconds=6)
            self.assertEqual(once(lab, A), 200)

    def test_stalled_handshake_holds_only_its_own_tenant(self):
        busy, other = "tls", "tls_yara"
        with Lab() as lab:
            slot = Slot(lab, other, deadline=1500)
            config = slot.bind(lab.config([busy, other], LIMITS, "required"))
            config = reserve(config, busy, handshakes=1, yara=0)
            config = reserve(config, other, handshakes=1)
            with (
                slot.running(),
                lab.proxy(config),
                socket.create_connection(("127.0.0.1", lab.proxy_port)) as stalled,
            ):
                host = f"origin.test:{lab.port(busy)}"
                stalled.settimeout(3)
                stalled.sendall(
                    f"CONNECT {host} HTTP/1.1\r\nHost: {host}\r\n{lab.auth(busy)}\r\n".encode()
                )
                self.assertIn(b" 200 ", stalled.recv(256))
                for _ in range(5):
                    with self.assertRaises(ConnectionRefusedError) as err:
                        lab.connect(busy)
                    self.assertEqual(err.exception.args, (503,))
                    self.assertEqual(once(lab, other), 200)
                    self.assertEqual(once(lab, other, "/yara"), 403)
                stalled.close()
                wait_until(lambda: idle(lab))
                self.assertEqual(once(lab, busy), 200)
                self.assertEqual(refusals(sample(lab)["global"]), 0)

    def test_connections_and_anonymous_sockets_have_separate_budgets(self):
        with pair() as (lab, _), contextlib.ExitStack() as stack:
            live = stack.enter_context(lab.connect(B))
            self.assertEqual(live.request()[0], 200)
            for _ in range(HALF["connections"]):
                client = stack.enter_context(lab.connect(A))
                self.assertEqual(client.request()[0], 200)
            self.assertEqual(once(lab, A), 503)
            for _ in range(5):
                self.assertEqual(once(lab, B), 200)
            for _ in range(8):
                stack.enter_context(
                    socket.create_connection(("127.0.0.1", lab.proxy_port))
                )
            wait_until(lambda: sample(lab)["gauges"]["unauthenticated"] == 8)
            start = time.monotonic()
            # New sockets shed here for everyone. Established tenants are unaffected.
            with (
                contextlib.suppress(ConnectionError),
                socket.create_connection(("127.0.0.1", lab.proxy_port)) as shed,
            ):
                shed.settimeout(2)
                self.assertEqual(shed.recv(1), b"")
            row = sample(lab)["global"]["unauthenticated"]
            self.assertEqual((row["limit"], row["refused"]), (8, 1))
            for _ in range(5):
                self.assertEqual(live.request()[0], 200)
            wait_until(lambda: sample(lab)["gauges"]["unauthenticated"] == 0)
            self.assertLess(time.monotonic() - start, 2)
            self.assertEqual(once(lab, B), 200)
            stack.close()
            wait_until(lambda: idle(lab))

    def test_full_anonymous_budget_delays_new_clients(self):
        with (
            pair(queued()) as (lab, _),
            contextlib.ExitStack() as stack,
            concurrent.futures.ThreadPoolExecutor(3) as pool,
        ):
            live = stack.enter_context(lab.connect(B))
            self.assertEqual(live.request()[0], 200)
            silent(lab, stack, 2)
            start = time.monotonic()
            late = [pool.submit(once, lab, name) for name in (A, B, A)]
            wait_until(lambda: door(lab)["waiting"] == 3)
            # Waiting sockets have no identity yet, so they charge no tenant.
            self.assertEqual(used(tenant(lab, A))["connections"], 0)
            self.assertEqual(used(tenant(lab, B))["connections"], 1)
            while door(lab)["waiting"]:
                self.assertEqual(live.request()[0], 200)
            self.assertEqual([f.result(5) for f in late], [200] * 3)
            self.assertLess(time.monotonic() - start, 2.5)
            row = door(lab)
            self.assertEqual(
                [row[k] for k in ("queued", "refused", "expired", "abandoned")],
                [3, 0, 0, 0],
            )
            self.assertEqual(sum(row["wait"]["bins"]), 3)
            text = "\n".join(export(sample(lab)))
            for line in (
                "pylartes_unauthenticated_waiting 0",
                "pylartes_unauthenticated_waiting_limit 4",
                "pylartes_unauthenticated_queued_total 3",
                "pylartes_unauthenticated_wait_seconds_count 3",
            ):
                self.assertIn(line + "\n", text)
            stack.close()
            wait_until(lambda: idle(lab))

    def test_full_anonymous_queue_refuses_at_once(self):
        with pair(queued(auth_ms=5000)) as (lab, _), contextlib.ExitStack() as stack:
            live = stack.enter_context(lab.connect(B))
            self.assertEqual(live.request()[0], 200)
            silent(lab, stack, 6)
            for refused in range(1, 6):
                start = time.monotonic()
                with self.assertRaises((OSError, http.client.HTTPException)):
                    once(lab, A)
                self.assertLess(time.monotonic() - start, 1)
                state = sample(lab)
                row = state["global"]["unauthenticated"]
                self.assertEqual(
                    (row["used"], row["waiting"], row["refused"]), (2, 4, refused)
                )
                self.assertEqual(state["gauges"]["active_connections"], 7)
                self.assertEqual(live.request()[0], 200)
            stack.close()
            wait_until(lambda: idle(lab))
            self.assertEqual(once(lab, A), 200)

    def test_anonymous_wait_ends_at_its_deadline(self):
        limits = queued(auth_ms=5000, queue_ms=300)
        with pair(limits) as (lab, _), contextlib.ExitStack() as stack:
            silent(lab, stack, 2)
            before = len(lab.origin.received)
            start = time.monotonic()
            # The request is complete, but it may not run once its wait is over.
            with self.assertRaises((OSError, http.client.HTTPException)):
                once(lab, A)
            self.assertTrue(0.25 < time.monotonic() - start < 2)
            row = door(lab)
            self.assertEqual((row["used"], row["waiting"], row["expired"]), (2, 0, 1))
            self.assertEqual(sample(lab)["counts"]["shed"], 1)
            stack.close()
            wait_until(lambda: idle(lab))
            self.assertEqual(len(lab.origin.received), before)
            self.assertEqual(tenant(lab, A)["admitted"], 0)

    def test_departed_client_leaves_the_queue_unserved(self):
        with pair(queued(auth_ms=3000)) as (lab, _), contextlib.ExitStack() as stack:
            silent(lab, stack, 2)
            before = len(lab.origin.received)
            leave = {
                "close": lambda s: s.close(),
                "half close": lambda s: s.shutdown(socket.SHUT_WR),
                "reset": lambda s: (
                    s.setsockopt(
                        socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0)
                    ),
                    s.close(),
                ),
            }
            for count, (how, action) in enumerate(leave.items(), 1):
                with self.subTest(how):
                    client = stack.enter_context(
                        socket.create_connection(("127.0.0.1", lab.proxy_port))
                    )
                    client.sendall(head(lab, A, 0))
                    wait_until(lambda: door(lab)["waiting"] == 1)
                    action(client)
                    wait_until(lambda n=count: door(lab)["abandoned"] == n)
                    row = door(lab)
                    self.assertEqual((row["used"], row["waiting"]), (2, 0))
            # A queued client that stays is not mistaken for one that left.
            with socket.create_connection(("127.0.0.1", lab.proxy_port)) as client:
                client.sendall(head(lab, A, 0)[:-2])
                client.send(b"\r", socket.MSG_OOB)
                wait_until(lambda: door(lab)["waiting"] == 1)
                time.sleep(0.2)
                self.assertEqual(door(lab)["waiting"], 1)
            stack.close()
            wait_until(lambda: idle(lab))
            self.assertEqual(len(lab.origin.received), before)
            self.assertEqual(tenant(lab, A)["admitted"], 0)

    def test_wait_cannot_outlast_the_session(self):
        # A late wake-up finds both a free permit and an expired session.
        limits = f"{queued(auth_ms=1100, queue_ms=9000)}\nsession_secs=1"
        with pair(limits) as (lab, _), contextlib.ExitStack() as stack:
            silent(lab, stack, 2)
            clients = []
            for _ in range(4):
                client = stack.enter_context(
                    socket.create_connection(("127.0.0.1", lab.proxy_port))
                )
                client.settimeout(3)
                client.sendall(head(lab, A, 0))
                clients.append(client)
            wait_until(lambda: door(lab)["waiting"] == 4)
            lab.proc.send_signal(signal.SIGSTOP)
            time.sleep(1.2)
            lab.proc.send_signal(signal.SIGCONT)
            for client in clients:
                with contextlib.suppress(ConnectionError):
                    self.assertEqual(client.recv(1), b"")
            self.assertEqual(tenant(lab, A)["admitted"], 0)
            self.assertEqual(door(lab)["expired"], 4)
            stack.close()
            wait_until(lambda: idle(lab))

    def test_stalled_proxy_accepts_no_late_credential(self):
        # After a stall the arrived head and the expired deadline are both ready.
        # Two seconds leave a busy host time to stop the proxy before the deadline.
        late = ("auth_ms=5000\nsession_secs=2", "expired", (b"",))
        slow = ("auth_ms=2000", "auth_timeout", (b"", b"HTTP/1.1 408"))
        for deadline, count, replies in (late, slow):
            limits = LIMITS.replace("auth_ms=1000", deadline)
            limits = limits.replace("unauthenticated=8", "unauthenticated=16")
            limits = limits.replace("connections=40", "connections=48")
            with (
                self.subTest(count),
                pair(limits) as (lab, _),
                contextlib.ExitStack() as stack,
            ):
                received = len(lab.origin.received)
                for turn in (1, 2):
                    clients = [
                        stack.enter_context(
                            socket.create_connection(("127.0.0.1", lab.proxy_port))
                        )
                        for _ in range(16)
                    ]
                    wait_until(lambda: door(lab)["used"] == 16)
                    lab.proc.send_signal(signal.SIGSTOP)
                    try:
                        # The signal is asynchronous. A head sent now could be in time.
                        wait_until(lambda: stopped(lab.proc.pid))
                        for client in clients:
                            client.settimeout(3)
                            client.sendall(head(lab, A, 0))
                        time.sleep(2.1)
                    finally:
                        lab.proc.send_signal(signal.SIGCONT)
                    for client in clients:
                        reply = b""
                        with contextlib.suppress(ConnectionError):
                            reply = client.recv(12)
                        self.assertIn(reply, replies)
                    wait_until(lambda: idle(lab))
                    self.assertEqual(sample(lab)["counts"][count], 16 * turn)
                self.assertEqual(tenant(lab, A)["admitted"], 0)
                self.assertEqual(len(lab.origin.received), received)
                if count == "auth_timeout":
                    self.assertEqual(once(lab, A), 200)

    def test_hidden_departure_still_ends_at_the_deadline(self):
        limits = queued(auth_ms=5000, queue_ms=1500)
        with pair(limits) as (lab, _), contextlib.ExitStack() as stack:
            silent(lab, stack, 2)
            client = socket.create_connection(("127.0.0.1", lab.proxy_port))
            client.sendall(head(lab, A, BODY))
            wait_until(lambda: door(lab)["waiting"] == 1)
            # Unsent data stays ahead of the close, which never becomes visible.
            client.setblocking(False)
            with self.assertRaises(BlockingIOError):
                while True:
                    client.send(bytes(65536))
            client.close()
            time.sleep(0.2)
            self.assertEqual(door(lab)["waiting"], 1)
            wait_until(lambda: door(lab)["waiting"] == 0, seconds=3)
            self.assertEqual(door(lab)["expired"], 1)
            stack.close()
            wait_until(lambda: idle(lab))
            self.assertEqual(tenant(lab, A)["admitted"], 0)

    def test_reload_with_a_full_budget_applies_the_new_policy_to_waiters(self):
        with (
            pair(queued(auth_ms=10000, queue_ms=10000)) as (lab, _),
            contextlib.ExitStack() as stack,
        ):
            silent(lab, stack, 2)
            old = lab.tokens[A]
            fresh = "rotated" + "0" * 40
            waiting = []
            for token in (old, fresh):
                client = stack.enter_context(
                    socket.create_connection(("127.0.0.1", lab.proxy_port))
                )
                client.settimeout(5)
                client.sendall(head(lab, A, 0).replace(old.encode(), token.encode()))
                waiting.append(client)
            wait_until(lambda: door(lab)["waiting"] == 2)
            old, new = (hashlib.sha256(t.encode()).hexdigest() for t in (old, fresh))
            lab.write(lab.active.replace(old, new))
            start = time.monotonic()
            lab.proc.send_signal(signal.SIGHUP)
            wait_until(lambda: "reload activated" in lab.log.read_text())
            replies = [client.recv(256) for client in waiting]
            self.assertLess(time.monotonic() - start, 3)
            self.assertIn(b" 407 ", replies[0])
            self.assertIn(b" 200 ", replies[1])
            # No waiter kept the first generation alive.
            lab.write(lab.active)
            stack.close()
            wait_until(lambda: idle(lab))
            lab.proc.send_signal(signal.SIGHUP)
            wait_until(lambda: lab.log.read_text().count("reload activated") == 2)

    def test_shutdown_closes_waiting_clients(self):
        limits = queued(auth_ms=10000, queue_ms=10000)
        with pair(limits) as (lab, _), contextlib.ExitStack() as stack:
            silent(lab, stack, 2)
            client = stack.enter_context(
                socket.create_connection(("127.0.0.1", lab.proxy_port))
            )
            client.sendall(head(lab, A, 0))
            wait_until(lambda: door(lab)["waiting"] == 1)
            before = len(lab.origin.received)
            client.settimeout(1)
            lab.proc.send_signal(signal.SIGTERM)
            with contextlib.suppress(ConnectionError):
                self.assertEqual(client.recv(1), b"")
            self.assertEqual(lab.proc.wait(5), 0)
            self.assertEqual(len(lab.origin.received), before)

    def test_rejected_identity_never_charges_a_tenant(self):
        with pair() as (lab, _):
            host = f"Host: origin.test:{lab.port(A)}\r\n"
            line = f"GET http://origin.test:{lab.port(A)}/clean HTTP/1.1\r\n"
            for lines, status in (
                (line + host, 407),
                (line + host + "Proxy-Authorization: Bearer " + "0" * 43 + "\r\n", 407),
                (line + host + f"X-Pylartes-Tenant: {A}\r\n", 407),
                (line + host + host + lab.auth(A), 400),
                (line + host + lab.auth(A) + lab.auth(B), 400),
                (line.replace("origin", "other") + lab.auth(A), 400),
                ((line + host).replace("origin", "other") + lab.auth(A), 403),
            ):
                for _ in range(3):
                    with socket.create_connection(("127.0.0.1", lab.proxy_port)) as s:
                        s.sendall((lines + "\r\n").encode())
                        s.settimeout(3)
                        self.assertIn(f" {status} ".encode(), s.recv(256))
            for name in (A, B):
                self.assertEqual(tenant(lab, name)["admitted"], 0)
            # A claimed identity header does not move the charge either.
            with lab.connect(A) as client:
                extra = f"X-Pylartes-Tenant: {B}\r\n"
                self.assertEqual(client.request(extra=extra)[0], 200)
            self.assertEqual(tenant(lab, A)["admitted"], 1)
            self.assertEqual(tenant(lab, B)["admitted"], 0)
            wait_until(lambda: idle(lab))

    def test_capacity_returns_after_cancel_timeout_and_crash(self):
        with pair() as (lab, slots):
            for cause in ("cancel", "timeout", "crash") * 3:
                pid = slots[A].ready()
                os.kill(pid, signal.SIGSTOP)
                with lab.connect(A) as client:
                    client.sock.sendall(head(lab, A, len(PDF)) + PDF)
                    wait_until(lambda: used(tenant(lab, A))["yara_active"] == 1)
                    if cause == "crash":
                        os.kill(pid, signal.SIGKILL)
                    if cause != "cancel":
                        reply = client.sock.recv(256)
                        code = b" 503 " if cause == "crash" else b" 504 "
                        self.assertIn(code, reply)
                self.assertEqual(once(lab, B), 200)
                slots[A].ready(pid)
                wait_until(lambda: idle(lab), seconds=5)
                self.assertEqual(once(lab, A), 200)
                self.assertEqual(once(lab, A, "/yara"), 403)
            # A vanished client is noticed at the deadline, like a timeout.
            counts, held = observed(lab)
            self.assertEqual(held, 0)
            self.assertEqual(
                [counts[k] for k in ("timeouts", "killed", "crashed", "recovery")],
                [6, 6, 3, 9],
            )
            self.assertEqual(tenant(lab, A)["rejected"], 18)
            self.assertEqual(tenant(lab, B)["rejected"], 0)

    def test_denials_inside_inspected_tls_are_counted(self):
        with Lab() as lab:
            slot = Slot(lab, "tls_yara", deadline=1500)
            config = slot.bind(lab.config(["tls_yara"], LIMITS, "required"))
            with slot.running(), lab.proxy(config):
                for _ in range(3):
                    self.assertEqual(once(lab, "tls_yara"), 200)
                self.assertEqual(tenant(lab, "tls_yara")["rejected"], 0)
                for _ in range(3):
                    self.assertEqual(once(lab, "tls_yara", "/yara"), 403)
                self.assertEqual(tenant(lab, "tls_yara")["rejected"], 3)
                self.assertEqual(sample(lab)["global"]["rejected"], 3)

    def test_exported_metrics_total_tenants_without_naming_them(self):
        with pair() as (lab, slots), contextlib.ExitStack() as stack:
            lines = len(list(export(sample(lab))))
            pool = stack.enter_context(concurrent.futures.ThreadPoolExecutor(2))
            pid = slots[A].ready()
            os.kill(pid, signal.SIGSTOP)
            held = [pool.submit(once, lab, A)]
            wait_until(lambda: used(tenant(lab, A))["yara_active"])
            held.append(pool.submit(once, lab, A))
            wait_until(lambda: used(tenant(lab, A))["yara_waiting"])
            for _ in range(3):
                self.assertEqual(once(lab, A), 503)
            self.assertEqual(once(lab, B), 200)
            self.assertEqual(held[1].result(5), 503)
            self.assertEqual(held[0].result(5), 504)
            slots[A].ready(pid)
            for _ in range(HALF["connections"]):
                client = stack.enter_context(lab.connect(A))
                self.assertEqual(client.request()[0], 200)
            self.assertEqual(once(lab, A), 503)
            state = sample(lab)
            text = "\n".join(export(state))
            for line in (
                'pylartes_queue_denied_total{engine="yara"} 3',
                'pylartes_queue_expired_total{engine="yara"} 1',
                'pylartes_queue_wait_seconds_count{engine="yara"} 1',
                'pylartes_queue_denied_total{engine="clam"} 0',
                'pylartes_admission_denied_total{resource="connections"} 1',
                'pylartes_admission_tenants_at_limit{resource="connections"} 1',
                "pylartes_yara_slot_killed_total 1",
                "pylartes_unauthenticated_refused_total 0",
            ):
                self.assertIn(line + "\n", text)
            row, (a, b) = state["global"], state["tenants"]
            for key, unit in (
                ("admitted", "requests"),
                ("completed", "requests"),
                ("rejected", "sessions"),
            ):
                self.assertEqual(row[key], a[key] + b[key])
                self.assertIn(f"pylartes_{unit}_{key}_total {row[key]}\n", text)
            # Same series under load. Tenant B's name is not also an engine name.
            self.assertEqual(text.count("\n") + 1, lines)
            self.assertNotIn(B, text)
            self.assertFalse(any(t in text for t in lab.tokens.values()))
            stack.close()
            wait_until(lambda: idle(lab))

    def test_generations_share_one_reservation(self):
        with pair() as (lab, slots):

            def publish(config, expected):
                count = lab.log.read_text().count(expected)
                lab.write(config)
                lab.proc.send_signal(signal.SIGHUP)
                wait_until(lambda: lab.log.read_text().count(expected) > count)

            pid = slots[A].ready()
            supervisor = slots[A].proc
            try:
                # The supervisor cannot confirm the end of this lease.
                supervisor.send_signal(signal.SIGSTOP)
                self.assertEqual(once(lab, A), 504)
                digest = hashlib.sha256(lab.tokens[A].encode()).hexdigest()
                lab.tokens[A] = "rotated" + "0" * 40
                fresh = hashlib.sha256(lab.tokens[A].encode()).hexdigest()
                rotated = lab.active.replace(digest, fresh)
                publish(rotated, "reload activated")
                # New credential, same occupied slot.
                self.assertEqual(used(tenant(lab, A))["yara_active"], 1)
                self.assertEqual(once(lab, A), 503)
                self.assertEqual(once(lab, B), 200)
                resized = rotated.replace("requests=8", "requests=7", 1)
                publish(resized, "reload rejected tenant capacity changes")
                # A successor may not overcommit while the removed tenant drains.
                header, first, second = rotated.split("[[tenant]]")
                only = f"{header}[[tenant]]{second if A in first else first}"
                publish(only, "reload activated")
                successor = rotated.replace(f'name="{A}"', 'name="successor"').replace(
                    slots[A].socket.name, "successor.sock"
                )
                publish(successor, "reload rejected tenant reservations exceed")
                self.assertEqual(once(lab, B), 200)
            finally:
                supervisor.send_signal(signal.SIGCONT)
            self.assertEqual(slots[A].ready(), pid)

            def accepted():
                publish(successor, "reload ")
                return "reservations" not in lab.log.read_text().splitlines()[-1]

            wait_until(accepted, seconds=3, interval=0.1)
            names = {t["name"] for t in sample(lab)["tenants"]}
            self.assertEqual(names, {"successor", B})
            self.assertEqual(once(lab, B), 200)

    @unittest.skipUnless("--clamd" in sys.argv, "needs disposable clamd")
    def test_private_daemons_keep_antivirus_capacity_separate(self):
        names = ("av", "both")
        with (
            Lab(True) as lab,
            contextlib.ExitStack() as stack,
            concurrent.futures.ThreadPoolExecutor(1) as pool,
        ):
            stop_process(lab.daemon)
            config = lab.config(names, LIMITS, "required")
            slots = {}
            for name in names:
                slot = slots[name] = Slot(lab, name, av=True, deadline=1500)
                private_daemon(lab, slot)
                config = reserve(
                    slot.bind(config), name, clam=1, yara=int(name == "both")
                )
                stack.enter_context(slot.running())
            yara = Slot(lab, "both", deadline=1500)
            stack.enter_context(yara.running())
            config = config.replace(
                f'clam="{slots["both"].socket}"',
                f'clam="{slots["both"].socket}",yara="{yara.socket}"',
            )
            stack.enter_context(lab.proxy(config))
            for busy, other in (names, names[::-1]):
                pid = slots[busy].ready()
                os.kill(pid, signal.SIGSTOP)
                held = pool.submit(once, lab, busy)
                wait_until(lambda b=busy: used(tenant(lab, b))["clam_active"])
                served = 0
                while not held.done():
                    self.assertEqual(once(lab, other), 200)
                    self.assertEqual(once(lab, other, "/virus"), 403)
                    served += 1
                self.assertGreater(served, 20)
                self.assertEqual(held.result(), 504)
                slots[busy].ready(pid)
                self.assertEqual(tenant(lab, other)["clam"]["expired"], 0)
                wait_until(lambda b=busy: once(lab, b) == 200, seconds=3)
                self.assertEqual(once(lab, busy, "/virus"), 403)
            wait_until(lambda: idle(lab), seconds=3)


def soak(seconds, av, waiters):
    """Asymmetric saturation. The steady tenant must never be refused."""
    noisy_tenant, quiet = ("av", "av_unknown") if av else (A, B)
    hit, engine = ("/virus", "clam") if av else ("/yara", "yara")
    rng = random.Random(14)
    stop = threading.Event()
    gate = threading.Lock()
    peaks, latencies, noisy = {}, [], {}

    def record(status):
        noisy[status] = noisy.get(status, 0) + 1

    def flood(lab, seed):
        local = random.Random(seed)
        while not stop.is_set():
            try:
                with lab.connect(noisy_tenant) as client:
                    kind = local.randrange(4)
                    if kind == 0:
                        client.sock.sendall(head(lab, noisy_tenant, BODY) + PDF)
                        stop.wait(local.random())
                        record("abandoned")
                    elif kind == 1:
                        client.sock.sendall(head(lab, noisy_tenant, len(PDF)) + PDF)
                        record("disconnected")
                    else:
                        path = hit if kind == 2 else "/clean"
                        status, body = client.request(path, data=PDF)
                        assert (status == 200) == bool(body)
                        assert (path, status) != (hit, 200), "malware released"
                        record(status)
            except (OSError, http.client.HTTPException):
                record("closed")

    def steady(lab):
        turn = 0
        while not stop.is_set():
            with gate:
                path, want = (hit, 403) if turn % 10 == 9 else ("/clean", 200)
                start = time.monotonic()
                status = once(lab, quiet, path)
                latencies.append(time.monotonic() - start)
                # Enough to tell a stalled host from a stalled slot.
                assert status == want, (
                    (status, path, turn, latencies[-3:], time.ctime()),
                    observed(lab, engine),
                    sample(lab)["counts"][f"{engine}_service"],
                )
            turn += 1
            stop.wait(0.01)

    def rss(pid):
        for line in Path(f"/proc/{pid}/status").read_text().splitlines():
            if line.startswith("VmRSS"):
                return int(line.split()[1])

    limits = LIMITS.replace("scan_ms=1500", "scan_ms=300")
    # Thirteen clients reconnect constantly. A smaller pre-authentication budget
    # drops sockets of either tenant during bursts, which is tested separately.
    limits = limits.replace("connections=40", "connections=48")
    # With a queue the same sixteen sockets are a budget of four and twelve waiters.
    limits = limits.replace("unauthenticated=8", f"unauthenticated={16 - waiters}")
    limits += f"\nauth_waiters={waiters}"
    with (
        pair(limits, 300, (noisy_tenant, quiet), av) as (lab, slots),
        concurrent.futures.ThreadPoolExecutor(13) as pool,
    ):
        lab.origin.record = False
        jobs = [pool.submit(flood, lab, i) for i in range(12)]
        jobs.append(pool.submit(steady, lab))
        end = time.monotonic() + seconds
        memory, rotations, stalls = [], 0, 0
        try:
            while time.monotonic() < end:
                time.sleep(0.5)
                for job in jobs:
                    if job.done():
                        job.result()
                state = sample(lab)
                for t in state["tenants"]:
                    row = used(t)
                    for key, value in row.items():
                        name, _, part = key.partition("_")
                        limit = (t[name][part] if name in ("yara", "clam") else t[key])[
                            "limit"
                        ]
                        assert 0 <= value <= limit, (key, value, limit)
                        peak = peaks.setdefault(t["name"], {})
                        peak[key] = max(peak.get(key, 0), value)
                memory.append(
                    {
                        "proxy": rss(lab.proc.pid),
                        noisy_tenant: rss(slots[noisy_tenant].proc.pid),
                        quiet: rss(slots[quiet].proc.pid),
                        "quiet_worker": rss(slots[quiet].ready()),
                    }
                )
                if rng.random() < 0.3:
                    with contextlib.suppress(ProcessLookupError):
                        os.kill(slots[noisy_tenant].ready(), signal.SIGSTOP)
                        stalls += 1
                if rng.random() < 0.05:
                    # No steady request is in flight, so retirement cannot close it.
                    with gate:
                        count = lab.log.read_text().count("reload ")
                        # Another version each time, so traffic changes generation.
                        lab.write(f"{lab.active}\n# {rotations}\n")
                        lab.proc.send_signal(signal.SIGHUP)
                        wait_until(
                            lambda c=count: lab.log.read_text().count("reload ") > c
                        )
                        rotations += 1
        finally:
            stop.set()
        for job in jobs:
            job.result(10)
        wait_until(lambda: idle(lab), seconds=50)
        settled_rss = rss(lab.proc.pid)
        state = sample(lab)
        final = {t["name"]: t for t in state["tenants"]}
        observations, held = observed(lab, engine)
        assert held == 0
        # Nothing in this load may end a slot without the supervisor's report.
        assert observations["killed"] >= stalls // 2, observations
        cpu = proc_stats(lab.proc)["cpu_ns"] / 1e9
        assert state["global"]["unauthenticated"]["refused"] == 0, state["global"]
        assert once(lab, quiet) == 200
        # The last stall may have left a stopped child that nothing has used yet.
        wait_until(lambda: once(lab, noisy_tenant) == 200, seconds=10)
        log = lab.log.read_text()
    # A reload may meet a generation that still drains. Most must succeed.
    versions = set(re.findall(r"reload activated version=(\w+)", log))
    assert 4 * len(versions) >= 3 * rotations, (len(versions), rotations)
    refused = {
        k: v["refused"]
        for k, v in final[quiet].items()
        if isinstance(v, dict) and "refused" in v
    }
    assert not any(refused.values()), refused
    assert (
        final[quiet][engine]["expired"]
        == final[quiet][engine]["waiting"]["refused"]
        == 0
    )
    assert (
        final[noisy_tenant][engine]["expired"]
        + final[noisy_tenant][engine]["waiting"]["refused"]
        > 0
    )
    settled = memory[len(memory) // 4 :]
    half = len(settled) // 2
    growth = {
        k: max(m[k] for m in settled[half:]) - max(m[k] for m in settled[:half])
        for k in settled[0]
    }
    assert growth["proxy"] < 32 * 1024, growth
    latencies.sort()
    print(
        json.dumps(
            {
                "engine": engine,
                "seconds": seconds,
                "proxy_cpu_seconds": round(cpu, 1),
                "slot": observations,
                "slot_recovery": state["counts"][f"{engine}_recovery"],
                "bounds_us": state["bounds_us"],
                "steady_requests": len(latencies),
                "steady_ms": {
                    q: round(latencies[int(len(latencies) * q / 100)] * 1000, 3)
                    for q in (50, 95, 99)
                }
                | {"max": round(latencies[-1] * 1000, 3)},
                "noisy_outcomes": {str(k): v for k, v in noisy.items()},
                "stalls": stalls,
                "reload_signals": rotations,
                "reloads_activated": log.count("reload activated"),
                "peaks": peaks,
                "rss_kib_peak": {k: max(m[k] for m in memory) for k in memory[0]},
                "rss_kib_growth_between_halves": growth,
                "proxy_rss_kib_series": [
                    m["proxy"] for m in memory[:: max(1, len(memory) // 30)]
                ],
                "proxy_rss_kib_idle_after": settled_rss,
                "final": final,
            },
            indent=1,
        )
    )


if __name__ == "__main__":
    if not __debug__:
        raise SystemExit("tests require assertions")
    if sys.argv[1:2] == ["--soak"]:
        soak(int(sys.argv[2]), "--clamd" in sys.argv, 12 * ("--queue" in sys.argv))
    else:
        unittest.main(argv=sys.argv[:1], verbosity=2)
