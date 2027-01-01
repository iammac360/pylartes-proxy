"""Adversarial integration checks, restricted to the ephemeral loopback lab."""

import concurrent.futures
import contextlib
import queue
import signal
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from unittest.mock import patch

import h11

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "bench"))
from lab import BIN, FILES, PDF, YARA, Lab, credentials, wait_until
from metrics import export
from run import sample


def issue(lab, name, days=1, san="origin.test", issuer="origin"):
    tmp = lab.tmp
    (tmp / "test.ext").write_text(
        f"subjectAltName=DNS:{san}\nextendedKeyUsage=serverAuth\n"
    )
    subprocess.run(
        [
            "openssl",
            "x509",
            "-req",
            "-in",
            issuer + ".csr",
            "-CA",
            issuer + ".ca.pem",
            "-CAkey",
            issuer + ".ca.key",
            "-CAcreateserial",
            "-days",
            str(days),
            "-extfile",
            "test.ext",
            "-out",
            name + ".pem",
        ],
        cwd=tmp,
        check=True,
        capture_output=True,
    )
    return tmp / (name + ".pem")


class Security(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.lab = Lab()
        cls.addClassCleanup(cls.lab.close)

    def proxy(self, *modes, limits=""):
        return self.lab.proxy(self.lab.config(modes, limits))

    def once(self, mode, path="/clean", code=200, **kw):
        with self.lab.connect(mode) as client:
            self.assertEqual(
                client.request(path, **kw), (code, FILES[path] if code == 200 else b"")
            )

    def raw(self, mode="http", method="GET", length=None, path="/clean"):
        name = f"origin.test:{self.lab.origin.server_port}"
        cl = "" if length is None else f"Content-Length: {length}\r\n"
        return f"{method} http://{name}{path} HTTP/1.1\r\nHost: {name}\r\n{self.lab.auth(mode)}{cl}\r\n".encode()

    def test_independent_parser_and_pipelining(self):
        with self.proxy("http"), self.lab.connect("http") as c:
            cases = [("POST", b"abc"), ("GET", b""), ("PUT", b"d" * 4100)]
            wire = b""
            for method, data in cases:
                msg = self.raw(method=method, length=len(data)) + data
                server = h11.Connection(h11.SERVER)
                for pos in range(0, len(msg), 11):
                    server.receive_data(msg[pos : pos + 11])
                self.assertEqual(server.next_event().method, method.encode())
                if data:
                    self.assertEqual(server.next_event().data, data)
                self.assertIsInstance(server.next_event(), h11.EndOfMessage)
                wire += msg
            c.sock.sendall(wire)
            # Independent h11 response parser checks both length and next head.
            tail = b""
            for method, data in cases:
                client = h11.Connection(h11.CLIENT)
                client.send(
                    h11.Request(
                        method=method,
                        target="/clean",
                        headers=[("host", "origin.test")],
                    )
                )
                client.send(h11.EndOfMessage())
                if tail:
                    client.receive_data(tail)
                received = bytearray()
                while True:
                    event = client.next_event()
                    if event is h11.NEED_DATA:
                        part = c.sock.recv(4096)
                        self.assertTrue(part)
                        client.receive_data(part)
                    elif isinstance(event, h11.Response):
                        self.assertEqual(event.status_code, 200)
                    elif isinstance(event, h11.Data):
                        received.extend(event.data)
                    elif isinstance(event, h11.EndOfMessage):
                        break
                    else:
                        self.fail(str(event))
                tail = client.trailing_data[0]
                self.assertEqual(received, FILES["/clean"])
            self.assertEqual(
                [x[2] for x in self.lab.origin.received[-3:]],
                [b"abc", b"", b"d" * 4100],
            )
            for payload in [
                self.raw().replace(b"HTTP/1.1", b"HTTP/1.1\r\nHost: duplicate.test"),
                self.raw().replace(b"HTTP/1.1", b"HTTP/1.1\r\nContent-Length: junk"),
            ]:
                with self.assertRaises(h11.RemoteProtocolError):
                    oracle = h11.Connection(h11.SERVER)
                    oracle.receive_data(payload)
                    oracle.next_event()
                with self.lab.connect("http") as bad:
                    bad.sock.sendall(payload)
                    self.assertIn(b" 400 ", bad.sock.recv(256))

    def test_upstream_framing_and_partial_bodies(self):
        with self.proxy("yara", "http"):
            for msg in [
                b"200 OK\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n",
                b"200 OK\r\nContent-Length: 100\r\n\r\n" + PDF,
                b"103 Early Hints\r\n\r\n",
                b"200 OK\r\nContent-Length: 1\r\nContent-Length: 2\r\n\r\nx",
            ]:
                self.lab.origin.wire = b"HTTP/1.1 " + msg
                self.once("yara", "/wire", 502)
            self.lab.origin.wire = b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"
            with self.lab.connect("http") as c:
                c.sock.sendall(self.raw(path="/wire") + self.raw())
                with c.sock.makefile("rb") as f:
                    responses = f.read()
                self.assertEqual(responses.count(b"HTTP/1.1"), 1)
            self.once("yara", "/empty")
            self.once("yara", code=403, extra="Range: bytes=0-1\r\n")
            self.once("yara", code=403, extra="Content-Transfer-Encoding: base64\r\n")
            self.once(
                "yara", code=403, data=PDF, extra="Content-Type: multipart/mixed\r\n"
            )

    def test_upload_interruption_and_byte_pressure(self):
        with self.proxy("yara", limits="buffered_bytes=2097152"):
            before = len(self.lab.origin.received)
            with self.lab.connect("yara") as c:
                c.sock.sendall(self.raw("yara", "POST", 2097152) + PDF)
                wait_until(
                    lambda: sample(self.lab)["gauges"]["buffered_bytes"] == 2097152
                )
                self.once("yara", code=503, data=PDF)
                c.sock.shutdown(socket.SHUT_WR)
                self.assertIn(b" 502 ", c.sock.recv(512))
            self.assertEqual(len(self.lab.origin.received), before)
            self.once("yara", data=PDF)
            with self.lab.connect("yara") as c:
                c.sock.sendall(self.raw("yara", "POST", 2097153))
                self.assertIn(b" 413 ", c.sock.recv(512))

    def test_truncated_stream_never_appends_an_error_or_next_response(self):
        lab = self.lab
        lab.origin.wire = b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\n" + PDF
        before = len(lab.origin.received)
        with self.proxy("http"), lab.connect("http") as c:
            c.sock.sendall(self.raw(path="/wire") + self.raw())
            with c.sock.makefile("rb") as reader:
                header, body = reader.read().split(b"\r\n\r\n", 1)
            self.assertTrue(header.startswith(b"HTTP/1.1 200 "))
            self.assertEqual(body, PDF)
            self.assertEqual(len(lab.origin.received), before + 1)

    def test_abort_during_inspected_write_releases_capacity(self):
        lab = self.lab
        size = 8 << 20
        # Far larger than the local send window. Observe the verdict and
        # first bytes before cancelling a deliberately stalled downstream.
        config = lab.config(["yara"], f"buffered_bytes={size}").replace(
            "body_bytes=2097152", f"body_bytes={size}"
        )
        data = PDF + b"x" * (size - len(PDF))
        with patch.dict(FILES, {"/stalled": data}), lab.proxy(config):
            with lab.connect("yara") as c:
                c.sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4096)
                c.sock.sendall(self.raw("yara", path="/stalled"))
                with c.sock.makefile("rb") as reader:
                    self.assertIn(b" 200 ", reader.readline())
                    while (line := reader.readline()) != b"\r\n":
                        self.assertTrue(line)
                    self.assertEqual(reader.read(len(PDF)), PDF)
                snapshot = sample(lab)
                self.assertEqual(snapshot["counts"]["yara"]["count"], 1)
                self.assertEqual(snapshot["gauges"]["buffered_bytes"], size)
                self.once("yara", code=503)
            wait_until(lambda: sample(lab)["gauges"]["buffered_bytes"] == 0)
            self.once("yara")
            self.once("yara", "/yara", 403)

    def test_admission_slow_connections_and_recovery(self):
        with self.proxy("http", limits="connections=2\nsession_secs=1"):
            with self.lab.connect("http") as a, self.lab.connect("http") as b:
                for c in [a, b]:
                    c.sock.sendall(b"G")
                wait_until(lambda: sample(self.lab)["counts"]["accepted"] == 2)
                with (
                    self.lab.connect("http") as c,
                    contextlib.suppress(ConnectionResetError),
                ):
                    self.assertEqual(c.sock.recv(1), b"")
                self.assertEqual(a.sock.recv(1), b"")
            wait_until(lambda: sample(self.lab)["counts"]["expired"] >= 1)
            self.once("http")

    def test_slow_upstream_and_disconnected_scans(self):
        lab = self.lab
        lab.origin.resume.clear()
        lab.origin.delayed.clear()
        with self.proxy("av", "http", limits="requests=1\nsession_secs=1\nclam=1"):
            try:
                with lab.connect("http") as stalled:
                    stalled.sock.sendall(self.raw(path="/slow"))
                    self.assertTrue(lab.origin.delayed.wait(2))
                    self.once("http", code=503)
                    self.assertEqual(stalled.sock.recv(1), b"")
            finally:
                lab.origin.resume.set()
            self.once("http")
            lab.fake.entered.clear()
            lab.fake.release.clear()
            try:
                with lab.connect("av") as gone:
                    gone.sock.sendall(self.raw("av"))
                    self.assertTrue(lab.fake.entered.wait(2))
                self.assertGreater(sample(lab)["gauges"]["buffered_bytes"], 0)
                wait_until(lambda: sample(lab)["gauges"]["in_flight"] == 0)
                self.assertEqual(sample(lab)["gauges"]["buffered_bytes"], 0)
            finally:
                lab.fake.release.set()
            self.once("av")

    def test_concurrent_scanner_deadlines_do_not_terminate_peer_work(self):
        lab = self.lab
        # Both independent fake INSTREAM handlers have consumed their uploads.
        # Keep them alive past the proxy deadline, then check for late delivery.
        arrived = threading.Barrier(3, timeout=3)
        release = threading.Event()
        handlers = queue.Queue()
        observed = queue.Queue()

        def observe(sock, _address):
            # A partial HTTP head would never reach Origin.do_GET.
            sock.settimeout(4)
            observed.put(sock.recv(1))

        def stall(_timeout):
            handlers.put(threading.current_thread())
            arrived.wait()
            release.wait(5)

        with (
            self.proxy("av", "av_unknown", limits="clam=2\nscan_ms=750"),
            concurrent.futures.ThreadPoolExecutor(2) as pool,
        ):
            for _ in range(2):
                with (
                    patch.object(lab.fake.release, "wait", stall),
                    patch.object(lab.origin, "finish_request", observe),
                ):
                    release.clear()
                    try:
                        jobs = [
                            pool.submit(self.once, mode, code=504, data=PDF)
                            for mode in ("av", "av_unknown")
                        ]
                        arrived.wait()
                        for job in jobs:
                            job.result(3)
                        peers = [handlers.get(timeout=1) for _ in jobs]
                        self.assertTrue(all(t.is_alive() for t in peers))
                        self.assertEqual(sample(lab)["gauges"]["buffered_bytes"], 0)
                    finally:
                        release.set()
                    for thread in peers:
                        thread.join(2)
                        self.assertFalse(thread.is_alive())
                        self.assertEqual(observed.get(timeout=2), b"")
                self.once("av", data=PDF)
                self.once("av_unknown", "/virus", 403)
            self.assertEqual(sample(lab)["counts"]["scan_timeout"], 4)

    def test_shared_scanner_pressure_across_tenants(self):
        lab = self.lab
        with (
            self.proxy(
                "av", "av_unknown", "http", limits="clam=1\nwaiters=1\nqueue_ms=20"
            ),
            concurrent.futures.ThreadPoolExecutor(1) as pool,
        ):
            for busy, other in (("av", "av_unknown"), ("av_unknown", "av")):
                before = len(lab.origin.received)
                lab.fake.entered.clear()
                lab.fake.release.clear()
                try:
                    job = pool.submit(self.once, busy, data=PDF)
                    self.assertTrue(lab.fake.entered.wait(2))
                    for _ in range(5):
                        self.once(other, code=503, data=PDF)
                    self.assertEqual(len(lab.origin.received), before)
                    self.once("http")
                finally:
                    lab.fake.release.set()
                job.result(3)
                self.once(other, data=PDF)
            self.assertEqual(sample(lab)["counts"]["clam_failed"], 10)

    def test_shared_byte_pressure_across_tenants(self):
        lab = self.lab
        before = len(lab.origin.received)
        with self.proxy("yara", "av", limits="buffered_bytes=2097152"):
            with lab.connect("yara") as slow:
                slow.sock.sendall(self.raw("yara", "POST", 2097152) + PDF)
                wait_until(lambda: sample(lab)["gauges"]["buffered_bytes"] == 2097152)
                self.once("av", code=503, data=PDF)
            wait_until(lambda: sample(lab)["gauges"]["buffered_bytes"] == 0)
            self.assertEqual(len(lab.origin.received), before)
            self.once("av", data=PDF)

    def test_scanner_eof_timeout_and_metrics(self):
        lab = self.lab
        with self.proxy("tunnel", "tls", "av", "cached", limits="scan_ms=150"):
            for mode in ("tunnel", "tls", "cached", "cached"):
                self.once(mode)
            try:
                lab.fake.override = b"stream: "
                self.once("av", code=503)
                lab.fake.override = None
                lab.fake.release.clear()
                self.once("av", code=504)
            finally:
                lab.fake.override = None
                lab.fake.release.set()
            self.once("av")
            snapshot = sample(lab)
            counts = snapshot["counts"]
            self.assertEqual((counts["hits"], counts["misses"]), (1, 1))
            self.assertEqual(
                (counts["tls_bypass"], counts["clam_failed"], counts["scan_timeout"]),
                (1, 2, 1),
            )
            for name in (
                "policy",
                "exchange",
                "tls_upstream",
                "tls_downstream",
                "yara_queue",
                "yara_service",
                "clam_queue",
                "clam_service",
            ):
                self.assertGreater(sum(counts[name]["bins"]), 0)
            prom = "\n".join(export(snapshot))
            self.assertIn('pylartes_clam_service_seconds_bucket{le="+Inf"} 3', prom)
            self.assertNotIn("origin.test", prom)
            self.assertFalse(any(t in prom for t in lab.tokens.values()))

    def test_revoke_mid_scan_and_tunnel(self):
        lab = self.lab
        lab.fake.entered.clear()
        lab.fake.release.clear()
        config = lab.config(["av", "tunnel"])
        try:
            with (
                lab.proxy(config) as p,
                lab.connect("tunnel") as tunnel,
                lab.connect("av") as av,
            ):
                av.sock.sendall(self.raw("av"))
                self.assertTrue(lab.fake.entered.wait(2))
                lab.write(lab.config(["http"]))
                p.send_signal(signal.SIGHUP)
                wait_until(lambda: "reload activated" in lab.log.read_text())
                self.assertEqual(tunnel.sock.recv(1), b"")
                lab.fake.release.set()
                with av.sock.makefile("rb") as reader:
                    wire = reader.read()
                self.assertIn(b" 403 ", wire)
                self.assertNotIn(PDF, wire)
                self.once("av", code=407)
        finally:
            lab.fake.release.set()

    def test_issuer_name_expiry_and_config(self):
        lab = self.lab
        original = lab.secure.tls
        try:
            with self.proxy("tls"):
                for name, days, san in [
                    ("expired", -1, "origin.test"),
                    ("other", 1, "other.test"),
                ]:
                    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
                    context.load_cert_chain(
                        issue(lab, name, days, san), lab.tmp / "origin.key"
                    )
                    lab.secure.tls = context
                    with self.assertRaises(ConnectionRefusedError) as err:
                        lab.connect("tls")
                    self.assertEqual(err.exception.args, (502,))
        finally:
            lab.secure.tls = original
        config = lab.config(["tls"])
        issue(lab, "expired-inspection", -1, issuer="inspection")
        issue(lab, "wrong-san", san="other.test", issuer="inspection")
        for candidate in [
            config.replace("inspection.ca.pem", "origin.ca.pem"),
            config.replace("inspection.ca.pem", "missing.pem"),
            config.replace("inspection.pem", "expired-inspection.pem"),
            config.replace("inspection.pem", "wrong-san.pem"),
            config.replace("inspection.key", "origin.key"),
            config.replace("origin.ca.pem", "missing.pem"),
            config.replace("inspection_ca=", "unknown="),
        ]:
            result = subprocess.run(
                [BIN, lab.write(candidate)], capture_output=True, timeout=4, check=False
            )
            self.assertNotEqual(result.returncode, 0)
            self.assertNotIn(b"PRIVATE KEY", result.stderr)

    def test_sni_alpn_and_certificate_rotation(self):
        l = self.lab
        with self.proxy("tls") as p:
            for name, protocol in [("wrong.test", "http/1.1"), ("origin.test", "h2")]:
                ctx = ssl.create_default_context(
                    cafile=str(l.tmp / "inspection.ca.pem")
                )
                ctx.minimum_version = ssl.TLSVersion.TLSv1_2
                ctx.set_alpn_protocols([protocol])
                with socket.create_connection(
                    ("127.0.0.1", l.proxy_port), timeout=3
                ) as sock:
                    host = f"origin.test:{l.secure.server_port}"
                    sock.sendall(
                        f"CONNECT {host} HTTP/1.1\r\nHost: {host}\r\n{l.auth('tls')}\r\n".encode()
                    )
                    self.assertIn(b" 200 ", sock.recv(1024))
                    with self.assertRaises(ssl.SSLError):
                        ctx.wrap_socket(sock, server_hostname=name)
            with l.connect("tls") as old:
                cert = old.sock.getpeercert(binary_form=True)
                issue(l, "fresh", issuer="inspection")
                l.write(l.config(["tls"]).replace("inspection.pem", "fresh.pem"))
                p.send_signal(signal.SIGHUP)
                wait_until(lambda: "reload activated" in l.log.read_text())
                self.assertEqual(old.sock.recv(1), b"")

            def verified(_):
                with l.connect("tls") as client:
                    self.assertNotEqual(client.sock.getpeercert(binary_form=True), cert)
                    self.assertEqual(client.request()[0], 200)

            with concurrent.futures.ThreadPoolExecutor(4) as pool:
                list(pool.map(verified, range(8)))

    def test_fatal_tls_alert_after_connect_releases_only_slot(self):
        lab = self.lab
        host = f"origin.test:{lab.secure.server_port}"
        connect = f"CONNECT {host} HTTP/1.1\r\nHost: {host}\r\n{lab.auth('tls')}\r\n"
        with self.proxy("tls", limits="handshakes=1"):
            with socket.create_connection(
                ("127.0.0.1", lab.proxy_port), timeout=3
            ) as sock:
                sock.sendall(connect.encode())
                with sock.makefile("rb") as reader:
                    self.assertEqual(
                        reader.readline(), b"HTTP/1.1 200 Connection Established\r\n"
                    )
                    self.assertEqual(reader.readline(), b"\r\n")
                    with self.assertRaises(ConnectionRefusedError) as err:
                        lab.connect("tls")
                    self.assertEqual(err.exception.args, (503,))
                    # Fatal handshake_failure on the downstream TLS leg.
                    sock.sendall(bytes.fromhex("15 03 03 00 02 02 28"))
                    self.assertNotIn(b"HTTP/", reader.read())
            wait_until(lambda: sample(lab)["gauges"]["handshakes"] == 0)
            self.once("tls")
            self.assertEqual(sample(lab)["counts"]["tls_bypass"], 0)

    def test_root_and_credential_churn(self):
        lab = self.lab
        with tempfile.TemporaryDirectory(dir=lab.tmp) as tmp:
            credentials(Path(tmp))
            original = lab.config(["tls", "cached"])
            # Independently issued leaf, new trust root and new bearer for the same tenant.
            with patch.dict(lab.tokens, {"cached": lab.tokens["yara"]}):
                rotated = lab.config(["tls", "cached"]).replace(
                    f"{lab.tmp}/inspection.", f"{tmp}/inspection."
                )
            roots = [
                lab.ca["inspection"],
                ssl.create_default_context(cafile=f"{tmp}/inspection.ca.pem"),
            ]
            saved = lab.tokens["cached"]
            with (
                patch.dict(lab.ca),
                patch.dict(lab.tokens),
                lab.proxy(original) as proc,
            ):

                def publish(config, expected):
                    before = lab.log.read_text().count(expected)
                    lab.write(config)
                    proc.send_signal(signal.SIGHUP)
                    wait_until(lambda: lab.log.read_text().count(expected) > before)

                for index in range(1, 7):
                    new = index % 2
                    old_auth = lab.auth("cached")
                    with lab.connect("cached") as old:
                        self.assertEqual(old.request()[0], 200)
                        # A mismatched inspection root must leave the old generation usable.
                        candidate = rotated if new else original
                        bad = candidate.replace("inspection.ca.pem", "origin.ca.pem")
                        publish(bad, "reload rejected")
                        self.assertEqual(old.request()[0], 200)
                        publish(candidate, "reload activated")
                        self.assertEqual(old.sock.recv(1), b"")
                    with self.assertRaises(ssl.SSLCertVerificationError):
                        lab.connect("tls")
                    lab.ca["inspection"] = roots[new]
                    lab.tokens["cached"] = lab.tokens["yara"] if new else saved
                    self.once("tls")
                    self.once("cached", code=407, auth=old_auth)
                    self.once("cached", "/yara", 403)
                    wait_until(lambda: sample(lab)["gauges"]["active_connections"] == 0)
                self.assertEqual(sample(lab)["counts"]["reload_failed"], 6)

    def test_cache_context_and_policy_revocation(self):
        l = self.lab
        config = l.config(["cached", "yara"]).replace('name="yara"', 'name="neighbor"')
        # A second cache owner with a rule which rejects the first tenant's clean object.
        first, second = config.rsplit("[[tenant]]", 1)
        config = (
            first
            + "[[tenant]]"
            + second.replace(YARA.decode(), "PYLARTES-NEW-RULE")
            + "cache_entries=8\n"
        )
        with l.proxy(config) as p:
            with concurrent.futures.ThreadPoolExecutor(6) as pool:
                list(pool.map(lambda _: self.once("cached"), range(24)))
            self.once("yara", code=403)
            self.once("cached", "/yara", 403)
            self.assertGreater(sample(l)["counts"]["hits"], 0)
            with l.connect("cached") as old:
                self.assertEqual(old.request()[0], 200)
                l.write(
                    l.config(["cached"])
                    .replace('class="C"', 'class="E"')
                    .replace("cache_entries=16", "")
                    .replace("cache_max_bytes=1048576", "")
                )
                p.send_signal(signal.SIGHUP)
                wait_until(lambda: "reload activated" in l.log.read_text())
                self.assertEqual(old.sock.recv(1), b"")
                self.once("cached", code=403)

    def test_version_change_in_flight_and_shutdown(self):
        l = self.lab
        with self.proxy("av", "http") as p:
            l.fake.entered.clear()
            l.fake.release.clear()
            try:
                with concurrent.futures.ThreadPoolExecutor(1) as pool:
                    f = pool.submit(self.once, "av", "/clean", 503)
                    self.assertTrue(l.fake.entered.wait(2))
                    l.fake.version = b"ClamAV fixture/2\0"
                    l.fake.release.set()
                    f.result(4)
                self.once("av", code=503)
            finally:
                l.fake.release.set()
                l.fake.version = b"ClamAV fixture/1\0"
            self.once("av")
            with l.connect("http") as c:
                c.sock.sendall(b"GET ")
                p.terminate()
                self.assertEqual(p.wait(5), 0)


if __name__ == "__main__":
    unittest.main(verbosity=2)
