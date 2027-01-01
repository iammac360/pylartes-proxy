"""Private loopback fixtures shared by the correctness and measurement runners."""

import contextlib
import hashlib
import http.client
import http.server
import os
import re
import secrets
import shutil
import socket
import socketserver
import ssl
import subprocess
import tempfile
import threading
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
BIN = ROOT / "target/release/pylartes"
HOST = "origin.test"
YARA = b"PYLARTES-YARA-FIXTURE"
AV = b"PYLARTES-CLAM-FIXTURE"
# Standard harmless 68-byte antivirus test record, assembled in memory.
EICAR = (
    b"X5O!P%@AP[4" + b"\\PZX54(P^)7CC)7}$EICAR-" + b"STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
)
assert len(EICAR) == 68
PNG = b"\x89PNG\r\n\x1a\n"
PDF = b"%PDF-1.7\n"
FILES = {
    "/empty": b"",
    "/eicar": EICAR,
    "/clean": PDF + b"synthetic fixture PYLARTES-NEW-RULE",
    "/image.png": PNG + b"synthetic prefix only",
    "/wrong.png": b"not a PNG",
    "/unknown": b"unknown format",
    "/compressed": PDF + b"unsupported",
    "/archive": b"PK\x03\x04synthetic archive",
    "/yara": PDF + YARA,
    "/virus": PDF + AV,
    "/oversize": PDF + b"A" * (2 << 20),
}


def wait_until(predicate, seconds=10, interval=0.01):
    deadline = time.monotonic() + seconds
    while not (result := predicate()):
        if time.monotonic() >= deadline:
            raise TimeoutError("fixture did not become ready")
        time.sleep(interval)
    return result


class Origin(http.server.BaseHTTPRequestHandler):
    disable_nagle_algorithm = True
    protocol_version = "HTTP/1.1"

    def log_message(self, *args):
        pass

    def do_GET(self):
        body = self.rfile.read(int(self.headers.get("Content-Length", "0")))
        if self.server.record:
            self.server.received.append((self.path, self.headers, body))
        if self.path == "/slow":
            self.server.delayed.set()
            self.server.resume.wait(4)
            self.close_connection = True
            return
        if self.path == "/wire":
            self.wfile.write(self.server.wire)
            self.close_connection = True
            return
        data = FILES[self.path]
        self.send_response(200)
        self.send_header(
            "Content-Type",
            "image/png" if self.path.endswith(".png") else "application/pdf",
        )
        self.send_header("Content-Length", str(len(data)))
        if self.path == "/compressed":
            self.send_header("Content-Encoding", "gzip")
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(data)

    do_HEAD = do_POST = do_PUT = do_GET


class OriginServer(http.server.ThreadingHTTPServer):
    request_queue_size = 256
    record = True

    def get_request(self):
        client, addr = super().get_request()
        client.settimeout(15)
        if self.tls:
            client = self.tls.wrap_socket(
                client, server_side=True, do_handshake_on_connect=False
            )
        return client, addr

    def handle_error(self, request, client_address):
        import sys

        if not isinstance(sys.exception(), (ConnectionError, ssl.SSLError)):
            super().handle_error(request, client_address)


class Scanner(socketserver.StreamRequestHandler):
    """Deterministic protocol fault injection. Never used for AV speed results."""

    def handle(self):
        cmd = bytearray()
        while not cmd.endswith(b"\0") and len(cmd) < 32:
            if not (byte := self.rfile.read(1)):
                return
            cmd.extend(byte)
        if cmd == b"zPING\0":
            self.wfile.write(b"PONG\0")
        elif cmd == b"zVERSION\0":
            self.wfile.write(self.server.version)
        elif cmd == b"zINSTREAM\0":
            data = bytearray()
            while size := int.from_bytes(self.rfile.read(4), "big"):
                data.extend(self.rfile.read(size))
            self.server.entered.set()
            self.server.release.wait(5)
            result = b"stream: Fixture FOUND\0" if AV in data else b"stream: OK\0"
            with contextlib.suppress(BrokenPipeError):
                self.wfile.write(self.server.override or result)


def credentials(tmp):
    def run(*args):
        subprocess.run(["openssl", *args], cwd=tmp, check=True, capture_output=True)

    for name in ("origin", "inspection"):
        ca, key = name + ".ca.pem", name + ".ca.key"
        run(
            "req",
            "-x509",
            "-newkey",
            "ec",
            "-pkeyopt",
            "ec_paramgen_curve:prime256v1",
            "-addext",
            "keyUsage=critical,keyCertSign,cRLSign",
            "-nodes",
            "-days",
            "1",
            "-subj",
            "/CN=Lab " + name,
            "-out",
            ca,
            "-keyout",
            key,
        )
        run(
            "req",
            "-new",
            "-newkey",
            "ec",
            "-pkeyopt",
            "ec_paramgen_curve:prime256v1",
            "-nodes",
            "-subj",
            "/CN=origin.test",
            "-out",
            name + ".csr",
            "-keyout",
            name + ".key",
        )
        (tmp / "ext").write_text(
            "subjectAltName=DNS:origin.test\nextendedKeyUsage=serverAuth\n"
        )
        run(
            "x509",
            "-req",
            "-in",
            name + ".csr",
            "-CA",
            ca,
            "-CAkey",
            key,
            "-CAcreateserial",
            "-days",
            "1",
            "-extfile",
            "ext",
            "-out",
            name + ".pem",
        )


def stop(process):
    if process.poll() is None:
        process.terminate()
        try:
            process.wait(5)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait()


class Lab(contextlib.ExitStack):
    def __init__(self, real_av=False):
        super().__init__()
        # A failed constructor never reaches the caller's with-statement.
        try:
            self._start(real_av)
        except BaseException:
            self.close()
            raise

    def _start(self, real_av):
        self.tmp = tmp = Path(self.enter_context(tempfile.TemporaryDirectory()))
        self.callback(self._keep_logs)
        credentials(tmp)
        self.tokens = {
            k: secrets.token_urlsafe(32)
            for k in (
                "http",
                "tunnel",
                "tls",
                "tls_yara",
                "tls_av",
                "tls_both",
                "av_unknown",
                "yara",
                "av",
                "both",
                "cached",
                "prefix",
                "strict",
                "unknown",
                "badca",
                "blocked",
            )
        }
        self.ca = {}
        for n in ("origin", "inspection"):
            self.ca[n] = ssl.create_default_context(cafile=str(tmp / (n + ".ca.pem")))
            self.ca[n].set_alpn_protocols(["http/1.1"])
        self.origin = self.server(OriginServer(("127.0.0.1", 0), Origin))
        self.secure = self.server(OriginServer(("127.0.0.1", 0), Origin))
        self.origin.tls = None
        self.origin.delayed = threading.Event()
        self.origin.resume = threading.Event()
        self.secure.tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self.secure.tls.load_cert_chain(tmp / "origin.pem", tmp / "origin.key")
        self.origin.received, self.secure.received = [], []
        self.socket_path = str(tmp / "clam.sock")
        self.daemon = None
        if real_av:
            self.start_clamd()
        else:
            self.fake = self.server(
                socketserver.ThreadingUnixStreamServer(self.socket_path, Scanner)
            )
            self.fake.release = threading.Event()
            self.fake.release.set()
            self.fake.entered = threading.Event()
            self.fake.override = None
            self.fake.version = b"ClamAV fixture/1\0"
            self.av_version = "ClamAV fixture/1"

    def _keep_logs(self):
        """Runs after every process has stopped. Configuration and keys stay behind."""
        target = os.environ.get("PYLARTES_LOG_DIR")
        if target:
            for log in self.tmp.glob("*.log"):
                shutil.copyfile(log, Path(target) / f"{self.tmp.name}.{log.name}")

    def server(self, instance):
        self.enter_context(instance)
        thread = threading.Thread(
            target=instance.serve_forever, args=(0.05,), daemon=True
        )

        def shutdown():
            # shutdown() waits forever if serve_forever never started.
            if thread.is_alive():
                instance.shutdown()
                thread.join()

        self.callback(shutdown)
        thread.start()
        return instance

    def _stop_daemon(self):
        if self.daemon is not None:
            stop(self.daemon)

    def start_clamd(self):
        db = self.tmp / "db"
        db.mkdir()
        (db / "fixture.ndb").write_text(
            "PylartesFixture:0:*:" + AV.hex() + "\nEicarTest:0:*:" + EICAR.hex() + "\n"
        )
        conf = self.tmp / "clamd.conf"
        # Older distribution packages predate the explicit CVD certificate directory.
        version = subprocess.check_output(
            ["clamd", "--version", "-c", "/dev/null"], text=True, timeout=5
        )
        major, minor = map(int, re.search(r"ClamAV (\d+)\.(\d+)", version).groups())
        cvd = f"CVDCertsDirectory {db}\n" if (major, minor) >= (1, 5) else ""
        conf.write_text(f"""Foreground yes
DatabaseDirectory {db}
{cvd}LocalSocket {self.socket_path}
LocalSocketMode 600
StreamMaxLength 4M
MaxFileSize 4M
MaxScanSize 8M
MaxRecursion 4
MaxFiles 100
AlertExceedsMax yes
MaxThreads 4
LogTime yes
""")
        log = self.enter_context((self.tmp / "av.log").open("wb"))
        self.callback(self._stop_daemon)
        self.daemon = subprocess.Popen(["clamd", "-c", conf], stdout=log, stderr=log)

        def ready():
            if self.daemon.poll() is not None:
                raise RuntimeError((self.tmp / "av.log").read_text())
            with socket.socket(socket.AF_UNIX) as sock:
                sock.settimeout(2)
                try:
                    sock.connect(self.socket_path)
                except OSError:
                    return False
                sock.sendall(b"zVERSION\0")
                with sock.makefile("rb") as reply:
                    frame = reply.read(1025)
                if (
                    len(frame) > 1024
                    or not frame.startswith(b"ClamAV ")
                    or not frame.endswith(b"\0")
                    or b"\0" in frame[:-1]
                ):
                    raise RuntimeError("invalid clamd VERSION reply")
                return frame[:-1].decode("ascii")

        self.av_version = wait_until(ready)

    def port(self, mode):
        return (
            self.secure
            if mode in {"tunnel", "tls", "tls_yara", "tls_av", "tls_both", "badca"}
            else self.origin
        ).server_port

    def config(self, modes=None, limits="", isolation="preview"):
        # Fixtures without slots use the shared fake daemon and in-process YARA.
        text = f'listen="127.0.0.1:0"\nisolation="{isolation}"\n[limits]\nbody_bytes=2097152\n{limits}\n'
        for mode in modes or self.tokens:
            cls = {
                "prefix": "B",
                "yara": "C",
                "cached": "C",
                "tls_yara": "C",
                "av": "D",
                "tls_av": "D",
                "tls_both": "D",
                "av_unknown": "D",
                "both": "D",
                "blocked": "E",
                "strict": "C",
                "unknown": "C",
            }.get(mode, "A")
            proto = "connect" if self.port(mode) == self.secure.server_port else "http"
            token = hashlib.sha256(self.tokens[mode].encode()).hexdigest()
            text += f'[[tenant]]\nname="{mode}"\ntoken_sha256="{token}"\n'
            if cls == "D":
                text += f'clam={{socket="{self.socket_path}", version="{self.av_version}"}}\n'
            if cls == "C" or mode in {"both", "tls_both"}:
                text += (
                    f'rule=[{{id="fixture", pattern="{YARA.decode()}", severity=7}}]\n'
                )
            text += f'[[tenant.route]]\nhost="{HOST}"\nport={self.port(mode)}\nprotocol="{proto}"\nclass="{cls}"\n'
            if mode == "cached":
                text += "cache_entries=16\ncache_max_bytes=1048576\n"
            if mode in {"unknown", "av_unknown"}:
                text += "scan_unknown=true\n"
            if mode in {"tls", "tls_yara", "tls_av", "tls_both", "badca"}:
                ca = "inspection" if mode == "badca" else "origin"
                text += f"""[tenant.route.inspect]
consent=true
certificate="{self.tmp}/inspection.pem"
inspection_ca="{self.tmp}/inspection.ca.pem"
key="{self.tmp}/inspection.key"
upstream_ca="{self.tmp}/{ca}.ca.pem"
"""
        return text

    def write(self, config):
        path = self.tmp / "config.toml"
        path.write_text(config)
        path.chmod(0o600)
        return path

    @contextlib.contextmanager
    def proxy(self, config):
        cfg = self.write(config)
        self.log = self.tmp / "proxy.log"
        with self.log.open("wb") as log:
            started = time.perf_counter_ns()
            self.proc = proc = subprocess.Popen([BIN, cfg], stderr=log)
            try:

                def ready():
                    text = self.log.read_text()
                    if proc.poll() is not None:
                        raise RuntimeError(text)
                    match = re.search(r"ready listen=127\.0\.0\.1:(\d+) lab=true", text)
                    if "lab=false" in text:
                        raise RuntimeError("build with --features loopback-lab first")
                    return match

                self.proxy_port = int(wait_until(ready, interval=0.0001).group(1))
                self.start_ms = (time.perf_counter_ns() - started) / 1e6
                yield proc
            finally:
                stop(proc)

    def auth(self, mode):
        return f"Proxy-Authorization: Bearer {self.tokens[mode]}\r\n"

    def connect(self, mode, direct=False):
        return Client(self, mode, direct)


class Client:
    def __init__(self, lab, mode, direct):
        self.lab, self.mode = lab, mode
        self.authority = f"{HOST}:{lab.port(mode)}"
        tls = lab.port(mode) == lab.secure.server_port
        self.proxy_http = not direct and not tls
        self.setup_us = self.tls_us = None
        tcp = time.perf_counter_ns()
        self.sock = socket.create_connection(
            ("127.0.0.1", lab.port(mode) if direct else lab.proxy_port), timeout=10
        )
        self.tcp_us = (time.perf_counter_ns() - tcp) / 1000
        self.sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        try:
            if tls:
                if not direct:
                    msg = f"CONNECT {self.authority} HTTP/1.1\r\nHost: {self.authority}\r\n{lab.auth(mode)}\r\n"
                    start = time.perf_counter_ns()
                    self.sock.sendall(msg.encode())
                    with self.sock.makefile("rb") as stream:
                        status = int(stream.readline().split()[1])
                        while stream.readline() not in (b"\r\n", b""):
                            pass
                    if status != 200:
                        raise ConnectionRefusedError(status)
                    self.setup_us = (time.perf_counter_ns() - start) / 1000
                ca = "origin" if direct or mode == "tunnel" else "inspection"
                start = time.perf_counter_ns()
                self.sock = lab.ca[ca].wrap_socket(self.sock, server_hostname=HOST)
                self.tls_us = (time.perf_counter_ns() - start) / 1000
        except BaseException:
            self.close()
            raise

    def request(self, path="/clean", data=None, auth=None, host=None, extra=""):
        method = "GET" if data is None else "POST"
        if auth is None:
            auth = self.lab.auth(self.mode) if self.proxy_http else ""
        target = f"http://{self.authority}{path}" if self.proxy_http else path
        msg = f"{method} {target} HTTP/1.1\r\nHost: {host or self.authority}\r\n{auth}{extra}"
        if data is not None:
            msg += f"Content-Length: {len(data)}\r\n"
        self.sock.sendall((msg + "\r\n").encode() + (data or b""))
        with http.client.HTTPResponse(self.sock) as response:
            response.begin()
            return response.status, response.read()

    def close(self):
        self.sock.close()

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.close()
