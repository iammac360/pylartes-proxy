"""Production build against a hermetic network: DNS, egress, TLS and scanning.

The release build refuses private addresses, so the fixture owns a public-looking
range on a network without an external route. Roles:

  prepare DIR SLOT_DIR   write throwaway credentials and configuration
  serve DIR ADDRESS      resolver on port 53 and origins, until terminated
  check DIR PHASE        client next to the proxy, PHASE is egress, scan or a status
  local BINARY           all of it in an unprivileged namespace, without a slot
"""

import contextlib
import hashlib
import http.client
import json
import os
import secrets
import socket
import ssl
import struct
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "bench"))
from lab import FILES, PDF, YARA, Origin, OriginServer, credentials, stop

ADDRESS = "11.22.33.80"
PROXY = ("127.0.0.1", 18080)
RECORDS = {
    "origin.test": [ADDRESS],
    "private.test": ["10.9.8.7"],
    "mixed.test": [ADDRESS, "10.9.8.7"],
    "metadata.test": ["169.254.169.254"],
    "loopback.test": ["127.0.0.1"],
}
HTTP, TLS, INSPECTED, WRONG_CA = 8080, 8443, 9443, 9444
SLOT_UID = 65533


def prepare(target, slots):
    credentials(target)
    tokens = {name: secrets.token_urlsafe(32) for name in ("net", "scan")}
    (target / "tokens.json").write_text(json.dumps(tokens))
    rules = f'[{{id="fixture",pattern="{YARA.decode()}",severity=7}}]'
    text = f'listen="{PROXY[0]}:{PROXY[1]}"\n[limits]\nscan_ms=1000\n'
    for name, token in tokens.items():
        digest = hashlib.sha256(token.encode()).hexdigest()
        text += f'[[tenant]]\nname="{name}"\ntoken_sha256="{digest}"\n'
        text += "reserve={connections=32,requests=16,dns=4,handshakes=4,"
        text += f"buffered_bytes=16777216,yara={int(name == 'scan')},waiters=4}}\n"
        if name == "scan":
            text += f"rule={rules}\n"
            text += (
                f'workers={{uid={SLOT_UID},generation="g1",yara="/run/slot/slot"}}\n'
            )
            text += f'[[tenant.route]]\nhost="origin.test"\nport={HTTP}\n'
            text += 'protocol="http"\nclass="C"\n'
            continue
        for host in (*RECORDS, "missing.test"):
            text += f'[[tenant.route]]\nhost="{host}"\nport={HTTP}\n'
            text += 'protocol="http"\nclass="A"\n'
        for port in (TLS, INSPECTED, WRONG_CA):
            text += f'[[tenant.route]]\nhost="origin.test"\nport={port}\n'
            text += 'protocol="connect"\nclass="A"\n'
            if port != TLS:
                text += f"""[tenant.route.inspect]
consent=true
certificate="{target}/inspection.pem"
inspection_ca="{target}/inspection.ca.pem"
key="{target}/inspection.key"
upstream_ca="{target}/origin.ca.pem"
"""
    (target / "proxy.toml").write_text(text)
    for path in target.iterdir():
        path.chmod(0o600)
    (slots / "slot.toml").write_text(
        f'socket="/run/slot/slot"\nproxy_uid=65532\ntenant="scan"\ngeneration="g1"\n'
        f"scan_ms=1000\nbody_bytes=8388608\nrule={rules}\n"
    )


def resolver(server, queries):
    """A records for the fixture names, otherwise NXDOMAIN. No forwarding."""
    while True:
        packet, peer = server.recvfrom(512)
        labels, at = [], 12
        while size := packet[at]:
            labels.append(packet[at + 1 : at + 1 + size].decode("ascii"))
            at += 1 + size
        name = ".".join(labels).lower()
        question = packet[12 : at + 5]
        kind = struct.unpack(">H", packet[at + 1 : at + 3])[0]
        queries.append(name)
        found = RECORDS.get(name)
        answers = found if found and kind == 1 else []
        header = struct.pack(
            ">2sHHHHH", packet[:2], 0x8580 | (0 if found else 3), 1, len(answers), 0, 0
        )
        body = b"".join(
            b"\xc0\x0c" + struct.pack(">HHIH", 1, 1, 0, 4) + socket.inet_aton(a)
            for a in answers
        )
        server.sendto(header + question + body, peer)


class Recorder(Origin):
    def do_GET(self):
        # Control path for the client. Never recorded itself.
        if self.path == "/state":
            data = json.dumps(
                {
                    "queries": self.server.queries,
                    "uploads": [len(body) for _, _, body in self.server.received],
                    "malware": any(YARA in b for _, _, b in self.server.received),
                }
            ).encode()
            self.send_response(200)
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)
            return
        super().do_GET()

    do_HEAD = do_POST = do_PUT = do_GET


@contextlib.contextmanager
def serve(target, address):
    queries, received = [], []
    with contextlib.ExitStack() as stack:
        dns = stack.enter_context(socket.socket(socket.AF_INET, socket.SOCK_DGRAM))
        dns.bind((address, 53))
        threading.Thread(target=resolver, args=(dns, queries), daemon=True).start()
        for port, name in (
            (HTTP, None),
            (TLS, "origin"),
            (INSPECTED, "origin"),
            (WRONG_CA, "inspection"),
        ):
            server = stack.enter_context(OriginServer((address, port), Recorder))
            server.queries, server.received, server.tls = queries, received, None
            if name:
                server.tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
                server.tls.load_cert_chain(
                    target / f"{name}.pem", target / f"{name}.key"
                )
            threading.Thread(target=server.serve_forever, daemon=True).start()
            stack.callback(server.shutdown)
        print("fixture ready", flush=True)
        yield


def check(target, phase):
    tokens = json.loads((target / "tokens.json").read_text())

    def plain(tenant, host="origin.test", path="/clean", data=None, token=None):
        client = http.client.HTTPConnection(*PROXY, timeout=8)
        bearer = tokens[tenant] if token is None else token
        try:
            client.request(
                "GET" if data is None else "POST",
                f"http://{host}:{HTTP}{path}",
                data,
                {"Proxy-Authorization": f"Bearer {bearer}", "Host": f"{host}:{HTTP}"},
            )
            reply = client.getresponse()
            return reply.status, reply.read()
        finally:
            client.close()

    def connect(port):
        authority = f"origin.test:{port}"
        sock = socket.create_connection(PROXY, timeout=8)
        sock.sendall(
            f"CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n"
            f"Proxy-Authorization: Bearer {tokens['net']}\r\n\r\n".encode()
        )
        reply = b""
        while not reply.endswith(b"\r\n\r\n") and (byte := sock.recv(1)):
            reply += byte
        return sock, int(reply.split()[1])

    def fetch(sock, authority):
        context = ssl.create_default_context(cafile=str(target / f"{authority}.ca.pem"))
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        with context.wrap_socket(sock, server_hostname="origin.test") as tls:
            port = {"origin": TLS, "inspection": INSPECTED}[authority]
            tls.sendall(
                f"GET /clean HTTP/1.1\r\nHost: origin.test:{port}\r\n\r\n".encode()
            )
            with http.client.HTTPResponse(tls) as reply:
                reply.begin()
                return reply.status, reply.read()

    def state():
        status, body = plain("net", path="/state")
        assert status == 200, status
        return json.loads(body)

    def expect(name, actual, wanted):
        assert actual == wanted, f"{name}: {actual} instead of {wanted}"
        print("PASS", name, flush=True)

    good, denied = (200, FILES["/clean"]), (403, b"")
    if phase == "egress":
        expect("allowed name resolves and connects", plain("net"), good)
        for host in ("private.test", "mixed.test", "metadata.test", "loopback.test"):
            expect(f"{host} denied after resolution", plain("net", host), denied)
        expect("missing name fails closed", plain("net", "missing.test"), (502, b""))
        expect("unlisted name denied", plain("net", "unlisted.test"), denied)
        expect("bad credential", plain("net", token="0" * 43), (407, b""))
        seen = state()["queries"]
        expect("denied names were resolved", "private.test" in seen, True)
        expect("unlisted name never resolved", "unlisted.test" in seen, False)
        sock, status = connect(TLS)
        expect("opaque tunnel", (status, fetch(sock, "origin")), (200, good))
        sock, status = connect(INSPECTED)
        expect("verified inspection", (status, fetch(sock, "inspection")), (200, good))
        sock, status = connect(WRONG_CA)
        sock.close()
        expect("untrusted upstream chain", status, 502)
    elif phase == "scan":
        before = len(state()["uploads"])
        expect("clean download", plain("scan"), good)
        expect("clean upload", plain("scan", data=PDF), good)
        expect("blocked download", plain("scan", path="/yara"), denied)
        expect("blocked upload", plain("scan", data=PDF + YARA), denied)
        after = state()
        expect("only inspected requests delivered", len(after["uploads"]) - before, 3)
        expect("no malware upstream", after["malware"], False)
    else:
        # Poll for recovery, or require a single denial.
        wanted = int(phase)
        end = time.monotonic() + (20 if wanted == 200 else 0)
        while (reply := plain("scan", data=PDF))[0] != wanted:
            assert reply[1] == b"", "partial delivery"
            assert time.monotonic() < end, f"{reply} instead of {wanted}"
            time.sleep(0.2)
        expect("scan status", reply, good if wanted == 200 else (wanted, b""))


def local(binary):
    """Re-execute in new user, mount and network namespaces, then run everything."""
    if "PYLARTES_NAMESPACE" not in os.environ:
        os.execvpe(
            "unshare",
            ["unshare", "-Urmn", sys.executable, __file__, "local", binary],
            os.environ | {"PYLARTES_NAMESPACE": "1"},
        )
    with tempfile.TemporaryDirectory() as tmp:
        target = Path(tmp)
        (target / "resolv.conf").write_text(f"nameserver {ADDRESS}\n")
        for command in (
            "ip link set lo up",
            "ip link add fixture type dummy",
            f"ip addr add {ADDRESS}/24 dev fixture",
            "ip link set fixture up",
            f"mount --bind {target}/resolv.conf /etc/resolv.conf",
        ):
            subprocess.run(command.split(), check=True)
        (target / "slot").mkdir()
        (target / "proxy").mkdir()
        prepare(target / "proxy", target / "slot")
        log = target / "proxy.log"
        with (
            serve(target / "proxy", ADDRESS),
            log.open("w") as stream,
        ):
            process = subprocess.Popen(
                [binary, target / "proxy/proxy.toml"], stderr=stream
            )
            try:
                while "ready " not in log.read_text():
                    assert process.poll() is None, log.read_text()
                    time.sleep(0.02)
                assert "lab=false" in log.read_text(), "needs a production build"
                check(target / "proxy", "egress")
                check(target / "proxy", "503")
            finally:
                stop(process)
        text = log.read_text()
        assert process.returncode == 0 and "final " in text
        for token in json.loads((target / "proxy/tokens.json").read_text()).values():
            assert token not in text
        assert YARA.decode() not in text and "/clean" not in text
        print("PASS clean shutdown and redacted log")


if __name__ == "__main__":
    if not __debug__:
        raise SystemExit("requires assertions")
    role, *args = sys.argv[1:] or [""]
    if role == "prepare":
        prepare(*map(Path, args))
    elif role == "serve":
        with serve(Path(args[0]), args[1]):
            threading.Event().wait()
    elif role == "check":
        check(Path(args[0]), args[1])
    elif role == "local":
        local(args[0])
    else:
        raise SystemExit(__doc__)
