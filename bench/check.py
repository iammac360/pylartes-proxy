"""Run after cargo build --release --locked --features loopback-lab."""

import signal
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor

from lab import AV, BIN, FILES, PDF, YARA, Lab, wait_until


def expect(lab, mode, code, path="/clean", **options):
    with lab.connect(mode) as c:
        actual = c.request(path, **options)
        assert actual == (code, FILES[path] if code == 200 else b""), (
            mode,
            path,
            actual,
        )


def check(real=False):
    with Lab(real) as lab:
        config = lab.config(limits="clam=1\nwaiters=1\nqueue_ms=15\nscan_ms=500")
        with lab.proxy(config) as proxy:
            for m in [
                "http",
                "tunnel",
                "tls",
                "tls_yara",
                "av",
                "yara",
                "both",
                "cached",
            ]:
                with lab.connect(m) as c:
                    for _ in range(2):
                        assert c.request() == (200, FILES["/clean"]), m
            for m in ["yara", "both", "tls_yara", "cached"]:
                expect(lab, m, 403, "/yara")
            for m in ["av", "both"]:
                expect(lab, m, 403, "/virus")
            expect(lab, "av", 200, "/yara")
            expect(lab, "yara", 200, "/virus")
            expect(lab, "yara", 403, "/compressed")
            expect(lab, "yara", 403, "/archive")
            expect(lab, "http", 413, "/oversize")
            expect(lab, "prefix", 200, "/image.png")
            expect(lab, "prefix", 403, "/wrong.png")
            expect(lab, "strict", 403, "/unknown")
            expect(lab, "unknown", 200, "/unknown")
            expect(lab, "blocked", 403)
            expect(lab, "http", 407, auth="")
            expect(
                lab,
                "http",
                407,
                auth="Proxy-Authorization: Bearer " + "0" * 40 + "\r\n",
            )
            expect(lab, "http", 400, extra=lab.auth("av"))
            expect(
                lab,
                "http",
                400,
                extra="Transfer-Encoding: chunked\r\nContent-Length: 0\r\n",
            )
            expect(lab, "http", 400, extra="Host: other.test\r\n")
            expect(lab, "http", 400, extra="Connection: X-Forwarded-Host\r\n")
            expect(lab, "tls", 403, host="other.test")
            expect(lab, "tls", 400, auth=lab.auth("http"))
            expect(
                lab,
                "http",
                200,
                extra="X-Pylartes-Tenant: blocked\r\nX-Aegis-Tenant: blocked\r\nProxy-Connection: keep-alive\r\n",
            )
            headers = lab.origin.received[-1][1]
            for name in [
                "Proxy-Authorization",
                "Proxy-Connection",
                "X-Pylartes-Tenant",
                "X-Aegis-Tenant",
            ]:
                assert name not in headers
            assert lab.origin.received[-1][0] == "/clean"
            with lab.connect("http") as c:
                assert c.request()[0] == 200
                assert c.request(auth=lab.auth("yara")) == (403, b"")
            try:
                lab.connect("badca")
            except ConnectionRefusedError as e:
                assert e.args == (502,)
            else:
                raise AssertionError("upstream CA verification was bypassed")
            before = len(lab.origin.received)
            expect(lab, "both", 403, data=PDF + AV)
            expect(lab, "both", 403, data=PDF + YARA)
            assert len(lab.origin.received) == before, "blocked upload reached origin"
            expect(lab, "both", 200, data=PDF + b"ordinary upload")
            assert lab.origin.received[-1][2] == PDF + b"ordinary upload"
            if real:
                expect(lab, "av_unknown", 403, "/eicar")
                expect(lab, "tls_av", 403, "/virus")
                expect(lab, "tls_both", 403, "/yara")
                expect(lab, "tls_both", 403, "/virus")
            if not real:
                faults(lab)
            # Keep an old session live across failed and successful rule publication.
            with lab.connect("cached") as old:
                assert old.request()[0] == 200
                lab.write(config.replace(YARA.decode(), "bad"))
                proxy.send_signal(signal.SIGHUP)
                wait_until(lambda: "reload rejected" in lab.log.read_text())
                expect(lab, "cached", 403, "/yara")
                lab.write(config.replace(YARA.decode(), "PYLARTES-NEW-RULE"))
                proxy.send_signal(signal.SIGHUP)
                wait_until(lambda: "reload activated" in lab.log.read_text())
                assert old.sock.recv(1) == b"", (
                    "retired session reused a cached verdict"
                )
                expect(lab, "cached", 403)
            lab.write(config)
            proxy.send_signal(signal.SIGHUP)
            wait_until(lambda: lab.log.read_text().count("reload activated") == 2)
            expect(lab, "cached", 200)
        log = lab.log.read_text()
        assert not any(v in log for v in lab.tokens.values())
        assert "hits: 0," not in log.split("final ")[-1]
        assert "panicked" not in log
        for invalid in [
            config.replace("consent=true", "consent=false"),
            config.replace('host="origin.test"', 'host="other.test"'),
            config.replace('class="A"', 'class="C"'),
            config.replace("cache_entries=16", "cache_entries=99999"),
            config.replace("cache_max_bytes=1048576", "cache_max_bytes=0"),
        ]:
            result = subprocess.run(
                [BIN, lab.write(invalid)], check=False, capture_output=True, timeout=5
            )
            assert result.returncode != 0
        print(f"PASS proxy integration ({lab.av_version})")


def faults(lab):
    for bad in [
        b"stream: OK",
        b"stream: ERROR\0",
        b"stream: OK extra\0",
        b"stream: OK\0unexpected reply\0",
        b"a" * 1024 + b"\0",
    ]:
        lab.fake.override = bad
        expect(lab, "av", 503)
    lab.fake.override = None
    lab.fake.entered.clear()
    lab.fake.release.clear()
    with ThreadPoolExecutor(2) as pool, lab.connect("av") as c:
        first = pool.submit(c.request)
        assert lab.fake.entered.wait(2)
        # No response head or payload before the required scan completes.
        import select

        assert not select.select([c.sock], [], [], 0.02)[0]
        expect(lab, "av", 503)
        expect(lab, "http", 200)
        assert first.result(2) == (504, b"")
    lab.fake.release.set()
    expect(lab, "av", 200)
    lab.fake.shutdown()
    lab.fake.server_close()
    expect(lab, "av", 503)


if __name__ == "__main__":
    check()
    if "--clamd" in sys.argv:
        check(True)
