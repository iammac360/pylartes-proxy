"""Effect of silent sockets on new and established clients. Lab build only.

Silent clients reopen their socket as soon as the proxy closes it. Diagnostic only.
"""

import contextlib
import http.client
import json
import socket
import statistics
import sys
import threading
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tests"))
from tenants import LIMITS, A, B, once, pair, sample

BUDGET, TRIES = 32, 100


def hold(port, stop):
    while not stop.is_set():
        with (
            contextlib.suppress(OSError),
            socket.create_connection(("127.0.0.1", port), timeout=5) as sock,
        ):
            sock.recv(1)


def attempt(lab):
    """The proxy resets or closes a refused socket without a response."""
    start = time.monotonic()
    try:
        served = once(lab, A) == 200
    except (OSError, http.client.HTTPException):
        served = False
    return (time.monotonic() - start) * 1000 if served else None


def measure(auth_ms, silent):
    limits = LIMITS.replace("unauthenticated=8", f"unauthenticated={BUDGET}")
    limits = limits.replace("connections=40", "connections=64")
    limits = limits.replace("auth_ms=1000", f"auth_ms={auth_ms}")
    with pair(limits) as (lab, _), lab.connect(B) as live:
        assert live.request()[0] == 200
        stop = threading.Event()
        threads = [
            threading.Thread(target=hold, args=(lab.proxy_port, stop), daemon=True)
            for _ in range(silent)
        ]
        for thread in threads:
            thread.start()
        time.sleep(0.5)
        times, established = [], 0
        for _ in range(TRIES):
            times.append(attempt(lab))
            established += live.request()[0] == 200
            time.sleep(0.01)
        refused = sample(lab)["global"]["unauthenticated"]["refused"]
        stop.set()
        start = time.monotonic()
        while attempt(lab) is None:
            time.sleep(0.01)
        recovery = time.monotonic() - start
        for thread in threads:
            thread.join(3)
    served = [t for t in times if t is not None]
    return {
        "auth_ms": auth_ms,
        "silent": silent,
        "new_ok": len(served),
        "tries": TRIES,
        "established_ok": established,
        "p50_ms": round(statistics.median(served), 1) if served else None,
        "refused": refused,
        "recovery_ms": round(recovery * 1000),
    }


if __name__ == "__main__":
    rows = [measure(a, n) for a in (1000, 250) for n in (0, 16, 31, 32, 40, 64)]
    print(json.dumps(rows, indent=1))
