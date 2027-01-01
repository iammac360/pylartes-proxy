"""Effect of silent sockets on new and established clients. Lab build only.

Pass the number of `auth_waiters` to compare, by default 0 and 64.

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
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tests"))
from tenants import LIMITS, A, B, once, pair, sample

BUDGET, TRIES = 32, 50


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


def measure(waiters, auth_ms, silent):
    limits = LIMITS.replace("unauthenticated=8", f"unauthenticated={BUDGET}")
    limits = limits.replace("connections=40", f"connections={64 + waiters}")
    limits += f"\nauth_waiters={waiters}"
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
        row = sample(lab)["global"]["unauthenticated"]
        stop.set()
        start = time.monotonic()
        while attempt(lab) is None:
            time.sleep(0.01)
        recovery = time.monotonic() - start
        for thread in threads:
            thread.join(3)
    served = [t for t in times if t is not None]
    return {
        "auth_waiters": waiters,
        "auth_ms": auth_ms,
        "silent": silent,
        "new_ok": len(served),
        "tries": TRIES,
        "established_ok": established,
        "p50_ms": round(statistics.median(served), 1) if served else None,
        "max_ms": round(max(served), 1) if served else None,
        "refused": row["refused"],
        "expired": row["expired"],
        "recovery_ms": round(recovery * 1000),
    }


if __name__ == "__main__":
    queues = [int(n) for n in sys.argv[1:]] or [0, 64]
    held = (0, 31, 32, 64, 96, 128)
    cases = [(q, a, n) for a in (1000, 250) for q in queues for n in held]
    with ProcessPoolExecutor(6) as pool:
        rows = list(pool.map(measure, *zip(*cases, strict=True)))
    print(json.dumps(rows, indent=1))
