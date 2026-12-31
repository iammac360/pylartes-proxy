"""Paired local diagnostics. Run on Linux with the release loopback-lab binary."""

import argparse
import asyncio
import concurrent.futures
import contextlib
import ctypes
import json
import signal
import ssl
import threading
import time
from pathlib import Path

from common import digest, distribution, environment
from counters import Cycles
from evidence import VERSION, validate_report, workloads
from lab import BIN, FILES, PDF, PNG, ROOT, Lab, wait_until

CLOCK = time.perf_counter_ns


def sample(lab):
    offset = lab.log.stat().st_size
    lab.proc.send_signal(signal.SIGUSR1)

    def read():
        with lab.log.open("rb") as f:
            f.seek(offset)
            for line in f:
                if line.startswith(b"sample ") and line.endswith(b"\n"):
                    return json.loads(line[7:])

    return wait_until(read, interval=0.001)


def proc_stats(proc):
    if not proc:
        return None
    clock = ctypes.c_int()
    if ctypes.CDLL(None).clock_getcpuclockid(proc.pid, ctypes.byref(clock)) != 0:
        raise RuntimeError("process clock unavailable")
    data = Path(f"/proc/{proc.pid}/status").read_text().splitlines()
    return {
        "cpu_ns": time.clock_gettime_ns(clock.value),
        **{
            key: int(value.split()[0])
            for line in data
            for key, value in [line.split(":", 1)]
            if key in ("VmRSS", "VmHWM")
        },
    }


def switches(proc):
    tasks = Path(f"/proc/{proc.pid}/task")
    result = {}
    for t in tasks.iterdir():
        try:
            lines = (t / "status").read_text().splitlines()
        except FileNotFoundError:
            continue
        result[t.name] = sum(int(s.split()[1]) for s in lines if "_ctxt_switches:" in s)
    return result


def request(client, path):
    start = CLOCK()
    code, data = client.request(path)
    elapsed = (CLOCK() - start) / 1000
    if code in (408, 504):
        raise TimeoutError(f"HTTP {code}")
    if code != 200 or data != FILES[path]:
        raise AssertionError((client.mode, code, len(data)))
    return elapsed


@contextlib.contextmanager
def reporting(result):
    """Keep partial evidence on stdout, with a nonzero exit on any failure."""
    result.update(schema_version=VERSION, complete=False)
    try:
        yield
        result["complete"] = "missing_telemetry" not in result
        if "options" in result:
            validate_report(result)
        output = json.dumps(result, indent=2, allow_nan=False)
    except BaseException as exc:
        result["complete"] = False
        result.setdefault("failure", {})["reason"] = type(exc).__name__
        try:
            partial = json.dumps(result, indent=2, allow_nan=False)
        except (ValueError, TypeError):
            partial = json.dumps(
                {
                    "schema_version": VERSION,
                    "complete": False,
                    "failure": {"reason": "invalid measurement"},
                }
            )
        print(partial)
        raise
    print(output)


def load_requests(client, path, n, counts, abort):
    # Stop using a stream after any error. Unsent requests are not attempts.
    values = []
    for _ in range(n):
        if abort.is_set():
            break
        counts["attempted"] += 1
        try:
            values.append(request(client, path))
        except TimeoutError:
            counts["request_timeouts"] += 1
            raise
        except (
            asyncio.CancelledError,
            concurrent.futures.CancelledError,
            KeyboardInterrupt,
        ):
            counts["cancelled"] += 1
            raise
        except Exception:
            counts["errors"] += 1
            raise
        else:
            counts["completed"] += 1
    return values


def measure(lab, mode, path, n, concurrency, *, progress=None, diagnostic=False):
    if progress is None:
        progress = {}
    progress.update(
        mode=mode,
        content=path,
        concurrency=concurrency,
        phase="setup",
        connection_timeouts=0,
        setup_request_timeouts=0,
    )
    setup_lock = threading.Lock()

    def connect(direct=False):
        try:
            return lab.connect(mode, direct)
        except (TimeoutError, ConnectionRefusedError) as exc:
            if isinstance(exc, TimeoutError) or exc.args in ((408,), (504,)):
                with setup_lock:
                    progress["connection_timeouts"] += 1
            raise

    def setup_request(client):
        try:
            return request(client, path)
        except TimeoutError:
            with setup_lock:
                progress["setup_request_timeouts"] += 1
            raise

    bypass = []
    through = []
    paired = []
    handshakes = []
    setups = []
    tcp = []
    direct_tls = []
    with lab.proxy(lab.config([mode])):
        startup = lab.start_ms
        idle = proc_stats(lab.proc)
        with connect(True) as direct, connect() as proxy:
            setup_request(direct)
            cold = setup_request(proxy)
            cold_counts = sample(lab)["counts"]
            for _ in range(4):
                setup_request(direct)
                setup_request(proxy)
            for i in range(n):
                if i % 2:
                    a, b = setup_request(direct), setup_request(proxy)
                else:
                    b, a = setup_request(proxy), setup_request(direct)
                bypass.append(a)
                through.append(b)
                paired.append(b - a)
        if mode == "tunnel" or mode.startswith("tls"):
            for _ in range(10):
                with connect(True) as direct, connect() as proxy:
                    tcp.append(proxy.tcp_us)
                    setups.append(proxy.setup_us)
                    handshakes.append(proxy.tls_us)
                    direct_tls.append(direct.tls_us)

        else:
            for _ in range(10):
                with connect() as connection:
                    tcp.append(connection.tcp_us)

        # Measure throughput separately so direct requests cannot inflate wall time.
        ready = threading.Barrier(concurrency + 1, timeout=30)
        release = threading.Event()

        fields = ("attempted", "completed", "errors", "request_timeouts", "cancelled")
        observations = [dict.fromkeys(fields, 0) for _ in range(concurrency)]
        abort = threading.Event()

        failures = []

        def worker(counts):
            try:
                with connect() as c:
                    for _ in range(3):
                        setup_request(c)
                    ready.wait()
                    if not release.wait(30):
                        raise RuntimeError("load start aborted")
                    values = load_requests(c, path, n, counts, abort)
                    return CLOCK(), values
            except BaseException as exc:
                with setup_lock:
                    failures.append(exc)
                abort.set()
                ready.abort()
                raise

        before = None
        progress["phase"] = "load setup"
        try:
            with concurrent.futures.ThreadPoolExecutor(concurrency) as pool:
                try:
                    futures = [pool.submit(worker, obs) for obs in observations]
                    try:
                        ready.wait()
                    except threading.BrokenBarrierError:
                        # Record the initiating exception before notifying peers.
                        if failures:
                            raise failures[0] from None
                        raise
                    with contextlib.closing(Cycles(lab.proc.pid)) as counter:
                        calibration = sample(lab)
                        before = sample(lab)
                        switches0 = switches(lab.proc)
                        start = proc_stats(lab.proc)
                        daemon = proc_stats(lab.daemon)
                        cycles0 = counter.read()
                        progress["phase"] = "load"
                        t0 = CLOCK()
                        release.set()
                        rows = [
                            f.result() for f in concurrent.futures.as_completed(futures)
                        ]
                        seconds = (max(t for t, _ in rows) - t0) / 1e9
                        cycles1 = counter.read()
                    end = proc_stats(lab.proc)
                    daemon_end = proc_stats(lab.daemon)
                    switches1 = switches(lab.proc)
                finally:
                    abort.set()
                    ready.abort()
                    release.set()
        finally:
            # The executor has joined all workers, including those still running
            # when the first error propagated. No locks on the timed path.
            totals = {k: sum(obs[k] for obs in observations) for k in fields}
            progress.update(totals)
            if before is not None:
                after = sample(lab)
                for key, metric in (
                    ("scanner_timeouts", "scan_timeout"),
                    ("expired", "expired"),
                ):
                    # Historical profiling controls can omit telemetry.
                    if (
                        diagnostic
                        and metric not in before["counts"]
                        and metric not in after["counts"]
                    ):
                        progress[key] = None
                    else:
                        progress[key] = (
                            after["counts"][metric] - before["counts"][metric]
                        )
        if progress["scanner_timeouts"] or progress["expired"]:
            raise RuntimeError("proxy timeout during load")
        latency = [v for _, row in rows for v in row]
        total = len(latency)
        size = len(FILES[path])
        case = {
            "mode": mode,
            "content": path,
            "bytes": size,
            "concurrency": concurrency,
            "paired_samples": n,
            **totals,
            "scanner_timeouts": progress["scanner_timeouts"],
            "expired": progress["expired"],
            "connection_timeouts": progress["connection_timeouts"],
            "setup_request_timeouts": progress["setup_request_timeouts"],
            "tcp_setup_us": distribution(tcp),
            "cold_request_us": cold,
            "cold_service_us": {
                k: cold_counts[k]["service_ns"] / 1000
                for k in ("yara", "clam")
                if cold_counts[k]["count"]
            },
            "switches_req": round(
                sum(switches1[k] - v for k, v in switches0.items()) / total, 4
            )
            if switches1.keys() == switches0.keys()
            else None,
            "startup_ms": round(startup, 3),
            "paired_added_us": distribution(paired),
            "direct_us": distribution(bypass),
            "proxy_us": distribution(through),
            "load_us": distribution(latency),
            "load_seconds": round(seconds, 6),
            "rps": round(total / seconds, 2),
            "MB_s": round(size * total / seconds / 1e6, 3),
            "cpu_us_req": round((end["cpu_ns"] - start["cpu_ns"]) / total / 1000, 3),
            "cycles_req": None
            if cycles0 is None or cycles1 is None
            else round((cycles1 - cycles0) / total, 2),
            "peak_kib": end["VmHWM"],
            "warm_rss_delta_kib_connection": (start["VmRSS"] - idle["VmRSS"])
            / concurrency,
            "allocations_req": None
            if before["allocations"] is None
            else round(
                (
                    after["allocations"]
                    - before["allocations"]
                    - (before["allocations"] - calibration["allocations"])
                )
                / total,
                4,
            ),
        }
        if handshakes:
            case.update(
                tls_client_us=distribution(handshakes),
                direct_tls_us=distribution(direct_tls),
                connect_setup_us=distribution(setups),
                handshake_samples=len(handshakes),
            )
        if daemon and mode.removeprefix("tls_") in ("av", "both"):
            case.update(
                daemon_peak_kib=daemon_end["VmHWM"],
                daemon_cpu_us_req=round(
                    (daemon_end["cpu_ns"] - daemon["cpu_ns"]) / total / 1000, 3
                ),
            )
        a, b = before["counts"], after["counts"]
        if "exchange" in b:
            case["bounds_us"] = after["bounds_us"]
            case["stage_us"] = {}
            for leg in ("tls_upstream", "tls_downstream"):
                stats = b[leg]
                if sum(stats["bins"]):
                    case[leg + "_us"] = {
                        "mean": round(stats["ns"] / sum(stats["bins"]) / 1000, 3),
                        "bins": stats["bins"],
                    }
            for name in (
                "exchange",
                "policy",
                "yara_queue",
                "yara_service",
                "clam_queue",
                "clam_service",
            ):
                delta = [
                    y - x for x, y in zip(a[name]["bins"], b[name]["bins"], strict=True)
                ]
                if sum(delta):
                    case["stage_us"][name] = {
                        "mean": round(
                            (b[name]["ns"] - a[name]["ns"]) / sum(delta) / 1000, 3
                        ),
                        "bins": delta,
                    }
        for key in ("hits", "misses", "shed", "denied", "lost"):
            case[key] = b[key] - a[key]
        if case["shed"] or case["denied"] or case["lost"]:
            raise AssertionError(case)
        for key in ("yara", "clam"):
            delta = {k: v - a[key][k] for k, v in b[key].items()}
            if delta["count"]:
                case[key] = {
                    "scans": delta["count"],
                    "queue_us_scan": round(
                        delta["queue_ns"] / delta["count"] / 1000, 3
                    ),
                    "service_us_scan": round(
                        delta["service_ns"] / delta["count"] / 1000, 3
                    ),
                    "ms_MB": round(delta["service_ns"] / delta["bytes"], 4),
                }
        if (
            (
                mode.removeprefix("tls_") in ("yara", "both")
                and case["yara"]["scans"] != total
            )
            or (
                mode.removeprefix("tls_") in ("av", "both")
                and case["clam"]["scans"] != total
            )
            or (mode == "cached" and case["hits"] != total)
        ):
            raise AssertionError("unexpected scan path")
        return case


def saturation(lab):
    # Every attempt uses a new connection since rejected connections close.
    n = 16

    def one(_):
        with lab.connect("av") as client:
            barrier.wait(10)
            code, data = client.request("/large")
            if (code, data) not in [(200, FILES["/large"]), (503, b"")]:
                raise AssertionError(code)
            return code

    results = []
    with lab.proxy(lab.config(["av"], "clam=1\nwaiters=1\nqueue_ms=1")):
        with concurrent.futures.ThreadPoolExecutor(n) as pool:
            for _ in range(4):
                barrier = threading.Barrier(n)
                results.extend(pool.map(one, range(n)))
        with lab.connect("av") as client:
            request(client, "/clean")
    return {
        "concurrency": n,
        "attempts": len(results),
        "allowed": results.count(200),
        "rejected_503": results.count(503),
        "recovery": True,
    }


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--clamd", action="store_true")
    parser.add_argument("--samples", type=int, default=500)
    parser.add_argument("--large-samples", type=int, default=40)
    parser.add_argument("--concurrency", type=int, default=32)
    parser.add_argument("--repeats", type=int, default=1)
    opt = parser.parse_args()
    if min(opt.samples, opt.large_samples, opt.concurrency, opt.repeats) < 1:
        parser.error("positive counts required")
    for name, size, magic in (
        ("/small", 1024, PDF),
        ("/large", 1 << 20, PDF),
        ("/image.png", 1024, PNG),
    ):
        FILES[name] = (
            magic + (b"synthetic-content-" * (size // 18 + 1))[: size - len(magic)]
        )
        assert len(FILES[name]) == size
    result = {
        "environment": environment(),
        "options": vars(opt),
        "tls": ssl.OPENSSL_VERSION,
        "binary_sha256": digest([BIN]),
        "source_sha256": digest(
            [*ROOT.glob("src/*.rs"), ROOT / "Cargo.toml", ROOT / "Cargo.lock"]
        ),
        "harness_sha256": digest(
            [
                ROOT / "bench" / name
                for name in [
                    "lab.py",
                    "run.py",
                    "common.py",
                    "counters.py",
                    "evidence.py",
                ]
            ]
        ),
        "runs": [],
    }
    with reporting(result), Lab(opt.clamd) as lab:
        lab.origin.record = lab.secure.record = False
        result["clamd"] = lab.av_version if opt.clamd else None
        plan = list(workloads(vars(opt)))
        for i in range(opt.repeats):
            cases = []
            result["runs"].append(cases)
            for mode, path, n, clients in plan if i % 2 == 0 else reversed(plan):
                result["failure"] = {"run": i + 1}
                cases.append(
                    measure(lab, mode, path, n, clients, progress=result["failure"])
                )
                del result["failure"]
        if opt.clamd:
            result["failure"] = {"phase": "saturation"}
            result["saturation"] = saturation(lab)
            del result["failure"]


if __name__ == "__main__":
    main()
