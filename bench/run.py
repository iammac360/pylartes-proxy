"""Paired local diagnostics. Run on Linux with the release loopback-lab binary."""

import argparse
import concurrent.futures
import ctypes
import json
import signal
import ssl
import threading
import time
from pathlib import Path

from common import digest, distribution, environment
from counters import Cycles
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
    if code != 200 or data != FILES[path]:
        raise AssertionError((client.mode, code, len(data)))
    return elapsed


def measure(lab, mode, path, n, concurrency):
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
        with lab.connect(mode, True) as direct, lab.connect(mode) as proxy:
            request(direct, path)
            cold = request(proxy, path)
            cold_counts = sample(lab)["counts"]
            for _ in range(4):
                request(direct, path)
                request(proxy, path)
            for i in range(n):
                if i % 2:
                    a, b = request(direct, path), request(proxy, path)
                else:
                    b, a = request(proxy, path), request(direct, path)
                bypass.append(a)
                through.append(b)
                paired.append(b - a)
        if mode == "tunnel" or mode.startswith("tls"):
            for _ in range(10):
                with lab.connect(mode, True) as direct, lab.connect(mode) as proxy:
                    tcp.append(proxy.tcp_us)
                    setups.append(proxy.setup_us)
                    handshakes.append(proxy.tls_us)
                    direct_tls.append(direct.tls_us)

        else:
            for _ in range(10):
                with lab.connect(mode) as connection:
                    tcp.append(connection.tcp_us)

        # Measure throughput separately so direct requests cannot inflate wall time.
        ready = threading.Barrier(concurrency + 1, timeout=30)
        release = threading.Event()

        def worker():
            try:
                with lab.connect(mode) as c:
                    for _ in range(3):
                        request(c, path)
                    ready.wait()
                    if not release.wait(30):
                        raise TimeoutError("worker barrier")
                    values = [request(c, path) for _ in range(n)]
                    return CLOCK(), values
            except BaseException:
                ready.abort()
                raise

        with concurrent.futures.ThreadPoolExecutor(concurrency) as pool:
            futures = [pool.submit(worker) for _ in range(concurrency)]
            ready.wait()
            counter = Cycles(lab.proc.pid)
            calibration = sample(lab)
            before = sample(lab)
            switches0 = switches(lab.proc)
            start = proc_stats(lab.proc)
            daemon = proc_stats(lab.daemon)
            cycles0 = counter.read()
            t0 = CLOCK()
            release.set()
            rows = [f.result() for f in futures]
            seconds = (max(t for t, _ in rows) - t0) / 1e9
            cycles1 = counter.read()
            counter.close()
            end = proc_stats(lab.proc)
            daemon_end = proc_stats(lab.daemon)
            switches1 = switches(lab.proc)
            after = sample(lab)
        latency = [v for _, row in rows for v in row]
        total = len(latency)
        size = len(FILES[path])
        case = {
            "mode": mode,
            "content": path,
            "bytes": size,
            "concurrency": concurrency,
            "paired_samples": n,
            "completed": total,
            "errors": 0,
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
                for name in ["lab.py", "run.py", "common.py", "counters.py"]
            ]
        ),
        "runs": [],
    }
    modes = ["http", "tunnel", "tls", "yara", "cached", "tls_yara"]
    if opt.clamd:
        modes += ["av", "both", "tls_av", "tls_both"]
    with Lab(opt.clamd) as lab:
        lab.origin.record = lab.secure.record = False
        result["clamd"] = lab.av_version if opt.clamd else None
        for i in range(opt.repeats):
            cases = []
            for mode in modes if i % 2 == 0 else reversed(modes):
                for path in ["/small", "/large"] + (
                    ["/image.png"] if mode in ("yara", "av", "both") else []
                ):
                    cases.append(
                        measure(
                            lab,
                            mode,
                            path,
                            opt.large_samples if path == "/large" else opt.samples,
                            1,
                        )
                    )
            cases.append(
                measure(
                    lab, "http", "/small", max(10, opt.samples // 5), opt.concurrency
                )
            )
            result["runs"].append(cases)
        if opt.clamd:
            result["saturation"] = saturation(lab)
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
