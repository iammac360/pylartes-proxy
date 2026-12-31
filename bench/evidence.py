"""Closed measurement schema shared by the matrix generator and regression gate."""

import json
import math
import re

VERSION = 2
PERCENTILES = ("p50", "p95", "p99", "p99.9")
BOUNDS = [
    1,
    5,
    10,
    25,
    50,
    100,
    250,
    500,
    1000,
    2500,
    5000,
    10000,
    50000,
    250000,
    1000000,
]
SIZES = {"/small": 1024, "/large": 1 << 20, "/image.png": 1024}
PLAIN = ("http", "tunnel", "tls", "yara", "cached", "tls_yara")
AV = ("av", "both", "tls_av", "tls_both")
FAULTS = ("errors", "denied", "shed", "lost")
OUTCOMES = (
    "attempted",
    "request_timeouts",
    "connection_timeouts",
    "setup_request_timeouts",
    "cancelled",
    "scanner_timeouts",
    "expired",
)


def loads(text):
    def unique(pairs):
        obj = {}
        for key, value in pairs:
            if key in obj:
                raise ValueError(f"duplicate JSON key {key!r}")
            obj[key] = value
        return obj

    def invalid(value):
        raise ValueError(f"non-finite JSON value {value}")

    return json.loads(text, object_pairs_hook=unique, parse_constant=invalid)


def keys(obj, expected, label):
    if not isinstance(obj, dict):
        raise TypeError(f"{label} must be an object")
    missing = set(expected) - obj.keys()
    extra = obj.keys() - set(expected)
    if missing or extra:
        raise ValueError(
            f"{label} missing {sorted(missing)}, unexpected {sorted(extra)}"
        )


def count(value, name, minimum=0):
    if type(value) is not int or value < minimum:
        raise ValueError(f"{name} must be an integer >= {minimum}")


def number(value, name, *, signed=False, positive=False):
    if (
        type(value) not in (float, int)
        or not math.isfinite(value)
        or (not signed and value < 0)
        or (positive and value == 0)
    ):
        raise ValueError(f"invalid {name} measurement")


def distribution(obj, label):
    keys(obj, PERCENTILES, label)
    previous = -math.inf
    for p in PERCENTILES:
        value = obj[p]
        signed = label == "paired_added_us"
        number(value, f"{label}.{p}", signed=signed, positive=not signed)
        if value < previous:
            raise ValueError(f"{label}.{p} out of order")
        previous = value


def histogram(obj, name, total):
    keys(obj, ("mean", "bins"), name)
    number(obj["mean"], name + ".mean")
    bins = obj["bins"]
    if not isinstance(bins, list) or len(bins) != len(BOUNDS) + 1:
        raise ValueError(f"wrong {name} bin count")
    for n in bins:
        count(n, name + ".bins")
    if sum(bins) != total:
        raise ValueError(f"{name} histogram expected {total} observations")
    # Rust uses inclusive upper bounds in ns. The last bucket is open-ended.
    # Reported means are rounded to the nearest 0.001 us.
    minimum = sum(
        n * (limit * 1000 + 1) for n, limit in zip(bins[1:], BOUNDS, strict=True)
    )
    maximum = sum(n * limit * 1000 for n, limit in zip(bins[:-1], BOUNDS, strict=True))
    # Use the runner's operation order even for half-nanosecond ties.
    if obj["mean"] < round(minimum / total / 1000, 3) or (
        not bins[-1] and obj["mean"] > round(maximum / total / 1000, 3)
    ):
        raise ValueError(f"{name} mean inconsistent with histogram bins")


def outcomes(case):
    for k in OUTCOMES:
        count(case[k], k)
    # Connection setup is outside timed load. Proxy events can overlap client errors.
    if case["attempted"] != sum(
        case[k] for k in ("completed", "errors", "request_timeouts", "cancelled")
    ):
        raise ValueError("attempted does not reconcile with load outcomes")
    for k in OUTCOMES[1:]:
        if case[k]:
            raise ValueError(f"nonzero {k}")


def validate_cell(case, *, current=None, detailed=None):
    if not isinstance(case, dict):
        raise TypeError("expected a workload object")
    mode, path = case.get("mode"), case.get("content")
    if (
        mode not in PLAIN + AV
        or path not in SIZES
        or (path == "/image.png" and mode not in ("yara", "av", "both"))
    ):
        raise ValueError(f"unknown workload {mode} {path}")
    if current is None:
        current = any(k in case for k in OUTCOMES)
    # Historical focused trials collected setup timing before histograms existed.
    setup_only = detailed is None and not current and "tcp_setup_us" in case
    if detailed is None:
        detailed = current or "stage_us" in case
    body = mode.removeprefix("tls_")
    engines = set()
    if body in ("yara", "both"):
        engines.add("yara")
    if mode in AV:
        engines.add("clam")
    required = {
        "mode",
        "content",
        "bytes",
        "concurrency",
        "paired_samples",
        "completed",
        "errors",
        "denied",
        "shed",
        "lost",
        "hits",
        "misses",
        "startup_ms",
        "paired_added_us",
        "direct_us",
        "proxy_us",
        "load_us",
        "load_seconds",
        "rps",
        "MB_s",
        "cpu_us_req",
        "cycles_req",
        "peak_kib",
        "warm_rss_delta_kib_connection",
        "allocations_req",
    }
    required.update(engines)
    if current:
        required.update(OUTCOMES)
    if mode in AV:
        required.update(("daemon_cpu_us_req", "daemon_peak_kib"))
    distributions = {"paired_added_us", "direct_us", "proxy_us", "load_us"}
    if mode == "tunnel" or mode.startswith("tls"):
        required.add("handshake_samples")
        distributions.update(("tls_client_us", "direct_tls_us", "connect_setup_us"))
    if detailed or setup_only:
        distributions.add("tcp_setup_us")
        required.update(("cold_request_us", "cold_service_us", "switches_req"))
    if detailed:
        required.update(
            (
                "bounds_us",
                "stage_us",
            )
        )
        if mode.startswith("tls"):
            required.update(("tls_upstream_us", "tls_downstream_us"))
    keys(case, required | distributions, f"{mode}{path}")
    for k in ("bytes", "paired_samples", "concurrency", "completed", "peak_kib"):
        count(case[k], k, 1)
    total = case["completed"]
    if (
        case["bytes"] != SIZES[path]
        or total != case["paired_samples"] * case["concurrency"]
    ):
        raise ValueError("incorrect payload bytes or incomplete request count")
    for k in (*FAULTS, "hits", "misses"):
        count(case[k], k)
        if case[k] != (total if k == "hits" and mode == "cached" else 0):
            raise ValueError(f"unexpected {k} count")
    if current:
        outcomes(case)
    for k in distributions:
        distribution(case[k], k)
    for k in ("rps", "load_seconds", "MB_s", "startup_ms", "cpu_us_req"):
        number(case[k], k, positive=True)
    for k in ("cycles_req", "switches_req", "allocations_req"):
        if case.get(k) is not None:
            number(case[k], k)
    number(case["warm_rss_delta_kib_connection"], "RSS delta", signed=True)
    # A rounded sub-microsecond interval can admit inconsistent rates.
    # Check their ratio independently of the elapsed-time measurement.
    mb = case["bytes"] / 1e6
    if abs(case["MB_s"] - case["rps"] * mb) > 0.0005 + 0.005 * mb + 1e-9:
        raise ValueError("MB_s inconsistent with rps and payload bytes")
    # Reported durations and rates are rounded separately.
    for key, amount, rounding in (
        ("rps", total, 0.005),
        ("MB_s", total * case["bytes"] / 1e6, 0.0005),
    ):
        rate, seconds = case[key], case["load_seconds"]
        if (
            abs(rate * seconds - amount)
            > rounding * seconds + 0.0000005 * (rate + rounding) + 1e-9
        ):
            raise ValueError(
                f"{key} inconsistent with bytes, completions or load_seconds"
            )
    if "handshake_samples" in case:
        count(case["handshake_samples"], "handshake_samples")
        if case["handshake_samples"] != 10:
            raise ValueError("expected ten handshake samples")
    if mode in AV:
        count(case["daemon_peak_kib"], "daemon_peak_kib", 1)
        number(case["daemon_cpu_us_req"], "daemon_cpu_us_req")
    for engine in engines:
        stats = case[engine]
        keys(stats, ("scans", "service_us_scan", "queue_us_scan", "ms_MB"), engine)
        count(stats["scans"], engine + ".scans")
        if stats["scans"] != total:
            raise ValueError(f"incorrect {engine} scan count")
        for k in ("service_us_scan", "queue_us_scan", "ms_MB"):
            number(stats[k], engine + "." + k)
        if (
            abs(stats["ms_MB"] * case["bytes"] / 1000 - stats["service_us_scan"])
            > 0.000501 + 0.00005 * case["bytes"] / 1000
        ):
            raise ValueError(f"{engine}.ms_MB inconsistent with service_us_scan")
    if not (detailed or setup_only):
        return
    number(case["cold_request_us"], "cold_request_us", positive=True)
    keys(
        case["cold_service_us"],
        {"yara"} if mode == "cached" else engines,
        "cold_service_us",
    )
    for k, v in case["cold_service_us"].items():
        number(v, "cold_service_us." + k)
    if not detailed:
        return
    if case["bounds_us"] != BOUNDS or any(
        type(v) is not int for v in case["bounds_us"]
    ):
        raise ValueError("invalid bounds_us")
    stages = set() if mode == "tunnel" else {"exchange", "policy"}
    stages.update(f"{e}_{s}" for e in engines for s in ("queue", "service"))
    keys(case["stage_us"], stages, "stage_us")
    for name in stages:
        histogram(case["stage_us"][name], name, total)
    for engine in engines:
        # Both totals use exactly the same Rust Duration. Service timers
        # intentionally have different endpoints and cannot be equated.
        if case["stage_us"][engine + "_queue"]["mean"] != case[engine]["queue_us_scan"]:
            raise ValueError(f"conflicting {engine} queue means")
    if mode.startswith("tls"):
        for leg in ("tls_upstream_us", "tls_downstream_us"):
            histogram(case[leg], leg, 11 + case["concurrency"])


def workloads(options, detailed=True):
    modes = PLAIN + (AV if options["clamd"] else ())
    for mode in modes:
        if not detailed and mode.startswith("tls_"):
            continue
        yield mode, "/small", options["samples"], 1
        yield mode, "/large", options["large_samples"], 1
        if mode in ("yara", "av", "both"):
            yield mode, "/image.png", options["samples"], 1
    if options["concurrency"] > 1:
        yield "http", "/small", max(10, options["samples"] // 5), options["concurrency"]


def validate_report(report, *, authoritative=False):
    if not isinstance(report, dict):
        raise TypeError("matrix must be an object")
    current = "schema_version" in report
    if current:
        if (
            type(report["schema_version"]) is not int
            or report["schema_version"] != VERSION
        ):
            raise ValueError("unsupported schema_version")
        if report.get("complete") is not True:
            raise ValueError("incomplete benchmark, inspect failure record")
    elif authoritative:
        raise ValueError("legacy matrix lacks timeout evidence, recapture both reports")
    opts = report.get("options")
    keys(
        opts, ("samples", "large_samples", "concurrency", "repeats", "clamd"), "options"
    )
    for k in ("samples", "large_samples", "concurrency", "repeats"):
        count(opts[k], k, 1)
    fields = {
        "options",
        "environment",
        "runs",
        "tls",
        "source_sha256",
        "binary_sha256",
        "harness_sha256",
        "clamd",
    }
    if current:
        fields.update(("complete", "schema_version"))
    if opts["clamd"]:
        fields.add("saturation")
    keys(report, fields, "report")
    if type(opts["clamd"]) is not bool or (
        (
            not isinstance(report["clamd"], str)
            or not report["clamd"].startswith("ClamAV ")
        )
        if opts["clamd"]
        else report["clamd"] is not None
    ):
        raise ValueError("clamd identity disagrees with workload")
    if opts["clamd"]:
        sat = report["saturation"]
        keys(
            sat,
            ("concurrency", "attempts", "allowed", "rejected_503", "recovery"),
            "saturation",
        )
        for k in ("concurrency", "attempts", "allowed", "rejected_503"):
            count(sat[k], "saturation." + k)
        if (
            sat["concurrency"] != 16
            or sat["attempts"] != 64
            or sat["allowed"] + sat["rejected_503"] != 64
            or sat["recovery"] is not True
        ):
            raise ValueError("invalid saturation counts or recovery")
    for k in ("source_sha256", "binary_sha256", "harness_sha256"):
        if not isinstance(report[k], str) or not re.fullmatch(
            "[0-9a-f]{64}", report[k]
        ):
            raise ValueError(f"invalid {k}")
    env = report["environment"]
    keys(
        env,
        [
            "cpu",
            "logical_cpus",
            "cores_per_socket",
            "affinity",
            "memory",
            "kernel",
            "machine",
            "python",
            "rustc",
            "dedicated_runner",
        ],
        "environment",
    )
    for k in (
        "cpu",
        "cores_per_socket",
        "memory",
        "kernel",
        "machine",
        "python",
        "rustc",
    ):
        if not isinstance(env[k], str) or not env[k].strip():
            raise ValueError(f"missing environment.{k}")
    count(env["logical_cpus"], "logical_cpus", 1)
    if not isinstance(env["affinity"], list) or not env["affinity"]:
        raise ValueError("missing CPU affinity")
    for n in env["affinity"]:
        count(n, "affinity")
    if (
        not isinstance(report["tls"], str)
        or not report["tls"].strip()
        or type(env["dedicated_runner"]) is not bool
    ):
        raise ValueError("invalid TLS identity or dedicated_runner")
    if authoritative and (not env["dedicated_runner"] or opts["repeats"] < 7):
        raise ValueError("need a dedicated machine and at least seven paired runs")
    runs = report["runs"]
    if not isinstance(runs, list) or len(runs) != opts["repeats"]:
        raise ValueError("repetition count does not match options")
    detailed = current or any(
        isinstance(r, list) and any(isinstance(c, dict) and "stage_us" in c for c in r)
        for r in runs
    )
    expected = list(workloads(opts, detailed))
    if not current and opts["concurrency"] == 1:
        # v1 always added the load cell, even at one client.
        expected.append(("http", "/small", max(10, opts["samples"] // 5), 1))
    for i, run in enumerate(runs, 1):
        if not isinstance(run, list):
            raise TypeError(f"run {i} must be a list")
        remaining = expected.copy()
        for j, case in enumerate(run, 1):
            try:
                validate_cell(case, current=current, detailed=detailed)
                key = (
                    case["mode"],
                    case["content"],
                    case["paired_samples"],
                    case["concurrency"],
                )
                if key not in remaining:
                    raise ValueError(f"duplicate or unexpected workload {key}")
                remaining.remove(key)
            except (ValueError, TypeError, OverflowError) as exc:
                raise ValueError(f"run {i} cell {j}: {exc}") from exc
        if remaining:
            raise ValueError(f"run {i} missing workloads {sorted(remaining)}")
    return "v2" if current else "legacy (diagnostic only, no timeout accounting)"
