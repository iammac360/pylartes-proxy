"""Compare repeat-level changes only on a matched dedicated runner."""

import argparse
import json
import math
import random
import statistics
from pathlib import Path


def interval(deltas):
    rng = random.Random(193)
    medians = sorted(
        statistics.median(rng.choices(deltas, k=len(deltas))) for _ in range(2000)
    )
    return medians[49], medians[1950]


def validate_cell(case):
    # Each worker runs the same number of requests as the serial paired phase.
    counts = (
        case["bytes"],
        case["paired_samples"],
        case["concurrency"],
        case["completed"],
    )
    faults = [case.get(key) for key in ("errors", "denied", "shed", "lost")]
    if (
        any(type(v) is not int or v <= 0 for v in counts)
        or case["completed"] != case["paired_samples"] * case["concurrency"]
        or any(type(v) is not int or v != 0 for v in faults)
    ):
        raise ValueError("incomplete or rejected requests")
    quantiles = [case["load_us"].get(p) for p in ("p50", "p95", "p99", "p99.9")]
    if any(
        type(v) not in (int, float) or not math.isfinite(v) or v <= 0
        for v in [case["rps"], *quantiles]
    ) or quantiles != sorted(quantiles):
        raise ValueError("invalid throughput or latency distribution")
    mode = case["mode"].removeprefix("tls_")
    for stage, required in (("yara", ("yara", "both")), ("clam", ("av", "both"))):
        expected = case["completed"] if mode in required else 0
        scans = case.get(stage, {}).get("scans", 0)
        if type(scans) is not int or scans != expected:
            raise ValueError(f"unexpected {stage} scan count")
    if mode == "cached" and (
        type(case.get("hits")) is not int
        or type(case.get("misses")) is not int
        or case["hits"] != case["completed"]
        or case["misses"] != 0
    ):
        raise ValueError("incomplete warm cache coverage")


def series(report):
    if report["environment"]["dedicated_runner"] is not True or len(report["runs"]) < 7:
        raise ValueError("need a dedicated machine and at least seven paired runs")
    rows = {}
    for run in report["runs"]:
        seen = set()
        for case in run:
            validate_cell(case)
            name = f"{case['mode']}{case['content']}@{case['concurrency']}"
            if name in seen:
                raise ValueError("duplicate case")
            seen.add(name)
            # A run can be internally complete but use fewer samples or bytes
            # than its peers. Pair only observations of the same workload.
            name += f" ({case['bytes']} B, {case['paired_samples']} pairs)"
            metrics = {
                k: case[k]
                for k in (
                    "rps",
                    "cpu_us_req",
                    "cycles_req",
                    "peak_kib",
                    "allocations_req",
                    "startup_ms",
                    "warm_rss_delta_kib_connection",
                )
            }
            if "switches_req" in case:
                metrics["switches_req"] = case["switches_req"]
            if "policy" in case.get("stage_us", {}):
                metrics["policy_mean_us"] = case["stage_us"]["policy"]["mean"]
            for p, v in case["load_us"].items():
                if p != "p99.9" or case["completed"] >= 100000:
                    metrics[p] = v
            for stage in ("yara", "clam"):
                if stage in case:
                    for k in ("queue_us_scan", "service_us_scan"):
                        metrics[f"{stage}_{k}"] = case[stage][k]
            for k in ("tls_client_us", "connect_setup_us", "tcp_setup_us"):
                if k in case:
                    metrics[k] = case[k]["p50"]
            for k, v in metrics.items():
                if v is not None:
                    if type(v) not in (int, float) or not math.isfinite(v):
                        raise ValueError(f"invalid {name} {k} measurement")
                    rows.setdefault((name, k), []).append(v)
    if not rows or any(len(v) != len(report["runs"]) for v in rows.values()):
        raise ValueError("incomplete measurements across repetitions")
    return rows


def compare(base, current):
    if len(base["runs"]) != len(current["runs"]):
        raise ValueError("unpaired repetitions")
    for key in ("environment", "options", "tls", "clamd", "harness_sha256"):
        if base[key] != current[key]:
            raise ValueError(f"incomparable {key}")
    a, b = series(base), series(current)
    if a.keys() != b.keys():
        raise ValueError("incomparable workloads or counters")
    regressions = []
    for (name, key), values in a.items():
        candidate = b[name, key]
        if key == "allocations_req" and min(values) <= 0:
            # Sample calibration can give sub-allocation noise near zero.
            low, high = interval(
                [y - x for x, y in zip(values, candidate, strict=True)]
            )
            if low > 0.10:
                regressions.append(
                    f"{name} added {low:.3f} to {high:.3f} allocations/request (95% CI)"
                )
            continue
        if min(values) <= 0:
            continue
        sign = -1 if key == "rps" else 1
        changes = [sign * (y / x - 1) for x, y in zip(values, candidate, strict=True)]
        low, high = interval(changes)
        if low > 0.10:
            regressions.append(
                f"{name} {key} deteriorated by {low:.1%} to {high:.1%} (95% CI)"
            )
    return regressions


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("baseline", type=Path)
    parser.add_argument("candidate", type=Path)
    opts = parser.parse_args()
    try:
        failures = compare(
            json.loads(opts.baseline.read_text()),
            json.loads(opts.candidate.read_text()),
        )
    except (ValueError, KeyError, TypeError, AttributeError, OverflowError) as e:
        parser.error(str(e))
    if failures:
        raise SystemExit("\n".join(failures))
    print("No gated regression detected")
