"""Convert a local SIGUSR1 sample from stdin to Prometheus text on stdout.

Tenant names stay in the private sample. Exported labels are the fixed resource
and engine names below, so their number never depends on configuration or traffic.
"""

import json
import sys
from itertools import accumulate

RESOURCES = ("connections", "requests", "dns", "handshakes", "buffered_bytes")
ENGINES = ("yara", "clam")


def histogram(name, value, bounds, label=""):
    limits = [str(v / 1e6) for v in bounds] + ["+Inf"]
    for limit, n in zip(limits, accumulate(value["bins"]), strict=True):
        yield f'{name}_bucket{{{label and label + ","}le="{limit}"}} {n}'
    suffix = label and f"{{{label}}}"
    yield f"{name}_count{suffix} {sum(value['bins'])}"
    yield f"{name}_sum{suffix} {value['ns'] / 1e9}"


def admission(sample):
    """Process-wide totals. They never decrease when a tenant is removed."""
    total, tenants = sample["global"], sample["tenants"]
    for unit, key in (
        ("requests", "admitted"),
        ("requests", "completed"),
        ("sessions", "rejected"),
    ):
        yield f"# TYPE pylartes_{unit}_{key}_total counter"
        yield f"pylartes_{unit}_{key}_total {total[key]}"
    # Current occupancy and queue length are already exported as gauges.
    door = total["unauthenticated"]
    for key in ("limit", "waiting_limit"):
        yield f"# TYPE pylartes_unauthenticated_{key} gauge"
        yield f"pylartes_unauthenticated_{key} {door[key]}"
    for key in ("refused", "queued", "expired", "abandoned"):
        yield f"# TYPE pylartes_unauthenticated_{key}_total counter"
        yield f"pylartes_unauthenticated_{key}_total {door[key]}"
    name = "pylartes_unauthenticated_wait_seconds"
    yield f"# TYPE {name} histogram"
    yield from histogram(name, door["wait"], sample["bounds_us"])
    for suffix, kind, read in (
        ("used", "gauge", lambda k: total[k]["used"]),
        ("limit", "gauge", lambda k: total[k]["limit"]),
        ("denied_total", "counter", lambda k: total[k]["denied"]),
        (
            "tenants_at_limit",
            "gauge",
            lambda k: sum(0 < t[k]["limit"] <= t[k]["used"] for t in tenants),
        ),
    ):
        yield f"# TYPE pylartes_admission_{suffix} {kind}"
        for key in RESOURCES:
            yield f'pylartes_admission_{suffix}{{resource="{key}"}} {read(key)}'
    for suffix, read in (
        ("denied", lambda p: p["waiting"]["denied"]),
        ("expired", lambda p: p["expired"]),
    ):
        yield f"# TYPE pylartes_queue_{suffix}_total counter"
        for engine in ENGINES:
            yield f'pylartes_queue_{suffix}_total{{engine="{engine}"}} {read(total[engine])}'
    yield "# TYPE pylartes_queue_wait_seconds histogram"
    for engine in ENGINES:
        yield from histogram(
            "pylartes_queue_wait_seconds",
            total[engine]["wait"],
            sample["bounds_us"],
            f'engine="{engine}"',
        )


def export(sample):
    mode = sample.get("isolation")
    if mode in ("required", "preview", "custodied"):
        yield "# TYPE pylartes_isolation_info gauge"
        yield f'pylartes_isolation_info{{mode="{mode}"}} 1'

    for key, value in sample["gauges"].items():
        yield f"# TYPE pylartes_{key} gauge"
        yield f"pylartes_{key} {value}"
    for key, value in sample["counts"].items():
        name = f"pylartes_{key}"
        if isinstance(value, int):
            yield f"# TYPE {name}_total counter"
            yield f"{name}_total {value}"
        elif "bins" in value:
            yield f"# TYPE {name}_seconds histogram"
            yield from histogram(f"{name}_seconds", value, sample["bounds_us"])
        else:
            for measurement, n in value.items():
                yield f"# TYPE {name}_{measurement}_total counter"
                yield f"{name}_{measurement}_total {n}"
    yield from admission(sample)


if __name__ == "__main__":
    line = sys.stdin.readline()
    print("\n".join(export(json.loads(line.removeprefix("sample ")))))
