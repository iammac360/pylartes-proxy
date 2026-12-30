"""Convert a local SIGUSR1 sample from stdin to Prometheus text on stdout."""

import json
import sys
from itertools import accumulate


def export(sample):
    for key, value in sample["gauges"].items():
        yield f"# TYPE pylartes_{key} gauge"
        yield f"pylartes_{key} {value}"
    for key, value in sample["counts"].items():
        name = f"pylartes_{key}"
        if isinstance(value, int):
            yield f"# TYPE {name}_total counter"
            yield f"{name}_total {value}"
        elif "bins" in value:
            bounds = [str(v / 1e6) for v in sample["bounds_us"]] + ["+Inf"]
            name += "_seconds"
            yield f"# TYPE {name} histogram"
            for limit, n in zip(bounds, accumulate(value["bins"]), strict=True):
                yield f'{name}_bucket{{le="{limit}"}} {n}'
            yield f"{name}_count {sum(value['bins'])}"
            yield f"{name}_sum {value['ns'] / 1e9}"
        else:
            for measurement, n in value.items():
                yield f"# TYPE {name}_{measurement}_total counter"
                yield f"{name}_{measurement}_total {n}"


if __name__ == "__main__":
    line = sys.stdin.readline()
    print("\n".join(export(json.loads(line.removeprefix("sample ")))))
