#!/bin/sh
# Capture candidate evidence only. Never install or replace a reviewed baseline.
set -eu
umask 077
test "$#" = 2 || { echo "usage: sh bench/capture.sh smoke|dedicated NEW_DIRECTORY" >&2; exit 2; }
case "$1" in
    smoke)
        unset PYLARTES_DEDICATED
        repeats=1 clients=4 samples=20 large=3 alloc=20 alloc_large=3 ;;
    dedicated)
        test "${PYLARTES_DEDICATED:-}" = 1 || { echo "requires an approved dedicated runner" >&2; exit 2; }
        state=$(git status --porcelain)
        test -z "$state" || { echo "requires a clean checkout" >&2; exit 2; }
        test -s "${QUALIFICATION_FILE:-}" || { echo "missing reviewed host qualification" >&2; exit 2; }
        repeats=7 clients=32 samples=10000 large=500 alloc=1000 alloc_large=100 ;;
    *) echo "expected smoke or dedicated" >&2; exit 2 ;;
esac
out=$2
mkdir -- "$out"
out=$(realpath -- "$out")
if test "$1" = dedicated; then
    cp -- "$QUALIFICATION_FILE" "$out/qualification.txt"
    python3 - "$out/qualification.txt" <<'PY'
import os, platform, subprocess, sys
from pathlib import Path
sys.path.insert(0, "bench")
from evidence import loads
q = loads(Path(sys.argv[1]).read_text())
expected = {
    "exclusive": True,
    "kernel": platform.release(),
    "affinity": sorted(os.sched_getaffinity(0)),
    "commit": subprocess.check_output(["git", "rev-parse", "HEAD"], text=True).strip(),
}
if not isinstance(q, dict) or any(q.get(k) != v or type(q[k]) is not type(v)
                                 for k, v in expected.items()):
    sys.exit("qualification does not match HEAD, exclusive allocation, kernel or affinity")
for k in ("review_ref", "frequency_policy", "memory", "topology", "background_load",
          "cpu_isolation", "build_flags", "scanner", "telemetry"):
    if not isinstance(q.get(k), str) or not q[k].strip():
        sys.exit("missing qualification field: " + k)
PY
fi
{
    echo "mode=$1"
    git rev-parse HEAD
    echo "changed_tracked_files=$(git status --porcelain --untracked-files=no | wc -l)"
    uname -srm
    lscpu
    grep -E '^(MemTotal|SwapTotal):' /proc/meminfo
    grep Cpus_allowed_list /proc/self/status
    cat /proc/loadavg
    for file in /sys/devices/system/cpu/cpu*/cpufreq/scaling_governor /sys/fs/cgroup/cpu.max /sys/fs/cgroup/memory.max; do
        if test -r "$file"; then echo "$file $(cat "$file")"; else echo "$file unavailable"; fi
    done
    rustc -Vv
    python3 -V
    sha256sum Cargo.lock bench/capture.sh bench/gate.py bench/evidence.py
} > "$out/host.txt"

capture() {
    cargo build --release --locked --target-dir target --features "$2" \
        --message-format=json-render-diagnostics > "$out/build.tmp"
    python3 - "$out/build.tmp" <<'PY'
import json, sys
from pathlib import Path
with open(sys.argv[1]) as stream:
    binaries = [Path(item["executable"]).resolve() for item in map(json.loads, stream)
                if item.get("executable") and item["target"]["name"] == "pylartes"]
if binaries != [Path("target/release/pylartes").resolve(strict=True)]:
    sys.exit("built executable differs from benchmark target")
PY
    rm "$out/build.tmp"
    python3 bench/run.py --clamd --samples "$3" --large-samples "$4" \
        --repeats "$repeats" --concurrency "$clients" > "$out/$1.json"
    python3 bench/gate.py --check "$out/$1.json"
}
capture latency loopback-lab "$samples" "$large"
capture alloc loopback-lab,alloc-stats "$alloc" "$alloc_large"
python3 - "$out" <<'PY'
import json, sys
from pathlib import Path
out = Path(sys.argv[1])
a, b = (json.loads((out / name).read_text()) for name in ("latency.json", "alloc.json"))
for key in ("source_sha256", "harness_sha256", "environment", "tls", "clamd"):
    if a[key] != b[key]:
        sys.exit("capture mismatch: " + key)
for report, instrumented in ((a, False), (b, True)):
    if any((c["allocations_req"] is not None) != instrumented
           for run in report["runs"] for c in run):
        sys.exit("unexpected allocation instrumentation")
PY
(cd "$out" && sha256sum ./*.txt latency.json alloc.json > SHA256SUMS)
