# Focused trials

These Python entry points exercise the actual release proxy through the [loopback harness](../bench/README.md). Run them from the repository root. The historical control patches apply only to the Phase 2 source. The build script modifies a temporary source copy and compiles the lab feature. It requires GNU patch, Rust and a fresh output directory. Each control gets a distinct compiler metadata tag to prevent reuse of stale Cargo outputs. A rebuilt binary can have different byte digests.

```sh
work=$(mktemp -d)
b="$work/bin"
sh benches/build-variants.sh "$b"
python3 benches/profile.py "$b/hardened" > "$work/hardened.json"
python3 benches/profile.py "$b/hardened" "$b/parallel-probes" --small 1000 --large 160 --repeats 4 --cases av:1 av:1024 > "$work/probes.json"
python3 benches/profile.py "$b/hardened" "$b/parallel-probes" --small 500 --large 300 --repeats 4 --cases av:1024 av:1:2 > "$work/recheck.json"
python3 benches/profile.py "$b/hardened" "$b/tls-record" --small 1000 --large 160 --repeats 4 --cases tls:1 tls:1024 > "$work/tls.json"
python3 benches/profile.py "$b/hardened" "$b/relay-32k" --small 1000 --large 160 --repeats 4 --cases tunnel:1 tunnel:1024 > "$work/relay.json"
python3 benches/profile.py "$b/tuned-control" "$b/instrumented" --small 1000 --repeats 4 --cases http:1 yara:1 tls:1 av:1 > "$work/metrics.json"
cargo build --locked --release --features loopback-lab
python3 benches/reload.py > "$work/reload.json"
python3 benches/affinity.py > "$work/affinity.json"
```

Case syntax is MODE:KiB[:CLIENTS]. The two sizes are 1 and 1024 KiB, using a PDF header then repeated x bytes. The primary matrix uses a different repeated synthetic string. Always compare within the same harness. Each repetition alternates which binary goes first, using the same temporary credentials, daemon and origins. The 1 MiB AV follow-up was triggered by inconsistent tails. Each release variant must also pass the security gates. Use the normal public-egress build only for the deny-only integration test.

For paired allocation accounting, use `ALLOC_STATS=1 sh benches/build-variants.sh "$work/alloc"`. Compare hardened and instrumented using `--small 300 --large 60 --repeats 3 --cases http:1 tunnel:1 tunnel:1024 tls:1 tls:1024 yara:1 cached:1 av:1 both:1`. The controls have different telemetry formats. Calibrate each with its own idle sample. Do not use allocator builds for primary latency comparisons.

The reload experiment alternates from one known literal to another while four clients fetch clean PNG-prefixed bytes. The 32-rule case adds 31 inert literals to both generations. A post-activation request must block. Report closures and explicit revocations separately from latency of successful responses. The Linux affinity experiment constrains only the proxy's existing threads after startup. It changes neither production code nor host-wide CPU policy.

## M0 follow-up controls

Use the locked release lab binary and the same prerequisites as [the primary matrix](../bench/README.md). Run one job at a time on a quiet machine. Keep `PYLARTES_DEDICATED` unset on shared machines. These controls use synthetic fixtures only.

```sh
cargo build --locked --release --features loopback-lab
mkdir -p bench/runs
python3 benches/contention.py --repeats 8 > bench/runs/closed.json
python3 benches/contention.py --repeats 8 --requests 100 --rate 2000 > bench/runs/paced.json
python3 benches/clamd.py > bench/runs/clamd.json
python3 benches/profile.py target/release/pylartes --cases av:1024 av:1024:4 --large 300 --repeats 8 > bench/runs/av-load.json
python3 bench/run.py --clamd --samples 1000 --large-samples 60 --repeats 3 > bench/runs/matrix.json
```

[Origin placement](contention.py) uses 32 persistent HTTP clients, three warmups per connection, a 1 KiB response and four cases per repetition. The threaded origin either shares the Python client process or runs in a child on the same host. Both placements include direct and proxied paths. The order reverses on alternate repetitions. Each client sends 200 requests in the closed loop. At the optional aggregate rate, clients follow staggered absolute deadlines. A busy client serializes its assigned requests and records delayed dispatch. The schedule does not move to hide a stall. This bounded test still has at most one in-flight exchange per client. It cannot establish open-loop capacity beyond that cap. `latency_us` starts at dispatch. `scheduled_us` includes the per-request dispatch delay. All responses must match the expected bytes and the proxy counters must reconcile.

[Daemon timing](clamd.py) is a standalone Python probe of the private ClamAV fixture. It opens both readiness sockets before reading either response and requires exact replies followed by EOF. It sends 64 KiB length-prefixed chunks and a zero terminator, validates the full clean reply, waits for EOF and checks the version again. The `send` span includes setup, writes and socket backpressure. `reply` starts after sending the terminator. `eof` includes closing the stream after the clean reply. The daemon can work during any of these spans. Client scheduling and socket overhead are included. Measure one and four simultaneous jobs with 400 small or 160 large scans per case after one warmup per client. The eight repetitions reverse case order. The daemon is reused, so its peak RSS is cumulative. Use [the integrated AV trial](profile.py) to check the proxy separately.

Compute the statistics in [the report](../docs/performance-analysis.md) using the median of per-run quantiles. For paired changes use the median of the relative changes within each run. The following example uses the same deterministic bootstrap as the gate. Do not combine percentiles from different components by addition or subtraction.

```sh
PYTHONPATH=bench python3 - <<'PY'
import json
from pathlib import Path
from statistics import median
from gate import interval
runs = json.loads(Path("bench/runs/closed.json").read_text())["runs"]
for kind in ("direct", "proxy"):
    changes = [
        100 * (r["separate_" + kind]["latency_us"]["p99"]
               / r["shared_" + kind]["latency_us"]["p99"] - 1)
        for r in runs
    ]
    print(kind, median(changes), interval(changes))
PY
```
