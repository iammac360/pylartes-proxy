# Local benchmark evidence

## Capture package

Run [capture.sh](capture.sh) from the repository root on Linux with the real clamd fixture prerequisites. Use a new directory outside source control. The script records host information and hashes, checks Cargo's executable path, runs latency and allocation profiles, validates both reports and writes checksums on success. A partial file or absent manifest cannot qualify. Smoke mode clears the dedicated flag.

```sh
mkdir -p bench/runs
sh bench/capture.sh smoke bench/runs/local-smoke
(cd bench/runs/local-smoke && sha256sum -c SHA256SUMS)
cargo build --locked --release --target-dir target --no-default-features
```

Dedicated mode requires a clean checkout and an independently reviewed host. The operator must record qualification in a private JSON object with `exclusive` true, `commit` equal to the full checkout SHA, `kernel` equal to the kernel release and `affinity` the sorted integer CPU list. Supply nonempty string fields `review_ref`, `frequency_policy`, `memory`, `topology`, `background_load`, `cpu_isolation`, `build_flags`, `scanner` and `telemetry`. Record CPU frequency behaviour, reservations, network placement, TLS and scanner versions, signatures, limits and the telemetry collection procedure. Do not include credentials. File checks cannot establish exclusivity or authenticate an operator's approval.

Only after independent host qualification, set `PYLARTES_DEDICATED=1` and `QUALIFICATION_FILE` to the reviewed file. Run `sh bench/capture.sh dedicated NEW_DIRECTORY`. Verify the manifest. Compare latency and allocation reports separately against their matching read-only reviewed matrices with `python3 bench/gate.py BASE CANDIDATE`. No command here installs or promotes a baseline. Restore the production profile after lab use.

The default dedicated capture mirrors the manual workflow with seven alternating repetitions, 32 clients in the additional HTTP cell, 10,000 small and 500 large pairs for latency, and 1,000 and 100 for allocations. Each path uses one cold pair and four additional warmup pairs. Each load worker warms three requests before release. The private loopback origin uses 1 KiB and 1 MiB synthetic bodies, verified TLS and the fixture rule and signature set. Preserve the raw matrix files and record all failed attempts separately.

This package covers closed-loop regression evidence. For exit, separately run at least 100,000 pairs per gated tail cell in each of seven runs, [scheduled and scanner controls](../benches/README.md#m0-follow-up-controls), an independent open-loop load source, production-like signatures and resource telemetry. Record paired added latency and 95% intervals separately from end-to-end load latency. The existing comparator uses load quantiles. It cannot establish the added-latency budgets. Record actual connections and scanner occupancy over time. The current matrix lacks queue depth and per-request traces. Follow the [exit register](../docs/m0-exit.md) before sign-off.

These are engineering diagnostics from a shared WSL2 host. They cannot establish a production SLO, a stable p99.9 or a lead over another proxy. See the [measurement contract](../docs/performance.md) and [Blood comparison](../experiments/blood/README.md).

## Matrix evidence v2

Use `python3 bench/gate.py --check REPORT` to validate a single matrix. Unversioned matrices are labelled **legacy** and retain diagnostic value. They have no explicit timeout evidence. Capture new latency and allocation baselines with the same harness on the dedicated runner before using the two-report gate. Never infer missing timeout counts from old error totals.

Each v2 load cell must satisfy `attempted = completed + errors + request_timeouts + cancelled`. Only a 200 response with the exact fixture body counts as completed. A socket timeout or HTTP 408/504 counts as a request timeout. Other failures count as errors. Cancellation counts only after dispatch. Work stopped before dispatch contributes no attempt.

* Cold requests, warmup and direct/proxy pairs are outside timed load. Their timeouts increment `setup_request_timeouts`. TCP, CONNECT and TLS setup timeouts increment `connection_timeouts`. Saturation has its own totals and recovery check.
* `scanner_timeouts` and `expired` measure changes in proxy counters during load. They can overlap a client outcome. Do not add them to attempts. An interrupted trial exits unsuccessfully with `complete=false` and the observations available at failure. Focused profiles with older controls lacking telemetry mark those fields null and the profile incomplete.
* The [validator](evidence.py) checks the planned workload, exact field names, units, counts, ordered quantiles, histogram bounds and consistent rates. Times in `*_us` are microseconds, `rps` is requests/s and `MB_s` uses decimal megabytes. Only paired added latency and warm RSS deltas may be signed. Unavailable cycle, context switch and allocation measurements use null. Comparable observations must cover every repetition on both sides.

See [ADR 012](../docs/adr/012-benchmark-evidence.md) for the compatibility decision.

## M0 follow-up · 2026-12-31

The [Pylartes rerun](results/m0/matrix.json) records source, harness and executable digests after the rename. Earlier Phase 2 reports describe the original builds. The current [test and measurement register](../docs/phase2-results.md) separates these results. [Reproduction commands](../benches/README.md#m0-follow-up-controls) cover the [32-client direct and proxy control](results/m0/closed.json), [fixed schedule](results/m0/paced.json), [ClamAV protocol timings](results/m0/clamd.json) and [integrated AV load](results/m0/av-load.json). Compare cases within the same trial. They share hardware and cannot certify an SLO.

## Phase 2 evidence

See the [performance analysis](../docs/performance-analysis.md), [security and test register](../docs/phase2-results.md), [original reproduction](results/phase2/original.json), [final matrix](results/phase2/final.json), [allocation comparison](results/phase2/alloc.json) and [language rerun](results/phase2/blood.json). The updated runner adds TLS with AV, YARA and both engines, TCP setup, the first request, per-stage histogram differences, process context switches and first-scan service. Before/after attribution uses the [focused trials](../benches/README.md). [Peer configurations](peers/README.md) are awaiting qualification.

Group rows by mode, content and concurrency across repetitions. Order reverses. For each metric report the median of run-level quantiles. The load clock starts at barrier release and stops at the last completed worker. First-request and setup times are excluded. Histograms store non-cumulative bin counts under stage_us and inclusive upper bounds under bounds_us. The last bin is open-ended. Convert the SIGUSR1 JSON sample to cumulative Prometheus text with metrics.py. Compute cache hit fraction as hits divided by hits plus misses, leaving the fraction undefined when there were no lookups. Zero failures in a measured cell are required. For fault and saturation counts use the separate security checks and saturation report.

## Historical Phase 1 results

Measured 2026-12-30 on an AMD Ryzen 7 5700X, 16 logical CPUs, about 15.6 GiB RAM and Linux 6.6.87.1-microsoft-standard-WSL2. The [summary data](results/proxy.json) contains three repetitions of each load cell. Each number below is the median of the three run-level measurements. Latency columns show added µs per warmed request at one client. Throughput comes from a separate closed-loop phase. Each small cell used 1,000 pairs per run. Each large cell used 60. At 60 samples p99 and p99.9 both select the maximum, so treat them as observations only.

| Path | 1 KiB p50 | 1 KiB p99 | 1 KiB requests/s | 1 MiB p50 | 1 MiB p99 | 1 MiB requests/s |
|---|---:|---:|---:|---:|---:|---:|
| HTTP | 86.53 | 162.51 | 3,589 | 325.30 | 643.57 | 1,492 |
| CONNECT with TLS | 53.05 | 141.50 | 3,427 | 567.72 | 860.35 | 643 |
| Inspected TLS | 63.52 | 143.57 | 3,122 | 1,412.57 | 1,943.25 | 414 |
| YARA-X | 187.51 | 276.83 | 2,513 | 411.80 | 650.03 | 1,270 |
| YARA-X cache hit | 144.13 | 244.09 | 2,836 | 771.92 | 1,071.00 | 881 |
| ClamAV | 543.09 | 708.65 | 1,293 | 4,937.88 | 5,789.86 | 194 |
| YARA-X and ClamAV | 637.49 | 787.72 | 1,130 | 4,943.09 | 5,758.87 | 185 |

For 1 KiB HTTP, process startup to readiness was 3.54 ms. The client TLS handshake median was 0.895 ms through the tunnel and 0.672 ms at the inspection endpoint. Their separate CONNECT setup medians were 0.405 and 0.879 ms respectively. The latter includes the verified upstream handshake.

**Load warning.** At 32 concurrent clients the 1 KiB HTTP run delivered a median 2,874 requests/s with 24.63 ms p99 end-to-end latency, versus 0.373 ms at one client. The generator, threaded origin and proxy share this machine. Separate them and measure scheduled arrival latency before attributing the slowdown. The one-shot saturation exercise used 16 simultaneous clients, 1 MiB objects, a single AV slot, one waiter and 1 ms queue budget. Of 64 attempts, nine completed and 55 returned 503 with no payload. The recovery request passed. Exact rejection counts depend on scheduling.

## Reproduction

Use the repository root, a Linux x86-64 machine, Rust 1.100.1, Python 3.11+, OpenSSL and clamd 1.5.5 on PATH. Run as an ordinary non-root user. Keep clocks, hardware, power settings and other load fixed when comparing builds. Launch no other benchmarks during the measurements.

```sh
cargo build --locked --release --target-dir target --features loopback-lab
python3 bench/check.py --clamd
python3 bench/run.py --clamd --samples 1000 --large-samples 60 --repeats 3 > /tmp/proxy.json
cargo build --locked --release --target-dir target --features loopback-lab,alloc-stats
python3 bench/run.py --clamd --samples 500 --large-samples 40 > /tmp/allocations.json
cargo build --locked --release --target-dir target --no-default-features
```

Omit `--clamd` to skip AV timings and saturation. The stand-in is never used for AV performance. The harness starts private loopback origins with TCP_NODELAY, fresh short-lived EC certificates, separate origin and inspection roots, and optional clamd over a temporary Unix socket. The proxy uses Tokio 1.55.1, rustls 0.23.49 with AWS-LC, HTTP/1.1, a 2 MiB body limit and the remaining [default limits](../config.example.toml). TLS verification stays on. Lab DNS maps only origin.test to IPv4 loopback. Every measurement uses a fresh proxy process and a single-tenant policy. The lab fixture config, literal rule, signature database and TLS generator are in [lab.py](lab.py). The [runner](run.py) records digests including the file names and content of the source, harness and binary.

The origin returns synthetic PDF-like or PNG-like prefix data, not complete documents. One literal YARA-X 1.25.0 rule and two test-only ClamAV NDB signatures keep verdicts deterministic. Phase 1 used one signature. These scans do not represent a full signature database or real file analysis. INSTREAM wall time includes readiness commands, transport and daemon work. Queue and service metrics are per-stage means. Daemon CPU and lifetime peak RSS are reported separately. No signed production database was installed.

* Warm each direct and proxy connection with five requests. Alternate request order within pairs. Time through reading the entire response, check exact bytes, and retain negative differences. Calculate nearest-rank quantiles of the paired differences. Large files have only 60 pairs per run.
* Measure throughput separately after three warmups per connection. The 32-client row uses 200 requests per client. Its paired sample is still serial. Use `load_us` for concurrent end-to-end latency. The threaded Python origin and generator share the proxy's host and can limit throughput.
* Record ten separate client TLS handshakes per TLS cell. CONNECT setup in inspection mode includes the upstream TLS handshake. It does not isolate upstream handshake CPU. Startup measures subprocess launch through detecting the readiness line, including scheduling and log polling.
* Read process CPU clocks, Linux VmHWM and optional user-space perf cycles across a stable worker set. Counter results are missing if unsupported, multiplexed or the worker set changes. The warm RSS delta includes runtime and shared caches and is a rough footprint estimate. Per-scan memory isolation and connection-count slope measurements remain open.
* Use [separate allocation instrumentation](results/allocations.json) for process-wide Rust allocator calls during the warmed load. Subtract one idle sample's telemetry cost. Runtime bookkeeping is included. Native allocators and kernel memory are outside this number.
* Inspect [per-run summaries](results/proxy.json) for durations, raw path percentiles, handshakes, CPU, memory, scanner queue and service time, MB/s, errors, configuration and environment metadata. Repeated warm cache cells explicitly raise the threshold to 1 MiB to measure hash cost. Cache-off cells always perform a scan.

## Historical Phase 1 tuning log

[Before and after measurements](results/tuning.json) were collected during development, before removing an optional build-time code generator. The reported comparisons are descriptive. Every change retained authentication, framing, verified TLS, bounded admission and mandatory verdict checks.

1. Hypothesis — using Tokio copy_buf with the existing bounded reader avoids a temporary buffer per transfer. Compared copy versus copy_buf using the same 1 KiB and 1 MiB HTTP fixtures and 8 KiB readers. At 1 KiB the allocation estimate fell from 1.002 to 0.002 per request. User cycles fell from 59,020 to 55,990. Added p50/p99/p99.9 were 92.5/191.6/228.7 µs then 89.0/154.0/217.6 µs. Peak RSS rose from 6,272 to 6,528 KiB. CPU time was similar at 102.2 and 102.3 µs/request. Throughput varied from 3,612 to 3,552 requests/s. Keep for the repeatable allocation reduction. No throughput win established.
2. Hypothesis — fewer upstream reads will reduce CPU and tail latency for large plaintext transfers. With copy_buf, alternate 8 and 32 KiB readers in three runs each on identical synthetic bytes, 500 small and 150 large pairs per run. At 1 MiB the median run's p50 fell from 1,093 to 325 µs. Median p99/p99.9 went from 1,503/1,640 to 623/668 µs, CPU from 1,335 to 499 µs/request and user cycles from 214,445 to 93,030. Median process peak RSS was 6,272 KiB for both. At 1 KiB p50 moved from 85.6 to 87.5 µs. Keep the 32 KiB upstream HTTP reader at a cost of 24 KiB additional buffer capacity per active HTTP connection. The tunnel and TLS readers are unchanged.
3. Hypothesis — a warm clean-verdict hit should avoid expensive scans. At 1 MiB, computing SHA-256 and consulting the cache took longer end to end than scanning the single literal. Leave caching off by default. When opted in, default to 1 KiB unless a workload justifies a larger threshold. AV results are never reused.

## Gates and remaining work

Run `python3 -m unittest discover -s bench` to exercise regression logic. Hosted CI checks correctness and smoke workloads. The manual workflow needs the repository variable PYLARTES_PERF_ENABLED set to 1 and a trusted, dedicated Linux x64 runner labeled pylartes-benchmark. Prepare an independently reviewed baseline at `/var/lib/pylartes-benchmark/reviewed.json` with the same command as the workflow and PYLARTES_DEDICATED=1. Keep it read-only for the CI user. Never set this flag on shared hosts. Compare via `python3 bench/gate.py BASELINE CANDIDATE`.

The gate requires matching environment, options, harness, engine versions, payload sizes, sample counts and at least seven paired repetitions. Failure counters must be present and zero. Before comparing, the gate verifies that completed requests equal paired samples times concurrency, throughput and the ordered load quantiles are positive and finite, measured metrics are finite, and scan counts or warm-cache hits match the workload. It resamples per-run relative changes 2,000 times. It flags deterioration only when the lower 95% bootstrap bound exceeds 10%. An allocation baseline with a zero observation uses an absolute threshold of 0.10 extra calls/request. Other nonpositive references are skipped. The p99.9 gate needs at least 100,000 observations per load cell. The default workflow records that percentile for diagnostics only. The workflow also compares a separate instrumented run against /var/lib/pylartes-benchmark/alloc.json. Both reviewed baseline files must match their respective harness, versions and options. The committed short WSL results are ineligible as a gate baseline.

Run parser fuzzing separately using cargo-fuzz 0.13.2 and nightly Rust.

```sh
mkdir -p fuzz/corpus/framing
cargo +nightly fuzz run framing fuzz/corpus/framing fuzz/seeds -- -runs=200000 -max_len=17000
```

Next measurements require dedicated hardware, scheduled open-loop arrivals, production-like sanitized files and signature sets, isolated memory profiles, and equivalent Squid, Envoy and mitmproxy configurations. Phase 2 includes a separate CPU affinity trial. Peer, io_uring and NUMA comparisons remain open.
