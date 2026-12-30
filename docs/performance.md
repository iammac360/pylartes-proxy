# Measurement contract

These local engineering budgets exclude origin network delay and initial connection establishment. They are provisional. No result is implied.

| Warm path | Added p50 | Added p99 | Measure separately |
|---|---:|---:|---|
| HTTP forwarding | <500 µs | <2 ms | DNS and connect |
| CONNECT passthrough | <1 ms | <3 ms | CONNECT setup and verified client handshake |
| Inspected TLS, no body scanner | <2 ms | <5 ms | both TLS legs and certificate handling |

For all paths report p50, p95, p99, p99.9, throughput, failures and sample count. Compare interleaved, paired direct and proxied requests on separate warmed persistent connections to an identical local origin. Use percentiles of paired differences, preserve negative samples, publish raw path distributions too. Separate handshake wall time and startup-to-listen. Never subtract independent percentiles or mix rejected requests into successes. Small runs and shared runners are diagnostic only. Use at least 100k observations per tail cell and repeated independent runs before judging p99.9. Estimate 95% confidence intervals on run-level medians with a paired bootstrap over independent repetitions. Report inconclusive when uncertainty crosses the gate. Include open-loop scheduled arrivals and late requests to detect coordinated omission before production claims. Closed-loop smoke results cannot establish saturation capacity.

## Matrix and provenance

* Record source and lockfile digests, hardware, CPU topology, RAM, OS/kernel, compiler and flags, affinity, frequency policy, background load, transport, proxy limits, TLS versions and CA policy, engines, signature and rule revisions, load generator, concurrency, duration, warmup, repetitions, request count, file type, sizes and cache state. Use synthetic fixtures with explicit expected verdicts. Keep raw samples outside logs containing secrets.
* Cold startup, warm HTTP, CONNECT over real TLS, inspected TLS, YARA only, AV only, combined, cold and warm cache, each at 1 KiB and 1 MiB then a declared production mix. Sweep concurrency from 1 through saturation, include slow scanner and outage injection, rejected count and recovery. Compare Rust and Blood byte kernels independently.
* Report queue, service, end-to-end added time, bytes/s per type/size and ms/decimal MB. Separate daemon CPU and memory, per-scan CPU and peak RSS per active scan by controlled concurrency deltas. Use monotonic clocks, OS process accounting and perf stat cycles normalized by completed requests, an allocation-instrumented separate run, and RSS slope against idle connection count. Mark unavailable counters missing. Never substitute wall time for CPU.
* Compare Squid, Envoy and mitmproxy only for supported equivalent paths with identical auth, DNS, policy, persistent connections, verification, scan requirements, hardware and payloads. Disable response caches. Record exact versions and configs. Mark non-equivalent cells unavailable.
* CI runs correctness, deterministic local integration and smoke tests. Dedicated pinned workers compare repeated independent runs to a reviewed baseline. Fail correctness or security regressions unconditionally. Gate a >10% latency/resource increase or throughput drop only when the entire 95% interval exceeds that allowance. Refresh baselines by review after inspecting deltas and load equivalence.

## Experiment backlog after baseline

For each row run one isolated change against the same binary profile and inputs. Publish p50/p95/p99/p99.9, CPU, cycles/request, RSS, allocations, context switches and errors. Re-run malformed-input, isolation and timeout suites. Keep only repeatable improvements without weaker guarantees. Revert inconclusive complexity.

| Hypothesis | Controlled experiment |
|---|---|
| Fewer readiness transitions reduce tails | Tokio epoll versus optional io_uring transport behind the same I/O contract, identical buffer counts, queue depth, concurrency, kernel and fallback tests |
| Locality reduces scheduling cost | worker count, affinity, NUMA placement and SO_REUSEPORT individually under connection bursts |
| Fewer copies and syscalls reduce CPU | compare TCP_NODELAY, keepalive, kernel buffers, vectored writes, scatter/gather, pooled and adaptive slabs against small headers and large bodies |
| Reuse reduces setup costs | connection-local versus tenant-keyed pools, then validated TTL-capped DNS cache, repeat rebinding and stale-record tests |
| Allocation and lookup cost matters | per-worker scratch versus arenas, borrowed small objects, precomputed hostname and rule indexes, SIMD classification with scalar parity |
| Contention increases tail latency | bounded channel versus lock-free queue, adaptive admission versus fixed caps, batched telemetry versus single events including drop rate |
| Scans dominate service time | worker-local scanner reuse, existence-only fast scan, IDSESSION versus INSTREAM sockets, FILDES and memory-mapped immutable spools only after disk quotas exist |
