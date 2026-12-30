# Phase 2 results · 2026-12-30

**Release decision — retain engineering preview status.** The reviewed tree was an existing, uncommitted Rust implementation. The [audit](security-audit.md) lists component boundaries, intake findings, fixes and residual risks. The [performance report](performance-analysis.md) distinguishes isolated trials from integrated measurements.

## Implemented

* Hardened the existing httparse-based HTTP/1.1 subset and serialized response handling. Unsupported framing closes or denies the exchange.
* Verified provisioned inspection certificates against an explicit **inspection_ca** trust file at load and handshake. Add this field before updating inspected routes. Leave private CA signing keys offline. Upstream verification stays mandatory.
* Retired old credentials, cache scopes, idle connections and tunnels on successful publication. An active client may see 403 or EOF during rotation. A committed stream may finish. An invalid candidate leaves the running generation in use.
* Required strict clamd reply framing, bounded overlapping readiness probes and a second signature version check on clean results. Class D cannot use cached AV results. Tighter representation checks apply to inspected traffic.
* Added fixed-bucket times, local memory and concurrency gauges, explicit bypass, failure and reload counters and a Prometheus text converter. Set a bounded shutdown wait for telemetry and runtime work.
* Added a separate validation image, hosted test gates, a dedicated allocation comparison and [reproducible trial controls](../benches/build-variants.sh).

## Tested locally

| Check | Evidence |
|---|---|
| Intake reproduction | 10 Rust unit tests and one normal process test passed. Both scanner modes, 200,000 fuzz executions, both dependency audits and five language kernels reproduced. [Original proxy report](../bench/results/phase2/original.json) |
| Rust after edits | Both formatter checks and Clippy with warnings denied passed. Default configuration ran 11 unit tests, one process test and seven framing target tests. Three embedded HTTP tests also run inside the framing target, giving 16 distinct checks. All features ran 11 + 7 with the normal-only process test excluded. Both release builds passed |
| Protocol and security | [Eleven Python tests](../tests/security.py) passed against the release lab with h11 0.16.0. Includes multiple requests in one write, independent parsing, truncated messages, held objects, stale credentials, TLS negatives and rotation, slow peers, scanner and resource failures, metrics and shutdown |
| Scanner integration | [Simulated and real checks](../bench/check.py) passed using clamd 1.5.5 over a private Unix socket, synthetic test signatures and EICAR. No live malware. Test double checked malformed or absent replies, version transitions, queue limits and timeout behavior |
| Fuzzing | All 15 stable seeds replayed. Structured target checks request and response transformations and mutates inside five otherwise valid envelopes. The last 200,000-run pass reported 932 coverage edges and 2,933 features with the accumulated corpus. No crash in that run. Initial target reported 878 and 2,165. The instrumented programs and seed sets differ, so these counts cannot establish a coverage percentage |
| Dependency and CI checks | cargo-audit loaded 1,711 advisories, scanning 243 root and 16 fuzz dependencies with no reported vulnerabilities. Five regression-gate tests and the short proxy measurement smoke run passed. The independent Prometheus parser read 36 families including eight histograms |
| Build reproducibility | Rebuilt six distinct lab variants in an isolated source directory, checked the restored hardened source against the saved pre-tuning files and restored the normal release binary at the shared target path |

## Benchmarked

The [24-case final matrix](../bench/results/phase2/final.json) covers plain HTTP, opaque CONNECT, terminated TLS with and without scanners, both engines alone and together, cache hits and misses, 1 KiB and 1 MiB synthetic responses, selected PNG cases and a 32-client load. A separate saturation test recovered after 55 empty 503 responses in 64 attempts. Recorded TCP setup, client TLS and server leg timings separately from warm load. Separate trials measured allocation counts, affinity, telemetry, concurrent YARA publication and [five Rust and Blood kernels](../bench/results/phase2/blood.json).

The largest isolated 1 MiB improvement was opaque CONNECT p99, from 1.973 to 1.360 ms. Inspected TLS p99 moved from 3.133 to 2.990 ms. AV tails were mixed. The integrated large AV p99 rose relative to intake. Small-object and concurrency tails still need investigation. Detailed trade-offs and sampling limits are in [performance analysis](performance-analysis.md).

## Partially validated

* Fixed-length HTTP only. H11 agreement is limited to exercised cases. Neither comprehensive conformance nor resistance to every hostile origin is established.
* Static leaf validation and rotation, with no dynamic certificate generation or shared leaf cache to test. No revocation service. The trust and freshness of the scanner and signatures still require operating controls.
* Saturation, byte permits and disconnects were exercised locally. There was no production memory-pressure soak, daemon kill during a real scan, host disk failure injection or hard YARA worker isolation.
* The [Dockerfile](../Dockerfile) and test script passed static stage, input, runtime identity, command, shell syntax and ShellCheck checks. Local CI configuration was parsed. The hosted jobs have not run.

## Blocked

Docker Desktop's WSL client link and Unix socket were unavailable. The Windows client could not contact the Linux engine. **No image build or container runtime pass is claimed.** On a Linux Docker host run `sh tests/container.sh` from the repository root. It builds a validation stage with Rust tests and ephemeral offline scanner fixtures, runs HTTP, CONNECT, TLS and detection tests with networking isolated, then checks the non-root runtime, normal build identity and SIGTERM exit.

Dedicated hardware was unavailable. No authoritative tail, allocator or confidence-interval gate passed here. Squid, Envoy and mitmdump were absent. [Peer templates](../bench/peers/README.md) still need native validation and functional equivalence checks. There are no competitor performance results.

## Not implemented

Full HTTP/1.1, chunked streaming, HTTP/2, dynamic signing, intercepted mTLS, archive extraction, quarantine, disk spooling, durable audit, automatic signature freshness, process-isolated YARA, per-tenant scheduling guarantees and an io_uring comparison remain outside this milestone. No Blood code was introduced in the proxy. See the [Phase 3 roadmap](roadmap.md).
