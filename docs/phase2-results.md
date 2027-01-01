# Phase 2 results

The [M0 exit register](m0-exit.md) records the subsequent 18-test security run, repeated real daemon stalls and recovery, two-tenant pressure, hosted protection checks and the remaining acceptance criteria. Earlier counts below describe their respective runs.

**Pylartes remains an engineering preview. M0 is open.** Supervised scanner slots and tenant reservations were added on 2027-01-01 and passed their local tests. The [exit assessment](m0-exit.md#scanner-and-tenant-isolation--2027-01-01) holds that evidence. Sections below predate them. Container, service and hosted checks [passed on `cf131fa`](m0-exit.md#hosted-run-on-cf131fa). Dedicated performance, production signatures, the target system and owner sign-off still prevent release.

## M0 evidence remediation

The old gate could miss a 50% throughput regression when a nested latency key overwrote `rps`. The [v2 contract](../bench/README.md#matrix-evidence-v2) restricts percentile names, rejects duplicate keys and checks counts, units, rates and scanner evidence. The five archived matrices still validate as legacy diagnostics. They cannot establish timeout rates or qualify as regression baselines. [ADR 012](adr/012-benchmark-evidence.md) explains why recapture is required.

The lab now unwinds partial construction and joins owned servers. Interrupted readiness checks exercise a private Unix socket and a real child process. The runner preserves completed cells and the initiating worker error on failed trials. It stops dispatching new work on cancellation. In-flight socket calls can still take until their timeout.

| Gate | Local evidence |
|---|---|
| Passed | Both Rust format checks, Clippy, default and all-feature tests, release builds and the `lab=false` test. All 15 security tests and simulated and real ClamAV 1.5.5 interruption and recovery checks passed with synthetic inputs. |
| Passed | 31 Python tests on each interpreter, covering 22 gate tests, six accounting tests and three fixture tests. Both dependency graphs passed audit and policy checks with the existing cargo-deny warnings. |
| Passed | Local v2 smoke checks completed 198 requests in 14 cells, 330 in 24 real-scanner cells and 330 in 24 allocation-instrumented cells. The two separate 64-attempt saturation trials reconciled and recovered. A forced scanner stall produced one attempted request, zero completions, one request timeout and one overlapping scanner timeout. The gate rejected the incomplete report. |
| Partial | Container script syntax and imports from the allowed build context passed. The runtime image configuration is unchanged. These short local runs exercise reporting and provide no authoritative latency comparison. |
| Blocked | No reachable Docker engine, dedicated benchmark runner or qualified peer deployment. Recapture both reviewed baselines on the dedicated runner. |
| Not implemented at the time | Isolated scanner termination and per-tenant fairness guarantees. Both were added on 2027-01-01. |
| Not assessed | Hosted checks and release provenance for these local edits. |

## M0 follow-up · 2026-12-31

The proxy was renamed after the original Phase 2 trials. This follow-up changes the tests, measurement gate and documentation. It preserves the Rust data plane and its enforcement settings. The [local matrix](../bench/results/m0/matrix.json) identifies the source, lab binary and load harness by digest. The historical binaries and timing reports below describe earlier builds.

| Status | Evidence on Pylartes |
|---|---|
| Implemented | [Four additional security tests](../tests/security.py), [disposable daemon interruption and recovery](../bench/check.py), a stricter [benchmark gate](../bench/gate.py) and [origin placement and scanner controls](../benches/README.md#m0-follow-up-controls). See the [audit](security-audit.md#follow-up-validation--2026-12-31) for the transitions covered. |
| Tested | Both formatter checks, Clippy with warnings denied, default and all-feature Rust suites, both release builds and the production-mode release test passed. The default suite exercised 16 distinct checks. The production test verified `lab=false`, owner-only configuration and denial before dialing. All 15 Python security tests, eight benchmark gate tests, Ruff on changed Python files, the smoke benchmark and both scanner integrations passed. |
| Tested with a real scanner | A local relay withheld the final INSTREAM terminator and stopped its disposable clamd 1.5.5. The pending request received an empty 503 and the origin received no upload. A replacement daemon admitted clean data and rejected the test signature with the same one-slot limit. No live malware or production database was used. |
| Fuzz and dependency checks | A further 200,000 structured executions completed without a crash, reporting 941 coverage edges and 3,000 features on the accumulated corpus. Both locked dependency graphs passed cargo-audit against 1,711 advisories. Both cargo-deny 0.22.3 checks passed with warnings about duplicate versions and unused license allowances. Gitleaks 8.30.1 reported no findings in local HEAD history or the tracked and non-ignored working files. |
| Benchmarked | Three repeats of 24 cases completed 60,000 load requests. The separate overload trial returned 11 clean responses and 53 empty 503s, then recovered. Eight-repeat direct controls showed that generator and origin placement materially affect the 32-client tail. [Timing data and limitations](performance-analysis.md#m0-follow-up--2026-12-31) cover both HTTP and AV. |
| Language rerun | Rust 1.100.1 and Blood 0.0.26 both passed [five differential workloads](../bench/results/m0/blood.json) on synthetic inputs. Rust recorded lower median batch latency for each. Blood remains isolated. |
| Partially validated | The fault test establishes transport loss before a verdict. Internal scanner failure after complete submission, hard preemption, multi-tenant load over long periods, production signatures and full HTTP conformance remain unverified. Shared-host observations cannot close the performance gate. |
| Blocked | No reachable Linux Docker engine, dedicated runner or qualified equivalent peer deployments here. Local checks do not establish hosted CI status for these edits. |
| Not implemented at the time | Hard isolation of YARA workers and per-tenant guarantees, both added on 2027-01-01. Still absent: alternate networking reactors and expanded HTTP support. [M0 exit criteria](roadmap.md) still apply before the next platform milestone. |

## Original hardening and trials · 2026-12-30

The reviewed tree was an existing, uncommitted Rust implementation. The [audit](security-audit.md) lists component boundaries, intake findings, fixes and residual risks. The [performance report](performance-analysis.md) distinguishes isolated trials from integrated measurements.

### Implemented

* Hardened the existing httparse-based HTTP/1.1 subset and serialized response handling. Unsupported framing closes or denies the exchange.
* Verified provisioned inspection certificates against an explicit **inspection_ca** trust file at load and handshake. Add this field before updating inspected routes. Leave private CA signing keys offline. Upstream verification stays mandatory.
* Retired old credentials, cache scopes, idle connections and tunnels on successful publication. An active client may see 403 or EOF during rotation. A committed stream may finish. An invalid candidate leaves the running generation in use.
* Required strict clamd reply framing, bounded overlapping readiness probes and a second signature version check on clean results. Class D cannot use cached AV results. Tighter representation checks apply to inspected traffic.
* Added fixed-bucket times, local memory and concurrency gauges, explicit bypass, failure and reload counters and a Prometheus text converter. Set a bounded shutdown wait for telemetry and runtime work.
* Added a separate validation image, hosted test gates, a dedicated allocation comparison and [reproducible trial controls](../benches/build-variants.sh).

### Tested locally

| Check | Evidence |
|---|---|
| Intake reproduction | 10 Rust unit tests and one normal process test passed. Both scanner modes, 200,000 fuzz executions, both dependency audits and five language kernels reproduced. [Original proxy report](../bench/results/phase2/original.json) |
| Rust after edits | Both formatter checks and Clippy with warnings denied passed. Default configuration ran 11 unit tests, one process test and seven framing target tests. Three embedded HTTP tests also run inside the framing target, giving 16 distinct checks. All features ran 11 + 7 with the normal-only process test excluded. Both release builds passed |
| Protocol and security | [Eleven Python tests](../tests/security.py) passed against the release lab with h11 0.16.0. Includes multiple requests in one write, independent parsing, truncated messages, held objects, stale credentials, TLS negatives and rotation, slow peers, scanner and resource failures, metrics and shutdown |
| Scanner integration | [Simulated and real checks](../bench/check.py) passed using clamd 1.5.5 over a private Unix socket, synthetic test signatures and EICAR. No live malware. Test double checked malformed or absent replies, version transitions, queue limits and timeout behavior |
| Fuzzing | All 15 stable seeds replayed. Structured target checks request and response transformations and mutates inside five otherwise valid envelopes. The last 200,000-run pass reported 932 coverage edges and 2,933 features with the accumulated corpus. No crash in that run. Initial target reported 878 and 2,165. The instrumented programs and seed sets differ, so these counts cannot establish a coverage percentage |
| Dependency and CI checks | cargo-audit loaded 1,711 advisories, scanning 243 root and 16 fuzz dependencies with no reported vulnerabilities. Five regression-gate tests and the short proxy measurement smoke run passed. The independent Prometheus parser read 36 families including eight histograms |
| Build reproducibility | Rebuilt six distinct lab variants in an isolated source directory, checked the restored hardened source against the saved pre-tuning files and restored the normal release binary at the shared target path |

### Benchmarked

The [24-case final matrix](../bench/results/phase2/final.json) covers plain HTTP, opaque CONNECT, terminated TLS with and without scanners, both engines alone and together, cache hits and misses, 1 KiB and 1 MiB synthetic responses, selected PNG cases and a 32-client load. A separate saturation test recovered after 55 empty 503 responses in 64 attempts. Recorded TCP setup, client TLS and server leg timings separately from warm load. Separate trials measured allocation counts, affinity, telemetry, concurrent YARA publication and [five Rust and Blood kernels](../bench/results/phase2/blood.json).

The largest isolated 1 MiB improvement was opaque CONNECT p99, from 1.973 to 1.360 ms. Inspected TLS p99 moved from 3.133 to 2.990 ms. AV tails were mixed. The integrated large AV p99 rose relative to intake. Small-object and concurrency tails still need investigation. Detailed trade-offs and sampling limits are in [performance analysis](performance-analysis.md).

### Partially validated

* Fixed-length HTTP only. H11 agreement is limited to exercised cases. Neither comprehensive conformance nor resistance to every hostile origin is established.
* Static leaf validation and rotation, with no dynamic certificate generation or shared leaf cache to test. No revocation service. The trust and freshness of the scanner and signatures still require operating controls.
* Saturation, byte permits and disconnects were exercised locally. The original run lacked real daemon interruption coverage. The follow-up covers transport loss before the last chunk terminator. Production memory-pressure soak, host disk failure injection and hard YARA worker isolation remain open.
* The [Dockerfile](../Dockerfile) and test script passed static stage, input, runtime identity, command, shell syntax and ShellCheck checks. Local CI configuration was parsed. The hosted jobs have not run.

### Blocked

Docker Desktop's WSL client link and Unix socket were unavailable. The Windows client could not contact the Linux engine. **No image build or container runtime pass is claimed.** On a Linux Docker host run `sh tests/container.sh` from the repository root. It builds a validation stage with Rust tests and ephemeral offline scanner fixtures, runs HTTP, CONNECT, TLS and detection tests with networking isolated, then checks the non-root runtime, normal build identity and SIGTERM exit.

Dedicated hardware was unavailable. No authoritative tail, allocator or confidence-interval gate passed here. Squid, Envoy and mitmdump were absent. [Peer templates](../bench/peers/README.md) still need native validation and functional equivalence checks. There are no competitor performance results.

### Not implemented

Full HTTP/1.1, chunked streaming, HTTP/2, dynamic signing, intercepted mTLS, archive extraction, quarantine, disk spooling, durable audit, automatic signature freshness, and an io_uring comparison remain outside this milestone. Process-isolated YARA and tenant reservations were added on 2027-01-01. No Blood code was introduced in the proxy. See the [Phase 3 roadmap](roadmap.md).
