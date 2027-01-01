# Phase 2 performance analysis

## M0 follow-up · 2026-12-31

These [Pylartes measurements](../bench/results/m0/) use the same shared Ryzen 7 5700X WSL2 host, Rust 1.100.1, Python 3.15.2 with the GIL enabled and clamd 1.5.5. The [reproduction steps](../benches/README.md#m0-follow-up-controls) specify request counts, case order and fixtures. The Rust proxy is unchanged throughout this follow-up. All intervals below are descriptive 95% bootstrap intervals over eight run-level medians or percentiles, using 2,000 resamples with a fixed seed. They do not capture systematic error or establish production capacity. No cell in these trials qualifies for the dedicated p99.9 gate.

### Current build

The [24-case matrix](../bench/results/m0/matrix.json) completed all 60,000 load requests in three repetitions with zero recorded errors, denials, shedding or lost events. All 72 cells passed the count, quantile, scan and cache checks. A tool download overlapped part of this initial matrix. The focused follow-ups ran separately. The saturation test recorded 11 successes and 53 empty 503 responses with one active scan and one waiting slot. The subsequent recovery request passed.

| Warm 1 KiB, one client | Paired added p50 / p99 (µs) | End-to-end load p99 (µs) | Requests/s |
|---|---:|---:|---:|
| HTTP | 89.91 / 190.08 | 404 | 3,378 |
| Opaque CONNECT | 59.11 / 159.28 | 425 | 3,181 |
| Inspected TLS without scanning | 77.32 / 174.59 | 494 | 2,766 |

Each added latency is the percentile of paired differences on warm connections. Setup and handshake times are separate. The 32-client HTTP load reached 27.72 ms p99 and 35.48 ms p99.9 at 2,648 requests/s. The 1 MiB AV p99 was 8.52 ms. With 60 requests per repetition this selects the maximum. These observations motivated two controls.

### How much does the HTTP load generator affect the tail?

The [closed-loop control](../bench/results/m0/closed.json) held the binary, host, response and 32 clients constant. The threaded Python origin either ran inside the client process or in a child process. Each path completed 6,400 requests per repetition. Values are medians across repetitions.

| Origin process and path | p50 / p95 / p99 / p99.9 (ms) | p99 interval (ms) | Requests/s |
|---|---:|---:|---:|
| Shared, direct | 10.74 / 20.44 / 25.50 / 32.34 | 25.15–26.25 | 2,758 |
| Shared, proxied | 11.09 / 21.22 / 26.70 / 33.64 | 26.56–27.45 | 2,684 |
| Separate, direct | 6.18 / 11.89 / 14.92 / 18.52 | 14.62–15.53 | 4,765 |
| Separate, proxied | 6.49 / 12.66 / 16.02 / 20.29 | 15.53–16.54 | 4,538 |

Moving the origin reduced p99 by a median 41.1% across paired runs on the direct path (40.3–42.3%) and 41.0% through the proxy (39.1–41.5%). Both paths benefited. The result shows sensitivity to load-generator placement. It gives no evidence of a proxy speedup. Proxy CPU per request went from 124 to 146 µs and peak RSS from 7,552 to 7,488 KiB at different achieved rates. Do not subtract the separate p99 values to estimate proxy overhead.

The [paced control](../bench/results/m0/paced.json) scheduled 2,000 requests/s across the same 32 clients, 100 per client. Including dispatch lag, shared direct and proxied p99 were 418 and 511 µs. With a separate origin they were 404 and 516 µs (proxied interval 503–551 µs). Staggered deadlines remain fixed when clients fall behind. Each client still serializes requests. Use independent hosts and an open-loop generator with explicit loss accounting to establish saturation capacity.

### Where does the ClamAV time go?

The [pre-rename intake comparison](../bench/results/phase2/intake-pair.json) paired four runs of the original and hardened binaries. For 1 MiB AV responses, p99 rose from 5.790 to 6.308 ms, mean adapter service from 4.456 to 4.894 ms and process switches from 12.24 to 13.48 per request. Proxy CPU was nearly flat at 1.085 and 1.084 ms. This comparison combines several hardening changes.

The [standalone protocol trial](../bench/results/m0/clamd.json) tested whether work after a clean reply was material. The test used two synthetic database signatures and 160 scans per 1 MiB case per repetition. At one job, waiting for EOF and closing the socket took a median 414 µs (403–416 µs). The subsequent VERSION check took 151 µs (149–155 µs). For 1 KiB, the same stages took 54 and 125 µs. These timings include local socket work and scheduling. They cannot isolate the exact cost in Rust. Keep both checks to detect trailing replies and changed signature versions.

| 1 MiB, standalone | Median ready / send / reply / EOF / recheck (µs) | Total p50 / p99 (ms) | MB/s | Daemon CPU (ms/scan) |
|---|---:|---:|---:|---:|
| One job | 160 / 2,528 / 2,016 / 414 / 151 | 5.285 / 6.284 | 196.5 | 5.16 |
| Four jobs | 1,692 / 7,009 / 2,736 / 445 / 2,600 | 14.953 / 20.812 | 278.1 | 7.46 |

The send span includes backpressure. The daemon can process bytes during transfer. The stage medians do not sum to the median total. The daemon was reused, so peak RSS is cumulative.

The [integrated AV rerun](../bench/results/m0/av-load.json) used the same 1 MiB fixture with the proxy in the path. Each of eight repetitions measured one client first, then four, with 300 load requests per client. All 12,000 load requests completed with one scan per request. The order is fixed, so warm state and time may confound the concurrency comparison. The queue and service columns are medians of per-run means.

| Clients | Load p50 / p95 / p99 / p99.9 (ms) | p99 interval (ms) | Requests/s | Queue (µs) | Service (ms) | Daemon CPU (ms/scan) | Proxy peak KiB |
|---:|---:|---:|---:|---:|---:|---:|---:|
| 1 | 6.210 / 6.970 / 7.543 / 7.926 | 7.317–7.643 | 158.3 | 0.155 | 5.442 | 5.261 | 8,660 |
| 4 | 15.599 / 19.617 / 21.961 / 24.307 | 21.330–22.239 | 253.4 | 0.153 | 14.472 | 7.603 | 26,230 |

An [initial trial](../bench/results/m0/av-initial.json) gave p99 of 7.483 and 21.148 ms, respectively. The profiler hashes all benchmark Python files, including the comparison gate and its tests. Their edits changed that digest, so the trial was repeated with the final harness. Both used the same proxy binary. At both loads, most time elapsed after admission, including transport and any internal daemon queueing. Increasing the proxy queue has no demonstrated benefit here. Keep bounded admission, fail-closed replies and version checks. Profile daemon scheduling and socket demand with realistic signatures before considering changes.

### Isolated language rerun

Both libraries passed all five [differential corpora](../experiments/blood/README.md). Blood 0.0.26 also passed its test, check and lint commands. The [recorded rerun](../bench/results/m0/blood.json) uses five alternating repetitions of 3,000 batches of 64 operations per library. Each cell shows the median of the five run-level values. The latency unit is ns/op averaged within a batch, including native driver work.

| Kernel | Rust p50 / p99 | Blood p50 / p99 | Rust / Blood million operations/s |
|---|---:|---:|---:|
| Header | 17.27 / 34.39 | 31.91 / 51.36 | 56.09 / 31.37 |
| Host | 4.66 / 5.44 | 19.16 / 33.63 | 210.06 / 49.37 |
| Policy | 5.13 / 7.63 | 18.83 / 24.28 | 187.38 / 51.06 |
| Classification | 3.89 / 5.61 | 19.16 / 24.75 | 236.90 / 48.62 |
| Prefilter | 97.89 / 216.92 | 186.14 / 304.84 | 9.64 / 5.33 |

Median driver peak RSS was 2,688 KiB with Rust and 2,560 KiB with Blood. The glibc probe counted zero intercepted allocation calls in both timed loops. Other allocation mechanisms remain unmeasured. Rust retained lower median batch times across these fixtures. The experiment provides no basis for moving Blood into the proxy.

## Original Phase 2 trials · 2026-12-30

Measured 2026-12-30 on a shared Ryzen 7 5700X WSL2 host, 8 physical cores, 16 logical CPUs, 16,335,052 KiB reported memory, kernel 6.6.87.1, Rust 1.100.1, Python 3.15.2, OpenSSL 3.5.10 clients, rustls 0.23.49, YARA-X 1.25.0 and clamd 1.5.5. See the [commands and configuration](../bench/README.md) and [recorded reports](../bench/results/phase2/). These short closed-loop trials do not establish production SLOs or statistical superiority. Throughput includes generator and origin limits. No dedicated-runner confidence interval or peer ranking is available.

### Where the time went

The [post-hardening baseline](../bench/results/phase2/hardened.json) identified three large absolute costs on 1 MiB synthetic responses. The AV-only path spent 5.307 ms per scan in the daemon adapter. Inspected TLS without scanning consumed 2.580 ms of proxy process CPU per request. Relaying opaque CONNECT consumed 1.699 ms. These are different workloads and overlapping kinds of time. Do not sum them. Large cached objects were also expensive. The 1 MiB hit took 1.269 ms median end to end versus 0.857 ms uncached for one literal.

### Isolated changes

Each row compares a change to the same hardened executable. Four alternating process pairs per case. One client unless shown. 1,000 samples per 1 KiB load, 160 per 1 MiB load. The AV recheck used 300 large samples and two clients with 500 small requests each. Entries are medians of run-level **end-to-end** percentiles in µs. p99.9 is a maximum for these sample counts.

| Trial | p50 before → after | p99 before → after | p99.9 before → after | CPU µs/req | Peak KiB |
|---|---:|---:|---:|---:|---:|
| [Parallel clamd probes](../bench/results/phase2/parallel-probes.json), 1 KiB | 995 → 871 | 1,203 → 1,064 | 1,321 → 1,201 | 444 → 391 | 6,592 → 6,656 |
| Same, 1 MiB | 6,014 → 5,946 | 6,603 → 7,226 | 6,809 → 7,516 | 1,185 → 1,167 | 7,774 → 8,704 |
| [Probe recheck](../bench/results/phase2/av-recheck.json), 1 MiB | 5,993 → 5,780 | 6,727 → 6,469 | 7,217 → 6,880 | 1,171 → 1,127 | 8,186 → 8,752 |
| Probe recheck, 1 KiB × 2 clients | 1,069 → 966 | 1,420 → 1,406 | 1,559 → 1,575 | 500 → 449 | 6,656 → 6,656 |
| [16 KiB TLS origin reader](../bench/results/phase2/tls-record.json), 1 MiB | 2,557 → 2,158 | 3,133 → 2,990 | 3,432 → 3,262 | 2,428 → 1,993 | 8,960 → 8,768 |
| Same, 1 KiB | 326 → 327 | 446 → 443 | 483 → 504 | 124 → 125 | 8,832 → 8,768 |
| [32 KiB CONNECT download buffer](../bench/results/phase2/relay-32k.json), 1 MiB | 1,626 → 1,103 | 1,973 → 1,360 | 2,410 → 1,485 | 1,549 → 880 | 6,528 → 6,592 |
| Same, 1 KiB | 310 → 304 | 424 → 411 | 467 → 487 | 97 → 96 | 6,592 → 6,656 |

1. **Overlap independent readiness commands** to remove a sequential wait. Retained for smaller service times and fewer switches while preserving PONG, both version checks, INSTREAM, timeouts and admission. Small-object mean service fell from 694 to 571 µs. Large tails were inconsistent and RSS rose. Enforce daemon capacity for two simultaneous probe sockets per active permit and repeat on dedicated hardware before rollout.
2. **Read up to a TLS record at once** to reduce per-chunk work. Retained for lower CPU, allocations and large-response latency. A separate [allocation trial](../bench/results/phase2/alloc.json) comparing hardened and fully instrumented variants found 196.50 → 132.27 calibrated Rust allocations per 1 MiB inspected request. The reader reserves an extra 8 KiB per connection.
3. **Increase relay download capacity** to reduce small writes. Retained for lower large-transfer CPU and tail latency. The 1 MiB rate rose from 599 to 872 requests/s. Switches rose from 4.60 to 8.74 per request and measured user cycles rose from 208,488 to 232,682. The process clock includes kernel work while the cycle counter excludes it. There is no demonstrated cycle reduction. The buffer costs 24 KiB more per tunnel. Both transport changes had higher small-object sample maxima.

Each candidate passed Rust, independent parser/TLS and simulated and real scanner checks. There was no change to release policy, certificate validation or detection rules. See [ADR 007](adr/007-measured-buffers-and-probes.md).

### Final matrix

[Original reproduction](../bench/results/phase2/original.json) and [final run](../bench/results/phase2/final.json) used three repetitions, 1,000 small and 60 large serial pairs per path, then a separate load phase. Medians are grouped by mode, content and concurrency because execution order reverses. The harness gained timing probes, extra TLS cells and a second harmless NDB signature. Use the isolated trials above for attribution.

| Path, one client | 1 KiB added p50 / p99 µs | 1 KiB load p50 / p95 / p99 / p99.9 µs | 1 KiB req/s | 1 MiB added p50 / p99 µs |
|---|---:|---:|---:|---:|
| HTTP | 92 / 162 | 277 / 326 / 368 / 412 | 3,498 | 346 / 556 |
| Opaque CONNECT | 56 / 126 | 301 / 355 / 409 / 460 | 3,243 | 153 / 503 |
| Inspected TLS | 79 / 154 | 330 / 385 / 422 / 469 | 2,962 | 1,146 / 1,775 |
| YARA | 194 / 281 | 417 / 500 / 537 / 584 | 2,336 | 431 / 700 |
| YARA cache hit | 151 / 230 | 348 / 405 / 467 / 526 | 2,793 | 780 / 964 |
| ClamAV | 609 / 750 | 816 / 906 / 975 / 1,116 | 1,208 | 5,096 / 5,628 |
| Both | 710 / 860 | 953 / 1,060 / 1,145 / 1,296 | 1,034 | 5,276 / 5,857 |
| Inspected TLS + YARA | 186 / 278 | 438 / 514 / 592 / 638 | 2,221 | 994 / 1,331 |
| Inspected TLS + ClamAV | 602 / 735 | 858 / 954 / 1,011 / 1,174 | 1,150 | 5,661 / 6,202 |
| Inspected TLS + both | 711 / 855 | 1,007 / 1,126 / 1,211 / 1,575 | 981 | 5,943 / 6,980 |

**Regressions to revisit.** Relative to intake, HTTP small load p99 rose from 366 to 368 µs, opaque CONNECT from 374 to 409, AV from 917 to 975 and combined from 1,055 to 1,145. The AV path now checks the version after a clean result and requires EOF. The integrated 1 MiB AV p99 rose from 5.42 to 6.23 ms. There is no isolated explanation for every difference. At 32 clients HTTP load p99 reached 25.33 ms and p99.9 reached 32.00 ms at 2,784 requests/s. Treat all as unresolved capacity questions. A single AV slot, one waiter and 1 ms queue budget yielded 9 complete responses and 55 empty 503 replies in 64 attempts. Recovery succeeded.

### Component observations

* For 1 KiB HTTP, median startup to readiness was 3.83 ms, TCP setup 51.6 µs, first request 757 µs and mean policy selection 0.49 µs. Calibrated warmed HTTP and tunnel allocator counts were near zero. The 32-client warm RSS estimate was 40 KiB per connection, including shared state. It is not an isolated per-socket slope.
* Ten client handshakes per run yielded median opaque and inspected TLS client times of 925 and 697 µs. Corresponding CONNECT setup was 438 and 911 µs. The latter includes verified upstream TLS. Proxy-side handshake histograms cover both legs separately.
* For 1 KiB YARA, first request scan service was 57 µs, warm queue 36 µs and warm engine service 26 µs. The histogram also includes result handling and drop time. For AV the corresponding values were 665, 0.08 and 533 µs. The daemon used 396 µs CPU/request. At 1 MiB, AV service averaged 4.84 ms and daemon CPU 4.86 ms. Peak daemon RSS reached 23,748 KiB. The daemon remains warm across cases. First-request results follow startup self-tests. Queue admission time excludes rejected attempts.
* [Concurrent YARA publication](../bench/results/phase2/reload.json) used four clients and 800 attempts per trial. One versus 32 literal rules gave median observed activation of 5.53 versus 19.33 ms. The new marker blocked in all six trials. Each rule count completed 2,388 of 2,400 ordinary requests. Retired connections closed or returned 403. Clients did not transparently retry those requests.
* [Instrumentation cost](../bench/results/phase2/metrics.json) used distinct tuned builds and four alternating pairs. Small HTTP p99 was 387 → 388 µs, YARA 560 → 571, TLS 447 → 456 and AV 1,074 → 1,065. HTTP CPU was 107.4 → 108.2 µs. This includes periodic reporting, excluding an external scrape loop. An earlier duplicate-binary trial was discarded.
* [Linux affinity trial](../bench/results/phase2/affinity.json) limited proxy threads to the first four eligible CPUs after Tokio startup. With eight clients p99 moved from 6.02 to 6.19 ms and p99.9 from 7.67 to 8.17 ms. Keep default placement. No separate io_uring implementation, NUMA or reuseport result is available.

### Language experiment

[Blood 0.0.26 and Rust 1.100.1](../bench/results/phase2/blood.json) compiled and passed all five differential corpora, including malformed inputs. Median of five runs, 3,000 batches per run and 64 operations per batch. Units are ns/op for batch-average latencies. They cannot resolve individual operation tails.

| Kernel | Rust p50 / p99 | Blood p50 / p99 |
|---|---:|---:|
| Header | 16.61 / 31.70 | 29.58 / 42.52 |
| Host | 4.27 / 4.88 | 17.98 / 20.58 |
| Policy | 5.03 / 6.09 | 18.14 / 28.05 |
| Classification | 3.66 / 4.27 | 18.91 / 19.52 |
| Prefilter | 93.58 / 184.73 | 178.47 / 261.86 |

Median driver peak RSS was 2,816 KiB with Rust and 2,560 KiB with Blood. This covers a loaded library and driver, with no isolated allocation count. A successful local compilation does not establish compiler stability across targets. The extra compiler, C ABI and Linux-specific tooling still carry maintenance costs. Keep Rust as the production reference and Blood isolated.

## Scanner slot overhead · 2027-01-01

Shared WSL2 host, one client, closed loop, synthetic content and signatures. Ten large and 100 small pairs per cell, so read these as direction only. They are no production result and no baseline. [Per-cell data](../bench/results/m0/slot-overhead.json) come from `python3 benches/slots.py` and [the model of one hop](../benches/hop.py). Queue, service and switch figures are from the `base` build of the telemetry trial.

**Hypothesis.** A slot adds two process hops. Small objects pay for wake-ups, large ones for copying the body twice more. Startup, queueing and locks do not matter for warm requests.

| Suspect | Measurement | Conclusion |
|---|---|---|
| Serialization and wake-ups | YARA service time for 1 KiB rises from 45 to 249 µs. Slots add about 130 to 150 µs to the median request | Likely the main cost for small objects. Nothing here separates wake-ups from framing |
| Payload copies | YARA service time for 1 MiB rises from 123 to 798 µs. One modelled socket hop of 1 MiB costs about 185 µs beyond reading the bytes | Likely the main cost for large objects. Two hops explain about half, the rest is unattributed |
| Process startup | Slot ready in 11 ms with one YARA rule, 31 ms with a two-signature ClamAV database | Paid at start and after a kill, never per request. A production database will take far longer and was not measured |
| Scanner setup and database loading | Rules and database load once per child. Each scan builds a cheap scanner from compiled rules, as in-process scans do | Not a per-request cost |
| Worker reuse | The child stays warm until a failure | Already in place |
| Queueing | Mean queue time under 1 µs at one client, lower than the 37 µs handoff of in-process YARA | Not a cause here. Two concurrent scans of one tenant do queue |
| Lock contention | One uncontended lock per scan for the recovery timer. One slot runs one object at a time | Not measurable |
| Scheduling | 5.0 switches per 1 KiB request in the proxy, the same as in-process | These counters exclude the supervisor and child, where the extra switches are expected. They were not measured |

### Experiments

Four builds of the same source, two alternating captures of three repeats each. Cells show the median added p50 in µs and the range of the six runs.

| Slot case | Unchanged | Reused body buffers | Combined frame writes | Both |
|---|---:|---:|---:|---:|
| YARA, 1 KiB | 346 [331–350] | 340 [326–379] | 339 [332–376] | 350 [341–385] |
| YARA, 1 MiB | 1,017 [976–1,101] | 891 [847–1,333] | 988 [965–1,095] | 987 [755–1,055] |
| ClamAV, 1 KiB | 810 [764–830] | 791 [778–1,075] | 789 [776–822] | 818 [781–858] |
| ClamAV, 1 MiB | 5,916 [5,779–6,221] | 5,932 [5,796–7,072] | 5,972 [5,849–6,219] | 5,909 [5,719–6,103] |

The ranges overlap in every row, and the one apparent gain disappears when both changes are combined. Sealed shared memory was slower than a socket in a Python model of one hop: 111 against 30 µs for 1 KiB and 1,396 against 387 µs for 1 MiB. **No optimization was adopted.**

Two ideas remain for dedicated hardware:

* **Reused body buffers.** Possible gain for large YARA objects. The supervisor and child would keep one tenant's old payload in memory between scans, and resident memory would stay at the largest object seen.
* **One hop instead of two.** The supervisor could pass the accepted connection to the child. This removes a copy but lets the proxy talk to the process that parses hostile content, so a compromised child could answer without supervision. It weakens [ADR 013](adr/013-bounded-scanner-workers.md) and is not recommended.

### Cost of the new telemetry

Three alternating captures compared `44f75a7` with the same code plus scanner and tenant telemetry.

| Added p50, µs | Before | After |
|---|---:|---:|
| YARA slot, 1 KiB | 337 [321–358] | 326 [322–344] |
| YARA slot, 1 MiB | 1,008 [954–1,069] | 1,035 [995–1,090] |
| ClamAV slot, 1 KiB | 793 [789–831] | 784 [770–803] |
| ClamAV slot, 1 MiB | 5,888 [5,757–6,265] | 5,929 [5,862–6,081] |

All ranges overlap. This cannot exclude a cost of a few microseconds.
