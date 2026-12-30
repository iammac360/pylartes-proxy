# Phase 2 performance analysis

Measured 2026-12-30 on a shared Ryzen 7 5700X WSL2 host, 8 physical cores, 16 logical CPUs, 16,335,052 KiB reported memory, kernel 6.6.87.1, Rust 1.100.1, Python 3.15.2, OpenSSL 3.5.10 clients, rustls 0.23.49, YARA-X 1.25.0 and clamd 1.5.5. See the [commands and configuration](../bench/README.md) and [recorded reports](../bench/results/phase2/). These short closed-loop trials do not establish production SLOs or statistical superiority. Throughput includes generator and origin limits. No dedicated-runner confidence interval or peer ranking is available.

## Where the time went

The [post-hardening baseline](../bench/results/phase2/hardened.json) identified three large absolute costs on 1 MiB synthetic responses. The AV-only path spent 5.307 ms per scan in the daemon adapter. Inspected TLS without scanning consumed 2.580 ms of proxy process CPU per request. Relaying opaque CONNECT consumed 1.699 ms. These are different workloads and overlapping kinds of time. Do not sum them. Large cached objects were also expensive. The 1 MiB hit took 1.269 ms median end to end versus 0.857 ms uncached for one literal.

## Isolated changes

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

## Final matrix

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

## Component observations

* For 1 KiB HTTP, median startup to readiness was 3.83 ms, TCP setup 51.6 µs, first request 757 µs and mean policy selection 0.49 µs. Calibrated warmed HTTP and tunnel allocator counts were near zero. The 32-client warm RSS estimate was 40 KiB per connection, including shared state. It is not an isolated per-socket slope.
* Ten client handshakes per run yielded median opaque and inspected TLS client times of 925 and 697 µs. Corresponding CONNECT setup was 438 and 911 µs. The latter includes verified upstream TLS. Proxy-side handshake histograms cover both legs separately.
* For 1 KiB YARA, first request scan service was 57 µs, warm queue 36 µs and warm engine service 26 µs. The histogram also includes result handling and drop time. For AV the corresponding values were 665, 0.08 and 533 µs. The daemon used 396 µs CPU/request. At 1 MiB, AV service averaged 4.84 ms and daemon CPU 4.86 ms. Peak daemon RSS reached 23,748 KiB. The daemon remains warm across cases. First-request results follow startup self-tests. Queue admission time excludes rejected attempts.
* [Concurrent YARA publication](../bench/results/phase2/reload.json) used four clients and 800 attempts per trial. One versus 32 literal rules gave median observed activation of 5.53 versus 19.33 ms. The new marker blocked in all six trials. Each rule count completed 2,388 of 2,400 ordinary requests. Retired connections closed or returned 403. Clients did not transparently retry those requests.
* [Instrumentation cost](../bench/results/phase2/metrics.json) used distinct tuned builds and four alternating pairs. Small HTTP p99 was 387 → 388 µs, YARA 560 → 571, TLS 447 → 456 and AV 1,074 → 1,065. HTTP CPU was 107.4 → 108.2 µs. This includes periodic reporting, excluding an external scrape loop. An earlier duplicate-binary trial was discarded.
* [Linux affinity trial](../bench/results/phase2/affinity.json) limited proxy threads to the first four eligible CPUs after Tokio startup. With eight clients p99 moved from 6.02 to 6.19 ms and p99.9 from 7.67 to 8.17 ms. Keep default placement. No separate io_uring implementation, NUMA or reuseport result is available.

## Language experiment

[Blood 0.0.26 and Rust 1.100.1](../bench/results/phase2/blood.json) compiled and passed all five differential corpora, including malformed inputs. Median of five runs, 3,000 batches per run and 64 operations per batch. Units are ns/op for batch-average latencies. They cannot resolve individual operation tails.

| Kernel | Rust p50 / p99 | Blood p50 / p99 |
|---|---:|---:|
| Header | 16.61 / 31.70 | 29.58 / 42.52 |
| Host | 4.27 / 4.88 | 17.98 / 20.58 |
| Policy | 5.03 / 6.09 | 18.14 / 28.05 |
| Classification | 3.66 / 4.27 | 18.91 / 19.52 |
| Prefilter | 93.58 / 184.73 | 178.47 / 261.86 |

Median driver peak RSS was 2,816 KiB with Rust and 2,560 KiB with Blood. This covers a loaded library and driver, with no isolated allocation count. A successful local compilation does not establish compiler stability across targets. The extra compiler, C ABI and Linux-specific tooling still carry maintenance costs. Keep Rust as the production reference and Blood isolated.
