# Blood evaluation

This directory has no link to the Rust proxy build. Both experiments expose the same native C ABI to a standalone, single-threaded test driver. The Rust comparison uses rustc directly. Do not use these restricted kernels for protocol or malware decisions.

## Preflight

Read the [project guide](https://github.com/anomalyco/blood/tree/v0.0.26/docs/guide), [release](https://github.com/anomalyco/blood/releases/tag/v0.0.26) and the release's bundled `share/skill/SKILL.md`. The initial machine had no Blood compiler. The upstream installer verified the Linux x86-64 archive against the published SHA-256 list in a temporary toolchain directory. The tested archive digest was `48d8559540831112ae35d5699db990eec5176566eee8e3ac29505fd34e62c1e6`. On an x86-64 Linux/glibc host with Clang 18, GCC, rustc and Python 3.11+, place the reviewed toolchain on PATH.

```sh
blood --version
blood guide concurrency
blood guide ffi
blood guide bytes
blood guide perf
# In a temporary directory
blood new smoke
cd smoke
blood show --sig std.sys.Net std.sys.Unix
blood test
blood run
blood build -o smoke-test
./smoke-test
```

On this machine the generated test passed and both invocations printed the same greeting. The installed compiler reported 0.0.26, revision 9278c48e and store vintage 33f2e756. We verified network signatures and concurrency documentation. This milestone exercises the native export ABI. No network service, parallel scheduler or TLS code was implemented in Blood. The [decision record](../../docs/decisions.md) covers platform, ownership, crypto and operational limitations. A shared library returns a zero sentinel on a trap, so even a normal rejection must return nonzero. The driver checks every outcome and registers the Blood embedding thread.

## Reproduce from the repository root

```sh
BLOOD_TOOLCHAIN=local python3 experiments/blood/run.py > /tmp/kernels.json
```

The script runs Blood tests, check, lint and a release cdylib build, plus a separate optimized Rust cdylib build. Both target generic x86-64. A fixed-seed Python oracle emits identical length-prefixed binary fixtures including empty, malformed and truncated inputs. One plus the expected code is compared on every invocation. No network, production credentials, cryptography or actual malware samples are involved.

| Workload | Exact scope |
|---|---|
| Header | One CRLF-terminated field with letters or hyphens in the name, visible ASCII value and 8 KiB bound. Return value length after initial spaces |
| Host | Exact ASCII case-insensitive match against origin.test |
| Policy | Method byte, big-endian port, host. GET on 80 passes and GET or POST on 443 requires inspection. Everything else denies |
| Classification | Check PDF, MZ and PK magic prefixes and return a category |
| Prefilter | Find the first occurrence of a four-byte synthetic binary marker |

The C driver dynamically loads one library per process, warms 10,000 calls, then times 3,000 batches of 64 calls per run, alternating language order over five runs. The clock, dispatch, ABI and comparison are part of the measurement. Reported quantiles are of **batch means in ns/op**. Do not interpret these as individual request tails. Peak KiB comes from the driver's own Linux VmHWM. A separate glibc-only build interposes malloc, calloc and realloc. It observed zero calls in the measured loops for both libraries. It cannot see all allocator or runtime mechanisms.

## Observed local comparison

Medians across the five runs from [kernel measurements](../../bench/results/kernels.json). The data includes p95, p99.9, CPU time, memory, duration, versions and workload sizes.

| Workload | Rust p50 | Blood p50 | Rust p99 | Blood p99 | Rust Mops/s | Blood Mops/s |
|---|---:|---:|---:|---:|---:|---:|
| Header | 15.67 | 27.98 | 29.88 | 34.22 | 61.52 | 35.67 |
| Host | 4.20 | 16.97 | 5.38 | 26.11 | 221.39 | 54.28 |
| Policy | 4.64 | 17.11 | 5.38 | 22.19 | 208.17 | 54.94 |
| Classification | 3.48 | 17.41 | 4.06 | 22.05 | 267.39 | 54.32 |
| Prefilter | 88.89 | 170.09 | 169.08 | 253.77 | 10.94 | 5.89 |

Rust had lower p50 in every measured kernel. At this scale boundary overhead can dominate. These short local runs cannot establish language-wide performance or justify promotion. Keep Blood isolated.
