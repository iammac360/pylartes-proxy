# Pylartes Proxy Performance Budgets & Fast-Path Contract

**Status:** `Active Contract` (Phase 2 baseline recorded; M1–M6 budgets are `Proposed` research targets requiring benchmark validation)  
**Companion Documents:** [docs/performance.md](performance.md) (measurement contract), [docs/performance-analysis.md](performance-analysis.md) (Phase 2 measured results), [ADR 007](adr/007-measured-buffers-and-probes.md)

---

## 1. Core Performance Invariants

Pylartes Proxy exists to enforce strict network and payload security at low tail latency (P99 and P99.9) under bounded memory and CPU.

> **Hard Security-Over-Speed Rule:** **Mandatory inspection must NEVER be skipped, downgraded, or failed open to achieve latency or throughput targets.** Performance optimizations must preserve 100% of authentication, RFC 9112 framing, SSRF/DNS validation, TLS verification, and fail-closed scanner semantics.

### 1.1 Fast-Path Design Rules — What to Preserve
- **Minimal Class A forwarding path:** Stream fixed-length HTTP bodies and opaque CONNECT tunnels with zero object buffering, zero hashing, zero classification, and zero scanner/plugin overhead when no plugin/inspection hook is configured.
- **Bounded queues & backpressure:** Every admission layer (connections, requests, DNS, TLS handshakes, held payload bytes, YARA workers, ClamAV permits, M2 plugin calls, M3–M5 scanner/sandbox queues) owns explicit numeric limits and wall-clock deadlines.
- **Explicit admission control:** Shed excess work cleanly (`503` or connection close) rather than allowing unbounded queue growth or latency collapse.
- **Reusable buffers & precompiled artifacts:** Precompile YARA-X rules and M2 WASM components offline during startup/reload; reuse bounded connection buffers where measured ([ADR 007](adr/007-measured-buffers-and-probes.md)).
- **Measured P99/P99.9 & reproducible benchmarks:** Every optimization requires isolated before/after runs with binary-digest separation and bootstrap confidence intervals per [docs/performance.md](performance.md).

### 1.2 Forbidden Hot-Path Anti-Patterns
1. **No unnecessary TLS decryption:** Opaque CONNECT (Class A) remains encrypted end-to-end unless explicitly consented and provisioned for inspection.
2. **No per-request plugin or rule compilation:** All YARA-X rules and WASM components compile strictly off the network runtime before atomic snapshot swap.
3. **No unbounded payload buffering:** Every held body is strictly capped by per-object (`body_bytes`) and global (`buffered_bytes`) byte permits.
4. **No synchronous malware scanning or behavioural analysis on network workers:** YARA-X, static analysis, and CPU-bound plugin hooks never block Tokio I/O reactor threads; AV and sandbox engines run out-of-process with async I/O.
5. **No repeated policy parsing:** Configuration and route lookup tables live inside immutable `ArcSwap` snapshots.
6. **No excessive allocations or payload copying:** Keep warmed Class A forwarding near-zero allocations; expose read-only bounded handles to M1/M2 plugins instead of copying entire bodies per hook.
7. **No high-cardinality telemetry:** Never attach raw URLs, hosts, tokens, client IPs, or content hashes as metric labels.

---

## 2. Measured Phase 2 Baseline vs. Proposed M0–M6 Budgets

### 2.1 Transport & Existing Inspection Paths (Measured Phase 2 vs. Provisional Budgets)

*Note: Phase 2 measurements were collected on a shared Ryzen 7 5700X WSL2 host (closed-loop, 1 client unless noted — diagnostic only; dedicated-hardware M0 baselines with ≥100k p99.9 observations remain required).*

| Workload Path | Provisional Added Budget (p50 / p99) | Phase 2 Measured 1 KiB Added (p50 / p99) | Phase 2 Measured 1 MiB Added (p50 / p99) | Status / Notes |
|---|---:|---:|---:|---|
| Class A HTTP forwarding | `< 500 µs` / `< 2 ms` | `92 µs` / `162 µs` | `346 µs` / `556 µs` | Within 1-client budget; **32-client HTTP p99 = 25.33 ms** (unresolved M0 target) |
| Class A Opaque CONNECT | `< 1 ms` / `< 3 ms` | `56 µs` / `126 µs` | `153 µs` / `503 µs` | Within 1-client budget (32 KiB download buffer per ADR 007) |
| Inspected TLS (Class A, no body scan) | `< 2 ms` / `< 5 ms` | `79 µs` / `154 µs` | `1,146 µs` / `1,775 µs` | Within 1-client budget (16 KiB origin reader per ADR 007) |
| Class C YARA-X (1 literal rule) | Budgeted per rule profile | `194 µs` / `281 µs` | `431 µs` / `700 µs` | Cache disabled by default (`cache_max_bytes = 1 KiB` when opted in) |
| Class D ClamAV (`clamd 1.5.5`) | Daemon-bound (measure separately) | `609 µs` / `750 µs` | `5,096 µs` / `5,628 µs` | Integrated 1 MiB AV p99 regression (`5.42 -> 6.23 ms`) tracked in M0 |
| Inspected TLS + YARA-X + ClamAV | Composite (measure per component) | `711 µs` / `855 µs` | `5,943 µs` / `6,980 µs` | Full stack end-to-end |

### 2.2 Proposed Milestone Budgets (M1–M6 Research Targets — Pending Validation)

| Milestone / Subsystem | Proposed Budget / Quota | Enforcement Mechanism | Validation Requirement |
|---|---|---|---|
| **M1** No-op plugin hook overhead | `< 100 µs` added P99 (controlled local test) | Precompiled component + zero-copy metadata views | Paired alternating benchmark against plugin-disabled build |
| **M2** Per-plugin instance memory | `16 MiB` default cap (configurable) | Wasmtime `ResourceLimiter` | OOM fault-injection test; zero host crash |
| **M2** Synchronous hook deadline | `5 ms` default cap (configurable) | Wasmtime epoch interruption + fuel cap | Infinite-loop WASM fault-injection test |
| **M2** Total plugin memory across tenants | Bounded by `max_instances × max_memory_bytes` | Explicit instance pool cap | Saturation & RSS slope test |
| **M3** Multi-engine dispatch overhead | `< 150 µs` added P99 orchestration overhead (excluding engine scan time) | Bounded concurrent fan-out with per-engine permits | Paired 1-engine vs. N-engine breakdown benchmark |
| **M4** Static file analysis (1 KiB–1 MiB) | `< 1 ms` P99 (1 KiB), `< 10 ms` P99 (1 MiB) on dedicated worker pool *(proposed)* | Bounded blocking pool + parse-depth/object caps | Format-stratified latency benchmark + 1M-input fuzzing |
| **M5** Sandbox worker submission | `< 1 ms` local queue handoff (excluding sample execution) | Bounded queue + hard worker CPU/RAM/wall-clock kill | Queue saturation & worker-crash isolation test |
| **M6** Evaluation latency telemetry | Full P50/P95/P99/P99.9 + CPU µs/req + Peak RSS per engine tier | Reproducible harness (`bench/run.py` + `bench/gate.py`) | 7 paired runs, 95% bootstrap CI on dedicated hardware |

---

## 3. Regression Gating Rules

- **Shared CI runners (`check.yml`, `performance.yml` smoke):** Diagnostic only; never gate merges on noisy shared VM latencies.
- **Dedicated benchmark runner (`performance.yml` `dedicated-regression-gate`):** Protected `benchmark` environment on `main` (`PYLARTES_DEDICATED=1`, `PYLARTES_PERF_ENABLED=1`). Compare 7 paired repetitions via `bench/gate.py`; fail only when the entire 95% bootstrap confidence interval exceeds the 10% regression allowance (or allocation threshold).
- **Mandatory regression rollback:** Any tuning change (buffer size, probe overlap, plugin pool, scanner adapter) that introduces an unexplained P99/P99.9 or RSS regression without offsetting security benefit must be reverted cleanly while preserving all security checks.
