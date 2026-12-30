# Pylartes Proxy Detection Roadmap (M3–M5)

**Status:** `Proposed` / `Planned` (Documentation & Architecture Only — gated behind M0 completion)  
**Scope:** Multi-engine AV/AM framework (M3), Advanced detection intelligence (M4), and Sandboxed behavioural analysis (M5)  
**Related ADRs:** [ADR 009](adr/009-multi-engine-verdict-aggregation.md), [ADR 010](adr/010-isolated-behavioural-analysis-workers.md), [ADR 011](adr/011-detection-evaluation-and-calibration.md)

---

## 1. End-to-End Detection Pipeline Evolution

Phase 1 and Phase 2 established a fail-closed, bounded in-memory pipeline for YARA-X (Class C) and `clamd` (Class D). Milestones **M3 through M5** expand that foundation into a modular, multi-engine inspection architecture while keeping **every security invariant intact**:

```mermaid
flowchart LR
  H[Bounded Held Payload + Metadata] --> P[M4 Static Format & Anomaly Analysis]
  H --> E1[M3 YARA-X Engine]
  H --> E2[M3 ClamAV Adapter]
  H --> E3[M3 External Scanner Adapters]
  P --> A[M3 Monotonic Verdict Aggregator]
  E1 --> A
  E2 --> A
  E3 --> A
  A -->|eligible suspicious / policy-gated| S[M5 Isolated Behavioural Sandbox Workers]
  S --> A
  A -->|ALLOW / BLOCK / QUARANTINE / ERROR->DENY| D[Core Enforcement + Provenance Audit]
```

**Non-Negotiable Detection Invariants:**
1. No scanner failure, timeout, crash, disconnect, or malformed reply is ever treated as `CLEAN`.
2. Mandatory engines configured for a tenant/route always execute (unless an earlier mandatory engine already produced a terminal `BLOCK` and policy allows short-circuiting on `BLOCK`).
3. Every verdict carries cryptographic/versioned provenance (engine ID, engine version, signature/rule revision, elapsed time).
4. Proxy TLS private keys and tenant secrets never enter scanner adapters or sandbox workers.

---

## 2. M3 · Multi-Engine AV/AM Framework (`Planned` — Blocked on M0)

### 2.1 Unified Scanner Contract
Introduce a unified internal `ScannerEngine` trait and an out-of-process worker adapter protocol (Unix domain socket / framed RPC) so engines share one admission, timeout, health-check, and provenance model:

- **Engine descriptor:** `engine_id`, `engine_version`, `signature_version`, `supported_formats`, `max_object_bytes`, `isolation_tier` (`in-process-bounded` vs. `external-daemon` vs. `isolated-worker`).
- **Built-in adapters:**
  - **YARA-X adapter:** Preserves Phase 2's offline compilation, tenant-namespaced literal/reviewed rule admission, bounded blocking worker pool, cooperative timeout + caller deadline, and generation-scoped FIFO cache.
  - **ClamAV adapter:** Preserves Phase 2's overlapping `PING` + `VERSION` readiness checks, `INSTREAM` chunked framing, strict single-reply EOF enforcement, post-scan `VERSION` fencing, and zero AV verdict caching unless an atomic database epoch is cryptographically verifiable.
  - **External scanner contract:** Versioned framing protocol over restricted Unix sockets (and optional ICAP/gRPC adapter behind explicit tenant egress controls) for integrating third-party AV/AM engines without linking proprietary C/C++ libraries into the Rust proxy process.

### 2.2 Concurrent Execution & Monotonic Verdict Aggregation
When a route mandates multiple engines (e.g., YARA-X + ClamAV + external engine):
- Dispatch eligible engines concurrently under independent per-engine concurrency permits and a shared exchange scan deadline.
- Combine verdicts using a strict **monotonic precedence lattice** ([ADR 009](adr/009-multi-engine-verdict-aggregation.md)):
  1. `BLOCK` (highest precedence — immediate denial)
  2. `QUARANTINE` (deny delivery; capture only if encrypted, quota-bounded quarantine storage is explicitly configured, otherwise deny without capture)
  3. `ERROR` / `TIMEOUT` (always fails closed to `DENY` on mandatory routes)
  4. `REQUIRE_ADDITIONAL_SCAN` (retains hold until remaining required engines finish)
  5. `ALLOW` (granted *only* when every required engine completes cleanly with `ALLOW`)

### 2.3 Secure Scan-Result Caching
- **Allowed:** Deterministic, in-process engines whose complete rule/engine revision is owned by the immutable snapshot (e.g., YARA-X), keyed by `SHA-256(payload) + tenant + route + inspection_options + engine_id + engine_version + rule_digest + generation`.
- **Forbidden:** Caching `ERROR`, `TIMEOUT`, or unverified external-daemon `ALLOW` verdicts across unpinned signature reloads; sharing cache entries across tenants; storing raw payloads in cache.

---

## 3. M4 · Advanced Detection Intelligence (`Proposed`)

### 3.1 Memory-Safe Static File Analysis & Format-Anomaly Detection
Extend Phase 1/2's minimal prefix classifier (PDF, PNG, MZ, ELF) with bounded, memory-safe structural analyzers running off network workers:
- **Structural inspection:** PE/ELF/Mach-O headers & section entropy, PDF object/JavaScript/embedded-file indicators, Office OLE/OOXML macro/external-template indicators, script obfuscation metrics.
- **Format-anomaly detection:** Content-Type vs. extension vs. magic-byte mismatch, polyglot file structures (e.g., GIFAR/PDF-ZIP hybrids), suspicious trailing overlays, encrypted/password-protected containers (blocked on mandatory routes until sandboxed unpacking exists).
- **Hard resource bounds:** Strict parse depth, object count, memory, and wall-clock caps; every static parser must pass ≥1M-input differential/corpus fuzzing with zero panics or unbounded allocations.

### 3.2 Threat Intelligence & File Reputation Adapters
- **Opt-in per tenant:** Disabled by default. Never transmit raw payloads, URLs, or file hashes to external threat-intelligence APIs without explicit tenant configuration and data-handling consent.
- **Local-first design:** Prefer locally synchronized bloom/hash feeds or private enterprise TIP/MISP endpoints over external Internet lookups on the hot path.
- **Failure semantics:** Reputation lookup timeouts or misses never override a positive YARA/AV match and follow explicit route failure policy.

### 3.3 Explainable Evidence & Calibrated Confidence
- Every non-trivial detection emits a structured **explainable evidence record** (redacted of payload contents and secrets): triggered rule IDs, matched static anomalies, contributing engine verdicts, and provenance versions.
- **Calibration discipline:** Heuristic/combined risk scores must be empirically calibrated on the M6 validation corpus using **Brier score** and reliability curves ([docs/detection-evaluation.md](detection-evaluation.md)). Never invent or hardcode arbitrary confidence percentages.

---

## 4. M5 · Sandboxed Behavioural Analysis (`Proposed`)

### 4.1 Worker Isolation Architecture
High-risk or ambiguous samples that require dynamic behavioural observation must never execute inside the proxy process or container ([ADR 010](adr/010-isolated-behavioural-analysis-workers.md)):
- **Confinement boundary:** Dedicated out-of-process worker pool running inside ephemeral microVMs or heavily confined Linux sandboxes (unprivileged UID, user/mount/PID/net namespaces, seccomp-BPF syscall filter, read-only rootfs, bounded ephemeral `tmpfs`).
- **Zero key/credential access:** Workers mount no proxy config, TLS leaf/CA private keys, or tenant tokens.
- **Network isolation:** Zero outbound Internet/LAN connectivity by default (simulated sinkhole/honeynet only inside an isolated namespace when analysing network indicators).
- **Per-sample recycling:** Every worker environment is destroyed and reset from a clean read-only snapshot after a single sample to prevent cross-sample or cross-tenant contamination.

### 4.2 Job Queues, Quotas & Verdict Integration
- **Bounded queues & backpressure:** Explicit per-tenant and global job queue limits; excess submissions return explicit rejection/policy action rather than growing memory unboundedly.
- **Deterministic terminal states:** Every job transitions to a recorded terminal state (`CLEAN`, `MALICIOUS`, `SUSPICIOUS`, `TIMEOUT`, `ERROR`, `REJECTED`) within hard wall-clock, CPU, memory, and disk-write limits.
- **Synchronous vs. asynchronous modes:** Because dynamic analysis typically takes seconds, synchronous hold-before-release is reserved for explicitly configured high-assurance routes with matching client deadlines; otherwise, behavioural workers operate asynchronously for post-delivery alerting/quarantine-review without stalling the proxy data plane.
- **Crash containment:** Killing, OOMing, or crashing a sandbox worker must be fully isolated from Tokio network workers and recorded via worker health metrics.
