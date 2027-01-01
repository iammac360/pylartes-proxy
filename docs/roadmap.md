# Pylartes Proxy Strategic Roadmap & Delivery Gates

**Last Updated:** 2027-01-01<br>
**Implementation Reference:** Rust (`pylartes` crate/binary; Blood remains an isolated experimental track under `experiments/blood/` per [ADR 001](decisions.md))  
**Status Taxonomy:** `Proposed` · `Planned` · `Blocked` · `In progress` · `Verified` · `Completed`

> Phase 2 security hardening and performance validation resumed on 2026-12-31. **M0 (Phase 2 completion) must pass its exit gates before any M1–M6 production implementation begins.**

---

## Vision

Pylartes Proxy is evolving from a hardened Rust forward proxy into a **cloud-native**, open-source, security-native network inspection and malware analysis platform designed for modern container, Kubernetes, and hybrid cloud environments:

- HTTP/HTTPS forward proxying and narrowly authorised TLS inspection
- Cloud-native deployment primitives: minimal OCI containers, non-root read-only rootfs, stateless horizontal scaling, declarative atomic config/secret rotation, and composable Kubernetes/network-policy egress controls
- Enterprise-grade multi-engine antivirus and antimalware detection (YARA-X, ClamAV, extensible engine contracts)
- Tenant-aware fail-closed policy enforcement
- Low-latency traffic processing with bounded memory, queues, and P99/P99.9 budgets ([docs/performance-budget.md](performance-budget.md))
- Secure, sandboxed WebAssembly plugin extensibility comparable to mitmproxy ([docs/plugin-architecture.md](plugin-architecture.md))
- Cloud-native observability (Prometheus/OpenTelemetry telemetry, structured audit pipelines) and reproducible security/detection/performance validation ([docs/detection-roadmap.md](detection-roadmap.md), [docs/detection-evaluation.md](detection-evaluation.md))

---

## Historical & Active Foundation

### Phase 1 · Working Vertical Slice — `Completed`

1. Locked Rust binary (`pylartes`) with private-file configuration, tenant-bound bearer digests, exact deny-by-default HTTP and CONNECT destinations, public-address SSRF validation, and bounded transport.
2. Class A streaming HTTP/1.1 and opaque CONNECT; narrowly consented `rustls` TLS inspection with independent upstream verification; compile-time isolated `loopback-lab`.
3. Bounded prefix classification (Class B), held YARA-X (Class C) and `clamd` (Class D) inspection, strict denial (Class E), context-bound FIFO YARA cache, and validated atomic `SIGHUP` reload.
4. Redacted stderr telemetry and counters, policy property tests, parser fuzz harness, local TLS/scanner fixtures, CI, and container recipe.
5. Five isolated Blood vs. Rust comparison kernels (`experiments/blood/`) confirming Rust as the production reference ([ADR 001](decisions.md)).

### Phase 2 · Hardening Review (Tracked as M0) — `In progress`

The [Phase 2 result register](phase2-results.md), [security audit](security-audit.md), [performance analysis](performance-analysis.md), [ADR 006](adr/006-framing-reload-and-trust.md), and [ADR 007](adr/007-measured-buffers-and-probes.md) record completed local hardening (generation retirement on reload, idle-origin surplus rejection, `inspection_ca` chain verification, `clamd` single-reply and version fencing, `h11` differential security tests, overlapping `clamd` probes, and measured relay/TLS buffers) and the follow-up failure and latency tests. [Scanner slots](adr/013-bounded-scanner-workers.md) and [tenant reservations](adr/014-tenant-capacity.md) are implemented and tested locally. Live container and service validation, authoritative tail measurements, hosted checks and sign-off are still release blockers.

---

## Parallel Workstream · Open-Source & Supply-Chain Readiness — `In progress`

Non-destructive release-engineering workstream running in parallel without blocking or altering Phase 2 implementation:

- **Objective:** Establish public open-source governance, rebranding, supply-chain security, hardened CI/CD, container validation, and auditable release provenance prior to `0.1.0`.
- **Dependencies:** Existing Rust workspace (`Cargo.lock`, `fuzz/Cargo.lock`), `Dockerfile`, and GitHub repository controls.
- **Implementation tasks:**
  - Rebranding (`Pylartes Proxy` / `pylartes` crate & binary / `iammac360/pylartes-proxy`) and Greek Key Shield branding ([docs/rebranding-plan.md](rebranding-plan.md)) — *local + GitHub repo + logo complete; local folder renamed*.
  - Dual `MIT OR Apache-2.0` licensing (`LICENSE-MIT`, `LICENSE-APACHE`, SPDX metadata, dependency compatibility verified).
  - Pre-publication secret scanning (Gitleaks passed on `main` and PRs) & Git history hygiene (no `refs/t3/*` pushed).
  - Hardened GitHub Actions workflows (`check.yml`, `security.yml`, `container.yml`, `performance.yml`, `release.yml`), `deny.toml`, `.github/dependabot.yml`, `rust-toolchain.toml`, SBOMs, and GitHub OIDC SLSA attestations ([docs/supply-chain-security.md](supply-chain-security.md), [docs/build-hardening.md](build-hardening.md), [docs/dependency-policy.md](dependency-policy.md)).
  - GitHub repository security (`Protect main (PR-only)` ruleset, Secret Scanning, Push Protection, Dependabot alerts/security updates, read-only default `GITHUB_TOKEN`, `sha_pinning_required`, protected `release` and `benchmark` environments).
  - Open-source governance (`SECURITY.md`, `CONTRIBUTING.md`, `CODE_OF_CONDUCT.md`, `SUPPORT.md`, `CHANGELOG.md`, `CODEOWNERS`, issue/PR templates).
- **Acceptance criteria:** All 14 public release gates in [docs/public-release-readiness.md](public-release-readiness.md) and [docs/release-checklist.md](release-checklist.md) pass.
- **Test requirements:** Live GitHub Actions execution of `Rust CI`, `Security Checks` (including public CodeQL & OpenSSF Scorecard), and `Container Validation` (including `tests/container.sh`, resource limits, and Trivy CVE scan); verified OIDC release candidate attestation prior to `0.1.0`.
- **Performance budgets:** Zero production data-plane impact; CI/SBOM/attestation runs stay strictly out of the runtime binary.
- **Security risks:** Compromised CI actions, unpinned toolchains, unvetted dependency upgrades, container base CVEs, accidental `refs/t3/*` push.
- **Exit gates:** Green `Container Validation` and public `Security Checks` runs on `main`; verified release candidate bundle with `gh attestation verify`; maintainer sign-off on `0.1.0`.
- **Status:** `In progress`

---

## Implementation Milestones (M0–M6)

### M0 · Phase 2 Completion (Validated Security & Performance Baseline)

- **Objective:** Close all remaining Phase 2 hardening, container validation, and dedicated-hardware performance baseline blockers to establish a verified security and performance baseline before adding new platform capabilities.
- **Dependencies:** Phase 1 (`Completed`); Phase 2 in-progress artifacts ([docs/phase2-results.md](phase2-results.md), [docs/security-audit.md](security-audit.md), [docs/performance-analysis.md](performance-analysis.md)).
- **Implementation tasks:**
  - Extend the tested protocol transitions to full conformance coverage. The local suite now checks pipelined truncation, cancellation during inspected output, fatal TLS alerts and repeated valid and invalid trust rotations.
  - Verify scanner slots on the target system with production signatures. The live unit passed on a hosted runner. Run the [dedicated validation plan](dedicated-validation.md), including the 24-hour ClamAV soak.
  - Extend live Linux Docker validation, which passed on a hosted runner, to mounted secret rotation and a ClamAV slot.
  - Repeat [the origin placement and daemon timing controls](performance-analysis.md) on dedicated hosts. Attribute remaining integrated AV and HTTP tails, probe socket demand and tunnel context switches before approving any regression.
  - Capture dedicated-hardware P50/P95/P99/P99.9 baselines (≥100,000 observations per gated p99.9 cell, 7 paired repetitions, open-loop + closed-loop mixes, allocation profiles).
- **Acceptance criteria:**
  - Zero unresolved critical or high-severity security findings within release scope.
  - All mandatory inspection paths covered by negative and failure-injection tests.
  - No observed unbounded memory or queue growth in defined saturation tests.
  - P50, P95, P99, and P99.9 latency baselines recorded with 95% bootstrap confidence intervals.
  - All required unit, framing, fuzz-corpus, `h11` differential, simulated/real `clamd`, and container regression tests pass.
- **Test requirements:** `cargo test --locked`, `bench/check.py --clamd`, `tests/security.py`, `tests/container.sh`, saturation/disconnect/reload tests, 200k+ structured fuzz replay, dedicated benchmark gate (`bench/gate.py`).
- **Performance budgets:** Meets provisional warm-path budgets in [docs/performance-budget.md](performance-budget.md) (HTTP added p50 <500 µs / p99 <2 ms; CONNECT p50 <1 ms / p99 <3 ms; inspected TLS p50 <2 ms / p99 <5 ms) with regressions either fixed or explicitly accepted via ADR.
- **Security risks:** Request smuggling on edge transitions, cross-tenant state leakage on reload, scanner fail-open under saturation, stale AV signature race, unvalidated container runtime posture.
- **Exit gates:** Signed-off [docs/phase2-results.md](phase2-results.md) & [docs/security-audit.md](security-audit.md) with zero Critical/High open issues; green Linux Docker CI; recorded dedicated baseline JSONs.
- **Status:** `In progress` — local evidence expanded on 2027-01-01. Release sign-off remains pending.

---

### M1 · Plugin SDK and Lifecycle Hooks

- **Objective:** Define and ship versioned plugin contracts, manifests, WIT interfaces, hook dispatch surfaces, contract tests, and reference plugins without weakening core security enforcement. See [docs/plugin-architecture.md](plugin-architecture.md) and [ADR 008](adr/008-wasm-component-plugin-model.md).
- **Dependencies:** M0 (`In progress` — hard blocker); owner approval of [ADR 008](adr/008-wasm-component-plugin-model.md).
- **Implementation tasks:**
  - Finalize versioned WIT package (`pylartes:plugin@0.1.0`) for all 9 lifecycle hooks (`on_client_connect`, `on_tls_handshake`, `on_request_headers`, `on_request_body`, `on_response_headers`, `on_response_body`, `on_scan_verdict`, `on_policy_decision`, `on_connection_close`).
  - Implement strict plugin manifest schema parser and validator (ID, version, WIT target, required capabilities, SHA-256 digest, timeout/memory declarations).
  - Build core hook dispatch pipeline enforcing monotonic security decisions (plugins may observe, tag, escalate scan class, or deny—never downgrade mandatory inspection or override `BLOCK`).
  - Implement bounded metadata and read-only payload slice accessors (tenant-scoped, zero secret/CA key exposure).
  - Author five reference plugins (e.g., structured request logger, custom header policy enforcer, tenant allowlist/route enricher, scan-verdict webhook/tagger, suspicious-extension blocker) and full contract test suite.
- **Acceptance criteria:**
  - Five working reference plugins passing end-to-end tests.
  - All 9 published lifecycle hooks covered by deterministic contract tests.
  - Invalid, unsigned/mismatched-digest, or over-privileged plugin manifests rejected at load time.
  - No-op plugin P99 overhead below 100 µs in controlled local benchmarks.
  - Negative security tests prove plugins cannot bypass mandatory scanning, access CA keys, or read cross-tenant data.
- **Test requirements:** Manifest fuzzing and negative validation tests, contract conformance suite across all 9 hooks, monotonic-decision invariant tests, controlled paired no-op overhead benchmark.
- **Performance budgets:** Proposed no-op hook P99 overhead `<100 µs` on fast path; zero per-request plugin compilation; zero extra payload copies for metadata-only hooks (see [docs/performance-budget.md](performance-budget.md)).
- **Security risks:** Policy bypass via plugin return value, cross-tenant metadata leakage, header injection/smuggling from mutated headers (all plugin-emitted headers must re-pass core RFC 9112 validation), manifest spoofing.
- **Exit gates:** All 5 reference plugins + contract tests green; monotonic enforcement verified; benchmark confirms `<100 µs` no-op P99 target; security review of WIT contracts completed.
- **Status:** `Blocked` *(Waiting on M0 exit gates)*

---

### M2 · Secure Plugin Runtime (WebAssembly Sandboxing)

- **Objective:** Execute untrusted plugins inside a capability-confined, resource-bounded WebAssembly Component Model runtime with atomic reload and strict fault isolation. See [docs/plugin-architecture.md](plugin-architecture.md) and [ADR 008](adr/008-wasm-component-plugin-model.md).
- **Dependencies:** M1 (`Blocked`); dedicated Wasmtime engine/store configuration strictly separated from `yara-x`'s internal Wasmtime runtime.
- **Implementation tasks:**
  - Integrate WebAssembly Component Model host runtime (precompiled AOT/cached modules loaded off the hot path).
  - Enforce capability-based host bindings (deny-by-default; explicit per-plugin capability grants checked at load and call time).
  - Enforce hard per-instance memory quotas, fuel/instruction budgets, and epoch-interrupted synchronous hook deadlines.
  - Implement fault isolation (traps, OOM, fuel exhaustion, deadline expiry) mapped to explicit per-route failure policies (default fail-closed on mandatory routes).
  - Integrate plugins into atomic `SIGHUP` snapshot reload with generation retirement and bounded health/error/timeout metrics.
- **Acceptance criteria:**
  - Configurable 16 MiB per-instance memory limit enforced and verified under OOM fault injection.
  - Configurable 5 ms synchronous hook deadline enforced via epoch interruption without leaking worker threads.
  - Zero proxy process crashes across defined plugin fault-injection tests (traps, infinite loops, memory bombs, malformed ABI returns).
  - 100% of unauthorised capability test cases denied and audited.
  - Zero mandatory-policy bypasses under plugin error or timeout conditions.
- **Test requirements:** Adversarial WASM plugin suite (infinite loop, linear-memory exhaustion, stack overflow, unauthorized host-call attempt, panic/trap mid-hook, concurrent reload during active hook execution).
- **Performance budgets:** Initial research targets (requiring benchmark validation): 16 MiB per-instance memory cap, 5 ms synchronous hook deadline, bounded instance pool reuse with zero cross-tenant linear-memory residue, <100 µs no-op hook P99.
- **Security risks:** WASM sandbox escape / JIT vulnerabilities, cross-tenant memory reuse across pooled instances (must zero/reset linear memory or instantiate fresh per tenant), fuel/epoch starvation stalling Tokio workers (run CPU-bound hooks on bounded blocking pools), host-function privilege escalation.
- **Exit gates:** Fault-injection suite passes with 0 proxy crashes; memory & deadline enforcement verified under load; cross-tenant isolation verified; updated threat model reviewed.
- **Status:** `Blocked` *(Waiting on M1)*

---

### M3 · Multi-Engine AV/AM Framework

- **Objective:** Replace hard-coded scanner wiring with a unified, fail-closed multi-engine inspection framework supporting YARA-X, ClamAV, and extensible external scanner adapters with provenance tracking and safe verdict caching. See [docs/detection-roadmap.md](detection-roadmap.md) and [ADR 009](adr/009-multi-engine-verdict-aggregation.md).
- **Dependencies:** M0 (`In progress`); M1/M2 optional for plugin verdict hooks (core scanner trait lives in Rust and external adapters run out-of-process).
- **Implementation tasks:**
  - Define unified `ScannerEngine` trait and external adapter protocol (Unix domain socket / isolated worker transport for large payloads).
  - Refactor existing YARA-X and ClamAV integrations behind the unified contract preserving all Phase 2 fail-closed invariants (`zVERSION` fencing, single-reply framing, byte permits).
  - Add additional scanner integration contract (e.g., ICAP/gRPC/UDS adapter spec for third-party AV/EDR engines).
  - Implement bounded concurrent multi-engine execution, per-engine health monitoring, and monotonic verdict aggregation (`BLOCK` > `QUARANTINE` > `ERROR` [deny] > `REQUIRE_ADDITIONAL_SCAN` > `ALLOW`).
  - Record full verdict provenance (engine ID, engine version, signature/rule digest & timestamp, elapsed time, decision reason) and enforce context-keyed caching (never caching errors; AV caching only if engine provides atomic verifiable signature epoch).
- **Acceptance criteria:**
  - All required engines execute for applicable mandatory-scan routes (no short-circuiting away a required engine unless already `BLOCK`).
  - Zero scanner failure, timeout, disconnect, or malformed reply is ever treated as `CLEAN`.
  - Every emitted verdict carries structured provenance and engine/signature version metadata.
  - Scanner daemon/worker crashes never terminate or hang the proxy process.
  - Scan latency and throughput measured by payload size and content type.
- **Test requirements:** Multi-engine fault-injection matrix (partial engine timeout, daemon crash mid-stream, version skew mid-scan, conflicting engine verdicts, cache isolation across tenants/generations/engine versions).
- **Performance budgets:** Zero added latency on Class A/B passthrough; bounded per-engine concurrency permits and queue timeouts; measured P50/P95/P99/P99.9 by payload size (1 KiB, 64 KiB, 1 MiB, max body) and MIME type.
- **Security risks:** Verdict downgrade during aggregation, cache poisoning across signature updates or tenants, slow-engine head-of-line blocking starving fast engines, unauthenticated external scanner sockets.
- **Exit gates:** Multi-engine fault-injection suite green; monotonic aggregation proven via property tests; provenance emitted on 100% of verdicts; latency/throughput matrix recorded.
- **Status:** `Planned` *(Blocked on M0)*

---

### M4 · Advanced Detection Intelligence

- **Objective:** Layer static file analysis, format-anomaly detection, bounded threat-intelligence/reputation adapters, heuristic classification, and calibrated explainable evidence onto the M3 multi-engine pipeline. See [docs/detection-roadmap.md](detection-roadmap.md) and [ADR 011](adr/011-detection-evaluation-and-calibration.md).
- **Dependencies:** M3 (`Planned`).
- **Implementation tasks:**
  - Implement memory-safe static parsers for high-risk formats (PE, ELF, Mach-O, PDF, Office/OLE/OOXML, scripts) with strict recursion, size, and CPU limits.
  - Implement format-anomaly detectors (magic/extension/MIME spoofing, polyglot headers, high-entropy packed/encrypted sections, suspicious macro/embedded-object indicators).
  - Add bounded threat-intelligence and hash-reputation adapter contracts (opt-in per tenant; strict privacy controls—never transmit raw payloads or unconsented hashes externally).
  - Implement structured explainable detection evidence records (contributing rules, static features, engine verdicts, calibrated score).
  - Implement offline calibration pipeline (Brier score, reliability curves) and benign false-positive regression suite.
- **Acceptance criteria:**
  - Initial research precision target of ≥95% on the defined M6 validation corpus.
  - Recall measured and reported separately by malware family and file type.
  - False-positive rate measured on representative benign samples with 95% confidence intervals.
  - Confidence calibration evaluated via Brier score (or equivalent proper scoring rule) with zero invented/hardcoded confidence percentages.
  - All static parsers survive adversarial fuzzing (zip/PDF/PE/ELF bombs, malformed headers) within strict CPU/memory bounds.
- **Test requirements:** Differential static parser fuzzing (≥1M inputs per parser), polyglot/evasion fixture tests, offline precision/recall/FPR/Brier evaluation runs, tenant-consent privacy tests for reputation lookups.
- **Performance budgets:** Static analysis executes strictly off Tokio network workers under bounded byte/CPU permits; budget targets defined in [docs/performance-budget.md](performance-budget.md) (1 KiB–1 MiB static analysis latency tracked separately from signature engines).
- **Security risks:** Parser memory/CPU DoS (decompression bombs, pathological PDFs), privacy leakage of sensitive hashes/URLs to external reputation feeds, heuristic overfitting causing operational false positives, uncalibrated scores misleading operators.
- **Exit gates:** Fuzzing passes with 0 crashes/OOMs; offline evaluation meets research precision/calibration reporting criteria; privacy boundaries verified; ADR/limitations published.
- **Status:** `Proposed`

---

### M5 · Sandboxed Behavioural Analysis

- **Objective:** Enable asynchronous or policy-gated dynamic behavioural analysis of eligible high-risk samples inside heavily confined, out-of-process analysis workers completely isolated from the proxy data plane and TLS keys. See [docs/detection-roadmap.md](detection-roadmap.md) and [ADR 010](adr/010-isolated-behavioural-analysis-workers.md).
- **Dependencies:** M3 (`Planned`), M4 (`Proposed`), and owner approval of [ADR 010](adr/010-isolated-behavioural-analysis-workers.md).
- **Implementation tasks:**
  - Design and implement isolated analysis worker pool (separate non-root OS processes inside microVM/container/seccomp-BPF/network-namespace confinement).
  - Implement bounded analysis job queue, admission control, hard wall-clock/CPU/memory/disk quotas, and deterministic terminal-state tracking (`CLEAN`, `MALICIOUS`, `SUSPICIOUS`, `TIMEOUT`, `ERROR`, `REJECTED`).
  - Collect structured behavioural evidence (process/syscall/file/network-attempt telemetry inside the sandbox) without permitting real egress.
  - Integrate verdicts into M3 aggregation and quarantine/hold policies (explicitly separating synchronous hold eligibility from asynchronous post-delivery alerting).
  - Add worker health monitoring, automatic clean-state recycling after every sample, and crash-isolation verification.
- **Acceptance criteria:**
  - Workers have zero filesystem, IPC, or memory access to proxy CA keys, leaf private keys, or tenant credentials.
  - Strict network (no external egress) and read-only/bounded-tmpfs filesystem confinement enforced and verified by escape/probe tests.
  - 100% of submitted jobs reach a recorded terminal state within configured wall-clock and resource limits.
  - Worker crashes, fork bombs, or OOM kills have zero impact on proxy data-plane availability or latency.
- **Test requirements:** Sandbox escape-attempt probes (key read, network egress, host procfs/socket access, fork/disk/memory exhaustion), job-queue saturation and timeout tests, crash-recovery soak tests.
- **Performance budgets:** Zero synchronous execution on Tokio network workers; bounded proxy-to-worker submission overhead (<1 ms local handoff excluding sample execution); explicit worker queue caps and admission shedding under load.
- **Security risks:** Sandbox escape, persistence between samples (must recycle/destroy worker environment per sample), covert exfiltration via DNS/timing, quarantine storage exhaustion.
- **Exit gates:** Independent sandbox confinement review passed; 100% terminal-state accounting under fault/saturation tests; zero data-plane crash/regression under worker kills.
- **Status:** `Proposed`

---

### M6 · Enterprise Detection Validation

- **Objective:** Produce an independent, statistically rigorous, reproducible evaluation of Pylartes Proxy's detection efficacy, false-positive rate, calibration, latency, and peer-product positioning—without making unsupported marketing claims. See [docs/detection-evaluation.md](detection-evaluation.md) and [ADR 011](adr/011-detection-evaluation-and-calibration.md).
- **Dependencies:** M3 (`Planned`), M4 (`Proposed`), M5 (`Proposed` for behavioural rows), and dedicated isolated evaluation infrastructure.
- **Implementation tasks:**
  - Pre-register evaluation protocol: malware and benign corpus composition, versioning, labeling ground truth, statistical margins, and acceptance criteria *before* running comparisons.
  - Execute reproducible malware detection benchmarks stratified by malware family, file format, evasion/packing technique, and payload size.
  - Execute benign false-positive evaluation across diverse enterprise-representative clean artifacts.
  - Execute equivalent-configuration comparison against peer/enterprise engines where licensing permits, documenting every non-equivalent cell explicitly.
  - Publish public methodology, statistical confidence intervals, calibration curves (Brier score), latency/throughput distributions, and known limitations.
- **Acceptance criteria:**
  - Pre-registered methodology, dataset schema, statistical margins, and acceptance criteria published prior to benchmarking.
  - Precision, per-family/per-format recall, benign FPR, Brier score, and P50/P95/P99/P99.9 detection latency reported with 95% confidence intervals.
  - Zero unsupported claims of "enterprise-equivalent" detection; all caveats, blind spots, and non-comparable cells disclosed publicly.
- **Test requirements:** Automated reproducible evaluation harness, dataset leakage checks (train/rule-tuning vs. holdout separation), bootstrap confidence interval verification, independent peer review of methodology.
- **Performance budgets:** Evaluation reports full latency distributions (P50/P95/P99/P99.9) and CPU/RSS cost per engine tier alongside efficacy so operators can trade off detection depth vs. latency transparently.
- **Security risks:** Live malware sample mishandling or leakage (strict air-gapped handling; zero live malware in Git), benchmark gaming/overfitting, misleading aggregate metrics masking weak coverage on specific families.
- **Exit gates:** Pre-registered study completed on isolated hardware; public report ([docs/detection-evaluation.md](detection-evaluation.md)) and limitations reviewed and signed off by maintainers.
- **Status:** `Proposed`

---

## Preserved Phase 3 Extensions (Post-M0 / Parallel Research Track)

Per the original Phase 3 backlog, the following protocol and transport extensions remain **Proposed** and require dedicated security designs and isolated before/after evidence before adoption:

- **Protocol expansion:** Chunked transfer coding, HTTP/2 proxy parsing, safe archive unpacking/decompression, encrypted quarantine storage, and durable external audit sinks (each requires a separate reviewed security design and conformance matrix).
- **Transport & scanner experiments:** Persistent `clamd` `IDSESSION`, `io_uring`, `SO_REUSEPORT`, NUMA pinning, and worker-local scanner reuse (only after dedicated-hardware evidence justifies the added failure modes per [ADR 007](adr/007-measured-buffers-and-probes.md)).
- **Blood research track:** Remains strictly isolated under `experiments/blood/` unless differential parity, fuzz parity, security review, and repeatable end-to-end wins justify revisiting [ADR 001](decisions.md).
