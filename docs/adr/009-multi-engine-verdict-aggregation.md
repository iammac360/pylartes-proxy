# ADR 009 · Multi-Engine Verdict Aggregation & Fail-Closed Scanner Contract

Status: **Proposed** (requires owner approval before M3 implementation; blocked on M0 completion).

## Context

Phase 1 and Phase 2 hard-coded YARA-X (Class C) and `clamd` (Class D) adapters directly in `src/scan.rs`. Scaling to multiple AV/AM engines, third-party scanner integrations, and M4 static analyzers requires a uniform execution, health, provenance, and aggregation contract that preserves every fail-closed guarantee established in ADR 003 and ADR 006.

## Decision

* Define a unified `ScannerEngine` trait and out-of-process framed adapter protocol (Unix domain socket / isolated worker) with explicit engine descriptors (`engine_id`, `engine_version`, `signature_version`, `max_object_bytes`, `isolation_tier`).
* Aggregate verdicts across all required engines using a **strict monotonic precedence lattice**:
  `BLOCK` > `QUARANTINE` > `ERROR` / `TIMEOUT` (fails closed to `DENY` on mandatory routes) > `REQUIRE_ADDITIONAL_SCAN` > `ALLOW`.
* Require **all** configured mandatory engines to execute and return `ALLOW` before releasing a held object (short-circuiting is permitted only once a mandatory engine has already returned terminal `BLOCK`, if policy permits).
* Attach structured provenance (`engine_id`, `engine_version`, `signature_version`, rule/signature ID, severity, elapsed time) to every verdict and audit event.
* Permit scan-result caching *only* for deterministic engines whose exact rule/signature state is cryptographically pinned inside the active immutable generation (e.g., YARA-X). Never cache `ERROR`, `TIMEOUT`, or unpinned external AV daemon `ALLOW` results.

## Consequences

* Adding a new AV/AM engine or static analyzer cannot weaken existing fail-closed behavior or leak cross-tenant verdicts.
* Concurrent multi-engine fan-out requires independent per-engine admission permits so a slow or failing engine cannot exhaust fast-engine capacity.
* Proprietary or GPL-licensed external engines remain strictly out-of-process over Unix sockets, preserving Pylartes Proxy's dual `MIT OR Apache-2.0` licensing boundary.
