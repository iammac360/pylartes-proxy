# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html)
once `0.1.0` is formally released.

## [Unreleased]

### Changed (Breaking — Pre-0.1.0 Rebranding to Pylartes)
- **Project & binary rename:** Renamed project, Rust package, binary, and fuzz workspace from `aegisproxy` / `aegisproxy-fuzz` to `pylartes` / `pylartes-fuzz` (`/usr/local/bin/pylartes`, default container config path `/etc/pylartes/config.toml`).
- **Tenant header rename:** Renamed stripped internal tenant header from `X-Aegis-Tenant` to `X-Pylartes-Tenant`. For defense-in-depth during transition, `src/http.rs` continues to strip both `x-pylartes-tenant` and legacy `x-aegis-tenant`.
- **Prometheus metrics namespace:** Renamed exported metrics prefix in `bench/metrics.py` from `aegis_*` to `pylartes_*`.
- **Benchmark CI environment variables & runner labels:** Renamed `AEGIS_PERF_ENABLED`, `AEGIS_DEDICATED`, `aegis-benchmark`, and `/var/lib/aegis-benchmark/` to `PYLARTES_PERF_ENABLED`, `PYLARTES_DEDICATED`, `pylartes-benchmark`, and `/var/lib/pylartes-benchmark/`.

### Changed (Breaking — Scanner isolation)
- **Supervised scanner slots:** class C and D routes now require `tenant.workers` endpoints served by `pylartes --slot`. Each slot owns one killable child per tenant, engine and generation ([ADR 013](docs/adr/013-bounded-scanner-workers.md), [contract](docs/scanner-slots.md)).
- **Tenant reservations:** `tenant.reserve` gives each tenant non-borrowing connections, requests, DNS, handshakes, buffered bytes, scanner slots and waiters. Required isolation rejects several tenants without it ([ADR 014](docs/adr/014-tenant-capacity.md), [contract](docs/tenant-capacity.md)). The first request head now has a 2 s deadline (`limits.auth_ms`), and `limits.dns` may not exceed 256.
- **`isolation` setting:** defaults to `required`, which rejects shared clamd sockets. `preview` keeps them without a termination guarantee.

### Fixed
- A proxy that stalls no longer accepts a credential after `limits.auth_ms` or `session_secs`. Both are now checked again right before the credential is accepted. `session_secs` counts from the moment the proxy takes the connection, not from when the client opened it. It and the 10 s idle limit are also checked before each later request on the connection. `auth_ms` counts from the same moment, or from the end of the wait in the optional queue. Whatever is read too late is not judged: the client gets 408, or a closed connection once the session is over.
- Stopping a slot supervisor during a scan now reaps the child before the proxy may reuse its slot. Killing the supervisor outright still gives no such confirmation.
- A scanner queue wait that ends late can no longer start a scan after its deadline.
- A YARA child reply that already holds more than one frame is refused instead of read up to its valid prefix.
- A scan dropped by a policy reload is no longer logged as `block engine=`.

### Added
- Optional bounded queue for new sockets when the `unauthenticated` budget is full: `limits.auth_waiters` (0, off) and `limits.auth_queue_ms`, with saturation metrics ([ADR 015](docs/adr/015-pre-authentication-backpressure.md)).
- Scanner and tenant telemetry: counters for killed, crashed, overdue and unavailable slots, recovery time, queue wait and refusals. `bench/metrics.py` exports totals without tenant names ([slots](docs/scanner-slots.md#telemetry), [tenants](docs/tenant-capacity.md#observability)).
- The required CI test job now runs the scanner slot and tenant suites with ClamAV. A separate job covers kill cycles, cgroup limits, the systemd unit and short soaks. Container validation covers a slot and controlled DNS on a closed network.
- Dual open-source licensing under `MIT OR Apache-2.0` (`LICENSE-MIT`, `LICENSE-APACHE`, and `Cargo.toml` SPDX metadata), verified compatible with all 243 root and 16 fuzz Rust dependencies.
- Phase 1 vertical slice: loopback authenticated HTTP/1.1 forward proxy, opaque and opt-in inspected CONNECT tunnels (`rustls` + `aws-lc-rs`), deny-by-default exact destination allowlisting with public DNS/IP validation, Class A–E inspection pipeline, YARA-X literal rule engine with scoped FIFO cache, external `clamd` Unix-socket scanning, atomic `SIGHUP` snapshot reload, structured redacted telemetry, parser fuzz harness, and isolated Blood comparison kernels.
- Phase 2 security hardening & performance validation: session retirement on config reload, unsolicited-byte rejection on reused origins, independent inspection CA chain verification (`inspection_ca`), hardened `clamd` single-reply and version fencing, tightened RFC 9112 framing parser with differential `h11` security suite, overlapping `clamd` health probes, and isolated container validation script.
- Open-source release and supply-chain hardening preparation:
  - `deny.toml` enforcing RustSec advisories, permissive SPDX license allowlist, crate bans, and crates.io-only sources.
  - Hardened GitHub Actions workflows (`security.yml`, `container.yml`, `performance.yml`, `release.yml`) with least-privilege permissions, SHA-pinned actions, Gitleaks secret scanning, CodeQL, Trivy container/config scanning, SBOM generation, OpenSSF Scorecard, and OIDC SLSA provenance attestations.
  - Open-source governance templates and documentation (`CONTRIBUTING.md`, `CODE_OF_CONDUCT.md`, `SECURITY.md`, `SUPPORT.md`, `.github/CODEOWNERS`, issue/PR templates, and `docs/` supply-chain, build-hardening, dependency, rebranding, release-checklist, and public-release-readiness documents).

### Pending Before Public Release
- Private GitHub CI run (`check.yml`, `security.yml` including Gitleaks and `cargo-deny`, `container.yml`) on `main` (excluding local `refs/t3/*` checkpoints).
- Container validation and the scanner service job passed on a feature branch. Repeat them on the release candidate.
- Explicit owner approval to push `main` for private CI validation, flip `iammac360/pylartes-proxy` visibility to public, and publish releases.
