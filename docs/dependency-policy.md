# Dependency Inventory & Update Policy

**Inventory Date:** 2026-12-30  
**Audit Status:** **0 Known Vulnerabilities** (verified via `cargo-audit 0.23.0` against 1,711 RustSec advisories and live OSV API query across all locked crates and Python test dependencies).

---

## 1. Complete Dependency Inventory

### 1.1 Direct Rust Dependencies (`Cargo.toml` / `Cargo.lock`)

Total locked Rust graph: **243 crates** in `Cargo.lock` (16 direct + 227 transitive/build/proc-macro) and **16 crates** in `fuzz/Cargo.lock`.

| Crate | Spec | Locked | Latest Stable (2026-12-30) | Kind / Feature | Security / Function Role | License | Status |
|---|---|---|---|---|---|---|---|
| `anyhow` | `1` | `1.0.105` | `1.0.105` | normal | Error propagation | `MIT OR Apache-2.0` | Up to date |
| `arc-swap` | `1` | `1.9.5` | `1.9.5` | normal | Lock-free atomic snapshot reload | `MIT OR Apache-2.0` | Up to date |
| `httparse` | `1` | `1.10.1` | `1.10.1` | normal | Zero-copy HTTP/1.1 header parsing | `MIT OR Apache-2.0` | Up to date |
| `ipnet` | `2` | `2.12.3` | `2.12.3` | normal | CIDR / non-public IP SSRF checks | `MIT OR Apache-2.0` | Up to date |
| `memchr` | `2` | `2.8.4` | `2.8.4` | normal | Fast byte scanning in parser/prefilter | `Unlicense OR MIT` | Up to date |
| `serde` | `1` | `1.0.230` | `1.0.230` | normal (`derive`) | Config & telemetry serialization | `MIT OR Apache-2.0` | Up to date |
| `serde_json` | `1` | `1.0.157` | `1.0.157` | normal | Structured telemetry output | `MIT OR Apache-2.0` | Up to date |
| `sha2` | `0.10` | `0.10.9` | `0.11.3` | normal | Bearer token digests & verdict cache keys | `MIT OR Apache-2.0` | **Outdated (major 0.x bump)** — 0 CVEs; evaluate `0.11` intentionally |
| `stats_alloc` | `0.1` | `0.1.10` | `0.1.10` | optional (`alloc-stats`) | Lab-only allocation instrumentation | `MIT OR Apache-2.0` | **Low-activity (last updated 2022-03-30)** — excluded from production builds |
| `subtle` | `2` | `2.6.1` | `2.6.1` | normal | Constant-time bearer digest comparison | `BSD-3-Clause` | Up to date |
| `tokio` | `1` | `1.55.1` | `1.55.1` | normal (minimal features) | Async runtime, TCP, Unix sockets, signals | `MIT` | Up to date |
| `tokio-rustls` | `0.26` | `0.26.6` | `0.26.6` | normal (`aws_lc_rs`, `tls12`) | TLS client & server termination | `MIT OR Apache-2.0` | Up to date |
| `toml` | `1` | `1.2.3+spec-1.1.0` | `1.2.3+spec-1.1.0` | normal | Configuration file parsing | `MIT OR Apache-2.0` | Up to date |
| `webpki-roots` | `1` | `1.0.12` | `1.0.12` | normal | Mozilla root CA trust anchors | `CDLA-Permissive-2.0` | Up to date |
| `rustix` | `1.1.7` | `1.1.7` | `1.1.7` | normal (`time`, `process`) | Monotonic clock, parent-death signal and process identity for scanner slots, without `unsafe` here | `Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT` | Already locked transitively |
| `yara-x` | `=1.25.0` | `1.25.0` | `1.25.0` | normal (exact pin, minimal features) | In-process YARA rule compilation & scanning | `BSD-3-Clause` | Up to date (pinned) |
| `proptest` | `1` | `1.12.0` | `1.12.0` | dev-only | Property-based policy/parser testing | `MIT OR Apache-2.0` | Up to date |

### 1.2 Critical Transitive, Native & Security-Sensitive Dependencies

| Component | Locked Version | Role & Risk Profile | License |
|---|---|---|---|
| `rustls` | `0.23.49` | Core TLS 1.2/1.3 state machine (via `tokio-rustls`) | `Apache-2.0 OR ISC OR MIT` |
| `aws-lc-rs` / `aws-lc-sys` | `1.19.0` / `0.47.0` | Native C/ASM cryptographic backend (AWS-LC); requires C/C++ compiler & CMake at build time | `ISC AND (Apache-2.0 OR ISC) ...` |
| `wasmtime` / `cranelift-*` | `48.0.12` / `0.135.12` | JIT WebAssembly execution engine inside `yara-x`; large security-critical native/JIT surface | `Apache-2.0 WITH LLVM-exception` |
| `libfuzzer-sys` | `0.4.x` (`fuzz/Cargo.lock`) | Fuzzing harness runtime (separate workspace, never linked into proxy binary) | `(MIT OR Apache-2.0) AND NCSA` |

### 1.3 Non-Rust & External Dependencies

| Ecosystem | Dependency | Pinned Version / Digest | Scope | Notes |
|---|---|---|---|---|
| **External AV Daemon** | ClamAV (`clamd`) | Tested `1.5.5` (operator-managed) | Class D runtime (Unix socket) | GPL-2.0 external process; proxy pins `zVERSION` string in config. |
| **Container Build Base** | `rust:1.100.1-bookworm` | `@sha256:ee8a3230f0354f37138a93947f3e75893448215e160623e125340aa2da114b1d` | Build & validation stages | Reproducible Rust + Debian Bookworm builder. |
| **Container Runtime Base** | `debian:bookworm-slim` | `@sha256:8fc23199a66929a35c183c22cd5a99f07fd512fc0e1b9cee4b7329fe2c` | Production runtime | Minimal glibc runtime; scanned weekly by Trivy. |
| **Python Test Harness** | `h11` (`tests/requirements.txt`) | `0.16.0` (2 SHA-256 hashes) | Differential parser tests only | 0 CVEs in OSV; MIT licensed; never ships in runtime. |
| **Toolchain** | Rust (`rustc` / `cargo`) | `1.100.1` (`rust-version = "1.95"`) | Build | Pinned in `rust-toolchain.toml`, `Dockerfile`, and CI. |
| **Blood Experiment** | Blood `0.0.26` (`experiments/blood/`) | Archive SHA-256 `48d8559540...` | Isolated lab only | Not linked into proxy binary or container (ADR 001). |
| **GitHub Actions** | 15 pinned actions | Full 40-char commit SHAs | CI/CD | Audited & monitored weekly by Dependabot. |

---

## 2. Vulnerability & Maintenance Findings

- **`cargo-audit 0.23.0` (RustSec 1,711 advisories):** **0 vulnerabilities, 0 warnings** on `Cargo.lock` (243 crates) and `fuzz/Cargo.lock` (16 crates).
- **OSV Live Query (`api.osv.dev`):** **0 vulnerabilities** across 242 crates.io packages in `Cargo.lock`, 15 in `fuzz/Cargo.lock`, and `h11==0.16.0`.
- **Actionable Maintenance Notes:**
  1. `sha2` (`0.10.9` vs `0.11.3`): Do **not** blindly upgrade; `0.10.9` has zero advisories. Review `sha2 0.11` / `digest` trait breaking changes before upgrading.
  2. `stats_alloc` (`0.1.10`, last published 2022-03-30): Optional feature `alloc-stats` only; never compiled into default release builds. Monitor for Rust edition/compiler compatibility or replace with a small in-tree `GlobalAlloc` counter wrapper in Phase 3.
  3. `yara-x` (`=1.25.0`): Intentionally exact-pinned because its Wasmtime/Cranelift transitive graph and rule-compiler behavior directly affect security and latency. Review release notes and re-run benchmarks on every bump.

---

## 3. Dependency Update & Maintenance Policy

### 3.1 Automated Monitoring (`.github/dependabot.yml`)

- **Security Alerts & Security Update PRs:** Enabled in GitHub repository settings for immediate (daily/event-driven) notification and PR creation on disclosed CVEs.
- **Routine Version Updates:** Scheduled **weekly** via Dependabot for:
  - Cargo (`/` and `/fuzz`)
  - GitHub Actions (`/`)
  - Docker (`/`)
  - Python `pip` (`/tests`)
- **Grouping & Visibility:**
  - Compatible minor/patch routine updates are grouped (`routine-minor-patch`) to reduce PR churn.
  - **Security-sensitive dependencies are NEVER grouped** and remain individually visible for dedicated review: `tokio`, `tokio-rustls`, `rustls`, `aws-lc-rs`, `aws-lc-sys`, `webpki-roots`, `yara-x`, `sha2`, `subtle`, `httparse`, `ipnet`.
  - **Major version upgrades are NEVER auto-merged** and require explicit engineering review.

### 3.2 Mandatory Upgrade Review Procedure

Never blindly upgrade dependencies. Every dependency update PR must complete:

1. **Release notes & diff review** (verify changelog, new transitive crates, `build.rs` changes, and license changes).
2. **Advisory review** (`cargo audit`, `cargo deny --all-features check`, `cargo deny --manifest-path fuzz/Cargo.toml check`).
3. **Compatibility evaluation** (MSRV `1.95`, feature flags, `--no-default-features` production build).
4. **Lockfile update** (`Cargo.lock` and/or `fuzz/Cargo.lock` committed cleanly).
5. **Full verification:**
   - Unit & property tests (`cargo test --locked`)
   - Integration & security regression tests (`python3 bench/check.py`, `tests/security.py`, `--clamd` where applicable)
   - Benchmarks (`bench/run.py`) whenever updating `tokio`, `httparse`, `tokio-rustls`, `aws-lc-*`, `yara-x`, or `memchr`.
6. **Reproducibility:** Always commit `Cargo.lock` for this executable application and keep `--locked` mandatory in CI and `Dockerfile`.
