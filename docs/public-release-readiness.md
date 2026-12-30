# Public Release Readiness Assessment

**Assessment Date:** 2026-12-30  
**Project Name:** **Pylartes** (`pylartes`; dual-licensed `MIT OR Apache-2.0`)  
**Repository:** `iammac360/pylartes-proxy` (renamed from `iammac360/aegisproxy`; currently **PRIVATE**, empty remote, local unborn `main`)  
**Release Verdict:** **NOT READY FOR PUBLIC PUBLICATION** — Local rebranding (`Pylartes`), private remote rename (`iammac360/pylartes-proxy`), T3 project rename (`Pylartes Proxy`), and dual licensing (`MIT OR Apache-2.0`) are complete, but publication remains blocked on private GitHub CI execution (including Gitleaks, `cargo-deny`, and live Docker/Trivy validation) and final maintainer sign-off.

---

## 1. Phase 2 Engineering Status

Verified via repository inspection and active T3 workspace telemetry (`[Secure proxy performance architecture](t3-thread://v2/64a6ef0c-ab8b-48ec-bf79-05e440dc7025/611942eb-1113-48dc-bd64-707ddd62155a)`):

- **Phase 1 vertical slice:** Complete (loopback HTTP/1.1 forwarding, opaque and inspected CONNECT with `rustls`/`aws-lc-rs`, YARA-X literal rules + scoped FIFO cache, external `clamd` Unix-socket adapter, atomic `SIGHUP` reload, structured telemetry, parser fuzz harness, isolated Blood kernel experiments).
- **Phase 2 hardening & performance:** Actively wrapping up final documentation/verification during this assessment; non-overlapping open-source and CI hardening files were added without interrupting Phase 2 work. Core Phase 2 controls implemented include session retirement on reload, idle origin surplus-byte rejection, independent `inspection_ca` chain verification, `clamd` single-reply and version fencing, hardened RFC 9112 parsing with `h11` differential tests, and overlapping `clamd` probes.

---

## 2. Phase C: Pre-Publication Security & History Audit

### 2.1 Audit Scope & Tools

- **Scope inspected:** Complete working tree (`src/`, `tests/`, `bench/`, `benches/`, `fuzz/`, `experiments/blood/`, `docs/`, `Dockerfile`, `.github/`, `config.example.toml`, `README.md`), Git configuration, GitHub remote (`iammac360/aegisproxy` — 0 pushed commits, 0 workflow runs), and all 4 local Git checkpoint refs under `refs/t3/orchestration-v2/checkpoints/...`.
- **Tooling note:** `gitleaks` and `trufflehog` are not installed on this local host. A deterministic pattern and high-entropy scanner (`python3`) inspected all non-binary files in the working tree and all reachable blobs in local Git refs. **Recommendation:** Run `gitleaks` (configured in `.github/workflows/security.yml`) on the first push to the private repository before changing visibility to public.

### 2.2 Findings Summary (All Values Redacted / Verified Safe)

| ID | Location / Ref | Category | Severity | Verified Observation | Recommended Remediation |
|---|---|---|---|---|---|
| SEC-01 | `src/policy.rs:434,438,442` | Private IPv4 literals | **Informational (False Positive)** | RFC 1918 blocklist definitions (`10.0.0.0`, `172.16.0.0`, `192.168.0.0`) enforcing SSRF protection. | None required; intentional security control. |
| SEC-02 | `src/http.rs:407` & 3 T3 checkpoint refs | Synthetic email-like string | **Informational (False Positive)** | Unit test URL `http://user@x.test/` testing userinfo rejection. | None required. |
| SEC-03 | Local `.git/refs/t3/orchestration-v2/checkpoints/*` | Non-standard local Git refs | **Low (Hygiene)** | 4 T3 checkpoint commits authored by `T3 Code <t3code@users.noreply.github.com>`. No secrets or personal emails found in blobs or metadata. | Push only `refs/heads/main` (never `git push --mirror` or `--all`) so internal T3 checkpoint refs stay strictly local. |
| SEC-04 | Working tree untracked caches | Build/tool caches | **Low (Hygiene)** | Untracked `.ruff_cache/`, `bench/__pycache__/`, `fuzz/corpus/`, `fuzz/artifacts/`, `experiments/blood/out/` exist locally. `.gitignore` ignores most, but `.ruff_cache/` is not currently listed in `.gitignore`. | Add `.ruff_cache/` to `.gitignore` and verify `git status` is clean before initial commit. |
| SEC-05 | Local host tooling | Missing local secret scanner | **Medium (Verification Gap)** | `gitleaks` / `trufflehog` were not installed locally; pattern scan passed with 0 secret hits, but an established scanner has not yet run over the final committed tree. | Run `.github/workflows/security.yml` (`gitleaks-action`) on the private repo before making it public. |

**Secret Discovery Result:** **0 exposed credentials, API keys, private certificates, CA private keys, SSH keys, cloud tokens, personal emails, usernames (`marks`), or internal endpoints discovered** in the working tree or local Git objects. No credential revocation or Git history rewrite is required.

---

## 3. Phase I: Container Security Validation Status

- **Static Review (Completed):**
  - Multi-stage `Dockerfile` (`rust:1.100.1-bookworm` build -> optional `validation` stage -> `debian:bookworm-slim` runtime).
  - Both base images are pinned to explicit SHA-256 digests.
  - Runtime stage copies only `/usr/local/bin/pylartes` (normal binary, `--no-default-features`, excluding `loopback-lab`, compilers, shell tools beyond slim base, and ClamAV).
  - Non-root runtime identity `USER 65532:65532`.
  - No embedded credentials, certificates, or CA private keys; `.dockerignore` uses a strict default-deny allowlist (`*` + explicit `!` includes).
  - `tests/container.sh` validates UID 65532, `--network none`, `--read-only`, `--tmpfs` quota (`size=4m`), `--cap-drop ALL`, `--security-opt no-new-privileges`, `lab=false`, and clean `SIGTERM` exit code `0`.
  - `.github/workflows/container.yml` adds Trivy Dockerfile misconfiguration checks, resource-limit enforcement (`--memory 128m --cpus 1 --pids-limit 64`), Trivy image CVE gating (`HIGH,CRITICAL`), and SPDX SBOM generation.
- **Dynamic Execution (Not Yet Executed Locally — Blocker):**
  - **Verified constraint:** Neither `docker` nor `podman` is installed/reachable on this host (`command -v docker` / `podman` missing).
  - **Required before publication:** Execute `.github/workflows/container.yml` (or `sh tests/container.sh` + Trivy scan) on a Linux Docker host and confirm all checks pass.
  - **Hardening recommendations for Phase 2/3:** Consider adding a `HEALTHCHECK` or documenting sidecar TCP/process liveness probe (since the proxy intentionally has no unauthenticated HTTP health endpoint), and consider migrating the runtime base from `debian:bookworm-slim` to a distroless image (`gcr.io/distroless/cc-debian12:nonroot@sha256:...`) once glibc/runtime compatibility is verified, which eliminates `/bin/sh` and package utilities from the runtime image.

---

## 4. Phase K: GitHub Repository Security Verification

Verified via live `gh api repos/iammac360/pylartes-proxy` and `gh api user` on 2026-12-30:

- **Account Type:** Personal User account (`iammac360`, `type: "User"`), repository currently `private: true`, `size: 0`.
- **Verified Hardening Applied (2026-12-30):**
  - `actions/permissions`: `enabled: true`, `sha_pinning_required: true`
  - `actions/permissions/workflow`: `default_workflow_permissions: "read"`, `can_approve_pull_request_reviews: false`
  - `vulnerability-alerts` (Dependabot alerts & Dependency Graph): **enabled** (`HTTP 204`)
  - `automated-security-fixes` (Dependabot security updates): **`enabled: true`, `paused: false`**

### Feature Availability Matrix (Personal Account: Private vs. Public)

| Security Control | Availability on Private Personal Repo | Availability Once Public (GitHub Free) | Recommended Configuration |
|---|---|---|---|
| Branch protection / Rulesets on `main` | Requires GitHub Pro on private personal repos (not verified active) | **Available on public repos** | Protect `main`: require PR, disallow force-push & deletion, require linear history, require passing CI (`Checks`, `Security Checks`, `Container Validation`). |
| Required code review + `CODEOWNERS` | Same as above | **Available** (note: single-maintainer repos cannot self-approve; enforce when ≥2 maintainers or via ruleset bypass for owner) | `.github/CODEOWNERS` added; enable CODEOWNERS enforcement once a second maintainer joins. |
| Dependabot alerts & security updates | **Available** | **Available** | Enable in **Settings -> Code security**; `.github/dependabot.yml` configured. |
| Dependency graph | **Available** | **Available** | Enable in **Settings -> Code security** (required for `dependency-review-action`). |
| GitHub Secret Scanning & Push Protection | Secret scanning for free personal accounts is generally limited on private repos (verified `security_and_analysis: null` currently) | **Available free on public repos** | Enable both **Secret scanning** and **Push protection** immediately upon (or via Gitleaks CI prior to) visibility change. |
| GitHub Code Scanning (CodeQL) | Requires GHAS on private repos | **Available free on public repos** | `.github/workflows/security.yml` includes CodeQL for Rust & Python; note CodeQL SARIF upload may fail while repo remains private without GHAS. |
| Protected Environments (`release`, `benchmark`) | Requires GitHub Pro on private repos | **Available free on public repos** | Create `release` and `benchmark` environments with required reviewers and `main`-only deployment branch policy. |
| GitHub Actions hardening | **Available** | **Available** | Set default `GITHUB_TOKEN` to **Read repository contents and packages permissions**, enable **Require actions to be pinned to a full-length commit SHA** (`sha_pinning_required: true`), and restrict allowed actions to verified/allowlisted repositories. |

---

## 5. Phase L: Public Release Gates Scorecard

**The repository MUST NOT be made public until all 14 gates pass:**

| # | Release Gate | Status | Evidence / Blocker |
|---:|---|---|---|
| 1 | Final name is approved | **PASS** | Project owner explicitly approved **Pylartes** (`pylartes`) on 2026-12-30 ([docs/rebranding-plan.md](rebranding-plan.md)). |
| 2 | Rename validation passes | **PASS** | Local Phase B rename completed across crates, binary, headers, metrics, container recipe, CI vars, docs, and T3 display title (`Pylartes Proxy`); private GitHub repo renamed to `iammac360/pylartes-proxy` and `origin` + issue template links updated. Formatting, Clippy, Rust tests, loopback/clamd checks, security suite, and smoke benchmarks verified. |
| 3 | Secret scanning passes | **PARTIAL** | Local pattern/PII scan passed (0 secrets). Must run `gitleaks` CI check on private repo before public flip. |
| 4 | Historical Git review passes | **PASS (with hygiene note)** | 0 secrets/PII across all 4 local T3 checkpoint refs; remote is empty. Push only `main` (exclude `refs/t3/*`). |
| 5 | Sensitive data removed or remediated | **PASS** | 0 sensitive tenant/internal/credential data found; `/.ruff_cache/` added to `.gitignore`. |
| 6 | Exposed credentials revoked or rotated | **PASS (N/A)** | No exposed credentials found. |
| 7 | Dependency audit passes | **PASS** | Verified via `cargo-audit 0.23.0` (1,711 advisories: 0 vulns in 243 root + 16 fuzz crates) and live OSV API (0 vulns including `h11==0.16.0`). |
| 8 | Licence review passes | **PASS** | Dual `MIT OR Apache-2.0` (`LICENSE-MIT`, `LICENSE-APACHE`, `Cargo.toml`, `fuzz/Cargo.toml`) added and verified 100% compatible with all 243 root and 16 fuzz Rust dependencies; external `clamd` (GPL-2.0) remains strictly out-of-process over Unix sockets. |
| 9 | CI security checks pass | **PENDING CI RUN** | Hardened workflows (`security.yml`, `container.yml`, `performance.yml`, `release.yml`, `deny.toml`) created; must execute and pass on GitHub Actions while repo is still private. |
| 10 | Container security review passes | **BLOCKED (Dynamic)** | Static review passed; live Docker build, `tests/container.sh`, resource-limit check, and Trivy scan must execute on a Docker host / CI runner. |
| 11 | Public documentation is reviewed | **IN PROGRESS** | Governance & readiness docs created; `README.md` and `docs/` require final owner review and post-rename pass. |
| 12 | Security disclosure policy exists | **PASS** | `SECURITY.md` created (add dedicated security email/PGP key upon final domain registration). |
| 13 | Release limitations are documented | **PASS** | Engineering preview limitations documented in `README.md`, `docs/architecture.md`, `docs/security-audit.md`, `CHANGELOG.md`, and `SECURITY.md`. |
| 14 | Project owner explicitly approves publication | **BLOCKED** | Explicit human approval required before changing visibility, renaming remote, or publishing any release. |
