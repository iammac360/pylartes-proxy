# Build Environment Threat Model & Hardening

**Last Updated:** 2026-12-30  
**Scope:** Local developer builds, GitHub-hosted CI runners, optional self-hosted benchmark runners, container image builds, and release pipelines.

---

## 1. Threat Model

| # | Threat Vector | Attack Scenario | Implemented & Required Controls |
|---:|---|---|---|
| 1 | **Dependency substitution / typosquatting** | Attacker hijacks a crate name, points a manifest to an alternate registry/Git fork, or exploits floating semver ranges. | Committed `Cargo.lock` & `fuzz/Cargo.lock`; every CI/Docker build passes `--locked`; `deny.toml` denies `unknown-registry`, `unknown-git`, and wildcard version specs; `CODEOWNERS` protects manifests & lockfiles. |
| 2 | **Compromised package registries** | Upstream crates.io or PyPI serves a tampered archive or yanked vulnerable release. | Cargo verifies SHA-256 checksums embedded in `Cargo.lock`; Python test deps use `pip install --require-hashes -r tests/requirements.txt`; `cargo-deny` rejects yanked crates (`yanked = "deny"`); `cargo-audit` checks RustSec daily. |
| 3 | **Malicious `build.rs` / proc-macros** | A compromised dependency executes arbitrary code at compile time (`aws-lc-sys` C build, proc-macros, etc.) to exfiltrate CI secrets or backdoor binaries. | CI jobs hold **zero** long-lived secrets; top-level `permissions: {}`; `step-security/harden-runner` monitors outbound network egress; `aws-lc-sys` and `yara-x` updates require manual release-notes review before merging. |
| 4 | **Compromised CI actions** | A third-party GitHub Action tag (e.g., `@v4`) is retargeted to malicious code. | Every `uses:` reference across all workflows is pinned to a full 40-character immutable commit SHA; Dependabot monitors `github-actions` updates via PRs; recommend enabling GitHub's `sha_pinning_required` repository setting. |
| 5 | **Credential exfiltration** | Malicious PR or build step steals `GITHUB_TOKEN`, SSH keys, or cloud credentials from runner memory/environment. | `permissions: {}` default; `persist-credentials: false` on every checkout; zero long-lived cloud or signing keys (GitHub OIDC only in protected `release` environment); `harden-runner` egress telemetry. |
| 6 | **Artifact tampering** | Release tarball or container image is modified between build and user download. | Release workflow generates `SHA256SUMS`, SPDX/CycloneDX SBOMs, and Sigstore-backed SLSA provenance (`actions/attest-build-provenance`) + SBOM attestations (`actions/attest-sbom`) inside the protected `release` job before upload. |
| 7 | **Cache poisoning** | Untrusted PR poisons a shared Cargo/Docker build cache to inject backdoored objects into `main` or release builds. | **No shared build caches in `release.yml` or `security.yml`.** Release artifacts are built strictly from clean ephemeral GitHub-hosted runners with zero restored caches. |
| 8 | **Untrusted pull requests** | External fork PR exploits `pull_request_target`, workflow input injection (`${{ github.event.* }}`), or self-hosted runners. | Zero `pull_request_target` workflows; untrusted PRs run **only** on ephemeral GitHub-hosted runners with `contents: read`; all workflow inputs passed through `env:` and validated; self-hosted performance runner gated to `workflow_dispatch` on default branch + `environment: benchmark`. |
| 9 | **Compromised build containers** | Mutable Docker tags (`rust:latest`, `debian:bookworm-slim`) silently pull compromised or backdoored base layers. | Both `FROM` images in `Dockerfile` are pinned to reviewed SHA-256 digests; Dependabot proposes digest updates via PR; Trivy scans Dockerfile config and built runtime image on every container change and weekly schedule. |

---

## 2. Reproducible Toolchain & Build Controls

- **Pinned Rust Toolchain:** `rust-toolchain.toml` pins `channel = "1.100.1"` with minimal profile and explicit `rustfmt` and `clippy` components, matching `Dockerfile` (`rust:1.100.1-bookworm`) and CI workflows.
- **Locked Resolution:** All `cargo build`, `cargo test`, `cargo clippy`, and `cargo tree` invocations pass `--locked` so Cargo refuses to mutate `Cargo.lock`.
- **Feature Isolation:** Production binaries (`Dockerfile` and `release.yml`) compile explicitly with `--release --locked --no-default-features`, guaranteeing `loopback-lab` and `alloc-stats` cannot enter production builds. Smoke tests assert `lab=false` in startup output.
- **Artifact Retention:** All CI artifacts declare explicit `retention-days` (7 days for smoke benchmarks, 14 days for audit/SBOM artifacts, 30 days for release candidates and authoritative benchmark gates).

---

## 3. Self-Hosted Benchmark Runner Isolation Contract

Authoritative latency and allocation regression gates cannot rely on noisy shared CI VMs. Whenever a self-hosted runner (`[self-hosted, linux, x64, pylartes-benchmark]`) is provisioned, it MUST obey these mandatory hardening rules:

1. **No Untrusted Workloads:** Never attach the runner to `pull_request`, `pull_request_target`, or non-default branches. `performance.yml` enforces `workflow_dispatch` + `default_branch` + `environment: benchmark` approval + `vars.PYLARTES_PERF_ENABLED == '1'`.
2. **Ephemeral / Disposable Execution:** Provision runners with `--ephemeral` (single-job lifetime) inside a disposable VM or microVM (e.g., Firecracker/Kata/ephemeral KVM image) that is destroyed and re-imaged from a clean golden snapshot after every job.
3. **Minimal Credentials & Read-Only Baselines:** Runner holds zero deploy/release credentials; `/var/lib/pylartes-benchmark/*.json` baselines are mounted read-only to the runner UID.
4. **Restricted Network Egress:** Restrict egress to GitHub Actions control plane and `crates.io` (or use an offline pre-populated crate mirror). Block RFC 1918 internal networks and cloud metadata (`169.254.169.254`).

---

## 4. Container Build Hardening Summary

| Control | Current Implementation | Status |
|---|---|---|
| Multi-stage build | `build` -> `validation` (optional) -> `runtime` (`debian:bookworm-slim`) | Verified statically |
| Digest-pinned base images | Both `FROM` statements pinned to `@sha256:...` | Verified statically |
| Minimal build context | `.dockerignore` denies all (`*`) and allowlists only required source/test files | Verified statically |
| Non-root user | `USER 65532:65532` in both `validation` and `runtime` | Verified statically |
| No embedded secrets or CA keys | Verified; config/keys mounted read-only at runtime (`0400`, UID 65532) | Verified statically |
| Read-only root & dropped caps | Enforced in `tests/container.sh` and `.github/workflows/container.yml` (`--read-only --cap-drop ALL --security-opt no-new-privileges`) | Verified in CI recipe; awaiting live Docker run |
| Resource & tmpfs limits | Verified in `.github/workflows/container.yml` (`--memory 128m --memory-swap 128m --cpus 1 --pids-limit 64 --tmpfs /tmp:...,size=4m`) | Verified in CI recipe; awaiting live Docker run |
| Image CVE scan & SBOM | Trivy (`HIGH,CRITICAL` fail gate) + Syft SPDX SBOM in `container.yml` | Verified in CI recipe; awaiting live Docker run |
| Future hardening candidate | Evaluate `distroless/cc-debian12:nonroot` for runtime stage to remove `/bin/sh` and `apt` metadata entirely | Recommended for Phase 3 |
