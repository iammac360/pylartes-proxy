# Public & Versioned Release Checklist

Use this checklist before cutting any public release or release candidate. **No step may be skipped without documented maintainer approval.**

---

## 1. Pre-Release Governance & Naming Gates (First Public Release Only)

- [x] Final project name explicitly approved by project owner (**Pylartes**, [docs/rebranding-plan.md](rebranding-plan.md)).
- [x] Phase B rename completed across crates, binaries, CLI, container, metrics, workflows, docs, T3 display title (`Pylartes Proxy`), and private GitHub repository (`iammac360/pylartes-proxy`).
- [x] Explicit dual open-source `LICENSE-MIT` and `LICENSE-APACHE` files added to repository root and `license = "MIT OR Apache-2.0"` set in `Cargo.toml` and `fuzz/Cargo.toml`.
- [ ] Security contact email / GitHub Private Vulnerability Reporting verified in `SECURITY.md`.
- [ ] GitHub repository settings hardened: branch protection/ruleset on `main`, required checks, read-only default `GITHUB_TOKEN`, SHA-pinned actions enforced, Dependabot alerts & security updates enabled, `release` and `benchmark` protected environments configured.
- [ ] Project owner explicitly approves flipping repository visibility to public (only after Gates 1–14 in [docs/public-release-readiness.md](public-release-readiness.md) pass).

---

## 2. Code, Security & Dependency Gates (Every Release)

- [ ] Working tree is clean on `main`; no untracked caches, `.pem`/`.key`/`.token` files, or local configs.
- [ ] Secret scan (`gitleaks`) passes across full commit history with 0 findings.
- [ ] `cargo fmt --check` and `cargo fmt --manifest-path fuzz/Cargo.toml --check` pass.
- [ ] `cargo clippy --locked --all-targets --all-features -- -D warnings` passes.
- [ ] `cargo test --locked` passes (all unit, property, and integration tests).
- [ ] Isolated lab and security suites pass:
  - `cargo build --locked --release --features loopback-lab`
  - `python3 bench/check.py` (and `--clamd` on a Linux host with ClamAV)
  - `tests/security.py` with hash-verified `tests/requirements.txt`
  - `python3 -m unittest discover -s bench`
- [ ] Dependency audits pass with 0 unresolved advisories or license violations:
  - `cargo audit` (root `Cargo.lock` and `fuzz/Cargo.lock`)
  - `cargo deny --all-features check` (root)
  - `cargo deny --manifest-path fuzz/Cargo.toml check` (fuzz)
- [ ] `Cargo.toml` version and `CHANGELOG.md` release notes updated, including any breaking config/header/metric changes and known engineering limitations.

---

## 3. Container & Performance Verification

- [ ] `.github/workflows/container.yml` passes on a Linux Docker host:
  - `tests/container.sh` passes (`validation` + `runtime` stages, UID `65532`, `--read-only`, `--cap-drop ALL`, `no-new-privileges`, `lab=false`, clean shutdown).
  - Resource limits (`--memory 128m --cpus 1 --pids-limit 64`) verified.
  - Trivy Dockerfile config and runtime image scans pass with 0 `HIGH`/`CRITICAL` fixable CVEs.
  - Container SPDX SBOM generated and archived.
- [ ] If a dedicated benchmark runner is provisioned (`PYLARTES_PERF_ENABLED=1`), authoritative latency and allocation regression gates in `.github/workflows/performance.yml` pass against the reviewed baseline.

---

## 4. Release Candidate Build, Attestation & Publication

- [ ] Manually trigger `.github/workflows/release.yml` on `main` with the exact target semver.
- [ ] Maintainer reviews `validate` job results and approves deployment to the protected `release` GitHub Environment.
- [ ] Confirm `build-and-attest` completes cleanly:
  - Production binary built with `--release --locked --no-default-features` (`lab=false`).
  - `SHA256SUMS` generated.
  - `sbom.spdx.json` and `sbom.cdx.json` generated.
  - GitHub OIDC SLSA build provenance (`actions/attest-build-provenance`) and SBOM (`actions/attest-sbom`) attestations recorded.
- [ ] Download release candidate artifact bundle and verify locally:
  - `sha256sum -c SHA256SUMS`
  - `gh attestation verify <tarball> --owner <owner>`
- [ ] Explicit maintainer sign-off before creating the signed Git tag (`vX.Y.Z`) and publishing the GitHub Release with release notes, checksums, SBOMs, and documented limitations.
