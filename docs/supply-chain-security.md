# Software Supply Chain Security

**Last Updated:** 2026-12-30  
**Scope:** Rust binary, fuzz workspace, Python test harness, container image, GitHub Actions CI/CD, and release artifacts.

---

## 1. Supply Chain Architecture

Pylartes is a security boundary inspecting untrusted HTTP/TLS traffic and binary payloads. Compromise of its build, dependency graph, or release artifacts directly undermines every downstream deployment. Supply chain controls are enforced across five layers:

```mermaid
flowchart LR
  S[Source & Pinned Toolchain] --> D[Locked Dependencies & Policy]
  D --> C[Isolated Ephemeral CI]
  C --> A[Release Candidate & SBOM]
  A --> P[OIDC Provenance Attestation & Human Gate]
```

1. **Source Integrity:** Protected `main` branch, `CODEOWNERS` on security-critical paths, secret scanning (Gitleaks + GitHub Push Protection), no committed binaries or unreviewed caches.
2. **Dependency Integrity:** Committed `Cargo.lock` and `fuzz/Cargo.lock` with `--locked` builds, hash-pinned Python test requirements (`pip install --require-hashes`), digest-pinned container base images (`@sha256:...`), and full 40-char SHA-pinned GitHub Actions.
3. **Policy Enforcement:** `cargo-audit` (RustSec advisories), `cargo-deny` (advisories, permissive license allowlist, banned crates, crates.io-only sources), GitHub Dependency Review on PRs, and Trivy container/IaC scanning.
4. **Transparency (SBOM):** Automated SPDX and CycloneDX SBOM generation for both source/Rust dependencies and container images via `anchore/sbom-action`.
5. **Verifiable Provenance:** Keyless GitHub OIDC SLSA build provenance (`actions/attest-build-provenance`) and SBOM attestations (`actions/attest-sbom`) backed by Sigstore Fulcio/Rekor transparency infrastructure, gated behind a protected `release` environment requiring explicit maintainer approval.

---

## 2. Supply Chain Tool Evaluation & Selection Rationale

Per Phase H, tools are chosen for concrete, non-redundant value:

| Tool / Standard | Decision | Rationale |
|---|---|---|
| **`cargo-audit`** | **Adopted** | Direct, fast RustSec advisory verification (`Cargo.lock` + `fuzz/Cargo.lock`). Works both locally and in CI. |
| **`cargo-deny`** | **Adopted** | Enforces license allowlisting, banned crates (e.g., `openssl-sys`), wildcard prevention, multiple-version visibility, and registry/git source restrictions (`deny.toml`). Complements `cargo-audit` with policy controls beyond CVEs. |
| **GitHub Dependency Review** | **Adopted (PRs)** | Diff-based PR gate preventing introduction of vulnerable or copyleft dependencies before merge, covering Cargo, Python, and GitHub Actions. |
| **Trivy (`aquasecurity/trivy-action`)** | **Adopted (Containers & Config)** | Single tool covering both Dockerfile misconfiguration scanning (`scan-type: config`) and runtime Debian image OS/binary CVE scanning. Avoids adding redundant Grype/Hadolint scanners for the same scope. |
| **Syft (`anchore/sbom-action`)** | **Adopted (SBOM)** | Produces standards-compliant SPDX and CycloneDX SBOMs for both Cargo lockfiles and Docker images; integrates directly with `actions/attest-sbom`. |
| **SLSA Build Provenance + Sigstore (via GitHub Artifact Attestations)** | **Adopted (Release)** | `actions/attest-build-provenance` and `actions/attest-sbom` provide SLSA Build Level 2/3 provenance and Sigstore-signed transparency log entries using ephemeral GitHub OIDC tokens—eliminating long-lived GPG/Cosign private keys. Downstream users verify artifacts with `gh attestation verify`. |
| **CodeQL** | **Adopted (Rust + Python)** | Deep semantic SAST on Rust proxy code and Python security/benchmark harnesses. Note: SARIF upload requires GitHub Advanced Security while private, and becomes free once public. |
| **Gitleaks** | **Adopted (CI Secret Scanning)** | Fast commit-history and diff secret scanner that works identically on private and public repos, bridging the gap until GitHub Secret Scanning & Push Protection are enabled on public release. |
| **OpenSSF Scorecard** | **Adopted (Main / Weekly)** | Continuously audits repository hygiene (branch protection, pinned actions, token permissions, Dependabot, security policy) and produces auditable SARIF reports. |
| **`cargo-vet`** | **Deferred to Phase 3 / Post-0.1.0** | High value for auditing unsafe/crypto crates (`aws-lc-sys`, `wasmtime`, `tokio`), but maintaining `supply-chain/audits.toml` across 243 crates adds significant solo-maintainer friction pre-launch. Re-evaluate once `0.1.0` ships and external contributors join, importing trusted audit sets (Mozilla, Bytecode Alliance, Google). |

---

## 3. Third-Party License Compliance & Distribution Boundaries

All 243 Rust packages in `Cargo.lock` and 16 packages in `fuzz/Cargo.lock` were inventoried via `cargo metadata --locked` on 2026-12-30.

### Verified Linked Rust Dependencies (100% Permissive)

Every crate compiled into the binary uses an OSI-approved permissive license:

- `MIT` / `Apache-2.0` (dual or single) — majority of workspace
- `Apache-2.0 WITH LLVM-exception` — `wasmtime` / `cranelift` crates (via `yara-x`)
- `BSD-3-Clause` / `BSD-2-Clause` — `yara-x`, `subtle`, and supporting crates
- `ISC` / `MIT-0` / `BSD-3-Clause` / `Apache-2.0` / `MIT` — `aws-lc-rs` / `aws-lc-sys`
- `CDLA-Permissive-2.0` — `webpki-roots` (root CA data)
- `Unlicense` / `CC0-1.0` / `Zlib` / `Unicode-3.0` — utility crates
- `NCSA` (combined with `MIT OR Apache-2.0`) — `libfuzzer-sys` (fuzz workspace only, never linked into production binary)

**Compatibility Conclusion:** The dependency graph is fully compatible with publishing the project under **Apache-2.0**, **MIT**, or **dual `MIT OR Apache-2.0`** (recommended for the Rust ecosystem).

### External / Non-Linked Component License Boundaries

| Component | License | Linkage / Distribution Boundary | Compliance Requirement |
|---|---|---|---|
| **ClamAV (`clamd`)** | **GPL-2.0-only** | Communicates strictly over a Unix domain socket (`INSTREAM`) as an independent external daemon. **Not** linked into the Rust binary and **not** included in the runtime Docker image. | **Do not** publish or distribute the optional `validation` Docker stage (which installs `clamav-daemon`) as a release image without full GPL-2.0 source compliance. Keep runtime distribution strictly separate. |
| **Debian `bookworm-slim` base image** | Mixed (GPL, LGPL, MIT, BSD, Apache) | Runtime container base OS layer only; redistributed whenever publishing OCI images. | Publish container SBOM (`sbom-container.spdx.json`) alongside any published OCI image and document upstream Debian source correspondence, or adopt a minimal distroless base. |
| **`h11` (`tests/requirements.txt`)** | MIT | Test-only Python dependency; not shipped in runtime binary or runtime container. | None for runtime binary. |
| **Blood toolchain (`experiments/blood/`)** | Upstream Blood license | Strictly isolated experimental directory; never linked into the proxy binary or container (ADR 001). | Keep excluded from release artifacts. |

---

## 4. Verifying Published Artifacts (Consumer Contract)

Once releases are published, consumers should verify both checksums and cryptographic provenance before deployment:

```sh
sha256sum -c SHA256SUMS
gh attestation verify <release-tarball>.tar.gz --owner <owner-or-org>
```
