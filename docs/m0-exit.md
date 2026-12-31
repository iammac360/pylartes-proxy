# Phase 2 M0 exit assessment · 2026-12-31

**NO-GO.** This is an engineering preview. Neither M1 implementation nor release is approved. This assessment starts at clean commit `5870f8643bb67f6c7b64d98162cdd57a03b6c1d6` on `feat/pylartes-proxy-hardening`. The tracking branch and the remote branch API both reported `f7fe734`. The three remediation commits were local. Tests described below include the validation edits made since that baseline. No production configuration, Rust code or repository settings changed.

## Exit register

Status applies to the exact scope named. A passing fault test can demonstrate an open architectural gap.

| Gate | Status | Evidence | Remaining acceptance test and dependency |
|---|---|---|---|
| Local build and regression | Passed | Both formats, Clippy, 19 default and 18 all-feature Rust test executions, 18 security tests, isolated production-mode test | Maintainer must reproduce on the candidate SHA. Counts overlap between builds. |
| Protocol coverage | Partial | h11 differential, negative transitions, 200,000 framing fuzz executions | Protocol owner to review conformance of all supported transitions and unsupported grammar. No claim of full HTTP/1.1 coverage. |
| Mandatory inspection failure handling | Partial | Concurrent withheld verdicts, readiness stalls, unavailable daemon, interrupted upload, reload and recovery deny before release | Test post-submission daemon death, worker faults and resource ceilings on the isolated design. |
| Hard scanner termination | Not Implemented | Blocking YARA and independently running daemon work can survive a caller timeout | Security and platform owners to approve [ADR 013](adr/013-bounded-scanner-workers.md), then prove deadline enforcement and reaping. |
| Tenant fairness | Not Implemented | Ten cross-tenant queue denials and a cross-tenant byte denial in controlled tests | Approve [ADR 014](adr/014-tenant-capacity.md) and pass its bounded service and saturation criteria. |
| Resource stability | Partial | Short pressure tests release bytes and both 64-attempt trials recover | Systems team to measure RSS, worker resources and queue depth through sustained saturation, rotation and cancellation. |
| Container configuration | Partial | Pinned build/runtime bases, explicit UID/GID, script syntax and native denial probe checked | Validate deployed secret ownership, rotation, effective resource limits and redacted logs on Linux. |
| Live container, Trivy and SBOM | Blocked | No reachable Linux engine here | Platform owner to retain successful Linux suite, scan reports and image-linked SBOM. |
| Evidence integrity | Passed | 31 benchmark and fixture tests on each interpreter, two v2 smoke matrices verified with checksums | Retain failed attempts as incomplete evidence. Never promote smoke output. |
| Dedicated baseline and tail budgets | Blocked | Shared WSL2, no qualified runner or reviewed v2 baselines available | Performance owner to capture matched baselines, scheduled arrivals, throughput, queue depth, confidence intervals and budgets under [the measurement contract](performance.md). |
| Equivalent competitors | Blocked | Blood has isolated kernels only. [Peer templates](../bench/peers/README.md) remain unqualified. | Require equivalent independently verified deployments before any proxy ranking. |
| Local supply chain | Passed | Both locked graphs audited and checked, local Gitleaks and workflow reference checks | Repeat against current advisories and exact candidate tree before handoff. |
| Hosted protections | Partial | Active main rules, environment reviewers and token policy inspected read-only | Maintainer to decide on independent review requirements and require green container evidence before sign-off. |
| Hosted checks on candidate | Blocked | No push or PR runs for the starting SHA. Changes remain local. | Authorized hosted execution on the exact SHA with required checks and container job green. |
| Candidate integrity and provenance | Not Assessed | Release workflow inspected. No candidate built or signed by GitHub. | Release owner to verify subject digest, source ref, workflow identity, SBOM contents and attestation against the downloaded artifact. |
| Exit sign-off | Blocked | Mandatory controls and runtime evidence missing | Security and engineering owners must sign off the [audit](security-audit.md) and [results](phase2-results.md) after [M0 criteria](roadmap.md#m0--phase-2-completion-validated-security--performance-baseline) pass. |

## Local evidence and reproduction

Run from the repository root on Linux. The isolated lab uses ephemeral loopback listeners, synthetic files, generated test CAs and a disposable signature database. Tests require OpenSSL, clamd on PATH, Python 3.11+ and the hash-pinned h11 0.16.0 environment. Build the production profile last because the release profiles share a binary path.

```sh
cargo fmt --check
cargo fmt --manifest-path fuzz/Cargo.toml --check
cargo clippy --locked --all-targets --all-features -- -D warnings
cargo test --locked -q
cargo test --locked --all-features -q
cargo build --locked --release --target-dir target --features loopback-lab
python3 bench/check.py
for i in 1 2 3; do python3 bench/check.py --clamd || exit 1; done
.venv-test/bin/python tests/security.py
python3 -m unittest discover -s bench
.venv-test/bin/python -m unittest discover -s bench
uvx ruff check tests/security.py bench/check.py
uvx ruff format --check tests/security.py bench/check.py
cargo audit
cargo audit --no-fetch --file fuzz/Cargo.lock
cargo deny --all-features check
cargo deny --manifest-path fuzz/Cargo.toml check
gitleaks git --redact --no-banner --log-opts=HEAD .
corpus=$(mktemp -d)
cargo +nightly fuzz run framing "$corpus" fuzz/seeds -- -runs=200000 -max_len=17000
mkdir -p bench/runs
sh bench/capture.sh smoke bench/runs/exit-smoke
cargo build --locked --release --target-dir target --no-default-features
cargo test --locked --release --target-dir target --no-default-features --test default
```

Create `bench/runs` first and use a fresh child directory for every capture. The two Python interpreters were 3.15.2 and 3.11.18. The default Rust suite includes three HTTP checks in two targets. The fresh fuzz corpus finished with 910 coverage edges and 2,413 features under cargo-fuzz 0.13.2. No crash was observed. The advisory snapshot contained 1,712 entries for checks of 243 root and 16 fuzz dependencies. Duplicate versions and unused license allowances remain cargo-deny warnings.

Three consecutive real-scanner runs used ClamAV 1.5.5. Each paused only its own daemon twice, required empty 504 responses for both tenants per pause, resumed it and verified clean and blocked requests. Each then killed and reaped that daemon before the INSTREAM terminator, required an empty 503 with no upload reaching the origin and verified a replacement. This tests stalled readiness and transport loss. The proxy did not kill the daemon. The fake scanner tests separately hold two complete submissions past their deadlines and verify recovery twice. See [security findings](security-audit.md#m0-exit-findings).

## Container runbook

Linux Docker was unavailable. `sh tests/container.sh` stopped at `docker version` with `docker: not found`. The WSL CLI symlink pointed to a missing Desktop integration binary, `/var/run/docker.sock` was absent and the Windows Docker client could not open `//./pipe/dockerDesktopLinuxEngine`. No image was built or started here.

On a disposable **local Linux cgroup v2** engine with memory, swap, PID and CPU controllers, verify the selected Docker context and run:

```sh
docker context show
docker version
docker info --format '{{.CgroupVersion}}'
sh tests/container.sh
```

The script builds both stages. The validation image runs lab forwarding, TLS, scanner, reload and negative tests as UID 65532 without external networking. The separate runtime uses a read-only root, bounded tmpfs, 128 MiB memory with no swap, one CPU and 64 PIDs. Check PID 1 identity, effective/permitted/bounding capabilities, no-new-privileges, mount flags and cgroup files. The probe shares only the disposable loopback network, expects denial before DNS, rotates a private temporary digest by rename and HUP, checks old/new credentials, screens logs and requires SIGTERM exit zero and final counters. A native run of those probe and rotation fragments against the production-mode binary returned 403, 407 and 403 and passed the log and exit checks. That run used an ephemeral port and the host UID. It provides no Docker evidence.

Still required on the **runtime** image: a read-only directory mount with owner-only UID 65532 files rotated by the fixture owner, mount failure and recovery, trusted and invalid TLS chains, clamd socket ownership and outage, and controlled egress/DNS checks. Use a private test resolver with no forwarding and an isolated network with no default external route. Route only an explicitly approved test origin address accepted by production policy within that network. Require denial for mixed or private answers. Never weaken address validation for the fixture. Capture memory and PID enforcement under load and termination, prohibit token, URL and payload disclosure, and run the existing container workflow scans and SBOM job. The image defines no HEALTHCHECK. A ready log indicates binding, not continuing scanner health. Exercise a known-denied probe and a mandatory inspection canary separately.

## Performance and parity

Local host exposed an AMD Ryzen 7 5700X, 16 logical CPUs, affinity 0–15, 16,335,056 KiB RAM and Linux 6.6.87.1-microsoft-standard-WSL2. Rust 1.100.1. CPU frequency controls and exclusive CPU/memory allocation were unverified. The repository runners API returned zero runners. The performance-enable variable lookup returned HTTP 404. No dedicated run was attempted.

Each diagnostic matrix used 20 small pairs, three large pairs, one repetition, four clients for the extra HTTP load cell and one elsewhere. Each completed 330/330 timed attempts across 24 cases with zero recorded failures, cancellations or timeouts. The initial saturation checks reconciled 9 allowed and 55 rejected for latency and 8 allowed and 56 rejected with allocations. After checking the executable path with an alternate Cargo target directory configured, the final smoke captures again completed 330/330 each and recovered after saturation with 10/54 and 9/55 allowed/rejected respectively. These totals validate reporting only. [Capture instructions](../bench/README.md#capture-package) explain the additional evidence needed.

The Blood test driver compares five single-threaded native kernels against Rust with synthetic inputs. It supplies no equivalent proxy, TLS, scanner, persistent connection, deadline, resource or tenant-scheduling implementation. No Blood compiler, Squid, Envoy or mitmproxy executable was on PATH. Only comparable deployments on identical hardware with matched credentials, trust roots, scanner versions, connection reuse, workload, concurrency, limits and failure accounting may enter a comparison. Earlier kernel timings cannot establish proxy superiority.

## Hosted evidence

Read-only GitHub checks found a main PR rule with zero required approvals, deletion and force-update restrictions, and four required checks covering Rust correctness, feature/build compatibility, dependency audit and Gitleaks. Container validation, CodeQL and Scorecard are outside that required set. Default workflow permissions are read-only and SHA pinning is required. All 55 action references in five local workflows use full commit IDs. Both release and benchmark environments restrict deployment to main and require reviewers but allow self-review. These settings do not demonstrate independent approval.

The release workflow checks the ref, manifest version, licenses, Rust tests and root dependency policy. It builds a production tarball, computes SHA-256, generates two SBOM formats from the workspace, requests OIDC build and SPDX attestations for the tarball and uploads a candidate bundle. Verify the SBOM describes shipped contents and independently check the tarball and attestations. A checksum beside its own archive cannot authenticate the source. No workflow was dispatched. No remote settings or published artifacts were changed.

Container path filters omit several validation inputs. Benchmark artifact uploads normally skip a failed preceding step. A separate local patch requires the full default branch ref, broadens validation triggers and retains failed benchmark output while preserving job failure. It is pending CI-owner review. It changes no active workflow or permission.
