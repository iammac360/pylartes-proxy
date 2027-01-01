# Phase 2 M0 exit assessment · updated 2027-01-01

**NO-GO.** This is an engineering preview. Neither M1 implementation nor release is approved. The register below includes the [scanner and tenant isolation follow-up](#scanner-and-tenant-isolation--2027-01-01), which changed Rust code and the configuration format. The original assessment started at clean commit `5870f8643bb67f6c7b64d98162cdd57a03b6c1d6` on `feat/pylartes-proxy-hardening`. The tracking branch and the remote branch API both reported `f7fe734`. The three remediation commits were local. That first pass changed tests and documentation only. No repository settings changed in either pass.

## Exit register

Status applies to the exact scope named. A passing fault test can demonstrate an open architectural gap.

| Gate | Status | Evidence | Remaining acceptance test and dependency |
|---|---|---|---|
| Local build and regression | Passed | Both formats, Clippy, Rust tests in default, all-feature and production builds, 18 security, 15 slot and 12 tenant tests, 15 egress checks on the production build | Maintainer must reproduce on the candidate SHA. Counts overlap between builds. |
| Protocol coverage | Partial | h11 differential, negative transitions, 200,000 framing fuzz executions | Protocol owner to review conformance of all supported transitions and unsupported grammar. No claim of full HTTP/1.1 coverage. |
| Mandatory inspection failure handling | Partial | Concurrent withheld verdicts, readiness stalls, unavailable daemon, interrupted upload, reload and recovery deny before release | Worker death, stalls, stale replies, PID and memory exhaustion now deny on the slot design. Production signatures and the deployed unit remain untested. |
| Hard scanner termination | Partial | Implemented per [ADR 013](adr/013-bounded-scanner-workers.md). A stuck child is killed and reaped at its deadline before the proxy frees the permit. 100 kill and recovery cycles per engine and a disposable cgroup test passed. Kills, crashes and overdue slots are [counted](scanner-slots.md#telemetry) | Platform owner to verify the systemd unit with the production database on the target operating system. Security owner to sign off. |
| Tenant fairness | Partial | Implemented as non-borrowing reservations per [ADR 014](adr/014-tenant-capacity.md). The other tenant kept its full reservation in every pressure test and in five 10-minute soaks, two with ClamAV | Repeat with a slow resolver on [dedicated hosts](dedicated-validation.md). Decide on [ADR 015](adr/015-pre-authentication-backpressure.md) and bound anonymous clients at ingress. Capacity owner to size reservations and sign off. |
| Resource stability | Partial | Five 10-minute asymmetric soaks with rotation, stalls and cancellation held every cap and returned to idle. Proxy memory peaked at 65 MiB with YARA and 32 MiB with ClamAV. The second halves rose by 0 to 6 MiB, so no plateau is proven | Systems team to run the [24-hour soak](dedicated-validation.md#3-workloads) on dedicated hosts with production signatures. |
| Container configuration | Partial | Pinned build/runtime bases, explicit UID/GID, script syntax and native denial probe checked | Validate deployed secret ownership, rotation, effective resource limits and redacted logs on Linux. |
| Live container, Trivy and SBOM | Blocked | No reachable Linux engine here | Platform owner to retain successful Linux suite, scan reports and image-linked SBOM. |
| Evidence integrity | Passed | 31 benchmark and fixture tests on each interpreter, two v2 smoke matrices verified with checksums | Retain failed attempts as incomplete evidence. Never promote smoke output. |
| Dedicated baseline and tail budgets | Blocked | Shared WSL2, no qualified runner or reviewed v2 baselines available. The [plan](dedicated-validation.md) is ready | Performance owner to capture matched baselines, scheduled arrivals, throughput, queue depth, confidence intervals and budgets under [the measurement contract](performance.md). |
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

## Scanner and tenant isolation · 2027-01-01

The owner approved both designs for M0 and ruled that shared clamd sockets stay available under `isolation = "preview"` only. Required isolation, the default, rejects them. Each part has its own local commit: `f96a548` for scanner slots and `3823168` for tenant reservations. Nothing was pushed. Hosted checks have not seen either.

| Finding | State | Basis |
|---|---|---|
| No independent termination boundary | Closed in code, open for release | Slots enforce the deadline by kill and reap. The live unit, its restart path and its resource limits are unverified |
| One tenant can exhaust shared capacity | Closed in code after authentication, open for release | Reservations cover every admission resource. New connections share a small pre-authentication budget. CPU and bandwidth remain shared. No dedicated-host evidence |

Reproduce after `cargo build --locked --release --features loopback-lab`, with clamd on PATH.

```sh
python3 tests/workers.py --clamd --stress
python3 tests/tenants.py --clamd
python3 tests/tenants.py --soak 600
python3 tests/tenants.py --soak 600 --clamd
python3 benches/slots.py
cargo build --locked --release --no-default-features --target-dir target/production
python3 tests/slot_cgroup.py --disposable target/production/release/pylartes
python3 tests/egress.py local target/production/release/pylartes
```

Two simultaneous 10-minute soaks of the committed code ran twelve abusive clients of tenant A beside one steady client of tenant B, with a supervised YARA slot each. They injected 697 stalled children and 144 reload signals.

| | Soak 1 | Soak 2 |
|---|---|---|
| Steady requests, refused | 51,213, none | 51,220, none |
| Steady p50 / p95 / p99 / max, ms | 1.46 / 2.11 / 2.86 / 20.0 | 1.46 / 2.11 / 2.83 / 37.1 |
| Noisy tenant 503 / 504 | 24,220 / 195 | 24,096 / 192 |
| Proxy RSS peak, change between halves | 59.9 MiB, +4.3 MiB | 60.2 MiB, none |

No tenant exceeded a limit and every gauge returned to idle. Ten minutes cannot rule out slow memory growth.

An earlier soak failed. The steady client lost one connection while builds loaded the host. That test gave 13 constantly reconnecting clients a pre-authentication budget of 8. The run did not record the cause. Later runs with a budget of 3 reproduced the same reset for the steady tenant together with counted refusals. The soak now uses a budget of 16 and fails on any such refusal. The effect itself remains: a busy tenant can briefly crowd out new connections of others if `unauthenticated` is [too small](tenant-capacity.md#limits-of-the-guarantee).

Negative controls: without reservations, tenant B is denied by tenant A's load in all three pressure tests. Closing the connection before reaping fails the slot test. Releasing the tenant permit before the global one produced 21,790 false refusals in the re-entry test.

Both changes were reviewed read-only by fresh agents that had not written the code, with no Critical or High finding left open. A second reviewer re-checked the fixes to the tenant change and raised four Low findings. Three are fixed: scanner ceiling refusals were never counted, the descriptor check ignored lookups, and the shared-mode drop order could cause a spurious 503. The fourth, that hosted CI did not run the slot or tenant suites, is addressed [below](#telemetry-ci-and-overhead--2027-01-01). The edits made after that re-check, including the new counter for sockets refused before authentication, were tested but not reviewed again. The reviewers belong to the same model family as the author of the final version, because other providers were unavailable. This is no substitute for human sign-off.

### Diagnostic cost

Shared WSL2 host, closed loop, one client in nearly every case, loopback, synthetic content. These numbers show direction only and cannot qualify a budget.

Six alternating pairs of the full matrix compared `837683c` with the reservation build before its last accounting fixes, both scanning in-process or with a shared daemon. All 34,320 paired attempts completed. No case moved consistently: the new build was slower in at most four of six pairs. Median added p50 for 1 KiB HTTP was 84 µs before and 89 µs after, inside the 81 to 106 µs run-to-run spread. Peak memory rose by 0.1 to 0.5 MiB.

Supervised slots do add cost. Three repeats per cell, same binary, median of p50s:

| Case | Added p50, in-process or shared → slot | Requests/s |
|---|---|---|
| YARA, 1 KiB | 202 → 367 µs | 2,175 → 1,616 |
| YARA, 1 MiB | 479 → 1,105 µs | 1,044 → 638 |
| ClamAV, 1 KiB | 694 → 856 µs | 1,025 → 910 |
| ClamAV, 1 MiB | 6,041 → 6,109 µs | 158 → 149 |

Each slot also needs its own supervisor, child and, for ClamAV, a full copy of the signature database.

## Telemetry, CI and overhead · 2027-01-01

This pass added counters, moved the slot and tenant suites into hosted CI and measured the cost of isolation. It changed no verdict, authentication, TLS or admission rule.

| Area | Result | Details |
|---|---|---|
| Scanner and tenant telemetry | Added and tested. No measurable cost on a shared host | [Slots](scanner-slots.md#telemetry), [tenants](tenant-capacity.md#observability) |
| Slot overhead | Wake-ups dominate small objects, copies large ones. The tested optimizations showed no reliable gain and none was adopted | [Investigation](performance-analysis.md#scanner-slot-overhead--2027-01-01) |
| Before authentication | Once silent sockets fill the `unauthenticated` budget, nearly every new client is shut out. Established sessions are unaffected | [ADR 015](adr/015-pre-authentication-backpressure.md), needs a decision |
| Dedicated hardware | Plan only | [Validation plan](dedicated-validation.md) |

Three 10-minute soaks ran twelve abusive clients of tenant A beside one steady client of tenant B. Each stalled a child about 350 times and sent 72 reload signals. The first two ran at the same time, before the review fixes. The last ran on the corrected build.

| | YARA | ClamAV 1.5.5, synthetic database | ClamAV, corrected build |
|---|---|---|---|
| Steady requests, refused | 50,315, none | 46,279, none | 46,626, none |
| Steady p50 / p95 / p99 / max, ms | 1.68 / 2.45 / 3.41 / 18.5 | 2.74 / 3.72 / 4.60 / 22.8 | 2.60 / 3.50 / 4.32 / 52.9 |
| Children killed, permits still held at the end | 289, none | 299, none | 298, none |
| Proxy memory peak, change between halves | 64.8 MiB, +2.6 MiB | 26.1 MiB, +1.9 MiB | 32.1 MiB, +5.6 MiB |
| Quiet worker memory peak, change between halves | 16.8 MiB, none | 21.8 MiB, none | 21.6 MiB, none |

Proxy memory was still rising slowly when these runs ended. Allocator arenas may explain that, but ten minutes cannot rule out a slow leak. The 24-hour soak must settle it.

### Review

Two fresh agents reviewed this pass read-only. Both are Claude models, like the author, because reviewers from other providers could not start or had no quota left. The first covered the code of both earlier commits and this pass. It found no Critical or High defect, one Medium and several Low ones:

* Denials inside inspected TLS were missing from the rejection counter. Fixed, with a test that fails on the old build.
* A report read just before the deadline could be lost. Fixed, with a test that fails on the old build.
* CI limits could not stop suites that run as root, and interrupted container scripts left resources behind. Fixed.
* A reload resets the recovery timer, and the service template needs a memory limit suited to the real database. [Documented](scanner-slots.md).

The second agent checked those fixes, the performance conclusions and the documents. It also found no Critical or High defect. Its Medium finding, that several published figures were missing from the linked data, and its Low findings on wording were corrected. The final wording was not reviewed again. This is no substitute for a human or for a reviewer from another model family.

### What hosted CI enforces

The main ruleset requires four checks by name. Workflows run for pull requests, for pushes to main and by hand. A push to a feature branch alone runs none of them.

| Check | Required by the ruleset | Covers |
|---|---|---|
| Format, Lint, Unit & Integration Tests | Yes | Rust tests, functional and security suites, scanner slot and tenant suites with ClamAV |
| Feature & Production Build Compatibility | Yes | Production and optional feature builds |
| Cargo Audit, Deny & SBOM | Yes | Advisories, licenses, sources |
| Secret Scanning (Gitleaks) | Yes | Full history |
| Scanner Service, Cgroup & Soak Validation | No | Kill and recovery cycles, resource ceilings, the systemd unit, 60-second soaks |
| Container validation, CodeQL, dependency review, Scorecard | No | Image build, runtime probes, scans |

A maintainer should consider requiring the scanner service and container checks. The container workflow uses path filters, so it cannot be required as it stands: a skipped workflow would block unrelated pull requests. Repository settings were not changed.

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

Benchmark artifact uploads normally skip a failed preceding step. A separate local patch requires the full default branch ref and retains failed benchmark output while preserving job failure. It is pending CI-owner review. It changes no active workflow or permission.
