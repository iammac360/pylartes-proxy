# Phase 2 M0 exit assessment · updated 2027-01-01

**NO-GO.** This is an engineering preview. Neither M1 implementation nor release is approved. The register below includes the [scanner and tenant isolation follow-up](#scanner-and-tenant-isolation--2027-01-01), which changed Rust code and the configuration format. The original assessment started at clean commit `5870f8643bb67f6c7b64d98162cdd57a03b6c1d6` on `feat/pylartes-proxy-hardening`. The tracking branch and the remote branch API both reported `f7fe734`. The three remediation commits were local. That first pass changed tests and documentation only. No repository settings changed in either pass.

## Exit register

Status applies to the exact scope named. A passing fault test can demonstrate an open architectural gap.

| Gate | Status | Evidence | Remaining acceptance test and dependency |
|---|---|---|---|
| Local build and regression | Passed | Both formats, Clippy, Rust tests in default, all-feature and production builds, 18 security, 16 slot and 20 tenant tests, 15 egress checks on the production build | Maintainer must reproduce on the candidate SHA. Counts overlap between builds. |
| Protocol coverage | Partial | h11 differential, negative transitions, 200,000 framing fuzz executions | Protocol owner to review conformance of all supported transitions and unsupported grammar. No claim of full HTTP/1.1 coverage. |
| Mandatory inspection failure handling | Partial | Concurrent withheld verdicts, readiness stalls, unavailable daemon, interrupted upload, reload and recovery deny before release | Worker death, stalls, stale replies, PID and memory exhaustion now deny on the slot design. Production signatures and the deployed unit remain untested. |
| Hard scanner termination | Partial | Implemented per [ADR 013](adr/013-bounded-scanner-workers.md). A stuck child is killed and reaped at its deadline before the proxy frees the permit. 100 kill and recovery cycles per engine, cgroup ceilings and the live systemd unit passed in [hosted runs](#hosted-run-on-cf131fa). Kills, crashes and overdue slots are [counted](scanner-slots.md#telemetry). An [external review](#pre-authentication-queue-and-external-review--2027-01-01) found and closed a gap when a supervisor is stopped during a scan. After an outright kill of the supervisor the end of its child stays unconfirmed | Security owner to accept or close that residual. Platform owner to repeat `tests/slot_unit.py` on the target operating system with the production database and final limits. Security owner to sign off. |
| Tenant fairness | Partial | Implemented as non-borrowing reservations per [ADR 014](adr/014-tenant-capacity.md). The other tenant kept its full reservation in every pressure test and in six soaks of 10 to 30 minutes, three with ClamAV | Repeat with a slow resolver on [dedicated hosts](dedicated-validation.md). Choose production values for the [queue before authentication](adr/015-pre-authentication-backpressure.md) and bound anonymous clients at ingress. Capacity owner to size reservations and sign off. |
| Resource stability | Partial | Six asymmetric soaks with rotation, stalls and cancellation held every cap and returned to idle. The longest ran 30 minutes with ClamAV. Its proxy memory levelled off at 34 MiB for the last ten minutes | Systems team to run the [24-hour soak](dedicated-validation.md#3-workloads) on dedicated hosts with production signatures. |
| Container configuration | Partial | Pinned bases, UID and GID, dropped capabilities, read-only root, memory, swap, PID and CPU limits, credential rotation and redacted logs checked at run time in [hosted runs](#hosted-run-on-cf131fa) | Repeat with the deployed secret mounts, rotation procedure, AV slot and network policy. |
| Live container, Trivy and SBOM | Passed | Build, runtime suite, controlled DNS and TLS, slot recovery, Trivy for high and critical findings and an SBOM artifact on `cf131fa` in [hosted runs](#hosted-run-on-cf131fa) | Repeat on the release candidate and link the SBOM to its image digest. |
| Evidence integrity | Passed | 31 benchmark and fixture tests on each interpreter, two v2 smoke matrices verified with checksums | Retain failed attempts as incomplete evidence. Never promote smoke output. |
| Dedicated baseline and tail budgets | Blocked | Shared WSL2, no qualified runner or reviewed v2 baselines available. The [plan](dedicated-validation.md) is ready | Performance owner to capture matched baselines, scheduled arrivals, throughput, queue depth, confidence intervals and budgets under [the measurement contract](performance.md). |
| Equivalent competitors | Blocked | Blood has isolated kernels only. [Peer templates](../bench/peers/README.md) remain unqualified. | Require equivalent independently verified deployments before any proxy ranking. |
| Local supply chain | Passed | Both locked graphs audited and checked, local Gitleaks and workflow reference checks | Repeat against current advisories and exact candidate tree before handoff. |
| Hosted protections | Partial | Active main rules, environment reviewers and token policy inspected read-only | Maintainer to decide on independent review requirements and require green container evidence before sign-off. |
| Hosted checks on candidate | Partial | All required checks, container validation, CodeQL and the scanner service job passed on `cf131fa` and `a150491`, started by hand. See [hosted runs](#hosted-run-on-cf131fa). The commits after `a150491` ran only locally | Push and repeat on the final candidate. Dependency review only runs for pull requests. |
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

The owner approved both designs for M0 and ruled that shared clamd sockets stay available under `isolation = "preview"` only. Required isolation, the default, rejects them. Each part has its own local commit: `f96a548` for scanner slots and `3823168` for tenant reservations. Both were pushed later and passed the [hosted run](#hosted-run-on-cf131fa).

| Finding | State | Basis |
|---|---|---|
| No independent termination boundary | Closed in code, open for release | Slots enforce the deadline by kill and reap. The live unit passed on a disposable hosted runner with synthetic signatures, not on the target system |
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
| Before authentication | Once silent sockets fill the `unauthenticated` budget, nearly every new client is shut out. Established sessions are unaffected | Later addressed by [ADR 015](adr/015-pre-authentication-backpressure.md), see [below](#pre-authentication-queue-and-external-review--2027-01-01) |
| Dedicated hardware | Plan only | [Validation plan](dedicated-validation.md) |

Three 10-minute soaks ran twelve abusive clients of tenant A beside one steady client of tenant B. Each stalled a child about 350 times and sent 72 reload signals. The first two ran at the same time, before the review fixes. The last ran on the corrected build.

| | YARA | ClamAV 1.5.5, synthetic database | ClamAV, corrected build |
|---|---|---|---|
| Steady requests, refused | 50,315, none | 46,279, none | 46,626, none |
| Steady p50 / p95 / p99 / max, ms | 1.68 / 2.45 / 3.41 / 18.5 | 2.74 / 3.72 / 4.60 / 22.8 | 2.60 / 3.50 / 4.32 / 52.9 |
| Children killed, permits still held at the end | 289, none | 299, none | 298, none |
| Proxy memory peak, change between halves | 64.8 MiB, +2.6 MiB | 26.1 MiB, +1.9 MiB | 32.1 MiB, +5.6 MiB |
| Quiet worker memory peak, change between halves | 16.8 MiB, none | 21.8 MiB, none | 21.6 MiB, none |

Proxy memory was still rising slowly when these runs ended, so the corrected build ran again with ClamAV for 30 minutes. It served 143,682 steady requests without a refusal, killed 830 children and held nothing at the end. Mean memory over each five minutes was 20, 25, 29, 29, 34 and 34 MiB. That speaks against a steady leak but cannot exclude a slow one. The 24-hour soak must settle it.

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

### Hosted run on `cf131fa`

Started by hand on 2027-01-01 for commit `cf131fae1d194a7d8b8b9a47b9256d89dfb558a0`. The CI and container jobs confirmed that commit before testing.

| Workflow | Result |
|---|---|
| [Rust CI](https://github.com/iammac360/pylartes-proxy/actions/runs/53069201096) | Passed: 18 security, 15 slot and 12 tenant tests with ClamAV 1.5.5, both builds, 100 kill cycles per engine, cgroup ceilings, two 60-second soaks |
| Same run, live systemd unit | Passed for YARA and ClamAV slots: account, capabilities, ceilings, file and network isolation, verdicts, peer checks, graceful stop. After a stall, crash or killed supervisor the slot served again within 3.6 s. An out-of-memory slot was denied, emptied and restarted |
| [Security Checks](https://github.com/iammac360/pylartes-proxy/actions/runs/53069204832) | Passed: advisories, licenses, Gitleaks, CodeQL jobs. Dependency review and Scorecard do not run on a feature branch |
| [Container Validation](https://github.com/iammac360/pylartes-proxy/actions/runs/53069208187) | Passed: 15 egress checks on the production image, clean and infected transfers through a slot container, recovery after a stopped and a killed worker, redacted logs, Trivy, SBOM |

CodeQL raised one new alert, for a test client without an explicit minimum TLS version. The same alert already existed in another test. Both clients now set TLS 1.2. Product code had no alert.

The tests used synthetic signatures on a shared GitHub runner with Ubuntu 24.04. They qualify neither the target operating system, nor production limits, nor performance. Logs expire, so the release owner must archive those of the final candidate.

## Pre-authentication queue and external review · 2027-01-01

The owner approved [ADR 015](adr/015-pre-authentication-backpressure.md) conditionally for controlled M0 development. The optional queue is implemented and off by default. This section covers the commits after `a150491`. They ran locally only, not in hosted CI.

### Reviews by another model family

OpenAI GPT-6.3-Astra, a new agent each time, reviewed read-only, in separate checkouts, and ran its own tests. No person has reviewed the code. The [review request](m0-review-request.md) is ready for one.

| Range | Result | Findings |
|---|---|---|
| `f7fe734..a150491` | **Fail** | One High, three Medium, three Low |
| `a150491..e6a8368` | Pass | No Critical or High, four Medium, four Low |
| `a150491..d41013c`, after the fixes | Pass | No Critical or High, two Medium (both marked open below), two Low |

| Finding | State |
|---|---|
| High: a supervisor stopped during a scan closed its connection before reaping the child, so the proxy could free the slot early | Fixed. The new test fails on the old build |
| Medium: the same can happen when the supervisor is killed outright. In 40 trials the child outlived the connection by up to 1.1 ms, which is no bound | **Open.** Needs confirmation independent of the supervisor. The affected scan is still denied and the child keeps its cgroup limits. [Details](scanner-slots.md#protocol-and-failures) |
| Medium: a scanner queue wait that woke late could start after its deadline | Fixed, with a test |
| Medium: an oversized reply from the YARA child was read up to its valid prefix | Fixed for bytes that arrive together. A later extra byte spoils the next reply, which fails closed |
| Medium: a scan dropped by a reload was logged as an engine block | Fixed, with a test |
| Medium: a queued socket could be admitted after `session_secs` | Fixed, with a test |
| Medium: if the whole process stalls, a socket admitted without waiting can authenticate after `auth_ms` or `session_secs`. Found in 5 and 3 of 48 forced trials, the same order as on `a150491`. Credentials were valid and inspection still applied | **Open.** Older than this change. Needs absolute deadlines from acceptance through authentication |
| Medium: a client that leaves behind a large unread upload is not noticed while it waits | Accepted limit of TCP, documented. The deadline still ends the wait |
| Low findings on task cleanup, soak checks, order of admission, wait times and wording | Fixed or stated in the documents. The last corrections, to one test and the wording, came after the final review |

### Soaks with the queue

Twelve abusive clients and one steady client shared a budget of 4 with 12 waiters. Both soaks ran at the same time on the final code for 10 minutes, with 350 stalled children each.

| | YARA | ClamAV 1.5.5, synthetic database |
|---|---|---|
| Steady requests, refused | 50,583, none | 46,241, none |
| Steady p50 / p95 / p99 / max, ms | 1.44 / 2.37 / 3.56 / 73.2 | 2.45 / 3.85 / 5.30 / 131 |
| Reloads activated | 72 of 72 | 69 of 72 |
| Proxy memory peak, change between halves | 61.7 MiB, +1.9 MiB | 28.6 MiB, +4.1 MiB |

An earlier ClamAV soak of `e6a8368` **failed** after a minute. One scan of the steady tenant passed its 300 ms deadline and got 504, the correct denial. The run did not record the cause. In a later side-by-side run without a failure, `a150491` and `e6a8368` slowed down at the same moments for the same time, up to 177 ms. That points to the shared host, but does not prove it for the failed run. It is one more reason for [dedicated hosts](dedicated-validation.md).

## Container runbook

The container suite passed on a [hosted runner](#hosted-run-on-cf131fa). Linux Docker was unavailable locally. `sh tests/container.sh` stopped at `docker version` with `docker: not found`. The WSL CLI symlink pointed to a missing Desktop integration binary, `/var/run/docker.sock` was absent and the Windows Docker client could not open `//./pipe/dockerDesktopLinuxEngine`. No image was built or started on this machine.

On a disposable **local Linux cgroup v2** engine with memory, swap, PID and CPU controllers, verify the selected Docker context and run:

```sh
docker context show
docker version
docker info --format '{{.CgroupVersion}}'
sh tests/container.sh
```

The script builds both stages. The validation image runs lab forwarding, TLS, scanner, reload and negative tests as UID 65532 without external networking. The separate runtime uses a read-only root, bounded tmpfs, 128 MiB memory with no swap, one CPU and 64 PIDs. Check PID 1 identity, effective/permitted/bounding capabilities, no-new-privileges, mount flags and cgroup files. The probe shares only the disposable loopback network, expects denial before DNS, rotates a private temporary digest by rename and HUP, checks old/new credentials, screens logs and requires SIGTERM exit zero and final counters. A native run of those probe and rotation fragments against the production-mode binary returned 403, 407 and 403 and passed the log and exit checks. That run used an ephemeral port and the host UID. It provides no Docker evidence.

The suite then runs the **runtime** image with a YARA slot on a network without an external route. A private resolver and origins test allowed, mixed and private answers, trusted and invalid TLS chains, and an unavailable slot. Never weaken address validation for the fixture.

Still required on the **runtime** image: rotation of mounted owner-only secrets, mount failure and recovery, and a ClamAV slot with its socket ownership and outage. Capture memory and PID enforcement under load and termination, prohibit token, URL and payload disclosure, and run the existing container workflow scans and SBOM job. The image defines no HEALTHCHECK. A ready log indicates binding, not continuing scanner health. Exercise a known-denied probe and a mandatory inspection canary separately.

## Performance and parity

Local host exposed an AMD Ryzen 7 5700X, 16 logical CPUs, affinity 0–15, 16,335,056 KiB RAM and Linux 6.6.87.1-microsoft-standard-WSL2. Rust 1.100.1. CPU frequency controls and exclusive CPU/memory allocation were unverified. The repository runners API returned zero runners. The performance-enable variable lookup returned HTTP 404. No dedicated run was attempted.

Each diagnostic matrix used 20 small pairs, three large pairs, one repetition, four clients for the extra HTTP load cell and one elsewhere. Each completed 330/330 timed attempts across 24 cases with zero recorded failures, cancellations or timeouts. The initial saturation checks reconciled 9 allowed and 55 rejected for latency and 8 allowed and 56 rejected with allocations. After checking the executable path with an alternate Cargo target directory configured, the final smoke captures again completed 330/330 each and recovered after saturation with 10/54 and 9/55 allowed/rejected respectively. These totals validate reporting only. [Capture instructions](../bench/README.md#capture-package) explain the additional evidence needed.

The Blood test driver compares five single-threaded native kernels against Rust with synthetic inputs. It supplies no equivalent proxy, TLS, scanner, persistent connection, deadline, resource or tenant-scheduling implementation. No Blood compiler, Squid, Envoy or mitmproxy executable was on PATH. Only comparable deployments on identical hardware with matched credentials, trust roots, scanner versions, connection reuse, workload, concurrency, limits and failure accounting may enter a comparison. Earlier kernel timings cannot establish proxy superiority.

## Hosted evidence

Read-only GitHub checks found a main PR rule with zero required approvals, deletion and force-update restrictions, and four required checks covering Rust correctness, feature/build compatibility, dependency audit and Gitleaks. Container validation, CodeQL and Scorecard are outside that required set. Default workflow permissions are read-only and SHA pinning is required. All action references in five local workflows use full commit IDs, 60 at `a150491`. Both release and benchmark environments restrict deployment to main and require reviewers but allow self-review. These settings do not demonstrate independent approval.

The release workflow checks the ref, manifest version, licenses, Rust tests and root dependency policy. It builds a production tarball, computes SHA-256, generates two SBOM formats from the workspace, requests OIDC build and SPDX attestations for the tarball and uploads a candidate bundle. Verify the SBOM describes shipped contents and independently check the tarball and attestations. A checksum beside its own archive cannot authenticate the source. No release or benchmark workflow was dispatched. No remote settings or published artifacts were changed.

Benchmark artifact uploads normally skip a failed preceding step. A separate local patch requires the full default branch ref and retains failed benchmark output while preserving job failure. It is pending CI-owner review. It changes no active workflow or permission.
