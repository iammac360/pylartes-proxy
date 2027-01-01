# M0 human review and exit register addendum · 2 January 2027

**NO-GO. Human approval pending.** M1 and release remain unauthorized. This updates the [exit assessment](m0-exit.md) for the exact feature head below. It supersedes earlier local-only status for these commits. The [deployment ADR](adr/017-scanner-deployment.md) and [qualification card](m0-deployment-qualification.md) are proposals outside the pushed tree.

## Review scope

Branch `feat/pylartes-proxy-hardening` advanced by normal push from `0b40d3103787165db2ae9d56e355f5b6b734961d` to `2c8958e6c43ff773cc043b103f4019c9028470bc`. The [three-commit comparison](https://github.com/iammac360/pylartes-proxy/compare/0b40d3103787165db2ae9d56e355f5b6b734961d...2c8958e6c43ff773cc043b103f4019c9028470bc) has 24 paths, 3,563 insertions and 62 deletions. Tree `88963414a7910986ce00b4a585f410e894d375e5`. Index initially empty. Drafts excluded. Review committed objects to avoid including working copies.

| Commit | Scope | SHA-256 of reviewed binary diff |
|---|---|---|
| `c5b58a7aa83e7ac6bc3e1d3c0899aeddbf5e844f` | Authentication after stalls | `65d7eba6aa774f22d27f85d35ff4f814a8ecb9c41ce190924df2df66ae1c5143` |
| `c2af3a3488ecc73e96b9279fb77761d0afea1047` | Per-job custody in the Linux lab | `3a48044e6251556bfa23232356b1e65a7819955ee2c9ebcdf3d56fe181e5e757` |
| `2c8958e6c43ff773cc043b103f4019c9028470bc` | Reaping, receipt checks, telemetry and deployment diagnostics | `762a2177a00ad8ce78499c850df9ce5e4af3d5fab240cf0e1c491c3e3d68c9c3` |

```sh
base=0b40d3103787165db2ae9d56e355f5b6b734961d
head=2c8958e6c43ff773cc043b103f4019c9028470bc
git diff --check "$base" "$head"
git diff --stat "$base" "$head"
for rev in $(git rev-list --reverse "$base..$head"); do
  git diff --binary "$rev^" "$rev" | sha256sum
done
git diff "$base" "$head" -- src deploy tests bench/metrics.py
```

## Security review route

1. **Deadlines.** [Door::arrive, Ticket::arrived and Door::admit](../src/capacity.rs) and [run](../src/main.rs) fix the monotonic session end at admission ticket creation. Login starts at immediate admission or after bounded waiting. [Server::serve, start, live and more](../src/proxy.rs) check time after parsing and policy selection, before accepting the result or charging the tenant. Later plain and inspected requests must meet session and ten-second idle limits. Later request permits now follow selection. Check `credentials_are_not_accepted_after_a_deadline`, `a_later_request_is_not_accepted_after_a_deadline` and [test_stalled_proxy_accepts_no_late_credential](../tests/tenants.py). Preserve constant-time credential matching, bound tenant, destination and TLS checks. [ADR 015](adr/015-pre-authentication-backpressure.md) waiting stays off by default. Waiting consumes global headroom. Anonymous pressure still needs ingress controls.
2. **Identity and admission.** [Isolation and load](../src/policy.rs), [Ledger::bind and Pool::enter](../src/capacity.rs), [reload](../src/main.rs) and [same_slots](../src/worker/custody.rs) constrain reservations across reload. Custody requires one reservation per configured engine, explicit multi-tenant budgets and stable assignments. The proxy owns credentials, content and policy. A slot owner is trusted for lifecycle only. [serve](../deploy/m0/custodian.py) checks the pinned live proxy PID and UID and binds tenant, engine and generation. Test `test_control_authority`, `test_two_tenants` and `test_generation_and_stale_receipts`.
3. **Launch and delivery.** [Slot::scan and one_job](../src/worker/custody.rs) separate control from the direct supervisor data socket. [store and serve](../deploy/m0/custodian.py) persist occupation by file sync, replace and directory sync before issuing the serial and epoch. No launch before the guarded grant. [Job.start and Job.run](../deploy/m0/custodian.py) launch supervisor first and then worker in a limited leaf. Check [enter.sh](../deploy/m0/enter.sh), [restrict](../deploy/m0/restrict.py) and [child and arm_parent](../src/worker.rs). Verify the peer and binding before bytes. Require a matching in-time clean reply and matching completion for success. No authorization from a recovery query. See [test_combined_tls and test_supervisor_loss](../tests/custody.py).
4. **Termination.** [Job.drain and Job.commit](../deploy/m0/custodian.py) stop launches, target direct children and subtree, require pidfd exits and waits for each started child, observe the pinned empty event and sweep extra children before durable completion. The lab trusts setup and exclusive cgroup ownership. A disconnected socket, killed supervisor, timeout, PID disappearance or newly empty path cannot establish this chain. Check [test_process_filter, test_additional_children and test_loss_during_launch](../tests/custody_deployment.py).
5. **Quarantine.** [Guard::drop and Slot::confirmed](../src/worker/custody.rs) hold permits immediately after an interrupted grant. The 250 ms delay affects reporting. Only exact completion `D` or a current confirmed ticket `Q/F` can restore granted capacity. Repeated confirmation does not grant another job. A restarted proxy loses its gauges. The durable owner refuses outstanding occupation. [load_state, restart_proof and recover](../deploy/m0/custodian.py) depend on stable private storage and independent platform fencing. See the [fault matrix](m0-deployment-qualification.md#restart-qualification-card) and [incident procedure](../deploy/m0/README.md#alerts-and-recovery).
6. **Legacy modes.** [Example](../config.example.toml) and omitted mode select `required`, the supervised [ADR 013](adr/013-bounded-scanner-workers.md) profile. Shared clamd requires explicit `preview`. Inline YARA additionally requires a lab build. Only `custodied` selects [ADR 016](adr/016-job-custody.md), exclusively under `loopback-lab`. No legacy mode qualifies for per-job custody. Check [default build](../tests/default.rs), [worker rejection](../tests/workers.py) and [test_profile_rejection and test_no_reload_downgrade](../tests/custody_deployment.py). Invalid transitions retain the old mode. Missing owner denies. Check startup, sample and [pylartes_isolation_info](../bench/metrics.py). Keep tenant names, generations and ticket IDs out of public labels.

## Prior independent model findings

The [committed validation record](m0-custody-validation.md#baseline-and-review) confirms the login diff matched its prior review and names Claude Opus 5.6 for the custody review. The login reviewer's identity and detailed login findings are recorded only in the local exit-register draft. A separate Claude Opus 5.6 review covered the final remediation diff. These are model reviews. Human approval remains outstanding.

| Severity | Disposition in this range |
|---|---|
| Critical / High | None reported in those reviews. This is not a deployment assurance. |
| Medium, fixed | Stalled login acceptance (`c5b58a7`) and unreaped extra children (`2c8958e`, process filter plus `__WALL` sweep). |
| Medium, open | Supervisor death in legacy slots can lose independent execution evidence. Mandatory denial alone cannot prove termination. |
| Medium, open | `Slot::control` and `serve` share a host identity. An unsandboxed peer with that authority threatens private state, endpoint integrity and resources. Separate accounts and limited authority need approval and tests. |
| Low, login | Separate clock reads can produce 408 at the session boundary. TLS shutdown may double-count expiry. The guide understates work charged to the login deadline. The actual budget includes parse and selection. |
| Low, custody | Cleanup errors after durable completion survive only in external audit. Health can race transitions or report a stalled busy owner until deadline. Setup descendants and parent resource controls remain unqualified. |
| Low, evidence | Audit omits the tenant needed to verify a restart witness. A protected provisioning inventory is proposed. No hosted job runs the ADR 016 suites. The previously omitted paired-upload 8 s deadline is documented in the qualification card. |

### Additional evidence limitation

**Low.** The source digest in [bench/run.py](../bench/run.py) covers `src/*.rs` and the Cargo manifest and lockfile. It omits nested [src/worker/custody.rs](../src/worker/custody.rs). The hosted smoke report passed [schema validation](../bench/evidence.py) and both its source and harness digests matched those inputs. Use the Git tree above to identify the complete code. Require recursive, path-bound hashing and a nested-source mutation test before relying on this digest for custody results. This pass preserves the existing measurement format.

## Local verification at the pushed revision

Local rerun on the pushed revision with an extracted private clamd and synthetic signatures. Separate invocations overlap in coverage. Both release builds succeeded.

| Command | Result |
|---|---|
| `cargo test --locked -q` | Passed 34 across three targets |
| `cargo build --locked --release --features loopback-lab` | Passed |
| `python3 -B tests/slot_evidence.py` | Passed 4 |
| `python3 -B tests/custody.py` | Passed 17 |
| `python3 -B tests/custody_deployment.py` | Passed 11 |
| `python3 -B tests/tenants.py --clamd` | Passed 21 |
| `python3 -B tests/workers.py --clamd` | Passed 16 |
| `cargo build --locked --release --no-default-features --target-dir target/production` | Passed |
| `cargo test --locked --release --no-default-features --target-dir target/production --test default` | Passed 1 |

A separate production probe first expected a detailed parser diagnostic and failed that assertion. Using a valid example and changing only the mode confirmed `required` reached readiness and `custodied` exited with the generic invalid-configuration diagnostic. Gitleaks found no leaks in the three-commit range or outgoing diff. Historical stress and fuzz counts in the validation record are separate.

## Hosted checks

All four dispatches used `refs/heads/feat/pylartes-proxy-hardening` on 2027-01-01 UTC, attempt 1. Verified the workflow and job head SHAs against `2c8958e6c43ff773cc043b103f4019c9028470bc`. All rows refer to that SHA. Skipped jobs receive no credit.

| Workflow and run | Result | Evidence and exceptions |
|---|---|---|
| [Rust CI 53178768446](https://github.com/iammac360/pylartes-proxy/actions/runs/53178768446) | Passed | All three jobs. Formatting, Clippy, 34 Rust, 18 security, 16 worker, 21 tenant and 31 benchmark tests, functional checks with and without private clamd, compatibility and production build. Scanner service job ran 100 recoveries per engine, cgroup and systemd tests and two short tenant soaks. Both failure-only log uploads skipped. No artifact. |
| [Security Checks 53178773151](https://github.com/iammac360/pylartes-proxy/actions/runs/53178773151) | Passed | Four jobs. Audit and deny on both graphs, Gitleaks and both CodeQL analyses. Analyses 2527616664 (Rust) and 2527586225 (Python) reported zero results. Python skipped the Rust toolchain and build steps. PR dependency review and main-only Scorecard skipped. The [audit job](https://github.com/iammac360/pylartes-proxy/actions/runs/53178773151/job/164677450175) logged nine duplicate-crate warnings, license warnings and a Node runtime deprecation warning. |
| [Container Validation 53178777663](https://github.com/iammac360/pylartes-proxy/actions/runs/53178777663) | Passed | Docker validation, runtime restrictions, Trivy configuration and image scans, SPDX SBOM. Both scans gate High and Critical. The [configuration scan](https://github.com/iammac360/pylartes-proxy/actions/runs/53178777663/job/164677463588) skipped the AWS CloudFront logging policy because it requires Trivy 0.72.0 or newer. The image scan ignores unfixed vulnerabilities. No image published. |
| [Performance Regression 53178781668](https://github.com/iammac360/pylartes-proxy/actions/runs/53178781668) | Passed | Hosted smoke only. 31 benchmark tests, one non-dedicated repetition without clamd. The authoritative latency and allocations job was disabled and skipped. |

Checked archive sizes, SHA-256 against GitHub metadata, ZIP integrity and JSON contents where applicable. Availability is at validation time. These artifacts do not attest a release.

| Artifact | ID | SHA-256 | Contents |
|---|---|---|---|
| `dependency-audit-artifacts` | 18416374892 | `ea2daa6278d4dbd2f4202ffb2096d7a78f653645ab552e24b58b1dd8191ae84e` | Root and fuzz dependency trees, CycloneDX source SBOM with 303 components |
| `gitleaks-results.sarif` | 18417965519 | `53f8a9da93eebd5ecf5b9d9838d90091f2da542c9600f06ddb0c289ea971ad4e` | Zero reported results |
| `smoke-benchmark-results` | 18417032243 | `67c3bb0a37738439ac8b11042a1931e1892cd394f719d77683b1d54c527e2571` | Smoke JSON, diagnostic only |
| `container-sbom` | 18416804589 | `9ea8255472360d666a40a586840d22ef2090aae4657cb858956e3f325e1a3cb6` | SPDX 2.3, 89 packages |
| Docker build record | 18418206649 | `23e54f3ee44bf647a731529c3a29259beeccd9212f0386c4b8f7227143e6324e` | Gzip integrity checked, internals not assessed |

[Hosted scanner coverage](../.github/workflows/check.yml) exercises static slots and synthetic signatures. It omits `tests/slot_evidence.py`, `tests/custody.py`, `tests/custody_deployment.py` and `tests/clam_resources.py`. Add protected disposable Linux coverage subject to CI owner approval. Do not infer deployed custody from the service or container checks.

## M0 exit decisions

| Gate | Status | Decision or missing evidence |
|---|---|---|
| Approved push and local regressions | Passed | Three commits above. No change to workflows, privileges or operational defaults. |
| Hosted feature checks | Passed | Nine jobs passed, three skipped by event, ref or input. No hosted ADR 016 qualification. |
| Protocol and mandatory inspection | Partial | Negative tests passed. Complete protocol review and target failure matrix outstanding. |
| Per-job termination and recovery | Partial | Lab proofs passed. Legacy supervisor loss and target parity open. |
| Legacy mode enforcement | Passed | Rejection, reload and observability checks above. |
| Physical reboot and power loss | Blocked | Need disposable hardware, authorization and independent fencing evidence. |
| Separate identities and aggregate host admission | Not implemented | [ADR 017](adr/017-scanner-deployment.md) requires a new security decision. |
| Full signatures at 256 MiB | Failed | OOM with correct denial. |
| Static 1 GiB service sizing | Partial | Worker-only diagnostics. No service, update or overlap qualification. |
| Tenant fairness and resource stability | Partial | Reserved lab pressure passed. Require target limits, ingress decision, slow DNS and 24-hour soak. |
| Container and service deployment | Partial | Need mounted secret rotation, AV slot and target custody parity. |
| Dedicated baseline, tail budgets and equivalent peers | Blocked | Need dedicated hardware, comparable deployments, confidence intervals and approved baseline. |
| Release integrity and provenance | Not assessed | No candidate or signing action authorized. |
| Human exit approval | Blocked | Pending independent security and engineering approval of [results](phase2-results.md) and [audit](security-audit.md). |

Each reviewer should record name, role, exact revision, reviewed evidence, unresolved exceptions, decision and date in the protected approval record. Security owns termination and privilege decisions. Platform owns inventory, delegation, recovery and fencing. Capacity and performance owners must independently qualify full signatures and budgets. Keep routing and release authorization separate from review. **Do not start M1.**
