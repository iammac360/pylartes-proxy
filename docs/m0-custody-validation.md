# M0 custody validation · 2 January 2027

**NO-GO.** M1 and release remain unauthorized. Keep the changes local. The controlled [ADR 016](adr/016-job-custody.md) execution boundary was exercised on disposable delegated Linux cgroups with private namespaces. The original profiles still have the supervisor-loss gap. Neither the systemd deployment nor power-loss recovery is qualified.

## Baseline and review

The feature branch started at `c2af3a3488ecc73e96b9279fb77761d0afea1047`. The empty index and eight pre-existing drafts were recorded separately. The live remote branch and tracking reference were `0b40d3103787165db2ae9d56e355f5b6b734961d`. The first local commit `c5b58a7` fixed login and session deadline enforcement. Its binary diff hash matched the previously reviewed value. The second introduced job custody. Its binary diff SHA-256 was `3a48044e6251556bfa23232356b1e65a7819955ee2c9ebcdf3d56fe181e5e757`. The prior independent pass predated the final process-limit, signal, persistence-error, audit and health changes in the custodian, filter, tests and runbook.

A fresh Claude Opus 5.6 review inspected the committed revision, ran the four trace tests and checked process creation. No Critical or High finding. It verified the earlier resource-control fixes and found the following.

| Severity | Location and disposition |
|---|---|
| Medium | [restrict](../deploy/m0/restrict.py) allowed a process to create a sibling that [Job.drain](../deploy/m0/custodian.py) did not reap. Empty cgroups alone miss zombies. The lab now denies non-thread clones, parent reassignment, fork and vfork, routes clone3 through the libc fallback and checks for additional children before committing. Negative syscall and extra-child tests cover both controls. |
| Medium | [Slot::control](../src/worker/custody.rs) trusts a host UID shared with the other owners. Resource and signal filters now also deny key management. This does not protect the ledger from a hostile unsandboxed peer or isolate UID-wide resources. Open deployment blocker. |
| Low | [Job.commit](../deploy/m0/custodian.py) persists completion before cleanup. A later cleanup error survives only in external audit. |
| Low | [main health](../deploy/m0/custodian.py) can race transitions. A stalled busy owner may appear available until its deadline. Health cannot authorize release. |
| Low | [arm_parent](../src/worker.rs) covers direct processes. The new child filter and [incident procedure](../deploy/m0/README.md#deployment-validation-and-incident-handling) reduce exposure. Trusted setup and target containment after owner loss still require validation. |
| Low | [Job.run](../deploy/m0/custodian.py) sets leaf ceilings. Aggregate parent and I/O protection remain unverified. The delegated parent here had unlimited memory, PID and CPU settings and no delegated I/O controller. |

## Invariants and release gates

Passed entries are scoped to this disposable lab and the stable private reservation directory. Trusted provisioning excludes rollback, cloning, state substitution, second physical allocations and hostile host administration.

| Invariant | Status | Evidence |
|---|---|---|
| 1. Termination before credit | Passed | pidfd waits, reaping, original empty group and durable write. Withheld handle, wait, empty observation and store each kept occupancy. |
| 2. Supervisor loss | Passed | A stopped worker outlives a killed supervisor during a controlled barrier. Capacity stays charged until independent drain. |
| 3. IPC loss | Passed | Disconnect after dispatch cannot obtain an early completion. |
| 4. Timeout | Passed | Deadline denial and exhausted slot with the other reservation usable. |
| 5. Identity | Passed | Live proxy pidfd, peer credentials, tenant, engine, generation, slot serial and monotonically increasing epoch. Reload cannot reassign slots. |
| 6. Replay | Passed | Only the latest completed ticket can be confirmed. Repeated confirmation cannot issue another grant. Old, future and foreign tickets fail. |
| 7. Missing evidence | Passed | Live loss, partial launch, unavailable proof and interrupted writes. |
| 8. No automatic reuse | Passed | Repeated owner starts reject outstanding epochs even after group evacuation. |
| 9. Verdict before delivery | Passed | Blocked content and failed uploads delivered no prohibited bytes to the fixture origin. |
| 10. Owner failure | Passed | Killing both proxy and custodian retained the charge and the restarted proxy denied work. |
| 11. Cross-tenant isolation | Partial | API rejects ownership mismatches. Shared login remains a deployment blocker. |
| 12. Safe recovery | Partial | Normal drain and witnessed restart logic tested. Physical restart remains blocked. |
| Runtime privileges | Partial | Same UID and GID, empty capability sets, no new privileges, dedicated leaf, private endpoints and sandbox probes passed. No separate deployment accounts. |
| Physical restart and fencing | Blocked | No authorized disposable physical host. A simulated witness is only a validator test. |
| Service manager and container parity | Blocked | No disposable systemd target, usable user manager, Docker engine or accessible KVM. No installed unit changes. |
| Full signatures at 256 MiB | Failed | OOM during startup. Mandatory scans denied. |
| Existing 1 GiB unit budget | Partial | Isolated worker measurements only. Supervisor, updates, burst peaks and target service overhead require qualification. |
| Profile compatibility | Passed | Required still defaults to supervised legacy execution. Preview is explicit. Custodied is lab-only. Neither legacy profile satisfies ADR 016. |
| Dedicated performance and soak | Not assessed | Shared host diagnostics only. No production SLO or throughput inference. |
| Independent human approval | Blocked | No human sign-off supplied. |

## Failure and privilege evidence

[Deployment tests](../tests/custody_deployment.py) exercised three owner/proxy restart cycles on the same durable slot and three active proxy crashes, worker kills for each engine, simultaneous owner and proxy death, and owner death after supervisor launch before worker creation. The restart tests verify old workers are gone or the reservation stays unavailable. A repeated query is read-only. Restart recovery rejects replay. A physical restart requires the separate fencing authority in the [runbook](../deploy/m0/README.md).

A disposable process exited during a synthetic completion write before file sync, before rename, after rename before directory sync and after directory sync. The first two retained occupied state. The latter two exposed the complete replacement to a new process. There was no running scanner in that write fixture. A visible rename makes no promise about power-loss durability. The separate [live suite](../tests/custody.py) withheld individual proofs on actual launches.

The owner and children ran with effective UID/GID 1000/1000 and zero effective, permitted, inheritable, ambient and bounding capabilities. NoNewPrivs was set. The owner shares host networking. Children had separate network, mount and user namespaces, seccomp, a read-only root, bounded noexec scratch and no visible procfs, sysfs or control socket. The host PID namespace is shared. CPU was limited to one core per leaf, memory to 256 MiB, swap to zero and tasks to 64. The login has broader host access than an isolated service account. A trusted owner still has filesystem and cgroup rights outside its own slot. Separate accounts, constraining the parent, protected state, target sandbox parity and administrator verification require a deployment decision.

The default example uses `required`. Shared clamd requires `preview`, inline YARA additionally needs the lab build. Reload rejects changes to isolation, and a missing owner does not switch profiles. Startup reports the mode. Samples export a fixed mode label. Owner events correlate reserved, running, denied ownership, killed and overdue children, resource limits and reaping, without a tenant name. Private serials and generations stay out of exported metric labels. A failed health command, missing external audit, or stale occupation needs operator attention. Health and absence of live processes alone never supply missing proof.

## ClamAV resource evidence

The [machine-readable results](../bench/results/m0/custody-clam.json) contain the final diagnostic run, including individual CVD digests, exit codes, wall times, CPU, memory, PID events and concurrent uploads. Ubuntu 24.04, WSL2 Linux 6.6.87.1, Ryzen 7 5700X, 16 logical CPUs, 16,376,008 KiB RAM, Rust 1.100.1 and ClamAV 1.5.5. Other local tests ran concurrently. These results are diagnostic only.

FreshClam fetched and verified main 63, daily 28228 and bytecode 339 from the official mirror. Total CVD bytes were 112,798,915. The initial verification failed because the distribution certificate directory was absent. Retrying in a private mount namespace with the Ubuntu package's certificate succeeded. The harness adds two local harmless signatures. It records VERSION and tests synthetic detections. Daily alone and the small fixture are controls. The test never weakens verification or changes service limits.

Each ready standalone worker ran 100 sequential INSTREAM requests over fresh local sockets, alternating four 64 KiB synthetic PDFs with one 21-byte fixture marker. Times below are nearest-rank milliseconds for the scan round trip, excluding startup. Throughput includes client work and RSS sampling. CPU is cgroup usage during that loop divided by wall time on a single CPU budget. Peak RSS is sampled VmHWM, steady RSS is the last VmRSS after a short batch. Cgroup memory and process RSS account for shared pages differently. The 1 GiB rows emulate the memory ceiling of the [static unit](../deploy/pylartes-slot@.service) for the sandboxed worker alone. They do not change the 256 MiB custody profile. No installed service was started.

| Profile / limit | Startup ms | Peak / steady RSS MiB | Group peak MiB | P50 / P95 / P99 ms | Scans/s | CPU |
|---|---:|---:|---:|---|---:|---:|
| Fixture / 256 MiB, graceful | 222.66 | 22.12 / 22.12 | 11.56 | 0.630 / 1.327 / 3.599 | 1190.5 | 62.9% |
| Fixture / 256 MiB, forced | 197.58 | 22.25 / 22.25 | 11.05 | 0.649 / 1.259 / 2.856 | 1236.4 | 63.9% |
| Daily / 1 GiB | 11754.54 | 658.35 / 658.35 | 647.68 | 0.763 / 2.205 / 6.654 | 802.5 | 60.1% |
| Full / 256 MiB | OOM after 2577.46 | 267.48 / unavailable | 256 | unavailable | unavailable | unavailable |
| Full / 1 GiB, forced | 16035.37 | 972.02 / 972.02 | 963.02 | 0.589 / 1.139 / 3.604 | 1170.0 | 81.3% |
| Full / 1 GiB, graceful | 10948.86 | 972.55 / 972.55 | 962.49 | 0.565 / 0.999 / 3.591 | 1251.1 | 80.3% |

Five ready workers returned 400 clean and 100 detected verdicts. Three graceful exits, two forced stops, one OOM startup and zero worker timeouts. Every group reached zero tasks before removal. No PID-limit events. Forced full-database drain took 177.58 ms. From drain start to replacement readiness took 11,338.65 ms including relaunch. The warm loop cannot represent per-job proxy latency. Full cold starts exceeded the example's three-second scan limit. At 1 GiB roughly 61 MiB remained before including the rest of the unit, signature reloads or workload variation. Adequacy is unproven.

Two simultaneous tenant uploads through the 256 MiB custody profile returned 503 with OOM events for both reservations and zero origin requests. A separate fixture-only pair returned two 200s and two origin requests. Do not use reduced signature coverage as a recovery strategy. A memory and cold-start decision requires deployment measurements and approval.

## Reproduction and checks

Use the disposable login and prerequisites in the [runbook](../deploy/m0/README.md). Put the sandbox-compatible Ubuntu clamd package, Cargo audit/deny, cargo-fuzz and Gitleaks on PATH. Set DB to a private FreshClam-verified directory including detached signatures and CERTS to the matching distribution certificate directory. A fresh download may differ. Compare digests before comparing results. The workload uses an extracted package and local inputs only.

```sh
cargo fmt --check
cargo fmt --manifest-path fuzz/Cargo.toml --check
cargo clippy --locked --all-targets --all-features -- -D warnings
cargo test --locked -q
cargo test --locked --all-features -q
cargo build --locked --release --features loopback-lab
python3 bench/check.py
python3 -m unittest discover -s bench
.venv-test/bin/python -B tests/security.py
python3 bench/check.py --clamd
python3 -B tests/workers.py --clamd
python3 -B tests/tenants.py --clamd
python3 -B tests/slot_evidence.py
python3 -B tests/custody.py
python3 -B tests/custody_deployment.py
python3 -B tests/custody.py --stress
python3 -B tests/clam_resources.py --disposable --db "$DB" --certs "$CERTS"
cargo build --locked --release --no-default-features --target-dir target/production
cargo test --locked --release --no-default-features --target-dir target/production --test default
python3 -B tests/slot_cgroup.py --disposable target/production/release/pylartes
cargo audit
cargo audit --file fuzz/Cargo.lock
cargo deny --all-features check
cargo deny --manifest-path fuzz/Cargo.toml check
corpus=$(mktemp -d)
cargo +nightly fuzz run --target x86_64-unknown-linux-gnu framing "$corpus" fuzz/seeds -- -runs=200000 -max_len=17000 -seed=1602
gitleaks git --redact --no-banner --log-opts=HEAD .
git diff --cached --binary | gitleaks stdin --redact --no-banner
```

Formatting, Clippy, both smoke modes and builds passed. Default and all-feature Rust suites passed 34 and 33 tests respectively, counting targets separately. The release default test passed and the production binary rejected the lab profile. Other passing suites were 31 benchmark, 18 security, 16 worker, 21 tenant, four trace, 17 custody and 11 deployment tests. The production slot fixture checked identity, PID exhaustion, OOM denial and evacuation. Audit checked 243 and 16 dependencies against 1,728 advisories. Both deny checks passed with duplicate or unused license warnings. The stable 10,000-input smoke run lacked coverage. The first nightly attempt selected unavailable musl. Explicit GNU targeting passed 200,000 instrumented framing iterations with 903 edges and 2,356 features. The framing target does not fuzz the custody protocol. No hosted run or CI configuration change was made.

Stress completed 100 supervisor-loss and recovery cycles per engine. Final checks found no residual test leaves or live scanner processes. The stress harness used the same scanner and owner changes, before the last test-only assertions on provisioning and overdue reporting. Those assertions passed in the 17-test rerun.
