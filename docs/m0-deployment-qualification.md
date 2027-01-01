# M0 qualification · ClamAV and witnessed restart

**NO-GO at `2c8958e`.** This plan authorizes no deployment, privilege change, reboot, power interruption or limit increase. Use only disposable equipment, isolated fixture networks and synthetic data. See the [evidence index](m0-hosted-review.md), [deployment proposal](adr/017-scanner-deployment.md) and [lab prerequisites](../deploy/m0/README.md).

## Full signatures

The [committed JSON](../bench/results/m0/custody-clam.json) matched the retained final harness stdout byte for byte, including both upload pairs. The six standalone rows also matched the separate progress log. The retained FreshClam log recorded successful tests for all three updates. Rechecked file sizes, CVD header versions, counts and hashes against the retained inputs. This verifies consistency of historical evidence. The original individual scan timings, memory time series and independently attested hardware measurements are unavailable. No fresh signature verification or full-database performance run in this pass.

```sh
# DB points to the archived, previously verified inputs, not a live updater.
python3 - "$DB" <<'PY'
import hashlib, json, pathlib, sys
raw = pathlib.Path("bench/results/m0/custody-clam.json").read_bytes()
assert hashlib.sha256(raw).hexdigest() == "9d5b2494acc2dc4563a9ad98d9f24ac54f4af09ed970d38d07ac4fe03c8ae8a9"
d = json.loads(raw)
assert sum(v["bytes"] for v in d["database"].values()) == 112798915
for name, v in d["database"].items():
    b = (pathlib.Path(sys.argv[1]) / name).read_bytes()
    assert len(b) == v["bytes"] and hashlib.sha256(b).hexdigest() == v["sha256"]
    assert list(map(int, b[:512].split(b":")[2:4])) == [v["version"], v["signatures"]]
for r in d["runs"]:
    assert r["remaining"] == 0
    if r["profile"] == "full":
        print(r.get("startup_ms"), r["peak_rss_kib"]/1024, r["peak_bytes"]/2**20,
              r["memory"]["oom_kill"], r.get("recovery_ms"))
print(d["pairs"])
PY
```

[run_worker and paired](../tests/clam_resources.py) used ClamAV 1.5.5, main 63, daily 28228, bytecode 339 and harmless local detections. The 112,798,915 bytes count only the three CVD files. See the [original report](m0-custody-validation.md) for hardware, controls, throughput and percentiles.

| Historical full input | Startup to PONG | Peak / final RSS MiB | Group peak MiB | Observation |
|---|---:|---:|---:|---|
| 256 MiB | Failed | 267.48 / unavailable | 256.00 | OOM, total elapsed to failed start 2,577.46 ms, exit −9 |
| 1 GiB, forced | 16,035.37 ms | 972.02 / 972.02 | 963.02 | Drain 177.58 ms |
| 1 GiB, graceful | 10,948.86 ms | 972.55 / 972.55 | 962.49 | 11,338.65 ms from preceding drain start to this PONG |
| Two simultaneous 256 MiB custody leaves | Failed | Unavailable | Unavailable | Two 503 responses in 2,329.01 ms, OOM events in both leaves, zero origin requests. Fixture control returned two 200 responses. |

- RSS samples are the launched PID's VmHWM and last VmRSS after a short loop. The leaf's `memory.peak` covers charged memory including associated cache and kernel allocations. Shared pages may be charged elsewhere under [Linux memory ownership](https://docs.kernel.org/admin-guide/cgroup-v2.html#memory-ownership). Do not add these numbers or subtract RSS from the limit. The maxima come from different trials.
- Standalone measurements cover the launcher after joining and the private AV instance with its threads. They exclude the client, proxy, supervisor, owner and sibling slots. The actual [Job.run](../deploy/m0/custodian.py) shares the **256 MiB** leaf between supervisor and worker. The static [1 GiB service](../deploy/pylartes-slot@.service) also includes a supervisor. Neither service demonstrated full-signature success at 1 GiB. Roughly 61 MiB between the largest standalone charge and 1 GiB is an observed gap with no proven safety margin.
- Each ready standalone worker served 80 clean 64 KiB PDFs and 20 marker requests over fresh sockets. The benchmark reuses a loaded engine. Per-job custody loads a private engine for each scan. Startup alone exceeded both the [example](../config.example.toml) 3 s deadline and the diagnostic pair's 8 s budget. Replacement timing includes harness relaunch. PONG precedes VERSION, verification and scan completion. Cache warmth was uncontrolled.
- Assume each process needs its own engine allocations until measured. Two times 963.02 MiB gives a **scenario** of 1,926.04 MiB for workers alone. It is neither a bound nor a measured concurrent success. Account separately for host file cache, start bursts, service overhead, queues and retained or quarantined jobs. Measure simultaneous peaks on the parent and use proportional/private memory to diagnose sharing.

## Dedicated qualification protocol

1. Freeze revision, binary and config digests, signature manifests, CPU topology, RAM, kernel, systemd, cgroup hierarchy, filesystem and cache state. Record background load. Use verified detached signatures and a read-only snapshot. Reproduce the historical controls with `python3 -B tests/clam_resources.py --disposable --db "$DB" --certs "$CERTS"` under the [original prerequisites](m0-custody-validation.md#reproduction-and-checks). This harness exercises fixed diagnostics only.
2. Separately exercise the actual approved candidate service. Measure fresh process with cold and warm filesystem cache separately, first scan, repeated starts, forced loss during startup/scan/drain and recovery. Sweep one, two, then every feasible reserved tenant count through the configured maximum, synchronized starts and one excess request. Run clean, marked, malformed, maximum permitted object, slow, missing database and memory-pressure cases. Stop on containment failure. Record all denials and origin bytes. Never tune away a failed cell.
3. Record launch, join, PONG, verified VERSION, first verdict, reaping, durable completion and next verified readiness on a monotonic timeline. Sample PID tree, RSS/PSS/private pages, parent and leaf memory current/peak/stat/events, swap, CPU usage/throttling, pressure, task count/events, scratch, I/O, queue bytes, timeout and kill counts. Retain per-attempt results and error counts for P50/P95/P99, throughput and recovery, plus host high-water marks. Distinguish individual child exits from kernel event counters. Repeat under the [dedicated protocol](dedicated-validation.md), including a 24-hour soak and matched repetitions.
4. Test verified old and new databases, interrupted download, invalid signature, stale version, update during active jobs and rollback refusal. [probe and clamd](../src/scan.rs) fence VERSION around inspection. VERSION cannot authenticate the complete database. Bind an immutable verified manifest to each generation and reject stale generations. Never mutate active inputs. Prefer draining before switching. If overlap is proposed, reserve both generations and updater costs first. [ConcurrentDatabaseReload](https://manpages.ubuntu.com/manpages/noble/man5/clamd.conf.5.html) can temporarily load a second engine. Inspect the actual target settings and measure both update and failure peaks. Do not infer reload behavior from the two cold starts.
5. Require an envelope covering worst credible synchronized peaks, update and recovery overlap, growth between signature releases, measurement uncertainty and independent OS/control reserves. Quantify each from repeated target data and approved growth assumptions. Require verified clean and blocked outcomes within existing deadlines, zero unintended OOM, no cross-tenant starvation or leaked charge, and denial under deliberate exhaustion. If startup cannot fit, return for an architecture decision. No proposed production ceiling, shared daemon fallback or reduced signature set.

## Restart qualification card

**Process faults · Passed in the disposable lab. Physical reboot and unexpected power loss · Blocked.** No authorized disposable physical target or independent witness supplied. Do not run destructive steps on a workstation. A separate operator must approve each physical exercise. Never use fixture teardown or temporary directories as durable host recovery.

Rebuild the exact lab revision. Run the following with an unprivileged test login, private AV fixture and delegated Linux cgroup v2 as described in the runbook.

```sh
cargo build --locked --release --features loopback-lab
python3 -B tests/slot_evidence.py
python3 -B tests/custody.py
python3 -B tests/custody_deployment.py
```

| Fault | Executable coverage and required observation |
|---|---|
| Normal, cancelled and forced jobs | [Custody](../tests/custody.py) `test_active_stop`, `test_av`, `test_yara` and [Deployment](../tests/custody_deployment.py) `test_privileges_and_worker_loss`. Require no prohibited delivery and verified teardown before reuse. |
| Stopped worker, dead supervisor, loss of proof | `test_supervisor_loss`, `test_missing_proof_holds_reservation`, `test_partial_launch_reaped`. Hold charge until original handles, waits, empty event and durable completion or documented non-creation. |
| Proxy, owner or both lost | `test_repeated_proxy_crash`, `test_same_slot_restart`, `test_custodian_loss`, `test_owner_and_proxy_crash`, `test_loss_during_launch`. Rebind only to the new live proxy. Occupied epochs remain unavailable even after containment. |
| Replay, interrupted commit | `test_generation_and_stale_receipts`, `test_interrupted_store` and [offline traces](../tests/slot_evidence.py). Before file sync or rename observe occupation. After rename or directory sync the process test sees replacement. No scanner ran in this write fixture. A visible rename does not prove persistence through power loss. |
| Exhaustion and recovery | `test_two_tenants`, `test_timeout_keeps_other_tenant_available`, `test_custodian_loss` (only slot unavailable), `test_restart_witness`. Evaluate individual and total loss. Witness logic uses synthetic evidence. |

### Independently witnessed physical exercises

1. Assign distinct operator and platform witness. Record private case ID, approvals, hardware asset and out-of-band controller binding, current boot and machine identity, storage topology, build and input digests, time source, inventory and audit log digests off-host. Exclude migration, cloning, snapshots and rollback. Disable automatic admission for the exercise. Protect both a stable reservation directory per slot and an independent inventory. Missing or conflicting evidence stops the exercise with the charge held.
2. For each engine and two tenants record the old serial, epoch, tenant, generation, engine, host, boot, grant, live handles, original cgroup identity and supervisor/worker membership. Exercise occupied and idle controls. Use test-only barriers before grant, after each launch, during scanning, during drain, before file sync, before rename, before directory sync and after directory sync. Preserve exit observations and external audit. Exercise repeated proxy and custodian starts without changing storage.
3. Run separate operator-controlled cases for orderly reboot and unexpected power removal during occupation and at write barriers. Capture independent power and storage events through complete off and return to service. An orderly reboot without confirmed fencing cannot authorize recovery of uncertain work. Boot changes, empty paths, unreachable IPC and elapsed time are insufficient. Do not issue a power-cycle witness for an unwitnessed reboot.
4. Keep routing disabled. Reconcile each physical allocation with off-host records. Inspect tasks, zombies, cgroups, state and audit. A missing, rolled-back or ambiguous record, orphan, unexplained idle state or duplicate serial fails the case. Do not initialize over it. Keep affected slots quarantined and escalate. Do not signal a reconstructed PID or path. Verify stale, wrong-slot, wrong-generation, same-boot, writable and untrusted witnesses fail without credit.
5. Only after independent proof of termination, have the authority install the exact root-owned read-only witness described in the [incident procedure](../deploy/m0/README.md#alerts-and-recovery). For an occupied slot run `python3 -I deploy/m0/custodian.py "$ROOT" recover "$WITNESS"` while stopped. Check persistent state and `verified_restart` before proceeding. Retry the same witness and require refusal without another release. A reporting error can follow a durable change. Reconcile before retrying.
6. Repeat each recovery cycle at least three times with fresh epochs. Check every old job absent, at most one new grant, no capacity inflation, clean and blocked canaries per tenant, degraded alerts during quarantine and recovery time to verified readiness. Preserve private logs and independent signed observations with hashes in access-controlled storage. Publish only redacted case outcomes. Sign-off requires both witnesses' records and review of every failure. Any unknown outcome stays blocked.
