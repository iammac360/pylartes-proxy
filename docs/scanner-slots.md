# M0 scanner slots · Linux preview

The [controlled M0 profile](../deploy/m0/README.md) uses single-job processes and independent lifecycle evidence. The rest of this document describes the earlier warm profiles. Their supervisor-loss finding remains open.

A slot is a trusted local service with its own supervisor and one child per tenant, engine and generation. The proxy never launches from client input. The supervisor receives no proxy configuration, token digest, TLS key or CA key. Trust the host, service manager, executable, operator-owned configuration, YARA rule source and AV database. A compromised verifier can still lie about a verdict. The service and its child share a security principal and resource group, separate from the proxy.

## Migration

`isolation = "required"` is the default. It rejects class C/D without matching worker declarations and any tenant that names a clamd socket without a supervised AV slot. `isolation = "preview"` additionally accepts an operator's shared clamd socket. The owner accepted that socket for preview use only. The proxy can neither bound nor terminate work in a shared daemon. In-process YARA also needs the lab build, so a normal preview build still requires YARA slots. Changing the mode requires a restart and the ready line reports it. Verdict caching is limited to in-process YARA, so it is lab-only too. Existing C/D configurations must migrate before upgrade. Avoid stale verdicts by removing cache settings on supervised routes. Other routes do not need workers. Keep the existing tenant rules and exact clamd version. Add this example to a tenant named `red` with one YARA rule, before the nested route arrays. Replace example numeric IDs with the actual dedicated accounts.

```toml
workers = { uid=40001, generation="g1", yara="/run/pylartes-red_yara/slot" }
```

The corresponding operator-owned slot file contains only worker inputs.

```toml
tenant = "red"
generation = "g1"
socket = "/run/pylartes-red_yara/slot"
proxy_uid = 65532
scan_ms = 3000
body_bytes = 8388608
rule = [{id="demo_marker",severity=7,pattern="PYLARTES-YARA-FIXTURE"}]
```

For AV use a separate slot. In the proxy's `workers` table add `clam="/run/pylartes-red_av/slot"` and `clam_uid=40002` for a different service account. Omit `yara` for AV-only tenants. In the AV slot config replace the rule array with `clamd_config` (an absolute path to a private foreground config) and `clam` (the existing inline socket/version pair for that daemon). Set the slot socket to the AV supervisor path. The internal daemon socket must differ from the supervisor socket. Use the private runtime directory and mode 0600. Require foreground, no TCP, no external hooks, no logging of samples, a read-only verified database, bounded thread count, INSTREAM and file limits covering the proxy maximum, archive limits, and alert on exceeded limits. Keep all AV scratch on bounded private tmpfs. The exact VERSION string must match before and after a clean scan. The supervisor verifies the daemon PID on each connection. Never point this at an operator's existing daemon.

## Operating boundary

[Service template](../deploy/pylartes-slot@.service) for review only. Each slot needs its own service account `pylartes-INSTANCE`, private slot configuration under `/etc/pylartes-slots/INSTANCE.toml` and a protected runtime directory. Give the proxy access to the IPC group only. Deploy slot units separately from the proxy. Do not use the lab build. Set independent cgroup v2 limits and budget all configured and draining slots including duplicated signature databases and additional payload copies. The sample limits are illustrative. Verify effective limits, socket ownership, inaccessible proxy secrets, network confinement, OOM response, cgroup evacuation and failure restart rate before use. No units were installed. The `MemoryMax=1G` in the template fits test databases. Measure the loaded production database before choosing a limit for ClamAV slots. A limit that is too small denies all its traffic while the slot is killed and restarted every 2 s, so alert on `NRestarts`. The template has no `[Install]` section, so the operator must decide how slots start at boot. Unsupported UID or unbounded controller files cause slot startup failure. A manually launched process does not attest service sandbox settings.

Start a replacement on a new path, validate readiness, then publish matching policy and drain the old generation. Increment generation for any rule, engine or database change. Version fencing cannot detect a changed database with an identical advertised version. A retired proxy drops the in-flight IPC association. The service owns the idle child across proxy lifetimes. Stop the unit to terminate an idle worker. A restarted proxy must reconnect through the same serialized slot or wait for the prior unit to drain.

## Protocol and failures

One request per Unix connection. Verify peer UIDs both ways. Before receiving content check a SHA-256 binding over the configured tenant, generation and engine-specific rule list or version. A fixed header carries the binding, sequence, absolute Linux monotonic deadline and bounded length. A matching acknowledgement precedes any payload. The response must be exactly a sequence number and 16-bit status followed by EOF. A service may only confirm clean or blocked content. Unknown, stale, short, oversized or late frames cannot authorize release. The binding provides consistency, not peer authentication.

The supervisor clamps the lease to its configured maximum before reading content. EOF, cancellation, crash or timeout invalidates the slot. Kill and wait on the owned child before replacement. Parent death also arms a kernel kill signal. A frame refused before dispatch, such as an abandoned upload or a mismatched binding, leaves an idle live child running. In normal builds a failed slot exits for service-manager group cleanup. Restarts wait 2 s each and never latch into a permanent stop. The slot listens only while its engine is ready, so requests during a cold start get an immediate 503. Lab fixtures respawn directly after reaping. The proxy denies unavailable capacity with 503 or an expired caller deadline with 504 where writable. After partial commitment it closes. Session cancellation, retirement or timeout half-closes the IPC connection. The proxy keeps that scanner permit until the supervisor closes its end, which it does only with an idle engine or after reaping. A stuck supervisor therefore stays quarantined and its later requests get an empty 503. `yara_occupied`, `yara_waiting`, `clam_occupied` and `clam_waiting` in the SIGUSR1 sample expose this. Stopping the supervisor during a scan keeps that order. If it is killed outright, the kernel closes the connection just before it kills the child. In 40 trials the child outlived the connection by up to 1.1 ms. That is an observation, not a bound. A child that the kernel cannot stop at once lives longer, and systemd may restart the unit after its final kill times out. A new generation on another path can overlap as well. The affected scan is still denied and every child keeps its own cgroup limits. Confirming the end independently of the supervisor is an open decision in the [exit assessment](m0-exit.md#pre-authentication-queue-and-external-review--2027-01-01). A disconnected client may not be observed until the proxy performs I/O or hits its deadline. No clean-cache fallback exists.

## Telemetry

When work started but did not finish, a running supervisor reaps the child, sends the request number with status 504 (killed) or 503 (crashed), then closes. Neither status can release content, because only an exact 200 allows. The proxy counts the report even if the client has already left. A lost report never changes a verdict or frees a permit early.

Each engine has the counters below in the SIGUSR1 sample, under `yara_slot` and `clam_slot`. [The exporter](../bench/metrics.py) publishes them as `pylartes_yara_slot_killed_total` and so on, without tenant names.

| Name | Meaning |
|---|---|
| `unavailable` | No listener, as during a start or restart |
| `timeouts` | Scans that ended at their deadline |
| `overdue` | Requests that ended before their slot was released |
| `killed`, `crashed` | Child reaped after a deadline or cancellation, or after it failed on its own |
| `unreported` | Connection closed without an outcome, as after a refused frame or a dead supervisor |

`yara_overdue` and `clam_overdue` are gauges of slots that still hold their permits. `*_release` measures how long that lasts. `*_recovery` runs from a failure to the next completed scan, so it includes time without traffic. A reload resets it, so a failure repaired by publishing a new generation is missing. Alert if an overdue gauge stays above zero for longer than a restart takes.

The proxy cannot see restarts. Read `NRestarts` from systemd. The supervisor logs `slot ready pid=N startup_ms=M` and `slot invalidated reason=killed` or `reason=crashed`. If the supervisor itself is killed, its socket file stays until systemd recreates the runtime directory.

## Tests

Lab stress command after the release loopback build: `python3 tests/workers.py --clamd --stress`. Use `python3 benches/slots.py` for diagnostic v2 cells comparing supervised and same-binary lab controls. Include proxy, supervisor and worker resources separately. Do not add AV worker CPU twice. The AV daemon field and the worker field refer to the same process over different time intervals.

An optional Linux resource test runs as an unprivileged user under a delegated cgroup v2 slice with CPU, memory, swap and PID controllers. Run `python3 tests/slot_cgroup.py --disposable` with the lab binary and clamd. It creates a temporary sibling group, moves only its own slot processes, checks PID exhaustion, applies a 128 MiB lab cap, one CPU and 64 PIDs, then checks group emptiness after normal shutdown and forced supervisor death with a stopped child. Pass the path of a `--no-default-features` build as a second argument to also check that it refuses a shared identity or any missing ceiling, clears the child environment and ignores foreign peers. It never writes controller settings on an existing group. The small synthetic database is not representative of production memory requirements.
