# ADR 013 · Enforceable scanner lifetimes

**Approved for M0 implementation. Partial validation.** Scope is static inspection on Linux. ADR 010 concerns a different, future workload.

The [slot contract](../scanner-slots.md) describes the implemented one-worker service, private foreground clamd, Unix protocol and migration. Local tests used owned processes and synthetic rules. The service-manager sandbox, live group limits, group evacuation after faults, production signatures and isolated host resource tests remain release requirements. The owner accepted externally shared clamd for preview only. Required isolation, the default, rejects it. In-process YARA remains a lab control.

## Context before the change

[Pipeline::yara](../../src/scan.rs#L289) moves an owned byte reservation, scan permit and rules into a Tokio blocking job. The caller can time out while the job still runs. YARA-X has its own timeout but shares memory and CPU with the proxy. Runtime shutdown limits the wait. It cannot independently kill that job. The process holds tenant credentials and TLS keys.

[Pipeline::inspect](../../src/scan.rs#L332) uses fresh Unix connections to an operator's clamd. Dropping them ends the proxy's wait. There is no cancellation acknowledgement or job-specific kill handle. A client permit can be reused before daemon work has drained. The concurrent timeout test demonstrates this distinction with held INSTREAM handlers. It does not establish how long a particular clamd keeps scanning. Queue and service timeouts apply separately per engine. Session and exchange timeouts can fire first.

## Approved design

Start the supervisor's monotonic timer before accepting payload bytes. Clamp the submitted deadline to a local maximum and enforce it without proxy heartbeats or a responsive Tokio runtime. Treat control-channel loss as cancellation. Never prolong a lease on reconnect.

Bind each worker lifetime to one tenant and rules/signature generation. Tear down, reap and cold-start a clean worker before reassignment. Never carry payload, rule, cache or scratch state into a new tenant. A draining generation still consumes its tenant and global slots.

Adopt a small, prestarted, supervised pool with one outstanding object per worker. Use a trusted local supervisor outside the proxy's resource group. For YARA use a separate executable loading approved versioned rules at startup. For AV assign one private clamd instance per independently terminable slot, retaining the current probe, INSTREAM and post-verdict version checks. Keep externally shared clamd as preview-only, as the owner accepted, and reject it under required isolation. Never signal an operator's shared daemon.

* Give workers separate identities, no egress, no proxy credentials, no writable persistent storage, private bounded scratch space, and cgroup v2 memory, CPU and PID ceilings. Budget aggregate memory including duplicated signature databases, rule reloads and IPC copies before admitting slots. CPU quota limits rate. A supervisor clock bounds elapsed time.
* Use private authenticated Unix peers, bounded length framing and a single pending request per channel. Bind each reply to the tenant, generation, request, engine and rule or signature version. Reject oversized, stale, late, malformed or extra replies. Keep bodies held until every mandatory verdict and final generation check. Never cache failures or AV verdicts.
* Bound queueing by the smaller of remaining request time and queue budget. Carry the absolute deadline through dispatch and IPC. On cancel, expiry, crash, disconnect or retirement, invalidate the job first. Return an empty 503 on unavailable capacity or worker failure, 504 on deadline when writable, otherwise close. Never retry as passthrough.
* If work may still be running, kill only the owned worker group, reap it and verify the group is empty before reusing capacity. Keep stalled slots quarantined on failure to reap. Release proxy bytes when all local owners drop. Never free worker accounting based only on client EOF. Rate-limit restarts and admit replacements only after exact readiness and version checks. On supervisor failure stop admission and have the service manager reclaim the subtree.
* Expose bounded counters for waiters, active, overdue, killed, reaped, quarantined and recovering slots. Record peak group memory and CPU time, without payloads, bearer material or keys.

## Alternatives and consequences

Existing blocking tasks have the lowest IPC cost but no independent termination. A single shared clamd group bounds aggregate use yet killing it interrupts unrelated jobs. Spawning per object duplicates startup and database loading. A warm single-job pool pays serialization, resident memory and restart costs in exchange for a clear kill boundary. Test cold restart, steady-state tails and capacity loss before choosing slot counts. Reject unsupported platform or supervisor configuration for a required hard-isolation profile.

## Acceptance

On disposable Linux workers inject a non-returning job, stopped process, crash before and after submission, lost reply, memory pressure, simultaneous deadlines, failed startup and supervisor exit. Repeat at least 100 cycles across two tenants with cancellation, reload and shutdown. Require zero early bytes, stale verdicts, orphan processes or accounting leaks. Verify cancellation initiates reclamation within the configured deadline, quarantine lasts until confirmed exit, and a healthy replacement accepts clean fixtures and blocks positives. Check the parent remains responsive within budget. Compare paired latency, queue time, RSS and throughput against the existing profile. Approval alone does not pass these tests.
