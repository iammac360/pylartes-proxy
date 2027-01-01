# ADR 016 · Per-job scanner custody

**Approved for controlled M0 implementation only, 2027-01-02.** M0 stays NO-GO. No M1 or production authorization.

## Context

[ADR 013](013-bounded-scanner-workers.md) assumes a live slot supervisor. Kernel cleanup can close its socket before the worker exits. An idle report, timeout, PID lookup or disconnected socket cannot return a reservation. A worker pidfd alone misses descendants. A group path can be replaced. Require both process and pinned subtree evidence.

## Decision

Use one supervisor and worker lifetime per scan. Supersede warm reuse for this controlled profile. Give a separate unprivileged custodian just one tenant and engine, shared across that slot's successive jobs. This confines routine failures to the reservation and avoids a launcher with host identity-changing privileges. The trusted lab account is shared. A process filter limits direct signaling from the children. This does not establish cross-tenant availability under account compromise. Keep a single physical reservation per shard, with a stable operator-provisioned directory and exclusive lock. Bind it to one proxy process. Pin scanner assignments across reloads. Start no work until durable reservation and authenticated authorization. Keep bytes and verdicts on a separate direct proxy-to-supervisor channel.

Use a fresh limited Linux cgroup v2 leaf, child process handles and successful waits on every launched child. The trusted launcher joins the leaf before executing either child. Close further launches, terminate the subtree, confirm both children reaped and read the original group's empty status before recording completion and returning capacity. Keep uncertain work charged across cancellation and restart. Require independent operator evidence of a fenced host restart for lost custody. Never restore by elapsed time or a changed boot ID alone.

## Consequences

This Linux loopback experiment uses the existing lab feature and synthetic signatures. A new isolation value selects it explicitly. Preserve the existing profiles for compatibility and comparisons. They do not meet this invariant. Physical provisioning, kernel delegation, secret isolation, restarts and cold-start cost require target validation. Failures need active investigation and recovery. Unresolved capacity loss is an incident. See the [runbook](../../deploy/m0/README.md).
