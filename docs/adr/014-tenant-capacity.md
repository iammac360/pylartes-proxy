# ADR 014 · Tenant capacity and bounded service

**Approved for M0 and implemented with explicit reservations.** The [tenant contract](../tenant-capacity.md) describes configuration, admission order and the limits of the guarantee. Two choices go beyond the text below. Required isolation rejects several tenants without reservations, so the shared behaviour cannot be deployed by omission. Preview keeps it. Borrowing and deficit round robin remain unimplemented. [ADR 015](015-pre-authentication-backpressure.md) adds an optional bounded queue before authentication.

## Context before the change

Function names refer to commit `837683c`.

`Admission` limits live sockets before authentication. `Server::start` takes a global request permit before selecting a tenant. `Snapshot::select` authenticates the bearer digest and checks the destination tuple. Persistent traffic stays bound to this tenant and route. `Pipeline` has a single byte budget and a global active and waiter pool per engine. A partial body reserves its declared length. FIFO admission among requests does not bound the number of requests one tenant places ahead of another.

## Approved design

Keep a process-lifetime ledger outside immutable snapshots. Validate the union of old and new reservations before publishing. Reuse entries for unchanged tenant IDs. Tombstone removals until all old permits and workers have drained. Reject conflicting or overcommitted identity updates and retain the current snapshot. Fence and reap old workers before issuing leases after a restart.

First offer explicit non-borrowing reservations for deployments requiring guaranteed capacity. Keep all global ceilings. Reject configurations whose guarantees cannot fit. Require positive capacity per participating tenant and engine, including enough bytes for one maximum eligible object. Where this is too costly, place tenants in independently budgeted instances. A shared single slot cannot provide simultaneous reserved service to two tenants.

1. Reserve a small separate unauthenticated admission budget with a short header deadline. Transfer into tenant connection and request accounting only after authentication. Release probation permits immediately. Deny overload before DNS, upstream dialing or body allocation. Bound slow clients separately at trusted ingress. Tenant guarantees begin after authentication. Anonymous connection floods need upstream admission controls.
2. Key quota ownership on a stable operator tenant ID, never on request headers, socket address, token, policy version or route. Carry it through CONNECT, TLS, DNS and both transfer directions. Keep global accounting and per-tenant caps on sessions, requests, DNS, handshakes, retained bytes, active workers and waiters. Use nonblocking admission or rollback on partial reservation. Never hold one engine's slot waiting on another.
3. Within each reservation use bounded FIFO per engine with deadline expiry and immediate cancellation removal. Reject excess with empty 503 before committing, otherwise close. Retain occupancy for detached work until its real owner exits per [ADR 013](013-bounded-scanner-workers.md). Charge no retry priority. Reserve the same capacity across overlapping generations. Credential rotation must not grant extra slots. Retired traffic must pass the existing generation checks.
4. Record aggregate occupancy, queue deadline failures and rejection reasons. Provide bounded operator-only per-tenant snapshots for configured identities. Exclude user-supplied labels and secrets. Preserve verdict and socket isolation.

## Alternatives and consequences

Global FIFO permits a single busy tenant to fill the backlog. Separate instances provide stronger fault isolation but increase process and database costs. Static reservations waste idle slots but avoid a new shared scheduler. If utilization warrants borrowing, separately review deficit round robin with bounded object cost and reserved minima. Do not promise equal wall-clock throughput across unequal scan costs or contend for unreserved daemon workers.

## Acceptance

Use a deterministic clock and held scanner completions for scheduling tests. Repeat on isolated workers with a 10-minute saturation soak. Configure two equal tenants, two engine slots, one reserved slot each, one waiter each and separate maximum-object byte budgets. Record offers, admissions, completions, waits, late results, rejections and resident resources per tenant.

* Hold A at its active and waiting limits. B's first eligible request must dispatch without any completion by A. Reverse roles. Require zero denials from another tenant's exhausted reservation.
* For 100 synchronized equal-cost rounds with both queues continuously ready, require one dispatch per tenant per round and cumulative dispatch skew at most one. A waiting head must run at the first available reserved turn or expire explicitly within its queue deadline. No indefinite waiting.
* Mix slow 2 MiB partial uploads and small clean objects, held scans, disconnects, immediate retries and token/policy rotations. Assert no phantom capacity, leaked byte permits, stale deliveries or cross-tenant cache reuse. Verify over-quota work fails closed, all counters return to idle after drain and service resumes without restart.
* During the soak sample global and tenant occupancy, worker memory and queue depth. Fail on any cap breach, unexplained growth or starvation. Repeat with slow unauthenticated clients and report pre-authentication limits separately.

The [pressure tests](../../tests/security.py) still characterize shared-limit denials under preview. [Reservation tests](../../tests/tenants.py) require the opposite for the same load.
