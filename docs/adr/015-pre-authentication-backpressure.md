# ADR 015 · Waiting instead of dropping before authentication

**Status:** Approved conditionally for controlled M0 development, 2027-01-01. Implemented and off by default. Approval covers neither M1 nor a release. It extends the admission order of [ADR 014](014-tenant-capacity.md).

Conditions of the approval: explicit queue limits, admission deadlines, cleanup after cancellation, saturation telemetry, no unlimited waiting, unchanged connection ceilings, and unchanged authentication, tenant identity, TLS and mandatory inspection.

## Problem

Each accepted socket needs one `unauthenticated` permit until its first request head is authenticated. When none is free the proxy closes the socket at once. So the budget is a cliff. Fewer silent sockets than permits cost nothing. As many as the budget shut out nearly every new client, and a shorter `auth_ms` does not help much against clients that reconnect.

## Change from the proposal

The first draft took the permit before calling `accept`, so new sockets waited in the kernel's listen queue. Checked against the existing admission code, that fails the conditions. The proxy cannot give a socket it has not accepted a deadline, notice that its client left, or count it. The only limit would be the listen backlog.

The queue is therefore inside the proxy, after `accept`.

## Decision

1. `limits.auth_waiters` is the queue length. Zero, the default, keeps the earlier behaviour. `limits.auth_queue_ms` is the longest wait, 1 to 10,000 ms, 4,000 by default.
2. Waiting sockets count against the existing ceiling. `unauthenticated + auth_waiters` plus all reserved `connections` may not exceed `limits.connections`. Startup rejects anything else, and the file descriptor check covers them.
3. The queue needs `reserve`. Without reservations the same budget already spans the whole connection ceiling, so waiting sockets would exceed it.
4. Permits go to waiting sockets in the order in which their tasks start to wait. That follows arrival except for scheduling delays, which may let a later socket pass. With a full queue a new socket closes at once.
5. A wait ends at the first of: a free permit, a departed client, the deadline, or shutdown. The deadline is the shorter of `auth_queue_ms` and `session_secs`, counts from arrival and is checked again after a permit arrives.
6. Nothing is read, parsed, logged or answered while waiting. A waiting socket has no tenant and charges none. It then gets its own `auth_ms`, as far as `session_secs` allows, and passes the unchanged authentication, routing and inspection path.
7. The policy is loaded after the wait. A reload neither waits for queued sockets nor lets them use a retired token.
8. A client that closes or half-closes while queued is dropped, even if its request arrived in full. It may already have retried elsewhere, and serving it later could repeat the request. This is best effort. While unread data fills the receive window, as with a large upload, the close stays invisible. Such a request can still run if a permit comes free before the deadline. Operations that must not run twice need their own protection, as with any proxy.
9. Without a queue, refusals work as before. One detail changed for every configuration: the policy is loaded when the session starts, not when its socket is accepted. A reload between the two now applies to that socket instead of closing it.

## Evidence

Budget 32, `auth_ms = 1000`, 50 new connections per row, one established session. Silent clients reopen their socket as soon as it closes. [Measurements](../../bench/results/m0/preauth-queue.json) come from a shared host and [this script](../../benches/preauth.py), run once, so read them as direction only.

| Silent clients | No queue: served | 64 waiters: served | 64 waiters: median delay |
|---:|---:|---:|---:|
| 0 or 31 | 50 of 50 | 50 of 50 | 2 ms |
| 32 | 1 of 50 | 50 of 50 | 733 ms |
| 64 | 0 of 50 | 50 of 50 | 1,990 ms |
| 96 | 1 of 50 | 0 of 50 | none served |
| 128 | 1 of 50 | 0 of 50 | none served |

The established session was served every time. After the silent clients stopped, a new client was served within 0.9 s without a queue and 3.0 s with one. The queued cases ran with `connections = 128`, the others with 64, because the waiting sockets need room under the ceiling. The draft's [earlier figures](../../bench/results/m0/preauth.json) came from the discarded kernel queue.

## Consequences

* The queue moves the cliff from `unauthenticated` to `unauthenticated + auth_waiters`. It does not remove it. Anonymous floods still need limits at the trusted ingress.
* Waiting clients get no answer, so their own timeouts matter. The worst regular wait is about `auth_ms` times `auth_waiters / unauthenticated`, rounded up. Set `auth_queue_ms` above that and below the clients' timeout.
* Recovery after a flood takes longer, because the sockets already queued go first.
* Each waiting socket costs a descriptor and a small task, no body or header buffer.
* `refused` now means a full queue. `queued` counts every socket that took a place, so saturation shows before anything is refused.

## Alternatives

* **Kernel listen queue.** See above.
* **Limits per source address.** The listener only binds loopback, so every client behind a local ingress shares one address. Such a limit belongs in the ingress.
* **A larger budget.** Same descriptors, no delay. Prefer it where the extra sockets may all authenticate at once. A queue bounds that work instead.
* **Answering 503 after the wait.** More work for the proxy per anonymous socket. Refused sockets never got an answer before either.

## Acceptance

[Tenant tests](../../tests/tenants.py) cover delay instead of refusal, a full queue, the deadline, departed clients, reload with waiting clients, shutdown and rejected configurations. An established tenant is served throughout. Five protections were removed one at a time, and the matching test failed each time: departure, deadline, shutdown, policy load and the ceiling. Unit tests cover order, cleanup and a permit that arrives after the deadline. Two soaks ran with a budget of 4 and 12 waiters, see the [exit assessment](../m0-exit.md#pre-authentication-queue-and-external-review--2027-01-01). Dedicated hosts and the choice of production values remain open.
