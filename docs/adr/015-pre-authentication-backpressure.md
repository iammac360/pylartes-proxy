# ADR 015 · Waiting instead of dropping before authentication

**Status:** Proposed, 2027-01-01. Not implemented. Needs approval from the security owner, because it changes the admission behaviour approved in [ADR 014](014-tenant-capacity.md).

## Problem

Each accepted socket needs one `unauthenticated` permit until its first request head is authenticated. When none is free the proxy closes the socket at once. A scratch test on a shared host held silent sockets against a budget of 32. Each silent client reopened its socket as soon as it closed. Another client made 100 new connections, and an established session kept working.

| Silent clients | Drop, as shipped: new clients served | Wait, experiment: new clients served | Wait: median delay |
|---:|---:|---:|---:|
| 0, 16 or 31 | 100 of 100 | 100 of 100 | 1.3 ms |
| 32 | 1 of 100 | 100 of 100 | 976 ms |
| 40 | 1 of 100 | 100 of 100 | 989 ms |
| 64 | 3 of 100 | 100 of 100 | 1,990 ms |

These rows use `auth_ms = 1000`. At 250 ms dropping served 2 to 6 of 100 and waiting took 5 to 491 ms. The established session was served 100 of 100 times in every row. [Measurements](../../bench/results/m0/preauth.json) come from a shared host and [this script](../../benches/preauth.py), run once per build. The waiting build was a scratch patch and is not in the repository.

After the silent clients stopped, the shipped build served a new client within `auth_ms`. The waiting build needed up to 2 s at 64 silent clients, because it first works through the sockets already queued.

So the budget is a cliff. Fewer silent sockets than permits cost nothing. As many as the budget shut out nearly every new client, and a shorter deadline does not help much against clients that reconnect.

## Proposal

Take the permit before calling `accept`. While the budget is full, new sockets wait in the kernel's listen queue in arrival order. The delay is then roughly `auth_ms` times the number of silent sockets ahead, divided by the budget. Authentication, tenant selection and every reservation stay as they are.

## Consequences

* Recovery after a flood takes longer, as measured above.
* A flood causes delay instead of refusal. A large enough flood still fills the listen queue, bounded by `min(connections, 1024)`, and then the kernel refuses or ignores new sockets.
* The `refused` counter stops moving. A gauge or timer for a full budget must replace it, or the overload becomes invisible.
* Clients wait without an answer, so their own connect timeouts matter more.
* Shutdown and reload must not wait for a permit.

## Alternatives

* **Limits per source address.** The listener only binds loopback, so every client behind a local ingress shares one address. Such a limit has nothing to separate. It belongs in the ingress.
* **A larger budget.** Cheap and available today through configuration. It moves the cliff.
* **A shorter `auth_ms`.** Helps against slow clients, not against reconnecting ones.

## Acceptance

Repeat the table on the candidate. Add a flood beyond the listen queue, a reload and a shutdown with a full budget, and proof that established tenants keep their reservation throughout.
