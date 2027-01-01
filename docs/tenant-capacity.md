# M0 tenant reservations · Linux preview

A reservation is a guarantee and a cap at the same time. Nothing is lent to or borrowed from another tenant, so idle capacity stays idle. [ADR 014](adr/014-tenant-capacity.md) records why.

## Configuration

`reserve` covers every tenant or none. Under `isolation = "required"`, more than one tenant without `reserve` is a configuration error. A single tenant may omit it. Under `preview`, omitting it keeps the earlier shared limits, where one tenant can exhaust the others and one stuck slot can hold several shared scanner permits.

```toml
[limits]
connections = 256
unauthenticated = 32
auth_ms = 2000

[[tenant]]
name = "red"
reserve = { connections=64, requests=32, dns=4, handshakes=4, buffered_bytes=16777216, yara=1, clam=1, waiters=4 }
```

| Field | Rule |
|---|---|
| `connections`, `requests`, `dns` | At least 1 |
| `handshakes` | At least 1 with an inspected CONNECT route |
| `buffered_bytes` | At least `limits.body_bytes` with a class C or D route, so one maximum object always fits |
| `yara`, `clam` | At least 1 for each engine a C or D route uses. Exactly 1 with a supervised slot, which runs one object at a time |
| `waiters` | Per engine, at least 1 with a class C or D route |

With a supervised slot, a second scan of the same tenant waits in its queue for at most `queue_ms`. Raise that limit, up to 1000 ms, if concurrent scans are normal.

The sum over tenants may not exceed the matching global limit. `limits.unauthenticated` plus `limits.auth_waiters` plus all `connections` may not exceed `limits.connections`. `limits.dns` may not exceed 256, because lookups share a fixed thread pool. The process file descriptor limit must cover two sockets per connection and scan, one per DNS lookup, plus 64. Startup and reload both reject a configuration that cannot honour its guarantees.

## Admission order

1. An accepted socket takes one `unauthenticated` permit and has `auth_ms` to complete its first request head. The time starts when the proxy takes the connection. While the proxy is stalled, new connections wait in the kernel and their time has not started. Without a permit it waits if `auth_waiters` is set, otherwise it closes. See [waiting before authentication](#waiting-before-authentication).
2. The bearer digest selects the tenant. Request headers, addresses, routes and policy versions never do. Malformed and unauthenticated requests charge no tenant.
3. The session takes a tenant connection permit and returns the unauthenticated one. Each request then takes a tenant request permit, before any DNS lookup, dial or body allocation.
4. DNS, handshakes, body bytes and scans each take a tenant permit and the matching global one. A refusal rolls back and returns an empty 503, or closes after a partial commitment.
5. Each engine has a bounded FIFO queue per tenant. A waiter runs at the first free slot of its own tenant or gets 503 after `queue_ms`. A request releases the YARA slot before it waits for ClamAV.

Detached work keeps its permits until it really ends. A DNS lookup holds them past the caller's timeout. An abandoned scan holds them until the slot supervisor confirms reaping, or [dies itself](scanner-slots.md#protocol-and-failures), as described in the [slot contract](scanner-slots.md#protocol-and-failures).

## Waiting before authentication

Optional and off by default, per [ADR 015](adr/015-pre-authentication-backpressure.md). It needs `reserve`.

```toml
[limits]
unauthenticated = 32
auth_ms = 2000
auth_waiters = 32
auth_queue_ms = 4000
```

Up to `auth_waiters` sockets wait in line for an `unauthenticated` permit. Each leaves after `auth_queue_ms` or `session_secs`, whichever is shorter, when its client closes or half-closes, or at shutdown. It then closes without a response. A close behind a large unread upload is not visible, so such a request may still run if a permit comes free before the deadline. A socket that finds the queue full closes at once. Waiting sockets are not read and charge no tenant. A reload does not wait for them, and they authenticate against the newest policy.

The longest regular wait is about `auth_ms` times `auth_waiters / unauthenticated`, rounded up. Set `auth_queue_ms` above it and below the clients' own timeout. More silent sockets than `unauthenticated + auth_waiters` still shut out new clients.

## Reload

Quotas belong to the tenant name and survive reloads, so a rotated token or rule set starts with whatever is already occupied. Changing a reservation, or switching between shared and reserved capacity, requires a restart. A removed tenant keeps its reservation until its sessions and detached work have drained. To replace a tenant in a fully committed configuration, remove it in one reload and add its successor in a later one. Until the drain ends the later reload is rejected and the active snapshot stays.

## Limits of the guarantee

* It starts after authentication. Every new socket uses the `unauthenticated` budget until its first request head is authenticated and admitted, including attempts by a tenant already at its connection cap. Sockets that never authenticate can fill it, and the optional queue in front of it, and shut out new connections for every tenant until `auth_ms` expires. Established sessions continue. A burst of new connections from one busy tenant has the same effect for a moment: in tests with 13 constantly reconnecting clients, budgets of 3 and, once, 8 cost the quiet tenant a connection, which closed without a response. Set `unauthenticated` above the highest number of clients that connect at once, watch its `refused` count and bound anonymous clients at trusted ingress. At that point nearly every new client is shut out, as [measured for ADR 015](adr/015-pre-authentication-backpressure.md). Limits per source address would not help, because the listener only accepts loopback clients.
* It covers admission and dispatch, not equal speed. CPU, memory bandwidth, network and the Tokio runtime remain shared. Give slot services their own CPU limits.
* Under `preview`, a shared clamd can still be occupied by one tenant after the proxy has released the permit.
* The bounded log queue is shared. A noisy tenant can displace another tenant's log events, which the global `lost` counter records. Enforcement does not depend on it.
* Freed bodies stay in allocator arenas, so resident memory rises well above the byte budget. Three 10-minute YARA soaks peaked at 60 to 65 MiB with 8 MiB budgeted. Their second halves rose by 0 to 4 MiB. Two ClamAV soaks peaked at 26 and 32 MiB and rose by 2 and 6 MiB. `MALLOC_ARENA_MAX` lowers the plateau. Longer runs are needed to rule out slow growth.
* A tenant can always exhaust its own reservation.

## Observability

The SIGUSR1 sample lists each configured tenant under `tenants` with `used`, `limit` and `refused` per resource, queue occupancy and expiry per engine, and admitted and completed requests. The `global` entry has the same shape and totals all tenants. With reservations its own `refused` counts stay zero, because refusals happen at the tenant limit. Any other value means a broken guarantee. The exception is `global.unauthenticated`, whose `refused` counts sockets closed on arrival. There `queued` counts sockets that had to wait, `expired` those that reached their deadline, `abandoned` those whose client left first, and `wait` is a histogram of all waits. Tenant names appear in this private sample only.

`denied` counts admissions refused by the tenant or the global limit. On the global row it totals all tenants and survives the removal of one. `wait` is a histogram of time in the engine queue, including waits that expired or were cancelled. `rejected` counts sessions, not requests. It includes every session with an accepted route that ended in a denial or error, such as blocked content or a kept-alive session that reached its idle deadline. Use `denied` to judge capacity. `admitted` includes each CONNECT, while `completed` leaves out the CONNECT of an inspected tunnel, so their difference is not a count of running requests.

[The exporter](../bench/metrics.py) publishes totals without tenant names. Its labels are fixed resource and engine names.

| Series | Use |
|---|---|
| `pylartes_requests_{admitted,completed}_total`, `pylartes_sessions_rejected_total` | Overall load. Rejections include scanner and later policy denials |
| `pylartes_admission_{used,limit,denied_total}` by `resource` | Occupancy, buffer reservations and exhaustion |
| `pylartes_admission_tenants_at_limit` by `resource` | How many tenants are full. The private sample names them |
| `pylartes_queue_{denied,expired}_total`, `pylartes_queue_wait_seconds` by `engine` | Scanner queue pressure |
| `pylartes_unauthenticated`, `pylartes_unauthenticated_waiting`, `pylartes_unauthenticated_{limit,waiting_limit}` | Budget and queue occupancy before authentication |
| `pylartes_unauthenticated_queued_total`, `pylartes_unauthenticated_wait_seconds` | Saturation. Sockets that had to wait, and how long |
| `pylartes_unauthenticated_{refused,expired}_total` | New clients turned away. Alert on any increase |
| `pylartes_unauthenticated_abandoned_total` | Clients that gave up while waiting |
| `pylartes_auth_timeout_total` | Sockets without a complete head within `auth_ms`, including heads read too late because the proxy stalled |

## Tests

After a loopback-lab release build run `python3 tests/tenants.py --clamd`. `python3 tests/tenants.py --soak 600` runs the 10-minute asymmetric soak and prints its evidence as JSON. Add `--clamd` to scan with ClamAV and `--queue` to use a small budget with waiters. The dispatch-order test is `continuously_ready_tenants_dispatch_once_per_round` in [capacity.rs](../src/capacity.rs).
