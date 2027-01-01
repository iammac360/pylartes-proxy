# Dedicated hardware validation plan

**Status:** Ready to run, not run. No qualified host exists yet. Results from shared hosts, WSL2 or GitHub runners cannot replace it. This plan applies the [measurement contract](performance.md) to scanner slots and tenant reservations.

## 1. Qualify the host

Record everything in the private qualification file that [capture.sh](../bench/README.md#capture-package) checks, and have a second person review it.

| Item | Requirement |
|---|---|
| Hosts | One for the proxy and slots, one or more for load and origin. No other workload |
| CPU | Model, microcode, sockets, cores, SMT state, NUMA layout. At least 16 physical cores on the proxy host. Fixed frequency policy |
| Memory | Size, channels and speed. Enough for one signature database per ClamAV slot plus one during a reload. No swap |
| Network | Link speed, switch path, round trip and loss between hosts |
| Kernel | Release, command line, cgroup v2 controllers, mitigations |
| Runtime | systemd version, exact commit, `Cargo.lock` digest, Rust version, production build flags, binary digest |
| Scanners | ClamAV version and `clamd.conf`. Signature database version, date, size and digest. YARA-X version and rule digest |
| Limits | Full proxy and slot configuration without credentials, `LimitNOFILE`, slot CPU, memory and PID limits |

Stop if another tenant shares the machine, the CPU frequency is not controlled, or background load exceeds 1% of a core.

## 2. Topology

The proxy only listens on loopback, so its clients connect through the trusted ingress that production will use. Measure that ingress without the proxy as the control. Run one slot service per tenant and engine from the [service template](../deploy/pylartes-slot@.service), each with its own account. Pin proxy, slots and interrupts to separate cores and record the map.

The [lab harness](../bench/run.py) runs client, origin and proxy on one host and needs the lab build. Use it for closed-loop regression only. Apart from the slot cost row, the workloads in section 3 need the production build, separate load hosts and an open-loop generator. Choosing and validating that generator is still open.

## 3. Workloads

Use two tenants A and B unless stated, with approved synthetic files or a licensed corpus. Never use customer data.

| Workload | Content and load | Answers |
|---|---|---|
| Path baseline | Class A, CONNECT, inspected TLS, YARA, ClamAV and both, at 1 KiB, 1 MiB and the largest body. 1, 8, 32 and 128 clients | Added latency and throughput |
| Scheduled arrivals | The same mix at 25, 50, 75 and 90% of measured capacity, then 120% | Tails without coordinated omission, behaviour past saturation |
| Slot cost | The same commit with slots and with in-process or shared scanning, lab build | Overhead of isolation |
| Fairness | A at 200% of its reservation, B at 50% | B's latency and refusals with and without A |
| Scanner faults | Kill, stall and out-of-memory in A's slot every 30 s | Terminations, recovery time, effect on B |
| Archive load | Nested and large archives up to the configured limits, and beyond | Scan time, memory, limit alerts |
| Connection pressure | Silent sockets below, at and above `unauthenticated` and `unauthenticated + auth_waiters`, with and without the queue | Refusals, delay and recovery before authentication |
| Slow name server | Answers delayed past the DNS timeout for A | Lookup permits held by A, effect on B |
| ClamAV soak | 24 h at 70% of capacity with faults, token rotation and at least two database updates by slot replacement | Memory growth, leaks, drift |

## 4. Method

1. Build once from the clean candidate commit. Record the digest and use that file everywhere.
2. Warm up for 5 minutes, or longer until throughput changes by less than 2% between minutes. Record startup and database loading separately.
3. Run each latency cell 7 times, alternating control and candidate. Collect at least 100,000 requests per cell and run.
4. Report medians of run-level percentiles with 95% bootstrap intervals over runs. Never merge the percentiles of different runs.
5. Count every attempt. Refused, timed out and failed requests are results, never discarded samples.
6. Collect the SIGUSR1 sample and cgroup files every 10 s, and host counters every second.

| Metric | Source |
|---|---|
| p50, p95, p99, p99.9 and requests/s | Load generator, open loop |
| CPU and memory of proxy, supervisor, child and clamd | Cgroup `cpu.stat`, `memory.current`, `memory.peak`, `memory.events` |
| Queue occupancy and wait | `yara_waiting`, `clam_waiting`, `pylartes_queue_wait_seconds` |
| Worker terminations and restarts | `*_slot_killed`, `*_slot_crashed`, `NRestarts` |
| Recovery time | `*_recovery` and the first successful scan seen by the client |
| Tenant fairness | Per-tenant rows of the private sample, B's latency ratio with and without A |
| Connection refusals | `pylartes_unauthenticated_{refused,expired,queued}_total` and client-side resets |

## 5. Acceptance

* No request reaches the origin before its verdict, and no infected fixture is delivered, in any run including faults.
* B is never refused within its reservation. The performance owner sets the allowed p99 ratio for B before the run.
* Occupancy returns to zero after each run. No tenant exceeds a limit.
* In the 24 h soak, the slope of resident memory over the last 12 h includes zero in its 95% interval, for proxy, supervisor and clamd.
* Every kill, crash and out-of-memory event recovers without manual action, within a limit the platform owner sets before the run.
* Latency meets the [budgets](performance-budget.md), or the owner accepts each miss in an ADR.

## 6. Evidence

Use the v2 schema and check each report with `python3 bench/gate.py --check REPORT`. That schema covers closed-loop cells. Keep open-loop, soak and fault results as separate raw files beside it. Each run directory holds the qualification record, configuration without credentials, raw samples, SIGUSR1 samples, cgroup and supervisor logs, generator output and `SHA256SUMS`. Keep failed and aborted runs. Store the directory read-only for at least 12 months, or as the security owner decides, and link its digest from the [exit register](m0-exit.md).

```sh
mkdir -p bench/runs
PYLARTES_DEDICATED=1 QUALIFICATION_FILE=/path/to/reviewed.json \
  sh bench/capture.sh dedicated bench/runs/NAME
(cd bench/runs/NAME && sha256sum -c SHA256SUMS)
```

Allow about one week: a day to qualify the host, two for latency cells, one for faults and fairness, one for the soak and two for review and repeats.

## Before this can start

1. Owner provides the hosts and the reviewed qualification file.
2. A production signature database and a licensed or synthetic corpus are approved.
3. An open-loop generator is chosen and checked against a known origin.
4. The slot unit passes `tests/slot_unit.py` on the same operating system.
