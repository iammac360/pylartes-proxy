# ADR 017 · Scanner identities and host budgets

**Proposed for owner review only.** No runtime, account, unit, delegation or limit change. [ADR 016](016-job-custody.md) remains a controlled lab decision. M0 is NO-GO.

## Problem

In [serve](../../deploy/m0/custodian.py) the proxy and owner share a host UID. The owner checks the proxy PID, its open pidfd and a tenant/generation/engine digest. [Slot::control](../../src/worker/custody.rs) checks the owner's UID. That digest is public routing information. A hostile unsandboxed process under this login can interfere with state, replace an endpoint or consume account resources. The data path assumes the same UID for the supervisor and owner and opens the supervisor's procfs root. Merely changing service users would break it.

The lab owner can manage the delegated parent. Children join a fresh 256 MiB, 64-task, one-CPU leaf with zero swap. The owner, part of launch and the proxy are outside it. The [existing slot unit](../../deploy/pylartes-slot@.service) is a different execution model. Independent leaf maxima can sum past any host budget. Neither logical permits nor a per-unit restart delay bounds simultaneous physical starts across processes.

## Preferred design for validation

Retain one trusted custodian and one physical slot per tenant and engine. Scope every authority to a provisioned slot. A trusted platform manager configures fixed service identities, resource envelopes and immutable inputs. No general command execution interface. Use distinct non-login host UID/GID pairs without supplementary groups or capabilities in service processes. Do not share worker identities across tenants or engines.

```mermaid
flowchart TB
  M[Platform manager and private inventory] -->|fixed mapping and ceilings| C
  M -->|policy and secrets| P[Proxy]
  F[Independent fencing authority] -->|verified restart witness| C
  subgraph S[One physical slot]
    C[Custodian and direct reaper] -->|exclusive write| L[(Durable slot state)]
    C -->|fixed role launch and wait| A
    C -->|fixed role launch and wait| B
    subgraph J[One bounded job subtree]
      A[Supervisor] <-->|private pipe or socket| B[Scanner]
    end
  end
  P <-->|control and completion only| C
  P <-->|payload and verdict| A
  C -->|lifecycle only| O[External audit]
```

| Principal | Allowed | Denied and enforcement to prove |
|---|---|---|
| Proxy | Authenticate and bind tenant, hold its policy, TLS material and byte budgets, connect to assigned control and data sockets | No state write, launch, signal, cgroup writes or witness installation. A compromised multi-tenant proxy remains trusted for routing. Use separate proxy instances for mutually hostile trust domains. |
| Custodian | Own one protected state directory and lock, authenticate pinned proxy, issue one ticket, supervise both children, kill only its job subtree, wait and audit | No proxy secrets, scanner inputs beyond launch metadata, payload protocol, Internet, host administration, sibling delegation or witness write. A compromised owner can falsify its own proof. Keep it in the trusted computing base and isolate its failure domain. |
| Supervisor | One job, private data endpoint and scanner channel, read-only slot config | No lifecycle socket, ledger, other slot, raw host filesystem, external network, signal authority or proxy credentials |
| Worker | Read-only verified engine inputs, bounded scratch, one private channel | No control plane, other tenant, general process creation, host procfs, external egress or mutable signature store |
| Platform and independent witness | Manager owns envelopes and provisioning. Separate administrator attests physical fencing using off-host records | No delegated platform API to any service. Audit provisioning, revocation and recovery outside the slot. |

A candidate launch mechanism is a manager-provisioned private user namespace per slot with mappings limited to its three service identities. A fixed, reviewed setup stage establishes the child role and joins the constrained leaf before any scanner code. It must preserve direct parentage across exec. Limit any credential transition authority to this namespace and setup stage. Drop all capability sets, set no-new-privileges and install syscall restrictions before untrusted code. Re-arm and check parent death after credential changes. Prove containment even when killed before joining, including any setup descendants. This mechanism needs a separate privilege decision and a working prototype. Reject it if it requires host capabilities, unrestricted UID changes, broad procfs access or a general privileged launcher.

Use separate mount and network namespaces, read-only minimal roots, bounded noexec scratch, disabled core dumps and no inherited descriptors except listed job channels. Test PID namespace translation before separating PID views. Retain a common trusted PID view for pidfd and peer checks until equivalent evidence is proven. Replace the procfs data rendezvous with an immutable per-job directory binding and narrowly permissioned Unix sockets. Only the supervisor may bind its data socket. Verify both peers by expected distinct UID, live pinned process, generation and ticket before sending bytes. Require a live handle through connection and reject reused PIDs, path swaps and stale descriptors. Separate health from lifecycle authority. No broad IPC group or reliance on a label supplied by a client.

The manager owns the aggregate and slot ceilings. Delegate only below one slot service, with separate management and job leaves and no processes in controller-bearing interior nodes. Follow [systemd's single-writer model](https://systemd.io/CGROUP_DELEGATION/). Protect the owner from job OOM and reserve drain resources independently. Prove restricted subtree kill and successful waits across UID changes, including stalled pre-exec children. A pidfd identifies a process but does not supply missing signal permissions. If scoped termination cannot be proven, quarantine and reject the design. Never grant host-wide kill authority.

## Admission and enforcement

Prefer a static, non-borrowing inventory per host for [ADR 014](014-tenant-capacity.md). One provisioning writer locks the inventory across proxy instances and binds host, boot, allocation, slot serial, tenant, engine, generation, immutable input digest and parent envelope. Inventory survives proxy restarts. Reject a duplicate assignment anywhere on the host. Keep the slot ledger authoritative for each execution. No new distributed issuer of completion receipts.

1. For each resource dimension compute `available = physical capacity - operating system reserve - other services - proxy - emergency reserve`. Size control, audit and recovery costs independently. Require `controls + update overlap + sum(all provisioned slot envelopes) <= scanner parent ceiling <= available`, once per dimension, with checked arithmetic and consistent units. Include retained generations, launch overhead, scratch, threads, helpers and outstanding quarantines exactly once. Do not deduct shared pages as guaranteed savings. Require a bounded parent CPU quota, memory limit, zero swap, task ceiling and storage/IO budget with supported controllers or equivalent verified containment. Check ancestor limits and effective values at provision and restart. Reject missing controls, overcommit, conflicting roots, invalid deadlines and reduced budgets that strand existing charges.
2. Each slot reserves at most one job, one supervisor and one worker. Bound workers and simultaneous scans by tenant, engine and host inventory. Reserve startup tokens per tenant within a fixed global sum, including simultaneous replacement and signature staging. Hold startup charges through verified readiness or verified teardown. Limit start rate separately with a bounded burst and backoff. Reconcile tokens after crashes before admitting. If startup throttling delays service, publish that limit separately from reserved scan concurrency.
3. Bound queued count and bytes per tenant and globally, including waiting request buffers. Keep pre-auth waiting disabled by default. Acquire existing tenant/global permits and all required start rights before granting launch. Bound waiting by the earliest deadline. Release unlaunched claims only on proven non-creation. Reject excess work before delivery. Never hold one engine while waiting for another.
4. Persist occupation before launch. Once granted, keep the execution charged through cancellation, timeout, IPC loss, manager restart or owner death. Close launch, kill the pinned subtree, verify every launched child by pidfd and wait, rule out untracked children, observe the original group empty and durably commit completion. Account for residual memory, scratch and cleanup debt before admitting replacement. Completion restores accounting only. Delivery still requires an in-deadline clean verdict.
5. Reconcile all state against the protected inventory before reopening admission. Preserve retired or unknown reservations without expiry. If the extent of uncertainty is unknown, freeze the parent. Never reinitialize a missing slot. Require verified original completion or an independently witnessed fenced restart under the [qualification plan](../m0-deployment-qualification.md). Alert immediately on exhaustion and escalate for recovery. A replacement slot cannot conceal an unresolved charge.

Export bounded counters and gauges by engine, phase and reason for actual versus reserved usage, starts, queue depth, denials, overdue drains, missing evidence, quarantines, reconciliation, health and limit events. Keep identifiers only in protected audit. Page on lost audit, owner loss, uncertain credit, OOM, exhausted capacity, repeated startup failure or controller drift. Track recovery to successful clean and blocked canaries. Health can remove a slot from routing, never certify completion.

## Alternatives and decision tests

Static partitions waste idle capacity but tolerate absence of a central scheduler. A dynamic host broker could improve utilization at the cost of durable atomic grants, fencing across restarts and a shared denial domain. A service manager launching children directly simplifies identity assignment but changes the parent and wait authority. Require equivalent per-job proof and a new review before using that model. A separate host per trust domain reduces shared-kernel exposure at higher cost. Unsupported platforms remain ineligible for this profile.

Before approval require two hostile test tenants and two proxies. Attempt foreign control, data access, signal, resource-limit change, state or socket replacement, migration, credential access and replay. Require rejection, audit and uninterrupted peer capacity. Kill each setup stage, exhaust one leaf, race two starts against the last token, reload during quarantine, duplicate inventory, exhaust all slots, restart all owners and remove controller access. Check aggregate high-water marks against the approved bounds, zero early grants, no surviving jobs after credit, no prohibited origin bytes and exactly one charge per outstanding epoch. Failure blocks deployment.
