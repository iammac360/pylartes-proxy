# ADR 010 · Out-of-Process Isolated Behavioural Analysis Workers

Status: **Proposed** (requires owner approval before M5 implementation; blocked on M0, M3, and M4).

## Context

Static signatures and format heuristics cannot detect all obfuscated or novel threats, motivating optional dynamic behavioural analysis in M5. Executing untrusted binary or script samples carries extreme risk: arbitrary code execution, kernel/sandbox escape attempts, resource exhaustion, lateral network scanning, and compromise of proxy TLS keys or tenant secrets.

## Decision

* Execute dynamic behavioural analysis **exclusively inside dedicated out-of-process sandboxed workers** (ephemeral microVMs or heavily confined Linux namespaces with seccomp-BPF, read-only rootfs, bounded ephemeral `tmpfs`, and unprivileged UIDs)—never inside the proxy binary or proxy container.
* Enforce **zero access** from behavioural workers to proxy configuration, tenant bearer digests, TLS inspection leaf private keys, CA materials, or host network interfaces.
* Deny outbound network access by default (any simulated network telemetry occurs strictly inside an isolated sinkhole namespace with zero host/Internet egress).
* Enforce bounded submission queues, hard wall-clock/CPU/memory/disk quotas, clean per-sample environment destruction/recycling, and deterministic terminal-state tracking (`CLEAN`, `MALICIOUS`, `SUSPICIOUS`, `TIMEOUT`, `ERROR`, `REJECTED`).
* Separate synchronous hold-before-release (only for explicitly configured high-assurance routes with matching client deadlines) from asynchronous post-delivery analysis so multi-second sample execution never stalls Tokio network workers.

## Consequences

* Worker crashes, OOM kills, or fork bombs are completely isolated from the proxy data plane.
* Dynamic analysis introduces substantial operational complexity and dedicated compute cost; it remains strictly opt-in and disabled by default.
* Independent security review of the sandbox confinement mechanism is a mandatory exit gate before production M5 deployment.
