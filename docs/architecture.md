# Pylartes architecture · Phase 2

Review updated 2027-01-01. The [audit](security-audit.md) maps these boundaries to code. [Delivery gates](roadmap.md) and the [measurement contract](performance.md) separate the first executable subset from future capabilities.

## Trust and execution boundaries

```mermaid
flowchart LR
  C[Client on protected ingress] --> G[Connection and header limits]
  G --> I[Proxy authentication → tenant]
  I --> P[Immutable policy lookup]
  P -->|default deny| X[Reject and audit]
  P -->|allowed host and port| N[Validate entire DNS answer and pin socket]
  N -->|A HTTP| H[Stream framed messages]
  N -->|A CONNECT| T[Opaque byte relay]
  N -->|consented inspection| S[rustls client and server]
  S -->|pinned origin and inner Host| M[HTTP metadata]
  N -->|B through D HTTP| M
  M --> F[Bounded classification and admission]
  F -->|strict unknown or exhausted| X
  F -->|requires full verdict| B[Hold body under byte permit]
  B --> V{Equivalent cached verdict?}
  V -->|miss| Y[Tenant YARA-X slot]
  V -->|AV only| D[Tenant clamd slot over Unix socket]
  Y -->|AV required| D
  V -->|hit| J[Final decision]
  Y --> J
  D --> J
  F -->|prefix sufficient| J
  J -->|allow| H
  J -->|deny or incomplete| X
  H --> O[Other endpoint]
  T --> O
  R[Offline rule and configuration validation] --> A[Atomic snapshot and rollback]
  A --> P
  A --> Y
  A -->|retire older sessions and caches| X
  P -. counters .-> E[Bounded audit and metrics export]
  J -. verdict and timings .-> E
  X -. reason .-> E
```

Ingress remains loopback only. Deploy as a non-root sidecar, one instance per trust boundary. Protect client-to-proxy traffic outside that boundary with mutually authenticated transport. No remote admin listener. A trusted operator owns config, allowlists, rules and secret files. Bind credentials to tenants server-side. Never trust client identity headers. Look up an exact canonical DNS name, protocol and port **before** DNS. Reject mixed public/private answers including mapped addresses. Dial a vetted numeric endpoint directly, retain the original hostname for TLS verification. Use an egress firewall too. Enforce allowed destinations on every request and constrain connection reuse to the same tenant and route.

### Framing, rotation and cancellation

The HTTP parser is httparse with a restrictive framing policy described by [ADR 006](adr/006-framing-reload-and-trust.md). Read CRLF-delimited heads up to 16 KiB and 64 fields. Process one exchange at a time per client. Reject unsolicited buffered response bytes and monitor the idle origin before sending another request. Bodyless responses and resets force close. Errors after committing a hop can only close that stream. The data plane never buffers an entire tunnel. The [M0 transition tests](security-audit.md#follow-up-validation--2026-12-31) exercise a truncated response with a queued request, cancellation after a verdict and a fatal alert after CONNECT.

Accept only a fully checked candidate with unchanged listener and limits. Atomically swap it and notify retired sessions. Stop idle requests and opaque relays, reject stale cache hits, and check again before each body or header release. A release already admitted may finish. An in-flight scan keeps its scanner permits until the slot supervisor confirms that its child is idle or reaped. Defer another candidate while an old session generation drains. Separate tenants never share verdicts or upstream sockets. No background reconciliation or automatic retry occurs.

[ADR 007](adr/007-measured-buffers-and-probes.md) budgets 8 KiB upload and 32 KiB download relay buffers per opaque tunnel, 16 KiB for the inspected origin reader and 32 KiB for the plain origin reader. Session and request caps apply globally and, with [reservations](tenant-capacity.md), per tenant. The event queue holds 1,024 messages and sheds excess. Counters, byte gauges and fixed-bucket histograms are sampled locally over SIGUSR1. The exporter has no listener. Graceful exit stops admission and waits up to three seconds for network tasks, then cancels them and bounds telemetry and runtime shutdown waits.

### Decisions and inspection

* A explicitly allows streaming HTTP or opaque CONNECT. Auth, framing, byte bounds, destination policy and counters remain mandatory. No object construction for classification, hashing or scanning. CONNECT authorizes a TCP endpoint, cannot prove what protocol or virtual host the client uses beyond it, and is inappropriate for shared endpoints needing origin or content controls.
* B reads only a bounded prefix when the policy can decide from a positive identification. Treat metadata, file extensions and magic as hints. Conflicts or unknown nonempty formats block. Empty bodies carry no object. A recognizable prefix cannot establish safety of the remainder. Allow B only for classification-only requirements.
* C requires the tenant's selected YARA-X rules. D requires ClamAV plus all rules specified by the tenant. E always blocks before dialing. Unknown bytes never lower the configured minimum. No client header can select a weaker class. Both uploads and downloads must meet policy.
* Stage 1 considers destination, method, media type, declared size, suffix and policy. Stage 2 classifies magic, format and suspicious signatures. Stage 3 uses one immutable literal rule set per tenant on the required classes. Stage 4 awaits antivirus when required. Stage 5 combines results. A match blocks and an error denies release. Allow requires every applicable check. Additional scans are specified statically by class. Negative YARA alone says nothing about antivirus. Quarantine requires dedicated encrypted, access-controlled storage and retention controls. Until available it means deny without capture.
* For inspected CONNECT require explicit tenant and destination consent, a pre-provisioned matching leaf, matching SNI and inner Host, rustls with verified upstream name and trust roots, and HTTP/1.1 only. No dynamic signing key in workers. No passthrough retry on a TLS or policy failure. Restrict opaque destinations and separate keys per tenant. Require a separate inspection_ca trust bundle. Verify its chain at load and at each new association. Disable resumption on both legs. Rotate by replacing complete snapshots and retiring old sessions.
* Refuse unsupported framing, encoded or partial representations on mandatory paths. Enforce object, expanded-byte, ratio, entry, recursion and wall-clock limits in a sandbox before permitting archives or decompression. Until those protections exist reject recognized containers in inspected routes. No promise of unpacking, file reconstruction across requests or detection of disguised archives.

## YARA-X and rule publication

Use the official [Rust compiler](https://docs.rs/yara-x/1.25.0/yara_x/struct.Compiler.html) and [scanner](https://docs.rs/yara-x/1.25.0/yara_x/struct.Scanner.html). Import trusted source with a tenant namespace, revision, unique rule ID, severity, module allowlist, fixtures and performance budget. Start with a constrained literal rule format with generated conditions. Exclude raw includes, modules, empty/short atoms, wildcards, regex, large pattern sets and user expressions. For broader syntax require AST checks for atom quality, overlapping matches, loops, expensive conditions and mandatory representative and adversarial profiles. Treat compiler warnings as failures. Compile the candidate off the network runtime, scan positive and benign fixtures, check time and matches, assign a content version, then publish the exact tested artifact atomically. Never recompile per request. Retain active rules on failure. Restore the previous validated source through the same pipeline to roll back. Track matches by bounded identifiers, generation, severity, errors, duration and timeouts. Review false positives before rollout.

A scanner borrows rules and is worker-local. Hold a generation while it executes. Reuse across jobs only if measured, with no sharing of mutable scanners. Enable the profiling feature in an offline lab to attribute expensive rules. Fast scan can omit later pattern occurrences for existence-only patterns. Keep it disabled when offsets, counts or full evidence are needed. Apply input and match limits only with compatible rules. The engine timeout is cooperative. Enforce a separate caller deadline, never release a running job's permits on caller cancellation, and run production scans in a [supervised slot](scanner-slots.md) that is killed at its deadline. In-process scanning is limited to the lab build. Rules still have to come from a trusted operator.

## ClamAV

Use a separate persistent daemon per trust boundary. Required isolation accepts only a private daemon owned by a supervised slot. A shared operator daemon needs `isolation = "preview"`. Restrict Unix socket permissions. Check PING, VERSION, database readiness and freshness, daemon size limits and a known-positive health fixture operationally. A stale or untrusted database is a deployment failure. Cap active commands below daemon capacity. [INSTREAM](https://docs.clamav.net/manual/Usage/ClamdProtocol.html) uses a NUL-framed command, big-endian length chunks, zero terminator and a bounded NUL reply. Accept only an exact clean response. FOUND blocks. Unknown, oversized, missing, truncated, timeout and daemon failures deny. Use one fresh socket per command. Issue PING and VERSION together, then INSTREAM, then VERSION again on a clean response. Require a single NUL-terminated frame and EOF under one deadline. Budget two concurrent sockets per clamd slot. Future work can compare IDSESSION reuse with response ID correlation, concurrent reply draining and discard on protocol error. Compare FILDES only for pre-existing immutable spools on supported Unix hosts. Never spawn a scanner per object. Measure queue, execution, bytes, daemon CPU and peak memory separately. Configure daemon scan limits to alert on exceeded limits. Verify configuration and signatures outside the proxy too.

## Allocation, concurrency and backpressure

Prefer safe Rust, borrowed header slices, bounded reusable connection buffers, immutable shared snapshots, pre-indexed rules and one owned payload with byte accounting throughout scanning. Bound total retained data as connection buffers + admitted body bytes + worker heaps + cache + bounded telemetry. Cap concurrent generations during reload or reject additional reloads under memory pressure. No request-path regex compilation, temporary files or unbounded queues. Measure allocator calls, RSS and per-connection slope before testing arenas, fixed slabs or worker scratch reuse. Budget TLS buffers and kernel sockets separately.

| Resource | Preview control | Exhaustion |
|---|---|---|
| Network | Tokio readiness loop, bounded unauthenticated and tenant sessions, optional bounded queue before authentication, sequential requests per connection, absolute deadlines | shed connections, 503 for admitted overload, close on partial output |
| DNS | tenant and global permit retained by resolver until blocking operation exits | deny on timeout or saturation |
| TLS | handshake slots and deadlines separate from tunnel lifetime | deny and close |
| Payload | per-object hard cap, tenant and global byte budgets | 413 or deny before release |
| YARA-X | one supervised child per tenant slot, bounded tenant FIFO, deadline | 503 or 504, kill and reap before the permit returns |
| clamd | one supervised private daemon per tenant slot, bounded tenant FIFO, deadline | 503 or 504, kill and reap before the permit returns |
| Telemetry | atomics, bounded nonblocking event channel, independent consumer | count overflow, external durable audit required for regulated use |
| Configuration | serialized candidate builds outside network hot path | retain last valid state |
| Disk | zero temporary payload quota | reject spill |

Tie pending work to admitted requests. Do not enqueue a task just to wait for a connection permit. Stop reading when downstream stalls. Bound ordered shutdown, connection age and idle reads. Several tenants need explicit [non-borrowing reservations](tenant-capacity.md) under required isolation. They bound admission, not CPU or bandwidth. Export redacted counters and histograms to OpenTelemetry outside the hot path after measuring export cost. No high-cardinality request labels.

## Verdict cache

Opt in only for held bodies and deterministic rules. Key SHA-256 of exact bytes plus tenant, policy, effective inspection options, rule version, scanner engine and signature generation. A cache owned by a single immutable policy and rule snapshot supplies that context by construction. Cache complete clean verdicts only. No cross-tenant lookup, no negative-error caching, no reuse after reload. Bound entries and TTL, evict oldest first, count lookups, hits and evictions. Bypass caching for ClamAV until daemon database generation can be pinned across scan and lookup. Compare cache-off, cold misses and hit ratios at each size including hashing time. Do not hash streaming A or store payloads.

## Threat model

| Boundary and abuse | Control and residual exposure |
|---|---|
| Untrusted clients, forged identity, credential theft | private high-entropy tokens, constant-time digest comparison, exact single proxy auth, strip proxy fields, redact logs, protected ingress, retirement checks before release and at session boundaries |
| Open relay, DNS rebinding, metadata and SSRF | default deny, exact destination tuple, validate all answers with [special IPv4](https://www.iana.org/assignments/iana-ipv4-special-registry/) and [IPv6](https://www.iana.org/assignments/iana-ipv6-special-registry/) restrictions, numeric dial, no redirect following. Enforce local routes and metadata exclusions at firewall per [OWASP guidance](https://cheatsheetseries.owasp.org/cheatsheets/Server_Side_Request_Forgery_Prevention_Cheat_Sheet.html) |
| Request splitting, smuggling, cross-tenant reuse | restrictive [RFC 9112](https://datatracker.ietf.org/doc/html/rfc9112) subset, one Host, unambiguous length, reject transfer coding and upgrades, regenerate hop fields, pin tenant and route, close on errors, fuzz and differential tests |
| Malicious origins, inspection abuse | upstream name and chain verification, explicit consent, restricted key mounts, no private CA issuance, no fallback. Uninspected CONNECT remains opaque |
| Resource starvation, archive bombs and scanner faults | bounded ownership, timeouts, saturation metrics, unsupported formats denied on mandatory routes, isolated daemon with memory and CPU quotas |
| Supply chain and control plane | locked dependencies, CI tests and advisory checks, review updates and rule provenance, signed build artifacts and SBOM before release, read-only root filesystem, no capabilities, restrict egress, no unauthenticated admin API |
| Sensitive content and audit | avoid URLs, headers, payloads and secrets in diagnostics. Restrict and expire audit storage. Monitor log loss. Never log content hashes as identifiers |
