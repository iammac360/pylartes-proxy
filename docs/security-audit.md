# Phase 2 security audit

## M0 exit findings

Independent read-only review of the validation diff, implementation, deployment settings and raw evidence found no Critical regression. Severity describes impact on the proposed enterprise deployment. An unverified control is an evidence gap. [Full evidence and dependencies](m0-exit.md).

| Severity | Observation and scope | Disposition |
|---|---|---|
| High | At `837683c`, Pipeline::yara and inspect had no independent termination boundary. Two simulated daemon handlers remained active after proxy byte reservations were released and empty 504s returned. No YARA hang or production daemon overrun was induced. | Partially resolved. [ADR 013](adr/013-bounded-scanner-workers.md) is implemented in [worker.rs](../src/worker.rs) and [Context::supervised](../src/scan.rs#L252). A child is killed and reaped at its deadline before its permit returns. The live unit passed on a hosted runner. The target system and production signatures are untested. Preview still accepts a shared daemon without this boundary. |
| High | At `837683c`, Pool::enter and transfer allowed a single tenant to exhaust the global scanner or byte budget. Both roles reproduced queue denials with one slot. A stalled upload held all 2 MiB and excluded a second tenant. Connection and request admission preceded identity binding. | Partially resolved. [ADR 014](adr/014-tenant-capacity.md) reservations in [capacity.rs](../src/capacity.rs) are mandatory for several tenants under required isolation. Requests are charged after authentication. Anonymous sockets have a separate shared budget, so a flood can still [block every new connection](adr/015-pre-authentication-backpressure.md). CPU and bandwidth remain shared. Preview without `reserve` keeps the original exposure. |
| High | [Runtime probe](../tests/container.sh) lacked live Docker evidence. A denied destination cannot establish allowed DNS, TLS trust, mounted-secret rotation or scanner health. | Partially resolved. Controlled DNS, TLS and a YARA slot passed in a [hosted run](m0-exit.md#hosted-run-on-cf131fa). Mounted-secret rotation and a ClamAV slot still need the [runtime runbook](m0-exit.md#container-runbook). |
| Medium | The first concurrent deadline test observed only complete origin requests. The initial capture wrapper could benchmark a stale artifact under an alternate Cargo target directory. | Addressed by a raw socket EOF check after handler joins and by matching Cargo's executable record to the harness path. |
| Medium | At `837683c`, Server::gauges exposed active connections but no scanner queue depth. Matrix reports do not preserve live connection observations. | Resolved in code. [Gauges](../src/proxy.rs#L68) and the per-tenant sample report occupancy, waiters, queue time, refusals and expiry. Killed, crashed and overdue children are [counted](scanner-slots.md#telemetry). The [text exporter](../bench/metrics.py) publishes totals without tenant names. Collection, alerts and overhead on dedicated hardware remain open. |
| Medium | [Dedicated CI](../.github/workflows/performance.yml#L59) compares a short ref name. [Release signing](../.github/workflows/release.yml#L84) depends on local validation without an explicit exact-SHA hosted security and container dependency. | Main-only environment policies are an additional control. Require a full branch ref and verify green exact-SHA jobs before signing. No signing or settings changes made. |

The rows marked partially resolved were updated on 2027-01-01. [Evidence and open items](m0-exit.md#scanner-and-tenant-isolation--2027-01-01). Tables further down describe earlier states of the tree.

## Inventory before edits · 2026-12-30

This review started from an uncommitted tree with no Git base. The [original run](../bench/results/phase2/original.json) records the source and manifest digest. We preserved the original executable locally for controlled reruns. This is an engineering review of the supplied code and local fixtures, without a production deployment.

| Entry point | Reachable components and dependencies | Boundary |
|---|---|---|
| Cargo root binary, src/main.rs | Tokio 1.55.1 → proxy → httparse 1.10.1 and memchr, policy → serde/TOML and ipnet, arc-swap 1.9.5 → snapshots | Loopback TCP, private operator files, signals |
| Proxy CONNECT | tokio-rustls 0.26.6 → rustls 0.23.49 → AWS-LC and webpki, webpki-roots 1.0.12 | Either raw relay or static leaf with exact SNI, verified origin |
| Policy → scan | SHA-256 and subtle for token digests, SHA-256 for cache, YARA-X 1.25.0 → Wasmtime/Cranelift, Tokio UnixStream → external clamd | Tenant-selected rules, in-process execution, trusted local daemon |
| Metrics | atomics → bounded stderr channel, SIGUSR1 → serde_json, optional stats_alloc | No admin listener or Prometheus endpoint. The reported Prometheus capability was absent |
| Rust tests | inline modules and tests/default.rs, proptest 1.12.0 | Example config and synthetic input |
| Separate fuzz workspace | fuzz/fuzz_targets/framing.rs → libfuzzer-sys and imported HTTP module | No production linkage to fuzz runtime |
| Python entry points | bench/check.py, run.py, gate.py, test_gate.py, shared lab, common and counters helpers | Ephemeral origins, local CA keys, simulated faults, optional clamd, Linux perf |
| Blood experiment | experiments/blood/run.py → C driver main → either rustc cdylib or Blood exported kernel | No path to proxy. Driver assumes a trusted library path, Linux x86-64 and glibc |
| Container | Two digest-pinned images, normal release binary, UID/GID 65532 | No lab features, config, private keys or daemon included |

Cargo metadata showed a single application package, one executable and one integration test target. The fuzz workspace has its own lockfile. Recreate the full graph with `cargo tree --all-features --locked` and `cargo tree --manifest-path fuzz/Cargo.toml --locked`.

## Original critical paths

1. Accept into a bounded JoinSet. Capture an Arc before authentication. Parse one 16 KiB/64-field HTTP/1.1 head. Compare bearer digests, bind an exact tenant, route, protocol and port, check the complete DNS answer and dial a pinned socket. The lab replaces DNS with an origin.test loopback mapping.
2. Serialize requests on the same destination. Rebuild headers and copy exactly the declared body length. Unknown framing, transfer coding, upgrades and 1xx already failed closed. The client can pipeline, the proxy never pipelines upstream.
3. CONNECT either relays opaque bytes or requires a provisioned key and explicit consent. Inspected connections verify the origin before sending 200, then terminate client TLS and restrict inner requests to the original host and port. There is no proxy CA signer, dynamic SAN generation, interception of mTLS, pinning workaround or shared certificate cache.
4. A streams, B classifies a bounded prefix, C and D hold each nonempty object behind byte permits. The compiler emits existence-only literals on load. A bounded blocking job creates a scanner borrowing reusable compiled rules. An optional FIFO cache belongs to one route in one snapshot. D always invokes clamd after required YARA checks. No AV result is cached. Negative YARA never overrides an AV requirement.
5. The initial daemon adapter uses one Unix socket per PING, VERSION and INSTREAM. Caller deadlines drop I/O futures. Running CPU jobs own their permits. The original shutdown drains network tasks for three seconds, then drops the runtime, which can still wait for blocking work.

## Prioritized findings at intake

| Priority and severity | Observation | Missing protection or evidence |
|---|---|---|
| P0 high | Snapshot captured on accept survives a successful replacement. Old keep-alives explicitly continued using clean cache entries in the test. A second update could be blocked by an idle session | Revoke new exchanges on old sockets and bound draining generations |
| P0 high | A reused origin could have extra bytes after a fixed-length or bodyless response. No read-ahead or idle-origin check | Reject unsolicited framing and terminate the pair |
| P0 high | clamd accepted the first NUL-delimited clean reply even with trailing data. Database version was checked only before scanning | Enforce a single bounded reply and fence clean scans against version changes |
| P0 high | Static inspection leaf name and key were checked, local chain and validity were not independently verified. Upstream TLS session resumption was enabled | Verify both chains, expiration, SAN and key. Test failure without any fallback |
| P0 medium | Invalid percent escapes and ambiguous field aliases could be forwarded. A 205 could carry content. The slice parser and socket reader differed on lone LF | Tighten the restricted grammar and compare with an independent parser |
| P0 medium | Certificate files were not size bounded. Scanner jobs retained resources after caller timeout. DNS jobs could delay termination | Bound file input and shutdown. Check admission and post-cancel capacity |
| P1 medium | PING, VERSION, scan, scanner construction and payload hashing were repeated. No component distributions, explicit bypass counter or scanner failure breakdown | Measure before changing work or caching |
| P1 medium | Single-threaded generator contention, small tails, one literal and a tiny test database | Separate client and proxy observations. Do not infer capacity or efficacy |
| P2 medium | CI lacked fuzz corpus replay, a normal container build check and most negative TLS tests | Add gates and keep runtime evidence separate from static checks |

The original ten unit tests and one process test passed, as did both integration modes, both dependency audits, 200,000 framing fuzz runs and five paired language workloads. The fuzz invariant originally reparsed output with the same library. No expiration, rotation, early EOF, scanner version transition or independent parser oracle was exercised. The original warmed benchmark subtracted paired direct measurements and used a separate closed-loop throughput phase. The 32-client row's paired latency was still serial.

## Remediation and residual risk

| Area | Implemented control | Regression evidence and remaining risk |
|---|---|---|
| HTTP, high | Strict CRLF, target character and percent-triplet checks, single Host, no field-name underscores, explicit CONNECT port and no length, one decimal length, 205 requires zero, no reuse after HEAD/204/205/304. Reject buffered surplus and watch idle upstream reads before accepting another head | [Stable corpus, read splits and properties](../tests/framing.rs), [h11 and wire fixtures](../tests/security.py). Serialized pipeline only. Deliberately unsupported syntax is denied. A malicious origin can still choose the content of a later response. No shared pool |
| Authorization and tenant state, high | Retirement notification on successful swap closes idle and opaque sessions. Check old generation before new work, cache returns and each release. Reauthenticate plain requests and keep inspected requests bound to CONNECT. Fail candidate validation before publication | Neighbor tenant with a conflicting rule, changed digest, policy denial, stale session, tunnel and in-flight scan revocation, rule rollback and [busy publication](../bench/results/phase2/reload.json). A check immediately before a write cannot recall already admitted bytes. No tenant fairness |
| TLS, high | Separate inspection root and origin roots. WebPKI at candidate validation and before upstream handshake. SNI-gated static resolver, key matching, verified origin before CONNECT success, no plaintext errors afterwards, no resumption or 0-RTT path | Expired origin and leaf, incorrect SAN, other CA, wrong key, missing files/consent, wrong SNI, h2-only client, concurrent handshakes and leaf rotation. No intercepted client certificates, dynamic generation, CRL/OCSP policy or verification of client trust provisioning |
| Inspection, high | Hold exactly the declared bytes under a permit on C/D. Reject unsupported representations, transfer encoding, range requests, known archive headers and signatures. Require PING, pinned versions around INSTREAM and exact bounded single-frame clean result. Deny timeouts and errors | Truncated upload/download, malformed headers and scanner replies, blocked and allowed uploads, real daemon test signatures, version transition, unavailable scanner, saturation, expiry and recovery. A dedicated interruption fixture checks real daemon loss during INSTREAM. Production signatures and crashes after submission of the final chunk remain untested |
| Resource bounds, medium | Listener backlog requested at min(connections, 1024), task and request caps, fixed header limits, gated DNS and TLS, owned body and CPU permits, finite admission and service deadlines, bounded config and PEM reads, no payload spill. Network drain 3 s, telemetry drain up to 200 ms, runtime shutdown wait 1 s | Slow clients and upstream, byte pressure, held scan, cancellation, overload and graceful termination. System resolver and blocking workers can outlive a caller. No kernel memory or hard CPU isolation. Storage failure of a payload spool is inapplicable. Host OOM, log disk exhaustion and long soak remain open |
| Observability, medium | Bounded event worker, explicit opaque decisions, reload failures, counters, gauges and fixed duration histograms. Local [text exporter](../bench/metrics.py) only | Verify buckets, scan timeouts and token absence. Logs include configured tenant, class, rule ID and config digest. Keep logs private. Dropped records are counted, durability and remote export remain external |
| Release, medium | Hash-pinned independent parser, stable corpus replay, two lockfile audits, Docker validation target and explicit allocation comparison | Local gates in [results](phase2-results.md). Hosted and dedicated jobs have yet to run here. The local Docker engine was unreachable |

The protocol reference is [RFC 9112, message body length](https://www.rfc-editor.org/rfc/rfc9112.html#section-6.3) and [RFC 9110, status semantics](https://www.rfc-editor.org/rfc/rfc9110.html#section-15). This proxy intentionally accepts a narrower grammar. No declaration of full HTTP/1.1 conformance follows from differential agreement. The scanner uses [clamd's command framing](https://docs.clamav.net/manual/Usage/ClamdProtocol.html) and [YARA-X scanner controls](https://docs.rs/yara-x/1.25.0/yara_x/struct.Scanner.html).

## Follow-up validation · 2026-12-31

The M0 follow-up on Pylartes adds local fault injection and measurement checks. It leaves the shipping trust boundaries, scanner policy and release binary unchanged.

| Boundary exercised | Observed result |
|---|---|
| [Interrupted INSTREAM](../bench/check.py) | A private Unix relay passed PING and VERSION to a real clamd 1.5.5 and withheld the zero terminator after forwarding a test upload. The Linux socket queue drained before the harness stopped its own daemon. The outstanding request returned an empty 503. The origin recorded no upload. After validated replacement the single slot allowed clean data and blocked the test signature. This exercises transport loss before a verdict. It does not prove which internal scanner instruction was running |
| [One committed response](../tests/security.py) | A truncated class A body followed by a queued client request produced one partial response, no appended status and only one origin request. An interrupted 8 MiB class C write held the entire byte budget after the verdict. A concurrent request received 503. Disconnect returned the permits and the next positive fixture still blocked |
| [TLS failure and capacity](../tests/security.py) | An unfinished downstream handshake held the only slot. A second attempt returned 503. A fatal alert after CONNECT released the slot without plaintext HTTP or opaque fallback. The next verified request succeeded |
| [Rotation](../tests/security.py) | Six invalid inspection roots left the existing session usable. Six valid replacements changed the provisioned leaf, root and cached tenant credential. Old connections closed, the old client root failed verification and the stale token received 407. The matching client root and new token worked |
| [Benchmark evidence](../bench/test_gate.py) | Synthetic reports passed comparison with 150,000 of 200,000 completions, non-finite throughput, missing rejection counts or a changed payload size. The gate now requires equal repetition counts, payload sizes and sample counts, complete load results, explicit zero failure counters, ordered percentiles, finite metrics and matching scan or cache coverage |

### Remaining release blockers

The operator must constrain socket ownership, scanner limits, daemon update provenance and egress. A clamd version string cannot attest to database freshness, equal-version replacement or a change and rollback during one scan. A global byte semaphore covers retained payloads, excluding TLS state, compiler memory and native heaps. The literal rule format and timeouts constrain cost without guaranteeing hard preemption. Plaintext bearer transport is appropriate only inside a protected local namespace. Opaque CONNECT authorizes a destination socket and cannot enforce an inner virtual host. Encrypted, disguised, nested or reconstructed content remains outside the detection guarantee. Treat the two synthetic NDB signatures as transport and verdict fixtures only.
