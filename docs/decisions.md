# Architecture decisions

## ADR 001 · Rust reference, Blood isolated · accepted

| Decision factor | Rust reference | Blood 0.0.26 experiment |
|---|---|---|
| Toolchain evidence | rustc 1.100.1, Cargo lockfile | verified Linux x86-64 release, compiler 9278c48e, store 33f2e756, Clang 18.1.3. Generated sample passed test, run and native build |
| Networking | Tokio readiness, bounded HTTP/1.1 with httparse | installed std.sys.Net lists listen, accept_nonblocking, connect_start/finish, recv_upto, send_vectored2 and sendfile. std.sys.Unix lists listen, connect, pair and peer |
| Concurrency | bounded tasks and blocking jobs | scoped fork/join, PoolTasks, race, timeout, cancellation and bounded channels. Blocking calls can delay joins |
| Integration | native YARA-X, clamd protocol | C ABI imports via extern service, explicit symbol grants, exports and static/shared libraries. Safe scanner bindings and reliable cancellation unproven |
| OS | Linux reference. Unix daemon transport requires a separate adapter elsewhere | Linux x86-64 and arm64, Apple Silicon macOS 15+, experimental Windows x86-64. Only Linux x86-64 exercised here |
| TLS and stability | [rustls](https://docs.rs/rustls/latest/rustls/client/struct.ClientConfig.html), keep verification enabled | [upstream warning](https://github.com/anomalyco/blood) on ownership gaps, unaudited crypto and TLS, breaking changes. Production TLS excluded |
| Performance | baseline candidate | no speed assumption. Same input bytes and result checks required |

Evidence from the [language site](https://blood-lang.org/), [release](https://github.com/anomalyco/blood/releases/tag/v0.0.26), bundled share/skill/SKILL.md, compiler guides for concurrency and FFI, and installed service signatures. No Blood code, runtime, build steps or FFI in the proxy. Promotion requires differential and fuzz parity, reproducible tail and resource wins including boundary costs, security review, supported platforms, release and rollback ownership.

## ADR 002 · Strict framing and policy before work · accepted

Use Tokio and httparse for a deliberately small HTTP/1.1 subset with direct visibility into duplicate framing fields. Require fixed lengths for bodies in the first milestone. This gives up chunked and HTTP/2 compatibility. Re-evaluate Hyper with equivalent raw framing checks before widening support. Prefer connection-local reuse with one in-flight request over shared pools until isolation and latency are measured. Use the portable Tokio driver. Linux-specific experiments remain separate.

## ADR 003 · Hold mandatory bytes · accepted

Deny on insufficient capacity or incomplete verification. A bounded in-memory object simplifies ownership and prevents partial delivery. No speculative streaming, spill or AV cache. Accept reduced file-size coverage in exchange for enforceable limits. No TLS inspection without explicit matching scope and pre-provisioned key.

## ADR 004 · Immutable policy and trusted rules · accepted

Compile a restricted rule language at startup and reload. Atomically publish valid snapshots and keep secrets out of telemetry. ADR 006 supersedes the original practice of retaining old policies throughout a session. Full YARA source and remote administration are deferred pending isolation and validation evidence.

## ADR 005 · Evidence before specialization · accepted

Keep experimental builds separate from public egress. Loopback fixtures may address only a reserved synthetic host and loopback. Preserve auth and certificate verification. No CPU pinning, io_uring or bespoke allocator in the reference path without isolated before/after data.

## Phase 2 decisions

* [ADR 006 · Framing, retirement and TLS trust](adr/006-framing-reload-and-trust.md)
* [ADR 007 · Measured buffers and scanner probes](adr/007-measured-buffers-and-probes.md)
