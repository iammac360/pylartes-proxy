# ADR 008 · WebAssembly Component Model & WIT for Untrusted Plugins

Status: **Proposed** (requires owner approval before M1 implementation; blocked on M0 completion).

## Context

Pylartes Proxy intends to support secure, cross-language user extensibility comparable to `mitmproxy` addons without sacrificing memory safety, tenant isolation, mandatory inspection enforcement, or predictable P99/P99.9 latency. Native shared libraries (`.so` / C ABI) can crash the proxy, read process memory including TLS leaf private keys, or bypass enforcement. Purely out-of-process RPC adds prohibitive IPC latency to every metadata hook.

## Decision

* Adopt the **WebAssembly Component Model** with versioned **WIT** interfaces (`pylartes:plugin@0.1.0`, see [docs/plugin-architecture.md](../plugin-architecture.md)) as the sole in-process plugin ABI for M1–M2.
* Run plugins inside a **dedicated `wasmtime::Engine` and per-plugin `Store`** completely separated from `yara-x`'s internal Wasmtime engine so plugin limits, compilation, and crashes cannot interfere with rule scanning.
* Enforce **strictly monotonic plugin decisions**: plugins may observe, annotate, mutate allowlisted non-security headers (re-validated by the core RFC 9112 parser), escalate inspection classes, require additional scans, or deny traffic—never downgrade a mandatory route class or override a core/scanner `BLOCK` or `ERROR`.
* Enforce deny-by-default capabilities, SHA-256 manifest pinning, offline AOT compilation before atomic `SIGHUP` snapshot activation, and configurable resource bounds (initial research targets: `16 MiB` per-instance linear memory, `5 ms` epoch-interrupted synchronous hook deadline, fuel limits, `<100 µs` no-op P99 overhead).
* Keep heavy native tools and multi-megabyte payload analysis outside synchronous WASM hooks via out-of-process M3/M5 scanner workers.

## Consequences

* Contributors can author plugins in Rust, Go, C/C++, Python, or TypeScript against one versioned WIT contract without exposing proxy process memory or private keys.
* Pooled WASM instances must zero or recreate linear memory across tenant boundaries to prevent cross-tenant residue.
* Initial memory (`16 MiB`), deadline (`5 ms`), and no-op overhead (`<100 µs`) numbers remain research budgets until validated by controlled M1/M2 benchmarks.
