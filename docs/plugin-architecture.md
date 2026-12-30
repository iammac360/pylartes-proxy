# Pylartes Proxy Plugin Architecture & WIT Design

**Status:** `Proposed` (Design & Specification Only — **no plugin runtime is implemented during this roadmap amendment**)  
**Target Milestones:** M1 (Plugin SDK & Lifecycle Hooks) and M2 (Secure Plugin Runtime)  
**Related ADR:** [ADR 008 · WebAssembly Component Model & WIT for Untrusted Plugins](adr/008-wasm-component-plugin-model.md)

---

## 1. Objective & Architectural Scope

Pylartes Proxy aims to provide secure, cross-language extensibility comparable in ergonomic power to `mitmproxy` addons—enabling custom policy checks, header/metadata telemetry, tenant routing hooks, and custom verdict reactions—while preserving Pylartes Proxy's core guarantees: **memory safety, fail-closed security enforcement, strict tenant isolation, and bounded P99/P99.9 latency**.

### Runtime Evaluation: Why WebAssembly Component Model + WIT?

| Option | Isolation & Safety | Cross-Language SDK | Hot-Path Overhead | Decision |
|---|---|---|---|---|
| **WebAssembly Component Model + WIT (Wasmtime)** | Strong linear-memory sandbox, capability-only imports, fuel & epoch deadlines, zero native UB in host | First-class Rust, Go, C/C++, Python, JS/TS via WIT bindings | Low (~tens of µs for AOT-compiled pooled instances; target `<100 µs` no-op P99) | **Recommended (M1–M2)** |
| Native dynamic libraries (`.so` / C ABI) | None — single bug crashes or compromises proxy & TLS keys | C ABI only; fragile ABI stability | Lowest | **Rejected** |
| Out-of-process gRPC/UDS microservices | Strong OS process boundary | Any language | Higher IPC + serialization cost per hook | **Complementary** (used in M3/M5 for heavy AV/sandbox workers on large payloads) |

> **Isolation from YARA-X:** Although `yara-x` internally embeds Wasmtime, the M2 plugin runtime MUST run in a **separate `wasmtime::Engine` and per-plugin `Store`** with independent memory limits, fuel/epoch budgets, and compilation configuration so plugin execution and YARA-X rule evaluation cannot share state or starve each other.

---

## 2. Ten Non-Negotiable Design Principles

1. **Plugins are untrusted by default.** Every plugin executes inside a deny-by-default WebAssembly sandbox with zero implicit host OS, filesystem, clock, or network access.
2. **The core owns final security enforcement.** Plugin decisions are strictly **monotonic** with respect to mandatory security controls: a plugin may inspect, annotate, escalate an inspection class (e.g., Class A -> C), or `DENY`/`BLOCK`, but can **never** downgrade a mandatory route class or turn a core/scanner `BLOCK` or `ERROR` into `ALLOW`.
3. **Authorised metadata or bounded payload access only.** Plugins receive only sanitized, policy-authorized metadata and explicitly bounded read-only payload slices (capped by manifest + tenant policy).
4. **Zero access to CA or leaf private keys.** Private key material never crosses the host-to-guest boundary and is never mapped into plugin memory or host functions.
5. **Strict tenant isolation.** A plugin instance serves one tenant scope (or resets/zeros state between invocations); no cross-tenant shared mutable memory, cache, or secret access is permitted.
6. **No bypass of mandatory scanning.** Mandatory YARA-X, ClamAV, and multi-engine M3 checks execute regardless of plugin `ALLOW` results.
7. **Resource-bounded execution.** Every plugin invocation runs under explicit per-instance memory quotas, instruction/fuel budgets, and wall-clock epoch deadlines.
8. **Explicit failure policy outcomes.** Traps, timeouts, OOM, fuel exhaustion, or invalid ABI outputs never silently fail open; each route declares an explicit failure mode (default: **fail-closed** `DENY` on mandatory-inspection routes; optional `OBSERVE_FAIL_OPEN` permitted *only* for non-security observability hooks on explicitly configured routes).
9. **Auditable versions and actions.** Every loaded plugin is pinned by SHA-256 content digest and version; hook invocations, denials, escalations, errors, and timeouts emit redacted structured audit fields.
10. **Separate isolated workers for large payloads.** Plugins performing deep inspection on large bodies or requiring native tools must delegate via M3/M5 isolated out-of-process scanner workers rather than holding multi-megabyte buffers inside synchronous WASM hook calls.

---

## 3. Lifecycle Hooks

All nine recommended lifecycle hooks map cleanly onto Pylartes Proxy's existing connection and exchange state machine:

| Hook | Execution Point | Mutability / Decision Power | Payload Access |
|---|---|---|---|
| `on_client_connect` | After TCP accept & admission permit, before HTTP head parse | `Continue`, `Deny(status, reason)`, `Tag` | None (peer metadata only) |
| `on_tls_handshake` | After SNI/ALPN validation on consented inspected CONNECT (never receives raw keys) | `Continue`, `Deny(reason)`, `Tag` | None (sanitized TLS metadata only) |
| `on_request_headers` | After core auth, destination policy, and strict RFC 9112 parsing | `Continue`, `Deny(status, reason)`, `EscalateClass(class)`, `SetHeader`/`RemoveHeader` (re-validated by core; forbidden on hop/auth/tenant headers) | None |
| `on_request_body` | After core holds bounded request body under byte permit | `Continue`, `Deny(status, reason)`, `RequireAdditionalScan(engines)`, `Tag` | Bounded read-only handle |
| `on_response_headers` | After origin response head passes core RFC 9112 validation | `Continue`, `Deny(status, reason)`, `EscalateClass(class)`, restricted header annotations | None |
| `on_response_body` | After core holds bounded response body under byte permit | `Continue`, `Deny(status, reason)`, `RequireAdditionalScan(engines)`, `Tag` | Bounded read-only handle |
| `on_scan_verdict` | After YARA-X / ClamAV / M3 multi-engine verdict aggregation | `AcceptVerdict`, `EscalateToBlock(reason)`, `QuarantineTag`, `EmitAlert` (**cannot downgrade `BLOCK`/`ERROR`**) | Metadata + verdict provenance only |
| `on_policy_decision` | Immediately before final core allow/deny commitment | `Accept`, `Deny(status, reason)`, `Tag` (**cannot reverse core `DENY`**) | Metadata only |
| `on_connection_close` | On session teardown / retirement (best-effort bounded) | `Continue`, `EmitMetric` (observability only) | None |

---

## 4. Drafted Interface Specifications (WIT & Manifest)

### 4.1 Plugin Manifest (`plugin.toml` / operator-registered)

Operator-owned regular file (owner-only permissions, size-bounded like proxy config) verified offline before atomic activation:

```toml
schema_version = "1"
id = "acme.header-guard"
version = "0.1.0"
wit_world = "pylartes:plugin/interceptor@0.1.0"
wasm_path = "/etc/pylartes/plugins/header-guard.wasm"
wasm_sha256 = "0000000000000000000000000000000000000000000000000000000000000000"

[lifecycle]
hooks = ["on_request_headers", "on_scan_verdict"]
failure_mode = "fail-closed" # "fail-closed" (default) | "fail-open-observe-only"

[capabilities]
read_metadata = true
read_headers = ["user-agent", "content-type"] # Explicit allowlist; Proxy-Authorization/Cookie/X-Pylartes-Tenant forbidden
mutate_headers = []                           # Explicit allowlist; core re-validates all mutations
read_body_max_bytes = 0                       # 0 = no body access; capped by tenant/route limit
emit_telemetry = true
escalate_inspection = true

[limits]
max_memory_bytes = 16777216  # 16 MiB proposed initial research budget
max_hook_ms = 5              # 5 ms proposed synchronous hook deadline
max_fuel_per_call = 5000000  # Proposed instruction budget (to calibrate in M2)
```

### 4.2 Draft WIT Interface (`wit/pylartes-plugin.wit`)

Covers all ten required interface surfaces: **manifest metadata, context, hook invocation, decision, capability declaration, error handling, payload access, telemetry emission, lifecycle, and API compatibility**.

```wit
package pylartes:plugin@0.1.0;

/// Core immutable types and API compatibility descriptors.
interface types {
    record api-version {
        major: u16,
        minor: u16,
        patch: u16,
    }

    enum route-class {
        class-a,
        class-b,
        class-c,
        class-d,
        class-e,
    }

    enum capability {
        read-metadata,
        read-headers,
        mutate-headers,
        read-body-bounded,
        emit-telemetry,
        escalate-inspection,
    }

    enum failure-policy {
        fail-closed,
        fail-open-observe-only,
    }

    record header {
        name: string,
        value: list<u8>,
    }

    /// Sanitized per-invocation context. Never includes bearer tokens or private keys.
    record plugin-context {
        request-id: string,
        tenant-id: string,
        generation: u64,
        route-host: string,
        route-port: u16,
        route-class: route-class,
        tls-inspected: bool,
        granted-capabilities: list<capability>,
    }

    record connect-info {
        peer-family: string, // "ipv4" | "ipv6" (redacted/loopback-safe)
        active-connections: u32,
    }

    record tls-info {
        sni: string,
        alpn: option<string>,
        tls-version: string,
        upstream-verified: bool,
    }

    record http-head {
        method: option<string>,
        target: option<string>,
        status: option<u16>,
        content-length: option<u64>,
        headers: list<header>, // Filtered by capability allowlist
    }

    enum verdict-kind {
        allow,
        block,
        quarantine,
        require-additional-scan,
        error,
    }

    record engine-provenance {
        engine-id: string,
        engine-version: string,
        signature-version: string,
        verdict: verdict-kind,
        rule-id: option<string>,
        severity: option<u8>,
    }

    record scan-summary {
        final-verdict: verdict-kind,
        body-bytes: u64,
        detected-format: option<string>,
        engines: list<engine-provenance>,
    }

    record close-summary {
        duration-ms: u64,
        requests-completed: u32,
        close-reason: string,
    }

    /// Structured plugin errors (never treated as implicit ALLOW).
    variant plugin-error {
        capability-denied(string),
        invalid-argument(string),
        budget-exceeded,
        internal(string),
    }

    record header-mutation {
        name: string,
        value: option<list<u8>>, // none = remove; some = set (re-validated by core)
    }

    /// Strictly monotonic plugin decision returned to core.
    /// Core rejects any attempt to downgrade a mandatory route class or override BLOCK/ERROR.
    variant plugin-decision {
        continue-processing,
        annotate(list<tuple<string, string>>),
        mutate-headers(list<header-mutation>),
        escalate-class(route-class),
        require-additional-scan(list<string>),
        deny(tuple<u16, string>), // HTTP status (400..599) + bounded redacted reason code
    }
}

/// Bounded read-only payload access host interface (requires read-body-bounded capability).
interface payload {
    use types.{plugin-error};

    /// Total length of the held object (0 if unavailable).
    body-len: func() -> u64;

    /// Read at most `max-len` bytes starting at `offset`, capped by host policy.
    read-slice: func(offset: u64, max-len: u32) -> result<list<u8>, plugin-error>;
}

/// Low-cardinality bounded telemetry emission host interface (requires emit-telemetry capability).
interface telemetry {
    use types.{plugin-error};

    /// Increment a bounded plugin-namespaced counter (high-cardinality labels rejected).
    increment-counter: func(name: string, delta: u64) -> result<_, plugin-error>;

    /// Emit a redacted audit tag (max length bounded; secrets/URLs prohibited).
    emit-event: func(code: string, severity: u8) -> result<_, plugin-error>;
}

/// Lifecycle & compatibility interface exported by every plugin component.
interface lifecycle {
    use types.{api-version, capability, plugin-error};

    record plugin-info {
        id: string,
        version: string,
        api: api-version,
        declared-capabilities: list<capability>,
    }

    /// Called once during offline load validation before snapshot activation.
    describe: func() -> plugin-info;

    /// Optional read-only initialization with operator-supplied plugin config bytes.
    init: func(config-toml: list<u8>) -> result<_, plugin-error>;
}

/// Hook invocation interface exported by plugin components.
interface hooks {
    use types.{
        plugin-context, connect-info, tls-info, http-head,
        scan-summary, close-summary, plugin-decision, plugin-error
    };

    on-client-connect: func(ctx: plugin-context, info: connect-info) -> result<plugin-decision, plugin-error>;
    on-tls-handshake: func(ctx: plugin-context, info: tls-info) -> result<plugin-decision, plugin-error>;
    on-request-headers: func(ctx: plugin-context, head: http-head) -> result<plugin-decision, plugin-error>;
    on-request-body: func(ctx: plugin-context, body-bytes: u64) -> result<plugin-decision, plugin-error>;
    on-response-headers: func(ctx: plugin-context, head: http-head) -> result<plugin-decision, plugin-error>;
    on-response-body: func(ctx: plugin-context, body-bytes: u64) -> result<plugin-decision, plugin-error>;
    on-scan-verdict: func(ctx: plugin-context, summary: scan-summary) -> result<plugin-decision, plugin-error>;
    on-policy-decision: func(ctx: plugin-context, allowed: bool, reason: string) -> result<plugin-decision, plugin-error>;
    on-connection-close: func(ctx: plugin-context, summary: close-summary) -> result<_, plugin-error>;
}

world interceptor {
    import payload;
    import telemetry;
    export lifecycle;
    export hooks;
}
```

---

## 5. Lifecycle, Reload, Error Handling & API Compatibility

### 5.1 Atomic Lifecycle & Reload
1. **Offline validation (outside network runtime):** Read manifest + `.wasm` binary (regular file, owner-only permissions, bounded size), verify SHA-256 digest, compile/AOT-validate component, call `lifecycle.describe()`, verify WIT major-version compatibility and declared capabilities against operator policy, and run `lifecycle.init()`.
2. **Atomic publication:** Attach compiled plugin set to the immutable configuration generation (`ArcSwap`), reusing Phase 2's generation-retirement model ([ADR 006](adr/006-framing-reload-and-trust.md)). Invalid plugins leave the running generation untouched.
3. **Health & observability:** Track per-plugin invocations, denials, escalations, traps, timeouts, memory-limit hits, and P50/P95/P99 execution histograms using bounded low-cardinality labels (`plugin_id`, `hook`, `outcome`).

### 5.2 Error Handling Semantics
- Any WASM trap, OOM, fuel exhaustion, epoch timeout, or `Err(plugin-error)` is logged with redacted reason codes and counted in plugin health metrics.
- On mandatory-inspection routes (Classes B–E) or when `failure_mode = "fail-closed"` (the default), any plugin failure **denies the exchange** (HTTP `503`/`403` or connection close).
- `fail-open-observe-only` is permitted *only* when the plugin holds zero mutation/enforcement capabilities (`mutate_headers = []`, `escalate_inspection = false`) and is bound to a non-mandatory observability hook.

### 5.3 API Compatibility Contract
- WIT packages follow strict SemVer (`pylartes:plugin@MAJOR.MINOR.PATCH`).
- **Major version (`0.x` -> `1.0` -> `2.0`):** Breaking WIT signature or semantic changes; host checks exact major version at load time and rejects incompatible components.
- **Minor version:** Strictly additive optional hooks or record variants; host negotiates supported world versions and rejects plugins requesting unknown capabilities.
- **Deprecation policy:** Post-`1.0`, deprecated WIT interfaces are supported for at least two minor releases with startup warnings before removal.

---

## 6. Proposed Performance & Isolation Budgets (Research Targets — Pending M1/M2 Validation)

| Parameter | Proposed Initial Target | Notes |
|---|---|---|
| No-op plugin hook overhead (P99) | `< 100 µs` | Controlled paired local benchmark; zero per-request compilation |
| Per-instance WASM memory limit | `16 MiB` (configurable) | Enforced via Wasmtime `ResourceLimiter` |
| Synchronous hook wall-clock deadline | `5 ms` (configurable) | Enforced via Wasmtime epoch interruption |
| Per-call instruction/fuel budget | Configurable (calibrated in M2) | Prevents CPU spinning without waiting for coarse timer ticks |
| Header mutation re-validation | Mandatory | Core re-validates every mutated header against strict RFC 9112 grammar |
