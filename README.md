<img src="assets/icon.svg" width="64" height="64" alt="Pylartes logo">

# Pylartes

A cloud-native Rust forward security proxy with authenticated HTTP/1.1 forwarding, CONNECT tunnels, opt-in TLS inspection and policy-directed body inspection. **Phase 2 remains a Linux engineering preview.** The listener accepts only loopback connections, requires a bearer token and denies unlisted destinations. Blood lives in a separate experiment.

> **Origin of the name:** *Pylartes* (Ancient Greek *Πυλάρτης*, from *pylē* "gate" + *arariskō* "to fasten closely") means *"gate-fastener"* or *"warder of the gate"*—a Homeric epithet in the *Iliad* and *Odyssey* for keeping gates firmly shut, reflecting the project's fail-closed security architecture.

[Phase 2 results](docs/phase2-results.md) · [Security audit](docs/security-audit.md) · [Performance analysis](docs/performance-analysis.md)

[Architecture and threat model](docs/architecture.md) · [Decisions](docs/decisions.md) · [Roadmap](docs/roadmap.md) · [Measurement contract](docs/performance.md) · [Local measurements](bench/README.md) · [Blood experiments](experiments/blood/README.md)

[Security policy](SECURITY.md) · [Contributing](CONTRIBUTING.md) · [Public release readiness](docs/public-release-readiness.md) · [Supply chain](docs/supply-chain-security.md) · [Dependency policy](docs/dependency-policy.md) · [Rebranding plan](docs/rebranding-plan.md)

## Try the isolated lab

Use a recent stable Rust toolchain (tested with 1.100.1), a C/C++ build toolchain, Python 3.11+ and OpenSSL. The lab build can connect only to a local fixture mapped from `origin.test`. It creates temporary credentials and trust roots. Tests check both TLS chains.

```sh
cargo test --locked
cargo build --locked --release --features loopback-lab
python3 bench/check.py
python3 -m venv .venv-test
.venv-test/bin/pip install --require-hashes -r tests/requirements.txt
.venv-test/bin/python tests/security.py
python3 bench/run.py --samples 100 --large-samples 10 --concurrency 4
```

With ClamAV 1.5.5 available as `clamd`, run `python3 bench/check.py --clamd` for an additional real-daemon pass. It uses an isolated socket, temporary database and two test-only signatures, including one for the harmless EICAR record. The real-daemon suite deliberately stops its own disposable clamd mid-upload and checks recovery with a replacement. It never targets an operator service. The default suite uses a protocol double. See [benchmark details](bench/README.md) for measurements.

## Run the normal binary

Rebuild without the lab feature. Cargo uses the same executable path for both builds. Confirm `lab=false` in the startup line. Run as an unprivileged user in a private network namespace. Proxy authorization travels in cleartext on the loopback hop, including before CONNECT. Do not expose this listener through an unprotected port forward.

```sh
cargo build --locked --release --no-default-features
umask 077
python3 - <<'PY'
from pathlib import Path
import hashlib, secrets
token = secrets.token_urlsafe(32)
digest = hashlib.sha256(token.encode()).hexdigest()
config = Path("config.example.toml").read_text().replace("REPLACE_WITH_SHA256", digest)
with open("local.toml", "x") as cfg, open("client.token", "x") as client:
    cfg.write(config)
    client.write("Proxy-Authorization: Bearer " + token + "\n")
PY
./target/release/pylartes local.toml
```

The [example configuration](config.example.toml) allows only HTTP to example.com on port 80 and opaque CONNECT to example.com on port 443. Replace those routes with approved destinations. A client can test the example from a second shell.

```sh
curl --noproxy '' --proxy http://127.0.0.1:8080 --proxy-header @client.token --head https://example.com/
```

### Configuration and limits

* Config and private keys must be regular files with owner-only permissions, at most 1 MiB. Use fresh random tokens of at least 32 bytes encoded as unpadded base64url. Store the SHA-256 hex digest on the server. Each token maps to exactly one tenant. The request header must contain the literal scheme `Bearer`, one space and 32–128 allowed characters.
* Routes match an exact lower-case DNS name, port and protocol. A plain request uses an absolute HTTP URI and matching Host. CONNECT uses host and explicit port in both places. The proxy rejects numeric IP literals and non-public DNS answers. One connection stays on one tenant and destination. Close and reconnect to change either. The normal resolver uses the first approved answer and has no fallback retry.
* HTTP/1.1 supports GET, HEAD, POST and PUT. POST and PUT require Content-Length. The proxy requests identity encoding upstream. It rejects ambiguous framing, transfers without required lengths, chunked messages, upgrades, 1xx responses and Expect. There is no HTTP/2 proxy parser. Opaque CONNECT can carry arbitrary bytes to the authorized endpoint.
* Headers are limited to 16 KiB and 64 fields. The first request head must arrive within `auth_ms`, 2 s by default. Later idle request reads have a 10 s deadline, DNS 3 s, connects and each TLS handshake 5 s, and exchanges 45 s. All sessions including tunnels have an absolute age limit. The example sets 300 s. Several tenants need [explicit reservations](docs/tenant-capacity.md) under required isolation, so one tenant cannot use up another's capacity. Request or scanner saturation produces 503 where a response can still be sent. Excess sessions and partial writes close. Scanning never falls back to passthrough.

| Route class | Behavior for nonempty HTTP bodies |
|---|---|
| A | Stream fixed-length bodies within the object limit. A CONNECT without inspection is an opaque TCP tunnel with a time limit and no per-object accounting. |
| B | Classification only. Allow a GET response only when PNG magic, image/png and the .png suffix agree. Use at most 512 prefix bytes. A prefix cannot prove a file is safe. |
| C | Hold the complete body for the tenant's YARA-X rules. Enable the optional cache with `cache_entries` (1–4096). |
| D | Hold for all configured YARA rules and a mandatory clamd verdict. No AV verdict caching. |
| E | Deny before dialing. |

B through D reject encoded and partial representations. C and D recognize PDF, PNG, MZ and ELF prefixes. Unknown bytes block unless `scan_unknown=true` explicitly requires the same full scan. Known archive prefixes, selected archive media types and multipart bodies block. There is no general archive detection, decompression, quarantine store or reassembly across requests. Empty bodies have no object to inspect. Class C and D decisions cover both request and response bodies. Separate tenants select different rule sets. All nonempty objects on a given route get the same mandatory set.

### TLS and scanners

Only use inspection where authorized. Configure `tenant.route.inspect` on an exact CONNECT route with explicit consent, a matching leaf certificate chain, its public trust anchor in `inspection_ca` and a protected private key. **Migration** — existing inspected routes must supply this additional field. Never put a CA signing key on the proxy. Provision trust to consenting clients independently. The proxy does not mint certificates. Upstream verification uses public WebPKI roots or the explicitly configured replacement CA bundle. The SNI and inner Host must stay in scope. Both TLS legs use full handshakes and support HTTP/1.1 only. Use opaque CONNECT only where policy permits the entire endpoint. Without consent or working TLS, a mandatory route fails closed. Choose class A with inspection for verified TLS termination without body scans.

Rules support literal existence conditions with IDs, namespaces by tenant and severity 1–10. All matches block. Patterns must contain 8–256 visible ASCII bytes, at least four distinct bytes, no quotes or backslashes. Raw YARA source and modules are excluded. Compile and fixture checks run before activation. Fast scan is disabled. Match collection is capped at one occurrence per literal because this interface exposes a verdict only. The FIFO cache expires after 60 s. Each tenant route and configuration generation owns a separate cache. The default cacheable object limit is 1 KiB when enabled. Measure before increasing `cache_max_bytes`.

C and D require [supervised scanner slots](docs/scanner-slots.md) under the default `isolation = "required"`. **Migration** — existing C and D configurations must add worker endpoints. Setting `isolation = "preview"` instead accepts an operator's shared clamd socket for D, without any guarantee that expired daemon work stops. For either form, run a separately confined clamd with an access-controlled Unix socket. Set `tenant.clam.version` to its exact VERSION reply without the NUL, including the database revision. Update this pin with every signature update. PING and VERSION run together before INSTREAM. The proxy rechecks VERSION after a clean reply. Reserve up to two simultaneous sockets per admitted scan. Mismatches, malformed replies, failures or timeouts deny delivery. The normal build requires a nonzero signature revision. Enforce freshness externally, set clamd streaming, file, scan and recursion limits consistently and enable alerts on exceeded limits. A version check cannot attest database freshness or eliminate a concurrent daemon reload race. Do not treat the synthetic lab database as protection.

### Operations

* Use `SIGHUP` after atomically replacing configuration or mounted secrets. Listener, isolation or limit changes require a restart. Invalid candidates leave the active generation intact. New sessions get the new snapshot. A successful replacement retires old sessions and caches, closes idle connections and opaque tunnels, and denies held objects at their next retirement check. An already committed transfer may finish. Further reloads are rejected while a previous generation drains. Reapply a previous validated file to roll back. For emergency containment also isolate the process at the network boundary.
* Stderr carries redacted routing and block events plus aggregate counters every 5 s. `SIGUSR1` requests a JSON sample. For a local Prometheus text snapshot, feed one complete sample line to `python3 bench/metrics.py`. Monitor dropped events. There is no remote administration endpoint or durable audit sink. SIGTERM and SIGINT stop admission and allow up to 3 s for network sessions to drain. The event drain gets 200 ms and the runtime waits up to one additional second for blocking jobs.
* The [container recipe](Dockerfile) ships the normal binary only. Run `sh tests/container.sh` on a Linux Docker host to exercise its separate validation image and smoke-test the runtime. Run with read-only root, all capabilities dropped, no privilege escalation and bounded memory and CPU. Mount config at `/etc/pylartes/config.toml` and keys read-only, owner UID 65532, mode 0400. Share the client network namespace and mount the private scanner socket where required. Restrict egress independently. Roll out new versions with a tested drain and rollback plan.

## License

Dual-licensed under either of [MIT](LICENSE-MIT) or [Apache License, Version 2.0](LICENSE-APACHE), at your option (`MIT OR Apache-2.0`). External `clamd` integrations communicate strictly out-of-process over a Unix domain socket and are not linked into Pylartes.
