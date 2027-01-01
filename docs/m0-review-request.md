# Review request · M0 isolation and admission

For a person, or a model from another family than the author's. The author is a Claude model. Nobody has to trust the reports in this repository: read the source and run the tests.

| Range | Content | Review so far |
|---|---|---|
| [`f7fe734..a150491`](https://github.com/iammac360/pylartes-proxy/compare/f7fe734...a150491) | Scanner slots, tenant reservations, telemetry, CI | Claude agents, then OpenAI GPT-6.3-Astra: GATE FAIL with one High, three Medium and three Low findings |
| `a150491..d41013c` (not pushed yet) | Fixes for those findings, [ADR 015](adr/015-pre-authentication-backpressure.md) | The same model in new sessions: GATE PASS, two Medium findings open. See the [exit assessment](m0-exit.md#pre-authentication-queue-and-external-review--2027-01-01) |

No person has reviewed any of it. Findings and their state are in the exit assessment.

## Where to look, in order

1. **Scanner termination**, `src/worker.rs`, `src/scan.rs`, [ADR 013](adr/013-bounded-scanner-workers.md). Can a timeout, crash, late, replayed or malformed reply, or the death of the supervisor ever allow content? Is a child always reaped before its slot is reused?
2. **Tenant capacity**, `src/capacity.rs`, `src/proxy.rs`, [ADR 014](adr/014-tenant-capacity.md). Can one tenant take another's reserved unit, pass a ceiling or leak a permit, also across reloads?
3. **Before authentication**, `Door` in `src/capacity.rs` and the accept loop in `src/main.rs`. Is every wait bounded and cleaned up? Does anything touch identity, TLS or inspection?
4. **Telemetry**, `src/metrics.rs`, `bench/metrics.py`. Can it change a verdict, name a tenant in the exporter or misreport an outcome?
5. **CI**, `.github/workflows`, `tests/*.sh`, `tests/slot_unit.py`. Permissions, pinning, and whether a regression would turn a required check red.
6. **Claims** in the [exit assessment](m0-exit.md) and the [performance analysis](performance-analysis.md). Is any partial or blocked gate described as passed?

## Questions that need a person

* Is the residual after an outright kill of the supervisor acceptable? See [protocol and failures](scanner-slots.md#protocol-and-failures).
* Is it acceptable that a stalled process may authenticate a socket after its deadline?
* Should `auth_waiters` stay off by default, and which production values fit the real clients' timeouts?
* Should the scanner service job become a required check?

## Running it

Linux with the pinned Rust toolchain, Python 3.11+ and OpenSSL. `sh tests/fetch_clamd.sh DIR` unpacks a pinned clamd on Ubuntu 24.04 without installing it.

```sh
cargo test --locked --all-features
cargo build --locked --release --features loopback-lab
python3 tests/workers.py --clamd --stress
python3 tests/tenants.py --clamd
```

## Result

Report severity, `file:line`, a concrete failure scenario and whether you reproduced it. List what you did not check. End with PASS or FAIL for the exact commit range, and fail on any Critical or High. Name the reviewer, or the model and provider. Report vulnerabilities privately as described in [SECURITY.md](../SECURITY.md).
