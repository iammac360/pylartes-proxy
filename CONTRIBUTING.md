# Contributing

Thank you for your interest in contributing to **Pylartes**.

## Core Engineering Principles

1. **Fail closed everywhere.** Ambiguous HTTP framing, TLS validation failures, policy mismatches, scanner timeouts, or capacity exhaustion must deny traffic—never fall back to passthrough.
2. **Evidence before optimization.** Any performance change must include controlled before/after measurements on isolated binaries following [docs/performance.md](docs/performance.md).
3. **Minimal, audited dependencies.** Avoid introducing new crates or native C libraries without documented necessity and review per [docs/dependency-policy.md](docs/dependency-policy.md).
4. **Keep experimental components isolated.** Blood experiments live strictly under `experiments/blood/` and must not enter the proxy build or runtime per [ADR 001](docs/decisions.md).

## Development Environment

- **Rust toolchain:** Pinned via `rust-toolchain.toml` (`1.100.1`, components `rustfmt` and `clippy`).
- **Python:** 3.11+ with hash-verified test dependencies (`tests/requirements.txt`).
- **Optional real scanner testing:** ClamAV `clamd` 1.5.5+ on Linux.

## Local Verification Before Opening a Pull Request

Run the full local verification suite from the repository root:

```sh
cargo fmt --check
cargo fmt --manifest-path fuzz/Cargo.toml --check
cargo clippy --locked --all-targets --all-features -- -D warnings
cargo test --locked
cargo build --locked --release --features loopback-lab
python3 bench/check.py
python3 -m unittest discover -s bench
```

If you modify parser, TLS, reload, or policy code, also run the isolated security integration suite:

```sh
python3 -m venv .venv-test
.venv-test/bin/pip install --require-hashes -r tests/requirements.txt
.venv-test/bin/python tests/security.py
```

If you have `clamd` installed, also run:

```sh
python3 bench/check.py --clamd
```

If you modify `Cargo.toml` or `Cargo.lock`, run `cargo audit` (root and `fuzz/Cargo.lock`), `cargo deny --all-features check`, and `cargo deny --manifest-path fuzz/Cargo.toml check`.

## Pull Request Guidelines

- Keep pull requests focused on a single logical change.
- Update relevant documentation (`docs/`, `README.md`, `CHANGELOG.md`) when behavior, limits, or configuration keys change.
- Never commit bearer tokens, private keys, internal IP addresses, tenant identifiers, or proprietary fixtures.
- Do not bypass or weaken CI security checks.
- All pull requests targeting `main` require passing CI, security checks, and maintainer review.

## Security Issues

**Do not** open a public issue or pull request for security vulnerabilities. Follow [SECURITY.md](SECURITY.md).

## Code of Conduct

All participants are expected to follow [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md).

## Licensing of Contributions

Unless you explicitly state otherwise, any contribution intentionally submitted for inclusion in Pylartes, as defined in the Apache-2.0 license, shall be dual-licensed under `MIT OR Apache-2.0` (`LICENSE-MIT` and `LICENSE-APACHE`), without any additional terms or conditions.
