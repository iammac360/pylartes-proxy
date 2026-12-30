## Summary

<!-- Concise description of the change and the problem it solves. -->

## Type of Change

- [ ] Bug fix (non-breaking change)
- [ ] Security hardening or vulnerability fix
- [ ] Feature or capability enhancement
- [ ] Performance optimization (attach controlled before/after measurements)
- [ ] Dependency update
- [ ] Documentation or CI/governance change

## Security & Supply Chain Checklist

- [ ] No secrets, tokens, private keys, internal IPs, or tenant identifiers included
- [ ] Fail-closed semantics preserved on parser, TLS, policy, and scanner error paths
- [ ] No new unreviewed dependencies, wildcard versions, or copyleft Rust crates
- [ ] Any dependency changes include release notes review and `Cargo.lock` update
- [ ] GitHub Actions changes preserve minimal `permissions:` and SHA-pinned actions

## Verification

- [ ] `cargo fmt --check`
- [ ] `cargo clippy --locked --all-targets --all-features -- -D warnings`
- [ ] `cargo test --locked`
- [ ] `python3 bench/check.py` (with `--clamd` if scanner path changed)
- [ ] `tests/security.py` (if parser, TLS, policy, or reload behavior changed)
- [ ] `cargo deny --all-features check`, `cargo deny --manifest-path fuzz/Cargo.toml check`, and `cargo audit` (if dependencies changed)

## Additional Context

<!-- Link related issues, ADRs, or benchmark artifacts. -->
