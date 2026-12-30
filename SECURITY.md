# Security Policy

## Project Maturity Notice

This repository is currently an **engineering preview** (Phase 2 security hardening). It is not yet released for general production use. Review [docs/architecture.md](docs/architecture.md) and [docs/security-audit.md](docs/security-audit.md) before evaluating or deploying it.

## Supported Versions

| Version / Branch | Security Updates |
|---|---|
| `main` (engineering preview) | Best-effort prior to `0.1.0` public release |
| Tagged `0.x` releases (once published) | Latest minor release only |

## Reporting a Vulnerability

**Please do NOT report security vulnerabilities via public GitHub issues, discussions, or pull requests.**

Use **GitHub Private Vulnerability Reporting** once the repository is public:

- Navigate to the repository's **Security** tab -> **Advisories** -> **Report a vulnerability**.
- A dedicated security contact address (`security@<approved-domain>`) and PGP key fingerprint will be added here upon final rebranding and public release.

### What to Include

- Affected component (`src/http.rs`, `src/proxy.rs`, `src/policy.rs`, `src/scan.rs`, container configuration, CI/supply chain, etc.)
- Commit SHA or version and build features (`lab=false` vs `lab=true`)
- Minimal, sanitized reproduction steps or proof-of-concept inputs
- Potential impact (e.g., request smuggling, policy bypass, SSRF, scanner fail-open, credential leak, resource exhaustion)

### Response Targets

| Milestone | Target |
|---|---|
| Acknowledgement of receipt | Within 3 business days |
| Initial severity triage and scoping | Within 7 business days |
| Remediation plan or advisory update | Within 14 business days for High/Critical issues |
| Coordinated public disclosure | After a verified fix is available, typically within 90 days |

## Scope

### In Scope

- HTTP/1.1 framing parser and differential smuggling bugs
- Tenant authentication, authorization, and route isolation
- SSRF protections and DNS/IP validation
- TLS inspection certificate verification, SNI/Host binding, and fail-closed guarantees
- YARA-X and ClamAV verdict enforcement, caching isolation, and reload revocation
- Memory/connection/scanner resource bounds and denial-of-service bypasses
- Build, container, and supply-chain integrity controls

### Out of Scope

- Lab-only `loopback-lab` builds deployed outside isolated testing (production builds must report `lab=false`)
- Experimental standalone kernels under `experiments/blood/` (not linked into the proxy)
- Vulnerabilities exclusively inside third-party upstream services or rule sets outside this repository (though we welcome advisories affecting our pinned versions)
- Social engineering or physical attacks

## Safe Harbor

Good-faith security research conducted against your own isolated local instances following this policy will not face legal action from the project maintainers. Never test against third-party systems or live infrastructure without authorization.
