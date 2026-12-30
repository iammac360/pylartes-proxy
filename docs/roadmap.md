# Delivery gates

## Phase 1 · working vertical slice

1. Ship a locked Rust binary with private-file configuration, tenant-bound credentials, exact deny-by-default HTTP and CONNECT destinations, public-address validation and bounded transport. Test malformed framing and ambiguous credentials.
2. Stream class A via persistent HTTP/1.1 and opaque CONNECT. Add narrowly consented rustls inspection with independent upstream verification. Keep laboratory routing compile-time isolated.
3. Add bounded prefix classification, held YARA-X and clamd inspection for fixed-length bodies, strict denial, an optional context-bound YARA cache and validated atomic reload. Prove failed and overloaded scanning cannot release bytes.
4. Emit redacted events and resource counters. Add policy properties, parser fuzz harness, local TLS and scanner fixtures, CI and deployment guidance.
5. Build all five isolated Blood and Rust kernels. Compile, test malformed cases and measure local distributions. Capture a reproducible initial loopback baseline. Publish limitations and missing cells alongside results.

The phase 1 implementation and [initial local measurements](../bench/README.md) are available. This engineering preview has a deliberately narrow HTTP surface. Detection coverage depends on policy and the supplied rules and signatures. Choose a project license before publishing a release.

## Phase 2 · hardening review

The [result register](phase2-results.md) records completed and blocked work. Retain the restricted HTTP/1.1 grammar, provisioned certificates, static route classes, in-memory holds and Rust data path. The [audit](security-audit.md) documents generation retirement and remaining limits. The [measurement report](performance-analysis.md) tracks local improvements, regressions and conditions for rollback.

## Open-source release & supply-chain preparation

Before changing repository visibility to public or publishing a `0.1.0` release, complete the 14 release gates tracked in [public release readiness](public-release-readiness.md):

1. **Rebranding & governance.** Local rebranding to **Pylartes** (`pylartes`) and dual `MIT OR Apache-2.0` licensing (`LICENSE-MIT`, `LICENSE-APACHE`) are complete ([rebranding plan](rebranding-plan.md)). Remote repository rename and dedicated public security contacts in [SECURITY.md](../SECURITY.md) remain pending explicit owner approval.
2. **Supply-chain & CI enforcement.** Execute the hardened GitHub Actions suite (`check.yml`, `security.yml`, `container.yml`, `performance.yml`, `release.yml`), `deny.toml` license/advisory gates, Dependabot monitoring (`.github/dependabot.yml`), and Gitleaks history scanning on the private repository before public release. See [supply-chain security](supply-chain-security.md), [build hardening](build-hardening.md) and [dependency policy](dependency-policy.md).
3. **Container & release attestation.** Execute live container build, read-only/resource-limit runtime checks, Trivy vulnerability scanning, SBOM generation, and OIDC SLSA provenance attestations per [release checklist](release-checklist.md).

## Phase 3 · release blockers first

1. **P0 — protocol and trust.** Commission an independent review. Expand wire differential coverage to connection-state transitions, cancellation during partial writes, TLS alerts and ambiguous downstream errors. Run a full conformance matrix before adding any grammar. Evaluate certificate revocation, emergency shutdown, coordinated trust rotation and signature provenance. Require rejection on any unsupported transition.
2. **P0 — resource and tenant isolation.** Add per-tenant capacity quotas with fairness tests. Measure native heaps, file descriptors, queues and kernel buffers under long stalls, constrained memory and disk/log failure. Test daemon death during INSTREAM, hard YARA worker termination, simultaneous signature rotation and repeated snapshot churn. Require recovery without cross-tenant reuse, bypass or leaked capacity.
3. **P0 — deployment.** Run the Linux image validation job and cluster smoke suite. Exercise secret mounts and rotation as UID 65532, readiness, real signed signature databases, separate egress enforcement, durable audit and bounded shutdown. Require signed artifacts, an SBOM and tested rollback before a release.
4. **P1 — explain the tails.** Separate generator, origin and daemon from proxy CPUs. Replay open-loop and closed-loop representative mixes with at least 100,000 observations per gated p99.9 cell. Review the integrated AV regression, two-probe socket demand, 32-client tail and tunnel switch count. Gate seven paired repetitions including allocation and memory profiles. Qualify peer proxies independently for each security mode.
5. **P2 — measured extensions.** Consider persistent IDSESSION, reviewed rule profiling and scanner reuse only after evidence justifies them. Require the same verified TLS and inspection behavior for any io_uring, vectored I/O, reuseport or NUMA trial. Keep Blood outside production. Chunked framing, HTTP/2, unpacking and quarantine each require a separate reviewed security design.
