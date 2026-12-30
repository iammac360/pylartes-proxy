# ADR 006 · Enforcement boundaries on persistent connections

Accepted for the Linux preview. Supersedes the session lifetime decision in ADR 004.

## Context

A connection can span credential, rule, trust and policy rotations. The intake behavior pinned its original authority until disconnect. A cached verdict on that session could outlive operator intent. A byte stream also has no trustworthy message boundaries until both peers agree on framing.

## Decision

* Keep httparse as the syntax parser. Validate the original head before projecting headers onto the next hop. The small surrounding framing layer exists to reject duplicate lengths, connection aliases, transfer codings, unsupported response types and inconsistent authority before any coalescing. Rebuild fields once. Never share origin connections between clients. Compare the supported subset with h11 and retain wire regressions. Widening the grammar requires a separate conformance review.
* Publish a complete validated snapshot, notify the old generation and close idle sessions and tunnels. Check retirement on admission, before accepting a cached verdict and before releasing each direction. Never switch identity underneath an established session. An invalid candidate changes nothing. Operators can roll back through a fresh validated replacement. A change may close healthy sessions. Already committed bytes cannot be recalled.
* Require an explicit local trust root for the static inspection leaf. Validate name, key, time, server usage and chain. Keep upstream trust independent. Use rustls for both legs with full handshakes. Allow the HTTP/1.1 fallback for peers omitting ALPN, reject incompatible offers and enforce the same parser regardless. There is no certificate minting service, cross-tenant credential cache or bypass retry.
* Accept one bounded clamd reply per command. Require PONG and the pinned version before INSTREAM. Require the same version after an exact clean reply. Reject EOF before a complete frame, bytes after its terminator and stale or failed checks. Never cache AV decisions.

## Consequences

Clients must handle closed connections after rotation. Retry only when the application can safely do so. A snapshot transition is a cancellation boundary. It cannot synchronize a network write with a daemon update. An identical reported revision can mask a database change. The socket, scanner process, configured limits and update process remain trusted. Enforce freshness, provenance and egress isolation outside the proxy.
