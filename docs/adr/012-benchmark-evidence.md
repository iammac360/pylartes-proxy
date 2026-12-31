# ADR 012 · Benchmark evidence and interrupted measurements

Accepted for M0 local validation. This changes only the Python evidence contract.

## Context

The comparator merged untrusted percentile names into resource counters. Older runs also reported zero errors only after every worker succeeded. They lack timeout observations and cannot support an authoritative decision about failures.

## Decision

* Use a closed set of metric names and units. Reject duplicate JSON keys before decoding to dictionaries. Validate workload identity, counts and distributions before comparing like-for-like repetitions.
* Mark new matrix reports with `schema_version` 2 and an explicit completion flag. Preserve unversioned matrices for diagnostic validation only. Never backfill missing counters or combine versions in a regression gate.
* Count load outcomes at the client. Count connection setup failures separately. Scanner timeout and session expiry deltas come from proxy telemetry and may overlap client outcomes. Any observed failure disqualifies the measurement. Emit an incomplete report and exit unsuccessfully when measurement stops early.
* Keep the fixture's existing ownership model. Unwind partially initialized resources on exceptions and cancellation. Do not change the proxy's telemetry or trust boundaries.

## Consequences

Reviewed dedicated baselines must be captured again with the matching harness. Aggregate diagnostics can establish a failure without attributing a proxy event to a particular concurrent client. The timeout counters do not replace event traces.
