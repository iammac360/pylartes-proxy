# ADR 011 · Statistical Detection Evaluation & Calibration Methodology

Status: **Proposed** (requires owner approval before M4/M6 evaluation runs).

## Context

Security products frequently publish misleading headline detection rates derived from opaque corpora, uncalibrated heuristic scores, or non-equivalent comparisons. Pylartes Proxy requires an evidence-based, reproducible detection validation standard consistent with the performance rigor established in [docs/performance.md](../performance.md).

## Decision

* Pre-register evaluation corpora, ground-truth labeling rules, comparison configurations, statistical margins, and acceptance criteria in [docs/detection-evaluation.md](../detection-evaluation.md) **before** executing M4/M6 benchmarks.
* Enforce strict separation between rule/heuristic development sets and final holdout evaluation corpora, and keep live malware corpora strictly air-gapped outside Git.
* Report **precision** (initial research target ≥95% on the defined validation corpus), **per-family and per-format recall** (never hidden behind one aggregate score), **benign false-positive rate** by file type, **fail-closed/error rates**, and **P50/P95/P99/P99.9 latency** with 95% confidence intervals (Wilson/Clopper-Pearson and paired bootstrap / McNemar tests).
* Evaluate heuristic/combined confidence outputs using **Brier score** and reliability diagrams; prohibit invented or uncalibrated confidence percentages.
* Prohibit any claim of "enterprise-equivalent" detection without independent, reproducible evidence and full disclosure of non-comparable cells and limitations.

## Consequences

* Detection progress may look more conservative than marketing claims from commercial vendors, but every published figure will be verifiable and operationally trustworthy for security engineers.
* Requires maintaining a clean, representative benign corpus alongside isolated malware evaluation infrastructure before M6 can exit.
