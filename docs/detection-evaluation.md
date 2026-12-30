# Pylartes Proxy Detection Evaluation Methodology (M6)

**Status:** `Proposed` (Pre-Registered Methodology Blueprint — **no enterprise-equivalent detection efficacy is currently claimed**)  
**Target Milestone:** M6 (Enterprise Detection Validation)  
**Related ADR:** [ADR 011 · Statistical Detection Evaluation & Calibration Methodology](adr/011-detection-evaluation-and-calibration.md)

---

## 1. Epistemic & Anti-Hype Rules

1. **No unsupported claims.** Pylartes Proxy must **never** claim "enterprise-equivalent" or "99.x%" malware detection without independent, reproducible, statistically bounded evidence published alongside full limitations.
2. **Pre-registration before benchmarking.** Datasets, labeling ground truth, inclusion/exclusion rules, comparison configurations, statistical margins, and acceptance criteria must be locked and documented **before** running formal evaluation comparisons.
3. **No live malware in Git.** This repository holds only harmless synthetic fixtures (`PYLARTES-YARA-FIXTURE`, `PYLARTES-CLAM-FIXTURE`, standard harmless EICAR test string). Live malware corpora exist strictly inside air-gapped, access-controlled evaluation labs.
4. **No invented confidence scores.** Every probabilistic score or confidence indicator must be backed by empirical calibration measurements (Brier score and reliability diagrams) on held-out data.

---

## 2. Corpus Design & Governance

### 2.1 Malware Evaluation Corpus
Construct a versioned, SHA-256-indexed corpus stratified across:
- **File formats:** PE (`.exe`/`.dll`), ELF, Mach-O, PDF, Office (OLE/OOXML), scripts (PowerShell, JS, shell), archives/containers (when supported), and polyglot/disguised files.
- **Malware families & categories:** Infostealers, ransomware, loaders/droppers, RATs/backdoors, cryptominers, document exploits, and webshells.
- **Evasion & recency cohorts:** Unpacked vs. packed/obfuscated samples; historical known-signature cohort vs. fresh/recent cohort (time-split after rule/signature freeze to test generalization rather than memorization).
- **Strict train/tune/holdout split:** Any samples used to develop YARA rules, static heuristics, or calibration curves are permanently excluded from the final reported holdout evaluation split.

### 2.2 Benign False-Positive Corpus
A security proxy with high false positives is operationally unusable. Construct an equally rigorous clean corpus stratified across:
- Signed and unsigned legitimate open-source and commercial binaries (Rust/Go/C++ builds, UPX-packed benign tools, installers)
- Complex benign PDFs (embedded fonts, forms, scientific diagrams), Office documents (benign spreadsheets/macros), web assets (PNG, JPEG, WASM, JS bundles), and compressed archives
- Verified clean ground truth (multi-vendor consensus + provenance from trusted upstream release channels)

---

## 3. Core Metrics & Statistical Rigor

Never collapse evaluation into a single opaque "accuracy" percentage. Every M6 report must publish:

| Metric | Definition & Reporting Requirement | Initial Research Target (M4/M6) |
|---|---|---|
| **Precision** | `TP / (TP + FP)` on defined validation corpus with 95% Wilson CI | `≥ 95%` initial target on defined corpus |
| **Per-family Recall (TPR)** | `TP / (TP + FN)` reported **separately** per malware family and per file format (with 95% Wilson CI) | Measured & disclosed per cell; no hidden weaknesses |
| **Benign False-Positive Rate (FPR)** | `FP / (FP + TN)` reported separately by benign file type (with 95% Clopper-Pearson/Wilson CI) | Explicitly bounded per deployment profile |
| **Confidence Calibration** | **Brier score** (`mean((p_i - y_i)^2)`), Expected Calibration Error (ECE), and 10-bin reliability diagram | Computed empirically on held-out split; zero invented percentages |
| **Fail-Closed & Error Rate** | Fraction of timeouts, unsupported formats, parser rejections, and engine errors (reported separately from `TP`/`TN`—never silently dropped) | Disclosed per corpus slice |
| **Detection Latency & Cost** | P50, P95, P99, P99.9 scan latency, throughput (MB/s and req/s), CPU µs/req, and peak RSS by payload size & MIME | Measured per engine tier (YARA-X, ClamAV, M4 static, M5 sandbox) |

---

## 4. Enterprise & Peer Comparison Methodology

When comparing Pylartes Proxy against peer open-source proxies/scanners or commercial enterprise engines (subject to applicable vendor benchmarking license terms):

1. **Configuration equivalence:** Match exact test files, signature/database freeze date, maximum object size, timeout budgets, TLS inspection mode, and isolated hardware topology.
2. **Non-equivalent cells marked unavailable:** If a peer engine performs archive extraction, cloud sandboxing, or proprietary cloud lookup that Pylartes Proxy does not (or vice versa), document the capability difference explicitly and evaluate both **offline-equivalent** and **full-capability** tracks separately.
3. **Statistical significance:** Use **McNemar's test** (for paired binary detection differences on identical files) and **paired bootstrap 95% confidence intervals** (for latency and aggregate metric differences across repeated runs). Report *inconclusive* whenever confidence intervals cross the pre-registered decision margin.

---

## 5. Mandatory Public Limitations Disclosure

Every public detection report must include an explicit **Limitations & Non-Claims** section stating:
- Exact corpus dates, sample counts, and known family/format gaps (e.g., encrypted archives, password-protected payloads, platform-specific binaries).
- Exact versions of Pylartes Proxy, YARA-X, rule sets, ClamAV, CVD databases, and static/sandbox components.
- Distinction between **offline signature/static coverage** vs. **live zero-day / dynamic behavioural coverage**.
- Operational requirements outside the proxy (signature freshness automation, egress firewalls, quarantine storage, and incident response).
