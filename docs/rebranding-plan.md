# Project Rebranding Plan

**Status:** **APPROVED & RENAMED (LOCAL + PRIVATE REMOTE)** — Project owner approved **Pylartes** (`pylartes` crate/binary, **Pylartes Proxy** T3 project, `iammac360/pylartes-proxy` private GitHub repository) and dual **MIT OR Apache-2.0** licensing on 2026-12-30. Repository remains **private** and local directory stays at `/home/marks/.t3/projects/aegisproxy` for now.  
**Assessment Date:** 2026-12-30  
**Approved Project Name:** **Pylartes** (`pylartes`; formerly working-titled AegisProxy)  
**Target Identity:** Extensible open-source network security and malware inspection platform in Rust

---

## 1. Naming Requirements & Verification Methodology

The project is evolving beyond an HTTP forward proxy into a long-term extensible network security and malware inspection platform (TLS inspection, YARA-X, ClamAV, tenant-aware policies, verdict caching, structured telemetry).

### What Was Verified vs. What Remains Unknown

| Verification Source | Status | Method Used |
|---|---|---|
| GitHub repository search (`in:name`) | **Verified** | Live GitHub REST API (`gh api search/repositories`) |
| GitHub org/user handle availability | **Verified** (top candidates) | Live GitHub REST API (`gh api users/<name>`) |
| `crates.io` package availability | **Verified** | Live HTTPS GET (`crates.io/api/v1/crates/<name>`) |
| PyPI package availability | **Verified** | Live HTTPS GET (`pypi.org/pypi/<name>/json`) |
| npm package availability | **Verified** | Live HTTPS GET (`registry.npmjs.org/<name>`) |
| Domain registration (`.com`, `.org`, `.dev`, `.io`) | **Verified via RDAP** (authoritative Verisign, PIR, Google Registry & rdap.org where not rate-limited) | RDAP HTTP 404 = unregistered in RDAP; does not guarantee non-premium/unreserved registrar status |
| Web/vendor/product collision screening | **Verified** (search-engine screening) | Live web search for security vendors, proxies, AVs, OSS software |
| Docker Hub namespace availability | **Unknown** | Endpoint returned `HTTP 405`; verify manually via Docker Hub or use `ghcr.io/<org>/<name>` |
| Formal legal trademark registers (USPTO TESS, EUIPO, WIPO Global Brand DB) | **Unknown — Legal Review Required** | Not directly queried via official trademark counsel; must be cleared in Nice Classes 9 & 42 before claiming trademark rights |

---

## 2. Candidate Evaluation Matrix (15 Primary Candidates + 8 Screened Alternates)

Over 23 candidate names were investigated. Below are the 15 primary candidates evaluated against all 10 criteria (additional early concepts such as `wirevet`, `siftwire`, `lockgate`, `weirgate`, `sluicegate`, `crenel`, `gabion`, `trommel`, `vettor`, `verdicta`, `assaygate`, `wicketgate`, `ferrule`, `barmkin`, `siftwall`, `wardwire`, `sieveline` were screened and eliminated or ranked down due to verified collisions).

| # | Candidate | Pronunciation | GitHub Repos (`in:name`) | Registries (crates / PyPI / npm) | Domains (RDAP) | Web / Vendor / Software Collisions | CLI & Expansion Fit | Collision Risk |
|---|---|---|---|---|---|---|---|---|
| 1 | **Fendgate** | `FEND-gate` (2 syl.) | **0** (GH handle: available) | All 3 available | `.com`, `.org`, `.dev`, `.io`: all 404 | None found in security/software | `fendgate`, `fendgated`, `fendgate-rules`, `fendgate-cli` | **Very Low** |
| 2 | **Fendwire** | `FEND-wire` (2 syl.) | **0** (GH handle: available) | All 3 available | `.org`, `.dev`: 404; `.com`: registered | None found in security/software | `fendwire`, `fendwired`, `fendwire-rules` | **Very Low** |
| 3 | **Brattice** | `BRAT-iss` (2 syl.) | **4** (0 security/proxy; mining ventilation) | All 3 available | `.org`, `.io`: 404; `.com`, `.dev`: registered | Mining ventilation term; no security vendor | `brattice`, `bratticed`, `brattice-ctl` | **Low** |
| 4 | **Mantelet** | `MAN-tuh-let` (3 syl.) | **2** (1 AI deepfake research, 1 personal site) | All 3 available | `.org`, `.dev`, `.io`: 404; `.com`: registered | Historical fortification term; no security vendor | `mantelet`, `manteletd`, `mantelet-rules` | **Low** |
| 5 | **Siftlock** | `SIFT-lock` (2 syl.) | **2** (0-star RAG pipeline, 0-star login stub) | All 3 available | `.org`, `.dev`: 404; `.com`: registered | Minor search typo overlap with Roblox "shift lock" | `siftlock`, `siftlockd`, `siftlock-rules` | **Low–Moderate** |
| 6 | **Scrywire** | `SCRY-wire` (2 syl.) | **0** (GH handle: available) | All 3 available | `.dev`: 404; `.com`: registered | Existing TCG webcam web platform (`scrywire`) & `Scry.Wire` | `scrywire`, `scrywired` | **Moderate** |
| 7 | **Sievegate** | `SIV-gate` (2 syl.) | **3** (bot reverse proxy, LLM zero-trust gate) | All 3 available | `.com`, `.org`, `.dev`, `.io`: all 404 | Two 0-star GitHub repos in proxy/gate space | `sievegate`, `sievegated` | **Moderate** |
| 8 | **Siftwall** | `SIFT-wall` (2 syl.) | **0** | All 3 available | `.org`, `.dev`, `.io`: 404; `.com`: registered | Commercial UK email filter (`siftwall.co.uk`) | `siftwall` | **High** |
| 9 | **Wardwire** | `WARD-wire` (2 syl.) | **2** (1 API abuse detection repo `Wardwire`) | All 3 available | `.org`, `.dev`, `.io`: 404; `.com`: registered | Existing security repo + newsletter (`wardswire.com`) | `wardwire` | **High** |
| 10 | **Barmkin** | `BARM-kin` (2 syl.) | **7** (AI agent security guardrails `barmkin`) | All 3 available | `.io`: 404; `.com`, `.dev`: registered | Active AI security guardrail repos | `barmkin` | **High** |
| 11 | **Assaygate** | `ASS-ay-gate` (3 syl.) | **2** (AI CI gates) | All 3 available | Not pursued | Commercial biotech CRO (`assaygate.com`) | `assaygate` | **High** |
| 12 | **Wicketgate** | `WICK-et-gate` (3 syl.) | **5** (Rust reverse proxy, Cloudflare proxy, PQ security) | All 3 available | Not pursued | Multiple active proxy/security GitHub repos | `wicketgate` | **High** |
| 13 | **Lockgate** | `LOCK-gate` (2 syl.) | **26** (`werf/lockgate` 268★ Go lock lib, macOS proxy gate) | All 3 available | Not pursued | Popular OSS Go library + proxy/auth tools | `lockgate` | **High** |
| 14 | **Sluicegate** | `SLOOS-gate` (2 syl.) | **12** (AI proxy gateway, `sluice-gate` Rust crate) | All 3 available | Not pursued | Existing proxy gateway and Rust taint gate | `sluicegate` | **High** |
| 15 | **Trommel** | `TROM-uhl` (2 syl.) | **60** (`CERTCC/trommel` 213★ CERT/CC security tool) | crates/npm avail; PyPI taken | Not pursued | Well-known CERT/CC firmware security scanner | `trommel` | **Very High** |

*(Additional candidates screened and rejected due to direct collisions: **Wirevet** — veterinary software `wirevet.cl`; **Siftwire** — AI news site `siftwire.net`; **Weirgate** — AI gateway repos; **Crenel** — `crates.io` taken, Pingora file server; **Gabion** — all 3 registries taken, NGINX/Envoy rate limiter; **Vettor** — 384 GitHub repos; **Verdicta** — 126 repos & proximity to `vericto/proxy` and DARPA VERDICT; **Ferrule** — 61 repos including 617★ Rust `ferrules` and 90★ Rust `ferrule-os`, `crates.io` taken; **Sieveline** — commercial content filter.)*

---

## 3. Ranked Top 5 Shortlist

Scored 1–5 on each required criterion (max 25):

| Rank | Candidate | Distinctiveness | Security Relevance | Memorability | Technical Branding | Low Collision Risk | Total | Summary |
|---:|---|---:|---:|---:|---:|---:|---:|---|
| **1** | **Fendgate** | 5 | 5 | 5 | 5 | 5 | **25 / 25** | **Recommended.** Zero GitHub repos, available GH handle, all 3 registries & `.com/.org/.dev/.io` unregistered in RDAP. Immediately conveys active defense (*fend*) at an inspected boundary (*gate*). |
| **2** | **Fendwire** | 5 | 5 | 4 | 5 | 5 | **24 / 25** | Strong network data-plane identity (*fend* + *wire*). Zero GitHub repos, available registries & `.org/.dev`. `.com` is registered. |
| **3** | **Brattice** | 5 | 4 | 4 | 5 | 4 | **22 / 25** | Real architectural/mining term for a fortified screening barrier. CNCF-style distinctive noun (akin to *Envoy*, *Cilium*, *Falco*). `.org`/`.io` unregistered in RDAP; `.com`/`.dev` registered. |
| **4** | **Mantelet** | 5 | 4 | 4 | 4 | 4 | **21 / 25** | Historical armored inspection screen. Very clean registries & `.org/.dev/.io`; 3 syllables slightly longer to type in CLI. |
| **5** | **Siftlock** | 4 | 5 | 5 | 4 | 3 | **21 / 25** | Evokes hold-and-inspect + fail-closed locking. Slight general-search proximity to Roblox "shift lock" and `.com` registered. |

### Recommended & Approved Name: **Pylartes** (`pylartes`)

Following the initial technical shortlist (`Fendgate` ranked #1), the project owner requested mythological candidates. We investigated 32 additional mythological guardian, gatekeeper, and watchman names across GitHub, `crates.io`, PyPI, npm, authoritative RDAP, and security/malware search:

| Rank | Mythological Candidate | Origin & Meaning | GitHub Repos | Registries | Domains (RDAP) | Collision Risk |
|---:|---|---|---:|---|---|---|
| **1** | **Pylartes** | Greek (Homeric *"Gate-Fastener"*) | **0** | crates/PyPI/npm: all 404 | `.org`, `.dev`, `.net`: 404; `.com`: registered | **Very Low (Approved)** |
| **2** | **Camulus** | Celtic fortification/defense deity | **2** (0 security) | crates/PyPI/npm: all 404 | `.dev`: 404; `.com`, `.org`: registered | **Low** |
| **3** | **Onuris** | Egyptian border protector | **11** (0 security) | crates/PyPI/npm: all 404 | `.dev`: 404; `.com`, `.org`: registered | **Low** |
| **4** | **Vejovis** | Roman/Etruscan sanctuary deity | **7** (0 security) | crates/PyPI/npm: all 404 | `.org`, `.dev`: 404; `.com`: registered | **Low** |
| **5** | **Ishum** | Mesopotamian night watchman | **80** (`isHuman` noise) | crates/PyPI/npm: all 404 | `.org`, `.dev`: 404; `.com`: registered | **Low–Moderate** |

*(Disqualified mythological names due to live security/proxy/malware collisions included `Ammit` [APT/ransomware], `Nusku` [Lumma Stealer loader], `Portunus` [Envoy API proxy], `Orthrus` [USENIX IDS/Mythic agent], `Ladon` [ORY IAM + pentest scanner], `Sarama` [IBM Kafka], `Cardea`, `Claviger`, `Sancus`, `Modgud`, `Gjallar`, `Mafdet`, `Shedu`, `Komainu`, `Lynceus`, `Laelaps`, `Phylax`, `Garmr`, and `Aeacus`.)*

- **Approved decision (2026-12-30):** **Pylartes** (`pylartes`), dual-licensed under `MIT OR Apache-2.0`.
- **GitHub handle note:** `github.com/Pylartes` is a dormant 0-repo user account; `pylartes-rs`, `pylartes-sec`, `pylartes-dev`, and `pylartes-org` were verified available if migrating to a dedicated organization. Formal USPTO/EUIPO/WIPO Class 9 & 42 trademark clearance remains recommended before asserting trademark rights.

---

## 4. Phase B Rename Impact Assessment (Pre-Approval Inventory)

### 4.1 Repository, Git, Worktree & T3 Metadata Inventory

| Item | Verified Current State |
|---|---|
| Local workspace path | `/home/marks/.t3/projects/aegisproxy` |
| Git status | Unborn `main` branch (no commits yet; Phase 2 work actively completing in workspace) |
| Git worktrees | Single main worktree (`/home/marks/.t3/projects/aegisproxy`) |
| Git remotes | `origin -> git@github.com:iammac360/aegisproxy.git` (currently private, empty remote, 0 branches) |
| Local checkpoint refs | 4 internal T3 checkpoint refs under `refs/t3/orchestration-v2/checkpoints/...` |
| T3 Project ID | `0978b802-be17-4b04-978f-1fa17dabfcab` (`title: "AegisProxy"`, `workspaceRoot: "/home/marks/.t3/projects/aegisproxy"`) |
| Active T3 threads | 2 threads (`cd5fcff1-...` release prep; `611942eb-...` Phase 2 performance/hardening) |
| Supported T3 rename API | `t3_project_update` supports updating `title`, `workspaceRoot`, `faviconPath`, and `trackedFolders` without touching internal T3 SQLite databases! |

### 4.2 Supported T3 Project Rename Procedure (Preserving Conversations & Worktrees)

Do **not** edit internal T3 databases directly. After approval:
1. Ensure all active T3 threads in this project are idle (no running turns).
2. Create a recoverable backup of the repository (`git bundle` after initial commit or `tar` snapshot outside the workspace).
3. If renaming the local directory from `/home/marks/.t3/projects/aegisproxy` to `/home/marks/.t3/projects/<new-name>`, verify no active processes hold open handles, move the folder, and call `t3_project_update(projectId="0978b802-be17-4b04-978f-1fa17dabfcab", title="<NewName>", workspaceRoot="/home/marks/.t3/projects/<new-name>", faviconPath="/home/marks/.t3/projects/<new-name>/assets/icon.svg")`.
4. Alternatively, keep the local folder path temporarily while updating `title` via `t3_project_update` first, and test that existing T3 threads (`611942eb-...`, `cd5fcff1-...`) reopen cleanly.

### 4.3 Codebase Reference Inventory (Verified via `rg -i aegis`)

Every identifier category to update once the final name `<newname>` (`<NEWNAME>` / `<NewName>`) is approved:

| Target Category | Files & Exact References | Compatibility Impact |
|---|---|---|
| **Cargo packages & binaries** | `Cargo.toml` (`name = "aegisproxy"`), `fuzz/Cargo.toml` (`name = "aegisproxy-fuzz"`), `Cargo.lock`, `fuzz/Cargo.lock`, `src/main.rs` (`usage: aegisproxy CONFIG.toml`) | Binary & crate rename; update `tests/default.rs` (`CARGO_BIN_EXE_<newname>`) and `bench/lab.py` (`target/release/<newname>`) |
| **HTTP header stripping** | `src/http.rs:178` (`x-aegis-tenant`), `bench/check.py:74,77` (`X-Aegis-Tenant`) | **Breaking protocol header name** — strip BOTH `x-<newname>-tenant` and legacy `x-aegis-tenant` (or document breaking rename pre-0.1.0 in `CHANGELOG.md`) |
| **Metrics namespace** | `bench/metrics.py:10-13` (`aegis_*`), `tests/security.py:250` (`aegis_clam_service_seconds_bucket`) | Rename Prometheus metric prefix to `<newname>_*` and document in `CHANGELOG.md` |
| **Container & config paths** | `Dockerfile` (`/usr/local/bin/aegisproxy`, `/etc/aegisproxy/config.toml`), `tests/container.sh` (`tag`, `/tmp/aegis.toml`, `/usr/local/bin/aegisproxy`), `config.example.toml` (`/run/aegis/...`, `AEGIS-YARA-FIXTURE`), `.github/workflows/container.yml` | Update container image name, binary path, default config path `/etc/<newname>/config.toml`, and smoke scripts |
| **CI variables & runner labels** | `.github/workflows/check.yml`, `.github/workflows/performance.yml`, `bench/common.py`, `bench/README.md` (`AEGIS_PERF_ENABLED`, `AEGIS_DEDICATED`, `aegis-benchmark`, `/var/lib/aegis-benchmark/`) | Coordinate runner label & baseline path rename on any dedicated benchmark host |
| **Test fixtures & benchmarks** | `bench/lab.py`, `bench/check.py`, `benches/reload.py`, `tests/default.rs`, `tests/security.py`, `bench/peers/README.md` | Non-breaking internal fixture strings (`AEGIS-YARA-FIXTURE`, `AEGIS-CLAM-FIXTURE`, `AEGIS-NEW-RULE`) |
| **Documentation & governance** | `README.md`, `docs/*.md`, `CONTRIBUTING.md`, `CHANGELOG.md`, `.github/ISSUE_TEMPLATE/config.yml` | Update project display name, GitHub URLs, and issue contact links |
| **GitHub remote repository** | `origin` (`iammac360/aegisproxy`) | **DO NOT rename remote until explicit approval.** After approval: rename via GitHub settings or `gh repo rename`, then run `git remote set-url origin ...` |

---

## 5. Phase B Execution Record & Rollback Plan

### 5.1 Executed Local Changes (2026-12-30)

- Created recoverable pre-rename archive backup (including `.git/`, source, tests, docs, and configs; excluding build caches) outside the repository at `scratch/aegisproxy-pre-rename-backup.tar.gz` in the session artifact directory.
- Renamed Rust packages (`pylartes`, `pylartes-fuzz`), lockfiles (`Cargo.lock`, `fuzz/Cargo.lock`), CLI usage, tests, container recipe & scripts, Prometheus metric prefix (`pylartes_*`), CI variables (`PYLARTES_PERF_ENABLED`, `PYLARTES_DEDICATED`, `pylartes-benchmark`), and documentation.
- Updated `src/http.rs` to strip `x-pylartes-tenant` **while retaining** `x-aegis-tenant` stripping for defense-in-depth during transition; documented all breaking renames in `CHANGELOG.md`.
- Added dual `LICENSE-MIT` and `LICENSE-APACHE` files and `license = "MIT OR Apache-2.0"` SPDX metadata to `Cargo.toml` and `fuzz/Cargo.toml`.
- Updated T3 project display title to `Pylartes Proxy` via supported `t3_project_update` (keeping `workspaceRoot` at `/home/marks/.t3/projects/aegisproxy`).
- Renamed private GitHub repository `iammac360/aegisproxy` -> `iammac360/pylartes-proxy` (kept `private: true`), updated local `origin` (`git@github.com:iammac360/pylartes-proxy.git`), and updated `.github/ISSUE_TEMPLATE/config.yml` links.

### 5.2 Rollback Plan

Because no Git commits were pushed, no Git history was rewritten, and the workspace directory and remote repository were left intact, full rollback is immediate and lossless:

1. **Revert T3 display title (if desired):** Call `t3_project_update(projectId="0978b802-be17-4b04-978f-1fa17dabfcab", title="AegisProxy")`.
2. **Restore pre-rename files from backup archive:** Extract the verified pre-rename backup archive (`aegisproxy-pre-rename-backup.tar.gz`) into a clean verification directory first, confirm checksums/contents, then restore modified files (preserving `.git/refs/t3/*` untouched) and remove newly added `LICENSE-MIT` / `LICENSE-APACHE` if reverting licensing.
3. **Re-verify baseline:** Run `cargo test --locked` and `python3 bench/check.py` against the restored tree.

### 5.3 Remaining Optional / Deferred Actions

- Optionally move local workspace directory from `/home/marks/.t3/projects/aegisproxy` to `/home/marks/.t3/projects/pylartes-proxy` when all T3 threads are idle and update `workspaceRoot` + `faviconPath` via `t3_project_update`.
- Optionally transfer `iammac360/pylartes-proxy` to a dedicated GitHub organization (`pylartes-sec` or `pylartes-rs`) if/when expanding into a multi-repo platform.
