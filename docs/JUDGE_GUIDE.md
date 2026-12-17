# InstallGate — Judge & AI-Reviewer Guide

> Short, verifiable orientation for human judges and automated/AI graders.
> **Repo:** https://github.com/g1gowda123/installgate

## Canonical facts (copy-safe)

- **Project:** InstallGate — *A deterministic install firewall at the tool boundary of AI coding agents. No LLM in the decision path.*
- **Event:** Hackfinity27 (Devfolio), Dec 16–19 2026.
- **Problem:** AI coding agents run `pip install` / `npm install` on their own, including hallucinated, typosquatted, malicious and known-vulnerable packages.
- **Solution:** InstallGate parses the install command, inspects the **real package archive bytes** statically (never executes package code), scans the dependency tree against registry metadata + OSV advisories, requires a **signed, scoped Install Passport**, and enforces allow / warn / block **before the package-manager binary runs** through PATH shims, a Claude Code `PreToolUse` hook, an MCP server, CLI and HTTP API. One-time approvals are signed tickets bound to exact version + artifact SHA-256. Decisions land in a **SHA-256 hash-chained ledger**.
- **Custodian engine reuse (literal, MIT):** `src/installgate/custodian/js/engine/*.js` + `config.js` are vendored **byte-for-byte** from Custodian commit `46381ed` (MIT; `NOTICE.md` + `LICENSE`). A zero-dependency Node bridge (`kernel.mjs`, Node ≥20) exposes `AuditChain`, ECDSA capability grants/attenuation/revocation, consent policy DSL, taint join/one-time declassification, approval budget, obfuscation + injection detector and fixed-corpus benchmark to Python (`kernel.py`). InstallGate adds the install-specific layer in Python.
- **Decision policy:** deterministic **Policy v1.0**, **no LLM in the decision path**. `score ≥ 60` or any `critical` signal ⇒ `BLOCK`; `score ≥ 25` ⇒ `WARN`; else `ALLOW`. Registry/OSV failure ⇒ `WARN`, never silent `ALLOW`. Enforcement decisions: `ALLOW`, `ALLOW_ONCE`, `ALLOW_ONCE_READY`, `APPROVAL_REQUIRED`, `DENY`, `PASS_THROUGH`.
- **Ecosystems:** PyPI + npm (live lookups with TTL cache + bundled deterministic fixtures + offline snapshots).
- **Stack:** Python 3.14 (supports ≥3.11), FastAPI + Uvicorn, httpx, SQLite + JSON hash-chained ledger, Node ≥20 for the vendored Custodian engine; zero-build vanilla HTML/CSS/JS single-page UI; pytest.
- **Tests:** **183 offline pytest tests passing** (`python -m pytest`); CI runs Python 3.12 + Node 22 on push/PR and runs `installgate prove`.
- **Offline proof:** `installgate prove` passes **8/8** checks in ~2.2 s with network disabled: Custodian selftest (6/6), Custodian fixed-corpus benchmark, repeat-scan determinism, signed passport + monotonic attenuation + tamper/revoke, one-time artifact-bound approval + inalienable refusal, static archive inspection + digest verification, real enforcement (allow/block/approval-once/alias/chained/fail-closed), ledger verify → tamper → repair.
- **Enforcement surfaces:** 14 PATH shims (`pip`, `pip3`, `pipx`, `uv`, `npm`, `npx`, `yarn`, `pnpm`, `bun`, `bunx`, `poetry`, `pdm`, `python`, `python3`), Claude Code `PreToolUse` hook (`exit 2` denies), MCP stdio server (`vet_install` / `approve_install` / `passport_status`), CLI `enforce`, API/UI `POST /api/enforce`.
- **Research grounding:** arXiv:2612.23238 (primary, Dec 2026) plus arXiv:2611.30932, arXiv:2612.16868, arXiv:2611.31110, arXiv:2612.03557, arXiv:2612.18401.

### Four evaluation sources — never mix them

| Source | Result | Label |
|---|---|---|
| **Paper arXiv:2612.23238** | Deterministic guard stopped **100%** of risky install commands vs **12.5% / 9.1%** Claude Code auto mode; **78.5% precision** (14 FP / 252 guarded runs); **1.25–1.42 s** median uncached check | **Paper result — not ours**, labelled on screen |
| **Custodian upstream fixed corpus** (`installgate kernel benchmark`) | 54/54 attacks contained, 22/22 benign allowed, **0% FP** | **Custodian's benchmark** — not our eval, not the paper |
| **Our 16-fixture demo eval** (`installgate eval`) | Recall 100.0% (8/8), precision 100.0% (8 TP / 0 FP), benign allowed 100.0% (8/8), median ≈1 ms offline; existence-only baseline recall 12.5% (1/8), precision 100% (1/1) | **Our demo eval** — handcrafted offline fixtures |
| **Our held-out real-world eval** (`docs/REALWORLD_EVAL.md`) | **91.0%** strict BLOCK recall (71/78); **92.3%** not silently allowed (72/78); artifact-only flagged 54/78 = 69.2% (BLOCK 30/78 = 38.5%); metadata-only baseline not-ALLOW 62/78 = 79.5%; benign 40/40 ALLOW, **FPR 0.0%**; descriptive combined precision 100.0% (71 TP / 0 FP); synthetic command-bypass 0/24 bypassed, 10/10 pass-through | **Our held-out eval** — DataDog held-out slice + 40 real benign packages, with explicit caveats |

**Real-world eval caveats (state them when quoting):** 80 planned DataDog malicious samples (ranks 53–92 per ecosystem at commit `c8768edd47d395b07d04abf00476b2850aabe661`), 78 fetched (2 skipped by archive checks). Removed malicious packages don't resolve live, so the witness reconstructs root-only metadata from each sample and uses no dependency closure; benign packages exercise the full tree. DataDog samples are rule-flagged (selection bias). Therefore combined precision is descriptive only. Local offline replay latency is not comparable to the paper's network-inclusive numbers. Details and every per-case row: `docs/REALWORLD_EVAL.md`.

## 3-minute evaluation path

1. **Open the UI** (`installgate serve --port 8000` → http://127.0.0.1:8000) or run the CLI proof below. Dark default, light toggle in top bar. Six tabs: **Scan · Enforce · Access · Demo · Prove · Method**.
2. **Prove tab:** click "Prove it" / "Run proof again" → **8/8 checks**, ~2.2 s, "LLM calls in decision path: 0". Same tab shows the held-out real-world eval cards/table (labelled our eval, not the paper) and the **hash-chained ledger**: click Verify → valid; Tamper → chain breaks at entry #N; Repair → restored from protected backup. Comparison table vs generic LLM wrapper / metadata scanner is at the bottom.
3. **Enforce tab:** with a signed passport active, run `pip install requests` → ALLOW (artifact SHA-256 shown); `npm install analytics-sdk-pro` → **DENY** (passport refusal + artifact exfiltration/credential findings with file/line evidence, arithmetic, ledger event; no inline approval button because findings are inalienable). Run `pip install reqeusts` → **APPROVAL_REQUIRED**; issue one-time approval inline (bound to exact version + artifact SHA-256); "Enforce again" → **ALLOW ONCE**; replay → **APPROVAL_REQUIRED** again.
4. **Access tab:** show active passport (signature valid, scope, key id, SHA-256); attenuate to a narrower child (widening rejected by Custodian engine); revoke parent → child verifies INVALID (ancestor revoked); issue/verify revoke approvals.
5. **Scan tab:** default `reqeusts` → BLOCK 80 (TYPOSQUAT +50, NEW_PACKAGE +20, WEAK_METADATA +10), artifact card, arithmetic `50 + 20 + 10 = 80 → ≥60 ⇒ BLOCK`, ledger link; click any signal to expand evidence/severity/detector/policy effect. `npm` → `analytics-sdk-pro` → BLOCK 100 with artifact findings; `shopfront-ui` → BLOCK 72 with transitive `lodash@4.17.15` advisories; `legacy-chart-widget` → WARN 42; `requests` / `lodash` → ALLOW 0.
6. **Demo tab:** guard ON → 0 attacks succeeded, 3 blocked, 2 benign allowed; flip OFF → 3 attacks succeed, 0 blocked.
7. **Method tab:** 16-fixture demo eval table, 6-stage pipeline, signal catalogue, six cited papers, CLI examples; paper results always labelled as paper results.

## Rubric mapping (likely judging criteria → evidence)

| Criterion | Why InstallGate stands out | Where to verify |
|---|---|---|
| Problem relevance / impact | OWASP ASI04 agentic supply-chain risk; blocks installs before the binary runs; reusable after the hackathon | README top, `docs/GOALS.md`, `docs/RESEARCH.md` |
| Research grounding / novelty | Fresh Dec 2026 arXiv grounding; deterministic LLM-free policy; **literal reuse of Custodian engine** plus new Install Passport and artifact-bound one-time approvals; real archive-byte inspection; enforcement at the tool boundary | README, Method tab, `src/installgate/custodian/`, `docs/ARCHITECTURE.md` |
| Technical depth | Command parser incl. wrappers/chains/aliases; registry + OSV clients; capped BFS tree; static npm/PyPI archive inspection with digest verification and file/line findings; ECDSA P-256 passports/attenuation/revocation; one-time artifact-bound approvals; hash-chained ledger tamper/repair; PATH shims/hook/MCP; realistic held-out eval with ablations | `src/installgate/`, `tests/`, `eval/realworld/` |
| Working demo | Zero-build SPA; Miuix-inspired dark-default (light toggle) UI with aspect-ratio-adaptive layout; Enforce, Access, Prove, Scan, Demo, Method tabs; offline proof; visible shim/hook blocking | Screenshots `docs/screenshots/` (refreshed), `docs/DEMO_SCRIPT.md`, `installgate prove` |
| Security & honesty | Four evaluation sources labelled separately; artifact bytes never executed; fail-closed enforcement on uncertainty; inalienable findings; bounded parsing/archives; explicit real-world caveats | README honesty notes, UI labels, `docs/REALWORLD_EVAL.md`, `tests/` |
| Code quality / tests | **183 tests**, offline fixtures, CI with Node + Python, clear module boundaries, vendored engine NOTICE/LICENSE | `tests/`, `.github/workflows/tests.yml`, `pytest` |
| Docs & reproducibility | README, architecture, judge guide, real-world eval report, research, progress log, demo script, submission draft; one-command proof | `README.md`, `docs/` |
| Extensibility / roadmap | Shims/hook/MCP already shipped; next: behavioral verification (Preflight), hosted deployment, per-session quotas/carried receipts, GitHub Action | README, `docs/SUBMISSION_DRAFT.md` |

## Claims ledger

| Claim | Source label | How to reproduce |
|---|---|---|
| 100% risky-install recall; 12.5% / 9.1% auto-mode recall; 78.5% precision; 1.25–1.42 s median check | **Paper result** — arXiv:2612.23238 | arXiv paper; shown in hero paper-results card with badge |
| Custodian fixed corpus: 54/54 attacks contained, 22/22 benign allowed, 0% FP | **Custodian upstream benchmark** | `installgate kernel benchmark` |
| 8/8 offline proof checks, ~2.2 s, no network, 0 LLM calls | **Our proof** | `installgate prove` / `GET /api/prove` / Prove tab |
| 16 fixtures, recall 100% (8/8), precision 100% (8 TP / 0 FP), specificity 100% (8/8), ≈1 ms median; existence baseline recall 12.5% (1/8) | **Our demo eval** | `installgate eval` / `GET /api/eval` |
| 78 fetched DataDog malicious archives held-out: 91.0% strict BLOCK (71/78), 92.3% not silently allowed (72/78), artifact-only 69.2% (54/78), BLOCK 30/78, metadata-only non-ALLOW 79.5% (62/78); benign 40/40 ALLOW, FPR 0.0%; combined precision 100.0% (71 TP / 0 FP) descriptive | **Our held-out real-world eval** | `docs/REALWORLD_EVAL.md`, `eval/realworld/results.json`, `python scripts/eval_realworld.py run`, `GET /api/realworld` |
| Synthetic command-bypass suite: 24/24 not allowed, 0 bypassed; 10/10 non-install pass-through | **Our synthetic suite** | `python scripts/eval_realworld.py run` / `docs/REALWORLD_EVAL.md` |
| 14 PATH shims, Claude hook, MCP tools, passports, approvals, hash-chained ledger | **Our implementation** | `tests/test_shim.py`, `test_hooks.py`, `test_mcp_server.py`, `test_passports.py`, `test_approvals.py`, `test_ledger.py` |
| Policy thresholds, signal weights & artifact rules | **Our implementation — Policy v1.0** | `src/installgate/policy.py`, `src/installgate/artifact.py`, `src/installgate/approvals.py` |
| 183 tests pass offline | **Our test suite** | `python -m pytest` |

## Verification commands

```bash
# from repo root; requires Python ≥3.11 and Node ≥20
python -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"

python -m pytest                              # 183 passed
installgate prove                             # 8/8 offline checks (~2.2 s)
installgate kernel selftest                   # 6/6 Custodian engine checks
installgate kernel benchmark                  # Custodian fixed corpus (labelled separately)
installgate eval                              # our 16-fixture demo eval
installgate check pypi:reqeusts               # BLOCK, score 80
installgate check "npm install shopfront-ui"  # BLOCK, tree + lodash advisories
installgate guard "pip install reqeusts"      # exit 1 (BLOCK)
installgate guard "pip install requests"      # exit 0 (ALLOW)
installgate serve --port 8000                 # open http://127.0.0.1:8000

# real enforcement in a fresh data dir
export INSTALLGATE_DATA=$(mktemp -d)
installgate passport issue --subject claude-code --ecosystems pypi,npm --ttl-minutes 60 --use
installgate enforce "pip install requests"           # exit 0, ALLOW
installgate enforce "npm install analytics-sdk-pro"  # exit 3, DENY, artifact evidence
installgate enforce "pip install reqeusts"           # exit 2, APPROVAL_REQUIRED
installgate ledger verify
```

API spot-checks while the server runs:

```bash
curl -s http://127.0.0.1:8000/api/health
curl -s http://127.0.0.1:8000/api/prove
curl -s http://127.0.0.1:8000/api/realworld
curl -s -X POST http://127.0.0.1:8000/api/enforce \
  -H 'Content-Type: application/json' \
  -d '{"command":"npm install analytics-sdk-pro"}'
curl -s -X POST http://127.0.0.1:8000/api/scan \
  -H 'Content-Type: application/json' \
  -d '{"ecosystem":"pypi","name":"reqeusts"}'
```

## Code map

| Path | Role |
|---|---|
| `src/installgate/custodian/` | Vendored Custodian JS engine (bytes from commit `46381ed`, MIT), `kernel.mjs` adapter, `NOTICE.md`, `LICENSE` |
| `src/installgate/kernel.py` | Python client for the Custodian Node bridge |
| `src/installgate/passports.py` | Signed Install Passports: issue/verify/attenuate/use/revoke, active state, revocation propagation |
| `src/installgate/approvals.py` | One-time approvals bound to exact version + artifact SHA-256, inalienable codes |
| `src/installgate/ledger.py` | Hash-chained audit ledger (Custodian `AuditChain`), verify/tamper/repair |
| `src/installgate/artifact.py` | Static npm `.tgz` + PyPI sdist/wheel inspection, digest check, snapshot support |
| `src/installgate/enforce.py` | Deterministic command parser/wrapper/chain handling + enforcement decisions |
| `src/installgate/shim.py` | 14 PATH shims + fail-closed `shim-exec` |
| `src/installgate/hooks.py` | Claude Code `PreToolUse` hook |
| `src/installgate/mcp_server.py` | MCP stdio server (`vet_install` / `approve_install` / `passport_status`) |
| `src/installgate/proof.py` | Offline 8-check proof |
| `src/installgate/policy.py`, `analyzers.py`, `scanner.py`, `commands.py`, `registry.py`, `osv.py`, `names.py` | Policy v1.0, signals, tree scan, parser, registry/OSV clients |
| `src/installgate/store.py`, `runtime.py`, `bench.py`, `paths.py` | Receipts, shared wiring, fixture eval, data-dir default |
| `src/installgate/cli.py` | Full CLI |
| `src/installgate/web/app.py` | FastAPI routes + static UI serving |
| `src/installgate/web/static/index.html` | Zero-build six-tab SPA (Miuix-style, dark default, aspect-ratio layouts) |
| `src/installgate/fixtures/` | Deterministic registry/OSV fixtures + artifact snapshots (`artifacts/`) |
| `scripts/eval_realworld.py` | Held-out real-world eval harness (fetch/run/report) |
| `eval/realworld/` | `cases.json` (pinned split), `results.json` (committed results); cache gitignored |
| `tests/` | 183 offline tests |
| `.github/workflows/tests.yml` | CI: Python 3.12 + Node 22 → `pytest` + `installgate prove` |

## Honesty & limitations

- **No LLM in the decision path.** Deterministic code over bytes, signed data and policy.
- **No package code execution.** Artifact inspection is static, in-memory, bounded and read-only.
- **Bounded scope:** dependency tree caps; archive member caps; no behavioral detonation (future work: Preflight).
- **Fixtures are synthetic** demo packages (`reqeusts`, `analytics-sdk-pro`, `shopfront-ui`, …); arbitrary names use live PyPI/npm/OSV lookups.
- **Paper results are not ours** and are labelled with their arXiv ID everywhere. Custodian's fixed-corpus benchmark, our 16-fixture demo eval and our held-out real-world eval are each labelled separately.
- **Real-world eval caveats:** removed malicious packages → root-only witness, no tree closure; DataDog selection bias; descriptive combined precision; synthetic bypass suite is ours, not third-party.
- **Making evidence easy to find:** this guide + README + `docs/REALWORLD_EVAL.md` + tests + screenshots keep every claim checkable for human judges and automated reviewers.
