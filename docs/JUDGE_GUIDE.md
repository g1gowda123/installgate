# InstallGate — Judge & AI-Reviewer Guide

> Short, verifiable orientation for human judges and automated/AI graders.
> **Repo:** https://github.com/g1gowda123/installgate

## Canonical facts (copy-safe)

- **Project:** InstallGate — *Antivirus for what AI coding agents install.*
- **Event:** Hackfinity27 (Devfolio), Dec 16–19 2026.
- **Problem:** AI coding agents run `pip install` / `npm install` on their own, including
  hallucinated, typosquatted, malicious and known-vulnerable packages.
- **Solution:** middleware/vetting gate at the agent's install boundary. It parses the install
  command, vets the package and its capped dependency tree against registry metadata, OSV
  advisories, static install-script analysis and agent-native text signals, then returns
  **ALLOW / WARN / BLOCK** with evidence and stores a **SHA-256 receipt** in SQLite.
- **Decision policy:** deterministic **Policy v1.0**, **no LLM in the decision path**.
  `score >= 60` or any `critical` signal → `BLOCK`; `score >= 25` → `WARN`; else `ALLOW`.
  Registry/OSV lookup failure → `WARN`, never silent `ALLOW`.
- **Ecosystems:** PyPI + npm (live lookups with on-disk TTL cache + bundled deterministic fixtures).
- **Stack:** Python 3.14 (supports ≥3.11), FastAPI + Uvicorn, httpx, SQLite, vanilla HTML/CSS/JS
  single-page UI (zero build step), pytest.
- **Tests:** 79 offline pytest tests passing (`python -m pytest`).
- **Research grounding:** arXiv:2612.23238 (primary, Dec 2026) plus arXiv:2611.30932,
  arXiv:2612.16868, arXiv:2611.31110, arXiv:2612.03557, arXiv:2612.18401.
- **Paper results (not ours, labelled as such in UI/README):** arXiv:2612.23238 reports a
  deterministic guard stopped 100% of risky install commands vs 12.5% / 9.1% for Claude Code
  auto mode, 78.5% precision (14 false alarms / 252 guarded runs), 1.25–1.42 s median uncached
  package check.
- **Our demo eval (handcrafted fixtures, labelled separately):** n=16 (8 risky, 8 benign),
  recall 100.0% (8/8), precision 100.0% (8 TP, 0 FP), benign allowed 100.0% (8/8), median
  latency ≈1–2 ms offline (single-digit/low-double-digit ms max; varies per run).
  Naive existence-only baseline: recall 12.5% (1/8), precision 100% (1/1).

## 3-minute evaluation path

1. **Open the UI** (`installgate serve --port 8000` → http://127.0.0.1:8000) or watch the demo
   video per `docs/DEMO_SCRIPT.md`.
2. **Agent Demo:** guard ON → 0 attacks succeeded, 3 blocked, 2 benign allowed; flip switch OFF
   → 3 attacks succeeded, 0 blocked. Every guarded install shows verdict, score, latency, top
   signal chips and a receipt ID in the Session trace.
3. **Scan:** default `reqeusts` → BLOCK 80 (TYPOSQUAT +50, NEW_PACKAGE +20, WEAK_METADATA +10). Click any signal to expand its evidence, severity/weight, detector source, policy effect and why it matters;
   switch to **npm** → `shopfront-ui` → BLOCK 72 with transitive `lodash@4.17.15` carrying two
   OSV advisories; `legacy-chart-widget` → WARN 42 (transitive CVEs only); `requests` /
   `lodash` → ALLOW 0.
4. **Audit Log:** stat tiles + receipt table; tapping a row expands the full JSON receipt + hash.
5. **Method tab:** our fixture eval table (`Our demo eval — n=16 handcrafted fixtures`), pipeline,
   signal catalogue, six cited papers, CLI examples. Paper results are labelled with a
   `Paper results` badge; our eval is labelled `Our demo eval`.

## Rubric mapping (likely judging criteria → evidence)

| Criterion | Why InstallGate stands out | Where to verify |
|---|---|---|
| Problem relevance / impact | Directly addresses OWASP ASI04 agentic supply-chain risk; one-liner is immediately legible; reusable after the hackathon | README top, `docs/GOALS.md`, `docs/RESEARCH.md` |
| Research grounding / novelty | Built on fresh Dec 2026 arXiv papers; deterministic LLM-free policy at the agent tool boundary; extends paper's PyPI reference to npm + PyPI, receipts, agent-native signals | README research section, Method tab, `docs/RESEARCH.md` |
| Technical depth | Command parser (9+ install forms), registry + OSV clients, capped BFS dependency tree, typosquat Damerau–Levenshtein, install-script static analysis, prompt-injection/agent-skill signals, SHA-256 receipts, SQLite ledger | `src/installgate/`, `docs/ARCHITECTURE.md` |
| Working demo | Zero-build SPA + FastAPI; Miuix/HyperOS-inspired dark-by-default (light toggle) UI whose layout shape adapts to width and aspect ratio (laptop / wide 16:9 / tall 4:3 / landscape phone / mobile); live scanner with click-to-expand signal explanations, guard-switch agent demo, audit log, Method tab; offline-safe fixtures | Screenshots `docs/screenshots/01`–`11`, `docs/DEMO_SCRIPT.md` |
| Security & honesty | Paper vs our-eval numbers labelled separately everywhere; fail-closed to WARN; no real execution/detonation; evidence strings per signal; bounded latency | README honesty note, UI labels, `tests/` |
| Code quality / tests | 79 pytest tests, offline fixtures, CI workflow, custom regression tests for CLI parser, clear module boundaries | `tests/`, `.github/workflows/tests.yml`, `pytest` |
| Docs & reproducibility | README, architecture, research, progress log, demo script, submission draft, this guide; one-command quickstart; HTTP API table | `README.md`, `docs/` |
| Extensibility / roadmap | Hook/PATH shim, optional local explanation layer (never decides), sandboxed behavioral checks (Preflight), GitHub Action/pre-commit | README "What's next", `docs/SUBMISSION_DRAFT.md` |

## Claims ledger

| Claim | Source label | How to reproduce |
|---|---|---|
| 100% risky-install recall, 12.5% / 9.1% auto-mode recall, 78.5% precision, 1.25–1.42 s median check | **Paper result** — arXiv:2612.23238 | `docs/RESEARCH.md` / arXiv paper; shown in hero Paper-results card with badge |
| 16 fixtures (8 risky, 8 benign), recall 100% (8/8), precision 100%, benign allowed 100%, ≈1–2 ms median | **Our demo eval** — offline handcrafted fixtures | `installgate eval` or `GET /api/eval` |
| Existence-only baseline: recall 12.5% (1/8), precision 100% (1/1) | **Our demo eval** | `installgate eval` / `GET /api/eval` |
| Policy thresholds & signal weights | Our implementation — Policy v1.0 | `src/installgate/policy.py`, Method tab catalogue |
| 79 tests pass offline | Our test suite | `python -m pytest` |

## Verification commands

```bash
# from repo root, Python 3.11+
python -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"

python -m pytest                         # 79 passed
installgate eval                         # our fixture eval: 100% recall / precision / specificity
installgate check pypi:reqeusts          # BLOCK, score 80
installgate check "npm install shopfront-ui"   # BLOCK, tree shows lodash@4.17.15 + 2 advisories
installgate guard "pip install reqeusts" # exit 1 (BLOCK)
installgate guard "pip install requests" # exit 0 (ALLOW)
installgate serve --port 8000            # open http://127.0.0.1:8000

# API spot-checks while server runs
curl -s http://127.0.0.1:8000/api/health
curl -s -X POST http://127.0.0.1:8000/api/scan \
  -H 'Content-Type: application/json' \
  -d '{"ecosystem":"pypi","name":"reqeusts"}'
curl -s 'http://127.0.0.1:8000/api/demo/session?mode=on'
curl -s http://127.0.0.1:8000/api/eval
```

## Code map

| Path | Role |
|---|---|
| `src/installgate/commands.py` | install-command parser (pip, pipx, uv, poetry, pdm, npm, pnpm, yarn, bun) |
| `src/installgate/registry.py` | fixture overlay → live PyPI/npm → TTL cache; fail-closed status |
| `src/installgate/osv.py` | OSV advisory lookups + fixture advisories |
| `src/installgate/names.py` | popular packages, Damerau–Levenshtein, typosquat detection |
| `src/installgate/analyzers.py` | suspicious install scripts, metadata, agent prompt-injection / install-instruction / secret-exposure signals |
| `src/installgate/policy.py` | weights, thresholds, ALLOW/WARN/BLOCK, receipt SHA-256 |
| `src/installgate/scanner.py` | single-package + capped dependency-tree scan with timing |
| `src/installgate/store.py` | SQLite receipt ledger |
| `src/installgate/bench.py` | 16-fixture demo eval + existence-only baseline |
| `src/installgate/cli.py` | `check`, `guard`, `eval`, `serve` |
| `src/installgate/web/app.py` | FastAPI routes + static UI serving |
| `src/installgate/web/static/index.html` | zero-build SPA (Miuix-style, dark-default theme, aspect-ratio-adaptive layouts) |
| `src/installgate/fixtures/` | deterministic registry + OSV fixtures |
| `tests/` | 79 offline tests (parser, names, analyzers, policy, scanner, store, API, CLI) |
| `.github/workflows/tests.yml` | CI: pytest on push / PR |

## Honesty & limitations

- **No LLM in the decision path.** An optional explanation layer is future work only.
- **No real package execution or sandbox detonation.** Evidence is metadata, registry/OSV data,
  static install-script analysis and agent-facing text heuristics.
- **Bounded scope:** dependency tree depth ≤3 / 25 nodes for fixtures (≤2 / 15 live); not a
  universal resolver across all ecosystems and not a full source-code audit.
- **Fixtures are synthetic** demo packages (`reqeusts`, `analytics-sdk-pro`, `shopfront-ui`, …).
  They are not claims about real packages with similar names; arbitrary user-typed names use
  live PyPI/npm/OSV lookups.
- **Paper results are not ours.** Every paper number is explicitly labelled `Paper results`
  with its arXiv ID; our handcrafted-fixture eval is labelled separately everywhere.
- **Making evidence easy to find:** this guide + README + tests + screenshots keep every claim
  checkable for both human judges and automated/AI reviewers.
