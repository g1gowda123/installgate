# InstallGate — Progress Log

> Update this file after every work session. New context: read `GOALS.md`, `RESEARCH.md`,
> `ARCHITECTURE.md`, then this file. Tick checkboxes as things actually become true.

## Status: MVP COMPLETE (local) — awaiting user go-ahead for external publish + submission

**Clock:** Hackathon ends **Sat 19 Dec 2026, 01:00 IST**. Internal target submit **Fri 18 Dec, 20:00 IST**.
Started Wed 16 Dec 2026 ~20:15 IST.

## Done
- [x] Read hackathon page + dashboard; checked existing 4 projects
- [x] Explored Jeevan's prior projects (`Custodian`, `Neoblocker`, `Chronicle`/`SPORE`, `MemCheck`)
- [x] Researched fresh arXiv papers; chose **InstallGate** grounded in arXiv:2612.23238
- [x] Created `docs/GOALS.md`, `docs/RESEARCH.md`, `docs/ARCHITECTURE.md`, `docs/PROGRESS.md`
- [x] Verified environment: Python 3.14 + uv, Node 26, npm 12, RTX 4060; PyPI/npm/OSV APIs reachable
- [x] `pyproject.toml`, package skeleton, venv with fastapi/uvicorn/httpx/pytest
- [x] Models, popular names, command parser, fixture registry + fixtures (`src/installgate/fixtures/`)
- [x] Registry clients (fixture overlay → live PyPI/npm → disk TTL cache; fail-closed to WARN)
- [x] OSV client + fixture advisories
- [x] Analyzers (install scripts, metadata, typosquat, MCP/skill agent-native signals)
- [x] Policy v1.0 + SHA-256 receipts + SQLite store
- [x] Scanner (single package + capped dependency tree, per-receipt latency)
- [x] CLI (`check`, `guard`, `eval`, `serve`) + fixed `_parse_ref` crash for bare names / pins / `@`
- [x] FastAPI app + endpoints (`/`, `/api/health`, `/api/scan`, `/api/scan/command`, `/api/receipts`, `/api/eval`, `/api/demo/session`, `/api/fixtures`)
- [x] Frontend SPA — restyled in **Miuix / Xiaomi HyperOS** aesthetic (pure black surfaces, rounded cards, blue `#3482ff` accent, MiSans/Inter stack); tabs **Scan · Agent Demo · Audit Log · Method**
- [x] **Responsive laptop layout** (≥1024 px → 1120 px grid, two-column hero + verdict summary/evidence, two-column Agent Demo + Session trace, two-column Method catalogue/research) and mobile layout (≤640/520 px)
- [x] **Light mode toggle** in top bar (sun/moon), persisted in `localStorage`; **dark is the default** regardless of OS preference; semantic CSS variables for both themes
- [x] **Aspect-ratio-adaptive layout:** the UI changes shape based on canvas aspect as well as width — 16:9/wide canvases expand to a 1320 px stage and horizontal columns; tall/square canvases (≤4:3, e.g. tablet portrait or split-screen) collapse to one 820 px column; landscape phones / short windows (≤560 px tall) switch to a compact two-column shape; portrait phones stay stacked; light mode toggle persisted in `localStorage` (dark is always default)
- [x] **Click-to-expand risk signals:** every signal row opens evidence, severity/weight, detector source, policy effect and a "why it matters" explanation (keyboard-accessible button with `aria-expanded`)
- [x] UI polish: paper-results card in hero (labelled as paper), agent demo guard switch + session trace, audit row expand JSON, Method stats/eval table/pipeline/signal catalogue/research papers/CLI; verbose disclaimer block removed
- [x] Tests: **79 pytest tests passing** (offline fixtures; includes new `tests/test_cli.py` regression tests)
- [x] `scripts/bench.py` eval + `scripts/agent_demo.py` terminal demo
- [x] README with arXiv citations + regenerated screenshots (`01`–`11`) + metrics
- [x] 90-sec video shot list updated for the Miuix laptop UI (`docs/DEMO_SCRIPT.md`)

- [x] **Compact scanner controls:** prominent blue **PyPI / npm** toggle beside the search pill; example chips filtered per ecosystem and rendered on a single scrollable row instead of two wrapped lines
- **Public GitHub repo:** https://github.com/g1gowda123/installgate (pushed `main`, CI workflow `.github/workflows/tests.yml`)
- **AI/human judge docs:** `docs/JUDGE_GUIDE.md` with canonical facts, 3-minute path, rubric mapping, claims ledger, verification commands and code map; README quick-orientation table

## Remaining (external — await explicit user go-ahead)
- [ ] Deploy prepared public URL / tunnel (and set repo homepage if deployed)
- [ ] Record 90-sec video per `docs/DEMO_SCRIPT.md`
- [ ] Fill links in `docs/SUBMISSION_DRAFT.md`
- [ ] **Do not submit to Devfolio until user explicitly says so.**

## Decisions log
- **2026-12-16:** Chose InstallGate over ProvGuard/VoiceGuard/RuleRadar/HintFirst. Reason: highest judge legibility + deterministic live demo + killer paper stat + reusable security patterns.
- **2026-12-16:** No LLM in decision path; optional LLM explanation only later. Deterministic signals only for MVP.
- **2026-12-16:** Deterministic demo via fixture overlay (`src/installgate/fixtures/registry.json`, `osv.json`) + live registry/OSV for arbitrary packages. Paper numbers always labelled as paper results; our fixture eval labelled separately.
- **2026-12-16:** Single-page vanilla HTML/CSS/JS served by FastAPI for zero build-step reliability.
- **2026-12-16:** **UI restyle** after user rejected generic/neon hero: Miuix/HyperOS dark aesthetic only (no neon/gradients/grid, no neo-brutalism), compact clickable paper-results card instead of stat row, removed "no LLM" from hero, renamed tabs **Scan · Agent Demo · Audit Log · Method**, replaced demo mode buttons with a Miuix switch and session trace; Method timer note removed.
- **2026-12-16:** **Laptop-size UI** added after user feedback that the 900 px column wasted laptop screens: `@media (min-width:1024px)` 1120 px layout with two-column hero, verdict (sticky summary + evidence), Agent Demo, and Method grids.
- **2026-12-16:** **Light mode** added after user request: semantic CSS variables for dark/light, top-bar toggle with `aria-label`/`title`, `localStorage` persistence. **Dark is the default** — OS `prefers-color-scheme` is intentionally ignored; only an explicit user toggle stores light mode.
- **2026-12-16:** **Aspect-ratio layout pass** after user clarified they meant "expressive" as *the UI changing shape based on aspect ratio*, not Material-style expressive colour/icon treatment. An earlier colour/icon restyle was reverted to the original clean Miuix look; kept the functional asks (click-to-expand signal details, dark default). Added width+aspect-ratio media modes: 1320 px stage for ≥16:9, one 820 px column for tall ≤4:3 canvases, compact two-column shape for landscape phones / short windows, stacked portrait mobile.
- **2026-12-16:** Custodian (prior project) was **not** reused in code — InstallGate is Python/FastAPI with no shared files or runtime dependencies. Only high-level security patterns were carried over: deterministic enforcement outside the model, explainable decisions and tamper-evident SHA-256 audit receipts.
- **2026-12-16:** **Do not submit to Devfolio until user explicitly says so** (user instruction). `docs/SUBMISSION_DRAFT.md` is a draft only; do not use the Devfolio dashboard submit flow until Jeevan gives the word.

## Risks / watchouts
- Live registry calls can be slow/unavailable → always fall back to fixtures/cache; demo must work offline.
- Dependency tree scanning must be capped (depth ≤3, nodes ≤25) to keep latency ~1–3s.
- Avoid claiming the paper's benchmark as ours; clearly separate.
- Judges won't install a CLI → live hosted scanner + demo video are the main artifacts; CLI is bonus/credibility.
- Firefox screenshot automation sometimes captures a stale compositor frame right after tab/theme switches; take a throwaway screenshot + short wait before final captures.

## Our demo eval numbers (`installgate eval`, offline fixtures)
- Fixtures: **16** (8 risky, 8 benign) in `src/installgate/fixtures/`
- Guard recall (risky flagged WARN/BLOCK): **100.0% (8/8)**
- Guard precision: **100.0% (8 TP, 0 FP)**; benign allowed (specificity): **100.0% (8/8)**
- Median latency: **≈1–1.5 ms offline** (max ~10 ms; varies run-to-run)
- Naive existence-only baseline: recall **12.5% (1/8)**, precision **100% (1/1)**
- Paper results (arXiv:2612.23238, not ours): 100% risky-install recall, 78.5% precision, 1.25–1.42 s median uncached check
