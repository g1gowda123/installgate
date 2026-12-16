# InstallGate — Architecture

## Stack
- **Core engine:** Python 3.14, stdlib + `httpx` (async/sync HTTP), SQLite (stdlib `sqlite3`)
- **Web/API:** FastAPI + Uvicorn, static single-page frontend (vanilla HTML/CSS/JS, no build step)
- **CLI:** `python -m installgate` / console script `installgate`
- **Tests:** pytest (offline, fixtures/mocks for registry + OSV)
- **No LLM in the decision path.** Optional `explain` hook reserved for later (Ollama).

## Flow
```
                 pip install reqeusts
agent/tool  ──▶  command parser ──▶  Scanner
                                      │
             ┌────────────────────────┼──────────────────────────────┐
             ▼                        ▼                              ▼
      Registry client          OSV advisory client            Static analyzers
   (fixtures overlay →        (fixture advisories →        (install scripts, metadata,
    live PyPI / npm JSON)      live api.osv.dev)             typosquat / name distance)
             └────────────────────────┼──────────────────────────────┘
                                      ▼
                             Deterministic policy
                        (signals → points → score → ALLOW/WARN/BLOCK)
                                      ▼
                    Receipt (reasons, evidence, tree, hash) ──▶ SQLite
                                      ▼
                      CLI output / Web UI / Audit log
```

## Directory layout
```
hackthononline/
├── docs/                  GOALS.md, RESEARCH.md, ARCHITECTURE.md, PROGRESS.md, JUDGE_GUIDE.md, DEMO_SCRIPT.md, SUBMISSION_DRAFT.md, screenshots/
├── src/installgate/
│   ├── __init__.py        version, package metadata
│   ├── __main__.py        python -m installgate
│   ├── models.py          dataclasses: PackageRef, Signal, Finding, TreeResult, Receipt
│   ├── commands.py        install-command parser (pip, npm, pnpm, yarn, uv)
│   ├── names.py           popular-package list, Levenshtein, typosquat scoring
│   ├── registry.py        PyPI + npm clients, fixture overlay, cache, clean snapshots
│   ├── osv.py             OSV query client + fixture advisories
│   ├── analyzers.py       install-script patterns, metadata signals, MCP/skill signals
│   ├── policy.py          weights + scoring → ALLOW/WARN/BLOCK + receipt hash
│   ├── scanner.py         orchestrates single package + dependency tree scan
│   ├── store.py           SQLite receipt ledger
│   ├── cli.py             check / guard / serve / eval
│   ├── bench.py           our fixture eval (also scripts/bench.py wrapper)
│   ├── fixtures/          registry.json + osv.json (deterministic demo)
│   └── web/
│       ├── app.py         FastAPI app + API routes + static serving
│       └── static/index.html  single-page UI (Scan, Agent Demo, Audit Log, Method; Miuix-style, dark-default theme, aspect-ratio-adaptive layouts)
├── scripts/
│   ├── bench.py           wrapper for our fixture eval
│   └── agent_demo.py      scripted agent session (guard off/on) for CLI/video
├── .github/workflows/     tests.yml (pytest CI)
├── tests/                 pytest suite (79 tests, offline fixtures)
├── pyproject.toml
└── README.md
```

## Data model (key)
- `PackageRef(ecosystem: "pypi"|"npm", name: str, version: str|None)`
- `Signal(code, title, severity: "info"|"low"|"medium"|"high"|"critical", points, evidence, source)`
- `Finding` = signal + human details
- `DependencyNode(ecosystem, name, version, depth, parent, signals, vulns)`
- `Receipt(id, created_at, command, root, verdict, score, signals, tree, policy_version, receipt_sha256)`
- Verdict thresholds (tunable in `policy.py`): `score >= 60 → BLOCK`, `>= 25 → WARN`, else `ALLOW`.
  A single critical signal (known malicious / install-script exfil / not-found slopsquat pattern) forces BLOCK.

## Deterministic policy highlights
- **Typosquat** near popular package (Levenshtein ≤2 or separator swap) and not the popular package → high points (BLOCK on its own if very close + new/low-adoption).
- **Not found** in registry → BLOCK ("hallucinated or unregistered name; attacker can register it"), suggest nearest known names.
- **Suspicious install script** (npm pre/post/install hooks with `curl|wget|base64|eval|child_process|fs.readFile|process.env|https?://` etc.) → high/critical.
- **Known-vulnerable dependency** (OSV) → `high` for high/critical severity else medium; critical when root package itself has a known malware advisory (MAL-*).
- **New / single-release package** (first publish <30 days, releases ≤2) → medium.
- **Weak metadata** (no license / no repo / no description) → low/medium.
- **MCP/skill red flags** (prompt-injection text in description/readme, `curl|bash` instructions, credentials to stdout) → high.
- If live registry is unavailable and no fixture exists → WARN ("could not verify"), never silently ALLOW.

## API
- `GET /api/health` → `{status, version, policy_version}`
- `POST /api/scan` `{ecosystem, name, version?}` → Receipt JSON (also stored)
- `POST /api/scan/command` `{command}` → parses command, scans each package, returns receipts
- `GET /api/receipts?limit=50` → recent receipts (audit log)
- `GET /api/receipts/{id}` → single receipt
- `GET /api/fixtures` → demo package shortcuts for UI chips
- `GET /api/eval` → cached eval results (from bench) or runs bench on fixtures
- `GET /api/demo/session?mode=off|on` → scripted agent session steps with real receipts
- `GET /` → single page app

## Registry behavior
1. **Fixture overlay** (`src/installgate/fixtures/registry.json`) is checked first for demo packages (marked `_fixture: true` / `source: "fixture"`).
2. Otherwise live fetch: PyPI `https://pypi.org/pypi/{name}/json`; npm `https://registry.npmjs.org/{name}`
   + downloads `https://api.npmjs.org/downloads/point/last-week/{name}` (best-effort).
3. HTTP results cached in-process + optional SQLite/JSON cache in `data/cache.json` (TTL 1h) to make repeat demos fast and robust.
4. On network error: fall back to bundled clean snapshots (for common clean examples) or return `unreachable` status.

## Frontend pages (Miuix/HyperOS-inspired SPA, zero build step)
- **Theme system:** CSS custom properties on `:root` (dark default: black `#000` background, `#1a1a1a`/`#242424` surfaces, `#3482ff` primary) and `:root[data-theme="light"]`; top-bar sun/moon toggle persists choice in `localStorage` (`installgate-theme`). Dark is always the default — `prefers-color-scheme` is intentionally ignored; an inline head script applies the stored theme before first paint.
- **Responsive layout (width + aspect ratio):** base column max 900 px. `@media (min-width:1024px)` switches to a 1120 px laptop grid; `@media (min-width:1024px) and (min-aspect-ratio:16/9)` widens the stage to 1320 px with larger columns for 16:9/ultrawide canvases; `@media (min-width:900px) and (max-aspect-ratio:4/3)` collapses the grids back into one 820 px column on tall/square canvases (tablet portrait, split-screen, 4:3); `@media (orientation:landscape) and (max-height:560px)` switches to a compact two-column shape for landscape phones/short windows; `@media (max-width:640px/520px)` compacts padding, stacks columns and makes chips horizontally scrollable.
- **Hero:** headline + lede on the left; compact clickable **Paper results** card on the right (arXiv:2612.23238, labelled paper results). No disclaimer paragraph in the Method tab; attribution is via label, hero, and section headings.
- **Tabs:** Miuix-style segmented TabRow — **Scan**, **Agent Demo**, **Audit Log**, **Method**.
- **Scan:** prominent PyPI/npm toggle (blue active segment with icons) beside the pill search bar; **single-row**, ecosystem-filtered example chips with verdict dots (horizontally scrollable on narrow screens). Verdict layout: sticky summary card (package, verdict badge, risk ring /100, meta, nearest-name suggestion) + evidence column (signals with points and **click-to-expand details** — evidence, severity/weight, source, policy effect, why it matters; capped dependency tree with advisories; collapsible receipt JSON + copy).
- **Agent Demo:** Miuix switch for `InstallGate guard` (ON/OFF re-runs session), Run row, three stat tiles (attacks succeeded / blocked / guard latency), animated terminal, and grouped **Session trace** with verdict badges, signal chips and receipt IDs.
- **Audit Log:** four stat tiles (total/allowed/warnings/blocked) + receipts table; clicking a row expands its full JSON receipt.
- **Method:** our fixture-eval stats + `n=16` labelled eval table, then a laptop two-column grid: pipeline + signal catalogue on the left, research grounding papers + terminal CLI on the right.

## Testing & eval protocol
- Unit tests offline using fixtures: command parsing, name distance, typosquat detection, install-script patterns, MCP/skill signals, policy thresholds, scanner tree scan, API (TestClient), receipt hashing, store.
- Demo eval (`scripts/bench.py`): 16 fixtures — 8 risky (typosquat, hallucinated, malicious postinstall, transitive CVE, new+weak, MCP injection, skill install, obfuscated install script) + 8 benign (requests, lodash, express, react, numpy, flask, pandas, scipy or bundled fixtures). Reports our recall/precision/median latency AND shows a naive "existence-only" baseline for contrast. Explicitly labelled "our demo eval, n=16 fixtures", separate from paper numbers.
