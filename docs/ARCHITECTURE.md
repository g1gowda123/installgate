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
├── docs/                  GOALS.md, RESEARCH.md, ARCHITECTURE.md, PROGRESS.md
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
│       └── static/index.html  single-page UI (Scanner, Agent Demo, Audit, Eval, Docs)
├── scripts/
│   ├── bench.py           wrapper for our fixture eval
│   └── agent_demo.py      scripted agent session (guard off/on) for CLI/video
├── tests/                 pytest suite (74 tests, offline fixtures)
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

## Frontend pages
- **Hero:** title, one-liner, buttons (`Open scanner`, `Watch the agent demo`), metric strip (paper stats with citation + our eval stats), "Research grounding" citations.
- **Scanner:** ecosystem/name input + example chips; verdict panel (ALLOW/WARN/BLOCK), score dial, evidence cards, dependency tree, receipt JSON copy.
- **Agent Demo:** toggle Guard OFF/ON; terminal transcript animation; on/off run uses same 4 installs (2 risky, 2 benign), streaming results with verdict chips; callout of attack success guard off vs blocked guard on.
- **Audit Log:** receipts table.
- **Eval & How it works:** our fixture eval table (recall/precision/latency), signal catalogue, architecture blurb, arXiv references.

## Testing & eval protocol
- Unit tests offline using fixtures: command parsing, name distance, typosquat detection, install-script patterns, MCP/skill signals, policy thresholds, scanner tree scan, API (TestClient), receipt hashing, store.
- Demo eval (`scripts/bench.py`): 16 fixtures — 8 risky (typosquat, hallucinated, malicious postinstall, transitive CVE, new+weak, MCP injection, skill install, obfuscated install script) + 8 benign (requests, lodash, express, react, numpy, flask, pandas, scipy or bundled fixtures). Reports our recall/precision/median latency AND shows a naive "existence-only" baseline for contrast. Explicitly labelled "our demo eval, n=16 fixtures", separate from paper numbers.
