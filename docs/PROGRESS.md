# InstallGate — Progress Log

> Update this file after every work session. New context: read `GOALS.md`, `RESEARCH.md`,
> `ARCHITECTURE.md`, then this file. Tick checkboxes as things actually become true.

## Status: BUILDING (initial scaffold)

**Clock:** Hackathon ends **Sat 19 Dec 2026, 01:00 IST**. Internal target submit **Fri 18 Dec, 20:00 IST**.
Started Wed 16 Dec 2026 ~20:15 IST.

## Done
- [x] Read hackathon page + dashboard; checked existing 4 projects
- [x] Explored Jeevan's prior projects (`Custodian`, `Neoblocker`, `Chronicle`/`SPORE`, `MemCheck`)
- [x] Researched fresh arXiv papers; chose **InstallGate** grounded in arXiv:2612.23238
- [x] Created `docs/GOALS.md`, `docs/RESEARCH.md`, `docs/ARCHITECTURE.md`, `docs/PROGRESS.md`
- [x] Verified environment: Python 3.14 + uv, Node 26, npm 12, RTX 4060; PyPI/npm/OSV APIs reachable

## In progress / Next up (MVP build order)
1. [ ] `pyproject.toml`, package skeleton, venv with fastapi/uvicorn/httpx/pytest
2. [ ] Models, popular names, command parser, fixture registry + fixtures
3. [ ] Registry clients (fixtures → live PyPI/npm → cache/fallback)
4. [ ] OSV client + fixture advisories
5. [ ] Analyzers (install scripts, metadata, typosquat, MCP/skill signals)
6. [ ] Policy + receipts + SQLite store
7. [ ] Scanner (single + dependency tree, caps, timing)
8. [ ] CLI (`check`, `guard`, `serve`, `eval`)
9. [ ] FastAPI app + endpoints
10. [ ] Frontend SPA (hero/scanner/agent demo/audit/eval)
11. [ ] Tests (pytest) + run
12. [ ] `scripts/bench.py` demo eval (recall/precision/latency + naive baseline)
13. [ ] `scripts/agent_demo.py` terminal demo
14. [ ] Run app locally, screenshot/verify UI, fix bugs
15. [ ] README with arXiv citations + screenshots + metrics
16. [ ] 90-sec video script + record
17. [ ] Deploy live URL / tunnel
18. [ ] Devfolio draft submission + final polish

## Decisions log
- **2026-12-16:** Chose InstallGate over ProvGuard/VoiceGuard/RuleRadar/HintFirst. Reason: highest judge legibility + deterministic live demo + killer paper stat + reusable security patterns.
- **2026-12-16:** No LLM in decision path; optional LLM explanation only later. Deterministic signals only for MVP.
- **2026-12-16:** Deterministic demo via fixture overlay (`fixtures/registry.json`) + live registry/OSV for arbitrary packages. Paper numbers always labelled as paper results; our fixture eval labelled separately.
- **2026-12-16:** Single-page vanilla HTML/CSS/JS served by FastAPI for zero build-step reliability.

- **2026-12-16:** **Do not submit to Devfolio until user explicitly says so** (user instruction). `docs/SUBMISSION_DRAFT.md` is a draft only; do not use the Devfolio dashboard submit flow until Jeevan gives the word.

## Risks / watchouts
- Live registry calls can be slow/unavailable → always fall back to fixtures/cache; demo must work offline.
- Dependency tree scanning must be capped (depth ≤3, nodes ≤25) to keep latency ~1–3s.
- Avoid claiming the paper's benchmark as ours; clearly separate.
- Judges won't install a CLI → live hosted scanner + demo video are the main artifacts; CLI is bonus/credibility.

## Our demo eval numbers (fill after bench.py)
- Fixtures: TBD (target 16: 8 risky, 8 benign)
- Guard recall: TBD
- Guard precision / false blocks: TBD
- Median latency: TBD
- Naive existence-only baseline recall: TBD
