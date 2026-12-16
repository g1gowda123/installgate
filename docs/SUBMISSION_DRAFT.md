# InstallGate — Devfolio submission draft

> **STATUS: DRAFT ONLY — NOT SUBMITTED.** Per Jeevan's instruction, do not submit to
> Devfolio until he explicitly says so.

## Fields

- **Project name:** InstallGate
- **Tagline:** Antivirus for what AI coding agents install.
- **Hackathon:** Hackfinity27 (online, Dec 16–19, 2026; ends Sat 19 Dec 2026 01:00 IST; results 1 Jan 2027).

### Short description / elevator pitch

AI coding agents now run `pip install` and `npm install` on their own — including hallucinated,
typosquatted and known-vulnerable packages. InstallGate vets every install and its whole
dependency tree before it runs, then shows a SHA-256 receipt. Deterministic allow / warn / block
policy with no LLM in the decision path, grounded in December 2026 agentic supply-chain research
(arXiv:2612.23238).

### What inspired it

Recent arXiv papers show coding agents will happily install hallucinated, typosquatted and
vulnerable packages: arXiv:2612.23238 reports its deterministic guard stopped 100% of risky install
commands vs 12.5% / 9.1% for Claude Code auto mode (paper results). We wanted a usable, open,
one-command implementation that works for both PyPI and npm and leaves evidence behind.

### What it does

- **Install-command parser** for pip, pipx, uv, poetry, pdm, npm, pnpm, yarn, bun.
- **Whole dependency-tree vetting** (capped BFS) against registry metadata + OSV advisories.
- **Deterministic signals with evidence:** package not found (hallucination/slopsquatting),
  typosquat distance/separator tricks, npm lifecycle install-script static analysis (curl|sh,
  credential-file reads, secret env exfil, obfuscation), prompt-injection text aimed at agents,
  unsafe `curl|bash` instructions, secrets printed to stdout, vulnerable/CVE admissions across
  transitive dependencies, newness/weak metadata, and fail-closed unverifiable states.
- **Policy v1.0:** score ≥ 60 or any critical signal ⇒ BLOCK; ≥ 25 ⇒ WARN; else ALLOW.
- **Receipts + SQLite audit ledger:** evidence, dependency tree, score, latency, policy version,
  timestamp, SHA-256 hash. Raw JSON downloadable/copyable.
- **Web UI + API + CLI:** Miuix/HyperOS-inspired responsive web UI (laptop two-column layout,
  mobile layout, dark/light theme toggle) with live scanner, guard-switch agent demo, audit log,
  and Method/eval view with research citations; `installgate check | guard | eval | serve`.

### How we built it

Python 3.14, FastAPI + Uvicorn, httpx, SQLite, Pydantic, pytest; zero-build vanilla HTML/CSS/JS
single-page UI in a Miuix/Xiaomi HyperOS-inspired style with dark and light themes. Deterministic rule engine — no model calls in the decision path. Bundled fixtures
keep the demo deterministic and offline-safe while live PyPI/npm/OSV lookups handle arbitrary
packages. Architecture and signal catalogue in README and `docs/ARCHITECTURE.md`.

### Research grounding (fresh Dec 2026 arXiv papers)

- **arXiv:2612.23238** — *Vetting What AI Coding Agents Install* (14 Dec 2026). Primary grounding:
  deterministic LLM-free allow/warn/block guard at the agent tool boundary vetting the whole
  dependency tree; OWASP ASI04; paper results 100% risky-install recall, 78.5% precision,
  1.25–1.42 s median uncached check vs 12.5% / 9.1% Claude Code auto mode.
- **arXiv:2611.30932** — agent skill supply-chain study (48,682 ClawHub skills; 49.6% dep CVE,
  78.3% born vulnerable, 48.5% live payload execution) → agent-native signals.
- **arXiv:2612.16868** — malicious MCP server package signals → combined evidence, not a single
  API verdict.
- **arXiv:2611.31110**, **arXiv:2612.03557**, **arXiv:2612.18401** — related work / future work.

Numbers from the papers are labelled as paper results in the UI and README. Our own 16-fixture
demo eval is labelled separately (8/8 risky caught, 8/8 benign allowed, vs 1/8 recall for an
existence-only baseline).

### Challenges / what we learned

- Keeping latency low over live dependency graphs: caps (depth/nodes), parallel registry/OSV
  fetches, on-disk TTL cache, and never failing open when a registry or advisory lookup fails.
- Avoiding false claims: separating our handcrafted fixture eval from paper benchmarks, and
  requiring evidence strings for every signal.
- Designing a demo that works offline and in front of judges: deterministic fixtures overlay plus
  live lookup fallback for arbitrary names.

### What's next

- Optional local LLM explanation layer (Ollama) that only explains verdicts, never decides.
- PATH shims / Claude Code PreToolUse hook so `installgate` transparently intercepts installs.
- Sandboxed behavioral verification inspired by Preflight (arXiv:2611.31110).
- GitHub Action / pre-commit integration and hosted public scanner.

### Links / assets (fill once created)

- Live demo URL: TBD (not yet publicly deployed)
- GitHub repo: https://github.com/g1gowda123/installgate
- Demo video (90s): TBD
- Cover image: TBD

### Tech tags

Python, FastAPI, SQLite, httpx, CLI, HTML/CSS/JS, Security, Supply Chain, DevTools, AI Agents.
