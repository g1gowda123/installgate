# InstallGate

![tests](https://github.com/g1gowda123/installgate/actions/workflows/tests.yml/badge.svg)

**Antivirus for what AI coding agents install.**

**Repo:** https://github.com/g1gowda123/installgate · **Judge / AI-reviewer guide (rubric map + claims ledger):** [`docs/JUDGE_GUIDE.md`](docs/JUDGE_GUIDE.md)

AI coding agents now run `pip install` and `npm install` on their own — including **hallucinated**, **typosquatted** and **known-vulnerable** packages. InstallGate vets every install and its whole dependency tree **before it runs**, then shows a receipt.

> Built for **Hackfinity27** (Dec 16–19, 2026). Deterministic policy: **no LLM in the allow / warn / block decision path**.

![InstallGate landing page](docs/screenshots/01-hero.png)

Dark-by-default **Miuix / Xiaomi HyperOS**-inspired UI whose **layout shape adapts to width and aspect ratio**: 1120 px two-column laptop layout at ≥1024 px (expanded to 1320 px on wide 16:9 stages), a single 820 px column on tall/square canvases (≤4:3), a compact two-column shape on landscape phones, and stacked mobile below 640 px. Risk signals expand on click for evidence, severity/weight, detector, policy effect and why it matters. Light-mode toggle in the top bar (choice persisted in `localStorage`; dark is always the default).

| Scanner verdict | Guarded agent demo |
|---|---|
| ![Scanner](docs/screenshots/02-scanner.png) | ![Agent demo](docs/screenshots/03-demo-on.png) |
| **Audit log** | **Method & evidence** |
| ![Audit log](docs/screenshots/05-audit.png) | ![Method](docs/screenshots/06-eval.png) |
| **Method — pipeline, signals & papers (laptop)** | **Light mode** |
| ![Method grid](docs/screenshots/07-method-grid.png) | ![Light mode](docs/screenshots/09-light-mode.png) |
| **Risk signal expanded (click any signal)** | **Landscape phone — compact 2-col shape** |
| ![Signal detail](docs/screenshots/10-signal-detail.png) | ![Landscape phone](docs/screenshots/11-landscape-phone.png) |

More screenshots (unguarded demo `04-demo-off.png`, mobile `08-mobile-hero.png`) in [`docs/screenshots/`](docs/screenshots/).
Demo plan + Devfolio draft live in [`docs/DEMO_SCRIPT.md`](docs/DEMO_SCRIPT.md) and [`docs/SUBMISSION_DRAFT.md`](docs/SUBMISSION_DRAFT.md) (draft only — not submitted).

### For judges & AI reviewers — quick orientation

| What to know | Where to find it |
|---|---|
| **Canonical facts** (project, policy thresholds, stack, tests, paper vs our eval) | [`docs/JUDGE_GUIDE.md`](docs/JUDGE_GUIDE.md#canonical-facts-copy-safe) |
| **3-minute demo path** (Agent Demo → Scan → Audit → Method) | [`docs/DEMO_SCRIPT.md`](docs/DEMO_SCRIPT.md), [`docs/JUDGE_GUIDE.md`](docs/JUDGE_GUIDE.md#3-minute-evaluation-path) |
| **Rubric mapping + claims ledger** (claim → source label → reproduce) | [`docs/JUDGE_GUIDE.md`](docs/JUDGE_GUIDE.md#rubric-mapping-likely-judging-criteria--evidence) |
| **Architecture & code map** | [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) and below |
| **Research grounding (6 arXiv papers)** | [`docs/RESEARCH.md`](docs/RESEARCH.md) and below |
| **Verify in one command each** | `python -m pytest` (79 tests) · `installgate eval` (our fixture eval) · `installgate serve --port 8000` |

---

## The problem in one screenshot

```
$ agent: "Let me install the dependencies."
$ pip install reqeusts          # guard OFF: lookalike of 'requests' installs silently
$ npm install analytics-sdk-pro # guard OFF: postinstall reads ~/.npmrc and exfiltrates it
$ npm install shopfront-ui      # guard OFF: lodash@4.17.15 with known CVEs enters the tree
```

With InstallGate at the tool boundary:

```
BLOCK  pypi:reqeusts@0.0.1            score 80/100  ·  2 ms
  [CRITICAL +50] TYPOSQUAT: edit distance 1 from popular PyPI package 'requests'
  [MEDIUM   +20] NEW_PACKAGE: first published 2026-12-12, 1 version, 3 weekly downloads
  [LOW      +10] WEAK_METADATA: no license, no repository
  receipt rcpt_…  ·  sha256 …  ·  policy v1.0
```

A `BLOCK` stops the install before execution. A `WARN` asks for confirmation. An `ALLOW` passes in milliseconds. Every decision becomes a SHA-256 receipt in a local SQLite audit log.

---

## 60-second quickstart

```bash
# from the repo root (Python 3.11+)
uv venv .venv
uv pip install --python .venv/bin/python -e ".[dev]"
source .venv/bin/activate

# 1) start the web UI + JSON API (live PyPI/npm + OSV lookups)
installgate serve --port 8000
#    open http://127.0.0.1:8000
#    (offline-only: installgate serve --no-live)

# 2) or use the CLI
installgate check pypi:reqeusts
installgate check "npm install shopfront-ui"
installgate check npm:lodash@4.17.15 --json
installgate guard "pip install reqeusts"     # exit 0 ALLOW · 2 WARN · 1 BLOCK
installgate eval                             # our deterministic fixture eval
```

`python -m installgate …` works too.

---

## What it does

| Capability | Detail |
|---|---|
| **Install-command parser** | `pip` / `pip3` / `pipx install`, `python -m pip install`, `uv pip install` / `uv add`, `poetry add`, `pdm add`, `npm install/i/add`, `pnpm add/install`, `yarn add/install`, `bun add/install`. Handles pins, scoped npm names, flags, skips URLs/local paths/VCS. |
| **Registry clients** | Live PyPI (`pypi.org/pypi/{name}/json`) + npm (`registry.npmjs.org`, weekly downloads from `api.npmjs.org`), with on-disk TTL cache and bundled deterministic fixtures. If lookup fails, the verdict is WARN (`REGISTRY_UNREACHABLE`) — never a silent ALLOW. |
| **Whole dependency tree** | Capped BFS over dependencies (depth ≤ 3 / 25 nodes for fixtures, ≤ 2 / 15 for live) with de-dupe and cycle protection. Known-vulnerable transitive deps are caught, e.g. `shopfront-ui → lodash@4.17.15`. |
| **Advisory checks** | OSV API (`api.osv.dev/v1/query`) for every resolved node, with fixture overlay + cache. `MAL-*` / malware advisories are critical. |
| **Typosquat / slopsquat detection** | Damerau–Levenshtein distance + separator normalisation against a curated list of popular PyPI/npm packages. Suggests nearest names for hallucinated packages. |
| **Install-script static analysis** | Scans npm `preinstall` / `install` / `postinstall` / `prepare` for remote-script piping, credential-file access (`~/.npmrc`, `~/.ssh`), secret env access, outbound calls, obfuscation (`base64`, `eval`, `child_process`) and file exfiltration. |
| **Agent-native signals** | Prompt-injection text aimed at agents in descriptions/READMEs, `curl … | bash` install instructions, and instructions that print tokens/secrets to stdout. Covers MCP-server and agent-skill packages. |
| **Deterministic policy** | Signals carry points + severity. `score ≥ 60` or any `critical` signal ⇒ **BLOCK**; `score ≥ 25` ⇒ **WARN**; else **ALLOW**. |
| **Evidence receipts** | Full receipt JSON (signals, evidence, dependency tree, score, latency, policy version, timestamp) stored in SQLite with a SHA-256 over canonical JSON. |
| **Web UI + API** | FastAPI backend and a zero-build single-page UI in a Miuix/HyperOS-inspired style: width- and aspect-ratio-adaptive layout (laptop / wide 16:9 / tall 4:3 / landscape phone / mobile), dark-default theme with light toggle, live scanner with prominent PyPI/npm toggle, ecosystem-filtered one-line examples and click-to-expand signal explanations, agent demo with a guard switch, audit log, Method tab with eval table + research citations. |
| **CLI** | `check`, `guard`, `eval`, `serve`. |

### Non-goals (48h scope)

- No real execution or sandbox detonation of packages — static evidence + registry + advisories only.
- Not a universal dependency resolver across every ecosystem; tree scanning is deliberately capped.
- No full source-code audit of arbitrary packages (install scripts + metadata + README signals only).
- No LLM in the allow/warn/block policy path.

---

## Research grounding (arXiv, November–December 2026)

> **All numbers marked “paper result” belong to the cited papers, not to InstallGate.**
> Our own numbers are labelled **“our demo eval”** and use 16 handcrafted fixtures.

### Primary paper

**[arXiv:2612.23238](https://arxiv.org/abs/2612.23238) — Vetting What AI Coding Agents Install: Threats, Requirements and a Reference Implementation (Dec 2026)**

- **Paper result:** a deterministic guard stopped **100%** of risky install commands issued by models across 2 models × 21 tasks × 630 runs, versus **12.5%** (claude-haiku-5-5) and **9.1%** (claude-opus-5-5) recall for Claude Code auto mode.
- **Paper result:** **78.5% precision** in 252 guarded runs (14 false alarms); **1.25–1.42 s** median uncached package check.
- Connects agent installs to **OWASP ASI04 — Agentic Supply Chain Vulnerabilities** and **ECMA-434 item 7.3.4 “Third-Party Component Vetting”**.
- Recommends a **guard that decides allow / warn / block by policy without a language model** at the agent's tool boundary, vetting the whole dependency tree against registry + advisory + malware records.

**How InstallGate builds on it:** same deterministic, LLM-free policy at the tool boundary and full dependency-tree vetting; extended from the paper's PyPI reference to **npm + PyPI**, live hosted scanner UI, SHA-256 audit receipts, agent-native (MCP/skill) signals, and a scripted guard-off/on demo. No source code from the paper was reused.

### Secondary papers

| Paper | Key paper findings | How InstallGate uses it |
|---|---|---|
| [arXiv:2611.30932](https://arxiv.org/abs/2611.30932) — *Carried-Over and Agent-Native Threats in the Supply Chain of LLM Agent Skills* (23 Nov 2026) | 48,682 ClawHub skills; **49.6%** of skills with resolvable deps depend on a CVE-affected version; **78.3%** of those born vulnerable; live agent executes injected payload in **48.5%** of flagged skills | Agent-native README/description signals; flags “born vulnerable” combos of new package + advisory |
| [arXiv:2612.16868](https://arxiv.org/abs/2612.16868) — *Characterizing Malicious MCP Server Packages: Observable Signals and Security Scanner* (10 Dec 2026) | 264 labeled MCP packages; security-sensitive capabilities also appear in benign packages; scanners trade recall vs specificity (Cisco 100% recall / **0% specificity**; MCP Shield **3.05%** recall) | Combined signals with evidence, never a single-API “malicious” verdict; prompt-injection-in-description heuristic |
| [arXiv:2611.31110](https://arxiv.org/abs/2611.31110) — *Preflight: Agentic Last-Mile Verification for AI Software Supply Chains* (23 Nov 2026) | Program-scoped pre-execution verification with restricted execution and behavioral fingerprints | Related / future work for behavioral verification deeper than metadata/static evidence |
| [arXiv:2612.03557](https://arxiv.org/abs/2612.03557) — *Living-off-the-Agent: Enforcing MCP-to-Kernel Capability Boundaries* (2 Dec 2026) | Living-off-the-Agent compromises; cross-layer eBPF/Sysmon monitoring | Related / future work on capability boundaries |
| [arXiv:2612.18401](https://arxiv.org/abs/2612.18401) — *How Much Delegation State Must Language Model Agents Carry Across CLI and MCP Calls?* (11 Dec 2026) | Individually valid checks can combine to exceed the user's grant; delegation state grows with return steps | Related / future work on per-session install quotas and carried receipts |

More detail and other papers we considered live in [`docs/RESEARCH.md`](docs/RESEARCH.md).

---

## Our demo eval (handcrafted fixtures — not the paper's benchmark)

`installgate eval` runs **16 deterministic fixtures** — 8 risky and 8 benign — offline:

- **Risky (8):** `reqeusts` (typosquat), `react-utils-helper` (malicious postinstall), `analytics-sdk-pro` (postinstall reads `~/.npmrc` + exfiltrates), `shopfront-ui` (new package + weak metadata + transitive `lodash@4.17.15` CVEs), `legacy-chart-widget` (transitive CVEs only → WARN), `mcp-github-helper` (prompt injection in tool description), `skill-browser-automation` (unsafe `curl|bash` instructions + token echoed to stdout), `installgate-demo-hallucinated-pkg` (name does not exist).
- **Benign (8):** `requests`, `flask`, `numpy`, `pandas`, `lodash`, `express`, `react`, `chalk`.

| Metric (our demo eval, n=16 fixtures) | InstallGate policy | Naive existence-only baseline |
|---|---|---|
| Recall (risky flagged WARN/BLOCK) | 100.0% (8/8) | 12.5% (1/8) |
| Precision | 100.0% (8/8) | 100.0% (1/1) |
| Benign allowed (specificity) | 100.0% (8/8) | 100.0% (8/8) |
| Median fixture latency | ≈1 ms offline (single-digit ms max; varies per run) | — |

**Honesty note:** fixtures are handcrafted to exercise every signal and run offline; they are not a real-world prevalence benchmark. The 100% recall / 78.5% precision / 1.25–1.42 s numbers in the paper-results card are **the paper's** results on arXiv:2612.23238, and the UI labels them as such.

---

## Architecture

```
                 pip install reqeusts
agent/tool  ──▶  command parser ──▶  Scanner
                                      │
             ┌────────────────────────┼──────────────────────────────┐
             ▼                        ▼                              ▼
      Registry client          OSV advisory client            Static analyzers
   (fixtures overlay →        (fixture advisories →        (install scripts, metadata,
    live PyPI / npm JSON)      live api.osv.dev)             typosquat / name distance,
             └────────────────────────┼──────────────────────────────┘
                                      ▼
                             Deterministic policy v1.0
                        (signals → points → score → ALLOW/WARN/BLOCK)
                                      ▼
                    Receipt (evidence, tree, hash) ──▶ SQLite ledger
                                      ▼
                      CLI output / Web UI / Audit log
```

### HTTP API

| Method | Route | Purpose |
|---|---|---|
| `GET` | `/api/health` | `{status, version, policy_version, live_lookups, receipt_count}` |
| `POST` | `/api/scan` | `{ecosystem: "pypi"\|"npm", name, version?}` → full receipt |
| `POST` | `/api/scan/command` | `{command}` → parsed command + receipts + worst verdict |
| `GET` | `/api/receipts?limit=60` | recent receipts + counts |
| `GET` | `/api/receipts/{id}` | one receipt |
| `GET` | `/api/fixtures` | demo chips / samples |
| `GET` | `/api/eval` | our fixture eval result (cached) |
| `GET` | `/api/demo/session?mode=off\|on` | scripted agent session with real receipts in `on` mode |
| `GET` | `/` | single-page UI |

### Project layout

```
├── docs/                  GOALS.md, RESEARCH.md, ARCHITECTURE.md, PROGRESS.md, JUDGE_GUIDE.md, DEMO_SCRIPT.md, SUBMISSION_DRAFT.md
├── src/installgate/
│   ├── models.py          dataclasses: PackageRef, Signal, Vuln, DependencyNode, Receipt
│   ├── commands.py        install-command parser
│   ├── names.py           popular packages, Damerau–Levenshtein, typosquat detection
│   ├── registry.py        fixtures + live PyPI / npm + TTL cache
│   ├── osv.py             OSV advisories (fixtures + live)
│   ├── analyzers.py       deterministic signals with evidence
│   ├── policy.py          scoring thresholds + receipt SHA-256
│   ├── scanner.py         single-package + capped dependency-tree scan
│   ├── store.py           SQLite receipt ledger
│   ├── bench.py           our fixture eval
│   ├── cli.py             check / guard / eval / serve
│   ├── fixtures/          registry.json + osv.json (deterministic demo)
│   └── web/
│       ├── app.py         FastAPI app
│       └── static/index.html   zero-build single-page UI
├── scripts/               bench.py, agent_demo.py wrappers
├── .github/workflows/     tests.yml (pytest CI)
├── tests/                 pytest suite (79 tests, offline fixtures)
└── pyproject.toml
```

---

## Demo script (90 seconds)

1. **0–10s Problem:** “Coding agents now run `pip install` and `npm install` on their own. Models hallucinate package names. Attackers register them. Agents install malicious and vulnerable packages.”
2. **10–20s Credibility:** “A Dec 2026 arXiv paper built a guard like this: its deterministic guard stopped 100% of risky installs vs 12.5% / 9.1% for Claude Code's auto mode. That's the bar we built to.” *(paper result, on-screen citation: arXiv:2612.23238)*
3. **20–55s Live demo:** Agent session with guard OFF → `reqeusts`, `analytics-sdk-pro`, `shopfront-ui` slip through. Guard ON → same attempts blocked with evidence cards and receipts; benign `requests` / `lodash` pass in milliseconds.
4. **55–75s Live scanner:** Judge types a package → verdict card, signals with evidence, dependency tree showing a CVE buried at depth 1.
5. **75–90s Impact:** “One middleware for any agent — no LLM in the policy path, a SHA-256 receipt for every decision, runs locally with `pip install -e . && installgate serve`. Useful every day after the hackathon.”

---

## Security & honesty notes

- **No LLM decides.** Policy v1.0 is pure functions over evidence. An LLM explanation layer is intentionally out of the MVP decision path.
- **Fail closed on uncertainty:** unreachable registry or OSV ⇒ WARN with an explicit evidence signal, not ALLOW.
- **Bounded work:** dependency tree caps prevent scanning from hanging on huge graphs; latency is measured per receipt.
- **Paper vs our eval are labelled separately** everywhere (UI, README, docs).
- Fixtures are synthetic demo packages (`analytics-sdk-pro`, `reqeusts`, …). They are not claims about any real package with a similar name unless a live registry lookup says so; live lookups are used for arbitrary user-typed names.

## Team

Built solo by **Jeevan Gowda G M** for Hackfinity27.

## License

MIT
