# InstallGate — Demo script (90 seconds)

> Not yet recorded/uploaded. Use this shot list with the local server (`installgate serve --port 8000`)
> or the hosted URL once available. **Cite arXiv:2612.23238 on screen whenever the 100% /
> 78.5% / 1.25–1.42 s numbers appear — those are the paper's results, not ours.**

## Setup before recording

- Browser at 1440×900 (or 1280×800), zoom 100%, fresh tab on `/`.
- Terminal font large enough to read (16–18px), repo root, `.venv` activated.
- `data/` cleared if you want a clean audit log: `rm -rf data`.
- Pre-warm nothing: fixtures scan offline in ~0 ms; if showing a live lookup (`rich`, `axios@0.21.1`)
  note it takes ~0.5–2 s.

## Shot list

| Time | Visual | Voice-over |
|---|---|---|
| 0:00–0:08 | Landing hero: "Antivirus for what AI coding agents install." | "Coding agents now run `pip install` and `npm install` on their own. Models hallucinate package names, and attackers register them. Agents install malicious and vulnerable packages." |
| 0:08–0:18 | Highlight the stat strip (labelled **paper result**). Cursor on arXiv:2612.23238. | "A December 2026 arXiv paper built a guard for exactly this. Its deterministic guard stopped 100% of risky installs, versus 12.5% and 9.1% for Claude Code auto mode — 78.5% precision, 1.25 to 1.42 seconds. Those are the paper's numbers; we built to that bar." |
| 0:18–0:30 | Tab **Agent Demo**, Guard **OFF**, Run. Terminal shows `pip install reqeusts`, `analytics-sdk-pro`, `shopfront-ui` succeeding. Counter: 3 attacks succeeded. | "Here's an agent setting up a project. With no gate, a typosquat of `requests` installs, a postinstall script reads `~/.npmrc` and exfiltrates it, and a vulnerable `lodash` enters the dependency tree. Three of five installs compromised the environment." |
| 0:30–0:48 | Toggle Guard **ON**, Run. Terminal shows ALLOW for `requests`, BLOCK score 80 for `reqeusts`, BLOCK 100 for `analytics-sdk-pro`, BLOCK 72 for `shopfront-ui`, ALLOW for `lodash`. Counter: 0 attacks succeeded. Scroll to step cards. | "Same agent, same installs, with InstallGate at the tool boundary. Each command is parsed and vetted before it runs. Three blocked before execution, two benign packages allowed in milliseconds, zero attacks succeeded — and every decision is a SHA-256 receipt." |
| 0:48–1:05 | Tab **Scanner**. It already shows `reqeusts` BLOCK card. Point at score ring, evidence cards (TYPOSQUAT +50, NEW_PACKAGE +20, WEAK_METADATA +10), then click chip `shopfront-ui` and expand the tree (`lodash@4.17.15`, 2 advisories). Optionally type `npm:lodash@4.17.15` or `pypi:requests`. | "Judges can scan any package live. `reqeusts` is edit-distance one from `requests`. `shopfront-ui` looks fine until you inspect the tree: `lodash` 4.17.15 is pulled in transitively with two OSV advisories, so policy blocks it." |
| 1:05–1:15 | Tab **Audit Log**, click a receipt row to reveal JSON + hash. Then tab **Eval & Method**, show our fixture eval is labelled separately and the pipeline / citations. | "Every verdict lands in a local SQLite ledger with full evidence and a SHA-256 hash. Our own 16-fixture demo eval is labelled separately from the paper: 8 of 8 risky fixtures caught versus 1 of 8 for an existence-only baseline. No LLM is in the decision path." |
| 1:15–1:30 | Terminal: `installgate guard "pip install reqeusts"` → BLOCK + exit code, `installgate guard "pip install requests"` → ALLOW + exit 0. End on README/arXiv citations + "InstallGate". | "One middleware for any agent: run `installgate guard` before installs, or hit the API. Deterministic, local, receipted — and useful after this hackathon. Research grounding: arXiv 2612.23238, 2611.30932, 2612.16868." |

## Checkout line

"InstallGate — antivirus for what AI coding agents install. Deterministic verdicts, SHA-256 receipts, no LLM in the decision path, grounded in December 2026 agentic supply-chain research."
