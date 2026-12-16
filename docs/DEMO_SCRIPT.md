# InstallGate — Demo script (90 seconds)

> Not yet recorded/uploaded. Use this shot list with the local server (`installgate serve --port 8000`)
> or the hosted URL once available. **Cite arXiv:2612.23238 on screen whenever the 100% /
> 78.5% / 1.25–1.42 s numbers appear — those are the paper's results, not ours.**

## Setup before recording

- Browser at **1440×900** (or 1366×768), zoom 100%, fresh tab on `/`. The laptop layout (≥1024 px)
  shows the hero beside the **Paper results** card, a two-column verdict (summary card + evidence),
  and two-column Agent Demo / Method sections. The top-bar sun/moon button toggles light mode.
- Terminal font large enough to read (16–18px), repo root, `.venv` activated.
- `data/` cleared if you want a clean audit log: `rm -rf data`.
- Pre-warm nothing: fixtures scan offline in ~1–5 ms; if showing a live lookup (`rich`, `axios@0.21.1`)
  note it takes ~0.5–2 s.

## Shot list

| Time | Visual | Voice-over |
|---|---|---|
| 0:00–0:08 | **Scan** tab landing: big hero headline + lede on the left, **Paper results · arXiv:2612.23238** card on the right. | "Coding agents now run `pip install` and `npm install` on their own. Models hallucinate package names, and attackers register them. Agents install malicious and vulnerable packages." |
| 0:08–0:18 | Hover the right-hand **Paper results** card (100% risky-install recall · 78.5% precision · 1.25–1.42 s median check). Click opens arXiv:2612.23238. | "A December 2026 arXiv paper built a guard for exactly this. Its deterministic guard stopped 100% of risky installs, versus 12.5% and 9.1% for Claude Code auto mode — 78.5% precision, 1.25 to 1.42 seconds. Those are the paper's numbers; we built to that bar." |
| 0:18–0:30 | Tab **Agent Demo** → it auto-runs with the **InstallGate guard** switch ON (blue). Terminal types the session; counters show 0 attacks, 3 blocked. Then flip the switch **OFF** (the session re-runs automatically). Terminal shows `pip install reqeusts`, `analytics-sdk-pro`, `shopfront-ui` succeeding. Counters: 3 attacks succeeded, 0 blocked, "— no guard active". | "Here's an agent setting up a project. With no gate, a typosquat of `requests` installs, a postinstall script reads `~/.npmrc` and exfiltrates it, and a vulnerable `lodash` enters the dependency tree. Three of five installs compromised the environment." |
| 0:30–0:48 | Flip the switch back **ON** (re-runs automatically). Terminal shows ALLOW for `requests` / `lodash`, BLOCK 80 for `reqeusts`, BLOCK 100 for `analytics-sdk-pro`, BLOCK 72 for `shopfront-ui`. **Session trace** on the right shows each command, verdict badge, latency, top signal chips and receipt ID. Counters: 0 attacks, 3 blocked. | "Same agent, same installs, with InstallGate at the tool boundary. Each command is parsed and vetted before it runs. Three blocked before execution, two benign packages allowed in milliseconds, zero attacks succeeded — and every decision is a SHA-256 receipt." |
| 0:48–1:05 | Tab **Scan**. The search pill already shows `reqeusts` → BLOCK 80 in the sticky summary card, with evidence on the right (TYPOSQUAT +50, NEW_PACKAGE +20, WEAK_METADATA +10). Click any risk signal to expand its evidence, severity/weight, detector source, policy effect and why it matters. Click the prominent **npm** toggle, then the `shopfront-ui` chip: verdict card BLOCK 72, dependency tree shows `lodash@4.17.15` with 2 advisories, receipt JSON collapsible. Optionally type `npm:lodash@4.17.15` or `pypi:requests`. | "Judges can scan any package live — and click any signal to see exactly why it fired and how much it contributes to the policy score. `reqeusts` is edit-distance one from `requests`. `shopfront-ui` looks fine until you inspect the tree: `lodash` 4.17.15 is pulled in transitively with two OSV advisories, so policy blocks it." |
| 1:05–1:15 | Tab **Audit Log**: 4 stat tiles + receipts table; click a row to expand full JSON + SHA-256. Then tab **Method**: stats row, "Our demo eval — n=16 handcrafted fixtures" table, then the two-column pipeline + signal catalogue / research papers + CLI. | "Every verdict lands in a local SQLite ledger with full evidence and a SHA-256 hash. Our own 16-fixture demo eval is labelled separately from the paper: 8 of 8 risky fixtures caught versus 1 of 8 for an existence-only baseline. No LLM is in the decision path." |
| 1:15–1:30 | Terminal: `installgate guard "pip install reqeusts"` → BLOCK + exit code 1, `installgate guard "pip install requests"` → ALLOW + exit 0. Optional: flip the top-bar theme toggle to light mode. End on README/arXiv citations + "InstallGate". | "One middleware for any agent: run `installgate guard` before installs, or hit the API. Deterministic, local, receipted — and useful after this hackathon. Research grounding: arXiv 2612.23238, 2611.30932, 2612.16868." |

## Checkout line

"InstallGate — antivirus for what AI coding agents install. Deterministic verdicts, SHA-256 receipts, no LLM in the decision path, grounded in December 2026 agentic supply-chain research."
