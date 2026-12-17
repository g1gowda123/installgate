# InstallGate — Goals & Context (read me first)

> This file exists so that no larger context gets lost: mission, scope, deadline and
> winning criteria stay here. Re-read this + `PROGRESS.md` at the start of every work session.
>
> **Build status (17 Dec 2026):** Option A "Custodian InstallGate" built — literal
> Custodian engine reuse (MIT), signed Install Passports, one-time artifact-bound approvals,
> static archive inspection, PATH shims/Claude Code hook/MCP, hash-chained ledger, offline
> proof (8/8), held-out real-world eval, six-tab Miuix UI, 183 tests passing. Public repo:
> https://github.com/g1gowda123/installgate (main at `1f28e1b`).
>
> **Submission status (17 Dec 2026):** PUBLISHED & SUBMITTED to Hackfinity27 on Devfolio —
> https://devfolio.co/projects/installgate-50fc (tagline "Deterministic install firewall for
> AI agents.", cover image, GitHub link, problem/challenges, Python/JavaScript/Node.js).
> **Goal is to WIN, not just submit.** Page remains editable until the deadline. Win-critical
> gaps still open: hosted one-click live demo URL, 90-second demo video, optional extra
> project media. Judges open the live link and watch the first 30 s of video — close these
> before Sat 19 Dec 2026 01:00 IST.
> See `JUDGE_GUIDE.md` for rubric map + claims ledger and `PROGRESS.md` for latest state.

## 1. The event

- **Event:** Hackfinity27 (Devfolio), online 48h international hackathon
- **Runs:** Dec 16 – Dec 19, 2026 (theme: open — "Limitless mind and endless ideas")
- **Hackathon ends:** **Sat 19 Dec 2026, 01:00 AM IST** (Kolkata, UTC+5:30)
- **Internal submission target:** **Fri 18 Dec 2026, 20:00 IST** (submit a draft even earlier — can keep editing until deadline)
- **Results announced:** 1 Jan 2027, 00:00 IST
- **Team size:** 1–3 (currently solo: Jeevan)
- **Prizes:** VIP subscriptions worth total USD 1,260
- **Dashboard:** https://hackfinity27.devfolio.co/dashboard — logged in as Jeevan, "all set to submit a project", has an MCP submit flow
- **Registered on Devfolio:** https://hackfinity27.devfolio.co/overview
- **Organizer contact:** balasubramani.s@kristujayanti.com

### Existing submitted projects (what we must beat)
All four are generic "AI for X" with no killer demo:
1. **AirLab AI** — AI air-quality intelligence & action platform
2. **RakshaMesh** — "Share threats, never your secrets"
3. **Low Ground** — "See where the rain on your street ends up"
4. **Apex Scale AI** — AI receptionists, leads, content automation

## 2. The project: InstallGate

**One-liner:** *Antivirus for what AI coding agents install.*

**Judge sentence:** "AI coding agents install packages on their own — including hallucinated,
typosquatted and known-vulnerable ones. InstallGate vets every install and its whole
dependency tree before it runs, and shows a receipt."

### Why we picked InstallGate (over ProvGuard, VoiceGuard, RuleRadar, HintFirst)
- Instantly legible to any developer judge ("antivirus for AI coding agents").
- Deterministic live demo — verdicts come from registry metadata, OSV advisories,
  install-script analysis and typosquat distance. No model-accuracy risk in the demo path.
- Killer paper stat for the 30-second pitch (arXiv:2612.23238):
  guard **100% risky-install recall** vs Claude Code auto mode **12.5% / 9.1%**,
  **78.5% precision**, **1.25–1.42 s** median uncached check.
- Live hosted scanner is one click for judges: type any package name, get a verdict.
- **Literally reuses** Jeevan's **Custodian** engine (3rd prize, MIT) — vendored byte-for-byte for the hash-chain, signed capabilities/attenuation, policy DSL, taint and approval budget — plus new Install Passport and artifact-bound approvals.
- Genuinely useful after the hackathon.

## 3. How average judges score (and how we win)

Judges spend 3–5 minutes/project: open live link, watch first 30s of video, skim README.

| Criterion | How InstallGate wins it |
|---|---|
| 10-second understanding | "Antivirus for what AI coding agents install." |
| Live "whoa" demo | Guard OFF: agent installs a malicious/vulnerable package. Guard ON: blocked with evidence card + receipt. |
| Looks hard to build | Real npm/PyPI + OSV + dependency-tree engine, typosquat detection, install-script static analysis, audit ledger, self-hosted CLI + web UI |
| Real problem, reusable | OWASP Agentic Top 10 ASI04 (agentic supply chain); useful every day after the event |
| Research grounding | Fresh Dec 2026 arXiv papers, cited in README + landing page (see `RESEARCH.md`) |
| Polish & submission | Hosted live link, 90-sec video, screenshots, metrics, README, early Devfolio draft |

**Rule:** a devtool must be explainable in one non-technical sentence and show
*without tool → bad thing happens; with tool → blocked with proof.*
**Rule:** all research-paper numbers are labelled "paper result"; our own fixture eval is
labelled "our demo eval". Never blur the two.

## 4. Product scope

### Must-have MVP (winning core) — built
- [x] Python package `installgate` with clean CLI (`check`, `guard`, `serve`, `eval`)
- [x] Registry clients for **PyPI** + **npm** (live APIs, with caching + offline demo fixtures)
- [x] Install-command parser (`pip install ...`, `npm install ...`, `pnpm add`, `yarn add`, `uv add`)
- [x] Detection signals:
  - [x] package hallucinated / not found (suggest near known names)
  - [x] typosquat / lookalike of popular packages (edit distance + separator tricks)
  - [x] newly published / single-release / low-adoption package
  - [x] suspicious install scripts (npm `preinstall`/`install`/`postinstall`; static patterns like `curl|bash`, `wget`, `base64`, `eval`, `child_process`, `process.env`, `.npmrc`, `.ssh`, outbound requests)
  - [x] vulnerable dependency (full dependency tree checked against OSV advisories; cap depth/width)
  - [x] weak metadata / mismatch (no license, no repo, brand-new author, etc.)
  - [x] MCP-package / agent-skill red flags (tool-description prompt injection, `curl|bash` install instructions, credentials printed to stdout)
- [x] Deterministic policy → **ALLOW / WARN / BLOCK** + risk score 0–100, **no LLM in decision path**
- [x] Evidence receipts: reasons, evidence, dependency tree, timestamp, policy version, receipt ID + SHA-256. SQLite audit ledger.
- [x] Web app: hero + **Scan** + **Enforce** + **Access** (passports/approvals) + **Demo** + **Prove** (offline proof, held-out eval, ledger, comparison) + **Method** (Miuix-style, aspect-ratio layouts, dark default + light toggle)
- [x] Demo fixtures (deterministic, offline-safe) for risky + clean packages
- [x] Automated tests (pytest) covering parser, signals, policy, scanner, API, CLI
- [x] README with arXiv citations, architecture, quickstart, metrics table, screenshots + `docs/JUDGE_GUIDE.md`
- [ ] 90-second demo video + final Devfolio page submission (held pending Jeevan's go-ahead)

### Stretch (post-Option A)
- [x] Agent-native MCP/skill signals (in Scan/Method)
- [x] Claude Code PreToolUse hook / PATH shims (14 wrappers) / MCP stdio server — all shipped with tests
- [x] Held-out real-world eval + ablations + synthetic command-bypass suite
- [x] Real static archive-byte inspection, signed passports, one-time approvals, hash-chained ledger, offline proof
- [ ] Optional local-LLM explanation layer (Ollama) — *explains* the verdict, never decides
- [ ] Deploy public live URL (tunnel / free host) + custom domain if trivial
- [ ] GitHub Action / pre-commit usage docs
- [ ] Sandboxed behavioral verification (Preflight-inspired)

### Non-goals (for 48h)
- No real execution/sandbox detonation of packages (static archive inspection + metadata + OSV only; bytes never executed).
- No universal dependency resolution across every ecosystem; cap depth (≤3) & width (≤25).
- No full source audit of arbitrary packages; static archive inspection targets install/build hooks, Python/JS files under size/member caps.
- No LLM in the allow/warn/block policy path.

## 5. Winning demo script (90 seconds)

> Current shot list lives in `docs/DEMO_SCRIPT.md` (opens on a real blocked install + audit chain). Old outline kept below for reference.

1. **0–10s Problem:** "Coding agents now run `pip install` and `npm install` on their own.
   Models hallucinate package names. Attackers register them. Agents install malicious and
   vulnerable packages."
2. **10–20s Credibility:** "A Dec 2026 paper built a guard like this: 100% of risky installs
   stopped, vs 12.5% and 9.1% for Claude Code's own auto mode. That's the bar we built to."
3. **20–55s Live demo:** Agent session with guard OFF → `pip install reqeusts` / malicious
   npm postinstall slips through. Guard ON → same attempts intercepted, risk cards explain
   exactly why, benign package passes in ~1s.
4. **55–75s Live scanner:** Judge types any package → verdict card + dependency tree showing
   a CVE buried three levels deep.
5. **75–90s Impact:** "InstallGate is one middleware for any agent — no LLM in the policy
   path, receipts for every decision, runs locally, one command to guard your own agent."

## 6. Submission checklist (must all be true before deadline)

- [x] Public GitHub repo with README + citations + tests passing (CI workflow added)
- [ ] Hosted one-click live demo URL (or local demo + video if hosting blocked) — **biggest open gap**
- [ ] 90-second demo video uploaded (unlisted YouTube / Drive / Loom) — **biggest open gap**
- [x] Cover image uploaded to Devfolio (`01-hero.png`) and refreshed screenshots in `docs/screenshots/` (`01`–`14`)
- [x] Devfolio project page filled: name, tagline, description, tech stack, GitHub link, cover image
- [x] Devfolio project published & submitted (17 Dec 2026): https://devfolio.co/projects/installgate-50fc
- [ ] Add hosted live demo URL + demo video to Devfolio page before deadline (Edit project)
- [x] Verify public project page content logged-out (`curl` check confirms InstallGate/tagline/GitHub link); phone-sized viewport verified locally

## 7. Assets & environment

- Working dir: `/home/g1/projects/hackthononline` (empty at start)
- Machine: Linux, Python 3.14, `uv`, Node 26, npm 12, RTX 4060 8GB, Ollama, ffmpeg
- Jeevan's prior projects: Custodian (agent flow-control, taint tracking, approval gates,
  audit log, 3rd prize), Neoblocker (Plasmo MV3 extension + Transformers.js on-device
  classifier), Chronicle/SPORE (video → SQLite graph), MemCheck (repo-grounded stale-memory
  verification CLI), BMTC journey planner, Nakshatra/Orbit & Outplay (Godot)
- See `RESEARCH.md`, `ARCHITECTURE.md`, `PROGRESS.md`.
