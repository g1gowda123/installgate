# InstallGate — Progress Log

> Update this file after every work session. New context: read `GOALS.md`, `RESEARCH.md`,
> `ARCHITECTURE.md`, then this file. Tick checkboxes as things actually become true.

## Status: PUBLISHED & SUBMITTED to Hackfinity27 — goal is to WIN, not just submit

Devfolio: https://devfolio.co/projects/installgate-50fc (submitted 17 Dec 2026; editable until deadline).
Repo main: `1f28e1b` (https://github.com/g1gowda123/installgate) — Option A built, Miuix restyle done, 183 tests passing, `installgate prove` 8/8.
**Win-critical remaining gaps:** hosted one-click live demo URL, 90-second demo video, optionally add extra project media screenshots.

**Clock:** Hackathon ends **Sat 19 Dec 2026, 01:00 IST**. Internal target submit **Fri 18 Dec, 20:00 IST**.
Started Wed 16 Dec 2026 ~20:15 IST.

## Done — MVP (committed earlier)
- [x] Read hackathon page + dashboard; explored prior projects (Custodian, Neoblocker, Chronicle/SPORE, MemCheck)
- [x] Researched fresh arXiv papers; chose **InstallGate** grounded in arXiv:2612.23238
- [x] Core Python package: parser, registry/OSV clients, analyzers, Policy v1.0, scanner, SQLite receipts, 16-fixture eval
- [x] Original Miuix/HyperOS-inspired UI: aspect-ratio layouts, dark default + persisted light toggle, click-to-expand risk signals
- [x] FastAPI app, CLI, fixture eval, agent demo; pushed earlier MVP (`3c414fb`) with green CI

## Done — Option A: "Custodian InstallGate" (committed `f1b24ef`, pushed main)
- [x] **Custodian engine vendored byte-for-byte** (`src/installgate/custodian/js/engine/*.js` + `config.js`, commit `46381ed`, MIT + `LICENSE` + `NOTICE.md`, SHA-256 checked)
- [x] **Node bridge** `kernel.mjs` + Python `kernel.py` (`selftest`, `engine_benchmark`, `keygen`, passport issue/verify/attenuate, policy compile/eval, ticket issue/verify, capability check, audit append/verify); selftest 6/6; benchmark 54 attacks / 22 benign (labelled separately)
- [x] **Install Passport**: ECDSA P-256 signed grant scoped to subject/ecosystems/package patterns/depth/nodes/scripts/hooks/TTL; monotonic attenuation; widening rejected; revocation propagates to children; active pointer empty/invalid fails closed
- [x] **One-time approvals**: signed tickets bound to exact name/version/artifact SHA-256; single use; replay rejected; wrong hash rejected; inalienable code list cannot be approved
- [x] **Static artifact inspector** (`artifact.py`): npm `.tgz` and PyPI sdist/wheel bytes read in memory (never extracted/executed), digest verified against registry metadata, file/line findings, lifecycle/build-hook/obfuscation/exfil/credential/shell/stealer rules, offline snapshots + fixture artifact builder
- [x] **Hash-chained ledger** (`ledger.py`, Custodian `AuditChain`): JSON + locks, receipt bindings, verify, deliberate tamper, repair from protected backup; receipts decorated with arithmetic + ledger link
- [x] **Deterministic enforcement engine** (`enforce.py`): direct/chained/wrapped/interpreter-hidden installs, fail-closed on custom registry/editable/git/URL/unknown wrappers, decisions ALLOW / ALLOW_ONCE / ALLOW_ONCE_READY / APPROVAL_REQUIRED / DENY / PASS_THROUGH
- [x] **Enforcement surfaces**: 14 PATH shims (`shim.py`) with pass-through for non-installs, Claude Code `PreToolUse` hook (`hooks.py`, exit 2 deny), MCP stdio server (`mcp_server.py`: `vet_install` / `approve_install` / `passport_status`), CLI `installgate enforce`, API `POST /api/enforce`
- [x] **Offline proof**: `installgate prove` — 8/8 checks in ~2.2 s, network disabled, no package code executed, 0 LLM calls
- [x] **Held-out real-world eval**: DataDog malicious held-out slice (78/80 fetched) + 40 benign real packages; strict BLOCK 71/78 = 91.0%, not-ALLOW 72/78 = 92.3%, artifact-only 54/78 = 69.2% (BLOCK 30/78), metadata baseline non-ALLOW 62/78 = 79.5%, benign FPR 0.0% (40/40 ALLOW), descriptive combined precision 100.0% (71 TP / 0 FP); synthetic command-bypass 0/24 bypassed, 10/10 pass-through. Report: `docs/REALWORLD_EVAL.md`; results: `eval/realworld/results.json`; pinned split: `eval/realworld/cases.json`
- [x] **UI rewrite to six tabs**: Scan · Enforce · Access · Demo · Prove · Method; Miuix CSS preserved; dark default + persisted light toggle; aspect-ratio shapes + mobile; click-to-expand signals retained
  - Enforce result card: deterministic pill, exit/latency, passport, ledger event, per-package verdict vs policy, reasons (deduped), inalienable notice, inline one-time approval + consume-once retry, artifact card with file/line evidence, arithmetic, receipt/decision hashes
  - Access: active passport verification (fixed revoked/ancestor-revoked display), issue form, list with Use/Verify/Attenuate/Revoke + inline attenuation, approval form, verify signatures, revoke
  - Prove: offline proof cards, held-out real-world eval cards/table with label caveats, ledger Verify/Tamper/Repair, audit stats/table with clickable JSON, comparison table vs generic LLM wrapper / metadata scanner
  - Method: 6-stage pipeline, expanded signal catalogue, fixture eval table, six papers, CLI
  - Miuix/HyperOS restyle pass (from actual Miuix source tokens): unboxed hero with quiet text actions, compact paper strip, 16dp flat grouped surfaces, capsule tabs/controls, reduced colored pills, lighter nested radii; light-mode contrast fixed (fresh-paint verified), mobile example chips wrap
- [x] **Tests**: 183 offline pytest tests passing (enforce, artifact, passports, approvals, ledger, proof, shim, hooks, MCP, Custodian kernel, API, plus original suite)
- [x] **CI**: `.github/workflows/tests.yml` adds Node 22 setup and `installgate prove` after pytest; `pyproject.toml` includes `src/installgate/custodian/**` in wheel build
- [x] **Docs**: README rewritten (comparison table, 3 proof commands, Custodian attribution, four labelled eval sources, enforcement surfaces), `docs/ARCHITECTURE.md`, `docs/JUDGE_GUIDE.md`, `docs/DEMO_SCRIPT.md`, `docs/SUBMISSION_DRAFT.md`, `docs/PROGRESS.md`

## Submitted — Devfolio (17 Dec 2026)
- [x] Refreshed screenshots `docs/screenshots/01`–`14` captured and committed (`f1b24ef` + `1f28e1b`)
- [x] Devfolio project published as **InstallGate** — https://devfolio.co/projects/installgate-50fc
  - Tagline (≤50 char limit): "Deterministic install firewall for AI agents."
  - Cover image uploaded (`docs/screenshots/01-hero.png`), GitHub link added, problem/challenges filled, tech: Node.js/JavaScript/Python
  - Published/submitted; dashboard shows "Project published" / "SUBMITTED"
- [x] Public page content verified logged-out via `curl` (InstallGate/tagline/GitHub link present)

## Remaining before deadline (win-critical; page editable until deadline)
- [ ] Hosted one-click live demo URL (or tunnel/free host) + add to Devfolio project links
- [ ] Record 90-second demo video per `docs/DEMO_SCRIPT.md` + add link on Devfolio
- [ ] Optional: add more screenshots to Devfolio project media (enforce/access/prove)
- [ ] Keep docs/claims honesty labels intact (paper ≠ Custodian ≠ our demo eval ≠ our held-out eval)

## Decisions log
- **2026-12-16:** Chose InstallGate over ProvGuard/VoiceGuard/RuleRadar/HintFirst. Reason: highest judge legibility + deterministic live demo + reusable security patterns.
- **2026-12-16:** No LLM in decision path; optional LLM explanation only as future idea. Deterministic signals only.
- **2026-12-16:** Deterministic demo via fixture overlay + live registry/OSV for arbitrary packages. Paper numbers always labelled as paper results; our fixture eval labelled separately.
- **2026-12-16:** Single-page vanilla HTML/CSS/JS served by FastAPI for zero build-step reliability.
- **2026-12-16:** UI restyle to Miuix/HyperOS dark aesthetic (no neon/gradients/grid, no neo-brutalism).
- **2026-12-16:** Laptop-size 1120 px/1320 px layouts, light mode toggle persisted, dark default.
- **2026-12-16:** "Expressive" = layout shape changes with aspect ratio; colour/icon restyle reverted to clean Miuix; click-to-expand signal details kept.
- **2026-12-16:** Earlier decision that Custodian was *not* reused in code was **superseded on 2026-12-17** when the user rejected a generic LLM-wrapper/scanner positioning and authorized Option A: literal Custodian engine reuse (MIT, vendored byte-for-byte) plus Install Passport, artifact inspection, enforcement surfaces and real-world eval.
- **2026-12-17:** Added `Custodian InstallGate` Option A: signed Install Passport (new on top of Custodian capabilities), one-time artifact-bound approvals, static archive-byte inspection, hash-chained ledger, PATH shims / Claude Code hook / MCP server, offline 8-check proof, held-out real-world eval with separate labels.
- **2026-12-17:** Enforce result reasons deduped at package level; `/api/passports` now includes active verification and UI only treats `valid === true` as valid (fixes revoked active passport shown as valid).
- **2026-12-17:** User gave explicit go-ahead; Devfolio page published/submitted (https://devfolio.co/projects/installgate-50fc). Earlier hold superseded.
- **2026-12-17:** Miuix/HyperOS restyle grounded in actual `compose-miuix-ui/miuix` source (CardDefaults 16dp, TabRow 42dp/12dp radius, ButtonDefaults 40dp/secondaryVariant default, dark palette), not Material Expressive; CSS squircle lookup unavailable in Firefox so look approximated via radius/capsule tuning.

## Risks / watchouts
- Live registry calls can be slow/unavailable → fixtures/cache fallback; demo works offline.
- Never mix the four evaluation sources: arXiv:2612.23238 paper results, Custodian fixed-corpus benchmark, our 16-fixture demo eval, our held-out real-world eval.
- Node ≥20 is required for the vendored Custodian engine (CI sets Node 22).
- Do not claim real-world combined precision without the root-only witness / selection-bias caveat.
- Judges may not install a CLI → browser UI + hosted URL/video are main artifacts; `installgate prove` is the reproducible proof.
- Firefox screenshot automation can capture a stale compositor frame right after tab/theme switches; wait after switching.

## Evaluation labels at a glance
- **Paper (not ours):** 100% risky-install recall vs 12.5% / 9.1% auto mode; 78.5% precision; 1.25–1.42 s median uncached check.
- **Custodian fixed corpus (upstream, not our eval):** 54/54 attacks contained, 22/22 benign allowed, 0% FP.
- **Our 16-fixture demo eval:** recall 100.0% (8/8), precision 100.0% (8 TP / 0 FP), specificity 100.0% (8/8), median ≈1 ms offline; existence-only baseline recall 12.5% (1/8).
- **Our held-out real-world eval:** 78 fetched malicious/80 planned; strict BLOCK 91.0% (71/78), not-ALLOW 92.3% (72/78); artifact-only flagged 69.2% (54/78), BLOCK 38.5% (30/78); metadata-only non-ALLOW 79.5% (62/78); benign 40/40 ALLOW (FPR 0.0%); descriptive combined precision 100.0% (71 TP / 0 FP); synthetic bypass 0/24, pass-through 10/10.
