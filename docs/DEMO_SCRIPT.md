# InstallGate — Demo script (90 seconds)

> Not yet recorded/uploaded — record only after explicit user go-ahead. Use this shot list with the local server (`installgate serve --port 8000`) or the hosted URL once available. **Cite arXiv:2612.23238 on screen whenever the 100% / 78.5% / 1.25–1.42 s numbers appear — those are the paper's results, not ours.** Every held-out real-world number is our own eval and must be labelled "our held-out eval".

## Setup before recording

- **Fresh state:** `rm -rf data` before starting the server. Then, in the browser, open **Access**, issue one signed passport (subject `claude-code`, ecosystems PyPI + npm, TTL 240, delegable). This makes enforcement usable; no approval tickets exist yet.
- Browser at **1440×900** (or 1366×768), zoom 100%, fresh tab on `/`. Largest impact comes from opening on the **terminal** blocked install, then cutting to the UI.
- Terminal font large enough to read (16–18px), repo root, `.venv` activated, Node ≥20 available, `export INSTALLGATE_DATA=$PWD/data` so CLI and UI share state. (Restart the server after `rm -rf data`.)
- Optional pre-warm: `installgate prove` and `installgate eval` once before recording to confirm 8/8 and 16/16; then the Prove tab's cached results render immediately. For live CLI shots, run `installgate prove` again during the recording (≈2.2 s, offline).
- No live network required for the shots below: fixture snapshots power `requests`, `reqeusts`, `analytics-sdk-pro`, `shopfront-ui`.

## Shot list

| Time | Visual | Voice-over |
|---|---|---|
| 0:00–0:10 | **Terminal (cold open):** `installgate enforce "npm install analytics-sdk-pro"`. Output prints `DENY` with artifact SHA-256, offending `package.json:1` line (`ARTIFACT_EXFILTRATION`, `ARTIFACT_CREDENTIAL_ACCESS`), passport refusal, ledger event hash, and "command NOT executed". | "AI coding agents install packages on their own. This is a deterministic firewall at that install boundary: it inspected the actual archive bytes, refused the install, and npm never ran. No LLM in the decision path." |
| 0:10–0:20 | Cut to browser on **Enforce** tab with the same command/result card: `DENY`, deterministic policy pill, artifact SHA-256, file/line evidence, arithmetic, receipt/decision SHA-256, hash-chain ledger entry. | "InstallGate parses the command, checks a signed Install Passport, scans the dependency tree, opens the real npm tarball or PyPI sdist in memory without executing it, and applies deterministic policy v1.0. Every decision lands in a SHA-256 hash-chained ledger." |
| 0:20–0:38 | **Access** tab: show the active passport (signature valid, scope, key id, SHA-256). Click Attenuate → narrow to `pypi:requests`, max depth 1 → child issued. (Optional: attempt a widening and show rejection.) Return to Enforce: `pip install requests` → **ALLOW** with artifact SHA-256. | "Authority is explicit: an ECDSA-signed Install Passport scoped to ecosystems, packages, depth and script policy. Children can only narrow the parent — widening is rejected by the Custodian capability engine. `requests` is allowed inside scope." |
| 0:38–0:55 | **Enforce** tab: `pip install reqeusts` → **APPROVAL REQUIRED** (score 80: TYPOSQUAT 50 + NEW_PACKAGE 20 + WEAK_METADATA 10). Click "Issue one-time approval" → ticket bound to `pypi:reqeusts@0.0.1` + artifact SHA-256. Click "Enforce again (consume once)" → **ALLOW ONCE**. Re-run the same command → **APPROVAL REQUIRED** again. | "A risky but not inalienable install needs a one-time, signed owner approval bound to this exact version and artifact hash — it is consumed once, and replaying the same command requires a new ticket. Exfiltration or credential-theft findings can never be approved." |
| 0:55–1:08 | **Prove** tab: click Run proof again → **8/8 checks passed**, ~2.2 s, 0 LLM calls. Scroll to held-out real-world eval cards/table: 91.0% strict BLOCK recall (71/78), 69.2% artifact-only flagged, 0.0% benign FPR (40/40 ALLOW), 0/24 command-bypass bypassed — labelled "our held-out real-world eval, not paper results". | "Reproduce it offline in about two seconds: eight checks cover the vendored Custodian engine, repeat-scan determinism, signed passports, one-time approvals, static artifact inspection, real enforcement and ledger tamper/repair. Separately labelled is our held-out real-world eval on 78 malicious DataDog archives and 40 benign packages — 91% strict block recall and zero false alarms." |
| 1:08–1:18 | **Prove** tab ledger section: Verify chain → valid. Click **Tamper entry** → red "Hash-chained ledger broken at #1". Click **Repair from backup** → restored, head hash matches. Then **Demo** tab: guard ON → 0 attacks succeeded, 3 blocked; flip OFF → 3 attacks succeeded. | "Tamper with the ledger and verification pinpoints the broken link; repair restores the protected chain. And at the tool boundary — PATH shims for pip, npm, uv, yarn, pnpm, a Claude Code PreToolUse hook, or our MCP server — the same engine stops the install before the binary runs." |
| 1:18–1:30 | Terminal: `installgate prove` tail showing `8/8 checks passed`, then `installgate eval` summary line. Hero/README shows comparison table + arXiv citations + Custodian attribution. | "The core consent, capability and audit engine is Custodian's, vendored under MIT and extended with install-specific enforcement. Deterministic, receipted, open — and still useful after the hackathon. Research grounding: arXiv 2612.23238, 2611.30932, 2612.16868." |

## Checkout line

"InstallGate — a deterministic install firewall for AI coding agents. Real archive inspection, signed passports, artifact-bound one-time approvals, PATH shim / hook / MCP enforcement, hash-chained receipts — no LLM in the decision path, grounded in December 2026 agentic supply-chain research."

## Number labels to keep on screen / in speech

- **Paper results (arXiv:2612.23238, not ours):** 100% risky-install recall vs 12.5% / 9.1% auto mode; 78.5% precision; 1.25–1.42 s median uncached check.
- **Custodian fixed corpus (not our eval):** 54/54 attacks contained, 22/22 benign allowed, 0% FP.
- **Our 16-fixture demo eval:** 8/8 risky caught, 8/8 benign allowed, ≈1 ms offline; existence-only baseline 1/8.
- **Our held-out real-world eval:** 78/80 malicious fetched; strict BLOCK 71/78 = 91.0%; not silently allowed 72/78 = 92.3%; artifact-only 54/78 = 69.2% (BLOCK 30/78); benign 40/40 ALLOW (FPR 0.0%); descriptive combined precision 100.0% (71 TP / 0 FP); bypass suite 0/24.
