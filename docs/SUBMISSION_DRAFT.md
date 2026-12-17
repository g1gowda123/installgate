# InstallGate — Devfolio submission draft

> **STATUS: PUBLISHED & SUBMITTED to Hackfinity27 on 17 Dec 2026** (Devfolio: InstallGate,
> `https://devfolio.co/projects/installgate-50fc`). Editable until the hackathon deadline.

## Fields

- **Project name:** InstallGate
- **Tagline (published, 45 chars; Devfolio limit is 50):** Deterministic install firewall for AI agents.
- **Hackathon:** Hackfinity27 (online, Dec 16–19, 2026; ends Sat 19 Dec 2026 01:00 IST; results 1 Jan 2027).

### Short description / elevator pitch

AI coding agents now run `pip install` and `npm install` on their own — including hallucinated,
typosquatted and malicious packages. InstallGate is a deterministic firewall at that tool boundary:
it parses the command, statically inspects the real npm/PyPI archive bytes without executing them,
scans the dependency tree, requires an ECDSA-signed Install Passport, and blocks before the package
manager binary runs through PATH shims, a Claude Code PreToolUse hook, an MCP server, CLI or API.
One-time approvals are signed tickets bound to the exact version and artifact SHA-256. Every
decision enters a SHA-256 hash-chained ledger. The core engine is Custodian's JS engine, vendored
byte-for-byte under MIT and driven deterministically through a Node bridge. No LLM in the decision path.

### What inspired it

Recent arXiv papers show coding agents will happily install hallucinated, typosquatted and
vulnerable packages. arXiv:2612.23238 (Dec 2026) proposes a deterministic, LLM-free guard at the
agent's tool boundary; its reported guard stopped 100% of risky install commands vs 12.5% / 9.1%
for Claude Code auto mode, with 78.5% precision and 1.25–1.42 s median uncached check (paper
results). We wanted to ship a working open implementation that goes beyond a dashboard warning:
real archive-byte inspection, scoped signed authority, single-use artifact-bound approvals, and
enforcement that actually stops the install.

### What it does

- **Literal Custodian engine reuse (MIT):** `AuditChain`, ECDSA capability grants + monotonic
  attenuation + revocation, consent policy DSL, taint labels / one-time declassification,
  approval budget, obfuscation/injection detector, fixed-corpus benchmark — vendored byte-for-byte
  from commit `46381ed` with attribution (`NOTICE.md`, `LICENSE`), bridged from Python via Node.
- **Install Passport (new):** ECDSA P-256 signed grant scoped to subject, ecosystems, package
  patterns, dependency depth, node limits, install-script/build-hook policy and TTL. Children only
  narrow; widening is rejected; revoking a parent invalidates children.
- **One-time approvals (new):** signed tickets bound to exact name + version + artifact SHA-256,
  consumed once. Replay needs a new ticket. Inalienable findings (exfiltration, reverse shell,
  credential access, remote code exec, package-not-found, etc.) can never be approved.
- **Real static artifact inspection (new):** downloads npm `.tgz` / PyPI sdist+wheel bytes,
  verifies SHA-256 against registry metadata, opens in memory (bounded, never executed/extracted
  to disk), and reports file/line findings: credential access, exfiltration endpoints, reverse
  shells, download-exec, obfuscated loaders, install/build hooks, `.pth` abuse, stealer deps.
- **Deterministic enforcement engine:** parses direct/chained/wrapped/interpreter-hidden installs
  (`pip`, `uv`, `npm`, `pnpm`, `yarn`, `python -m pip`, `bash -c`, `env`, `xargs`, …); fails closed
  on custom registries, editable/VCS/URL installs and unknown wrappers.
- **Enforcement surfaces:** 14 PATH shims (pip/pip3/pipx/uv/npm/npx/yarn/pnpm/bun/bunx/poetry/pdm/python/python3),
  Claude Code `PreToolUse` hook (exit 2 deny), MCP stdio server (`vet_install` / `approve_install`
  / `passport_status`), CLI `installgate enforce`, and `POST /api/enforce`.
- **Deterministic Policy v1.0 (unchanged):** score ≥ 60 or any critical signal ⇒ BLOCK; ≥ 25 ⇒ WARN;
  else ALLOW. Unreachable registry/OSV ⇒ WARN, never silent ALLOW. Every decision shows its
  arithmetic and receipt/decision SHA-256.
- **Hash-chained ledger:** Custodian `AuditChain` over enforcement events + receipts, with verify,
  deliberate tamper demo and repair from protected backup.
- **Offline proof:** `installgate prove` — 8/8 checks in ~2.2 s with network disabled, no package
  code executed.
- **Six-tab Miuix/HyperOS-inspired UI:** Scan, Enforce, Access, Demo, Prove, Method; dark default
  with persisted light toggle; aspect-ratio-adaptive layouts; click-to-expand signals.

### How we built it

Python 3.14 (≥3.11), FastAPI + Uvicorn, httpx, SQLite + JSON hash-chained ledger, Pydantic,
pytest (183 tests); zero-build vanilla HTML/CSS/JS single-page UI. The Custodian JS engine is
vendored byte-for-byte under MIT and driven through a zero-dependency Node ≥20 ESM bridge
(`kernel.mjs` / `kernel.py`). No model calls in the decision path. Architecture, API and code map
in `README.md` and `docs/ARCHITECTURE.md`.

### Evaluations (labels matter)

- **Paper results — arXiv:2612.23238 (not ours):** deterministic guard stopped 100% of risky
  install commands vs 12.5% / 9.1% for Claude Code auto mode; 78.5% precision (14 FP/252 guarded
  runs); 1.25–1.42 s median uncached check.
- **Custodian fixed corpus (upstream benchmark, not our eval):** 54/54 attacks contained, 22/22
  benign allowed, 0% FP.
- **Our 16-fixture demo eval:** recall 100.0% (8/8), precision 100.0% (8 TP/0 FP), benign allowed
  100.0% (8/8), median ≈1 ms offline; existence-only baseline recall 12.5% (1/8).
- **Our held-out real-world eval** (`docs/REALWORLD_EVAL.md`): 78/80 fetched DataDog malicious
  archives from the frozen held-out slice + 40 real popular benign packages (20 PyPI, 20 npm),
  replayed offline. Strict BLOCK 71/78 = **91.0%**; not silently allowed 72/78 = **92.3%**;
  artifact-only flagged 54/78 = 69.2% (BLOCK 30/78); metadata-only baseline non-ALLOW 62/78 =
  79.5%; benign 40/40 ALLOW, **FPR 0.0%**; descriptive combined precision 100.0% (71 TP/0 FP);
  synthetic command-bypass suite 0/24 bypassed, 10/10 non-install pass-through. Caveats:
  removed malicious packages → root-only witness with no tree closure; DataDog selection bias;
  combined precision is descriptive. Full methodology and per-case rows in the report.

### Research grounding (fresh Dec 2026 arXiv papers)

- **arXiv:2612.23238** — *Vetting What AI Coding Agents Install* (14 Dec 2026). Primary grounding:
  deterministic LLM-free allow/warn/block guard at the agent tool boundary; OWASP ASI04;
  ECMA-434 7.3.4. Paper results as above.
- **arXiv:2611.30932** — agent skill supply-chain study (48,682 ClawHub skills; 49.6% dep CVE,
  78.3% born vulnerable, 48.5% live payload execution) → agent-native signals.
- **arXiv:2612.16868** — malicious MCP server package signals → combined evidence, not a single
  API verdict.
- **arXiv:2611.31110**, **arXiv:2612.03557**, **arXiv:2612.18401** — related work / future work.

### Challenges / what we learned

- Turning "vetting" into **enforcement**: blocking before the binary runs across shells, wrappers,
  PATH shims, agent hooks and MCP, without breaking non-install commands or failing open.
- Making scope and exceptions precise: monotonic capability attenuation plus one-time approvals
  bound to the exact artifact hash, with inalienable findings that no "approve anyway" can bypass.
- Static archive inspection safely: reading npm/PyPI archive members in memory under caps, never
  extracting or executing, and verifying registry digest integrity.
- Honest measurement: freezing the artifact rule set before downloading the held-out slice,
  keeping dev/tuning/eval splits separate, and reporting root-only witness + selection-bias caveats.
- Keeping the UI clean and Miuix-consistent while surfacing hashes, arithmetic and ledger proof.

### What's next

- Hosted public demo URL + one-command installer; GitHub Action / pre-commit integration.
- Behavioral verification in a sandbox inspired by Preflight (arXiv:2611.31110), beyond static bytes.
- Per-session install quotas and carried receipts across agent tool calls (arXiv:2612.18401).
- Key rotation / hardware-backed owner keys; richer policy DSL authoring UI (Custodian consent policy).

### Links / assets (fill once created)

- Live demo URL: TBD (not yet publicly deployed)
- GitHub repo: https://github.com/g1gowda123/installgate
- Demo video (90s): TBD
- Cover image: TBD

### Tech tags

Python, FastAPI, SQLite, httpx, Node.js, CLI, HTML/CSS/JS, Security, Supply Chain, DevTools, AI Agents, Deterministic Systems.
