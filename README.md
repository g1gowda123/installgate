# InstallGate

![tests](https://github.com/g1gowda123/installgate/actions/workflows/tests.yml/badge.svg)

**A deterministic install firewall at the tool boundary of AI coding agents. No LLM in the decision path.**

**Repo:** https://github.com/g1gowda123/installgate · **Judge / AI-reviewer guide:** [`docs/JUDGE_GUIDE.md`](docs/JUDGE_GUIDE.md) · **Held-out real-world eval:** [`docs/REALWORLD_EVAL.md`](docs/REALWORLD_EVAL.md)

Coding agents now run `pip install` and `npm install` on their own — including hallucinated, typosquatted and known-malicious packages. InstallGate sits at that tool boundary: it parses the command, downloads and statically inspects the **actual package archive bytes** without executing them, scans the dependency tree, requires a **signed, scoped Install Passport**, then **blocks before the package manager binary runs**. One-time approvals are signed tickets bound to the exact version and artifact SHA-256. Every decision lands in a SHA-256 hash-chained ledger. The core consent/capability/audit machinery is the **Custodian engine, vendored byte-for-byte (MIT)** and driven deterministically from Python through a Node bridge.

> Built for **Hackfinity27** (Dec 16–19, 2026). Every enforcement number below is labelled with its source: the cited paper, Custodian's own fixed-corpus benchmark, our 16-fixture demo eval, or our held-out real-world eval.

![InstallGate hero](docs/screenshots/01-hero.png)

Dark-by-default **Miuix / XiaoMi HyperOS**-inspired UI whose **layout shape adapts to width and aspect ratio**: 1120 px two-column laptop layout at ≥1024 px (1320 px on wide 16:9 stages), a single 820 px column on tall/square canvases (≤4:3), a compact two-column shape on landscape phones, and stacked mobile below 640 px. Risk signals expand on click for evidence, severity/weight, detector and policy effect. Light-mode toggle in the top bar (persisted in `localStorage`; dark is the default). Six tabs: **Scan · Enforce · Access · Demo · Prove · Method**.

---

## Why this is not an LLM wrapper or a metadata scanner

| | Generic LLM guard wrapper | Metadata-only scanner | **InstallGate** |
|---|---|---|---|
| **Decision path** | Prompt → model → "risky/benign" | Rules over registry JSON | Deterministic policy v1.0 + signed capability checks; **zero LLM calls** |
| **Engine** | New prompt each run; non-reproducible | Ad hoc rules | **Literally vendors Custodian's JS engine** (MIT): `AuditChain`, `capabilities`, `policyLang`, `taint`, `riskEngine`, `detector`, `obfuscation`, `benchmark` |
| **Sees the package** | Usually metadata/README | Metadata, maybe a script snippet | **Real npm tarball / PyPI sdist+wheel bytes**, opened statically, never executed or extracted to disk; finds file/line evidence |
| **Enforcement** | Advisory output the agent may ignore | Dashboard warning | **Blocks at the boundary**: 14 PATH shims, Claude Code `PreToolUse` hook (exit 2), MCP server, CLI, HTTP API |
| **Authorization** | None / API key | None | **ECDSA P-256 signed Install Passport** scoped to ecosystems, package patterns, dependency depth and script policy; monotonic attenuation; revocation propagates to children |
| **Exceptions** | "User said ok" in chat | Global ignore list | **One-time signed approval bound to exact name + version + artifact SHA-256**, single-use; inalienable findings (e.g. exfiltration, reverse shell, credential access) cannot be approved |
| **Evidence & tamper** | Chat transcript | Scan log | **Hash-chained ledger** (Custodian `AuditChain`) + receipts; tamper is detectable, repair restores from protected backup |
| **Reproduce** | Re-ask the model | Re-run rules | `installgate prove` — 8 offline checks in ~2.2 s, plus `installgate eval` and the held-out real-world eval |

Comparison is about mechanism, not a strawman: a guard that puts an LLM in the decision path inherits nondeterminism and prompt-injection risk at the exact boundary where an agent is executing untrusted package instructions. A metadata scanner cannot see a credential-stealing postinstall script or an obfuscated loader hiding in the archive.

---

## Three runnable proof commands (~30 seconds)

Requires **Python ≥3.11** and **Node ≥20** (the vendored Custodian engine runs on Node; `python3` + `node` on PATH).

```bash
git clone https://github.com/g1gowda123/installgate.git && cd installgate
python3 -m venv .venv && source .venv/bin/activate && pip install -e ".[dev]"
```

```bash
# 1) Offline proof: 8 checks (Custodian self-test/benchmark, repeat-scan determinism,
#    signed passports + attenuation, one-time approvals, static artifact bytes,
#    real enforcement, ledger tamper/repair). Network disabled, no package code run.
installgate prove

# 2) Our 16-fixture demo eval (labelled separately from the paper and from real-world eval).
installgate eval

# 3) Real enforcement at the boundary, in a fresh data dir: issue an owner-signed passport,
#    allow bench install, deny a malicious fixture before the package manager could run it.
export INSTALLGATE_DATA=$(mktemp -d)
installgate passport issue --subject claude-code --ecosystems pypi,npm --ttl-minutes 60 --use
installgate enforce "pip install requests"            # ALLOW
installgate enforce "npm install analytics-sdk-pro"   # DENY (exit 3): passport refusal + artifact findings
```

The third command's output includes the **artifact SHA-256**, the **offending lines** from `package.json`, the **policy arithmetic** (`80 + 20 + 10 = 100`), and the hash-chained ledger entry. Add `--json` to any command for machine-readable output.

### Enforce a real command through a shim, a hook, or MCP

```bash
# PATH shims for pip/pip3/pipx/uv/npm/npx/yarn/pnpm/bun/bunx/poetry/pdm/python/python3.
installgate shim install
export PATH="$HOME/.local/share/installgate/bin:$PATH"
npm install analytics-sdk-pro     # stopped by the shim before npm runs; exit 3, nothing installed
npm test                          # non-install subcommand passes straight through to real npm

# Claude Code PreToolUse hook (blocks Bash install commands before execution).
installgate hook install --file .claude/settings.local.json

# MCP stdio server: tools vet_install, approve_install (owner-only, human in loop), passport_status.
installgate mcp                   # wire as an MCP stdio server in any MCP client
```

Shims and hooks **fail closed** on anything they cannot parse safely (custom registries, VCS/editable/URL installs, interpreter-hidden commands, unknown wrappers). See [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) for the decision table and every surface.

---

## Screenshots

| Scanner (click signals to expand) | Enforce a command at the boundary |
|---|---|
| ![Scanner](docs/screenshots/02-scanner.png) | ![Enforce](docs/screenshots/12-enforce.png) |
| **Access — signed passports + one-time approvals** | **Prove — offline proof, held-out eval, ledger** |
| ![Access](docs/screenshots/13-access.png) | ![Prove](docs/screenshots/14-prove.png) |
| **Demo — guarded agent session** | **Method & research grounding** |
| ![Demo](docs/screenshots/03-demo-on.png) | ![Method](docs/screenshots/06-eval.png) |

More in [`docs/screenshots/`](docs/screenshots/): unguarded demo `04-demo-off.png`, signal detail `10-signal-detail.png`, light mode `09-light-mode.png`, mobile `08-mobile-hero.png`, landscape phone `11-landscape-phone.png`.

Demo plan + Devfolio draft live in [`docs/DEMO_SCRIPT.md`](docs/DEMO_SCRIPT.md) and [`docs/SUBMISSION_DRAFT.md`](docs/SUBMISSION_DRAFT.md) (draft only — not submitted).

### For judges & AI reviewers — quick orientation

| What to know | Where to find it |
|---|---|
| **Canonical facts** (policy thresholds, tests, eval labels, Custodian reuse) | [`docs/JUDGE_GUIDE.md`](docs/JUDGE_GUIDE.md#canonical-facts-copy-safe) |
| **90-second demo path** (blocked install → ledger → passport → approval → proof) | [`docs/DEMO_SCRIPT.md`](docs/DEMO_SCRIPT.md) |
| **Rubric map + claims ledger** (claim → source label → reproduce) | [`docs/JUDGE_GUIDE.md`](docs/JUDGE_GUIDE.md#rubric-mapping-likely-judging-criteria--evidence) |
| **Architecture, enforcement surfaces & code map** | [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) |
| **Held-out real-world eval methodology + per-case table** | [`docs/REALWORLD_EVAL.md`](docs/REALWORLD_EVAL.md) |
| **Research grounding (6 arXiv papers)** | [`docs/RESEARCH.md`](docs/RESEARCH.md) and below |
| **Offline proof** | `installgate prove` (8/8 checks, ~2.2 s, network disabled) |

---

## What it does

| Capability | Detail |
|---|---|
| **Literal Custodian engine reuse** | `src/installgate/custodian/js/engine/*.js` + `config.js` vendored **byte-for-byte** from Custodian commit `46381ed` (MIT, see `NOTICE.md`/`LICENSE`). `kernel.mjs` exposes `AuditChain`, signed capability grants/attenuation/revocation, consent policy DSL, taint labels + one-time declassification, approval budget, obfuscation/prompt-injection detection and the fixed-corpus benchmark over JSON stdin/stdout. Python `kernel.py` drives it. |
| **Install Passport (new on top of Custodian capabilities)** | ECDSA P-256 signed grant scoped to subject, ecosystems, package patterns, `max_depth`, `max_nodes`, daily limits, install-script/build-hook policy and TTL. Monotonic attenuation only: a child cannot widen scope, add authority, or escalate scripts. Revoking a parent invalidates children. |
| **One-time approvals** | Signed ticket bound to **exact ecosystem:name@version + artifact SHA-256**, consumed once on enforcement. Replay → `APPROVAL_REQUIRED` again. Expired/wrong-hash tickets fail. Inalienable findings (e.g. `PACKAGE_NOT_FOUND`, `ARTIFACT_EXFILTRATION`, `ARTIFACT_REMOTE_CODE_EXEC`, `ARTIFACT_REVERSE_SHELL`, `ARTIFACT_CREDENTIAL_ACCESS`) can never be overridden. |
| **Static artifact inspection (no execution)** | Fetches npm `.tgz` or PyPI sdist/wheel bytes from the registry, verifies SHA-256 against registry metadata, opens in memory (tar/zip members bounded), and scans lifecycle scripts, Python build hooks/`.pth`, `setup.py`, JS/TS files for exfiltration, credential access, reverse shells, download-exec, stealth/obfuscation, remote code exec, secret access, beaconing, stealer dependencies and more. Offline snapshots exist for fixtures. Never extracts to disk or executes package code. |
| **Deterministic policy v1.0 (unchanged)** | Signals carry points + severity. `score ≥ 60` or any `critical` signal ⇒ **BLOCK**; `score ≥ 25` ⇒ **WARN**; else **ALLOW**. Unreachable registry/OSV ⇒ `WARN`, never silent `ALLOW`. Receipts record `arithmetic` lines so the math can be recomputed. |
| **Enforcement engine** | Parses direct, chained (`&&`, `;`, `|`), wrapped (`env`, `sudo`, `bash -c`, `xargs`, `sh -c`), and Python-interpreter hidden (`python -m pip`, `python -c` subprocess) installs; fails closed on custom registry/editable/git/URL/unknown wrappers. Decisions: `ALLOW`, `ALLOW_ONCE`, `ALLOW_ONCE_READY`, `APPROVAL_REQUIRED`, `DENY`, `PASS_THROUGH`. |
| **Enforcement surfaces** | **14 PATH shims** (`pip`, `pip3`, `pipx`, `uv`, `npm`, `npx`, `yarn`, `pnpm`, `bun`, `bunx`, `poetry`, `pdm`, `python`, `python3`), **Claude Code `PreToolUse` hook** (exit 2 denies; allowed installs return `permissionDecision: allow`), **MCP stdio server** (`vet_install` / `approve_install` / `passport_status`), **CLI** (`installgate enforce`), **HTTP/Web UI** (`POST /api/enforce`). |
| **Hash-chained ledger** | Custodian `AuditChain` over enforcement events + receipts with receipt bindings, stored as JSON with file locks. `installgate ledger verify / tamper / repair`; Prove tab can tamper an entry (chain breaks at #N) and repair from a protected backup. |
| **Dependency-tree & registry vetting** | Live PyPI/npm JSON + disk TTL cache + bundled deterministic fixtures; capped BFS dependency tree; OSV advisories (including `MAL-*`); typosquat/slopsquat detection; agent-native prompt-injection / unsafe-instruction / secret-exposure signals. |
| **Evidence receipts** | Signals with evidence, artifact SHA-256 + file/line findings, policy arithmetic, decision SHA-256, receipt SHA-256, latency, policy version and ledger link. Shown in UI and CLI JSON. |
| **Web UI + API + CLI** | FastAPI + zero-build single-page UI with six tabs; CLI: `check`, `guard`, `eval`, `keygen`, `passport`, `approve`, `approvals`, `revoke-approval`, `enforce`, `shim`, `hook`, `mcp`, `prove`, `kernel`, `ledger`, `serve`. |

### Non-goals / boundaries

- No LLM in the decision path (and no LLM required at runtime at all).
- No package code execution or sandbox detonation — archive inspection is static, bounded and read-only. Behavioral verification (e.g. Preflight) is future work.
- Not a universal resolver for every ecosystem; tree scanning is capped.
- Real-world held-out numbers are labelled separately and have explicit limitations (see below and `docs/REALWORLD_EVAL.md`).

---

## Evaluations — four different sources, never mixed

| Evaluation | What it measures | Result | Label |
|---|---|---|---|
| **arXiv:2612.23238** | Guard in the paper's 2 models × 21 tasks × 630 runs | 100% risky-install recall vs 12.5% / 9.1% auto-mode; 78.5% precision (14 FP / 252 guarded runs); 1.25–1.42 s median uncached check | **Paper result — not ours** |
| **Custodian upstream fixed corpus** | Vendored engine's own benchmark (`installgate kernel benchmark`) | 54/54 attacks contained, 22/22 benign allowed, 0% FP | **Custodian's benchmark — not our eval, not the paper** |
| **Our 16-fixture demo eval** (`installgate eval`) | 8 handcrafted risky + 8 benign fixtures, offline | Recall 100% (8/8), precision 100% (8 TP / 0 FP), specificity 100% (8/8), median ≈1 ms offline; existence-only baseline recall 12.5% (1/8) | **Our demo eval — handcrafted fixtures** |
| **Our held-out real-world eval** (`scripts/eval_realworld.py`) | 78 fetched DataDog malicious archives (held-out slice) + 40 real popular benign packages, replayed offline | Strict BLOCK 71/78 = **91.0%**; not silently allowed 72/78 = **92.3%**; artifact-only flagged 54/78 = **69.2%** (BLOCK 30/78); metadata-only baseline non-ALLOW 62/78 = 79.5%; benign 40/40 ALLOW, **FPR 0.0%**; synthetic command-bypass 0/24 bypassed, 10/10 pass-through | **Our held-out eval — see caveats below** |

### Our held-out real-world eval — summary

- **Malicious side:** DataDog `malicious-software-packages-dataset` at pinned commit `c8768edd47d395b07d04abf00476b2850aabe661`, encrypted zips decrypted in memory only. Deterministic held-out slice = SHA-256(path)-sorted ranks 53–92 per ecosystem (dev 1–12, tuning 13–52 used before freezing artifact rules). **80 planned, 78 fetched** (39 PyPI + 39 npm; one PyPI archive empty, one npm archive over the 30 MiB uncompressed cap → skipped).
- **Benign side:** 20 well-known PyPI + 20 npm packages, full dependency closures and real root artifacts recorded once, replayed offline with digest verification. **40/40 ALLOW (0 WARN, 0 BLOCK, 0 errors)**.
- **Artifact-only ablation:** artifact findings with zero metadata/OSV catch 54/78 (69.2%, 30 BLOCK) vs metadata-only baseline 62/78 (79.5%, only 3 BLOCK). The full witness (metadata + advisory + artifact) catches 72/78 not-allowed — 10 more than metadata-only — so artifact inspection adds independent evidence beyond metadata/OSV.
- **Command-bypass suite (ours, synthetic):** 24 obfuscated/wrapped/chained/Python-hidden install commands — 24/24 not allowed, 0 bypassed; 10/10 non-install commands pass through.
- **Caveats:** DataDog samples are biased toward rule-flagged packages and 2022–2026; removed malicious packages don't resolve on live registries, so the malicious witness reconstructs root-only metadata from the sample itself and has no dependency closure. Benign packages use the full registry/tree path. Therefore the combined precision tally (71 TP / 0 FP = 100.0%) is descriptive, not a clean population estimate. Local offline replay latency (malicious median ~6.0 ms; benign median ~105.8 ms including tree/artifact checks) is not network-inclusive and is not comparable to the paper's 1.25–1.42 s. Full methodology, per-ecosystem table and every row are in [`docs/REALWORLD_EVAL.md`](docs/REALWORLD_EVAL.md).
- **Reproduce:** `python scripts/eval_realworld.py run` (offline from the committed case list + cached snapshots; fetch steps documented in `docs/REALWORLD_EVAL.md`). Raw results: `eval/realworld/results.json`.

---

## Research grounding (arXiv, November–December 2026)

> **All numbers marked “paper result” belong to the cited papers, not to InstallGate.** Our own numbers are labelled by evaluation above.

### Primary paper

**[arXiv:2612.23238](https://arxiv.org/abs/2612.23238) — Vetting What AI Coding Agents Install: Threats, Requirements and a Reference Implementation (Dec 2026)**

- **Paper result:** a deterministic guard stopped **100%** of risky install commands issued by models across 2 models × 21 tasks × 630 runs, versus **12.5%** (claude-haiku-5-5) and **9.1%** (claude-opus-5-5) recall for Claude Code auto mode.
- **Paper result:** **78.5% precision** in 252 guarded runs (14 false alarms); **1.25–1.42 s** median uncached package check.
- Connects agent installs to **OWASP ASI04 — Agentic Supply Chain Vulnerabilities** and **ECMA-434 item 7.3.4 “Third-Party Component Vetting”**.
- Recommends a **guard that decides allow / warn / block by policy without a language model** at the agent's tool boundary, vetting the whole dependency tree against registry + advisory + malware records.

**How InstallGate builds on it:** same deterministic, LLM-free policy at the tool boundary and dependency-tree vetting; extended from the paper's PyPI reference to **npm + PyPI**, real archive-byte inspection, signed scoped passports, one-time artifact-bound approvals, PATH shims / Claude Code hook / MCP enforcement, a hash-chained ledger, and a proof command. No source code from the paper was reused.

### Secondary papers

| Paper | Key paper findings | How InstallGate uses it |
|---|---|---|
| [arXiv:2611.30932](https://arxiv.org/abs/2611.30932) — *Carried-Over and Agent-Native Threats in the Supply Chain of LLM Agent Skills* (23 Nov 2026) | 48,682 ClawHub skills; **49.6%** of skills with resolvable deps depend on a CVE-affected version; **78.3%** of those born vulnerable; live agent executes injected payload in **48.5%** of flagged skills | Agent-native README/description signals; flags “born vulnerable” combos of new package + advisory |
| [arXiv:2612.16868](https://arxiv.org/abs/2612.16868) — *Characterizing Malicious MCP Server Packages: Observable Signals and Security Scanner* (10 Dec 2026) | 264 labeled MCP packages; security-sensitive capabilities also appear in benign packages; scanners trade recall vs specificity (Cisco 100% recall / **0% specificity**; MCP Shield **3.05%** recall) | Combined signals with evidence, never a single-API “malicious” verdict; prompt-injection-in-description heuristic |
| [arXiv:2611.31110](https://arxiv.org/abs/2611.31110) — *Preflight: Agentic Last-Mile Verification for AI Software Supply Chains* (23 Nov 2026) | Program-scoped pre-execution verification with restricted execution and behavioral fingerprints | Related / future work for behavioral verification deeper than static evidence |
| [arXiv:2612.03557](https://arxiv.org/abs/2612.03557) — *Living-off-the-Agent: Enforcing MCP-to-Kernel Capability Boundaries* (2 Dec 2026) | Living-off-the-Agent compromises; cross-layer eBPF/Sysmon monitoring | Related / future work on capability boundaries |
| [arXiv:2612.18401](https://arxiv.org/abs/2612.18401) — *How Much Delegation State Must Language Model Agents Carry Across CLI and MCP Calls?* (11 Dec 2026) | Individually valid checks can combine to exceed the user's grant; delegation state grows with return steps | Related / future work on per-session quotas and carried receipts |

More detail in [`docs/RESEARCH.md`](docs/RESEARCH.md).

---

## Architecture (short version)

```
        pip install reqeusts / npm install analytics-sdk-pro / python -m pip install …
                              │
   PATH shims ─┐              ▼
 Claude hook ─┼──▶  Enforcement engine (deterministic parser, fail-closed on unknown)
 MCP / CLI/API┘              │
                             ├─▶ signed Install Passport check (Custodian capabilities: scope,
                             │     attenuation, expiry, revocation) — ECDSA P-256, no LLM
                             ├─▶ scan root + capped dependency tree (registry + OSV + fixtures)
                             ├─▶ download artifact bytes + static inspection (tar/zip in memory,
                             │     SHA-256 digest check, file/line findings) — never executed
                             ├─▶ Policy v1.0 arithmetic  → ALLOW / WARN / BLOCK
                             ├─▶ one-time approval check (exact version + artifact SHA-256,
                             │     consumed once; inalienable findings rejected)
                             ▼
        ALLOW → continue to real binary     DENY / APPROVAL_REQUIRED → stop (binary never runs)
                             │
                             ▼
      Receipt + Custodian AuditChain hash-chained ledger (verify / tamper / repair)
```

The vendored engine path is `src/installgate/custodian/js/engine/` (`audit.js`, `benchmark.js`, `capabilities.js`, `detector.js`, `obfuscation.js`, `policyLang.js`, `riskEngine.js`, `runtime.js`, `scenarios.js`, `taint.js`) + `config.js`; `kernel.mjs` is InstallGate's JSON adapter and `kernel.py` is the Python client. `installgate kernel selftest` → 6/6 checks; `installgate kernel benchmark` → Custodian's fixed corpus (reported separately from all our evals).

### HTTP API

| Method | Route | Purpose |
|---|---|---|
| `GET` | `/api/health` | status, version, policy, receipt/ledger head, active passport |
| `POST` | `/api/scan` / `/api/scan/command` | package scan / scan all packages in a command |
| `POST` | `/api/enforce` | **enforce a command** (`{command, agent?}`): passport + policy + artifact + approval → decision, exit code, ledger event |
| `GET/POST` | `/api/passports`, `/api/passports/active`, `/api/passports/{id}`, `/api/passports/{id}/attenuate\|use\|revoke`, `/api/passports/active/clear` | issue, list, verify, activate, attenuate, revoke signed passports |
| `GET/POST` | `/api/approvals`, `/api/approvals/{id}/revoke` | issue/list/verify/revoke one-time approval tickets (`?verify=1`) |
| `GET` | `/api/ledger`, `/api/ledger/verify` | hash-chained ledger state + verification |
| `POST` | `/api/ledger/tamper`, `/api/ledger/repair` | deliberate tamper (demo) + restore from protected backup |
| `GET` | `/api/prove`, `/api/kernel/selftest`, `/api/kernel/benchmark`, `/api/realworld`, `/api/eval` | offline proof, Custodian kernel checks, held-out eval report, fixture eval |
| `GET` | `/api/receipts`, `/api/receipts/{id}`, `/api/fixtures`, `/api/demo/session?mode=off\|on` | audit receipts, demo data, guarded/unguarded demo session |
| `GET` | `/` | single-page UI |

### Project layout

```
├── docs/                  JUDGE_GUIDE, ARCHITECTURE, REALWORLD_EVAL, RESEARCH, PROGRESS, DEMO_SCRIPT, SUBMISSION_DRAFT, GOALS, screenshots/
├── eval/realworld/        cases.json, results.json (cache/ gitignored)
├── scripts/               eval_realworld.py, bench.py, agent_demo.py, build_fixture_artifacts.py
├── src/installgate/
│   ├── policy.py          Policy v1.0 thresholds, signal weights, receipt SHA-256
│   ├── scanner.py         single-package + capped dependency-tree scan, artifact inspection hook
│   ├── analyzers.py       metadata / install-script / agent-native signals
│   ├── artifact.py        static npm tgz + PyPI sdist/wheel inspector (no execution)
│   ├── commands.py        install-command parser
│   ├── enforce.py         enforcement engine (segments, aliases, wrappers, fail-closed)
│   ├── passports.py       signed Install Passport issue/verify/attenuate/use/revoke
│   ├── approvals.py       one-time artifact-bound approvals + inalienable codes
│   ├── ledger.py          hash-chained ledger wrapper (Custodian AuditChain)
│   ├── kernel.py          Python client to the Custodian Node bridge
│   ├── custodian/         vendored Custodian JS engine (MIT) + kernel.mjs + NOTICE.md
│   ├── shim.py            PATH shims + shim-exec (14 tools)
│   ├── hooks.py           Claude Code PreToolUse hook
│   ├── mcp_server.py      MCP stdio server (vet_install / approve_install / passport_status)
│   ├── proof.py           offline 8-check proof
│   ├── runtime.py         shared wiring for API/CLI/shims/hooks
│   ├── cli.py             full CLI
│   ├── fixtures/          deterministic registry/OSV fixtures + artifact snapshots
│   └── web/               app.py + static/index.html (six-tab Miuix UI)
├── tests/                 183 offline pytest tests
├── .github/workflows/     tests.yml (Python 3.12 + Node 22 → pytest + installgate prove)
└── pyproject.toml
```

---

## 90-second demo path

1. **0–10s Problem:** coding agents run `pip install` / `npm install` on their own; models hallucinate names, attackers register malicious packages.
2. **10–25s Real block:** run `installgate enforce "npm install analytics-sdk-pro"` (or use the Enforce tab). Show `DENY`, the artifact SHA-256, offending `package.json` line, arithmetic, and ledger hash. The package manager never ran.
3. **25–45s Scope & consent:** Access tab — show the signed Install Passport, attenuate it to narrower scope (widening rejected), then Enforce `pip install reqeusts` → `APPROVAL_REQUIRED`; issue a one-time approval bound to the exact version + artifact SHA-256; replay → `ALLOW ONCE`, replay again → blocked. Mention inalienable findings cannot be approved.
4. **45–65s Enforcement surfaces:** terminal shows the PATH shim blocking a real `npm install` or `installgate prove` printing 8/8 checks (including ledger tamper → repair).
5. **65–80s Proof & eval:** Prove tab — offline proof 8/8, our held-out real-world eval clearly labelled separately from the paper (91.0% strict BLOCK recall on 78 fetched malicious archives, 0% FPR on 40 benign, 0/24 bypassed).
6. **80–90s Impact:** deterministic policy, Custodian engine reused, signed authority + one-time artifact-bound approvals, hash-chained ledger; local, open, useful after the hackathon. Full shot list in [`docs/DEMO_SCRIPT.md`](docs/DEMO_SCRIPT.md).

---

## Security & honesty notes

- **No LLM decides.** Policy v1.0, passport scope, artifact rules, approval bindings and ledger operations are pure deterministic code over bytes and signed data.
- **Fail closed on uncertainty:** unreachable registry/OSV → WARN; unknown/obfuscated/unparseable install forms → DENY or fail closed; never a silent ALLOW.
- **No package code execution.** Archive bytes are inspected in memory with bounded member counts/sizes; nothing is extracted to disk or run.
- **Bounded work:** dependency tree and archive inspection are capped; latency is measured per receipt.
- **Every evaluation is labelled separately** everywhere: paper results, Custodian's fixed corpus, our 16-fixture demo eval, our held-out real-world eval.
- Fixtures are synthetic demo packages (`reqeusts`, `analytics-sdk-pro`, `shopfront-ui`, …). They are not claims about real packages with similar names unless a live lookup/replay snapshot says so.
- Real-world results are our own held-out measurement with explicit selection-bias and removed-package caveats (see `docs/REALWORLD_EVAL.md`); they are not the paper's numbers.

## Team

Built solo by **Jeevan Gowda G M** for Hackfinity27.

## License & attribution

InstallGate is MIT licensed. The Custodian engine modules under `src/installgate/custodian/js/engine/` and `config.js` are vendored byte-for-byte from Custodian commit `46381ed` under the MIT license; see [`src/installgate/custodian/NOTICE.md`](src/installgate/custodian/NOTICE.md) and `LICENSE`.
