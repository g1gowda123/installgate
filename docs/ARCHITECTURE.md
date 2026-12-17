# InstallGate — Architecture

## Stack
- **Core engine:** Python 3.14 (supports ≥3.11), stdlib + `httpx`, SQLite (receipts) + JSON hash-chained ledger with file locks.
- **Vendored engine:** Custodian JS engine (`src/installgate/custodian/js/engine/*.js`, `config.js`) vendored byte-for-byte from Custodian commit `46381ed` (MIT). A zero-dependency Node ESM bridge (`kernel.mjs`, Node ≥20) exposes it to Python (`kernel.py`) over JSON stdin/stdout.
- **Web/API:** FastAPI + Uvicorn, zero-build single-page frontend (vanilla HTML/CSS/JS).
- **CLI:** `python -m installgate` / console script `installgate`.
- **Tests:** 183 offline pytest tests (fixtures/mocks for registry + OSV; generated artifact snapshots), CI on Python 3.12 + Node 22.
- **No LLM in the decision path.** There is no model in the runtime at all; no explanation layer is required.

## Enforcement flow

```
 PATH shims (14) ─┐
 Claude hook ─────┼──▶ EnforcementEngine (deterministic parser; fail closed on unknown)
 MCP / CLI / API ─┘            │
                               ├─▶ Install Passport check (Custodian capabilities.js via kernel.py)
                               │     ECDSA P-256, scope (ecosystems/packages/depth/nodes/scripts/hooks),
                               │     expiry, monotonic attenuation, revocation propagation
                               ├─▶ Scanner: registry metadata + capped dependency tree + OSV
                               │     (fixtures overlay → live APIs; fail-closed WARN)
                               ├─▶ ArtifactInspector: fetch npm .tgz / PyPI sdist/wheel bytes,
                               │     verify SHA-256, open in memory (tar/zip, bounded), static scan
                               │     for exfil / credential access / shells / obfuscation / hooks
                               ├─▶ Policy v1.0: signals → points → ALLOW / WARN / BLOCK
                               │     (score ≥60 or critical ⇒ BLOCK; ≥25 ⇒ WARN; else ALLOW)
                               ├─▶ One-time approval check (exact version + artifact SHA-256;
                               │     single use; inalienable findings cannot be approved)
                               ▼
     ALLOW / ALLOW_ONCE → exec real binary only for shims
     DENY / APPROVAL_REQUIRED → stop before binary runs (exit 1/3 for enforce; exit 2 hook)
                               │
                               ▼
   Receipt (SQLite) + Custodian AuditChain ledger (JSON hash chain, verify/tamper/repair)
```

**Important:** artifact bytes are never extracted to disk or executed. Only static read-only analysis happens.

## Reused Custodian engine (literal, MIT)

Vendored files: `audit.js`, `benchmark.js`, `capabilities.js`, `detector.js`, `obfuscation.js`, `policyLang.js`, `riskEngine.js`, `runtime.js`, `scenarios.js`, `taint.js`, plus `config.js`. Source: https://github.com/g1gowda123/custodian commit `46381ed`. See `src/installgate/custodian/NOTICE.md` and `LICENSE`.

`kernel.mjs` commands (used by `kernel.py` and tests):
- `selftest` → verifies `AuditChain` hash/tamper, ECDSA passport + monotonic attenuation, `policyLang` compile/evaluate, taint join + one-time declassification, obfuscation/prompt-injection detector, approval budget.
- `engine_benchmark` → Custodian's fixed corpus (54 attacks / 22 benign; upstream benchmark, labelled separately from InstallGate evals).
- `keygen`, `passport_issue`, `passport_verify`, `passport_attenuate`, `policy_compile`, `enforce_eval`, `ticket_issue`, `ticket_verify`, `capability_check`, `audit_append`, `audit_verify`.

InstallGate adds the install-specific layer in Python: install parser, registry/OSV, artifact download + static inspection, passport scope checks, one-time approval tickets, enforcement surfaces, proof harness and UI.

## Components

| Module | Role |
|---|---|
| `commands.py` | install-command parser (pip, pipx, uv, poetry, pdm, npm, pnpm, yarn, bun) |
| `names.py` | popular packages, Damerau–Levenshtein, typosquat detection |
| `registry.py` | fixture overlay → live PyPI/npm → TTL cache; fail-closed status |
| `osv.py` | OSV advisory lookups + fixture advisories (`MAL-*` critical) |
| `analyzers.py` | metadata, install-script, prompt-injection / install-instruction / secret-exposure signals |
| `artifact.py` | static npm `.tgz` + PyPI sdist/wheel inspection, digest verification, offline snapshot support |
| `policy.py` | weights, thresholds, receipt SHA-256, arithmetic lines |
| `scanner.py` | single-package + capped dependency tree + artifact scan orchestration |
| `passports.py` | issue/verify/use/attenuate/revoke signed Install Passports; active pointer; revocation propagation |
| `approvals.py` | one-time signed tickets bound to exact version + artifact SHA-256; inalienable code list |
| `ledger.py` | hash-chained ledger wrapper over Custodian `AuditChain`; JSON file + locks; tamper backup/repair |
| `enforce.py` | deterministic command segmentation/wrapper handling, decision engine, approval consumption |
| `runtime.py` | shared Wiring: scanner, ledger, passports, approvals, artifacts, engine |
| `shim.py` | PATH wrapper generation/install + `shim-exec` runtime; 14 tools; passes non-install through |
| `hooks.py` | Claude Code `PreToolUse` hook (`hook-pre`): exit 0 allow/not-install, exit 2 deny/approval |
| `mcp_server.py` | MCP stdio server: `vet_install`, `approve_install`, `passport_status` |
| `proof.py` | offline 8-check proof harness (`installgate prove`, `/api/prove`) |
| `store.py` | SQLite receipt store; appends ledger entries when wired |
| `cli.py` | full CLI |
| `web/app.py` | FastAPI routes + static UI serving |
| `web/static/index.html` | zero-build six-tab SPA |

## Decisions and exit codes

- Enforcement decisions: `ALLOW`, `ALLOW_ONCE`, `ALLOW_ONCE_READY` (dry-run), `APPROVAL_REQUIRED`, `DENY`, `PASS_THROUGH` (not an install command).
- Inalienable denial codes (cannot be overridden by one-time approval) include `PACKAGE_NOT_FOUND`, `ARTIFACT_EXFILTRATION`, `ARTIFACT_EXFIL_ENDPOINT`, `ARTIFACT_REMOTE_CODE_EXEC`, `ARTIFACT_DOWNLOAD_EXEC`, `ARTIFACT_REVERSE_SHELL`, `ARTIFACT_STEALER_DEPENDENCIES`, `ARTIFACT_SECRET_EXFIL`, `ARTIFACT_CREDENTIAL_ACCESS`, and other critical artifact rules. See `approvals.py` for the canonical tuple.
- CLI `enforce` / API `exit_code`: `0` allowed (`ALLOW`, `ALLOW_ONCE`, `ALLOW_ONCE_READY`, `PASS_THROUGH`), `2` `APPROVAL_REQUIRED`, `3` denied (`DENY`, including no/invalid passport or inalienable findings).
- Claude Code hook: exit 0 (no output) for non-install, exit 0 with `permissionDecision: "allow"` for allowed install, exit 2 with `permissionDecision: "deny"` for denied/approval-required.
- Shims: only exec the resolved real binary after ALLOW; non-install subcommands pass through.

## Data model (key)
- `PackageRef(ecosystem: "pypi"|"npm", name: str, version: str|None)`
- `Signal(code, title, severity: "info"|"low"|"medium"|"high"|"critical", points, evidence, source)`
- `DependencyNode(ecosystem, name, version, depth, parent, signals, vulns)`
- Artifact inspection summary: `{available, sha256, filename, source, integrity_verified, size, findings_count, findings[{code, title, severity, points, evidence, file, line}], install_scripts, inspected_files_count, error}`
- `Receipt(...)` includes policy verdict/score, signals, tree, artifact summary, arithmetic, decision/receipt SHA-256, latency.
- Passport payload: subject, scope (`ecosystems`, `packages`, `max_depth`, `max_nodes`, `max_per_day`, `allow_install_scripts`, `allow_build_hooks`), `created_at`, `expires_at`, `parent_id`, `delegable`, key id/signature, SHA-256; local record tracks `revoked`.
- Approval ticket: `id`, `subject`, package identity, version, artifact SHA-256, reason, issued/expires/consumed timestamps, owner signature.
- Ledger entry: `seq`, `ts`, event (kind, command/package/decision/receipt hashes), `prev`, `hash`; linked by Custodian `AuditChain`.

## Policy v1.0 (deterministic highlights)
- `score ≥ 60` or any `critical` signal → **BLOCK**; `score ≥ 25` → **WARN**; else **ALLOW**.
- Typosquat near popular package → points; not-found package → inalienable `PACKAGE_NOT_FOUND`; suspicious npm lifecycle scripts (+80 critical / +35 high) and artifact findings carry points + severity; vulnerable transitive deps via OSV; new/weak metadata; agent-native prompt injection / unsafe install instructions / secrets.
- Registry/OSV unreachable with no fixture → WARN (`REGISTRY_UNREACHABLE`), never silent ALLOW.
- Policy arithmetic is rendered as explicit sum lines (`50 + 20 + 10 = 80 → ≥ 60 ⇒ BLOCK`).

## API

| Method | Route | Purpose |
|---|---|---|
| `GET` | `/api/health` | status, version, policy_version, receipt_count, ledger head, kernel_available, active_passport, data_dir |
| `POST` | `/api/scan` | `{ecosystem, name, version?}` → receipt |
| `POST` | `/api/scan/command` | `{command}` → parsed packages + receipts |
| `POST` | `/api/enforce` | `{command, agent?, dry_run?}` → decision, exit code, packages, ledger event, deterministic marker |
| `GET/POST` | `/api/passports` | list + active verification / issue (`use` default true) |
| `GET` | `/api/passports/active` | active passport + verification (invalid if revoked/expired/ancestor revoked) |
| `POST` | `/api/passports/active/clear` | clear active passport |
| `GET` | `/api/passports/{id}` | record + verification |
| `POST` | `/api/passports/{id}/attenuate` | narrow child (monotonic); optional `use` |
| `POST` | `/api/passports/{id}/use` | activate |
| `POST` | `/api/passports/{id}/revoke` | revoke locally (propagates to children) |
| `GET` | `/api/approvals?verify=1` | list / verify all ticket signatures |
| `POST` | `/api/approvals` | issue one-time ticket bound to exact version + artifact SHA-256 |
| `POST` | `/api/approvals/{id}/revoke` | revoke unconsumed ticket |
| `GET` | `/api/ledger` | tail entries + head/verification |
| `GET` | `/api/ledger/verify` | verify chain + receipt bindings |
| `POST` | `/api/ledger/tamper` | deliberately alter one entry (demo) |
| `POST` | `/api/ledger/repair` | restore from protected tamper backup |
| `GET` | `/api/prove` | offline proof report (network disabled) |
| `GET` | `/api/kernel/selftest`, `/api/kernel/benchmark` | vendored Custodian checks / fixed-corpus benchmark |
| `GET` | `/api/realworld` | committed held-out real-world eval summary (labelled) |
| `GET` | `/api/eval` | cached 16-fixture demo eval |
| `GET` | `/api/receipts`, `/api/receipts/{id}` | audit receipts (decorated with arithmetic + ledger link) |
| `GET` | `/api/fixtures`, `/api/demo/session?mode=off\|on` | demo chips and scripted agent session |
| `GET` | `/` | single-page UI |

## Frontend (six-tab Miuix/HyperOS-inspired SPA, zero build)

- **Theme system:** CSS custom properties on `:root` (dark default) and `:root[data-theme="light"]`; top-bar toggle persists in `localStorage` (`installgate-theme`). Inline head script applies stored theme before paint. Dark is always default (OS `prefers-color-scheme` ignored).
- **Responsive shape (width + aspect ratio):** base ≤900 px; `@media (min-width:1024px)` 1120 px laptop grid; `(min-width:1024px) and (min-aspect-ratio:16/9)` widens to 1320 px; `(min-width:900px) and (max-aspect-ratio:4/3)` collapses to one 820 px column on tall/square canvases; `(orientation:landscape) and (max-height:560px)` compact two-column shape for landscape phones; `max-width:640px/520px` compact mobile.
- **Tabs:** **Scan**, **Enforce**, **Access**, **Demo**, **Prove**, **Method** (`id="tab-eval"` for Method).
- **Hero:** headline, "Prove it" and "Enforce a command" actions, fact pills, compact clickable paper-results card (labelled paper results).
- **Scan:** PyPI/npm toggle + search pill + ecosystem-filtered example chips; sticky verdict summary (package, verdict badge, risk ring, meta, nearest-name suggestion) and evidence column with click-to-expand signals (`aria-expanded`), artifact inspection card (SHA-256, file/line findings), dependency tree, policy arithmetic, ledger chain link and receipt JSON.
- **Enforce:** example chips and command input; posts to `/api/enforce`; result card shows deterministic decision path, exit code, latency, passport id/validity/subject, ledger event, per-package verdict vs policy verdict, reasons, inalienable notice, inline one-time approval (issue bound to exact package/version/artifact SHA-256 then "Enforce again (consume once)"), artifact findings, arithmetic and receipt/decision hashes.
- **Access:** active passport card (valid/invalid, scope, key, SHA-256, verify/clear), issue passport form (subject, TTL, patterns, depth/nodes, ecosystems, script/hook policy, delegable, use), passport list with Use/Verify/Attenuate/Revoke + inline attenuation form; issue one-time approval form; approval ticket list with signature verification and revoke.
- **Demo:** Miuix switch for guard ON/OFF re-running the scripted session, counters, animated terminal and session trace with verdict badges, signals and receipt IDs.
- **Prove:** offline proof stats + 8 check cards, held-out real-world eval cards/table with source & label caveats, hash-chained ledger status + Verify/Tamper/Repair buttons, receipt/audit stats/table with clickable JSON detail, and the static comparison table vs generic LLM wrapper / metadata scanner.
- **Method:** fixture-eval stats + `n=16` labelled table, 6-stage pipeline (parser, registry+artifact bytes, policy v1.0, signed passport, enforcement, receipt+ledger), signal catalogue (including artifact codes), research grounding papers, CLI examples.

## Verification & eval protocol
- Unit/integration tests offline: parser, analyzers, artifact inspection, policy, scanner, store, enforcement, passports, approvals, ledger, shims, hooks, MCP, API, proof, Custodian kernel bridge.
- `installgate eval`: 16 handcrafted fixtures — 8 risky, 8 benign; reports our recall/precision/specificity and existence-only baseline. Explicitly labelled demo eval.
- `installgate kernel benchmark`: Custodian fixed corpus 54 attacks / 22 benign, labelled as Custodian's benchmark.
- `installgate prove`: 8 offline checks (Custodian selftest/benchmark, repeat-scan determinism, signed passport + attenuation + tamper/revoke, one-time approval binding, static artifact bytes + digest verification, real enforcement allow/block/approval-once/alias/chained/fail-closed, hash-chained ledger tamper/repair), network disabled, ~2.2 s.
- Held-out real-world eval (`scripts/eval_realworld.py`): see `docs/REALWORLD_EVAL.md`.
