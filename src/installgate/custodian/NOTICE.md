# Custodian engine attribution

The files under `js/engine/` and `config.js` in this directory are vendored
**byte-for-byte** from Custodian:

- Source: https://github.com/g1gowda123/custodian
- Commit: `46381ed` (Custodian v1.0.0, 2026)
- License: MIT (see `LICENSE` in this directory)
- Author: Jeevan Gowda G M / Custodian contributors

Vendored modules: `audit.js`, `benchmark.js`, `capabilities.js`, `detector.js`,
`obfuscation.js`, `policyLang.js`, `riskEngine.js`, `runtime.js`, `scenarios.js`,
`taint.js`, plus `config.js`.

`kernel.mjs` is InstallGate's adapter, not upstream Custodian code. It exposes
the vendored modules over JSON stdin/stdout so the Python backend can call:

- `AuditChain` (hash-chained ledger + tamper detection)
- signed ECDSA P-256 capability grants with monotonic attenuation
- `compilePolicy` / `evaluatePolicy` on the consent DSL
- taint labels (`labelFor`, `joinLabels`, `declassify` with `scope: "once"`)
- `approvalBudgetStatus` (deterministic prompt budget)
- `detect` + `normaliseText` (obfuscation-aware prompt-injection signals)
- `runBenchmark` (Custodian's own fixed-corpus benchmark, reported separately)

InstallGate adds its own install-specific layer in Python: install command
parsing, registry/OSV metadata, artifact download + static inspection, install
passport scope checks, one-time artifact-bound approval tickets, PATH shims,
Claude Code hook, and MCP server.
