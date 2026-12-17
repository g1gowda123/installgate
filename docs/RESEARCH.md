# Research grounding & citations

> Every research claim used in the product, README, landing page or video comes from here.
> **Paper numbers are always labelled as the paper's results — never as our own.**
> Our own numbers live in `docs/PROGRESS.md`, README and `docs/REALWORLD_EVAL.md` and are labelled either "our 16-fixture demo eval" or "our held-out real-world eval". Custodian's fixed-corpus benchmark is labelled separately too.
>
> All papers below are fresh (Nov–Dec 2026) as of Hackfinity27 (16–19 Dec 2026).

## 1. Primary paper — the spine of InstallGate

### Vetting What AI Coding Agents Install: Threats, Requirements and a Reference Implementation
- **arXiv:** [2612.23238](https://arxiv.org/abs/2612.23238) — submitted **14 Dec 2026**
- **What it says (key points):**
  - AI coding agents now install packages on their own.
  - OWASP Top 10 for Agentic Applications covers this under **ASI04 — Agentic Supply Chain Vulnerabilities**.
  - Agents install malicious and known-vulnerable packages; models **hallucinate package names** that an attacker can register (slopsquatting).
  - Every install must be vetted **before it runs, including the whole dependency tree** (a vulnerable release can sit deep in the tree).
  - Proposes **ECMA-434 item 7.3.4 "Third-Party Component Vetting"** (ECMA-434 = security standard for agents using NLIP).
  - States **4 threats** and derives **7 test assertions** for a vetting control.
  - Design: (1) a **guard** that decides **allow / warn / block** by policy **without a language model**; (2) an **adapter at the agent's tool boundary** that asks the guard before each install and enforces the answer.
  - Reference implementation `nlip-depsguard` for PyPI on NLIP: guard is a service that vets the whole dependency tree against registry + public advisory + malware records; integrations = Claude Code hook + LangChain decorator.
- **Quantitative results (paper):**
  - 2 models × 21 tasks (9 lead toward a risky install) × 630 runs with/without guard.
  - **Guard stopped every risky install command a model issued — 100% recall.**
  - **Claude Code auto mode recall: 12.5% (claude-haiku-5-5) and 9.1% (claude-opus-5-5).**
  - 252 runs with guard: **14 false alarms → precision 78.5%**.
  - **Median time to check an uncached package: 1.25–1.42 s.**
- **How InstallGate uses it:**
  - Same core philosophy: **deterministic, LLM-free policy** (allow / warn / block) at the agent's tool boundary; no LLM needed at runtime.
  - Full dependency tree vetted against registry + OSV advisories + malware signals, plus **static inspection of the actual npm/PyPI archive bytes** without execution.
  - The consent/capability/audit engine is **literally reused** from Custodian (MIT, vendored byte-for-byte) for the hash-chained ledger, signed capability grants + attenuation, policy DSL, taint/declassification and approval budget.
  - We extend beyond the paper's PyPI reference: **npm + PyPI**, signed scoped Install Passports, one-time approvals bound to exact version + artifact SHA-256, PATH shims / Claude Code PreToolUse hook / MCP server / CLI enforcement, hash-chained receipts, MCP/skills signals, agent demo and offline proof.
- **Citation:**
  ```
  Vetting What AI Coding Agents Install: Threats, Requirements and a Reference Implementation.
  arXiv:2612.23238 [cs.CR], Dec. 2026. https://arxiv.org/abs/2612.23238
  ```

## 2. Secondary papers — supply-chain context & features

### Carried-Over and Agent-Native Threats in the Supply Chain of LLM Agent Skills
- **arXiv:** [2611.30932](https://arxiv.org/abs/2611.30932) — **23 Nov 2026**
- Registry-scale study of all **48,682 skills in ClawHub**; carried-over risks (dependencies, first-party code) + agent-native risks (install instructions, credentials printed to stdout).
- **Results (paper):**
  - **49.6%** of skills with resolvable dependencies depend on a version with a known CVE; **78.3%** of those are "born vulnerable" (already exposed at publication), unlike npm packages which mostly become vulnerable after release.
  - Reachable through agent input in only **3.0%** of affected skills, while **21 of 22** sampled first-party flaws were exploited end-to-end in a sandbox.
  - Live LLM agent executes an injected payload in **48.5%** of sampled flagged skills (almost always in its own shell before the skill runs; reaches a flaw in the skill itself in only 5.0%).
  - Recommendation: registries should prioritise first-party flaws over dependency alerts; agent runtimes should not pass skill arguments through a shell.
- **Use in InstallGate:** Scan-tab agent-native signals for MCP/skill packages: first-party code red flags, `curl|bash` install instructions, credentials printed to stdout, CVE-affected dependencies; "born-vulnerable" = new package + CVE. Prioritise first-party flaws in wording.

### Characterizing Malicious MCP Server Packages: Observable Signals and Security Scanner
- **arXiv:** [2612.16868](https://arxiv.org/abs/2612.16868) — **10 Dec 2026**
- 264 labeled packages (130 benign, 134 malicious), 86 observable features / 387 variables from source, relations, rules, metadata.
- 21 features discriminate broadly, 8 robust, 5 rare complementary indicators; **security-sensitive capabilities also occur in benign packages** → a single API match or statistical association is not proof of malice.
- Evaluated Cisco MCP Scanner, MCP Shield, Snyk Agent Scan: coverage 77.65%–96.97%; detection wildly varies — Cisco source config **100% recall / 0% specificity**, MCP Shield **3.05% recall**, Snyk **71.76% recall / 25.97% specificity**; package-level alerts don't identify the relevant attack indicator/goal/component/sink.
- **Use in InstallGate:** Scan tab shows multiple combined signals with evidence, never a single-API "malicious" verdict; label findings as investigation signals; include the prompt-injection-in-tool-description heuristic.

### Preflight: Agentic Last-Mile Verification for AI Software Supply Chains
- **arXiv:** [2611.31110](https://arxiv.org/abs/2611.31110) — **23 Nov 2026**
- Program-scoped pre-execution verifier for Python dependencies: extracts application-referenced symbols, synthesizes/validates function-level harnesses, executes resolved artifacts in a restricted environment, records behavioral fingerprints, compares against prior versions.
- **Use in InstallGate:** cited as related/future work for deeper behavioral verification beyond metadata/static signals.

### Living-off-the-Agent: Enforcing MCP-to-Kernel Capability Boundaries
- **arXiv:** [2612.03557](https://arxiv.org/abs/2612.03557) — **2 Dec 2026**
- Formalises Living-off-the-Agent (LotA) compromises; Class-I cross-boundary attacks vs Class-II in-envelope semantic attacks; LotAGuard cross-layer runtime monitor (Linux eBPF / Windows Sysmon+ETW).
- **Use in InstallGate:** future-work / related work on capability boundaries (not implemented in 48h).

### How Much Delegation State Must Language Model Agents Carry Across CLI and MCP Calls?
- **arXiv:** [2612.18401](https://arxiv.org/abs/2612.18401) — **11 Dec 2026**
- Agents combine CLI/local tools with remote MCP; checks can each succeed while the combination exceeds the user's grant; minimum delegation state grows 5 → 41 → 626 with 0 → 1 → 4 return steps.
- **Use in InstallGate:** future-work for per-session install quotas / receipts carried across agent tool calls.

## 3. Other ideas we considered (context only, not part of InstallGate)

Kept here so we don't lose the research if we pivot or add a stretch tab:

| Idea | Key papers |
|---|---|
| ProvGuard (browser-agent provenance/privacy guard) | ProvDOM arXiv:2612.15715 (9 Dec; attacks 72.7–96.4% → ≤10.5%, benign 79.2%); PrivGate arXiv:2612.23838 (15 Dec; identity resolution 91% → 9.4%, 0.95–2.67 s/turn); AdapTax arXiv:2612.23993 (15 Dec); arXiv:2612.18401 |
| ToolPass (intent-bound MCP firewall) | arXiv:2612.03586 (2 Dec; misuse success 100% → ≤4.2%, benign pass 85.3–88.2%, false alarms 32.4% → 6.9% with taint); arXiv:2612.04826 (3 Dec OverReach); arXiv:2612.08973 (5 Dec tool-channel exfiltration); arXiv:2612.22175 (14 Dec; 2,639 hooks, 422 fail-open patterns); code: github.com/instabaines/semantic-firewall-mcp |
| RuleRadar (spellcheck for AGENTS.md) | arXiv:2611.09802 (6 Nov); arXiv:2611.29916 (23 Nov; 41,090 path claims / 184 dependency rules / 3,602 files, 18% dep rules broken day one); arXiv:2611.19752 StaleBench (15 Nov; 29.5 & 65.6 pt gaps); arXiv:2611.13709; arXiv:2611.02383 |
| VoiceGuard (AI voice scam shield) | AASIST4 arXiv:2612.23279 (14 Dec; pooled EER 4.05% vs 16.3%); ReplayBench arXiv:2612.20888; Ultrasound Watermark arXiv:2611.30106; scam papers arXiv:2612.06014, 2611.32957, 2611.24899. Note: lab260/AASIST4 HF repo did not resolve; lab260/AASIST3 exists |
| HintFirst (tutor that won't tell answers) | TutorForge arXiv:2612.24061 (15 Dec, AAAI 2027); arXiv:2612.20010; arXiv:2612.18821 |
| CertainMemory (private memory with receipts) | CertMem arXiv:2612.24625 (15 Dec; code github.com/EonHao/CertMem); DGMA arXiv:2612.21999; arXiv:2612.21580; SSGM arXiv:2612.20681 |
| VSGuard (VS Code extension antivirus) | arXiv:2612.22547 (14 Dec; precision 59.46% vs 10.34%; FP 2.84% vs 24.57%; 0.13 s scan) |
| TraceLens (redaction-safe agent trace debugger) | arXiv:2612.23685 (15 Dec; typed placeholders hid 94–100% of injected identity faults) |

## 4. Citation style for README / UI / video

- In README: numbered references with title, arXiv ID, date, link, and a one-line "why it matters".
- In UI: small footer "Research grounding" section with arXiv IDs and a note that paper numbers are from the paper.
- In video: one on-screen citation card: `arXiv:2612.23238 (Dec 2026)`.
- Never say "our system achieves 100% recall" without the qualifier "in our 16-fixture demo eval". The 100% vs 12.5%/9.1% number always belongs to arXiv:2612.23238.
- Our held-out real-world eval numbers (91.0% strict BLOCK recall, 69.2% artifact-only flagged, 0% benign FPR, 0/24 bypassed) are always labelled "our held-out real-world eval" with the root-only witness + selection-bias caveats, and never blended with paper numbers or Custodian's fixed-corpus benchmark.
