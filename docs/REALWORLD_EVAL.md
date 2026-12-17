# InstallGate held-out real-world eval

> **Label:** these are **our own** held-out real-world numbers. They are **not** the results of arXiv:2612.23238, **not** Custodian's fixed-corpus benchmark, and **not** the 16-fixture demo eval. All datasets are reported separately.

Generated: 2026-12-17T05:30:34Z · InstallGate `0.1.0` · Python 3.14.4 · Node v26.15.0 · no LLM in decision path · package code never executed · network disabled during replay.

## Headline (held-out)

- **Malicious sample (DataDog held-out):** 78/80 fetched and statically inspected.
- **Strict BLOCK recall (witness, full):** 71/78 = **91.0%**; **not silently allowed** (WARN or BLOCK): 72/78 = **92.3%**.
- **Artifact-only detection (zero metadata/OSV):** 54/78 flagged = **69.2%**; artifact-only non-ALLOW 54/78 = **69.2%** (BLOCK 30/78).
- **Metadata-only baseline (no artifact bytes, no OSV):** non-ALLOW 62/78 = **79.5%** (BLOCK 3/78). Artifact inspection adds 10 additional not-allowed cases.
- **Benign real packages:** 40/40 ALLOW, **FPR = 0.0%** (WARN 0, BLOCK 0, errors 0), specificity 100.0%.
- **Combined tally:** TP 71 (malicious BLOCK) / FP 0 (benign non-ALLOW) / FN 7 → precision **100.0%**, recall(strict BLOCK) 91.0%, recall(not silently allowed) 92.3%.
- **Command-bypass suite (ours, synthetic):** 24/24 obfuscated/wrapped install commands were not allowed (bypassed 0); 10/10 non-install commands pass through.
- **Local replay latency:** malicious witness median **6.046 ms** (p95 214.629), artifact-only median **3.833 ms**, benign real replay median **105.791 ms** (mean 293.751, p95 1069.143). Local offline replay timing only; excludes registry/network fetch; not comparable to the paper's 1.25–1.42 s LLM-guard latency.

## What was evaluated

- **Malicious source:** DataDog malicious-software-packages-dataset at commit `c8768edd47d395b07d04abf00476b2850aabe661` (Apache-2.0). Encrypted ZIPs (`infected`) from the deterministic SHA-256(path)-sorted held-out slice ranks 53–92 per ecosystem. Ranks 1–12 were the dev slice and ranks 13–52 were inspected during rule iteration (tuning pool, not reported as held-out); the held-out slice was first downloaded only after the artifact rule set was frozen. Full selection in `eval/realworld/cases.json`.
- **Malicious witness caveat:** taken-down packages no longer resolve on public registries, so the witness reconstructs **root-only** metadata from each sample's own `package.json`/`PKG-INFO`/`setup.py` and scans at discovery date + 1 day, with the DataDog source tree re-packed into a deterministic ZIP artifact. Dependency trees are intentionally **not** reconstructed. Real OSV replies were fetched at 2026-12-17T05:30:03Z and replayed offline (60 cases had a MAL advisory; 0 had OSV unavailable).
- **Benign source:** fixed list of 20 PyPI + 20 npm well-known packages resolved to latest versions at snapshot time (2026-12-17T05:10:26Z); full dependency closures, OSV replies and real root artifacts were recorded live once and replayed offline with network disabled. No network fetch happens during replay; artifact digests are verified against recorded registry digests.
- **Safety:** DataDog ZIPs are decrypted in memory with Python's stdlib `zipfile`, re-packed deterministically (no execution), and inspected by `installgate.artifact`. Two benign root artifacts could not be downloaded under the size cap if indicated below.

## Why artifact-only is shown separately

OSV advisories and metadata heuristics can catch known/taken-down malware; the artifact-only column answers the harder question: *how many real malicious archives are flagged by static code/script inspection with zero metadata and zero advisory signal?* The metadata-only column is the opposite ablation and shows the incremental contribution of artifact inspection.

| Malicious witness view (held-out, n=78) | Flagged/Blocked | Rate |
|---|---:|---:|
| Full witness — BLOCK (strict) | 71/78 | 91.0% |
| Full witness — not ALLOW (WARN or BLOCK) | 72/78 | 92.3% |
| Artifact-only — any static finding | 54/78 | 69.2% |
| Artifact-only — policy not ALLOW | 54/78 | 69.2% |
| Artifact-only — policy BLOCK | 30/78 | 38.5% |
| Metadata-only baseline — not ALLOW | 62/78 | 79.5% |

Per-ecosystem artifact-only and witness breakdown:

| Ecosystem | n | Witness BLOCK | Witness not-ALLOW | Artifact-only flagged | Artifact-only not-ALLOW |
|---|---:|---:|---:|---:|---:|
| pypi | 39 | 35/39 | 35/39 | 33/39 | 33/39 |
| npm | 39 | 36/39 | 37/39 | 21/39 | 21/39 |

## Benign false alarms

None: all 40 benign packages were ALLOW.

## Malicious held-out per-case rows

| Ecosystem | Package | Version | Witness | Score | Artifact-only findings | Metadata baseline |
|---|---|---|---|---:|---|---|
| pypi | `httpx-advanced2` | 0.1.0 | BLOCK 100 | BLOCK 100 | ARTIFACT_BUILD_HOOK, ARTIFACT_OBFUSCATED_EXEC | WARN 30 |
| pypi | `my-package-jiecub3` | 1.6.0 | BLOCK 100 | BLOCK 90 | ARTIFACT_REVERSE_SHELL | WARN 30 |
| pypi | `xoloytubfihhsa` | 0.0.0 | BLOCK 100 | BLOCK 100 | ARTIFACT_EXFIL_ENDPOINT, ARTIFACT_STEALER_DEPENDENCIES | ALLOW 20 |
| pypi | `ai-labs-snippets-sdk` | 4.4.0 | BLOCK 100 | ALLOW 0 | — | WARN 30 |
| pypi | `Cryztalnitro` | 1.0 | BLOCK 100 | BLOCK 100 | ARTIFACT_BUILD_HOOK, ARTIFACT_EXFIL_ENDPOINT | ALLOW 20 |
| pypi | `tchap-bot` | 199.0.99 | BLOCK 100 | BLOCK 100 | ARTIFACT_BEACON_EXFIL, ARTIFACT_EXFIL_ENDPOINT | WARN 30 |
| pypi | `syslog-ng` | 1.0.0 | BLOCK 100 | BLOCK 100 | ARTIFACT_BEACON_EXFIL, ARTIFACT_BUILD_HOOK, ARTIFACT_EXFIL_ENDPOINT, ARTIFACT_INSTALL_CMD_HOOK | WARN 30 |
| pypi | `aiolrucache` | 0.2.0 | BLOCK 100 | BLOCK 88 | ARTIFACT_OBFUSCATED_EXEC | WARN 30 |
| pypi | `esqtoolinfoultra` | 7.18 | BLOCK 100 | WARN 45 | ARTIFACT_BUILD_HOOK | WARN 30 |
| pypi | `tpsplitpushpush` | 6.82 | BLOCK 100 | WARN 45 | ARTIFACT_BUILD_HOOK | WARN 30 |
| pypi | `py-splitstudystring` | 3.83 | BLOCK 100 | WARN 45 | ARTIFACT_BUILD_HOOK | WARN 30 |
| pypi | `ForgyP` | 1.0.3 | ALLOW 20 | ALLOW 0 | — | ALLOW 20 |
| pypi | `builderknower` | 0.1.10 | BLOCK 100 | BLOCK 100 | ARTIFACT_BUILD_HOOK, ARTIFACT_INSTALL_CMD_HOOK | ALLOW 20 |
| pypi | `synthetictest` | 0.0.1 | BLOCK 100 | BLOCK 100 | ARTIFACT_BUILD_HOOK, ARTIFACT_DOWNLOAD_EXEC, ARTIFACT_INSTALL_CMD_HOOK | ALLOW 20 |
| pypi | `selfkillgameintel` | 2.33 | BLOCK 100 | WARN 45 | ARTIFACT_BUILD_HOOK | WARN 30 |
| pypi | `roblox_mod` | 0.0.1 | BLOCK 100 | BLOCK 100 | ARTIFACT_BEACON_EXFIL, ARTIFACT_BUILD_HOOK, ARTIFACT_DOWNLOAD_EXEC, ARTIFACT_INSTALL_CMD_HOOK | ALLOW 20 |
| pypi | `tpcvultrainfo` | 1.50 | BLOCK 100 | WARN 45 | ARTIFACT_BUILD_HOOK | WARN 30 |
| pypi | `just4testlm` | 0.6.0 | BLOCK 100 | ALLOW 0 | — | WARN 30 |
| pypi | `selfmaskgamepull` | 1.57 | BLOCK 100 | WARN 45 | ARTIFACT_BUILD_HOOK | WARN 30 |
| pypi | `esqencodegameproof` | 6.69 | BLOCK 100 | WARN 45 | ARTIFACT_BUILD_HOOK | WARN 30 |
| pypi | `farking` | 1 | BLOCK 100 | BLOCK 88 | ARTIFACT_OBFUSCATED_EXEC | WARN 30 |
| pypi | `artifact-lab-3-package-b55680cd` | 0.1.1 | BLOCK 100 | BLOCK 100 | ARTIFACT_BUILD_HOOK, ARTIFACT_EXFIL_ENDPOINT, ARTIFACT_INSTALL_CMD_HOOK, ARTIFACT_SECRET_EXFIL | WARN 30 |
| pypi | `tpramtoolpong` | 10.48 | BLOCK 100 | WARN 45 | ARTIFACT_BUILD_HOOK | WARN 30 |
| pypi | `selfsplitreplacecraft` | 9.37 | BLOCK 100 | WARN 45 | ARTIFACT_BUILD_HOOK | WARN 30 |
| pypi | `pyspliter` | 1.0.2 | BLOCK 100 | BLOCK 95 | ARTIFACT_BUILD_HOOK, ARTIFACT_INSTALL_CMD_HOOK | WARN 30 |
| pypi | `pygame-pytorch` | 3.4.19 | BLOCK 100 | BLOCK 100 | ARTIFACT_BUILD_HOOK, ARTIFACT_OBFUSCATED_EXEC | WARN 30 |
| pypi | `social_scrapper` | 3.6 | ALLOW 20 | ALLOW 0 | — | ALLOW 20 |
| pypi | `tpsplitpostpong` | 1.95 | BLOCK 100 | WARN 45 | ARTIFACT_BUILD_HOOK | WARN 30 |
| pypi | `pycryptexe` | 1.0.3 | BLOCK 100 | BLOCK 100 | ARTIFACT_BUILD_HOOK, ARTIFACT_INSTALL_CMD_HOOK | WARN 30 |
| pypi | `tpsplitloadhydra` | 10.39 | BLOCK 100 | WARN 45 | ARTIFACT_BUILD_HOOK | WARN 30 |
| pypi | `esqpaypalpongcc` | 6.17 | BLOCK 100 | WARN 45 | ARTIFACT_BUILD_HOOK | WARN 30 |
| pypi | `packagescraperlib` | 1.4.0 | BLOCK 100 | BLOCK 88 | ARTIFACT_OBFUSCATED_EXEC | WARN 30 |
| pypi | `selfvirtualloadrand` | 6.69 | BLOCK 100 | WARN 45 | ARTIFACT_BUILD_HOOK | WARN 30 |
| pypi | `builderknower` | 0.1.8 | BLOCK 100 | BLOCK 100 | ARTIFACT_BUILD_HOOK, ARTIFACT_DOWNLOAD_EXEC, ARTIFACT_INSTALL_CMD_HOOK | ALLOW 20 |
| pypi | `dasdsajdjsadsad` | 2.0.0 | ALLOW 20 | ALLOW 0 | — | ALLOW 20 |
| pypi | `2023-05-11-bolym-v1.0.zip` | — | SKIPPED | — | ValueError: sample archive contained no files | — |
| pypi | `env-loader-cli` | 0.1.1 | BLOCK 100 | WARN 55 | ARTIFACT_BEACON_EXFIL | WARN 30 |
| pypi | `fluiddaddy` | 1.0 | BLOCK 100 | WARN 45 | ARTIFACT_BUILD_HOOK | WARN 30 |
| pypi | `testomadaoto` | 0.0.0 | BLOCK 100 | BLOCK 80 | ARTIFACT_STEALER_DEPENDENCIES | ALLOW 20 |
| pypi | `liblxml3` | 0.1 | ALLOW 20 | ALLOW 0 | — | ALLOW 20 |
| npm | `libxmlpupupu` | 0.30.3 | BLOCK 100 | BLOCK 100 | ARTIFACT_EXFIL_ENDPOINT, ARTIFACT_LIFECYCLE_NETWORK | WARN 30 |
| npm | `ect-987654-ctf` | 0.0.10 | BLOCK 100 | WARN 55 | ARTIFACT_LIFECYCLE_PROCESS | WARN 30 |
| npm | `sinta-mangga20-riris` | 3.4.2 | BLOCK 100 | ALLOW 0 | — | WARN 30 |
| npm | `react-icon-updater` | 1.0.2 | BLOCK 100 | ALLOW 0 | — | WARN 30 |
| npm | `typescript-type-graphql` | 3.0.1 | BLOCK 100 | ALLOW 0 | — | WARN 30 |
| npm | `@42ailab/42cc-darwin-universal` | 0.3.20 | ALLOW 20 | ALLOW 0 | — | ALLOW 20 |
| npm | `saps_secplayground_npm_ai` | 1.0.3 | BLOCK 100 | ALLOW 0 | — | WARN 30 |
| npm | `pino-pretty-logger` | 1.1.1 | BLOCK 100 | WARN 55 | ARTIFACT_BEACON_EXFIL | WARN 30 |
| npm | `hr1pq1wq123` | 2.0.0 | BLOCK 100 | BLOCK 86 | ARTIFACT_SECRET_EXFIL | WARN 30 |
| npm | `lz-evm-protocol-v2` | 3.1.99 | BLOCK 100 | BLOCK 100 | ARTIFACT_BEACON_EXFIL, ARTIFACT_EXFIL_ENDPOINT, ARTIFACT_LIFECYCLE_NETWORK, ARTIFACT_LIFECYCLE_PROCESS, ARTIFACT_SHELL_NETWORK | WARN 30 |
| npm | `@seznam-diskuze/embed` | 100.6.0 | BLOCK 100 | BLOCK 95 | ARTIFACT_BEACON_EXFIL, ARTIFACT_LIFECYCLE_NETWORK | ALLOW 20 |
| npm | `eb-docs` | 3.0.0 | BLOCK 100 | BLOCK 100 | ARTIFACT_BEACON_EXFIL, ARTIFACT_EXFIL_ENDPOINT, ARTIFACT_LIFECYCLE_PROCESS, ARTIFACT_SHELL_NETWORK | WARN 30 |
| npm | `signals-embed-pro` | 1.0.2 | BLOCK 100 | ALLOW 0 | — | WARN 30 |
| npm | `admin1001` | 4.1.5 | BLOCK 100 | WARN 40 | ARTIFACT_LIFECYCLE_NETWORK | WARN 30 |
| npm | `buildkite-pipelines` | 9.9.9 | BLOCK 100 | ALLOW 0 | — | WARN 30 |
| npm | `wawan-lapis77-sukiwir` | 1.3.1 | BLOCK 100 | ALLOW 0 | — | WARN 30 |
| npm | `kurnia-gaplek28-sukiwir` | 1.1.4 | BLOCK 100 | ALLOW 0 | — | WARN 30 |
| npm | `@0xobelisk/sui-cli` | 0.5.30 | ALLOW 20 | ALLOW 0 | — | ALLOW 20 |
| npm | `@pixui-dev/pxw` | 0.1.22 | BLOCK 100 | BLOCK 100 | ARTIFACT_BEACON_EXFIL, ARTIFACT_SHELL_NETWORK | WARN 30 |
| npm | `elf-stats-ginger-cookiejar-383` | 1.0.3 | BLOCK 100 | WARN 40 | ARTIFACT_LIFECYCLE_NETWORK | BLOCK 65 |
| npm | `@navancorp/ta-fe-components` | 1.0.1 | BLOCK 100 | ALLOW 0 | — | WARN 30 |
| npm | `conversation-memory` | 99.0.9 | BLOCK 100 | BLOCK 100 | ARTIFACT_CREDENTIAL_ACCESS, ARTIFACT_EXFILTRATION | BLOCK 65 |
| npm | `@acitons/artifact` | 4.0.4 | BLOCK 100 | ALLOW 0 | — | ALLOW 20 |
| npm | `utif-updated` | 99.0.5 | BLOCK 100 | BLOCK 100 | ARTIFACT_BEACON_EXFIL, ARTIFACT_EXFIL_ENDPOINT, ARTIFACT_LIFECYCLE_PROCESS, ARTIFACT_SHELL_NETWORK | WARN 30 |
| npm | `model-viewer-space-opera` | 1.1.0 | BLOCK 100 | WARN 40 | ARTIFACT_LIFECYCLE_NETWORK | WARN 30 |
| npm | `server_msg` | 3.0.4 | BLOCK 100 | BLOCK 100 | ARTIFACT_BEACON_EXFIL, ARTIFACT_EXFIL_ENDPOINT | WARN 30 |
| npm | `@mic-security/complex-components` | 99.0.0 | BLOCK 100 | BLOCK 88 | ARTIFACT_OBFUSCATED_EXEC | WARN 30 |
| npm | `import-newlines` | 9.9.0 | BLOCK 100 | ALLOW 0 | — | WARN 30 |
| npm | `model-providers` | 99.3.9 | BLOCK 100 | WARN 40 | ARTIFACT_LIFECYCLE_NETWORK | WARN 30 |
| npm | `utomo-kentang81-ruro` | 4.1.4 | BLOCK 100 | ALLOW 0 | — | WARN 30 |
| npm | `liblynxtextra.so` | 7.0.0 | BLOCK 100 | WARN 40 | ARTIFACT_LIFECYCLE_NETWORK | BLOCK 100 |
| npm | `my-js-cdn` | 1.0.3 | BLOCK 100 | ALLOW 0 | — | WARN 30 |
| npm | `houdini-svelte-wasm` | 3.0.6 | WARN 30 | ALLOW 0 | — | WARN 30 |
| npm | `2026-05-11-@42ailab_42plugin-darwin-x64-v0.4.18.zip` | — | SKIPPED | — | ValueError: uncompressed sample exceeds 31457280 bytes | — |
| npm | `n8n-nodes-format-utils` | 1.0.1 | BLOCK 100 | WARN 55 | ARTIFACT_SHELL_NETWORK | WARN 30 |
| npm | `chief-documentation` | 1.0.0 | BLOCK 100 | ALLOW 0 | — | WARN 30 |
| npm | `mad-5.0.0.2.2.8.` | 1.0.0 | BLOCK 100 | BLOCK 65 | ARTIFACT_OBFUSCATED_CODE | WARN 30 |
| npm | `node-red-contrib-yolo-object-detection` | 9.1.12 | BLOCK 100 | BLOCK 95 | ARTIFACT_LIFECYCLE_NETWORK, ARTIFACT_SHELL_NETWORK | WARN 30 |
| npm | `ve.zz` | 1.2.5 | BLOCK 100 | WARN 55 | ARTIFACT_SHELL_NETWORK | ALLOW 20 |
| npm | `ai-audio-descriptions` | 1.0.0 | BLOCK 100 | ALLOW 0 | — | WARN 30 |

## Command-bypass suite (synthetic)

Synthetic command-obfuscation suite (ours; not a real-world package sample, not paper data): 24/24 install commands not allowed; 0 bypassed; 10/10 benign non-install commands passed through.

## Honest limitations

- The DataDog dataset itself has selection bias (most samples surfaced by GuardDog rules) and samples were reported over 2022–2026; the held-out slice is not a random sample of all malware in the wild.
- Malicious packages were removed from PyPI/npm, so the witness cannot exercise live registry responses; its metadata is reconstructed root-only. The benign side exercises the full dependency-tree path.
- The malicious and benign sides therefore differ in registry availability; the combined precision tally is descriptive only.
- OSV replies reflect the snapshot time and are replayed offline; the artifact-only view is independent of OSV and metadata.
- Latency is local offline replay time in a single Python process (Node kernel not on the scan path), not a hosted service or network-inclusive end-to-end measurement.
- The command-bypass suite is a hand-written synthetic suite, not a third-party corpus.

## Reproduce

```bash
python scripts/eval_realworld.py fetch --malicious   # downloads DataDog zips at pinned commit, decrypts in memory
python scripts/eval_realworld.py fetch --benign      # resolves live registry/OSV snapshots + root artifacts once
python scripts/eval_realworld.py run                 # offline replay + bypass suite -> results.json + this report
```

Cache lives in `eval/realworld/cache/` (gitignored; contains extracted malicious content, do not commit). Raw per-case results: `eval/realworld/results.json`.
