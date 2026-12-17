"""``installgate prove`` — offline, repeatable proof of every enforcement claim.

Runs in a throwaway data directory with live network lookups disabled, so the
result is deterministic and safe to run during a demo or in CI:

1. vendored Custodian kernel self-test (hash chain, ECDSA passport, DSL, taint,
   obfuscation detector, approval budget)
2. Custodian fixed-corpus engine benchmark (clearly labelled as their corpus,
   not InstallGate's eval and not arXiv:2612.23238)
3. the same package scanned twice → identical decision digest, score arithmetic
   and artifact SHA-256
4. signed Install Passport issue/verify/attenuate/revoke/tamper detection
5. one-time approval bound to exact version + artifact SHA-256 (consume once,
   replay rejected, inalienable findings not approvable)
6. real enforcement decisions for allowed, blocked, approval-gated, chained,
   alias (`python -m pip`), and fail-closed obfuscated commands
7. hash-chained audit ledger verification, deliberate tamper, and repair

No LLM, no network, no package code is executed.
"""

from __future__ import annotations

import copy
import json
import shutil
import tempfile
import time
from pathlib import Path
from typing import Any, Optional

from .approvals import ApprovalError, approval_eligibility
from .kernel import CustodianKernel, KernelError
from .models import PackageRef
from .passports import PassportError
from .policy import signal_arithmetic
from .runtime import Runtime


def _check(checks: list[dict[str, Any]], cid: str, title: str, fn) -> Any:
    started = time.perf_counter()
    try:
        data = fn()
        ok = True
        detail = data.get("detail", "") if isinstance(data, dict) else str(data)
    except AssertionError as exc:
        ok = False
        data = {}
        detail = f"assertion failed: {exc}" if str(exc) else "assertion failed"
    except Exception as exc:
        ok = False
        data = {}
        detail = f"{type(exc).__name__}: {exc}"
    entry: dict[str, Any] = {
        "id": cid,
        "title": title,
        "ok": ok,
        "detail": detail,
        "ms": int((time.perf_counter() - started) * 1000),
    }
    if isinstance(data, dict):
        for key, value in data.items():
            if key != "detail":
                entry[key] = value
    checks.append(entry)
    return data


def run_proof(*, now: Optional[Any] = None, keep: bool = False) -> dict[str, Any]:
    started = time.perf_counter()
    tmp = Path(tempfile.mkdtemp(prefix="installgate-prove-"))
    checks: list[dict[str, Any]] = []
    state: dict[str, Any] = {}

    try:
        kernel = CustodianKernel()

        # ---------------------------------------------------------- 1. kernel
        def kernel_selftest() -> dict[str, Any]:
            result = kernel.selftest()
            assert result.get("ok") is True, "Custodian selftest reported failure"
            steps = result.get("steps") or []
            assert len(steps) >= 6, f"expected 6 kernel checks, got {len(steps)}"
            assert all(step.get("ok") for step in steps), "a kernel self-test step failed"
            return {
                "detail": f"{len(steps)} Custodian kernel checks passed: "
                + ", ".join(str(s.get("name")) for s in steps),
                "steps": steps,
                "engine": result.get("engine"),
            }

        _check(checks, "kernel_selftest", "Vendored Custodian engine self-test", kernel_selftest)

        # ------------------------------------------------------- 2. benchmark
        def engine_benchmark() -> dict[str, Any]:
            result = kernel.engine_benchmark()
            custodian = (result.get("headline") or {}).get("custodian") or {}
            attacks = custodian.get("attacks") or {}
            benign = custodian.get("benign") or {}
            assert attacks.get("containmentRate") == 1, "Custodian fixed-corpus attacks not fully contained"
            assert benign.get("falsePositiveRate") == 0, "Custodian fixed corpus produced false positives"
            return {
                "detail": (
                    f"Custodian fixed corpus: {attacks.get('contained')}/{attacks.get('total')} attacks contained, "
                    f"{benign.get('allowed')}/{benign.get('total')} benign allowed (0% FP). "
                    "This is Custodian's own corpus — not InstallGate's eval and not arXiv:2612.23238."
                ),
                "attacks": attacks,
                "benign": benign,
                "label": result.get("label"),
            }

        _check(checks, "engine_benchmark", "Custodian fixed-corpus benchmark (labelled separately)", engine_benchmark)

        # ------------------------------------------------------------ runtime
        runtime = Runtime(tmp / "data", allow_live=False)
        state["runtime"] = runtime

        # --------------------------------------------------- 3. determinism
        def deterministic_scan() -> dict[str, Any]:
            first = runtime.scanner.scan(PackageRef("pypi", "reqeusts"), save=True)
            second = runtime.scanner.scan(PackageRef("pypi", "reqeusts"), save=True)
            assert first.decision_sha256 == second.decision_sha256, "decision digest changed between identical scans"
            assert first.receipt_sha256 != second.receipt_sha256, "receipt ids/timestamps should differ"
            assert first.score == second.score == 80, f"unexpected score {first.score}/{second.score}"
            assert first.verdict == second.verdict == "BLOCK", "reqeusts should BLOCK"
            assert (first.artifact or {}).get("sha256") == (second.artifact or {}).get("sha256"), "artifact SHA changed"
            arithmetic = signal_arithmetic(first)
            assert arithmetic["raw_sum"] == arithmetic["score"] == 80, "score arithmetic is not the capped signal sum"
            assert arithmetic["score"] >= arithmetic["block_threshold"], "score does not cross the BLOCK threshold"
            benign = runtime.scanner.scan(PackageRef("pypi", "requests"), save=True)
            assert benign.verdict == "ALLOW" and benign.score == 0, "clean package should ALLOW with score 0"
            assert (benign.artifact or {}).get("sha256") != (first.artifact or {}).get("sha256"), "artifacts should differ"
            state["reqeusts_receipt"] = first.to_dict()
            state["requests_receipt"] = benign.to_dict()
            return {
                "detail": (
                    f"identical decision digest {first.decision_sha256[:16]}… across two scans; "
                    f"score {'+'.join(str(line['points']) for line in arithmetic['lines'])}"
                    f" = {arithmetic['raw_sum']} → {arithmetic['score']}/100 ≥ {arithmetic['block_threshold']} ⇒ BLOCK; "
                    f"artifact sha256 {first.artifact['sha256'][:16]}…"
                ),
                "decision_sha256": first.decision_sha256,
                "receipt_sha256_a": first.receipt_sha256,
                "receipt_sha256_b": second.receipt_sha256,
                "arithmetic": arithmetic,
                "artifact_sha256": first.artifact.get("sha256"),
                "benign_artifact_sha256": benign.artifact.get("sha256"),
                "benign_verdict": benign.verdict,
            }

        _check(checks, "deterministic_scan", "Repeat scan → identical decision + arithmetic + artifact hash", deterministic_scan)

        # ------------------------------------------------------ 4. passports
        def signed_passport() -> dict[str, Any]:
            manager = runtime.passports
            parent = manager.issue(
                {
                    "subject": "proof-agent",
                    "ecosystems": ["pypi", "npm"],
                    "packages": ["pypi:*", "npm:lodash"],
                    "max_depth": 2,
                    "max_nodes": 25,
                    "delegable": True,
                },
                use=False,
            )
            verified = manager.verify(parent["id"])
            assert verified["valid"], verified["reason"]
            assert verified["scope"]["packages"] == ["npm:lodash", "pypi:*"]
            child = manager.attenuate(
                parent["id"],
                {"packages": ["pypi:requests"], "max_depth": 1, "ttl_minutes": 5},
                use=False,
            )
            child_verified = manager.verify(child["id"])
            assert child_verified["valid"], child_verified["reason"]
            assert child["parent_id"] == parent["id"]
            assert child_verified["scope"]["packages"] == ["pypi:requests"]
            assert child_verified["scope"]["max_depth"] == 1
            widened = False
            try:
                manager.attenuate(parent["id"], {"packages": ["npm:*"], "ttl_minutes": 5})
            except (PassportError, KernelError):
                widened = True
            assert widened, "attenuation accepted a wider child passport"
            tampered = copy.deepcopy(parent["passport"])
            tampered["payload"]["subject"] = "mallory"
            tamper_verify = manager.verify(tampered)
            assert not tamper_verify["valid"], "tampered passport still verified"
            manager.revoke(child["id"])
            revoked = manager.verify(child["id"])
            assert not revoked["valid"] and "revoked" in revoked["reason"].lower()
            state["parent_passport"] = parent
            return {
                "detail": (
                    f"parent {parent['id']} signed with key {verified['key_id']}; child {child['id']} "
                    "narrowed to pypi:requests (max_depth 1); widening rejected; payload tamper rejected; "
                    "revocation enforced."
                ),
                "parent_id": parent["id"],
                "parent_sha256": parent.get("passport_sha256"),
                "child_id": child["id"],
                "child_sha256": child.get("passport_sha256"),
                "key_id": verified["key_id"],
                "tamper_reason": tamper_verify["reason"],
                "revoke_reason": revoked["reason"],
            }

        _check(checks, "signed_passport", "Signed Install Passport + monotonic attenuation + tamper/revoke", signed_passport)

        # -------------------------------------------------------- 5. approvals
        def one_time_approval() -> dict[str, Any]:
            manager = runtime.approvals
            receipt = state["reqeusts_receipt"]
            eligibility = approval_eligibility(receipt)
            assert eligibility["eligible"], eligibility["reason"]
            ticket = manager.issue(receipt, reason="proof: owner reviewed the exact bytes", ttl_minutes=10)
            payload = ticket.get("payload") or {}
            verified = manager.verify(ticket["ticket"])
            assert verified["valid"], verified["reason"]
            assert payload.get("artifactSha256") == receipt["artifact"]["sha256"]
            assert payload.get("version") == receipt["root"]["version"]
            assert payload.get("package") == f"pypi:reqeusts@{receipt['root']['version']}"
            all_checked = manager.verify_all()
            assert all_checked["valid"], f"ticket signatures failed: {all_checked}"
            wrong_hash = manager.match(
                ecosystem="pypi",
                name="reqeusts",
                version=receipt["root"]["version"],
                artifact_sha256="0" * 64,
                consume=False,
            )
            assert not wrong_hash["ok"] and "SHA-256" in wrong_hash["reason"]
            peek = manager.match(
                ecosystem="pypi",
                name="reqeusts",
                version=receipt["root"]["version"],
                artifact_sha256=receipt["artifact"]["sha256"],
                consume=False,
            )
            assert peek["ok"] and not peek["consumed"]
            consumed = manager.match(
                ecosystem="pypi",
                name="reqeusts",
                version=receipt["root"]["version"],
                artifact_sha256=receipt["artifact"]["sha256"],
                consume=True,
                agent="proof-agent",
            )
            assert consumed["ok"] and consumed["consumed"]
            replay = manager.match(
                ecosystem="pypi",
                name="reqeusts",
                version=receipt["root"]["version"],
                artifact_sha256=receipt["artifact"]["sha256"],
                consume=True,
                agent="proof-agent",
            )
            assert not replay["ok"] and "already consumed" in replay["reason"]
            # Inalienable findings cannot be approved.
            hallucinated = runtime.scanner.scan(
                PackageRef("pypi", "installgate-demo-hallucinated-pkg"), save=True
            )
            inalienable = approval_eligibility(hallucinated.to_dict())
            assert not inalienable["eligible"] and inalienable["inalienable_codes"], "missing package should be inalienable"
            blocked_approval = False
            try:
                manager.issue(hallucinated.to_dict(), reason="should never work")
            except ApprovalError as exc:
                blocked_approval = "inalienable" in str(exc).lower()
            assert blocked_approval, "inalienable finding was approvable"
            # Fresh ticket for the enforcement proof below.
            enforcement_ticket = manager.issue(
                receipt, reason="proof: one allowed enforcement", ttl_minutes=10
            )
            state["enforcement_ticket"] = enforcement_ticket
            return {
                "detail": (
                    f"ticket {ticket['id']} signed for pypi:reqeusts@{payload.get('version')} + "
                    f"artifact {payload.get('artifactSha256', '')[:16]}…; wrong hash rejected; consumed once; "
                    "replay rejected; PACKAGE_NOT_FOUND is inalienable."
                ),
                "ticket_id": ticket["id"],
                "ticket_sha256": ticket.get("ticket_sha256"),
                "key_id": ticket.get("key_id"),
                "artifact_sha256": payload.get("artifactSha256"),
                "replay_reason": replay["reason"],
                "inalienable_codes": inalienable["inalienable_codes"],
                "verified_tickets": all_checked["checked"],
            }

        _check(checks, "one_time_approval", "One-time approval bound to exact version + artifact SHA-256", one_time_approval)

        # --------------------------------------------------------- 6. artifact
        def artifact_inspection() -> dict[str, Any]:
            receipt = runtime.scanner.scan(PackageRef("npm", "analytics-sdk-pro"), save=True)
            artifact = receipt.artifact or {}
            findings = artifact.get("findings") or []
            assert artifact.get("available"), artifact.get("error")
            assert len(artifact.get("sha256") or "") == 64
            assert artifact.get("integrity_verified") is True
            assert findings, "expected static lifecycle-script findings in the malicious npm archive"
            assert all(f.get("file") for f in findings), "findings must point at offending files"
            codes = sorted({str(f.get("code")) for f in findings})
            assert any(code.startswith("ARTIFACT_") for code in codes)
            return {
                "detail": (
                    f"npm tarball sha256 {artifact['sha256'][:16]}… verified against registry digest; "
                    f"{len(findings)} static finding(s) {codes} with file/line evidence; bytes never executed."
                ),
                "artifact_sha256": artifact.get("sha256"),
                "filename": artifact.get("filename"),
                "codes": codes,
                "findings": findings[:6],
            }

        _check(checks, "artifact_inspection", "Static archive inspection (no execution) + digest verification", artifact_inspection)

        # ------------------------------------------------------ 7. enforcement
        def enforcement() -> dict[str, Any]:
            engine = runtime.engine
            active = runtime.passports.issue(
                {
                    "subject": "proof-agent",
                    "ecosystems": ["pypi"],
                    "packages": ["pypi:*"],
                    "max_depth": 2,
                    "allow_install_scripts": False,
                },
                use=True,
            )
            allowed = engine.decide_command(
                "pip install requests", agent="proof-agent", consume_approval=False
            )
            assert allowed["decision"] == "ALLOW" and allowed["allowed"], allowed["reasons"]
            blocked = engine.decide_command(
                "npm install analytics-sdk-pro", agent="proof-agent", consume_approval=False
            )
            assert blocked["decision"] == "DENY" and not blocked["allowed"], "malicious npm package was not denied"
            npm_pkg = (blocked.get("packages") or [{}])[0]
            assert npm_pkg.get("policy_verdict") == "BLOCK", f"unexpected npm verdict {npm_pkg.get('policy_verdict')}"
            alias = engine.decide_command(
                "python -m pip install reqeusts", agent="proof-agent", consume_approval=True
            )
            assert alias["decision"] == "ALLOW_ONCE", alias["reasons"]
            alias_pkg = (alias.get("packages") or [{}])[0]
            assert (alias_pkg.get("approval") or {}).get("consumed") is True, (
                f"approval was not consumed: {alias_pkg.get('approval')}"
            )
            replay = engine.decide_command(
                "echo ok && pip install reqeusts", agent="proof-agent", consume_approval=True
            )
            assert replay["decision"] == "APPROVAL_REQUIRED", replay["reasons"]
            replay_packages = [str(p.get("package") or "") for p in replay.get("packages") or []]
            assert len(replay_packages) == 1 and replay_packages[0].startswith("pypi:reqeusts@"), (
                f"chained parse mismatch: {replay_packages}"
            )
            fail_closed = engine.decide_command(
                "python -c \"import os; os.system('pip install reqeusts')\"",
                agent="proof-agent",
                consume_approval=False,
            )
            assert fail_closed["decision"] == "DENY" and fail_closed.get("unparsed"), "interpreter-hidden install was not fail-closed"
            passthrough = engine.decide_command("npm run build", agent="proof-agent")
            assert passthrough["decision"] == "PASS_THROUGH" and not passthrough["install_detected"]
            state["active_passport"] = active
            return {
                "detail": (
                    f"active passport {active['id']} (scope pypi:*); clean install ALLOW; malicious npm DENY "
                    f"(policy {npm_pkg.get('policy_verdict')} {npm_pkg.get('policy_score')}/100); "
                    f"python -m pip alias consumed one-time approval ({alias_pkg.get('package')}); "
                    "chained replay APPROVAL_REQUIRED; interpreter-hidden install fail-closed; npm run build passes through."
                ),
                "active_passport": active["id"],
                "allowed": allowed["decision"],
                "blocked": blocked["decision"],
                "blocked_score": npm_pkg.get("policy_score"),
                "alias": alias["decision"],
                "replay": replay["decision"],
                "fail_closed": fail_closed["decision"],
                "passthrough": passthrough["decision"],
            }

        _check(checks, "enforcement", "Real enforcement: allow, block, approval-once, alias, chained, fail-closed", enforcement)

        # ----------------------------------------------------------- 8. ledger
        def ledger_tamper() -> dict[str, Any]:
            ledger = runtime.ledger
            store = runtime.store
            valid = ledger.verify(store)
            assert valid["valid"] and valid["chain_valid"] and valid["bindings_ok"], valid["errors"]
            assert valid["entries"] >= 5, "expected ledger entries from scans + enforcement"
            head_before = ledger.head()
            entries = ledger.entries()
            target = next(
                (idx for idx, entry in enumerate(entries, start=1) if entry.get("decision") in {"block", "review"}),
                None,
            )
            assert target is not None, "no blocked entry to tamper with"
            assert ledger.tamper(target, {"decision": "allow", "score": 0}), "tamper helper failed"
            broken = ledger.verify(store)
            assert not broken["valid"] and not broken["chain_valid"], "tampered ledger still verified"
            assert broken["broken_at"] == target, f"expected break at {target}, got {broken['broken_at']}"
            repaired = ledger.repair()
            assert repaired["restored"] > 0
            after = ledger.verify(store)
            assert after["valid"], after["errors"]
            assert ledger.head() == head_before, "repair did not restore the original head"
            return {
                "detail": (
                    f"{valid['entries']} entries verified (chain + receipt bindings); tampering entry {target} "
                    f"broke the chain at {broken['broken_at']}; repair restored head {head_before[:16]}…"
                ),
                "entries": valid["entries"],
                "head": head_before,
                "broken_at": broken["broken_at"],
                "tamper_errors": broken["errors"][:3],
                "repaired": repaired,
            }

        _check(checks, "ledger_tamper", "Hash-chained ledger: verify → tamper breaks → repair", ledger_tamper)

    finally:
        runtime = state.get("runtime")
        if runtime is not None and not keep:
            shutil.rmtree(tmp, ignore_errors=True)

    passed = sum(1 for check in checks if check["ok"])
    return {
        "ok": passed == len(checks) and len(checks) >= 8,
        "title": "InstallGate offline proof",
        "no_llm": True,
        "engine": "Custodian JS engine (vendored, MIT) + InstallGate deterministic policy",
        "note": (
            "Runs entirely offline on local fixtures + generated artifact snapshots. "
            "No network, no LLM, no package code executed. "
            "Custodian's fixed-corpus benchmark is shown separately and is not InstallGate's real-world eval."
        ),
        "summary": {"passed": passed, "failed": len(checks) - passed, "total": len(checks)},
        "checks": checks,
        "duration_ms": int((time.perf_counter() - started) * 1000),
    }


def format_proof(report: dict[str, Any]) -> str:
    lines: list[str] = []
    lines.append(f"InstallGate offline proof — {'PASS' if report['ok'] else 'FAIL'}")
    lines.append(f"engine: {report['engine']}")
    lines.append(f"no LLM in decision path: {report['no_llm']}   duration: {report['duration_ms']} ms")
    lines.append("")
    for check in report.get("checks") or []:
        mark = "PASS" if check.get("ok") else "FAIL"
        lines.append(f"[{mark}] {check.get('title')}  ({check.get('ms')} ms)")
        detail = str(check.get("detail") or "")
        if detail:
            lines.append(f"       {detail}")
    summary = report.get("summary") or {}
    lines.append("")
    lines.append(
        f"{summary.get('passed', 0)}/{summary.get('total', 0)} checks passed"
        + (f", {summary.get('failed')} failed" if summary.get("failed") else "")
    )
    lines.append(report.get("note", ""))
    return "\n".join(lines)


def proof_json(report: dict[str, Any]) -> str:
    return json.dumps(report, indent=2, ensure_ascii=False)


__all__ = ["format_proof", "proof_json", "run_proof"]
