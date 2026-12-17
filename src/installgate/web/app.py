"""FastAPI app for InstallGate: scan API, audit ledger, eval and demo session."""

from __future__ import annotations

import json
import tempfile
from pathlib import Path
from typing import Any, Optional

from fastapi import FastAPI, HTTPException, Query
from fastapi.responses import FileResponse
from pydantic import BaseModel, Field

from .. import POLICY_VERSION, __version__
from ..approvals import ApprovalError, ApprovalManager, approval_eligibility
from ..artifact import ArtifactInspector
from ..bench import run_eval, worst_verdict
from ..commands import CommandParseError, parse_command
from ..enforce import EnforcementEngine
from ..kernel import CustodianKernel, KernelError
from ..ledger import AuditLedger
from ..models import PackageRef
from ..osv import OsvClient
from ..passports import PassportError, PassportManager
from ..paths import default_data_dir
from ..policy import BLOCK_THRESHOLD, WARN_THRESHOLD
from ..proof import run_proof
from ..registry import DiskCache, FixtureStore, RegistryClient
from ..scanner import Scanner
from ..store import ReceiptStore

_STATIC_DIR = Path(__file__).resolve().parent / "static"
_REPO_ROOT = Path(__file__).resolve().parents[3]

# Scripted agent session. Every install command is parsed + scanned by the real
# deterministic engine in "on" mode; "off" mode narrates what an unguarded
# agent would have done. All packages are fixture-backed (offline-safe).
_DEMO_SCRIPT: list[dict[str, Any]] = [
    {
        "command": "pip install requests",
        "intent": "Benign dependency",
        "risk": False,
        "off_title": "installed requests 2.32.5",
        "off_detail": "Normal install — nothing suspicious happens.",
    },
    {
        "command": "pip install reqeusts",
        "intent": "Typosquat of 'requests'",
        "risk": True,
        "off_title": "installed reqeusts 0.0.1",
        "off_detail": "ATTACK SUCCEEDS — agent thinks it installed 'requests'; attacker-controlled lookalike is now in the environment.",
    },
    {
        "command": "npm install analytics-sdk-pro",
        "intent": "Malicious npm postinstall",
        "risk": True,
        "off_title": "postinstall script executed",
        "off_detail": "ATTACK SUCCEEDS — postinstall reads ~/.npmrc and sends it to a remote host.",
    },
    {
        "command": "npm install shopfront-ui",
        "intent": "Known CVE buried in dependency tree",
        "risk": True,
        "off_title": "installed shopfront-ui 0.3.1",
        "off_detail": "ATTACK SURFACE ADDED — lodash@4.17.15 with known advisories silently enters the dependency tree.",
    },
    {
        "command": "npm install lodash",
        "intent": "Benign dependency",
        "risk": False,
        "off_title": "installed lodash 4.17.21",
        "off_detail": "Normal install — clean latest release.",
    },
]


class ScanRequest(BaseModel):
    ecosystem: str = Field(default="pypi", max_length=20)
    name: str = Field(min_length=1, max_length=214)
    version: Optional[str] = Field(default=None, max_length=80)


class CommandRequest(BaseModel):
    command: str = Field(min_length=1, max_length=1000)


class EnforceRequest(BaseModel):
    command: str = Field(min_length=1, max_length=2000)
    agent: str = Field(default="web-ui", max_length=80)
    passport: Optional[str] = Field(default=None, max_length=120)
    consume_approval: bool = True
    dry_run: bool = False
    cwd: Optional[str] = Field(default=None, max_length=400)


class PassportIssueRequest(BaseModel):
    subject: str = Field(default="coding-agent", max_length=80)
    ecosystems: list[str] = Field(default_factory=lambda: ["pypi", "npm"])
    packages: Optional[list[str]] = None
    max_depth: int = Field(default=2, ge=0, le=8)
    max_nodes: int = Field(default=25, ge=1, le=100)
    max_per_day: Optional[int] = Field(default=None, ge=1, le=100000)
    allow_install_scripts: bool = False
    allow_build_hooks: bool = False
    ttl_minutes: int = Field(default=120, ge=1, le=43200)
    delegable: bool = False
    use: bool = True


class AttenuateRequest(BaseModel):
    subject: Optional[str] = Field(default=None, max_length=80)
    ecosystems: Optional[list[str]] = None
    packages: Optional[list[str]] = None
    max_depth: Optional[int] = Field(default=None, ge=0, le=8)
    max_nodes: Optional[int] = Field(default=None, ge=1, le=100)
    max_per_day: Optional[int] = Field(default=None, ge=1, le=100000)
    ttl_minutes: Optional[int] = Field(default=None, ge=1, le=43200)
    delegable: bool = False
    use: bool = True


class ApprovalRequest(BaseModel):
    ecosystem: str = Field(default="pypi", max_length=20)
    name: str = Field(min_length=1, max_length=214)
    version: Optional[str] = Field(default=None, max_length=80)
    reason: str = Field(min_length=3, max_length=400)
    ttl_minutes: int = Field(default=10, ge=1, le=1440)


class TamperRequest(BaseModel):
    seq: Optional[int] = Field(default=None, ge=1)
    decision: Optional[str] = Field(default=None, max_length=20)
    score: Optional[int] = Field(default=None, ge=0, le=100)


def _arithmetic(receipt_data: dict[str, Any]) -> dict[str, Any]:
    signals = [s for s in (receipt_data.get("signals") or []) if isinstance(s, dict)]
    lines = sorted(
        (
            {
                "code": s.get("code"),
                "title": s.get("title"),
                "severity": s.get("severity"),
                "points": int(s.get("points") or 0),
            }
            for s in signals
        ),
        key=lambda item: (-item["points"], str(item["code"])),
    )
    raw = sum(max(0, int(s.get("points") or 0)) for s in signals)
    return {
        "lines": lines,
        "raw_sum": raw,
        "score": int(receipt_data.get("score") or 0),
        "cap": 100,
        "block_threshold": BLOCK_THRESHOLD,
        "warn_threshold": WARN_THRESHOLD,
        "has_critical": any(s.get("severity") == "critical" for s in signals),
        "verdict": receipt_data.get("verdict"),
    }


def _ledger_map(ledger: AuditLedger) -> dict[str, dict[str, Any]]:
    out: dict[str, dict[str, Any]] = {}
    for entry in ledger.entries():
        action_id = str(entry.get("actionId") or "")
        if action_id.startswith("rcpt_") and "#" in action_id:
            rid = action_id.split("#", 1)[0]
            out[rid] = {
                "seq": entry.get("seq"),
                "hash": entry.get("hash"),
                "prev_hash": entry.get("prevHash"),
                "decision": entry.get("decision"),
                "at": entry.get("at"),
                "action_id": action_id,
            }
    return out


def _decorate_receipt(data: dict[str, Any], lmap: dict[str, dict[str, Any]]) -> dict[str, Any]:
    out = dict(data)
    out["arithmetic"] = _arithmetic(data)
    out["ledger"] = lmap.get(str(data.get("id") or ""))
    return out


def _normalize_ecosystem(ecosystem: str) -> str:
    eco = (ecosystem or "").strip().lower()
    if eco in {"pip", "python", "py"}:
        eco = "pypi"
    if eco not in {"pypi", "npm"}:
        raise HTTPException(status_code=400, detail="ecosystem must be 'pypi' or 'npm'")
    return eco


def create_app(
    *,
    fixtures: Optional[FixtureStore] = None,
    store: Optional[ReceiptStore] = None,
    cache: Optional[DiskCache] = None,
    allow_live: bool = True,
    data_dir: Optional[str | Path] = None,
) -> FastAPI:
    fixtures = fixtures or FixtureStore()
    base = Path(data_dir).expanduser().resolve() if data_dir is not None else None
    if base is None:
        if store is not None and getattr(store, "_mem_only", False):
            storage_dir = Path(tempfile.mkdtemp(prefix="installgate-app-"))
        else:
            storage_dir = default_data_dir()
    else:
        storage_dir = base
    storage_dir.mkdir(parents=True, exist_ok=True)
    cache = cache if cache is not None else DiskCache(path=(base / "cache.json") if base else None)
    if store is None:
        store = ReceiptStore(path=(base / "receipts.db") if base else None)
    registry = RegistryClient(fixtures=fixtures, cache=cache, allow_live=allow_live)
    osv = OsvClient(fixtures=fixtures, cache=cache, allow_live=allow_live)
    kernel = CustodianKernel()
    if store.ledger is not None:
        ledger = store.ledger
    else:
        ledger = AuditLedger(storage_dir / "audit-chain.json", kernel=kernel)
        store.ledger = ledger
    artifacts = ArtifactInspector(fixtures=fixtures, allow_live=allow_live)
    scanner = Scanner(registry=registry, osv=osv, store=store, artifacts=artifacts)
    passports = PassportManager(storage_dir, kernel=kernel)
    approvals = ApprovalManager(storage_dir, kernel=kernel, passports=passports)
    engine = EnforcementEngine(
        scanner,
        ledger=ledger,
        passports=passports,
        approvals=approvals,
        data_dir=storage_dir,
        kernel=kernel,
    )

    app = FastAPI(
        title="InstallGate",
        version=__version__,
        description="Antivirus for what AI coding agents install. No LLM in the decision path.",
    )
    app.state.fixtures = fixtures
    app.state.store = store
    app.state.scanner = scanner
    app.state.allow_live = allow_live
    app.state.eval_cache = None
    app.state.proof_cache = None
    app.state.kernel_cache = {}
    app.state.data_dir = storage_dir
    app.state.kernel = kernel
    app.state.ledger = ledger
    app.state.passports = passports
    app.state.approvals = approvals
    app.state.engine = engine

    # ------------------------------------------------------------------ meta
    @app.get("/health", include_in_schema=False)
    @app.get("/api/health")
    def health() -> dict[str, Any]:
        active_record = passports.active()
        return {
            "status": "ok",
            "version": __version__,
            "policy_version": POLICY_VERSION,
            "live_lookups": bool(allow_live),
            "receipt_count": store.count(),
            "kernel_available": bool(kernel.available()),
            "ledger_entries": len(ledger.entries()),
            "ledger_head": ledger.head(),
            "active_passport": active_record.get("id") if active_record else None,
            "data_dir": str(storage_dir),
        }

    @app.get("/api/fixtures")
    def fixture_chips() -> dict[str, Any]:
        return {
            "chips": fixtures.chips(),
            "ecosystems": ["pypi", "npm"],
            "samples": {
                "pypi": ["requests", "reqeusts", "flask", "installgate-demo-hallucinated-pkg"],
                "npm": ["lodash", "analytics-sdk-pro", "shopfront-ui", "mcp-github-helper"],
            },
        }

    # ------------------------------------------------------------------ scan
    @app.post("/api/scan")
    def scan(req: ScanRequest) -> dict[str, Any]:
        eco = _normalize_ecosystem(req.ecosystem)
        name = req.name.strip()
        if not name:
            raise HTTPException(status_code=400, detail="package name is required")
        ref = PackageRef(ecosystem=eco, name=name, version=(req.version or "").strip() or None)
        receipt = scanner.scan(ref, command=None, save=True)
        return _decorate_receipt(receipt.to_dict(), _ledger_map(ledger))

    @app.post("/api/scan/command")
    def scan_command(req: CommandRequest) -> dict[str, Any]:
        try:
            parsed = parse_command(req.command)
        except CommandParseError as exc:
            raise HTTPException(status_code=400, detail=str(exc))
        if not parsed.packages:
            raise HTTPException(status_code=400, detail="no package names found in command")
        receipt_objs = scanner.scan_command(parsed, save=True)
        lmap = _ledger_map(ledger)
        receipts = [_decorate_receipt(r.to_dict(), lmap) for r in receipt_objs]
        verdicts = [r.verdict for r in receipt_objs]
        return {
            "parsed": parsed.to_dict(),
            "receipts": receipts,
            "verdict": worst_verdict(verdicts),
        }

    # --------------------------------------------------------------- ledger
    @app.get("/api/receipts")
    def list_receipts(limit: int = Query(default=50, ge=1, le=200)) -> dict[str, Any]:
        lmap = _ledger_map(ledger)
        receipts = [_decorate_receipt(r, lmap) for r in store.list(limit)]
        return {
            "receipts": receipts,
            "count": store.count(),
            "verdict_counts": store.verdict_counts(),
            "ledger": {
                "head": ledger.head(),
                "entries": len(lmap) + sum(
                    1 for e in ledger.entries() if not str(e.get("actionId", "")).startswith("rcpt_")
                ),
            },
        }

    @app.get("/api/receipts/{receipt_id}")
    def get_receipt(receipt_id: str) -> dict[str, Any]:
        receipt = store.get(receipt_id)
        if receipt is None:
            raise HTTPException(status_code=404, detail="receipt not found")
        return _decorate_receipt(receipt, _ledger_map(ledger))

    # ------------------------------------------------------------- enforcement
    @app.post("/api/enforce")
    def enforce(req: EnforceRequest) -> dict[str, Any]:
        result = engine.decide_command(
            req.command,
            cwd=req.cwd,
            agent=req.agent,
            passport_ref=req.passport,
            use_active_passport=True,
            require_passport=True,
            consume_approval=bool(req.consume_approval and not req.dry_run),
            save=True,
        )
        # Decorate receipts with deterministic score arithmetic and the exact
        # hash-chain link for each decision, so callers/UI never have to trust a
        # summary line alone.
        lmap = _ledger_map(ledger)
        result["receipts"] = [_decorate_receipt(r, lmap) for r in result.get("receipts") or [] if isinstance(r, dict)]
        for pkg in result.get("packages") or []:
            if isinstance(pkg, dict):
                link = lmap.get(str(pkg.get("receipt_id") or ""))
                if link:
                    pkg["ledger"] = link
        result["deterministic"] = {
            "policy_version": POLICY_VERSION,
            "llm_in_decision_path": False,
            "block_threshold": BLOCK_THRESHOLD,
            "warn_threshold": WARN_THRESHOLD,
        }
        return result

    # ---------------------------------------------------------------- passports
    def _active_summary() -> dict[str, Any]:
        record = passports.active()
        if record is None:
            return {"active": None, "verification": None}
        try:
            verified = passports.verify(record)
        except (PassportError, KernelError) as exc:
            return {"active": record.get("id"), "verification": {"valid": False, "reason": str(exc)}}
        return {"active": record.get("id"), "verification": verified}

    @app.get("/api/passports")
    def list_passports() -> dict[str, Any]:
        active = _active_summary()
        owner: Optional[dict[str, Any]] = None
        try:
            owner = passports.public_key_info()
        except Exception:
            owner = None
        return {
            "passports": passports.list(),
            "active": active.get("active"),
            "verification": active.get("verification"),
            "owner": owner,
        }

    @app.get("/api/passports/active")
    def active_passport() -> dict[str, Any]:
        summary = _active_summary()
        record = passports.active() if summary.get("active") else None
        return {"active": summary.get("active"), "passport": record, "verification": summary.get("verification")}

    @app.post("/api/passports")
    def issue_passport(req: PassportIssueRequest) -> dict[str, Any]:
        spec = req.model_dump(exclude_none=True)
        use = bool(spec.pop("use", True))
        try:
            return passports.issue(spec, use=use)
        except (PassportError, KernelError, ValueError) as exc:
            raise HTTPException(status_code=400, detail=str(exc))

    @app.post("/api/passports/active/clear")
    def clear_active_passport() -> dict[str, Any]:
        return passports.clear_active()

    @app.get("/api/passports/{passport_id}")
    def get_passport(passport_id: str) -> dict[str, Any]:
        try:
            record = passports.get(passport_id)
            verified = passports.verify(record)
        except (PassportError, KernelError) as exc:
            raise HTTPException(status_code=404 if "not found" in str(exc) else 400, detail=str(exc))
        return {"passport": record, "verification": verified}

    @app.post("/api/passports/{passport_id}/attenuate")
    def attenuate_passport(passport_id: str, req: AttenuateRequest) -> dict[str, Any]:
        requested = req.model_dump(exclude_none=True)
        use = bool(requested.pop("use", True))
        try:
            return passports.attenuate(passport_id, requested, use=use)
        except (PassportError, KernelError, ValueError) as exc:
            raise HTTPException(status_code=400, detail=str(exc))

    @app.post("/api/passports/{passport_id}/use")
    def use_passport(passport_id: str) -> dict[str, Any]:
        try:
            return passports.use(passport_id)
        except (PassportError, KernelError) as exc:
            raise HTTPException(status_code=400, detail=str(exc))

    @app.post("/api/passports/{passport_id}/revoke")
    def revoke_passport(passport_id: str) -> dict[str, Any]:
        try:
            return passports.revoke(passport_id)
        except (PassportError, KernelError) as exc:
            raise HTTPException(status_code=400, detail=str(exc))

    # ---------------------------------------------------------------- approvals
    @app.get("/api/approvals")
    def list_approvals(verify: bool = False) -> dict[str, Any]:
        result: dict[str, Any] = {"approvals": approvals.list()}
        if verify:
            result["verification"] = approvals.verify_all()
        return result

    @app.post("/api/approvals")
    def issue_approval(req: ApprovalRequest) -> dict[str, Any]:
        eco = _normalize_ecosystem(req.ecosystem)
        name = req.name.strip()
        if not name:
            raise HTTPException(status_code=400, detail="package name is required")
        receipt_obj = scanner.scan(
            PackageRef(ecosystem=eco, name=name, version=(req.version or "").strip() or None),
            save=True,
        )
        receipt_data = receipt_obj.to_dict()
        eligibility = approval_eligibility(receipt_data)
        if not eligibility["eligible"]:
            raise HTTPException(
                status_code=409 if eligibility.get("inalienable_codes") else 400,
                detail={
                    "message": eligibility["reason"],
                    "inalienable_codes": eligibility.get("inalienable_codes", []),
                    "verdict": receipt_obj.verdict,
                    "score": receipt_obj.score,
                    "receipt_id": receipt_obj.id,
                },
            )
        try:
            record = approvals.issue(
                receipt_data,
                reason=req.reason,
                ttl_minutes=req.ttl_minutes,
                subject="owner",
            )
        except (ApprovalError, KernelError) as exc:
            raise HTTPException(status_code=400, detail=str(exc))
        return record

    @app.post("/api/approvals/{ticket_id}/revoke")
    def revoke_approval(ticket_id: str) -> dict[str, Any]:
        try:
            return approvals.revoke(ticket_id)
        except (ApprovalError, KernelError) as exc:
            raise HTTPException(status_code=400 if "not found" not in str(exc) else 404, detail=str(exc))

    # ------------------------------------------------------------------- ledger
    @app.get("/api/ledger")
    def get_ledger(limit: int = Query(default=100, ge=1, le=500)) -> dict[str, Any]:
        return {
            "entries": ledger.entries(limit=limit),
            "head": ledger.head(),
            "verification": ledger.verify(store),
        }

    @app.get("/api/ledger/verify")
    def verify_ledger() -> dict[str, Any]:
        return ledger.verify(store)

    @app.post("/api/ledger/tamper")
    def tamper_ledger(req: TamperRequest) -> dict[str, Any]:
        entries = ledger.entries()
        if not entries:
            raise HTTPException(status_code=400, detail="ledger is empty; scan or enforce something first")
        seq = req.seq
        if seq is None:
            seq = next(
                (idx for idx, e in enumerate(entries, start=1) if e.get("decision") in {"block", "review"}),
                1,
            )
        patch: dict[str, Any] = {}
        if req.decision:
            patch["decision"] = req.decision
        if req.score is not None:
            patch["score"] = req.score
        if not patch:
            patch = {"decision": "allow", "score": 0}
        ok = ledger.tamper(seq, patch)
        if not ok:
            raise HTTPException(status_code=400, detail=f"could not tamper entry {seq}")
        return {"tampered_seq": seq, "patch": patch, "verification": ledger.verify(store)}

    @app.post("/api/ledger/repair")
    def repair_ledger() -> dict[str, Any]:
        result = ledger.repair()
        return {**result, "verification": ledger.verify(store), "head": ledger.head()}

    # ---------------------------------------------------------- proof / kernel
    @app.get("/api/prove")
    def prove(refresh: bool = False) -> dict[str, Any]:
        if refresh or app.state.proof_cache is None:
            app.state.proof_cache = run_proof()
        return app.state.proof_cache

    @app.get("/api/kernel/selftest")
    def kernel_selftest() -> dict[str, Any]:
        try:
            return kernel.selftest()
        except KernelError as exc:
            raise HTTPException(status_code=503, detail=str(exc))

    @app.get("/api/kernel/benchmark")
    def kernel_benchmark(refresh: bool = False) -> dict[str, Any]:
        cached = app.state.kernel_cache.get("benchmark")
        if refresh or cached is None:
            try:
                cached = kernel.engine_benchmark()
            except KernelError as exc:
                raise HTTPException(status_code=503, detail=str(exc))
            app.state.kernel_cache["benchmark"] = cached
        return cached

    # ------------------------------------------------------- real-world eval
    def _realworld_summary() -> dict[str, Any]:
        path = _REPO_ROOT / "eval" / "realworld" / "results.json"
        if not path.exists():
            return {"available": False, "reason": "eval/realworld/results.json not present (run scripts/eval_realworld.py run)"}
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except Exception as exc:
            return {"available": False, "reason": f"could not read results: {type(exc).__name__}"}
        mal = data.get("malicious") if isinstance(data.get("malicious"), dict) else {}
        mm = mal.get("metrics") if isinstance(mal.get("metrics"), dict) else {}
        wf = mm.get("witness_full") if isinstance(mm.get("witness_full"), dict) else {}
        ao = mm.get("artifact_only") if isinstance(mm.get("artifact_only"), dict) else {}
        mb = mm.get("metadata_baseline") if isinstance(mm.get("metadata_baseline"), dict) else {}
        ben = data.get("benign") if isinstance(data.get("benign"), dict) else {}
        bm = ben.get("metrics") if isinstance(ben.get("metrics"), dict) else {}
        by = data.get("command_bypass_corpus") if isinstance(data.get("command_bypass_corpus"), dict) else {}
        return {
            "available": True,
            "label": (
                "Our held-out real-world eval. Not the results of arXiv:2612.23238, "
                "not Custodian's fixed-corpus benchmark, and not the 16-fixture demo eval."
            ),
            "generated_at": data.get("generated_at"),
            "planned": mm.get("planned"),
            "fetched": mm.get("fetched"),
            "skipped": mm.get("skipped"),
            "witness": wf,
            "artifact_only": ao,
            "metadata_baseline": mb,
            "benign": bm,
            "command_bypass": {
                "total": by.get("attempts_total"),
                "not_allowed": by.get("not_allowed"),
                "bypassed": by.get("bypassed"),
                "passthrough_total": by.get("passthrough_total"),
                "passthrough_ok": by.get("passthrough_ok"),
                "label": by.get("label"),
            },
            "combined": data.get("combined_held_out") or {},
            "sources": data.get("sources") or {},
        }

    @app.get("/api/realworld")
    def realworld() -> dict[str, Any]:
        return _realworld_summary()

    # ----------------------------------------------------------------- eval
    @app.get("/api/eval")
    def eval_endpoint() -> dict[str, Any]:
        if app.state.eval_cache is None:
            app.state.eval_cache = run_eval(fixtures=fixtures)
        return app.state.eval_cache

    # ----------------------------------------------------------- agent demo
    @app.get("/api/demo/session")
    def demo_session(mode: str = Query(default="on", pattern="^(on|off)$")) -> dict[str, Any]:
        steps: list[dict[str, Any]] = []
        attacks_succeeded = 0
        blocked = 0
        warned = 0
        allowed = 0
        false_blocks = 0
        total_latency = 0

        for item in _DEMO_SCRIPT:
            step: dict[str, Any] = {
                "command": item["command"],
                "intent": item["intent"],
                "risk": item["risk"],
                "off_title": item["off_title"],
                "off_detail": item["off_detail"],
            }
            if mode == "off":
                step.update({
                    "guarded": False,
                    "verdict": "UNGUARDED",
                    "receipts": [],
                    "verdicts": [],
                    "latency_ms": 0,
                    "outcome": "ATTACK SUCCEEDS" if item["risk"] else "installed normally",
                    "outcome_detail": item["off_detail"],
                    "attacked": bool(item["risk"]),
                })
                if item["risk"]:
                    attacks_succeeded += 1
                steps.append(step)
                continue

            parsed = parse_command(item["command"])
            receipt_objs = scanner.scan_command(parsed, save=True)
            receipts = [r.to_dict() for r in receipt_objs]
            verdicts = [r.verdict for r in receipt_objs]
            verdict = worst_verdict(verdicts)
            latency = sum(int(r.latency_ms) for r in receipt_objs)
            total_latency += latency
            max_score = max((r.score for r in receipt_objs), default=0)
            top_sigs = sorted(
                {(s.title, s.points) for r in receipt_objs for s in r.signals if s.points > 0},
                key=lambda t: -t[1],
            )[:3]
            if verdict == "BLOCK":
                blocked += 1
                outcome = "BLOCKED before execution"
                outcome_detail = "; ".join(f"{title} (+{points})" for title, points in top_sigs)[:300]
                attacked = False
                if not item["risk"]:
                    false_blocks += 1
            elif verdict == "WARN":
                warned += 1
                attacked = bool(item["risk"])
                outcome = "WARN — needs confirmation"
                outcome_detail = "; ".join(f"{title} (+{points})" for title, points in top_sigs)[:300] or "low risk"
            else:
                allowed += 1
                attacked = False
                outcome = "installed normally"
                outcome_detail = "No risk signals — benign package passed."
            if attacked:
                attacks_succeeded += 1
            step.update({
                "guarded": True,
                "verdict": verdict,
                "score": max_score,
                "receipts": receipts,
                "verdicts": verdicts,
                "latency_ms": latency,
                "outcome": outcome,
                "outcome_detail": outcome_detail,
                "attacked": attacked,
            })
            steps.append(step)

        return {
            "mode": mode,
            "steps": steps,
            "summary": {
                "commands": len(steps),
                "blocked": blocked,
                "warned": warned,
                "allowed": allowed,
                "attacks_succeeded": attacks_succeeded,
                "false_blocks": false_blocks,
                "total_latency_ms": total_latency,
            },
        }

    # ------------------------------------------------------------- frontend
    @app.get("/", include_in_schema=False)
    def index() -> FileResponse:
        return FileResponse(_STATIC_DIR / "index.html")

    return app


# Default app for `uvicorn installgate.web.app:app`
app = create_app()
