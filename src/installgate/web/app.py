"""FastAPI app for InstallGate: scan API, audit ledger, eval and demo session."""

from __future__ import annotations

from pathlib import Path
from typing import Any, Optional

from fastapi import FastAPI, HTTPException, Query
from fastapi.responses import FileResponse
from pydantic import BaseModel, Field

from .. import POLICY_VERSION, __version__
from ..bench import run_eval, worst_verdict
from ..commands import CommandParseError, parse_command
from ..models import PackageRef
from ..osv import OsvClient
from ..registry import DiskCache, FixtureStore, RegistryClient
from ..scanner import Scanner
from ..store import ReceiptStore

_STATIC_DIR = Path(__file__).resolve().parent / "static"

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
    base = Path(data_dir) if data_dir is not None else None
    cache = cache if cache is not None else DiskCache(path=(base / "cache.json") if base else None)
    if store is None:
        store = ReceiptStore(path=(base / "receipts.db") if base else None)
    registry = RegistryClient(fixtures=fixtures, cache=cache, allow_live=allow_live)
    osv = OsvClient(fixtures=fixtures, cache=cache, allow_live=allow_live)
    scanner = Scanner(registry=registry, osv=osv, store=store)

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

    # ------------------------------------------------------------------ meta
    @app.get("/health", include_in_schema=False)
    @app.get("/api/health")
    def health() -> dict[str, Any]:
        return {
            "status": "ok",
            "version": __version__,
            "policy_version": POLICY_VERSION,
            "live_lookups": bool(allow_live),
            "receipt_count": store.count(),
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
        return receipt.to_dict()

    @app.post("/api/scan/command")
    def scan_command(req: CommandRequest) -> dict[str, Any]:
        try:
            parsed = parse_command(req.command)
        except CommandParseError as exc:
            raise HTTPException(status_code=400, detail=str(exc))
        if not parsed.packages:
            raise HTTPException(status_code=400, detail="no package names found in command")
        receipt_objs = scanner.scan_command(parsed, save=True)
        receipts = [r.to_dict() for r in receipt_objs]
        verdicts = [r.verdict for r in receipt_objs]
        return {
            "parsed": parsed.to_dict(),
            "receipts": receipts,
            "verdict": worst_verdict(verdicts),
        }

    # --------------------------------------------------------------- ledger
    @app.get("/api/receipts")
    def list_receipts(limit: int = Query(default=50, ge=1, le=200)) -> dict[str, Any]:
        return {
            "receipts": store.list(limit),
            "count": store.count(),
            "verdict_counts": store.verdict_counts(),
        }

    @app.get("/api/receipts/{receipt_id}")
    def get_receipt(receipt_id: str) -> dict[str, Any]:
        receipt = store.get(receipt_id)
        if receipt is None:
            raise HTTPException(status_code=404, detail="receipt not found")
        return receipt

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
