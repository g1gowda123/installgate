"""Deterministic policy: signals → score → ALLOW / WARN / BLOCK → receipt hash.

No language model, no randomness. The same package + metadata + advisories
always produces the same verdict and score.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from typing import Iterable

from . import POLICY_VERSION
from .models import Receipt, Signal

BLOCK_THRESHOLD = 60
WARN_THRESHOLD = 25


@dataclass(frozen=True)
class PolicyResult:
    verdict: str
    score: int
    reasons: list[str]
    policy_version: str = POLICY_VERSION


def score_signals(signals: Iterable[Signal]) -> PolicyResult:
    sigs = list(signals)
    raw = sum(max(0, int(s.points)) for s in sigs)
    score = min(100, raw)
    has_critical = any(s.severity == "critical" for s in sigs)
    if has_critical or score >= BLOCK_THRESHOLD:
        verdict = "BLOCK"
    elif score >= WARN_THRESHOLD:
        verdict = "WARN"
    else:
        verdict = "ALLOW"
    ordered = sorted(sigs, key=lambda s: (-s.points, s.code))
    reasons = [f"{s.title} (+{s.points})" for s in ordered if s.points > 0][:6]
    return PolicyResult(verdict=verdict, score=score, reasons=reasons)


def compute_receipt_hash(receipt: Receipt) -> str:
    """SHA-256 over the canonical receipt JSON (excluding the hash itself)."""
    payload = receipt.to_dict()
    payload.pop("receipt_sha256", None)
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def decision_digest(receipt: Receipt) -> str:
    """Deterministic digest of the *decision content* of a receipt.

    Unlike ``receipt_sha256`` (which also commits to the ephemeral id, timestamp
    and latency), this digest is identical for repeated scans of the same
    package bytes + metadata. ``installgate prove`` asserts it stays equal.
    """
    artifact = receipt.artifact if isinstance(receipt.artifact, dict) else {}
    payload = {
        "policy_version": receipt.policy_version,
        "root": {
            "ecosystem": receipt.root.ecosystem,
            "name": receipt.root.name,
            "version": receipt.root.version,
        },
        "verdict": receipt.verdict,
        "score": receipt.score,
        "signals": sorted(
            (
                {
                    "code": s.code,
                    "severity": s.severity,
                    "points": int(s.points),
                    "evidence": s.evidence,
                    "node": s.node,
                    "source": s.source,
                }
                for s in receipt.signals
            ),
            key=lambda item: (-item["points"], item["code"], item["node"] or "", item["evidence"]),
        ),
        "artifact": {
            "sha256": artifact.get("sha256", ""),
            "filename": artifact.get("filename", ""),
            "integrity_verified": artifact.get("integrity_verified"),
        },
    }
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def signal_arithmetic(receipt: Receipt) -> dict:
    """Explain the score line-by-line: sum of signal points, capped at 100."""
    lines = [
        {"code": s.code, "title": s.title, "severity": s.severity, "points": int(s.points)}
        for s in sorted(receipt.signals, key=lambda s: (-s.points, s.code))
    ]
    raw = sum(max(0, int(s.points)) for s in receipt.signals)
    return {
        "lines": lines,
        "raw_sum": raw,
        "score": receipt.score,
        "cap": 100,
        "block_threshold": BLOCK_THRESHOLD,
        "warn_threshold": WARN_THRESHOLD,
        "has_critical": any(s.severity == "critical" for s in receipt.signals),
        "verdict": receipt.verdict,
    }
