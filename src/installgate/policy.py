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
