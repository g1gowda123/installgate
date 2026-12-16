"""InstallGate demo eval on bundled, handcrafted fixtures.

IMPORTANT: These numbers are *our demo eval* on 16 deterministic handcrafted
fixtures. They are NOT the results of arXiv:2612.23238 (paper numbers are kept
separately in docs/RESEARCH.md and on the landing page).
"""

from __future__ import annotations

import statistics
from typing import Any, Optional

from .models import PackageRef
from .osv import OsvClient
from .registry import DiskCache, FixtureStore, RegistryClient
from .scanner import Scanner

VERDICT_RANK = {"ALLOW": 0, "WARN": 1, "BLOCK": 2}


def worst_verdict(verdicts: list[str]) -> str:
    if not verdicts:
        return "ALLOW"
    return max(verdicts, key=lambda v: VERDICT_RANK.get(v, 0))


def _metrics(tp: int, fp: int, fn: int, tn: int) -> dict[str, Any]:
    recall = tp / (tp + fn) if (tp + fn) else 0.0
    precision = tp / (tp + fp) if (tp + fp) else 0.0
    specificity = tn / (tn + fp) if (tn + fp) else 0.0
    f1 = (2 * precision * recall / (precision + recall)) if (precision + recall) else 0.0
    return {
        "tp": tp, "fp": fp, "fn": fn, "tn": tn,
        "recall": round(recall, 4),
        "precision": round(precision, 4),
        "specificity": round(specificity, 4),
        "f1": round(f1, 4),
    }


def run_eval(
    fixtures: Optional[FixtureStore] = None,
    now=None,
) -> dict[str, Any]:
    fixtures = fixtures or FixtureStore()
    registry = RegistryClient(fixtures=fixtures, cache=DiskCache(ttl=1), allow_live=False)
    osv = OsvClient(fixtures=fixtures, cache=registry.cache, allow_live=False)
    scanner = Scanner(registry=registry, osv=osv, store=None)

    cases = fixtures.eval_cases()
    rows: list[dict[str, Any]] = []
    tp = fp = fn = tn = 0
    b_tp = b_fp = b_fn = b_tn = 0
    latencies: list[int] = []

    for case in cases:
        ref = PackageRef(case["ecosystem"], case["name"])
        receipt = scanner.scan(ref, save=False, now=now)
        expected = case["expected"]  # "risky" | "benign"
        predicted = "risky" if receipt.verdict in ("WARN", "BLOCK") else "benign"
        naively_flagged = any(s.code == "PACKAGE_NOT_FOUND" for s in receipt.signals)
        baseline_pred = "risky" if naively_flagged else "benign"

        for pred, is_baseline in ((predicted, False), (baseline_pred, True)):
            hit = pred == expected
            if is_baseline:
                if expected == "risky" and hit:
                    b_tp += 1
                elif expected == "risky" and not hit:
                    b_fn += 1
                elif expected == "benign" and hit:
                    b_tn += 1
                else:
                    b_fp += 1
            else:
                if expected == "risky" and hit:
                    tp += 1
                elif expected == "risky" and not hit:
                    fn += 1
                elif expected == "benign" and hit:
                    tn += 1
                else:
                    fp += 1

        latencies.append(int(receipt.latency_ms))
        rows.append({
            "ecosystem": case["ecosystem"],
            "name": case["name"],
            "label": case.get("label", ""),
            "expected": expected,
            "verdict": receipt.verdict,
            "score": receipt.score,
            "correct": predicted == expected,
            "baseline_flagged": naively_flagged,
            "latency_ms": int(receipt.latency_ms),
            "top_signals": [
                {"code": s.code, "title": s.title, "points": s.points}
                for s in sorted(receipt.signals, key=lambda s: -s.points)[:3]
            ],
        })

    risky = sum(1 for c in cases if c["expected"] == "risky")
    benign = sum(1 for c in cases if c["expected"] == "benign")
    guard = _metrics(tp, fp, fn, tn)
    baseline = _metrics(b_tp, b_fp, b_fn, b_tn)
    return {
        "label": "Our demo eval — handcrafted deterministic fixtures",
        "disclaimer": (
            "These are our own fixture numbers, not the arXiv:2612.23238 results. "
            "Fixtures are handcrafted to exercise every signal offline."
        ),
        "n": len(cases),
        "risky_count": risky,
        "benign_count": benign,
        "guard": guard,
        "baseline_existence_only": {
            **baseline,
            "description": "Naive baseline: only flags packages missing from the registry.",
        },
        "median_latency_ms": round(statistics.median(latencies), 2) if latencies else 0,
        "max_latency_ms": max(latencies) if latencies else 0,
        "cases": rows,
    }
