from __future__ import annotations

from installgate.models import PackageRef, Receipt, Signal
from installgate.policy import BLOCK_THRESHOLD, WARN_THRESHOLD, compute_receipt_hash, score_signals


def sig(points: int, severity: str = "medium", code: str = "TEST") -> Signal:
    return Signal(code=code, title=code, severity=severity, points=points)


def test_empty_signals_allow_score_zero():
    result = score_signals([])
    assert result.verdict == "ALLOW"
    assert result.score == 0
    assert result.reasons == []


def test_score_thresholds_allow_warn_block():
    assert score_signals([sig(10, "low")]).verdict == "ALLOW"
    assert score_signals([sig(WARN_THRESHOLD - 1, "medium")]).verdict == "ALLOW"
    assert score_signals([sig(WARN_THRESHOLD, "medium")]).verdict == "WARN"
    assert score_signals([sig(BLOCK_THRESHOLD - 1, "medium")]).verdict == "WARN"
    assert score_signals([sig(BLOCK_THRESHOLD, "medium")]).verdict == "BLOCK"


def test_critical_signal_forces_block_even_with_low_points():
    result = score_signals([sig(5, "critical")])
    assert result.verdict == "BLOCK"


def test_score_is_capped_at_100():
    result = score_signals([sig(70, "high"), sig(50, "high")])
    assert result.score == 100
    assert result.verdict == "BLOCK"


def test_reasons_sorted_by_points_and_limited():
    signals = [sig(10, "low", "A")] + [sig(30, "high", f"H{i}") for i in range(8)]
    result = score_signals(signals)
    assert len(result.reasons) == 6
    assert all("+30" in r for r in result.reasons)


def _receipt() -> Receipt:
    return Receipt(
        id="rcpt_test",
        created_at="2026-12-16T00:00:00Z",
        command="pip install reqeusts",
        root=PackageRef("pypi", "reqeusts", "0.0.1"),
        verdict="BLOCK",
        score=80,
        signals=[sig(50, "high", "TYPOSQUAT")],
        tree=[],
        policy_version="1.0",
        latency_ms=1,
    )


def test_receipt_hash_is_deterministic_and_content_sensitive():
    r1 = _receipt()
    h1 = compute_receipt_hash(r1)
    assert len(h1) == 64
    assert compute_receipt_hash(_receipt()) == h1
    r2 = _receipt()
    r2.score = 79
    assert compute_receipt_hash(r2) != h1
    # hash field itself is excluded from the digest
    r2.score = 80
    r2.receipt_sha256 = "anything"
    assert compute_receipt_hash(r2) == h1
