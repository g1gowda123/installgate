from __future__ import annotations

from installgate.bench import run_eval, worst_verdict


def test_worst_verdict():
    assert worst_verdict([]) == "ALLOW"
    assert worst_verdict(["ALLOW", "WARN"]) == "WARN"
    assert worst_verdict(["ALLOW", "BLOCK", "WARN"]) == "BLOCK"


def test_run_eval_fixture_metrics_and_labels():
    result = run_eval()
    assert result["n"] == 16
    assert result["risky_count"] == 8
    assert result["benign_count"] == 8
    assert result["guard"]["tp"] == 8
    assert result["guard"]["fn"] == 0
    assert result["guard"]["fp"] == 0
    assert result["guard"]["tn"] == 8
    assert result["guard"]["recall"] == 1.0
    assert result["guard"]["precision"] == 1.0
    baseline = result["baseline_existence_only"]
    assert baseline["tp"] == 1
    assert baseline["fn"] == 7
    assert baseline["recall"] == 0.125
    assert "not the arxiv:2612.23238" in result["disclaimer"].lower()
    assert result["median_latency_ms"] >= 0
    statuses = {c["name"]: c for c in result["cases"]}
    assert statuses["legacy-chart-widget"]["verdict"] == "WARN"
    assert statuses["requests"]["verdict"] == "ALLOW"
    assert statuses["reqeusts"]["verdict"] == "BLOCK"
