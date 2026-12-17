"""Tests for the offline `installgate prove` verification report."""

from __future__ import annotations

import json

from installgate.proof import format_proof, proof_json, run_proof


def test_offline_proof_passes_all_checks_and_labels_sources():
    report = run_proof()
    assert report["ok"] is True
    assert report["no_llm"] is True
    assert report["summary"] == {"passed": 8, "failed": 0, "total": 8}
    assert len(report["checks"]) == 8
    assert all(check["ok"] for check in report["checks"])
    ids = [check["id"] for check in report["checks"]]
    assert ids == [
        "kernel_selftest",
        "engine_benchmark",
        "deterministic_scan",
        "signed_passport",
        "one_time_approval",
        "artifact_inspection",
        "enforcement",
        "ledger_tamper",
    ]
    # The Custodian corpus must never be presented as InstallGate's own eval.
    benchmark = next(c for c in report["checks"] if c["id"] == "engine_benchmark")
    assert "not InstallGate" in benchmark["detail"]
    assert "2612.23238" in benchmark["detail"]
    assert "Custodian" in report["engine"]
    assert "no network" in report["note"].lower()
    assert "not installgate" in report["note"].lower()


def test_proof_formatters_emit_stable_text_and_json():
    report = run_proof()
    text = format_proof(report)
    assert "PASS" in text
    assert "8/8 checks passed" in text
    assert "no LLM" in text
    for check in report["checks"]:
        assert check["title"] in text
    parsed = json.loads(proof_json(report))
    assert parsed["summary"]["passed"] == 8
