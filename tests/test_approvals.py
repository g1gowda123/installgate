"""Tests for one-time signed approval tickets and inalienable findings."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

import pytest

from installgate.approvals import ApprovalError, approval_eligibility
from installgate.models import PackageRef
from installgate.runtime import Runtime


def _runtime(tmp_path) -> Runtime:
    return Runtime(tmp_path / "data", allow_live=False)


def _receipt(rt: Runtime, eco: str, name: str, version: str):
    receipt = rt.scanner.scan(PackageRef(eco, name, version), save=True)
    return receipt.to_dict()


def test_warn_package_is_approval_eligible_and_issued(tmp_path):
    rt = _runtime(tmp_path)
    receipt = _receipt(rt, "npm", "legacy-chart-widget", "2.1.0")
    eligibility = approval_eligibility(receipt)
    assert eligibility["eligible"] is True
    assert eligibility["artifact_sha256"] == receipt["artifact"]["sha256"]

    record = rt.approvals.issue(receipt, reason="reviewed legacy dependency manually", ttl_minutes=10)
    assert record["id"].startswith("apr_")
    payload = record["payload"]
    assert payload["ecosystem"] == "npm"
    assert payload["name"] == "legacy-chart-widget"
    assert payload["version"] == "2.1.0"
    assert payload["artifactSha256"] == receipt["artifact"]["sha256"]
    assert payload["package"] == "npm:legacy-chart-widget@2.1.0"
    verified = rt.approvals.verify(record["ticket"])
    assert verified["valid"] is True
    assert verified["payload"]["artifactSha256"] == receipt["artifact"]["sha256"]


def test_inalienable_findings_cannot_be_approved(tmp_path):
    rt = _runtime(tmp_path)
    receipt = _receipt(rt, "npm", "analytics-sdk-pro", "2.4.0")
    eligibility = approval_eligibility(receipt)
    assert eligibility["eligible"] is False
    assert "ARTIFACT_EXFILTRATION" in eligibility["inalienable_codes"]
    with pytest.raises(ApprovalError, match="Inalienable"):
        rt.approvals.issue(receipt, reason="please override this")

    prompt = _receipt(rt, "npm", "mcp-github-helper", "0.2.0")
    prompt_eligibility = approval_eligibility(prompt)
    assert prompt_eligibility["eligible"] is False
    assert "AGENT_PROMPT_INJECTION" in prompt_eligibility["inalienable_codes"]
    with pytest.raises(ApprovalError):
        rt.approvals.issue(prompt, reason="please override this too")


def test_clean_package_needs_no_approval(tmp_path):
    rt = _runtime(tmp_path)
    receipt = _receipt(rt, "pypi", "requests", "2.32.5")
    eligibility = approval_eligibility(receipt)
    assert eligibility["eligible"] is False
    assert eligibility["needed"] is False
    with pytest.raises(ApprovalError, match="ALLOWed"):
        rt.approvals.issue(receipt, reason="unnecessary")


def test_approval_is_bound_to_exact_artifact_sha_and_version(tmp_path):
    rt = _runtime(tmp_path)
    receipt = _receipt(rt, "pypi", "reqeusts", "0.0.1")
    record = rt.approvals.issue(receipt, reason="owner reviewed exact artifact")
    sha = receipt["artifact"]["sha256"]

    wrong_hash = rt.approvals.match(
        ecosystem="pypi", name="reqeusts", version="0.0.1", artifact_sha256="0" * 64
    )
    assert wrong_hash["ok"] is False
    wrong_version = rt.approvals.match(
        ecosystem="pypi", name="reqeusts", version="0.0.2", artifact_sha256=sha
    )
    assert wrong_version["ok"] is False
    wrong_name = rt.approvals.match(
        ecosystem="pypi", name="requests", version="0.0.1", artifact_sha256=sha
    )
    assert wrong_name["ok"] is False
    missing_sha = rt.approvals.match(
        ecosystem="pypi", name="reqeusts", version="0.0.1", artifact_sha256=""
    )
    assert missing_sha["ok"] is False

    dry = rt.approvals.match(
        ecosystem="pypi", name="reqeusts", version="0.0.1", artifact_sha256=sha, consume=False
    )
    assert dry["ok"] is True
    assert dry["consumed"] is False
    assert dry["ticket_id"] == record["id"]


def test_approval_is_one_time_consumed(tmp_path):
    rt = _runtime(tmp_path)
    receipt = _receipt(rt, "pypi", "reqeusts", "0.0.1")
    order = datetime(2026, 12, 16, 12, 0, tzinfo=timezone.utc)
    record = rt.approvals.issue(receipt, reason="owner reviewed exact artifact", now=order)
    sha = receipt["artifact"]["sha256"]
    first = rt.approvals.match(
        ecosystem="pypi",
        name="reqeusts",
        version="0.0.1",
        artifact_sha256=sha,
        consume=True,
        agent="claude-code",
        now=order + timedelta(minutes=1),
    )
    assert first["ok"] is True and first["consumed"] is True
    second = rt.approvals.match(
        ecosystem="pypi",
        name="reqeusts",
        version="0.0.1",
        artifact_sha256=sha,
        consume=True,
        now=order + timedelta(minutes=2),
    )
    assert second["ok"] is False
    assert "consumed" in second["reason"].lower()
    stored = rt.approvals.get(record["id"])
    assert stored["status"] == "consumed"
    assert stored["consumed_by"] == "claude-code"


def test_expired_approval_does_not_match(tmp_path):
    rt = _runtime(tmp_path)
    receipt = _receipt(rt, "npm", "legacy-chart-widget", "2.1.0")
    order = datetime(2026, 12, 16, 12, 0, tzinfo=timezone.utc)
    rt.approvals.issue(receipt, reason="owner reviewed", ttl_minutes=5, now=order)
    result = rt.approvals.match(
        ecosystem="npm",
        name="legacy-chart-widget",
        version="2.1.0",
        artifact_sha256=receipt["artifact"]["sha256"],
        consume=True,
        now=order + timedelta(minutes=10),
    )
    assert result["ok"] is False
    assert "expired" in result["reason"].lower()


def test_revoked_approval_does_not_match(tmp_path):
    rt = _runtime(tmp_path)
    receipt = _receipt(rt, "pypi", "reqeusts", "0.0.1")
    record = rt.approvals.issue(receipt, reason="owner reviewed")
    rt.approvals.revoke(record["id"])
    result = rt.approvals.match(
        ecosystem="pypi",
        name="reqeusts",
        version="0.0.1",
        artifact_sha256=receipt["artifact"]["sha256"],
        consume=True,
    )
    assert result["ok"] is False
    assert "revoked" in result["reason"].lower()


def test_consumed_approval_cannot_be_revoked(tmp_path):
    rt = _runtime(tmp_path)
    receipt = _receipt(rt, "pypi", "reqeusts", "0.0.1")
    record = rt.approvals.issue(receipt, reason="owner reviewed")
    rt.approvals.match(
        ecosystem="pypi",
        name="reqeusts",
        version="0.0.1",
        artifact_sha256=receipt["artifact"]["sha256"],
        consume=True,
    )
    with pytest.raises(ApprovalError, match="consumed"):
        rt.approvals.revoke(record["id"])


def test_tampered_ticket_fails_signature_verification(tmp_path):
    rt = _runtime(tmp_path)
    receipt = _receipt(rt, "pypi", "reqeusts", "0.0.1")
    record = rt.approvals.issue(receipt, reason="owner reviewed")
    ticket = record["ticket"]
    tampered = {**ticket, "payload": {**ticket["payload"], "version": "9.9.9"}}
    verified = rt.approvals.verify(tampered)
    assert verified["valid"] is False
    assert verified["reason"]


def test_verify_all_reports_issued_tickets_valid(tmp_path):
    rt = _runtime(tmp_path)
    first = _receipt(rt, "pypi", "reqeusts", "0.0.1")
    second = _receipt(rt, "npm", "legacy-chart-widget", "2.1.0")
    rt.approvals.issue(first, reason="first reviewed")
    rt.approvals.issue(second, reason="second reviewed")
    result = rt.approvals.verify_all()
    assert result["valid"] is True
    assert result["checked"] == 2
    assert result["issued"] == 2
    assert result["invalid"] == []
