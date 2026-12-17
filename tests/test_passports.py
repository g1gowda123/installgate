"""Tests for signed Install Passports: scope, attenuation, tamper and revocation."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

import pytest

from installgate.kernel import KernelError
from installgate.passports import PassportError, PassportManager, normalise_spec
from installgate.runtime import Runtime


def _runtime(tmp_path) -> Runtime:
    return Runtime(tmp_path / "data", allow_live=False)


def test_issue_and_verify_signed_passport(tmp_path):
    rt = _runtime(tmp_path)
    record = rt.passports.issue(
        {"subject": "claude-code", "ecosystems": ["pypi"], "packages": ["pypi:requests"], "ttl_minutes": 60},
        use=True,
    )
    assert record["id"].startswith("ppt_")
    assert record["passport"]["payload"]["subject"] == "claude-code"
    assert record["passport_sha256"]
    verified = rt.passports.verify(record)
    assert verified["valid"] is True
    assert verified["subject"] == "claude-code"
    assert verified["scope"]["packages"] == ["pypi:requests"]
    assert rt.passports.active()["id"] == record["id"]


def test_passport_scope_allows_only_covered_package(tmp_path):
    rt = _runtime(tmp_path)
    record = rt.passports.issue(
        {"subject": "claude-code", "ecosystems": ["pypi"], "packages": ["pypi:requests"], "ttl_minutes": 60},
        use=True,
    )
    ok = rt.passports.check_install(record, ecosystem="pypi", name="requests", version="2.32.5")
    assert ok["allowed"] is True
    assert ok["reasons"] == []
    blocked = rt.passports.check_install(record, ecosystem="pypi", name="flask", version="3.1.2")
    assert blocked["allowed"] is False
    assert any("not covered" in reason for reason in blocked["reasons"])
    wrong_eco = rt.passports.check_install(record, ecosystem="npm", name="lodash", version="4.17.21")
    assert wrong_eco["allowed"] is False


def test_install_scripts_blocked_unless_passport_allows_them(tmp_path):
    rt = _runtime(tmp_path)
    strict = rt.passports.issue(
        {"subject": "claude-code", "ecosystems": ["npm"], "packages": ["npm:*"], "ttl_minutes": 60},
        use=True,
    )
    blocked = rt.passports.check_install(
        strict, ecosystem="npm", name="analytics-sdk-pro", version="2.4.0", has_install_scripts=True
    )
    assert blocked["allowed"] is False
    assert any("install scripts" in reason for reason in blocked["reasons"])
    loose = rt.passports.issue(
        {
            "subject": "claude-code",
            "ecosystems": ["npm"],
            "packages": ["npm:*"],
            "ttl_minutes": 60,
            "allow_install_scripts": True,
        },
        use=True,
    )
    allowed = rt.passports.check_install(
        loose, ecosystem="npm", name="analytics-sdk-pro", version="2.4.0", has_install_scripts=True
    )
    assert allowed["allowed"] is True


def test_tampered_passport_signature_is_rejected(tmp_path):
    rt = _runtime(tmp_path)
    record = rt.passports.issue(
        {"subject": "claude-code", "ecosystems": ["pypi"], "packages": ["pypi:requests"], "ttl_minutes": 60}
    )
    tampered = {**record, "passport": {**record["passport"], "payload": {**record["passport"]["payload"], "subject": "evil"}}}
    verified = rt.passports.verify(tampered)
    assert verified["valid"] is False
    assert verified["reason"]


def test_attenuation_cannot_widen_scope(tmp_path):
    rt = _runtime(tmp_path)
    parent = rt.passports.issue(
        {"subject": "claude-code", "ecosystems": ["pypi"], "packages": ["pypi:requests"], "ttl_minutes": 60, "delegable": True}
    )
    with pytest.raises((PassportError, KernelError)):
        rt.passports.attenuate(parent["id"], {"packages": ["pypi:flask"]})
    with pytest.raises((PassportError, KernelError)):
        rt.passports.attenuate(parent["id"], {"ecosystems": ["npm"]})


def test_attenuation_narrows_scope_and_binds_parent(tmp_path):
    rt = _runtime(tmp_path)
    parent = rt.passports.issue(
        {"subject": "claude-code", "ecosystems": ["pypi"], "packages": ["pypi:*"], "ttl_minutes": 60, "delegable": True},
        use=True,
    )
    child = rt.passports.attenuate(
        parent["id"], {"packages": ["pypi:requests"], "ttl_minutes": 30}, use=True
    )
    assert child["parent_id"] == parent["id"]
    assert child["scope"]["packages"] == ["pypi:requests"]
    assert rt.passports.verify(child)["valid"] is True
    assert rt.passports.active()["id"] == child["id"]
    assert rt.passports.check_install(child, ecosystem="pypi", name="requests", version="2.32.5")["allowed"] is True
    assert rt.passports.check_install(child, ecosystem="pypi", name="flask", version="3.1.2")["allowed"] is False


def test_non_delegable_passport_cannot_be_attenuated(tmp_path):
    rt = _runtime(tmp_path)
    parent = rt.passports.issue(
        {"subject": "claude-code", "ecosystems": ["pypi"], "packages": ["pypi:*"], "ttl_minutes": 60}
    )
    with pytest.raises(PassportError, match="not delegable"):
        rt.passports.attenuate(parent["id"], {"packages": ["pypi:requests"]})


def test_revocation_invalidates_passport_and_children(tmp_path):
    rt = _runtime(tmp_path)
    parent = rt.passports.issue(
        {"subject": "claude-code", "ecosystems": ["pypi"], "packages": ["pypi:*"], "ttl_minutes": 60, "delegable": True},
        use=True,
    )
    child = rt.passports.attenuate(parent["id"], {"packages": ["pypi:requests"]}, use=True)
    rt.passports.revoke(parent["id"])
    assert rt.passports.verify(parent)["valid"] is False
    assert rt.passports.verify(child)["valid"] is False
    assert rt.passports.check_install(child, ecosystem="pypi", name="requests", version="2.32.5")["allowed"] is False
    with pytest.raises(PassportError):
        rt.passports.use(child)


def test_passport_expiry_is_enforced(tmp_path):
    rt = _runtime(tmp_path)
    issued = datetime(2026, 12, 16, 12, 0, tzinfo=timezone.utc)
    record = rt.passports.issue(
        {"subject": "claude-code", "ecosystems": ["pypi"], "packages": ["pypi:requests"], "ttl_minutes": 10},
        now=issued,
    )
    assert rt.passports.verify(record, now=issued + timedelta(minutes=5))["valid"] is True
    expired = rt.passports.verify(record, now=issued + timedelta(minutes=11))
    assert expired["valid"] is False
    assert "expired" in expired["reason"].lower()


def test_spec_validation_rejects_bad_values():
    with pytest.raises(PassportError):
        normalise_spec({"ecosystems": ["gem"], "packages": ["gem:*"]})
    with pytest.raises(PassportError):
        normalise_spec({"ecosystems": ["pypi"], "packages": []})
    with pytest.raises(PassportError):
        normalise_spec({"ecosystems": ["pypi"], "packages": ["npm:lodash"]})
    with pytest.raises(PassportError):
        normalise_spec({"ecosystems": ["pypi"], "packages": ["pypi:*"], "max_depth": 99})
    spec = normalise_spec(
        {"ecosystems": ["pypi", "npm"], "packages": ["pypi:requests", "npm:@scope/*"], "delegable": True}
    )
    assert spec["ecosystems"] == ["npm", "pypi"]
    assert spec["packages"] == ["pypi:requests", "npm:@scope/*"]
    assert spec["allow_install_scripts"] is False
    assert spec["delegable"] is True


def test_wildcard_and_scoped_pattern_matching(tmp_path):
    rt = _runtime(tmp_path)
    pm = PassportManager(tmp_path / "data", kernel=rt.kernel)
    assert pm.pattern_covers("*", "npm", "anything")
    assert pm.pattern_covers("pypi:*", "pypi", "requests")
    assert pm.pattern_covers("npm:@scope/*", "npm", "@scope/pkg")
    assert not pm.pattern_covers("npm:@scope/*", "npm", "other")
    assert not pm.pattern_covers("pypi:requests", "npm", "requests")
