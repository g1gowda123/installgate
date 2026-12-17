"""Tests for the hash-chained audit ledger wrapping Custodian AuditChain."""

from __future__ import annotations

import json

from installgate.models import PackageRef
from installgate.runtime import Runtime


def test_scans_are_appended_and_verified_against_store(tmp_path):
    rt = Runtime(tmp_path / "data", allow_live=False)
    first = rt.scanner.scan(PackageRef("pypi", "requests", "2.32.5"), save=True)
    second = rt.scanner.scan(PackageRef("pypi", "reqeusts", "0.0.1"), save=True)
    entries = rt.ledger.entries()
    assert len(entries) == 2
    assert entries[0]["actionId"] == f"{first.id}#{first.receipt_sha256}"
    assert entries[1]["actionId"] == f"{second.id}#{second.receipt_sha256}"
    assert entries[0]["decision"] == "allow"
    assert entries[1]["decision"] == "block"
    assert entries[1]["prevHash"] == entries[0]["hash"]

    verified = rt.ledger.verify(rt.store)
    assert verified["valid"] is True
    assert verified["chain_valid"] is True
    assert verified["bindings_ok"] is True
    assert verified["entries"] == 2
    assert verified["broken_at"] is None
    assert verified["head"] == entries[-1]["hash"]


def test_duplicate_append_is_idempotent(tmp_path):
    rt = Runtime(tmp_path / "data", allow_live=False)
    receipt = rt.scanner.scan(PackageRef("pypi", "requests", "2.32.5"), save=True)
    same = rt.ledger.append(receipt)
    assert len(rt.ledger.entries()) == 1
    assert same["actionId"].startswith(receipt.id)


def test_tamper_is_detected_and_repair_restores_chain(tmp_path):
    rt = Runtime(tmp_path / "data", allow_live=False)
    rt.scanner.scan(PackageRef("pypi", "requests", "2.32.5"), save=True)
    rt.scanner.scan(PackageRef("pypi", "reqeusts", "0.0.1"), save=True)
    assert rt.ledger.tamper(2, {"decision": "allow", "score": 0}) is True
    broken = rt.ledger.verify(rt.store)
    assert broken["valid"] is False
    assert broken["chain_valid"] is False
    assert broken["broken_at"] == 2
    assert rt.ledger.tamper(99) is False

    repaired = rt.ledger.repair(rt.store.all())
    assert repaired["backup_used"] is True
    assert repaired["restored"] == 2
    after = rt.ledger.verify(rt.store)
    assert after["valid"] is True
    assert after["broken_at"] is None


def test_reset_from_receipts_rebuilds_deterministic_chain(tmp_path):
    rt = Runtime(tmp_path / "data", allow_live=False)
    a = rt.scanner.scan(PackageRef("pypi", "requests", "2.32.5"), save=True)
    b = rt.scanner.scan(PackageRef("pypi", "reqeusts", "0.0.1"), save=True)
    original_head = rt.ledger.head()
    rt.ledger.tamper(1, {"decision": "block", "score": 100})
    assert rt.ledger.verify(rt.store)["valid"] is False
    count = rt.ledger.reset_from_receipts([a, b])
    assert count == 2
    assert rt.ledger.head() == original_head
    assert rt.ledger.verify(rt.store)["valid"] is True


def test_append_event_self_contained_and_verified(tmp_path):
    rt = Runtime(tmp_path / "data", allow_live=False)
    event = rt.ledger.append_event(
        {"actionId": "enf_test", "agent": "claude-code", "title": "enforce: pip install x", "decision": "block", "score": 80}
    )
    assert event["actionId"] == "enf_test"
    assert rt.ledger.head() == event["hash"]
    verified = rt.ledger.verify(rt.store)
    assert verified["valid"] is True
    assert verified["entries"] == 1


def test_store_binding_detects_divergent_sqlite_receipt(tmp_path):
    rt = Runtime(tmp_path / "data", allow_live=False)
    receipt = rt.scanner.scan(PackageRef("pypi", "requests", "2.32.5"), save=True)
    # Rewrite the receipt's verdict directly in SQLite without touching the chain.
    conn = rt.store._connect()
    try:
        conn.execute(
            "UPDATE receipts SET payload = ? WHERE id = ?",
            (json.dumps(receipt.to_dict() | {"verdict": "BLOCK"}), receipt.id),
        )
        conn.commit()
    finally:
        conn.close()
    verified = rt.ledger.verify(rt.store)
    assert verified["valid"] is False
    assert verified["bindings_ok"] is False
    assert any("hash" in err or "content" in err for err in verified["errors"])


def test_corrupt_ledger_file_fails_closed(tmp_path):
    rt = Runtime(tmp_path / "data", allow_live=False)
    rt.ledger.path.write_text("{not json", encoding="utf-8")
    broken = rt.ledger.verify(rt.store)
    assert broken["valid"] is False
    assert broken["chain_valid"] is False
    assert broken["errors"]
    assert rt.ledger.entries() == []
