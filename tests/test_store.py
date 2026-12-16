from __future__ import annotations

from installgate.models import PackageRef, Receipt
from installgate.store import ReceiptStore


def make_receipt(rid: str, verdict: str = "ALLOW", score: int = 0) -> Receipt:
    return Receipt(
        id=rid,
        created_at="2026-12-16T12:00:00Z",
        command="pip install requests",
        root=PackageRef("pypi", "requests", "2.32.5"),
        verdict=verdict,
        score=score,
        signals=[],
        tree=[],
        policy_version="1.0",
        latency_ms=3,
        receipt_sha256="a" * 64,
    )


def test_save_get_list_count(store):
    store.save(make_receipt("rcpt_1", "ALLOW", 0))
    store.save(make_receipt("rcpt_2", "BLOCK", 80))
    assert store.count() == 2
    got = store.get("rcpt_1")
    assert got and got["verdict"] == "ALLOW"
    assert got["root"]["name"] == "requests"
    assert store.get("missing") is None
    listed = store.list(10)
    assert [r["id"] for r in listed] == ["rcpt_2", "rcpt_1"]  # newest first
    assert store.verdict_counts() == {"ALLOW": 1, "BLOCK": 1}


def test_list_respects_limit(store):
    for i in range(5):
        store.save(make_receipt(f"rcpt_{i}"))
    assert len(store.list(2)) == 2


def test_sqlite_disk_persistence(tmp_path):
    db = tmp_path / "receipts.db"
    s1 = ReceiptStore(db)
    s1.save(make_receipt("rcpt_persist", "WARN", 42))
    s2 = ReceiptStore(db)
    assert s2.count() == 1
    row = s2.get("rcpt_persist")
    assert row["verdict"] == "WARN" and row["score"] == 42
