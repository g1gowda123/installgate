"""SQLite audit ledger for InstallGate receipts."""

from __future__ import annotations

import json
import os
import sqlite3
import threading
from pathlib import Path
from typing import Optional

from .models import Receipt
from .paths import default_data_dir

_SCHEMA = """
CREATE TABLE IF NOT EXISTS receipts (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    id TEXT UNIQUE NOT NULL,
    created_at TEXT NOT NULL,
    command TEXT,
    root TEXT,
    verdict TEXT NOT NULL,
    score INTEGER NOT NULL,
    latency_ms INTEGER,
    receipt_sha256 TEXT,
    payload TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_receipts_created ON receipts(created_at DESC);
"""


def default_db_path() -> Path:
    return default_data_dir() / "receipts.db"


class ReceiptStore:
    def __init__(self, path: str | Path | None = None):
        self.path = Path(path) if path is not None else default_db_path()
        self.ledger = None  # optional AuditLedger; wired by app/CLI for hash-chained history
        self._lock = threading.Lock()
        self._mem_only = str(self.path) == ":memory:"
        self._shared: Optional[sqlite3.Connection] = None
        if self._mem_only:
            self._shared = sqlite3.connect(":memory:", check_same_thread=False)
            self._shared.row_factory = sqlite3.Row
            self._shared.executescript(_SCHEMA)
        else:
            self._init_disk()

    def _connect(self) -> sqlite3.Connection:
        if self._mem_only:
            assert self._shared is not None
            return self._shared
        self.path.parent.mkdir(parents=True, exist_ok=True)
        conn = sqlite3.connect(str(self.path), timeout=5.0)
        conn.row_factory = sqlite3.Row
        return conn

    def _init_disk(self) -> None:
        conn = self._connect()
        try:
            conn.executescript(_SCHEMA)
            conn.commit()
        finally:
            conn.close()

    def save(self, receipt: Receipt) -> None:
        root_label = receipt.root.label()
        payload = json.dumps(receipt.to_dict(), ensure_ascii=False)
        with self._lock:
            conn = self._connect()
            try:
                conn.execute(
                    """
                    INSERT OR REPLACE INTO receipts
                        (id, created_at, command, root, verdict, score, latency_ms, receipt_sha256, payload)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        receipt.id,
                        receipt.created_at,
                        receipt.command,
                        root_label,
                        receipt.verdict,
                        receipt.score,
                        receipt.latency_ms,
                        receipt.receipt_sha256,
                        payload,
                    ),
                )
                conn.commit()
            finally:
                if not self._mem_only:
                    conn.close()
        if self.ledger is not None:
            self.ledger.append(receipt)

    def _row_to_dict(self, row: sqlite3.Row) -> dict:
        data = json.loads(row["payload"])
        data["seq"] = row["seq"]
        return data

    def get(self, receipt_id: str) -> Optional[dict]:
        with self._lock:
            conn = self._connect()
            try:
                row = conn.execute("SELECT * FROM receipts WHERE id = ?", (receipt_id,)).fetchone()
                return self._row_to_dict(row) if row else None
            finally:
                if not self._mem_only:
                    conn.close()

    def list(self, limit: int = 50) -> list[dict]:
        limit = max(1, min(int(limit), 500))
        with self._lock:
            conn = self._connect()
            try:
                rows = conn.execute(
                    "SELECT * FROM receipts ORDER BY seq DESC LIMIT ?", (limit,)
                ).fetchall()
                return [self._row_to_dict(r) for r in rows]
            finally:
                if not self._mem_only:
                    conn.close()

    def all(self) -> list[dict]:
        with self._lock:
            conn = self._connect()
            try:
                rows = conn.execute("SELECT * FROM receipts ORDER BY seq ASC").fetchall()
                return [self._row_to_dict(r) for r in rows]
            finally:
                if not self._mem_only:
                    conn.close()

    def count(self) -> int:
        with self._lock:
            conn = self._connect()
            try:
                row = conn.execute("SELECT COUNT(*) AS c FROM receipts").fetchone()
                return int(row["c"]) if row else 0
            finally:
                if not self._mem_only:
                    conn.close()

    def verdict_counts(self) -> dict[str, int]:
        with self._lock:
            conn = self._connect()
            try:
                rows = conn.execute(
                    "SELECT verdict, COUNT(*) AS c FROM receipts GROUP BY verdict"
                ).fetchall()
                return {r["verdict"]: int(r["c"]) for r in rows}
            finally:
                if not self._mem_only:
                    conn.close()
