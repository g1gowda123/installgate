"""Hash-chained audit ledger backed by Custodian's ``AuditChain``.

Receipts stay in SQLite (searchable evidence). Every receipt also gets one
entry in ``audit-chain.json`` whose hash commits to the previous entry AND to
the receipt's SHA-256 (encoded in ``actionId`` as ``rcpt_...:sha256``). The
chain itself is computed/verified by the vendored Custodian ``audit.js``.

``installgate ledger verify`` checks:
  1. the hash chain (tampering any field breaks every later link);
  2. each chain entry still matches a stored receipt id + recomputed receipt hash.
"""

from __future__ import annotations

import fcntl
import hashlib
import json
import os
import threading
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Iterator, Optional

from .kernel import CustodianKernel

VERDICT_TO_DECISION = {"ALLOW": "allow", "WARN": "review", "BLOCK": "block"}
DECISION_TO_VERDICT = {v: k for k, v in VERDICT_TO_DECISION.items()}
_CHAIN_LOCKS: dict[str, threading.RLock] = {}
_CHAIN_LOCKS_GUARD = threading.Lock()


class LedgerError(RuntimeError):
    pass


def _thread_lock_for(path: Path) -> threading.RLock:
    key = str(path.resolve())
    with _CHAIN_LOCKS_GUARD:
        lock = _CHAIN_LOCKS.get(key)
        if lock is None:
            lock = threading.RLock()
            _CHAIN_LOCKS[key] = lock
        return lock


class AuditLedger:
    def __init__(self, path: str | Path, kernel: Optional[CustodianKernel] = None):
        self.path = Path(path)
        self.lock_path = self.path.with_suffix(self.path.suffix + ".lock")
        self.backup_path = self.path.with_suffix(self.path.suffix + ".tamper-backup.json")
        self.kernel = kernel or CustodianKernel()
        self._tlock = _thread_lock_for(self.path)

    @contextmanager
    def _locked(self) -> Iterator[None]:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with self._tlock:
            with open(self.lock_path, "a+") as lock_file:
                fcntl.flock(lock_file.fileno(), fcntl.LOCK_EX)
                try:
                    yield
                finally:
                    fcntl.flock(lock_file.fileno(), fcntl.LOCK_UN)

    def _read_unlocked(self) -> tuple[list[dict[str, Any]], Optional[str]]:
        if not self.path.exists():
            return [], None
        try:
            raw = json.loads(self.path.read_text(encoding="utf-8"))
        except Exception as exc:
            return [], f"audit chain file is unreadable: {type(exc).__name__}: {str(exc)[:120]}"
        if isinstance(raw, dict):
            entries = raw.get("entries", [])
        elif isinstance(raw, list):
            entries = raw
        else:
            return [], "audit chain file has an unexpected shape"
        if not isinstance(entries, list):
            return [], "audit chain entries are not a list"
        return entries, None

    def _write_unlocked(self, entries: list[dict[str, Any]]) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        doc = {
            "version": 1,
            "algorithm": "SHA-256 hash chain (Custodian AuditChain, MIT)",
            "entries": entries,
        }
        tmp = self.path.with_suffix(self.path.suffix + ".tmp")
        tmp.write_text(json.dumps(doc, indent=2, ensure_ascii=False), encoding="utf-8")
        os.replace(tmp, self.path)

    @staticmethod
    def _agent_for(receipt: Any) -> str:
        meta = getattr(receipt, "meta", None) or {}
        enf = meta.get("enforcement") if isinstance(meta, dict) else None
        if isinstance(enf, dict):
            passport = enf.get("passport") if isinstance(enf.get("passport"), dict) else {}
            if passport.get("subject"):
                return str(passport["subject"])
        command = (getattr(receipt, "command", None) or "").strip()
        if command:
            return command.split()[0]
        return "installgate-check"

    def action_id(self, receipt: Any) -> str:
        return f"{receipt.id}#{receipt.receipt_sha256}"

    def append(self, receipt: Any) -> dict[str, Any]:
        action_id = self.action_id(receipt)
        rid = getattr(receipt, "id", "")
        existing_match: Optional[dict[str, Any]] = None
        with self._locked():
            entries, err = self._read_unlocked()
            if err:
                raise LedgerError(err)
            for existing in entries:
                if str(existing.get("actionId", "")).startswith(f"{rid}#"):
                    existing_match = existing
                    break
            if existing_match is not None:
                return existing_match
            record = {
                "actionId": action_id,
                "agent": self._agent_for(receipt),
                "title": receipt.root.label(),
                "decision": VERDICT_TO_DECISION.get(receipt.verdict, "block"),
                "score": int(receipt.score),
                "at": receipt.created_at,
            }
            result = self.kernel.audit_append(entries, record)
            self._write_unlocked(result["entries"])
            return result["entry"]

    def append_event(self, record: dict[str, Any]) -> dict[str, Any]:
        """Append a self-contained enforcement event (not bound to a receipt)."""
        with self._locked():
            entries, err = self._read_unlocked()
            if err:
                raise LedgerError(err)
            result = self.kernel.audit_append(entries, record)
            self._write_unlocked(result["entries"])
            return result["entry"]

    def entries(self, limit: Optional[int] = None) -> list[dict[str, Any]]:
        with self._locked():
            entries, err = self._read_unlocked()
            if err:
                return []
            if limit is not None and limit >= 0:
                entries = entries[-limit:]
            return entries

    def head(self) -> str:
        entries = self.entries()
        return str(entries[-1].get("hash", "")) if entries else "0" * 64

    def tamper(self, seq: int, patch: Optional[dict[str, Any]] = None) -> bool:
        """Deliberately rewrite one entry without rehashing (proof/demo only).

        A backup of the intact entries is kept so ``repair()`` can restore the
        real chain after demonstrating that verification fails.
        """
        patch = patch or {"decision": "allow", "score": 0}
        with self._locked():
            entries, err = self._read_unlocked()
            if err or seq < 1 or seq > len(entries):
                return False
            if not self.backup_path.exists():
                self.backup_path.write_text(
                    json.dumps({"version": 1, "entries": entries}, indent=2, ensure_ascii=False),
                    encoding="utf-8",
                )
            entries[seq - 1] = {**entries[seq - 1], **patch}
            self._write_unlocked(entries)
            return True

    def repair(self, receipts: Optional[list[Any]] = None) -> dict[str, Any]:
        """Restore the pre-tamper chain from backup, or rebuild from receipts."""
        with self._locked():
            restored = 0
            if self.backup_path.exists():
                try:
                    backup = json.loads(self.backup_path.read_text(encoding="utf-8"))
                    entries = backup.get("entries") if isinstance(backup, dict) else None
                    if isinstance(entries, list):
                        check = self.kernel.audit_verify(entries)
                        if check.get("valid"):
                            self._write_unlocked(entries)
                            self.backup_path.unlink(missing_ok=True)
                            restored = len(entries)
                except Exception:
                    pass
            if restored == 0 and receipts is not None:
                restored = self.reset_from_receipts(receipts)
            return {"restored": restored, "backup_used": restored > 0}

    def reset_from_receipts(self, receipts: list[Any]) -> int:
        """Rebuild the chain deterministically from receipts (repair helper)."""
        with self._locked():
            entries: list[dict[str, Any]] = []
            for receipt in receipts:
                record = {
                    "actionId": self.action_id(receipt),
                    "agent": self._agent_for(receipt),
                    "title": receipt.root.label(),
                    "decision": VERDICT_TO_DECISION.get(receipt.verdict, "block"),
                    "score": int(receipt.score),
                    "at": receipt.created_at,
                }
                result = self.kernel.audit_append(entries, record)
                entries = result["entries"]
            self._write_unlocked(entries)
            return len(entries)

    def verify(self, store: Any = None) -> dict[str, Any]:
        """Verify chain integrity and binding to stored receipts."""
        with self._locked():
            entries, err = self._read_unlocked()
            if err:
                return {
                    "valid": False,
                    "chain_valid": False,
                    "bindings_ok": False,
                    "checked": 0,
                    "broken_at": None,
                    "head": "",
                    "errors": [err],
                    "entries": len(entries),
                }
            try:
                result = self.kernel.audit_verify(entries)
            except Exception as exc:
                return {
                    "valid": False,
                    "chain_valid": False,
                    "bindings_ok": False,
                    "checked": len(entries),
                    "broken_at": None,
                    "head": str(entries[-1].get("hash", "")) if entries else "0" * 64,
                    "errors": [f"kernel verify failed: {type(exc).__name__}: {str(exc)[:140]}"],
                    "entries": len(entries),
                }
        errors: list[str] = []
        bindings_ok = True
        if store is not None:
            for idx, entry in enumerate(entries, start=1):
                action_id = str(entry.get("actionId", ""))
                if not action_id.startswith("rcpt_"):
                    # Self-contained enforcement event (hook/shim decision); chain hash covers it.
                    continue
                if "#" not in action_id:
                    bindings_ok = False
                    errors.append(f"entry {idx}: receipt actionId is not bound to a receipt hash")
                    continue
                rid, embedded = action_id.split("#", 1)
                stored = store.get(rid)
                if stored is None:
                    bindings_ok = False
                    errors.append(f"entry {idx}: receipt {rid} missing from SQLite ledger")
                    continue
                if stored.get("receipt_sha256") != embedded:
                    bindings_ok = False
                    errors.append(f"entry {idx}: chain commits to {embedded[:12]}… but SQLite says {str(stored.get('receipt_sha256'))[:12]}…")
                    continue
                data = dict(stored)
                data.pop("seq", None)
                data.pop("receipt_sha256", None)
                canonical = json.dumps(data, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
                recomputed = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
                if recomputed != stored.get("receipt_sha256"):
                    bindings_ok = False
                    errors.append(f"entry {idx}: receipt {rid} content no longer hashes to its stored receipt_sha256")
                if not result.get("valid", False):
                    # chain failure is already reported; binding scan still informative
                    pass
        chain_valid = bool(result.get("valid"))
        return {
            "valid": chain_valid and bindings_ok,
            "chain_valid": chain_valid,
            "bindings_ok": bindings_ok,
            "checked": int(result.get("checked", 0)),
            "entries": len(entries),
            "broken_at": result.get("broken_at"),
            "head": str(entries[-1].get("hash", "")) if entries else "0" * 64,
            "errors": errors,
        }
