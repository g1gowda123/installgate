"""One-time signed approval tickets bound to package name/version/artifact SHA-256.

An approval is an explicit human act. It is *not* a way to grant new authority:
it only releases a held/blocked install for the exact scanned bytes once. The
ticket is signed with the owner key through Custodian's ECDSA helpers and is
consumed atomically, so replaying it fails.

Inalienable findings (known malware advisories, prompt injection, archive
escape / digest mismatch, statically detected code execution/exfiltration)
cannot be approved at all.
"""

from __future__ import annotations

import fcntl
import json
import os
import re
import secrets
import threading
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Iterator, Optional

from .kernel import CustodianKernel
from .passports import PassportManager
from .paths import default_data_dir

INALIENABLE_CODES = frozenset(
    {
        "MALICIOUS_ADVISORY",
        "PACKAGE_NOT_FOUND",
        "AGENT_PROMPT_INJECTION",
        "ARTIFACT_PATH_TRAVERSAL",
        "ARTIFACT_DIGEST_MISMATCH",
        "ARTIFACT_OBFUSCATED_EXEC",
        "ARTIFACT_PTH_EXEC",
        "ARTIFACT_SECURITY_HOLD",
        "ARTIFACT_SUBPROCESS_EXFIL",
        "ARTIFACT_SECRET_EXFIL",
        "ARTIFACT_EXFIL_ENDPOINT",
        "ARTIFACT_REMOTE_CODE_EXEC",
        "ARTIFACT_DOWNLOAD_EXEC",
        "ARTIFACT_REVERSE_SHELL",
        "ARTIFACT_STEALER_DEPENDENCIES",
    }
)

# Artifact findings that confirm code execution / exfiltration in package bytes.
INALIENABLE_ARTIFACT_CODES = frozenset(
    {
        "ARTIFACT_EXFILTRATION",
        "ARTIFACT_OBFUSCATED_EXEC",
        "ARTIFACT_PTH_EXEC",
        "ARTIFACT_SUBPROCESS_EXFIL",
        "ARTIFACT_SECRET_EXFIL",
        "ARTIFACT_EXFIL_ENDPOINT",
        "ARTIFACT_REMOTE_CODE_EXEC",
        "ARTIFACT_DOWNLOAD_EXEC",
        "ARTIFACT_REVERSE_SHELL",
        "ARTIFACT_STEALER_DEPENDENCIES",
        "ARTIFACT_DIGEST_MISMATCH",
        "ARTIFACT_PATH_TRAVERSAL",
    }
)


class ApprovalError(ValueError):
    """Raised when an approval cannot be issued or verified."""


def _iso(now: Optional[datetime] = None) -> str:
    dt = now or datetime.now(timezone.utc)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


def _parse_iso(value: Optional[str]) -> Optional[datetime]:
    if not value:
        return None
    try:
        text = str(value).strip()
        if text.endswith("Z"):
            text = text[:-1] + "+00:00"
        dt = datetime.fromisoformat(text)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc)
    except Exception:
        return None


def _atomic_write(path: Path, doc: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + f".tmp.{os.getpid()}")
    tmp.write_text(json.dumps(doc, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    os.replace(tmp, path)


def _signal_dicts(receipt: dict[str, Any]) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for sig in receipt.get("signals") or []:
        if isinstance(sig, dict):
            out.append(sig)
    artifact = receipt.get("artifact") if isinstance(receipt.get("artifact"), dict) else {}
    for finding in artifact.get("findings") or []:
        if isinstance(finding, dict):
            out.append(finding)
    return out


def approval_eligibility(receipt: dict[str, Any]) -> dict[str, Any]:
    """Return whether a scan receipt can be approved (and why not if not)."""
    verdict = str(receipt.get("verdict") or "").upper()
    artifact = receipt.get("artifact") if isinstance(receipt.get("artifact"), dict) else {}
    artifact_sha = str(artifact.get("sha256") or "")
    root = receipt.get("root") if isinstance(receipt.get("root"), dict) else {}
    version = str(root.get("version") or "")
    signals = _signal_dicts(receipt)
    inalienable: list[str] = []
    for sig in signals:
        code = str(sig.get("code") or "")
        if code in INALIENABLE_CODES or code in INALIENABLE_ARTIFACT_CODES:
            if code not in inalienable:
                inalienable.append(code)
    if inalienable:
        return {
            "eligible": False,
            "needed": verdict in {"WARN", "BLOCK"},
            "reason": "Inalienable finding(s) cannot be overridden by a one-time approval: " + ", ".join(inalienable),
            "inalienable_codes": inalienable,
            "artifact_sha256": artifact_sha,
        }
    if verdict not in {"WARN", "BLOCK"}:
        return {
            "eligible": False,
            "needed": False,
            "reason": "Scan already ALLOWed; no approval is needed.",
            "inalienable_codes": [],
            "artifact_sha256": artifact_sha,
        }
    if not artifact.get("available") or not artifact_sha:
        return {
            "eligible": False,
            "needed": True,
            "reason": "No inspected artifact SHA-256 is available to bind the approval to.",
            "inalienable_codes": [],
            "artifact_sha256": artifact_sha,
        }
    if not root.get("name") or not root.get("ecosystem"):
        return {
            "eligible": False,
            "needed": True,
            "reason": "Receipt has no package identity to bind the approval to.",
            "inalienable_codes": [],
            "artifact_sha256": artifact_sha,
        }
    if not version:
        return {
            "eligible": False,
            "needed": True,
            "reason": "Resolved package version is unknown; an approval must bind an exact version.",
            "inalienable_codes": [],
            "artifact_sha256": artifact_sha,
        }
    return {
        "eligible": True,
        "needed": True,
        "reason": "Eligible for a one-time signed approval bound to exact version + artifact SHA-256.",
        "inalienable_codes": [],
        "artifact_sha256": artifact_sha,
    }


class ApprovalManager:
    def __init__(
        self,
        data_dir: Optional[str | Path] = None,
        *,
        kernel: Optional[CustodianKernel] = None,
        passports: Optional[PassportManager] = None,
    ):
        self.dir = Path(data_dir).expanduser().resolve() if data_dir is not None else default_data_dir()
        self.ticket_dir = self.dir / "approvals"
        self.lock_path = self.dir / "approvals.lock"
        self.kernel = kernel or CustodianKernel()
        self.passports = passports or PassportManager(self.dir, kernel=self.kernel)
        self._tlock = threading.RLock()

    @contextmanager
    def _locked(self) -> Iterator[None]:
        self.dir.mkdir(parents=True, exist_ok=True)
        with self._tlock:
            with open(self.lock_path, "a+") as lock_file:
                fcntl.flock(lock_file.fileno(), fcntl.LOCK_EX)
                try:
                    yield
                finally:
                    fcntl.flock(lock_file.fileno(), fcntl.LOCK_UN)

    def _path(self, ticket_id: str) -> Path:
        safe = re.sub(r"[^A-Za-z0-9._-]", "_", str(ticket_id))
        return self.ticket_dir / f"{safe}.json"

    def _load_path(self, path: Path) -> Optional[dict[str, Any]]:
        try:
            doc = json.loads(path.read_text(encoding="utf-8"))
            return doc if isinstance(doc, dict) else None
        except Exception:
            return None

    def list(self) -> list[dict[str, Any]]:
        if not self.ticket_dir.exists():
            return []
        out: list[dict[str, Any]] = []
        for path in sorted(self.ticket_dir.glob("*.json")):
            record = self._load_path(path)
            if not record:
                continue
            payload = record.get("payload") or {}
            out.append(
                {
                    "id": record.get("id"),
                    "status": record.get("status", "issued"),
                    "ecosystem": payload.get("ecosystem"),
                    "name": payload.get("name"),
                    "version": payload.get("version"),
                    "package": payload.get("package"),
                    "artifact_sha256": payload.get("artifactSha256"),
                    "receipt_id": payload.get("receiptId"),
                    "receipt_sha256": payload.get("receiptSha256"),
                    "issued_at": record.get("issued_at"),
                    "expires_at": record.get("expires_at"),
                    "consumed_at": record.get("consumed_at"),
                    "consumed_by": record.get("consumed_by"),
                    "revoked_at": record.get("revoked_at"),
                    "reason": payload.get("reason"),
                    "subject": payload.get("subject"),
                    "ticket_sha256": record.get("ticket_sha256"),
                    "key_id": record.get("key_id"),
                    "file": str(path),
                }
            )
        out.sort(key=lambda item: (str(item.get("issued_at") or ""), str(item.get("id") or "")), reverse=True)
        return out

    def get(self, ticket_id: str) -> dict[str, Any]:
        path = self._path(ticket_id)
        if not path.exists():
            raise ApprovalError(f"approval ticket not found: {ticket_id}")
        record = self._load_path(path)
        if not record:
            raise ApprovalError("approval ticket file is unreadable")
        return record

    def issue(
        self,
        receipt: dict[str, Any],
        *,
        reason: str = "",
        ttl_minutes: int = 10,
        subject: str = "owner",
        now: Optional[datetime] = None,
    ) -> dict[str, Any]:
        eligibility = approval_eligibility(receipt)
        if not eligibility["eligible"]:
            raise ApprovalError(eligibility["reason"])
        try:
            ttl = int(ttl_minutes)
        except (TypeError, ValueError) as exc:
            raise ApprovalError("ttl_minutes must be an integer") from exc
        if ttl < 1 or ttl > 24 * 60:
            raise ApprovalError("ttl_minutes must be in 1..1440")
        now_dt = now or datetime.now(timezone.utc)
        if now_dt.tzinfo is None:
            now_dt = now_dt.replace(tzinfo=timezone.utc)
        now_iso = _iso(now_dt)
        expires_iso = _iso(now_dt + timedelta(minutes=ttl))
        root = receipt.get("root") or {}
        artifact = receipt.get("artifact") or {}
        eco = str(root.get("ecosystem") or "").lower()
        name = str(root.get("name") or "")
        version = str(root.get("version") or "")
        artifact_sha = str(artifact.get("sha256") or "")
        ticket_id = "apr_" + secrets.token_hex(6)
        payload = {
            "kind": "install-approval",
            "id": ticket_id,
            "issuedAt": now_iso,
            "expiresAt": expires_iso,
            "subject": str(subject or "owner")[:80],
            "ecosystem": eco,
            "name": name,
            "version": version,
            "package": f"{eco}:{name}@{version}",
            "artifactSha256": artifact_sha,
            "artifactFilename": str(artifact.get("filename") or ""),
            "receiptId": str(receipt.get("id") or ""),
            "receiptSha256": str(receipt.get("receipt_sha256") or ""),
            "policyVersion": str(receipt.get("policy_version") or ""),
            "reason": str(reason or "")[:400],
        }
        owner = self.passports.owner_key(create=True)
        signed = self.kernel.ticket_issue(owner, payload, now=now_iso)
        ticket = signed["ticket"]
        record = {
            "id": ticket_id,
            "ticket": ticket,
            "payload": payload,
            "ticket_sha256": ticket["ticket_sha256"],
            "key_id": ticket["keyId"],
            "status": "issued",
            "issued_at": now_iso,
            "expires_at": expires_iso,
            "consumed_at": None,
            "consumed_by": None,
            "revoked_at": None,
        }
        with self._locked():
            _atomic_write(self._path(ticket_id), record)
        return record

    def verify(self, ticket: dict[str, Any], *, now: Optional[datetime] = None) -> dict[str, Any]:
        owner = self.passports.owner_key(create=True)
        result = self.kernel.ticket_verify(ticket, expected_key_id=owner["keyId"], now=_iso(now))
        return {
            "valid": bool(result.get("valid")),
            "reason": str(result.get("reason") or ""),
            "payload": result.get("payload"),
            "key_id": ticket.get("keyId") or "",
            "expected_key_id": owner["keyId"],
            "sha256": result.get("sha256") or "",
            "ticket_sha256": ticket.get("ticket_sha256") or "",
        }

    def verify_all(self, *, now: Optional[datetime] = None) -> dict[str, Any]:
        checked = 0
        invalid: list[dict[str, Any]] = []
        for path in sorted(self.ticket_dir.glob("*.json")) if self.ticket_dir.exists() else []:
            record = self._load_path(path)
            if not record:
                invalid.append({"file": path.name, "reason": "unreadable ticket file"})
                continue
            checked += 1
            result = self.verify(record.get("ticket") or {}, now=now)
            sig_ok = result["valid"] or (record.get("status") == "consumed" and "expired" in result["reason"].lower())
            # Expired consumed tickets are still authentic signatures; verifyPassport reports expiry.
            if not result["valid"]:
                # Check signature ignoring expiry: re-verify at issue time if expired.
                payload = record.get("payload") or {}
                issued = _parse_iso(payload.get("issuedAt")) or _parse_iso(record.get("issued_at"))
                retry = self.verify(record.get("ticket") or {}, now=issued) if issued else result
                if retry.get("valid"):
                    sig_ok = True
                    result = retry
            if not sig_ok:
                invalid.append(
                    {
                        "id": record.get("id"),
                        "file": path.name,
                        "reason": result.get("reason") or "signature invalid",
                    }
                )
        return {
            "valid": len(invalid) == 0,
            "checked": checked,
            "invalid": invalid,
            "issued": len(self.list()),
        }

    def _diagnose(
        self,
        records: list[dict[str, Any]],
        *,
        ecosystem: str,
        name: str,
        version: str,
        artifact_sha256: str,
        now: datetime,
    ) -> tuple[Optional[dict[str, Any]], str]:
        """Find a matching valid ticket or explain why none matched."""
        matches_pkg: list[dict[str, Any]] = []
        for record in records:
            payload = record.get("payload") or {}
            if (
                str(payload.get("ecosystem") or "").lower() == ecosystem.lower()
                and str(payload.get("name") or "").lower() == name.lower()
                and str(payload.get("version") or "") == str(version)
            ):
                matches_pkg.append(record)
        if not matches_pkg:
            return None, "no one-time approval on file for this package/version"
        expired = consumed = revoked = hash_mismatch = 0
        eligible: list[dict[str, Any]] = []
        for record in matches_pkg:
            payload = record.get("payload") or {}
            status = str(record.get("status") or "issued")
            if status == "revoked" or record.get("revoked_at"):
                revoked += 1
                continue
            if status == "consumed" or record.get("consumed_at"):
                consumed += 1
                continue
            verified = self.verify(record.get("ticket") or {}, now=now)
            if not verified["valid"]:
                if "expired" in verified["reason"].lower():
                    expired += 1
                continue
            if str(payload.get("artifactSha256") or "").lower() != artifact_sha256.lower():
                hash_mismatch += 1
                continue
            eligible.append(record)
        if eligible:
            eligible.sort(key=lambda r: (str(r.get("expires_at") or ""), str(r.get("issued_at") or ""), str(r.get("id") or "")))
            return eligible[0], ""
        if hash_mismatch:
            return None, "approval exists for this name/version, but its bound artifact SHA-256 does not match the scanned bytes"
        if consumed:
            return None, "one-time approval for this package/version was already consumed"
        if expired:
            return None, "approval for this package/version has expired"
        if revoked:
            return None, "approval for this package/version was revoked"
        return None, "no valid one-time approval matches this exact package/version/artifact SHA-256"

    def match(
        self,
        *,
        ecosystem: str,
        name: str,
        version: Optional[str],
        artifact_sha256: Optional[str],
        now: Optional[datetime] = None,
        consume: bool = False,
        agent: str = "",
    ) -> dict[str, Any]:
        """Look up (and optionally atomically consume) a matching ticket."""
        if not version or not artifact_sha256:
            return {
                "ok": False,
                "available": False,
                "consumed": False,
                "reason": "approval requires an exact version and inspected artifact SHA-256",
            }
        now_dt = now or datetime.now(timezone.utc)
        if now_dt.tzinfo is None:
            now_dt = now_dt.replace(tzinfo=timezone.utc)
        with self._locked():
            records: list[dict[str, Any]] = []
            if self.ticket_dir.exists():
                for path in sorted(self.ticket_dir.glob("*.json")):
                    record = self._load_path(path)
                    if record:
                        records.append(record)
            record, why = self._diagnose(
                records,
                ecosystem=ecosystem,
                name=name,
                version=version,
                artifact_sha256=artifact_sha256,
                now=now_dt,
            )
            if record is None:
                return {"ok": False, "available": False, "consumed": False, "reason": why}
            payload = record.get("payload") or {}
            if consume:
                record["status"] = "consumed"
                record["consumed_at"] = _iso(now_dt)
                record["consumed_by"] = agent or "installgate"
                _atomic_write(self._path(record["id"]), record)
                return {
                    "ok": True,
                    "available": True,
                    "consumed": True,
                    "ticket_id": record["id"],
                    "payload": payload,
                    "ticket_sha256": record.get("ticket_sha256"),
                    "expires_at": record.get("expires_at"),
                    "reason": "One-time approval consumed for exact package/version/artifact SHA-256.",
                }
            return {
                "ok": True,
                "available": True,
                "consumed": False,
                "ticket_id": record["id"],
                "payload": payload,
                "ticket_sha256": record.get("ticket_sha256"),
                "expires_at": record.get("expires_at"),
                "reason": "Valid one-time approval is on file (not consumed by this dry-run).",
            }

    def revoke(self, ticket_id: str, *, now: Optional[datetime] = None) -> dict[str, Any]:
        with self._locked():
            record = self.get(ticket_id)
            if record.get("status") == "consumed":
                raise ApprovalError("cannot revoke an already consumed approval")
            record["status"] = "revoked"
            record["revoked_at"] = _iso(now)
            _atomic_write(self._path(ticket_id), record)
            return {"id": ticket_id, "status": "revoked", "revoked_at": record["revoked_at"]}

    def revoke_all(self) -> int:
        count = 0
        for item in self.list():
            if item["status"] == "issued":
                try:
                    self.revoke(str(item["id"]))
                    count += 1
                except ApprovalError:
                    pass
        return count
