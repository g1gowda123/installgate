"""Signed Install Passports backed by the vendored Custodian engine.

A passport is an ECDSA P-256 signed grant (Custodian ``capabilities.js``) scoped
to:

  * ecosystems (pypi / npm)
  * package patterns (``*``, ``pypi:*``, ``pypi:requests``, ``npm:@scope/*``)
  * dependency depth / node caps
  * whether lifecycle install scripts / build hooks are permitted
  * TTL, optional daily count, delegability

Child passports are produced with Custodian's monotonic ``attenuate``: they can
only narrow the parent. Verification pins the owner key id and also checks
scope constraints. A local revocation list lets the owner revoke a passport
without rewriting its signed payload.
"""

from __future__ import annotations

import fnmatch
import json
import os
import re
import secrets
import threading
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Optional

from .kernel import CustodianKernel, KernelError
from .paths import default_data_dir

ECOSYSTEMS = ("pypi", "npm")
_PATTERN_RE = re.compile(
    r"^(?:\*|(?:pypi|npm)(?::(?:\*|@?[a-z0-9][a-z0-9._/*-]*))?)$",
    re.IGNORECASE,
)


class PassportError(ValueError):
    """Raised when a passport cannot be issued, loaded or verified."""


def _iso(now: Optional[datetime]) -> str:
    dt = now or datetime.now(timezone.utc)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


def _atomic_write(path: Path, doc: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + f".tmp.{os.getpid()}")
    tmp.write_text(json.dumps(doc, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    os.replace(tmp, path)


def validate_package_patterns(packages: Any) -> list[str]:
    if not isinstance(packages, list) or not packages:
        raise PassportError("packages scope must be a non-empty list")
    out: list[str] = []
    for raw in packages:
        pattern = str(raw).strip().lower()
        if not pattern or not _PATTERN_RE.match(pattern):
            raise PassportError(
                f"invalid package pattern {raw!r} (use *, pypi:*, pypi:requests, npm:@scope/*)"
            )
        if pattern not in out:
            out.append(pattern)
    return out


def normalise_spec(spec: dict[str, Any]) -> dict[str, Any]:
    if not isinstance(spec, dict):
        raise PassportError("passport spec must be an object")
    raw_ecosystems = spec.get("ecosystems") or list(ECOSYSTEMS)
    if isinstance(raw_ecosystems, str):
        raw_ecosystems = [part for part in raw_ecosystems.split(",") if part.strip()]
    ecosystems: list[str] = []
    for raw in raw_ecosystems:
        eco = str(raw).strip().lower()
        if eco not in ECOSYSTEMS:
            raise PassportError(f"unsupported ecosystem {raw!r}; expected pypi or npm")
        if eco not in ecosystems:
            ecosystems.append(eco)
    if not ecosystems:
        raise PassportError("passport needs at least one ecosystem")
    ecosystems.sort()

    raw_packages = spec.get("packages")
    if raw_packages is None:
        raw_packages = [f"{eco}:*" for eco in ecosystems]
    if isinstance(raw_packages, str):
        raw_packages = [part.strip() for part in raw_packages.split(",") if part.strip()]
    packages = validate_package_patterns(raw_packages)
    for pattern in packages:
        if pattern == "*" or pattern in ECOSYSTEMS or pattern.startswith("*:*"):
            continue
        prefix = pattern.split(":", 1)[0]
        if prefix not in ecosystems:
            raise PassportError(
                f"package pattern {pattern!r} names ecosystem {prefix!r}, which is not in the passport ecosystems {ecosystems}"
            )

    def _int(name: str, default: int, lo: int, hi: int) -> int:
        raw = spec.get(name, default)
        try:
            value = int(raw)
        except (TypeError, ValueError) as exc:
            raise PassportError(f"{name} must be an integer") from exc
        if value < lo or value > hi:
            raise PassportError(f"{name} must be in {lo}..{hi}")
        return value

    ttl = spec.get("ttl_minutes", spec.get("ttlMinutes", 120))
    try:
        ttl_value = int(ttl)
    except (TypeError, ValueError) as exc:
        raise PassportError("ttl_minutes must be an integer") from exc
    if ttl_value < 1 or ttl_value > 60 * 24 * 30:
        raise PassportError("ttl_minutes must be in 1..43200")

    normalised: dict[str, Any] = {
        "subject": str(spec.get("subject") or spec.get("agent") or "coding-agent").strip()[:80] or "coding-agent",
        "ecosystems": ecosystems,
        "packages": packages,
        "max_depth": _int("max_depth", 2, 0, 8),
        "max_nodes": _int("max_nodes", 25, 1, 100),
        "allow_install_scripts": bool(spec.get("allow_install_scripts", False)),
        "allow_build_hooks": bool(spec.get("allow_build_hooks", False)),
        "ttl_minutes": ttl_value,
        "delegable": bool(spec.get("delegable", False)),
    }
    max_per_day = spec.get("max_per_day", spec.get("maxPerDay"))
    if max_per_day is not None:
        try:
            mpd = int(max_per_day)
        except (TypeError, ValueError) as exc:
            raise PassportError("max_per_day must be an integer") from exc
        if mpd < 1:
            raise PassportError("max_per_day must be positive")
        normalised["max_per_day"] = mpd
    return normalised


class PassportManager:
    def __init__(
        self,
        data_dir: Optional[str | Path] = None,
        kernel: Optional[CustodianKernel] = None,
    ):
        self.dir = Path(data_dir).expanduser().resolve() if data_dir is not None else default_data_dir()
        self.passport_dir = self.dir / "passports"
        self.owner_path = self.dir / "owner-key.json"
        self.active_path = self.dir / "active-passport.json"
        self.revoked_path = self.dir / "revoked-passports.json"
        self.kernel = kernel or CustodianKernel()
        self._lock = threading.RLock()

    # ------------------------------------------------------------------ keys
    def owner_key(self, create: bool = True) -> dict[str, Any]:
        with self._lock:
            if self.owner_path.exists():
                try:
                    key = json.loads(self.owner_path.read_text(encoding="utf-8"))
                    if key.get("privateKeyJwk") and key.get("publicKeyJwk") and key.get("keyId"):
                        return key
                except Exception as exc:
                    raise PassportError(f"owner key file is unreadable: {type(exc).__name__}") from exc
            if not create:
                raise PassportError(
                    "no owner signing key yet; issue a passport or run `installgate keygen` first"
                )
            if not self.kernel.available():
                raise PassportError("Node.js is required for the vendored Custodian engine (Node >= 20)")
            key = self.kernel.keygen()
            key["createdAt"] = _iso(None)
            _atomic_write(self.owner_path, key)
            try:
                os.chmod(self.owner_path, 0o600)
            except OSError:
                pass
            return key

    def keygen(self) -> dict[str, Any]:
        return self.owner_key(create=True)

    def public_key_info(self) -> dict[str, Any]:
        key = self.owner_key(create=False)
        return {"keyId": key["keyId"], "publicKeyJwk": key["publicKeyJwk"], "createdAt": key.get("createdAt")}

    # ------------------------------------------------------------- revocation
    def _revoked_ids(self) -> list[str]:
        if not self.revoked_path.exists():
            return []
        try:
            raw = json.loads(self.revoked_path.read_text(encoding="utf-8"))
            return [str(item) for item in raw.get("revoked", [])]
        except Exception:
            return []

    def revoke(self, passport_id: str) -> dict[str, Any]:
        with self._lock:
            ids = set(self._revoked_ids())
            ids.add(str(passport_id))
            _atomic_write(self.revoked_path, {"revoked": sorted(ids)})
            return {"revoked": sorted(ids)}

    # ---------------------------------------------------------------- storage
    def _record_path(self, passport_id: str) -> Path:
        safe = re.sub(r"[^A-Za-z0-9._-]", "_", str(passport_id))
        return self.passport_dir / f"{safe}.json"

    def _save_record(self, record: dict[str, Any]) -> dict[str, Any]:
        _atomic_write(self._record_path(record["id"]), record)
        return record

    def get(self, ref: str) -> dict[str, Any]:
        ref = str(ref).strip()
        if not ref:
            raise PassportError("passport id is required")
        candidate = Path(ref).expanduser()
        path: Optional[Path] = None
        if candidate.exists() and candidate.is_file():
            path = candidate
        else:
            guess = self._record_path(ref)
            if guess.exists():
                path = guess
            elif ref.endswith(".json") and candidate.exists():
                path = candidate
        if path is None:
            raise PassportError(f"passport not found: {ref}")
        try:
            record = json.loads(path.read_text(encoding="utf-8"))
        except Exception as exc:
            raise PassportError(f"passport file is unreadable: {type(exc).__name__}") from exc
        if isinstance(record, dict) and "passport" not in record and record.get("payload") and record.get("signature"):
            # A bare signed envelope was passed; wrap it.
            record = {
                "id": str(record.get("payload", {}).get("id") or ref),
                "subject": str(record.get("payload", {}).get("subject") or "coding-agent"),
                "scope": self._scope_from_payload(record.get("payload", {})),
                "passport": record,
                "created_at": _iso(None),
            }
        if not isinstance(record, dict) or "passport" not in record:
            raise PassportError("passport record has an unexpected shape")
        return record

    @staticmethod
    def _scope_from_payload(payload: dict[str, Any]) -> dict[str, Any]:
        scope = payload.get("installScope") if isinstance(payload.get("installScope"), dict) else {}
        caps = payload.get("capabilities") or []
        cap = caps[0] if caps and isinstance(caps[0], dict) else {}
        return {
            "ecosystems": list(scope.get("ecosystems") or cap.get("categories") or []),
            "packages": list(scope.get("packages") or ["*"]),
            "max_depth": int(scope.get("maxDepth", 2)),
            "max_nodes": int(scope.get("maxNodes", 25)),
            "allow_install_scripts": bool(scope.get("allowInstallScripts", False)),
            "allow_build_hooks": bool(scope.get("allowBuildHooks", False)),
        }

    def list(self) -> list[dict[str, Any]]:
        if not self.passport_dir.exists():
            return []
        out: list[dict[str, Any]] = []
        for path in sorted(self.passport_dir.glob("*.json")):
            try:
                record = json.loads(path.read_text(encoding="utf-8"))
                payload = record.get("passport", {}).get("payload", {})
                out.append(
                    {
                        "id": record.get("id"),
                        "subject": record.get("subject"),
                        "scope": record.get("scope"),
                        "created_at": record.get("created_at"),
                        "parent_id": record.get("parent_id"),
                        "passport_sha256": record.get("passport_sha256") or record.get("passport", {}).get("passport_sha256", ""),
                        "key_id": record.get("key_id") or record.get("passport", {}).get("keyId", ""),
                        "expires_at": payload.get("expiresAt"),
                        "delegable": bool(payload.get("delegable", False)),
                        "revoked": str(record.get("id")) in self._revoked_ids(),
                    }
                )
            except Exception:
                continue
        out.sort(key=lambda item: (str(item.get("created_at") or ""), str(item.get("id") or "")), reverse=True)
        return out

    # ------------------------------------------------------------------ issue
    def issue(self, spec: dict[str, Any], *, now: Optional[datetime] = None, use: bool = False) -> dict[str, Any]:
        normalised = normalise_spec(spec)
        owner = self.owner_key(create=True)
        passport_id = "ppt_" + secrets.token_hex(6)
        kernel_spec = {
            **normalised,
            "id": passport_id,
        }
        now_iso = _iso(now)
        result = self.kernel.passport_issue(owner, kernel_spec, now=now_iso)
        passport = result["passport"]
        payload = passport.get("payload", {})
        record = {
            "id": passport_id,
            "subject": normalised["subject"],
            "scope": result["scope"],
            "passport": passport,
            "passport_sha256": result["passport_sha256"],
            "key_id": result["key_id"],
            "created_at": now_iso,
            "expires_at": payload.get("expiresAt"),
            "parent_id": None,
            "spec": normalised,
        }
        self._save_record(record)
        if use:
            self.use(passport_id)
        return record

    def attenuate(
        self,
        parent_ref: str,
        requested: dict[str, Any],
        *,
        now: Optional[datetime] = None,
        use: bool = False,
    ) -> dict[str, Any]:
        parent = self.get(parent_ref)
        parent_envelope = parent["passport"]
        if parent.get("id") in self._revoked_ids():
            raise PassportError("parent passport is revoked")
        if not parent_envelope.get("payload", {}).get("delegable", False):
            raise PassportError("parent passport is not delegable (issue it with --delegable)")
        owner = self.owner_key(create=True)
        child_id = "ppt_" + secrets.token_hex(6)
        # Kernel validates attenuation and expiry relative to now.
        result = self.kernel.passport_attenuate(
            owner,
            parent_envelope,
            {**requested, "id": child_id},
            now=_iso(now),
        )
        passport = result["passport"]
        payload = passport.get("payload", {})
        scope = self._scope_from_payload(payload)
        record = {
            "id": child_id,
            "subject": payload.get("subject") or parent.get("subject"),
            "scope": scope,
            "passport": passport,
            "passport_sha256": result["passport_sha256"],
            "key_id": result["key_id"],
            "created_at": _iso(now),
            "expires_at": payload.get("expiresAt"),
            "parent_id": parent.get("id"),
            "requested": requested,
        }
        self._save_record(record)
        if use:
            self.use(child_id)
        return record

    # ----------------------------------------------------------------- verify
    def verify(self, ref_or_envelope: str | dict[str, Any], *, now: Optional[datetime] = None) -> dict[str, Any]:
        record: Optional[dict[str, Any]] = None
        if isinstance(ref_or_envelope, dict):
            if "passport" in ref_or_envelope:
                record = ref_or_envelope
                envelope = record["passport"]
            else:
                envelope = ref_or_envelope
                payload = envelope.get("payload") or {}
                record = {"id": payload.get("id") or "", "subject": payload.get("subject") or "", "scope": self._scope_from_payload(payload)}
        else:
            record = self.get(ref_or_envelope)
            envelope = record["passport"]
        payload = envelope.get("payload") or {}
        passport_id = str(record.get("id") or payload.get("id") or "")
        owner = self.owner_key(create=True)
        result = self.kernel.passport_verify(envelope, expected_key_id=owner["keyId"], now=_iso(now))
        valid = bool(result.get("valid"))
        reason = str(result.get("reason") or "")
        verified_payload = result.get("payload") or payload
        revoked = set(self._revoked_ids())
        if valid and passport_id in revoked:
            valid = False
            reason = "This passport has been revoked by the owner (local revocation list)."
        # Revocation must propagate down the delegation chain: a child passport
        # must never outlive the authority of a revoked ancestor.
        ancestor = record.get("parent_id") or payload.get("parentId")
        seen: set[str] = {passport_id}
        while valid and ancestor and str(ancestor) not in seen:
            seen.add(str(ancestor))
            if str(ancestor) in revoked:
                valid = False
                reason = f"Ancestor passport {ancestor} was revoked by the owner; child passports are invalid too."
                break
            try:
                ancestor_record = self.get(str(ancestor))
            except PassportError:
                valid = False
                reason = f"Ancestor passport {ancestor} is missing; delegation chain cannot be verified."
                break
            ancestor_payload = (ancestor_record.get("passport") or {}).get("payload") or {}
            ancestor = ancestor_record.get("parent_id") or ancestor_payload.get("parentId")
        # Kernel verify returns its own camelCase scope summary; normalise it so
        # callers always see one consistent snake_case scope shape.
        verified_scope = self._scope_from_payload(verified_payload)
        return {
            "valid": valid,
            "reason": reason,
            "passport_id": passport_id,
            "subject": payload.get("subject") or record.get("subject"),
            "key_id": envelope.get("keyId") or "",
            "expected_key_id": owner["keyId"],
            "expires_at": payload.get("expiresAt"),
            "delegable": bool(payload.get("delegable", False)),
            "scope": verified_scope,
            "sha256": result.get("sha256") or "",
            "passport_sha256": record.get("passport_sha256") or envelope.get("passport_sha256", ""),
            "payload": result.get("payload") or payload,
        }

    # ------------------------------------------------------------ active/use
    def use(self, passport_ref: str) -> dict[str, Any]:
        record = self.get(passport_ref)
        verified = self.verify(record, now=None)
        if not verified["valid"]:
            raise PassportError(f"refusing to activate invalid passport {record.get('id')}: {verified['reason']}")
        _atomic_write(self.active_path, {"passport_id": record["id"], "set_at": _iso(None)})
        return {"active": record["id"], "subject": record.get("subject"), "scope": record.get("scope")}

    def active(self) -> Optional[dict[str, Any]]:
        if not self.active_path.exists():
            return None
        try:
            doc = json.loads(self.active_path.read_text(encoding="utf-8"))
            pid = doc.get("passport_id")
            if not pid:
                return None
            return self.get(str(pid))
        except Exception:
            return None

    def clear_active(self) -> dict[str, Any]:
        if self.active_path.exists():
            self.active_path.unlink()
        return {"active": None}

    # -------------------------------------------------------------- scope check
    @staticmethod
    def pattern_covers(pattern: str, ecosystem: str, name: str) -> bool:
        p = str(pattern).strip().lower()
        eco = ecosystem.strip().lower()
        pkg = name.strip().lower()
        if p in {"*", "*:*"}:
            return True
        if p == eco or p == f"{eco}:*":
            return True
        if p.startswith(f"{eco}:"):
            target = p.split(":", 1)[1]
            if target == "*":
                return True
            return fnmatch.fnmatchcase(pkg, target)
        return False

    def scope_covers(
        self,
        scope: dict[str, Any],
        *,
        ecosystem: str,
        name: str,
        depth: int = 0,
        nodes: int = 1,
        has_install_scripts: bool = False,
        has_build_hooks: bool = False,
    ) -> list[str]:
        violations: list[str] = []
        eco = ecosystem.strip().lower()
        ecosystems = [str(e).lower() for e in (scope.get("ecosystems") or [])]
        if eco not in ecosystems:
            violations.append(
                f"Ecosystem “{eco}” is outside the passport scope ({', '.join(ecosystems) or 'none'})."
            )
        packages = list(scope.get("packages") or [])
        if not any(self.pattern_covers(pattern, eco, name) for pattern in packages):
            violations.append(
                f"Package “{eco}:{name}” is not covered by the passport package list ({', '.join(packages) or 'empty'})."
            )
        max_depth = int(scope.get("max_depth", 2))
        max_nodes = int(scope.get("max_nodes", 25))
        if depth > max_depth:
            violations.append(f"Dependency depth {depth} exceeds passport max_depth {max_depth}.")
        if nodes > max_nodes:
            violations.append(f"Dependency tree has {nodes} nodes, exceeding passport max_nodes {max_nodes}.")
        if has_install_scripts and not bool(scope.get("allow_install_scripts", False)):
            violations.append("Package has lifecycle install scripts, but the passport forbids install scripts.")
        if has_build_hooks and not bool(scope.get("allow_build_hooks", False)):
            violations.append("Package has build hooks, but the passport forbids build hooks.")
        return violations

    def check_install(
        self,
        record: dict[str, Any],
        *,
        ecosystem: str,
        name: str,
        version: Optional[str] = None,
        depth: int = 0,
        nodes: int = 1,
        has_install_scripts: bool = False,
        has_build_hooks: bool = False,
        now: Optional[datetime] = None,
    ) -> dict[str, Any]:
        verified = self.verify(record, now=now)
        reasons: list[str] = []
        if not verified["valid"]:
            reasons.append(verified["reason"])
        scope = verified.get("scope") or {}
        if verified["valid"]:
            reasons.extend(
                self.scope_covers(
                    scope,
                    ecosystem=ecosystem,
                    name=name,
                    depth=depth,
                    nodes=nodes,
                    has_install_scripts=has_install_scripts,
                    has_build_hooks=has_build_hooks,
                )
            )
            # Custodian capability check: ecosystem = data category, channel = registry.
            payload = verified.get("payload") or {}
            cap = self.kernel.capability_check(
                payload,
                {
                    "type": "purchase",
                    "amount": 0,
                    "recipient": {"name": f"{ecosystem}:{name}"},
                    "dataCategories": [ecosystem],
                    "channel": "registry",
                },
                now=_iso(now),
            )
            if not cap.get("allowed"):
                reasons.append(str(cap.get("reason") or "Capability check rejected the install."))
        return {
            "allowed": not reasons,
            "reasons": reasons,
            "passport_id": verified.get("passport_id"),
            "subject": verified.get("subject"),
            "key_id": verified.get("key_id"),
            "sha256": verified.get("passport_sha256") or verified.get("sha256"),
            "expires_at": verified.get("expires_at"),
            "signature_valid": verified.get("valid", False),
            "scope_ok": not reasons,
        }


# Re-exported for tests / typing helpers.
__all__ = [
    "ECOSYSTEMS",
    "KernelError",
    "PassportError",
    "PassportManager",
    "normalise_spec",
    "validate_package_patterns",
]
