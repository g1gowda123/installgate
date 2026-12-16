"""OSV advisory client: fixture advisories first, live api.osv.dev second.

Returns ``None`` when advisories could not be checked (network failure, live
disabled). The scanner turns that into a WARN — InstallGate never silently
ALLOWs a package it could not verify.
"""

from __future__ import annotations

from dataclasses import asdict
from typing import Any, Optional

import httpx

from .models import Vuln
from .registry import DiskCache, FixtureStore

_OSV_ECOSYSTEM = {"pypi": "PyPI", "npm": "npm"}
_SEVERITIES = {"low", "medium", "high", "critical"}


def parse_osv_vuln(raw: dict[str, Any]) -> Vuln:
    """Convert one OSV API record into our compact ``Vuln`` model."""
    severity = ""
    ds = raw.get("database_specific") or {}
    if isinstance(ds, dict):
        severity = str(ds.get("severity") or "").lower()
    if not severity:
        for affected in raw.get("affected") or []:
            if isinstance(affected, dict):
                eco = affected.get("ecosystem_specific") or {}
                if isinstance(eco, dict) and eco.get("severity"):
                    severity = str(eco["severity"]).lower()
                    break
    if severity == "moderate":
        severity = "medium"
    if severity not in _SEVERITIES:
        # OSV vectors (CVSS) are not numeric; default to medium when only a
        # vector is present. GHSA records almost always carry database_specific.
        severity = "medium"
    aliases = [a for a in (raw.get("aliases") or []) if isinstance(a, str)]
    summary = str(raw.get("summary") or raw.get("details") or "").strip()
    summary = " ".join(summary.split())[:220]
    return Vuln(
        id=str(raw.get("id") or "OSV-UNKNOWN"),
        summary=summary,
        severity=severity,
        aliases=aliases,
    )


class OsvClient:
    def __init__(
        self,
        fixtures: FixtureStore | None = None,
        cache: DiskCache | None = None,
        timeout: float = 4.0,
        allow_live: bool = True,
    ):
        self.fixtures = fixtures or FixtureStore()
        self.cache = cache if cache is not None else DiskCache()
        self.timeout = timeout
        self.allow_live = allow_live

    def query(
        self,
        ecosystem: str,
        name: str,
        version: Optional[str],
        fixture: bool = False,
    ) -> Optional[list[Vuln]]:
        """Return advisories for a package version, or ``None`` if unverifiable."""
        eco = ecosystem.strip().lower()
        if eco == "pypi" and fixture:
            raw = self.fixtures.osv(eco, name, version)
            return [Vuln(**v) for v in (raw or [])]
        if fixture:
            raw = self.fixtures.osv(eco, name, version)
            return [Vuln(**v) for v in (raw or [])]

        osv_eco = _OSV_ECOSYSTEM.get(eco)
        if not osv_eco or not version:
            return None

        cache_key = f"osv:{osv_eco}:{name.lower()}@{version}"
        cached = self.cache.get(cache_key)
        if isinstance(cached, list):
            try:
                return [Vuln(**v) for v in cached]
            except Exception:
                pass
        if not self.allow_live:
            return None
        try:
            payload = {
                "package": {"name": name, "ecosystem": osv_eco},
                "version": version,
            }
            with httpx.Client(timeout=self.timeout) as client:
                resp = client.post(
                    "https://api.osv.dev/v1/query",
                    json=payload,
                    headers={"User-Agent": "installgate/0.1 (hackathon demo)"},
                )
            if resp.status_code != 200:
                return None
            data = resp.json()
            vulns = [parse_osv_vuln(v) for v in (data.get("vulns") or []) if isinstance(v, dict)]
            self.cache.set(cache_key, [asdict(v) for v in vulns])
            return vulns
        except Exception:
            return None
