"""Core dataclasses for InstallGate.

Everything is JSON-serialisable through ``to_dict()`` so the CLI, API and
receipt ledger share one shape.
"""

from __future__ import annotations

from dataclasses import dataclass, field, asdict
from typing import Any, Optional


# Severity → default ordering for sorting / display.
SEVERITY_ORDER = {
    "info": 0,
    "low": 1,
    "medium": 2,
    "high": 3,
    "critical": 4,
}

VERDICTS = ("ALLOW", "WARN", "BLOCK")


@dataclass
class PackageRef:
    ecosystem: str  # "pypi" | "npm"
    name: str
    version: Optional[str] = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "ecosystem": self.ecosystem,
            "name": self.name,
            "version": self.version,
        }

    def label(self) -> str:
        base = f"{self.ecosystem}:{self.name}"
        return f"{base}@{self.version}" if self.version else base


@dataclass
class Signal:
    code: str
    title: str
    severity: str  # info | low | medium | high | critical
    points: int
    evidence: str = ""
    source: str = ""
    node: Optional[str] = None  # e.g. "lodash@4.17.15"

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class Vuln:
    id: str
    summary: str = ""
    severity: str = "medium"
    aliases: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class DependencyNode:
    ecosystem: str
    name: str
    version: Optional[str]
    depth: int
    parent: Optional[str] = None
    status: str = "resolved"  # resolved | missing | unreachable
    source: str = ""
    signals: list[Signal] = field(default_factory=list)
    vulns: list[Vuln] = field(default_factory=list)
    install_scripts: dict[str, str] = field(default_factory=dict)
    children_count: int = 0
    truncated: bool = False

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        return d


@dataclass
class ParsedCommand:
    raw: str
    ecosystem: Optional[str] = None
    packages: list[PackageRef] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    installer: Optional[str] = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "raw": self.raw,
            "ecosystem": self.ecosystem,
            "installer": self.installer,
            "packages": [p.to_dict() for p in self.packages],
            "notes": list(self.notes),
        }


@dataclass
class Receipt:
    id: str
    created_at: str
    command: Optional[str]
    root: PackageRef
    verdict: str  # ALLOW | WARN | BLOCK
    score: int
    signals: list[Signal]
    tree: list[DependencyNode]
    policy_version: str
    latency_ms: int = 0
    fixture: bool = False
    package_source: str = ""
    suggested_names: list[str] = field(default_factory=list)
    artifact: dict[str, Any] = field(default_factory=dict)
    meta: dict[str, Any] = field(default_factory=dict)
    decision_sha256: str = ""
    receipt_sha256: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "created_at": self.created_at,
            "command": self.command,
            "root": self.root.to_dict(),
            "verdict": self.verdict,
            "score": self.score,
            "signals": [s.to_dict() for s in self.signals],
            "tree": [n.to_dict() for n in self.tree],
            "policy_version": self.policy_version,
            "latency_ms": self.latency_ms,
            "fixture": self.fixture,
            "package_source": self.package_source,
            "suggested_names": list(self.suggested_names),
            "artifact": self.artifact,
            "meta": self.meta,
            "decision_sha256": self.decision_sha256,
            "receipt_sha256": self.receipt_sha256,
        }

    def summary(self) -> str:
        return f"{self.root.ecosystem}:{self.root.name} → {self.verdict} ({self.score})"
