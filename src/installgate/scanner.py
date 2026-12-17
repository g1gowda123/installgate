"""Scan orchestration: resolve package + capped dependency tree, analyze,
apply deterministic policy, emit a signed (SHA-256) receipt and persist it.
"""

from __future__ import annotations

import time
import uuid
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from typing import Optional

from .analyzers import analyze_package
from .artifact import ArtifactInspector, artifact_signals
from .models import (
    DependencyNode,
    PackageRef,
    ParsedCommand,
    Receipt,
    Signal,
    Vuln,
)
from .osv import OsvClient
from .policy import compute_receipt_hash, decision_digest, score_signals
from .registry import PackageInfo, RegistryClient

MAX_DEPTH_FIXTURE = 3
MAX_NODES_FIXTURE = 25
MAX_DEPTH_LIVE = 2
MAX_NODES_LIVE = 15


class Scanner:
    def __init__(
        self,
        registry: Optional[RegistryClient] = None,
        osv: Optional[OsvClient] = None,
        store=None,
        max_workers: int = 8,
        artifacts: Optional[ArtifactInspector] = None,
    ):
        self.registry = registry or RegistryClient()
        self.osv = osv or OsvClient(fixtures=self.registry.fixtures, cache=self.registry.cache)
        self.store = store
        self.max_workers = max(1, int(max_workers))
        self.artifacts = artifacts or ArtifactInspector(
            fixtures=getattr(self.registry, "fixtures", None),
            allow_live=bool(getattr(self.registry, "allow_live", True)),
        )

    # ------------------------------------------------------------------ utils
    @staticmethod
    def _node_label(ecosystem: str, name: str, version: Optional[str]) -> str:
        return f"{ecosystem}:{name}@{version or '?'}"

    def _normalize_ref(self, ref: PackageRef) -> PackageRef:
        eco = (ref.ecosystem or "").strip().lower()
        if eco in {"pip", "python", "py"}:
            eco = "pypi"
        name = (ref.name or "").strip()
        version = ref.version.strip() if isinstance(ref.version, str) and ref.version.strip() else None
        return PackageRef(ecosystem=eco, name=name, version=version)

    # -------------------------------------------------------------- tree scan
    def _collect_tree(self, root_ref: PackageRef, root_info: PackageInfo) -> list[tuple[PackageRef, PackageInfo, int, Optional[str]]]:
        """BFS over dependencies with depth/node caps. Returns (ref, info, depth, parent)."""
        entries: list[tuple[PackageRef, PackageInfo, int, Optional[str]]] = [
            (PackageRef(root_ref.ecosystem, root_info.name, root_info.version), root_info, 0, None)
        ]
        seen = {f"{root_info.ecosystem}:{root_info.name.lower()}@{root_info.version or ''}"}
        if not root_info.exists:
            return entries
        is_fixture = root_info.fixture
        max_depth = MAX_DEPTH_FIXTURE if is_fixture else MAX_DEPTH_LIVE
        max_nodes = MAX_NODES_FIXTURE if is_fixture else MAX_NODES_LIVE
        frontier: list[tuple[PackageInfo, int]] = [(root_info, 0)]

        while frontier:
            next_frontier: list[tuple[PackageInfo, int]] = []
            for parent_info, depth in frontier:
                if depth >= max_depth:
                    continue
                deps = parent_info.dependencies[: max(0, max_nodes - len(entries))]
                if not deps:
                    continue
                parent_label = self._node_label(parent_info.ecosystem, parent_info.name, parent_info.version)

                def fetch(dep):
                    return self.registry.get_package(
                        parent_info.ecosystem, dep.name, dep.version
                    )

                if len(deps) == 1:
                    fetched = [fetch(deps[0])]
                else:
                    with ThreadPoolExecutor(max_workers=min(self.max_workers, len(deps))) as pool:
                        fetched = list(pool.map(fetch, deps))
                for dep, info in zip(deps, fetched):
                    if len(entries) >= max_nodes:
                        break
                    key = f"{info.ecosystem}:{info.name.lower()}@{info.version or ''}"
                    if key in seen:
                        continue
                    seen.add(key)
                    entries.append(
                        (PackageRef(info.ecosystem, info.name or dep.name, info.version), info, depth + 1, parent_label)
                    )
                    if info.exists:
                        next_frontier.append((info, depth + 1))
                if len(entries) >= max_nodes:
                    break
            frontier = next_frontier
            if len(entries) >= max_nodes:
                break
        return entries

    def _query_advisories(self, entries: list[tuple[PackageRef, PackageInfo, int, Optional[str]]]):
        """Return list of (vulns_or_None, fixture_flag) aligned with entries."""
        def query(entry):
            _ref, info, _depth, _parent = entry
            if not info.exists:
                return []
            return self.osv.query(info.ecosystem, info.name, info.version, fixture=info.fixture)

        with ThreadPoolExecutor(max_workers=min(self.max_workers, max(1, len(entries)))) as pool:
            return list(pool.map(query, entries))

    # ---------------------------------------------------------------- scan one
    def scan(
        self,
        ref: PackageRef,
        *,
        command: Optional[str] = None,
        save: bool = True,
        now: Optional[datetime] = None,
        record: bool = True,
    ) -> Receipt:
        started = time.perf_counter()
        ref = self._normalize_ref(ref)
        now_dt = now or datetime.now(timezone.utc)
        info = self.registry.get_package(ref.ecosystem, ref.name, ref.version)

        entries = self._collect_tree(ref, info)
        advisories = self._query_advisories(entries)

        all_signals: list[Signal] = []
        tree_nodes: list[DependencyNode] = []
        root_info = entries[0][1]
        artifact_dict: dict = {}

        for idx, ((node_ref, node_info, depth, parent), vulns_or_none) in enumerate(zip(entries, advisories)):
            is_root = idx == 0
            label = self._node_label(node_info.ecosystem, node_info.name, node_info.version if node_info.exists else node_ref.version)
            node_label = None if is_root else label
            advisories_checked = node_info.exists and vulns_or_none is not None
            signals = analyze_package(
                node_info,
                root=is_root,
                now=now_dt,
                vulns=vulns_or_none,
                advisories_checked=advisories_checked,
                node=node_label,
            )
            # Root artifact bytes: inspect npm tarball / PyPI wheel or sdist statically (never execute).
            if is_root and node_info.exists:
                artifact_result = self.artifacts.inspect(node_info)
                artifact_dict = artifact_result.to_dict()
                if artifact_result.available:
                    signals.extend(artifact_signals(
                        artifact_result,
                        node=node_label,
                        existing_codes={s.code for s in signals},
                    ))
                else:
                    signals.append(Signal(
                        code="ARTIFACT_UNAVAILABLE",
                        title="Package artifact could not be inspected",
                        severity="medium",
                        points=25,
                        evidence=f"Static artifact inspection unavailable: {artifact_result.error or 'unknown reason'}. Policy never silently treats an uninspected archive as safe.",
                        source="artifact",
                        node=node_label,
                    ))
            all_signals.extend(signals)
            tree_nodes.append(DependencyNode(
                ecosystem=node_info.ecosystem,
                name=node_info.name or node_ref.name,
                version=node_info.version,
                depth=depth,
                parent=parent,
                status="missing" if node_info.not_found else ("unreachable" if node_info.unreachable else "resolved"),
                source=node_info.source,
                signals=signals,
                vulns=list(vulns_or_none or []),
                install_scripts=dict(node_info.install_scripts or {}),
                children_count=len(node_info.dependencies) if node_info.exists else 0,
                truncated=depth >= (MAX_DEPTH_FIXTURE if node_info.fixture else MAX_DEPTH_LIVE),
            ))

        policy = score_signals(all_signals)
        latency_ms = int((time.perf_counter() - started) * 1000)

        from .names import suggest_names
        suggested = suggest_names(ref.name, ref.ecosystem) if root_info.not_found else []

        meta = {
            "summary": root_info.summary,
            "license": root_info.license,
            "repository": root_info.repository,
            "homepage": root_info.homepage,
            "author": root_info.author,
            "weekly_downloads": root_info.weekly_downloads,
            "versions_count": root_info.versions_count,
            "first_published": root_info.first_published,
            "latest_version": root_info.latest_version,
            "package_type": root_info.package_type,
            "source": root_info.source,
            "reasons": policy.reasons,
            "nodes_scanned": len(entries),
            "notes": list(root_info.meta.values()) if root_info.meta else [],
            "mode": "deterministic-policy",
        }

        receipt = Receipt(
            id="rcpt_" + uuid.uuid4().hex[:16],
            created_at=now_dt.isoformat().replace("+00:00", "Z"),
            command=command,
            root=PackageRef(ref.ecosystem, root_info.name or ref.name, root_info.version or ref.version),
            verdict=policy.verdict,
            score=policy.score,
            signals=all_signals,
            tree=tree_nodes,
            policy_version=policy.policy_version,
            latency_ms=latency_ms,
            fixture=bool(root_info.fixture),
            package_source=root_info.source,
            suggested_names=suggested,
            artifact=artifact_dict,
            meta=meta,
        )
        receipt.decision_sha256 = decision_digest(receipt)
        receipt.receipt_sha256 = compute_receipt_hash(receipt)
        if save and record and self.store is not None:
            self.store.save(receipt)
        return receipt

    # ------------------------------------------------------------ scan command
    def scan_command(self, parsed: ParsedCommand, *, save: bool = True) -> list[Receipt]:
        receipts: list[Receipt] = []
        for pkg in parsed.packages[:10]:
            receipts.append(self.scan(pkg, command=parsed.raw, save=save))
        return receipts
