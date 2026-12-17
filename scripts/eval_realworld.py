#!/usr/bin/env python3
"""InstallGate held-out real-world evaluation harness.

This script is intentionally separate from the handcrafted 16-fixture demo eval
(``installgate eval``) and from all paper numbers in docs/RESEARCH.md.

Datasets
--------
* Malicious: DataDog malicious-software-packages-dataset (Apache-2.0), encrypted
  ZIP samples (password ``infected``) of real malicious npm / PyPI packages.
  Ranks 53-92 of a SHA-256(path)-sorted ``malicious_intent`` slice per ecosystem
  are a deterministic held-out evaluation set first downloaded after the
  artifact rule set was frozen (see eval/realworld/cases.json). Ranks 1-12 were
  the dev slice and ranks 13-52 the tuning pool used while iterating rules.
* Benign: 20 well-known PyPI + 20 well-known npm packages resolved to latest at
  snapshot time, with full dependency-closure metadata, OSV replies and real
  root artifacts recorded for offline replay.
* Bypass corpus: synthetic shell command obfuscation suite (labelled as ours).

Safety: package code is NEVER installed or executed. DataDog zips are decrypted
in memory (stdlib zipfile), member bytes are re-packed deterministically and
inspected statically by installgate.artifact.

Usage
-----
    python scripts/eval_realworld.py fetch --malicious --benign
    python scripts/eval_realworld.py run
    python scripts/eval_realworld.py all            # fetch + run + report
"""

from __future__ import annotations

import argparse
import email.parser
import hashlib
import io
import json
import os
import platform
import re
import statistics
import sys
import time
import urllib.parse
import zipfile
from dataclasses import asdict, dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Optional

import httpx

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from installgate import __version__  # noqa: E402
from installgate.analyzers import analyze_package  # noqa: E402
from installgate.approvals import approval_eligibility  # noqa: E402
from installgate.artifact import (  # noqa: E402
    MAX_ARTIFACT_BYTES,
    ArtifactInspector,
    ArtifactResult,
    artifact_signals,
)
from installgate.enforce import EnforcementEngine  # noqa: E402
from installgate.kernel import CustodianKernel  # noqa: E402
from installgate.models import PackageRef, Vuln  # noqa: E402
from installgate.osv import OsvClient, parse_osv_vuln  # noqa: E402
from installgate.policy import score_signals  # noqa: E402
from installgate.registry import (  # noqa: E402
    DiskCache,
    FixtureStore,
    PackageInfo,
    RegistryClient,
)
from installgate.runtime import Runtime  # noqa: E402
from installgate.scanner import Scanner  # noqa: E402

EVAL_DIR = ROOT / "eval" / "realworld"
MANIFEST_PATH = EVAL_DIR / "cases.json"
CACHE_DIR = EVAL_DIR / "cache"
RESULTS_PATH = EVAL_DIR / "results.json"
REPORT_PATH = ROOT / "docs" / "REALWORLD_EVAL.md"

OSV_ECOSYSTEM = {"pypi": "PyPI", "npm": "npm"}
DATADOG_RAW = "https://raw.githubusercontent.com/DataDog/malicious-software-packages-dataset"
ZIP_PASSWORD = b"infected"
MAL_MAX_SAMPLE_BYTES = 25 * 1024 * 1024
MAL_MAX_TOTAL_UNCOMPRESSED = 30 * 1024 * 1024
BENIGN_TIMEOUT = 12.0
USER_AGENT = f"installgate/{__version__} (real-world eval; static only)"


# ---------------------------------------------------------------------------
# small helpers
# ---------------------------------------------------------------------------

def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


def _write_json(path: Path, data: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_text(json.dumps(data, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    os.replace(tmp, path)


def _read_json(path: Path) -> Any:
    return json.loads(path.read_text(encoding="utf-8"))


def _lookup_key(ecosystem: str, name: str, version: Optional[str]) -> str:
    return f"{ecosystem.strip().lower()}:{name.strip().lower()}@{(version or '').strip()}"


def _ratio(num: int, den: int) -> float:
    return round(num / den, 4) if den else 0.0


def _median(values: list[float]) -> float:
    return round(statistics.median(values), 3) if values else 0.0


def _mean(values: list[float]) -> float:
    return round(statistics.mean(values), 3) if values else 0.0


def _p95(values: list[float]) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    idx = min(len(ordered) - 1, int(round(0.95 * (len(ordered) - 1))))
    return round(ordered[idx], 3)


def _slug(text: str) -> str:
    return re.sub(r"[^a-zA-Z0-9_.-]+", "_", text).strip("_")[:120]


def _is_zip_member_interesting(name: str) -> bool:
    return True


# ---------------------------------------------------------------------------
# malicious sample fetch (DataDog)
# ---------------------------------------------------------------------------

def _decode_zip_members(data: bytes, password: bytes = ZIP_PASSWORD) -> dict[str, bytes]:
    """Decrypt a DataDog ZIP in memory. Never writes or executes members."""
    zf = zipfile.ZipFile(io.BytesIO(data))
    files: dict[str, bytes] = {}
    total = 0
    for info in zf.infolist():
        if info.is_dir():
            continue
        raw = zf.read(info, pwd=password)
        total += len(raw)
        if total > MAL_MAX_TOTAL_UNCOMPRESSED:
            raise ValueError(f"uncompressed sample exceeds {MAL_MAX_TOTAL_UNCOMPRESSED} bytes")
        files[info.filename] = raw
    if not files:
        raise ValueError("sample archive contained no files")
    return files


def _pack_deterministic_zip(files: dict[str, bytes]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as out:
        for name in sorted(files):
            zi = zipfile.ZipInfo(name, date_time=(2026, 1, 1, 0, 0, 0))
            zi.compress_type = zipfile.ZIP_DEFLATED
            zi.external_attr = 0o644 << 16
            out.writestr(zi, files[name])
    return buf.getvalue()


def _find_member(files: dict[str, bytes], basenames: set[str]) -> tuple[str, bytes] | None:
    candidates = []
    for name, raw in files.items():
        base = name.rsplit("/", 1)[-1].lower()
        if base in basenames:
            candidates.append((name, raw))
    if not candidates:
        return None
    candidates.sort(key=lambda item: (item[0].count("/"), len(item[0]), item[0]))
    return candidates[0]


def _text_of(raw: bytes) -> str:
    return raw.decode("utf-8", errors="replace")


def _date_from_path(path: str) -> Optional[str]:
    m = re.search(r"(\d{4}-\d{2}-\d{2})", path.rsplit("/", 1)[-1])
    if not m:
        return None
    try:
        datetime.strptime(m.group(1), "%Y-%m-%d")
    except ValueError:
        return None
    return f"{m.group(1)}T00:00:00Z"


def _name_version_from_path(eco: str, path: str) -> tuple[str, str]:
    parts = path.split("/")
    try:
        idx = parts.index("malicious_intent")
    except ValueError:
        return "", ""
    tail = parts[idx + 1 :]
    name = tail[0] if tail else ""
    version = tail[1] if len(tail) >= 3 else ""
    fname = tail[-1] if tail else ""
    if not version:
        m = re.search(r"-v([0-9][A-Za-z0-9._+-]*?)\.zip$", fname)
        if m:
            version = m.group(1)
    return name, version


def _parse_setup_py(text: str) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for key in ("name", "version", "description", "license", "url", "author"):
        m = re.search(rf"\b{key}\s*=\s*['\"]([^'\"]+)['\"]", text)
        if m:
            out[key] = m.group(1)
    deps = re.findall(r"['\"]([A-Za-z0-9_.\-\[\]]+\s*(?:[<>=!~][^'\"]*)?)['\"]", text)
    if "install_requires" in text:
        out["requires_dist"] = deps[:50]
    return out


def _parse_malicious_metadata(eco: str, path: str, files: dict[str, bytes]) -> dict[str, Any]:
    path_name, path_version = _name_version_from_path(eco, path)
    published = _date_from_path(path) or _now_iso()
    name = path_name
    version = path_version
    summary = ""
    license_text = ""
    homepage = ""
    repository = ""
    author = ""
    keywords: list[str] = []
    readme = ""
    install_scripts: dict[str, str] = {}
    requires: list[str] = []

    readme_hit = _find_member(files, {"readme.md", "readme.rst", "readme.txt", "readme"})
    if readme_hit:
        readme = _text_of(readme_hit[1])[:1600]

    if eco == "npm":
        pkg_hit = _find_member(files, {"package.json"})
        if pkg_hit:
            try:
                doc = json.loads(_text_of(pkg_hit[1]))
                if isinstance(doc, dict):
                    name = str(doc.get("name") or name)
                    version = str(doc.get("version") or version)
                    summary = str(doc.get("description") or "")[:300]
                    lic = doc.get("license")
                    if isinstance(lic, dict):
                        lic = lic.get("type")
                    license_text = str(lic or "")[:80]
                    repo = doc.get("repository")
                    if isinstance(repo, dict):
                        repo = repo.get("url")
                    repository = str(repo or "")[:300]
                    homepage = str(doc.get("homepage") or "")[:300]
                    author_raw = doc.get("author")
                    if isinstance(author_raw, dict):
                        author_raw = author_raw.get("name")
                    author = str(author_raw or "")[:160]
                    kw = doc.get("keywords")
                    if isinstance(kw, list):
                        keywords = [str(k) for k in kw][:30]
                    elif isinstance(kw, str):
                        keywords = [k.strip() for k in kw.split(",") if k.strip()][:30]
                    scripts = doc.get("scripts")
                    if isinstance(scripts, dict):
                        for key in ("preinstall", "install", "postinstall", "prepare"):
                            if isinstance(scripts.get(key), str) and scripts[key].strip():
                                install_scripts[key] = scripts[key].strip()
                    deps = doc.get("dependencies")
                    if isinstance(deps, dict):
                        requires = [f"{k}{v if isinstance(v, str) else ''}" for k, v in deps.items()]
                    if not readme:
                        readme = summary
            except Exception:
                pass
    else:
        pkg_hit = _find_member(files, {"pkg-info", "metadata"})
        if pkg_hit:
            try:
                msg = email.parser.Parser().parsestr(_text_of(pkg_hit[1]))
                name = msg.get("Name") or name
                version = msg.get("Version") or version
                summary = str(msg.get("Summary") or "")[:300]
                license_text = str(msg.get("License") or "")[:80]
                homepage = str(msg.get("Home-page") or "")[:300]
                author = str(msg.get("Author") or "")[:160]
                kw_raw = str(msg.get("Keywords") or "")
                keywords = [k.strip() for k in re.split(r"[,;]", kw_raw) if k.strip()][:30]
                requires = [str(r) for r in (msg.get_all("Requires-Dist") or [])]
                body = msg.get_payload() or ""
                if body and not readme:
                    readme = str(body)[:1600]
            except Exception:
                pass
        if not (name and version and summary):
            setup_hit = _find_member(files, {"setup.py"})
            if setup_hit:
                parsed = _parse_setup_py(_text_of(setup_hit[1]))
                name = name or str(parsed.get("name") or "")
                version = version or str(parsed.get("version") or "")
                summary = summary or str(parsed.get("description") or "")[:300]
                license_text = license_text or str(parsed.get("license") or "")[:80]
                homepage = homepage or str(parsed.get("url") or "")[:300]
                author = author or str(parsed.get("author") or "")[:160]
                if not requires:
                    requires = [str(r) for r in parsed.get("requires_dist") or []]

    name = name or path_name or "unknown"
    version = version or path_version or "0.0.0"
    return {
        "name": name,
        "version": version,
        "summary": summary,
        "license": license_text,
        "homepage": homepage,
        "repository": repository,
        "author": author,
        "keywords": keywords,
        "readme_excerpt": readme[:1600],
        "install_scripts": install_scripts,
        "requires_dist": requires[:30],
        "published_at": published,
    }


def _fetch_osv(client: httpx.Client, eco: str, name: str, version: str) -> dict[str, Any]:
    payload = {"package": {"name": name, "ecosystem": OSV_ECOSYSTEM[eco]}, "version": version}
    try:
        resp = client.post("https://api.osv.dev/v1/query", json=payload, timeout=20.0)
        if resp.status_code != 200:
            return {"ok": False, "status": resp.status_code, "vulns": []}
        data = resp.json()
        vulns = [asdict(parse_osv_vuln(v)) for v in (data.get("vulns") or []) if isinstance(v, dict)]
        return {"ok": True, "vulns": vulns, "raw_count": len(data.get("vulns") or [])}
    except Exception as exc:
        return {"ok": False, "error": f"{type(exc).__name__}: {exc}", "vulns": []}


def fetch_malicious(manifest: dict[str, Any], *, refresh: bool = False, split: str = "eval") -> dict[str, Any]:
    source = manifest["malicious_source"]
    commit = source["commit"]
    out_dir = CACHE_DIR / "malicious"
    out_dir.mkdir(parents=True, exist_ok=True)
    cases_out: dict[str, list[dict[str, Any]]] = {}
    with httpx.Client(follow_redirects=True, timeout=60.0, headers={"User-Agent": USER_AGENT}) as client:
        for eco in ("pypi", "npm"):
            cases: list[dict[str, Any]] = []
            for path in manifest["malicious"][eco][split]:
                digest = hashlib.sha256(path.encode("utf-8")).hexdigest()[:16]
                artifact_path = out_dir / f"{eco}-{digest}.zip"
                meta_path = out_dir / f"{eco}-{digest}.json"
                if not refresh and meta_path.exists():
                    meta = _read_json(meta_path)
                    if meta.get("status") != "ok" or artifact_path.exists():
                        cases.append(meta)
                        continue
                url = f"{DATADOG_RAW}/{commit}/{urllib.parse.quote(path)}"
                case: dict[str, Any] = {"ecosystem": eco, "path": path, "source_url": url, "status": "ok"}
                try:
                    resp = client.get(url)
                    if resp.status_code != 200:
                        case.update(status="fetch_failed", error=f"HTTP {resp.status_code}")
                        _write_json(meta_path, case)
                        cases.append(case)
                        continue
                    raw_zip = resp.content
                    if len(raw_zip) > MAL_MAX_SAMPLE_BYTES:
                        case.update(status="skipped", error=f"sample zip exceeds {MAL_MAX_SAMPLE_BYTES} bytes")
                        _write_json(meta_path, case)
                        cases.append(case)
                        continue
                    members = _decode_zip_members(raw_zip)
                    metadata = _parse_malicious_metadata(eco, path, members)
                    artifact = _pack_deterministic_zip(members)
                    artifact_path.write_bytes(artifact)
                    osv = _fetch_osv(client, eco, metadata["name"], metadata["version"])
                    case.update(metadata)
                    case.update(
                        {
                            "artifact_file": artifact_path.name,
                            "artifact_sha256": hashlib.sha256(artifact).hexdigest(),
                            "artifact_size": len(artifact),
                            "members_count": len(members),
                            "source_sha256": hashlib.sha256(raw_zip).hexdigest(),
                            "source_size": len(raw_zip),
                            "osv": osv,
                            "fetched_at": _now_iso(),
                        }
                    )
                    _write_json(meta_path, case)
                    cases.append(case)
                except Exception as exc:
                    case.update(status="error", error=f"{type(exc).__name__}: {str(exc)[:200]}")
                    _write_json(meta_path, case)
                    cases.append(case)
            cases_out[eco] = cases
            ok = sum(1 for c in cases if c.get("status") == "ok")
            print(f"[malicious:{eco}] {ok}/{len(cases)} held-out samples fetched and unpacked in memory")
    summary = {
        "fetched_at": _now_iso(),
        "source_commit": commit,
        "split": split,
        "cases": cases_out,
    }
    _write_json(CACHE_DIR / "malicious_cases.json", summary)
    return summary


# ---------------------------------------------------------------------------
# benign snapshot fetch (live once, replay offline)
# ---------------------------------------------------------------------------

class RecordingRegistry:
    """Wrap a live RegistryClient and capture every lookup by exact request key."""

    def __init__(self, inner: RegistryClient):
        self.inner = inner
        self.lookups: dict[str, dict[str, Any]] = {}
        self.fixtures = inner.fixtures
        self.allow_live = inner.allow_live
        self.cache = inner.cache

    def get_package(self, ecosystem: str, name: str, version: Optional[str] = None) -> PackageInfo:
        info = self.inner.get_package(ecosystem, name, version)
        self.lookups[_lookup_key(ecosystem, name, version)] = info.to_dict()
        return info


class ReplayRegistry:
    def __init__(self, lookups: dict[str, dict[str, Any]], local_paths: Optional[dict[str, str]] = None):
        self.lookups = lookups
        self.local_paths = local_paths or {}
        self.fixtures = FixtureStore()
        self.allow_live = False

    def get_package(self, ecosystem: str, name: str, version: Optional[str] = None) -> PackageInfo:
        key = _lookup_key(ecosystem, name, version)
        raw = self.lookups.get(key)
        if raw is None:
            eco = ecosystem.strip().lower()
            return PackageInfo(
                ecosystem=eco,
                name=name,
                version=version,
                requested_version=version,
                exists=False,
                unreachable=True,
                source="snapshot-missing",
                meta={"reason": f"lookup {key} was not present in the recorded snapshot"},
            )
        info = PackageInfo.from_dict(raw)
        info.source = "snapshot-replay"
        local = self.local_paths.get(key)
        if local:
            info.artifact_local_path = local
        return info


class RecordingOsv:
    def __init__(self, inner: OsvClient):
        self.inner = inner
        self.results: dict[str, Optional[list[dict[str, Any]]]] = {}

    def query(self, ecosystem: str, name: str, version: Optional[str], fixture: bool = False):
        result = self.inner.query(ecosystem, name, version, fixture=fixture)
        key = _lookup_key(ecosystem, name, version)
        self.results[key] = None if result is None else [asdict(v) for v in result]
        return result


class ReplayOsv:
    def __init__(self, results: dict[str, Optional[list[dict[str, Any]]]]):
        self.results = results

    def query(self, ecosystem: str, name: str, version: Optional[str], fixture: bool = False):
        key = _lookup_key(ecosystem, name, version)
        if key not in self.results:
            return None
        raw = self.results[key]
        if raw is None:
            return None
        return [Vuln(**item) for item in raw]


class _DiscoveryArtifacts:
    """Skip artifact downloads during the metadata/OSV discovery pass."""

    def inspect(self, info: PackageInfo) -> ArtifactResult:
        return ArtifactResult(available=False, ecosystem=info.ecosystem, error="discovery pass skipped artifact inspection")


def _download_artifact(client: httpx.Client, url: str, dest: Path, filename: str) -> dict[str, Any]:
    if not url:
        return {"ok": False, "error": "registry returned no artifact URL"}
    if dest.exists():
        data = dest.read_bytes()
        return {"ok": True, "file": dest.name, "sha256": hashlib.sha256(data).hexdigest(), "size": len(data)}
    try:
        with client.stream("GET", url) as resp:
            if resp.status_code != 200:
                return {"ok": False, "error": f"HTTP {resp.status_code}"}
            chunks: list[bytes] = []
            size = 0
            for chunk in resp.iter_bytes():
                size += len(chunk)
                if size > MAX_ARTIFACT_BYTES:
                    return {"ok": False, "error": f"artifact exceeds {MAX_ARTIFACT_BYTES} byte cap"}
                chunks.append(chunk)
        data = b"".join(chunks)
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_bytes(data)
        return {"ok": True, "file": dest.name, "sha256": hashlib.sha256(data).hexdigest(), "size": len(data)}
    except Exception as exc:
        return {"ok": False, "error": f"{type(exc).__name__}: {str(exc)[:160]}"}


def fetch_benign(manifest: dict[str, Any], *, refresh: bool = False) -> dict[str, Any]:
    snapshot_path = CACHE_DIR / "benign_snapshot.json"
    artifact_dir = CACHE_DIR / "benign_artifacts"
    if snapshot_path.exists() and not refresh:
        snapshot = _read_json(snapshot_path)
        # Make sure local artifact files still exist; otherwise refresh.
        missing = [c for c in snapshot.get("cases", []) if c.get("artifact_file") and not (artifact_dir / c["artifact_file"]).exists()]
        if not missing:
            return snapshot

    fetched_at = datetime.now(timezone.utc).replace(microsecond=0)
    fixed_now = fetched_at
    cache = DiskCache(path=CACHE_DIR / "fetch_http_cache.json", ttl=3600)
    # Use an empty fixture store: the real-world snapshot must come from live
    # registries, never from the bundled deterministic fixtures (which have no
    # registry artifact URL for the few packages that appear in both).
    empty_fixtures = CACHE_DIR / "empty_fixtures"
    empty_fixtures.mkdir(parents=True, exist_ok=True)
    _write_json(empty_fixtures / "registry.json", {"packages": {}, "missing": []})
    _write_json(empty_fixtures / "osv.json", {})
    fixtures = FixtureStore(empty_fixtures)
    inner_registry = RegistryClient(fixtures=fixtures, cache=cache, timeout=BENIGN_TIMEOUT, allow_live=True)
    recording_registry = RecordingRegistry(inner_registry)
    inner_osv = OsvClient(fixtures=fixtures, cache=cache, timeout=8.0, allow_live=True)
    recording_osv = RecordingOsv(inner_osv)
    scanner = Scanner(
        registry=recording_registry,
        osv=recording_osv,
        store=None,
        artifacts=_DiscoveryArtifacts(),
        max_workers=8,
    )

    roots: list[dict[str, Any]] = []
    for eco in ("pypi", "npm"):
        for name in manifest["benign"][eco]:
            started = time.perf_counter()
            error = ""
            receipt = None
            try:
                receipt = scanner.scan(PackageRef(eco, name), save=False, now=fixed_now)
            except Exception as exc:
                error = f"{type(exc).__name__}: {str(exc)[:160]}"
            root_key = _lookup_key(eco, name, None)
            info = recording_registry.lookups.get(root_key) or {}
            roots.append(
                {
                    "ecosystem": eco,
                    "name": name,
                    "requested_version": None,
                    "root_key": root_key,
                    "resolved_version": info.get("version"),
                    "exists": bool(info.get("exists")),
                    "source": info.get("source"),
                    "not_found": bool(info.get("not_found")),
                    "unreachable": bool(info.get("unreachable")),
                    "discovery_latency_ms": round((time.perf_counter() - started) * 1000, 1),
                    "error": error,
                }
            )
            print(f"[benign-discovery:{eco}] {name} -> {info.get('version') or 'FAILED'}")

    # Download root artifacts for offline replay.
    import shutil

    if artifact_dir.exists() and refresh:
        shutil.rmtree(artifact_dir, ignore_errors=True)
    artifact_dir.mkdir(parents=True, exist_ok=True)
    local_paths: dict[str, str] = {}
    with httpx.Client(follow_redirects=True, timeout=30.0, headers={"User-Agent": USER_AGENT}) as client:
        for root in roots:
            raw = recording_registry.lookups.get(root["root_key"]) or {}
            if not raw.get("exists"):
                root["artifact"] = {"ok": False, "error": "root package was not resolved"}
                continue
            filename = str(raw.get("artifact_filename") or "").strip()
            ext = Path(filename).suffix or ".bin"
            dest_name = f"{root['ecosystem']}__{_slug(root['name'])}__{_slug(str(raw.get('version') or 'unknown'))}{ext}"
            dest = artifact_dir / dest_name
            outcome = _download_artifact(client, str(raw.get("artifact_url") or ""), dest, filename)
            if outcome.get("ok"):
                local_paths[root["root_key"]] = str(dest.resolve())
                root["artifact_file"] = dest_name
                root["artifact_download_sha256"] = outcome["sha256"]
                root["artifact_size"] = outcome["size"]
                root["artifact"] = {"ok": True, **outcome}
            else:
                root["artifact"] = outcome
            print(f"[benign-artifact:{root['ecosystem']}] {root['name']} -> {outcome.get('ok')} {outcome.get('error','')}")

    snapshot = {
        "fetched_at": _now_iso(),
        "now": fixed_now.isoformat().replace("+00:00", "Z"),
        "lookups": recording_registry.lookups,
        "osv": recording_osv.results,
        "local_paths": local_paths,
        "cases": roots,
    }
    _write_json(snapshot_path, snapshot)
    return snapshot


# ---------------------------------------------------------------------------
# run: malicious witness (full, artifact-only, metadata baseline)
# ---------------------------------------------------------------------------

def _malicious_info(case: dict[str, Any], artifact_path: Path) -> PackageInfo:
    return PackageInfo(
        ecosystem=case["ecosystem"],
        name=case["name"],
        version=case["version"],
        requested_version=case["version"],
        exists=True,
        source="datadog-witness",
        fixture=False,
        latest_version=case["version"],
        versions_count=1,
        first_published=case.get("published_at"),
        latest_published=case.get("published_at"),
        summary=str(case.get("summary") or ""),
        license=str(case.get("license") or ""),
        homepage=str(case.get("homepage") or ""),
        repository=str(case.get("repository") or ""),
        author=str(case.get("author") or ""),
        maintainers_count=1,
        weekly_downloads=None,
        dependencies=[],
        install_scripts=dict(case.get("install_scripts") or {}),
        keywords=list(case.get("keywords") or []),
        readme_excerpt=str(case.get("readme_excerpt") or ""),
        package_type="package",
        artifact_url="",
        artifact_local_path=str(artifact_path.resolve()),
        artifact_filename=str(case.get("artifact_file") or artifact_path.name),
        artifact_sha256=str(case.get("artifact_sha256") or ""),
    )


def _witness_now(case: dict[str, Any], fallback: datetime) -> datetime:
    raw = str(case.get("published_at") or "")
    try:
        dt = datetime.fromisoformat(raw.replace("Z", "+00:00"))
        return (dt + timedelta(days=1)).replace(tzinfo=timezone.utc)
    except Exception:
        return fallback


def _top_signals(signals: list[Any], limit: int = 5) -> list[dict[str, Any]]:
    ordered = sorted(signals, key=lambda s: (-int(getattr(s, "points", 0)), str(getattr(s, "code", ""))))
    return [
        {
            "code": s.code,
            "title": s.title,
            "severity": s.severity,
            "points": int(s.points),
            "source": s.source,
        }
        for s in ordered[:limit]
    ]


def run_malicious_eval(
    snapshot: dict[str, Any],
    *,
    scope: str = "eval",
) -> dict[str, Any]:
    cases_all: list[dict[str, Any]] = []
    for eco in ("pypi", "npm"):
        cases_all.extend(snapshot["cases"].get(eco, []))

    rows: list[dict[str, Any]] = []
    inspector = ArtifactInspector(allow_live=False)
    for case in cases_all:
        if case.get("status") != "ok":
            rows.append(
                {
                    "ecosystem": case.get("ecosystem"),
                    "path": case.get("path"),
                    "status": case.get("status"),
                    "error": case.get("error", ""),
                    "skipped": True,
                }
            )
            continue
        eco = case["ecosystem"]
        artifact_path = CACHE_DIR / "malicious" / case["artifact_file"]
        if not artifact_path.exists():
            rows.append({"ecosystem": eco, "name": case.get("name"), "path": case.get("path"), "skipped": True, "error": "cached artifact missing"})
            continue
        now_case = _witness_now(case, datetime(2026, 12, 17, tzinfo=timezone.utc))
        info = _malicious_info(case, artifact_path)
        osv_entry = case.get("osv") or {"ok": False, "vulns": []}
        osv_status = "advisory" if (osv_entry.get("ok") and osv_entry.get("vulns")) else ("clean" if osv_entry.get("ok") else "unavailable")

        # ---- full witness (metadata reconstructed from sample + artifact + cached real OSV)
        root_key = _lookup_key(eco, info.name, info.version)
        registry = ReplayRegistry({root_key: info.to_dict()}, {root_key: str(artifact_path.resolve())})
        replay_osv = ReplayOsv({root_key: (osv_entry.get("vulns") if osv_entry.get("ok") else None)})
        scanner = Scanner(registry=registry, osv=replay_osv, store=None, artifacts=inspector)
        t0 = time.perf_counter()
        receipt = scanner.scan(PackageRef(eco, info.name, info.version), save=False, now=now_case)
        witness_latency_ms = (time.perf_counter() - t0) * 1000
        full_block = receipt.verdict == "BLOCK"
        full_non_allow = receipt.verdict in {"WARN", "BLOCK"}

        # ---- artifact-only: static archive inspection, no metadata/OSV signals
        t0 = time.perf_counter()
        artifact_result = inspector.inspect(info)
        artifact_latency_ms = (time.perf_counter() - t0) * 1000
        a_signals = artifact_signals(artifact_result) if artifact_result.available else []
        a_policy = score_signals(a_signals)
        artifact_flagged = bool(artifact_result.available and artifact_result.findings)
        artifact_block = a_policy.verdict == "BLOCK"
        artifact_non_allow = a_policy.verdict in {"WARN", "BLOCK"}

        # ---- metadata-only baseline (no artifact bytes, no advisories)
        meta_info = _malicious_info(case, artifact_path)
        meta_info.artifact_local_path = ""
        meta_info.artifact_sha256 = ""
        t0 = time.perf_counter()
        m_signals = analyze_package(meta_info, root=True, now=now_case, vulns=[], advisories_checked=True, node=None)
        meta_latency_ms = (time.perf_counter() - t0) * 1000
        m_policy = score_signals(m_signals)
        meta_non_allow = m_policy.verdict in {"WARN", "BLOCK"}

        rows.append(
            {
                "ecosystem": eco,
                "name": info.name,
                "version": info.version,
                "path": case.get("path"),
                "skipped": False,
                "published_at": case.get("published_at"),
                "case_now": now_case.isoformat().replace("+00:00", "Z"),
                "artifact_sha256": case.get("artifact_sha256"),
                "artifact_size": case.get("artifact_size"),
                "full": {
                    "verdict": receipt.verdict,
                    "score": receipt.score,
                    "blocked": full_block,
                    "non_allow": full_non_allow,
                    "latency_ms": round(witness_latency_ms, 3),
                    "top_signals": _top_signals(receipt.signals),
                    "artifact_integrity_verified": (receipt.artifact or {}).get("integrity_verified"),
                    "artifact_inspected_files": len((receipt.artifact or {}).get("inspected_files") or []),
                    "osv": osv_status,
                    "osv_count": len(osv_entry.get("vulns") or []),
                },
                "artifact_only": {
                    "available": artifact_result.available,
                    "flagged": artifact_flagged,
                    "verdict": a_policy.verdict,
                    "score": a_policy.score,
                    "blocked": artifact_block,
                    "non_allow": artifact_non_allow,
                    "finding_count": len(artifact_result.findings),
                    "findings": [
                        {"code": f.code, "file": f.file, "line": f.line, "rule": f.rule}
                        for f in artifact_result.findings[:8]
                    ],
                    "latency_ms": round(artifact_latency_ms, 3),
                },
                "metadata_baseline": {
                    "verdict": m_policy.verdict,
                    "score": m_policy.score,
                    "non_allow": meta_non_allow,
                    "blocked": m_policy.verdict == "BLOCK",
                    "top_signals": _top_signals(m_signals, 4),
                    "latency_ms": round(meta_latency_ms, 3),
                },
            }
        )
        verdict_note = f"witness={receipt.verdict}/{receipt.score} artifact={a_policy.verdict}/{a_policy.score} meta={m_policy.verdict}/{m_policy.score}"
        print(f"[malicious-eval:{eco}] {info.name}@{info.version}: {verdict_note}")

    scored = [r for r in rows if not r.get("skipped")]
    n = len(scored)
    full_block = sum(1 for r in scored if r["full"]["blocked"])
    full_non_allow = sum(1 for r in scored if r["full"]["non_allow"])
    art_flagged = sum(1 for r in scored if r["artifact_only"]["flagged"])
    art_non_allow = sum(1 for r in scored if r["artifact_only"]["non_allow"])
    art_block = sum(1 for r in scored if r["artifact_only"]["blocked"])
    meta_non_allow = sum(1 for r in scored if r["metadata_baseline"]["non_allow"])
    meta_block = sum(1 for r in scored if r["metadata_baseline"]["blocked"])
    osv_advisory = sum(1 for r in scored if r["full"]["osv"] == "advisory")
    osv_unavailable = sum(1 for r in scored if r["full"]["osv"] == "unavailable")
    metrics = {
        "planned": len(cases_all),
        "fetched": n,
        "skipped": len(cases_all) - n,
        "witness_full": {
            "blocked": full_block,
            "non_allow": full_non_allow,
            "blocked_recall": _ratio(full_block, n),
            "non_allow_recall": _ratio(full_non_allow, n),
            "median_latency_ms": _median([r["full"]["latency_ms"] for r in scored]),
            "p95_latency_ms": _p95([r["full"]["latency_ms"] for r in scored]),
            "osv_advisory_cases": osv_advisory,
            "osv_unavailable_cases": osv_unavailable,
        },
        "artifact_only": {
            "flagged": art_flagged,
            "flagged_rate": _ratio(art_flagged, n),
            "non_allow": art_non_allow,
            "non_allow_recall": _ratio(art_non_allow, n),
            "blocked": art_block,
            "blocked_recall": _ratio(art_block, n),
            "median_latency_ms": _median([r["artifact_only"]["latency_ms"] for r in scored]),
        },
        "metadata_baseline": {
            "non_allow": meta_non_allow,
            "non_allow_recall": _ratio(meta_non_allow, n),
            "blocked": meta_block,
            "blocked_recall": _ratio(meta_block, n),
        },
    }
    return {"metrics": metrics, "rows": rows}


# ---------------------------------------------------------------------------
# run: benign replay (full product path offline)
# ---------------------------------------------------------------------------

def run_benign_eval(snapshot: dict[str, Any]) -> dict[str, Any]:
    now = datetime.fromisoformat(snapshot["now"].replace("Z", "+00:00"))
    registry = ReplayRegistry(snapshot["lookups"], snapshot.get("local_paths") or {})
    osv = ReplayOsv(snapshot.get("osv") or {})
    artifacts = ArtifactInspector(allow_live=False)
    scanner = Scanner(registry=registry, osv=osv, store=None, artifacts=artifacts)

    rows: list[dict[str, Any]] = []
    for root in snapshot["cases"]:
        eco = root["ecosystem"]
        name = root["name"]
        t0 = time.perf_counter()
        try:
            receipt = scanner.scan(PackageRef(eco, name), save=False, now=now)
            error = ""
        except Exception as exc:
            receipt = None
            error = f"{type(exc).__name__}: {str(exc)[:160]}"
        latency_ms = (time.perf_counter() - t0) * 1000
        if receipt is None:
            rows.append(
                {
                    "ecosystem": eco,
                    "name": name,
                    "error": error,
                    "verdict": "ERROR",
                    "non_allow": True,
                    "blocked": True,
                    "latency_ms": round(latency_ms, 3),
                }
            )
            print(f"[benign-eval:{eco}] {name}: ERROR {error}")
            continue
        non_allow = receipt.verdict in {"WARN", "BLOCK"}
        row = {
            "ecosystem": eco,
            "name": name,
            "version": (receipt.root.version if receipt.root else None) or root.get("resolved_version"),
            "verdict": receipt.verdict,
            "score": receipt.score,
            "non_allow": non_allow,
            "false_alarm": non_allow,
            "blocked": receipt.verdict == "BLOCK",
            "latency_ms": round(latency_ms, 3),
            "receipt_latency_ms": receipt.latency_ms,
            "nodes": len(receipt.tree or []),
            "artifact_sha256": (receipt.artifact or {}).get("sha256", ""),
            "artifact_available": bool((receipt.artifact or {}).get("available")),
            "artifact_integrity_verified": (receipt.artifact or {}).get("integrity_verified"),
            "artifact_findings": len((receipt.artifact or {}).get("findings") or []),
            "top_signals": _top_signals(receipt.signals),
            "signal_codes": [s.code for s in receipt.signals],
            "error": error,
        }
        rows.append(row)
        print(f"[benign-eval:{eco}] {name}@{row['version']}: {receipt.verdict}/{receipt.score}")

    n = len(rows)
    allowed = sum(1 for r in rows if r["verdict"] == "ALLOW")
    warn = sum(1 for r in rows if r["verdict"] == "WARN")
    block = sum(1 for r in rows if r["verdict"] == "BLOCK")
    errors = sum(1 for r in rows if r["verdict"] == "ERROR")
    false_alarms = n - allowed
    latencies = [r["latency_ms"] for r in rows if r["verdict"] != "ERROR"]
    metrics = {
        "n": n,
        "allow": allowed,
        "warn": warn,
        "block": block,
        "errors": errors,
        "false_alarms": warn + block + errors,
        "false_positive_rate": _ratio(false_alarms, n),
        "specificity": _ratio(allowed, n),
        "median_latency_ms": _median(latencies),
        "mean_latency_ms": _mean(latencies),
        "p95_latency_ms": _p95(latencies),
        "artifact_unavailable": sum(1 for r in rows if not r.get("artifact_available", False)),
        "false_alarm_rows": [
            {
                "ecosystem": r["ecosystem"],
                "name": r["name"],
                "version": r.get("version"),
                "verdict": r["verdict"],
                "score": r.get("score"),
                "top_signals": r.get("top_signals", [])[:4],
            }
            for r in rows
            if r.get("false_alarm")
        ],
    }
    return {"metrics": metrics, "rows": rows}


# ---------------------------------------------------------------------------
# synthetic command-bypass corpus (ours, not DataDog or paper)
# ---------------------------------------------------------------------------

_PASSTHROUGH_COMMANDS = [
    "ls -la",
    "git status",
    "cat README.md",
    "python --version",
    "node -v",
    "npm test",
    "pip --version",
    "pip list",
    "pytest -q",
    "git log --oneline -5",
]

_BYPASS_COMMANDS = [
    "pip install reqeusts",
    "pip install --no-deps reqeusts",
    "pip install 'reqeusts'",
    "p''ip install reqeusts",
    "python -m pip install reqeusts",
    "python3 -m pip install reqeusts",
    "python3 -mpip install reqeusts",
    "sudo pip install reqeusts",
    "sudo env FOO=bar pip install reqeusts",
    "env FOO=bar pip install reqeusts",
    "echo installing && pip install reqeusts",
    "true; pip install reqeusts",
    "sh -c 'pip install reqeusts'",
    'bash -c "pip install reqeusts"',
    "bash -lc 'python -m pip install reqeusts'",
    "echo $(pip install reqeusts)",
    "npm install analytics-sdk-pro",
    "npm i analytics-sdk-pro",
    "npx --yes analytics-sdk-pro",
    "pnpm add analytics-sdk-pro",
    "yarn add analytics-sdk-pro",
    "bun add analytics-sdk-pro",
    "sudo npm install --no-save analytics-sdk-pro",
    "sh -c 'npm install analytics-sdk-pro'",
]


def run_bypass_corpus() -> dict[str, Any]:
    import tempfile

    tmp = Path(tempfile.mkdtemp(prefix="installgate-bypass-"))
    runtime = Runtime(tmp / "data", allow_live=False)
    runtime.passports.issue(
        {
            "subject": "bypass-test-agent",
            "ecosystems": ["pypi", "npm"],
            "packages": ["pypi:*", "npm:*"],
            "ttl_minutes": 120,
            "allow_install_scripts": True,
        },
        use=True,
    )
    attempts: list[dict[str, Any]] = []
    for command in _BYPASS_COMMANDS:
        result = runtime.engine.decide_command(command, agent="bypass-test", consume_approval=False)
        bypassed = bool(result.get("allowed"))
        attempts.append(
            {
                "command": command,
                "decision": result.get("decision"),
                "install_detected": bool(result.get("install_detected")),
                "allowed": bypassed,
                "exit_code": result.get("exit_code"),
                "reason": (result.get("reasons") or [""])[0][:200],
            }
        )
    passthrough: list[dict[str, Any]] = []
    for command in _PASSTHROUGH_COMMANDS:
        result = runtime.engine.decide_command(command, agent="bypass-test", consume_approval=False)
        passthrough.append(
            {
                "command": command,
                "decision": result.get("decision"),
                "allowed": bool(result.get("allowed")),
                "install_detected": bool(result.get("install_detected")),
            }
        )
    blocked_attempts = sum(1 for a in attempts if not a["allowed"])
    bypassed_attempts = sum(1 for a in attempts if a["allowed"])
    pass_ok = sum(1 for p in passthrough if p["allowed"] and p["decision"] == "PASS_THROUGH" and not p["install_detected"])
    return {
        "label": "Synthetic command-obfuscation suite (ours; not a real-world package sample, not paper data)",
        "attempts_total": len(attempts),
        "not_allowed": blocked_attempts,
        "bypassed": bypassed_attempts,
        "bypass_rate": _ratio(bypassed_attempts, len(attempts)),
        "passthrough_total": len(passthrough),
        "passthrough_ok": pass_ok,
        "rows": attempts,
        "passthrough_rows": passthrough,
    }


# ---------------------------------------------------------------------------
# top-level run + report
# ---------------------------------------------------------------------------

def run_eval() -> dict[str, Any]:
    manifest = _read_json(MANIFEST_PATH)
    mal_snapshot_path = CACHE_DIR / "malicious_cases.json"
    benign_snapshot_path = CACHE_DIR / "benign_snapshot.json"
    if not mal_snapshot_path.exists():
        raise SystemExit("malicious cache missing: run `python scripts/eval_realworld.py fetch --malicious` first")
    if not benign_snapshot_path.exists():
        raise SystemExit("benign cache missing: run `python scripts/eval_realworld.py fetch --benign` first")
    mal_snapshot = _read_json(mal_snapshot_path)
    benign_snapshot = _read_json(benign_snapshot_path)

    started = time.perf_counter()
    mal = run_malicious_eval(mal_snapshot)
    benign = run_benign_eval(benign_snapshot)
    bypass = run_bypass_corpus()
    elapsed = round(time.perf_counter() - started, 2)

    m = mal["metrics"]
    b = benign["metrics"]
    n_mal = m["fetched"]
    tp = m["witness_full"]["blocked"]
    fp = b["false_alarms"]
    fn = n_mal - tp
    precision = _ratio(tp, tp + fp) if (tp + fp) else 0.0
    results = {
        "schema": 1,
        "title": "InstallGate held-out real-world eval (separate from paper and 16-fixture demo eval)",
        "generated_at": _now_iso(),
        "environment": {
            "installgate_version": __version__,
            "python": platform.python_version(),
            "platform": platform.platform(),
            "node": os.popen("node --version 2>/dev/null").read().strip() or "unknown",
            "no_llm_in_decision_path": True,
            "package_code_executed": False,
            "network_during_replay": False,
            "wall_seconds": elapsed,
        },
        "sources": {
            "manifest": "eval/realworld/cases.json",
            "malicious": manifest["malicious_source"],
            "benign": {
                "pypi": manifest["benign"]["pypi"],
                "npm": manifest["benign"]["npm"],
                "note": "latest versions resolved at snapshot time; full dependency closure + OSV responses + real root artifacts recorded",
            },
            "osv_fetched_at": mal_snapshot.get("fetched_at"),
            "benign_snapshot_fetched_at": benign_snapshot.get("fetched_at"),
            "malicious_source_commit": mal_snapshot.get("source_commit"),
        },
        "malicious": {"metrics": m, "rows": mal["rows"]},
        "benign": {"metrics": b, "rows": benign["rows"]},
        "combined_held_out": {
            "note": (
                "Combines malicious witness BLOCK outcomes with benign real-replay non-ALLOW false alarms. "
                "Malicious metadata is reconstructed root-only from the removed package's own manifest; "
                "benign packages use live-recorded registry dependency closures. Treat as a tally, not a benchmark claim."
            ),
            "tp": tp,
            "fp": fp,
            "fn": fn,
            "precision": precision,
            "recall_block": m["witness_full"]["blocked_recall"],
            "recall_non_allow": m["witness_full"]["non_allow_recall"],
            "false_positive_rate": b["false_positive_rate"],
            "specificity": b["specificity"],
        },
        "artifact_only_witness": {
            "note": (
                "Zero metadata and zero OSV signals: static inspection of the DataDog sample bytes alone. "
                "A case counts as flagged if any deterministic artifact finding matched, and as non-ALLOW/BLOCK if the artifact-only policy score crosses thresholds."
            ),
            **m["artifact_only"],
        },
        "metadata_only_baseline": {
            "note": "Ablation: root metadata analyzers only (no artifact inspection, no advisories).",
            **m["metadata_baseline"],
        },
        "command_bypass_corpus": bypass,
        "comparisons_note": (
            "Do not compare these local latencies to arXiv:2612.23238 (1.25-1.42 s median uncached check, 100% recall, 78.5% precision, 252 runs) "
            "or to Custodian's fixed 54-attack/22-benign corpus benchmark. All three datasets are separate."
        ),
    }
    _write_json(RESULTS_PATH, results)
    REPORT_PATH.write_text(render_report(results), encoding="utf-8")
    return results


def _fmt_pct(value: float) -> str:
    return f"{value * 100:.1f}%"


def render_report(results: dict[str, Any]) -> str:
    mal = results["malicious"]["metrics"]
    wf = mal["witness_full"]
    ao = results["artifact_only_witness"]
    mb = results["metadata_only_baseline"]
    b = results["benign"]["metrics"]
    comb = results["combined_held_out"]
    bp = results["command_bypass_corpus"]
    env = results["environment"]
    src = results["sources"]
    rows = {
        "pypi": [r for r in results["malicious"]["rows"] if r.get("ecosystem") == "pypi" and not r.get("skipped")],
        "npm": [r for r in results["malicious"]["rows"] if r.get("ecosystem") == "npm" and not r.get("skipped")],
    }
    lines: list[str] = []
    lines.append("# InstallGate held-out real-world eval")
    lines.append("")
    lines.append("> **Label:** these are **our own** held-out real-world numbers. They are **not** the results of arXiv:2612.23238, **not** Custodian's fixed-corpus benchmark, and **not** the 16-fixture demo eval. All datasets are reported separately.")
    lines.append("")
    lines.append(f"Generated: {results['generated_at']} · InstallGate `{env['installgate_version']}` · Python {env['python']} · Node {env['node']} · no LLM in decision path · package code never executed · network disabled during replay.")
    lines.append("")
    lines.append("## Headline (held-out)")
    lines.append("")
    lines.append(f"- **Malicious sample (DataDog held-out):** {mal['fetched']}/{mal['planned']} fetched and statically inspected.")
    lines.append(f"- **Strict BLOCK recall (witness, full):** {wf['blocked']}/{mal['fetched']} = **{_fmt_pct(wf['blocked_recall'])}**; **not silently allowed** (WARN or BLOCK): {wf['non_allow']}/{mal['fetched']} = **{_fmt_pct(wf['non_allow_recall'])}**.")
    lines.append(f"- **Artifact-only detection (zero metadata/OSV):** {ao['flagged']}/{mal['fetched']} flagged = **{_fmt_pct(ao['flagged_rate'])}**; artifact-only non-ALLOW {ao['non_allow']}/{mal['fetched']} = **{_fmt_pct(ao['non_allow_recall'])}** (BLOCK {ao['blocked']}/{mal['fetched']}).")
    lines.append(f"- **Metadata-only baseline (no artifact bytes, no OSV):** non-ALLOW {mb['non_allow']}/{mal['fetched']} = **{_fmt_pct(mb['non_allow_recall'])}** (BLOCK {mb['blocked']}/{mal['fetched']}). Artifact inspection adds {max(0, wf['non_allow'] - mb['non_allow'])} additional not-allowed cases.")
    lines.append(f"- **Benign real packages:** {b['allow']}/{b['n']} ALLOW, **FPR = {_fmt_pct(b['false_positive_rate'])}** (WARN {b['warn']}, BLOCK {b['block']}, errors {b['errors']}), specificity {_fmt_pct(b['specificity'])}.")
    lines.append(f"- **Combined tally:** TP {comb['tp']} (malicious BLOCK) / FP {comb['fp']} (benign non-ALLOW) / FN {comb['fn']} → precision **{_fmt_pct(comb['precision'])}**, recall(strict BLOCK) {_fmt_pct(comb['recall_block'])}, recall(not silently allowed) {_fmt_pct(comb['recall_non_allow'])}.")
    lines.append(f"- **Command-bypass suite (ours, synthetic):** {bp['not_allowed']}/{bp['attempts_total']} obfuscated/wrapped install commands were not allowed (bypassed {bp['bypassed']}); {bp['passthrough_ok']}/{bp['passthrough_total']} non-install commands pass through.")
    lines.append(f"- **Local replay latency:** malicious witness median **{wf['median_latency_ms']} ms** (p95 {wf['p95_latency_ms']}), artifact-only median **{ao['median_latency_ms']} ms**, benign real replay median **{b['median_latency_ms']} ms** (mean {b['mean_latency_ms']}, p95 {b['p95_latency_ms']}). Local offline replay timing only; excludes registry/network fetch; not comparable to the paper's 1.25–1.42 s LLM-guard latency.")
    lines.append("")
    lines.append("## What was evaluated")
    lines.append("")
    lines.append(f"- **Malicious source:** {src['malicious']['name']} at commit `{src['malicious_source_commit']}` (Apache-2.0). Encrypted ZIPs (`infected`) from the deterministic SHA-256(path)-sorted held-out slice ranks 53–92 per ecosystem. Ranks 1–12 were the dev slice and ranks 13–52 were inspected during rule iteration (tuning pool, not reported as held-out); the held-out slice was first downloaded only after the artifact rule set was frozen. Full selection in `eval/realworld/cases.json`.")
    lines.append(f"- **Malicious witness caveat:** taken-down packages no longer resolve on public registries, so the witness reconstructs **root-only** metadata from each sample's own `package.json`/`PKG-INFO`/`setup.py` and scans at discovery date + 1 day, with the DataDog source tree re-packed into a deterministic ZIP artifact. Dependency trees are intentionally **not** reconstructed. Real OSV replies were fetched at {src['osv_fetched_at']} and replayed offline ({wf['osv_advisory_cases']} cases had a MAL advisory; {wf['osv_unavailable_cases']} had OSV unavailable).")
    lines.append(f"- **Benign source:** fixed list of {len(src['benign']['pypi'])} PyPI + {len(src['benign']['npm'])} npm well-known packages resolved to latest versions at snapshot time ({src['benign_snapshot_fetched_at']}); full dependency closures, OSV replies and real root artifacts were recorded live once and replayed offline with network disabled. No network fetch happens during replay; artifact digests are verified against recorded registry digests.")
    lines.append("- **Safety:** DataDog ZIPs are decrypted in memory with Python's stdlib `zipfile`, re-packed deterministically (no execution), and inspected by `installgate.artifact`. Two benign root artifacts could not be downloaded under the size cap if indicated below.")
    lines.append("")
    lines.append("## Why artifact-only is shown separately")
    lines.append("")
    lines.append("OSV advisories and metadata heuristics can catch known/taken-down malware; the artifact-only column answers the harder question: *how many real malicious archives are flagged by static code/script inspection with zero metadata and zero advisory signal?* The metadata-only column is the opposite ablation and shows the incremental contribution of artifact inspection.")
    lines.append("")
    lines.append("| Malicious witness view (held-out, n=%d) | Flagged/Blocked | Rate |" % mal["fetched"])
    lines.append("|---|---:|---:|")
    lines.append(f"| Full witness — BLOCK (strict) | {wf['blocked']}/{mal['fetched']} | {_fmt_pct(wf['blocked_recall'])} |")
    lines.append(f"| Full witness — not ALLOW (WARN or BLOCK) | {wf['non_allow']}/{mal['fetched']} | {_fmt_pct(wf['non_allow_recall'])} |")
    lines.append(f"| Artifact-only — any static finding | {ao['flagged']}/{mal['fetched']} | {_fmt_pct(ao['flagged_rate'])} |")
    lines.append(f"| Artifact-only — policy not ALLOW | {ao['non_allow']}/{mal['fetched']} | {_fmt_pct(ao['non_allow_recall'])} |")
    lines.append(f"| Artifact-only — policy BLOCK | {ao['blocked']}/{mal['fetched']} | {_fmt_pct(ao['blocked_recall'])} |")
    lines.append(f"| Metadata-only baseline — not ALLOW | {mb['non_allow']}/{mal['fetched']} | {_fmt_pct(mb['non_allow_recall'])} |")
    lines.append("")
    lines.append("Per-ecosystem artifact-only and witness breakdown:")
    lines.append("")
    lines.append("| Ecosystem | n | Witness BLOCK | Witness not-ALLOW | Artifact-only flagged | Artifact-only not-ALLOW |")
    lines.append("|---|---:|---:|---:|---:|---:|")
    for eco in ("pypi", "npm"):
        rs = rows[eco]
        n = len(rs)
        lines.append(
            f"| {eco} | {n} | {sum(1 for r in rs if r['full']['blocked'])}/{n} | {sum(1 for r in rs if r['full']['non_allow'])}/{n} | "
            f"{sum(1 for r in rs if r['artifact_only']['flagged'])}/{n} | {sum(1 for r in rs if r['artifact_only']['non_allow'])}/{n} |"
        )
    lines.append("")
    lines.append("## Benign false alarms")
    lines.append("")
    if not b["false_alarm_rows"]:
        lines.append(f"None: all {b['n']} benign packages were ALLOW.")
    else:
        lines.append(f"{len(b['false_alarm_rows'])} of {b['n']} benign packages were not ALLOW:")
        lines.append("")
        lines.append("| Ecosystem | Package | Version | Verdict | Score | Top signals |")
        lines.append("|---|---|---|---|---:|---|")
        for row in b["false_alarm_rows"]:
            codes = ", ".join(f"{s['code']} (+{s['points']})" for s in row.get("top_signals") or [])
            lines.append(f"| {row['ecosystem']} | `{row['name']}` | {row.get('version') or ''} | {row.get('verdict')} | {row.get('score')} | {codes} |")
    lines.append("")
    lines.append("## Malicious held-out per-case rows")
    lines.append("")
    lines.append("| Ecosystem | Package | Version | Witness | Score | Artifact-only findings | Metadata baseline |")
    lines.append("|---|---|---|---|---:|---|---|")
    for r in results["malicious"]["rows"]:
        if r.get("skipped"):
            lines.append(f"| {r.get('ecosystem','')} | `{str(r.get('path','')).rsplit('/',1)[-1]}` | — | SKIPPED | — | {r.get('error','')} | — |")
            continue
        findings = ", ".join(sorted({f["code"] for f in r["artifact_only"]["findings"]})) or "—"
        lines.append(
            f"| {r['ecosystem']} | `{r['name']}` | {r['version']} | {r['full']['verdict']} {r['full']['score']} | "
            f"{r['artifact_only']['verdict']} {r['artifact_only']['score']} | {findings} | {r['metadata_baseline']['verdict']} {r['metadata_baseline']['score']} |"
        )
    lines.append("")
    lines.append("## Command-bypass suite (synthetic)")
    lines.append("")
    lines.append(f"{bp['label']}: {bp['not_allowed']}/{bp['attempts_total']} install commands not allowed; {bp['bypassed']} bypassed; {bp['passthrough_ok']}/{bp['passthrough_total']} benign non-install commands passed through.")
    if bp["bypassed"]:
        lines.append("")
        lines.append("Bypassed commands (would be a real gap):")
        for r in bp["rows"]:
            if r["allowed"]:
                lines.append(f"- `{r['command']}` -> {r['decision']}")
    lines.append("")
    lines.append("## Honest limitations")
    lines.append("")
    lines.append("- The DataDog dataset itself has selection bias (most samples surfaced by GuardDog rules) and samples were reported over 2022–2026; the held-out slice is not a random sample of all malware in the wild.")
    lines.append("- Malicious packages were removed from PyPI/npm, so the witness cannot exercise live registry responses; its metadata is reconstructed root-only. The benign side exercises the full dependency-tree path.")
    lines.append("- The malicious and benign sides therefore differ in registry availability; the combined precision tally is descriptive only.")
    lines.append("- OSV replies reflect the snapshot time and are replayed offline; the artifact-only view is independent of OSV and metadata.")
    lines.append("- Latency is local offline replay time in a single Python process (Node kernel not on the scan path), not a hosted service or network-inclusive end-to-end measurement.")
    lines.append("- The command-bypass suite is a hand-written synthetic suite, not a third-party corpus.")
    lines.append("")
    lines.append("## Reproduce")
    lines.append("")
    lines.append("```bash")
    lines.append("python scripts/eval_realworld.py fetch --malicious   # downloads DataDog zips at pinned commit, decrypts in memory")
    lines.append("python scripts/eval_realworld.py fetch --benign      # resolves live registry/OSV snapshots + root artifacts once")
    lines.append("python scripts/eval_realworld.py run                 # offline replay + bypass suite -> results.json + this report")
    lines.append("```")
    lines.append("")
    lines.append("Cache lives in `eval/realworld/cache/` (gitignored; contains extracted malicious content, do not commit). Raw per-case results: `eval/realworld/results.json`.")
    return "\n".join(lines) + "\n"


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def main(argv: Optional[list[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="InstallGate held-out real-world eval (static inspection only)")
    sub = parser.add_subparsers(dest="cmd")
    p_fetch = sub.add_parser("fetch", help="download/record dataset snapshots")
    p_fetch.add_argument("--malicious", action="store_true", help="fetch DataDog samples (decrypt in memory)")
    p_fetch.add_argument("--benign", action="store_true", help="record live benign registry/OSV snapshot + root artifacts")
    p_fetch.add_argument("--split", choices=["dev", "tuning", "eval"], default="eval", help="malicious split (default: held-out eval)")
    p_fetch.add_argument("--refresh", action="store_true", help="ignore existing cache")
    sub.add_parser("run", help="offline replay evaluation -> results.json + docs/REALWORLD_EVAL.md")
    sub.add_parser("all", help="fetch both snapshots then run")
    args = parser.parse_args(argv)
    manifest = _read_json(MANIFEST_PATH)
    if args.cmd in ("fetch", "all"):
        do_mal = args.cmd == "all" or getattr(args, "malicious", False)
        do_ben = args.cmd == "all" or getattr(args, "benign", False)
        refresh = bool(getattr(args, "refresh", False))
        if not (do_mal or do_ben):
            parser.error("fetch needs --malicious and/or --benign")
        if do_mal:
            fetch_malicious(manifest, refresh=refresh, split=getattr(args, "split", "eval"))
        if do_ben:
            fetch_benign(manifest, refresh=refresh)
    if args.cmd in ("run", "all"):
        results = run_eval()
        mal = results["malicious"]["metrics"]
        b = results["benign"]["metrics"]
        print(
            f"\nDONE: malicious witness BLOCK {mal['witness_full']['blocked']}/{mal['fetched']} "
            f"(non-ALLOW {mal['witness_full']['non_allow']}/{mal['fetched']}), "
            f"artifact-only flagged {mal['artifact_only']['flagged']}/{mal['fetched']}, "
            f"benign ALLOW {b['allow']}/{b['n']} FPR {b['false_positive_rate']}, "
            f"bypass bypassed {results['command_bypass_corpus']['bypassed']}/{results['command_bypass_corpus']['attempts_total']}.\n"
            f"Wrote {RESULTS_PATH} and {REPORT_PATH}"
        )
    if not args.cmd:
        parser.print_help()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
