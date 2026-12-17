"""Registry clients: deterministic fixture overlay first, then live PyPI / npm."""

from __future__ import annotations

import json
import os
import re
import time
from dataclasses import dataclass, field, asdict
from pathlib import Path
from typing import Any, Optional
from urllib.parse import quote

import httpx

_FIXTURE_DIR = Path(__file__).resolve().parent / "fixtures"


def _as_iso(value: Any) -> Optional[str]:
    if isinstance(value, str) and value.strip():
        return value.strip()
    return None


def _clean_text(value: Any, limit: int = 160) -> str:
    if value is None:
        return ""
    if isinstance(value, dict):
        value = value.get("url") or value.get("type") or ""
    if isinstance(value, list):
        value = ", ".join(str(v) for v in value)
    text = re.sub(r"\s+", " ", str(value)).strip()
    if text.lower() in {"unknown", "none", "n/a", "unlicensed"}:
        return ""
    return text[:limit]


_EXACT_PYPI_RE = re.compile(r"^==\s*v?([0-9][0-9A-Za-z._!+-]*)$")
_EXACT_NPM_RE = re.compile(r"^v?(\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?)$")


def exact_version_from_spec(spec: Optional[str]) -> Optional[str]:
    """Return an exact pinned version if the spec is a simple exact pin."""
    if not spec:
        return None
    s = spec.strip()
    m = _EXACT_PYPI_RE.match(s)
    if m:
        return m.group(1)
    if re.match(r"^\d+(?:\.\d+){1,3}(?:[-+][0-9A-Za-z.-]+)?$", s):
        return s
    m = _EXACT_NPM_RE.match(s)
    if m:
        return m.group(1)
    return None


@dataclass
class DepSpec:
    name: str
    spec: Optional[str] = None
    version: Optional[str] = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class PackageInfo:
    ecosystem: str
    name: str
    version: Optional[str] = None
    requested_version: Optional[str] = None
    exists: bool = True
    not_found: bool = False
    unreachable: bool = False
    source: str = "live"  # fixture | live | fixture-missing | unreachable
    fixture: bool = False
    latest_version: Optional[str] = None
    versions_count: int = 0
    first_published: Optional[str] = None
    latest_published: Optional[str] = None
    summary: str = ""
    license: str = ""
    homepage: str = ""
    repository: str = ""
    author: str = ""
    maintainers_count: int = 0
    weekly_downloads: Optional[int] = None
    dependencies: list[DepSpec] = field(default_factory=list)
    install_scripts: dict[str, str] = field(default_factory=dict)
    keywords: list[str] = field(default_factory=list)
    readme_excerpt: str = ""
    package_type: str = "package"
    artifact_url: str = ""
    artifact_local_path: str = ""  # offline replay snapshots (real-world eval, air-gapped runs)
    artifact_filename: str = ""
    artifact_sha256: str = ""
    artifact_integrity: str = ""
    artifact_shasum: str = ""
    meta: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        return d

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "PackageInfo":
        data = dict(data)
        deps = [DepSpec(**d) if isinstance(d, dict) else d for d in data.get("dependencies", [])]
        data["dependencies"] = deps
        return cls(**data)


def _pypi_deps(requires_dist: Any) -> list[DepSpec]:
    deps: list[DepSpec] = []
    if not isinstance(requires_dist, list):
        return deps
    for raw in requires_dist:
        if not isinstance(raw, str):
            continue
        text = raw.split(";", 1)[0].strip()  # drop environment markers
        m = re.match(r"^([A-Za-z0-9][A-Za-z0-9._-]*)\s*(?:\[[^\]]*\])?\s*(.*)$", text)
        if not m:
            continue
        name, spec = m.group(1), m.group(2).strip()
        if not name:
            continue
        deps.append(DepSpec(name=name, spec=spec or None, version=exact_version_from_spec(spec)))
    # de-duplicate by name, keep first
    seen: set[str] = set()
    unique: list[DepSpec] = []
    for dep in deps:
        key = dep.name.lower()
        if key in seen:
            continue
        seen.add(key)
        unique.append(dep)
    return unique


def _infer_package_type(name: str, summary: str, keywords: list[str], readme: str = "") -> str:
    kw = {k.lower() for k in keywords}
    n = name.lower()
    blob = f"{summary}\n{readme}".lower()
    if "agent-skill" in kw or "claude-skill" in kw or n.startswith("skill-") or "agent skill" in blob[:400]:
        return "skill"
    if (
        "mcp" in kw
        or "model-context-protocol" in kw
        or "mcp-server" in kw
        or n.startswith("mcp-")
        or "model context protocol" in blob[:400]
    ):
        return "mcp"
    return "package"


class FixtureStore:
    """Bundled demo registry + OSV fixtures (offline deterministic)."""

    def __init__(self, dir_path: str | Path | None = None):
        self.dir = Path(dir_path) if dir_path else _FIXTURE_DIR
        self._registry = json.loads((self.dir / "registry.json").read_text())
        self._osv = json.loads((self.dir / "osv.json").read_text())
        self._packages: dict[str, dict[str, Any]] = self._registry.get("packages", {})
        self._missing: list[dict[str, Any]] = self._registry.get("missing", [])
        self._missing_keys = {f"{m['ecosystem']}:{m['name'].lower()}" for m in self._missing}

    def package_raw(self, ecosystem: str, name: str) -> Optional[dict[str, Any]]:
        return self._packages.get(f"{ecosystem}:{name.strip().lower()}")

    def is_missing(self, ecosystem: str, name: str) -> bool:
        return f"{ecosystem}:{name.strip().lower()}" in self._missing_keys

    def artifact_path(self, ecosystem: str, name: str, version: str | None) -> Optional[Path]:
        """Bundled deterministic fixture archive path (if one exists)."""
        safe = re.sub(r"[^A-Za-z0-9._-]+", "_", name.strip())
        ver = re.sub(r"[^A-Za-z0-9._-]+", "_", str(version or "latest"))
        folder = self.dir / "artifacts" / ecosystem.strip().lower()
        suffixes = [".whl", ".tar.gz", ".tgz", ".zip"]
        for suffix in suffixes:
            for candidate in (
                folder / f"{safe}-{ver}{suffix}",
                folder / f"{safe}{suffix}",
            ):
                if candidate.exists():
                    return candidate
        return None

    def osv(self, ecosystem: str, name: str, version: Optional[str]) -> Optional[list[dict[str, Any]]]:
        key = f"{ecosystem}:{name.strip().lower()}@{version or ''}"
        if key in self._osv:
            val = self._osv[key]
            if isinstance(val, list):
                return val
        return None

    def chips(self) -> list[dict[str, Any]]:
        chips = []
        for key, raw in self._packages.items():
            if raw.get("chip"):
                eco, name = key.split(":", 1)
                chips.append({
                    "ecosystem": eco,
                    "name": raw.get("name", name),
                    "label": raw.get("chip_label", raw.get("summary", "")),
                    "chip": raw.get("chip", ""),
                    "expected": raw.get("expected", ""),
                    "order": raw.get("chip_order", 99),
                })
        for m in self._missing:
            if m.get("chip"):
                chips.append({
                    "ecosystem": m["ecosystem"],
                    "name": m["name"],
                    "label": m.get("chip_label", "Hallucinated name"),
                    "chip": m.get("chip", ""),
                    "expected": m.get("expected", "risky"),
                    "order": m.get("chip_order", 99),
                })
        chips.sort(key=lambda c: (c["order"], c["name"]))
        return chips

    def eval_cases(self) -> list[dict[str, Any]]:
        """All labelled demo cases (benign + risky, including missing)."""
        cases: list[dict[str, Any]] = []
        for key, raw in self._packages.items():
            eco, name = key.split(":", 1)
            cases.append({
                "ecosystem": eco,
                "name": raw.get("name", name),
                "expected": raw.get("expected", "benign"),
                "label": raw.get("chip_label", raw.get("summary", "")),
            })
        for m in self._missing:
            cases.append({
                "ecosystem": m["ecosystem"],
                "name": m["name"],
                "expected": m.get("expected", "risky"),
                "label": m.get("chip_label", "Hallucinated package name"),
            })
        return cases

    def all_package_keys(self) -> list[tuple[str, str]]:
        out = []
        for key in self._packages:
            eco, name = key.split(":", 1)
            out.append((eco, name))
        return out


class DiskCache:
    """Tiny JSON cache with TTL. Falls back to memory if the disk is unwritable."""

    def __init__(self, path: str | Path | None = None, ttl: int = 3600):
        if path is None:
            data_dir = Path(os.environ.get("INSTALLGATE_DATA", Path.cwd() / "data"))
            path = data_dir / "cache.json"
        self.path = Path(path)
        self.ttl = ttl
        self._mem: dict[str, dict[str, Any]] = {}
        self._loaded = False
        self._dirty = False

    def _load(self) -> None:
        if self._loaded:
            return
        self._loaded = True
        try:
            if self.path.exists():
                self._mem = json.loads(self.path.read_text())
        except Exception:
            self._mem = {}

    def _flush(self) -> None:
        if not self._dirty:
            return
        try:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            tmp = self.path.with_suffix(".tmp")
            tmp.write_text(json.dumps(self._mem))
            tmp.replace(self.path)
            self._dirty = False
        except Exception:
            pass  # memory cache still works

    def get(self, key: str) -> Optional[Any]:
        self._load()
        item = self._mem.get(key)
        if not item:
            return None
        if time.time() - item.get("t", 0) > self.ttl:
            return None
        return item.get("v")

    def set(self, key: str, value: Any) -> None:
        self._load()
        self._mem[key] = {"t": time.time(), "v": value}
        self._dirty = True
        self._flush()


class RegistryClient:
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

    # ---------- public API ----------
    def get_package(self, ecosystem: str, name: str, version: str | None = None) -> PackageInfo:
        eco = ecosystem.strip().lower()
        if eco in {"pip", "python", "py"}:
            eco = "pypi"
        name = name.strip()
        if not name:
            return PackageInfo(ecosystem=eco, name=name, version=version, exists=False, not_found=True, source="fixture")
        req_ver = version.strip() if isinstance(version, str) and version.strip() else None

        # 1) deterministic fixtures
        raw = self.fixtures.package_raw(eco, name)
        if raw is not None:
            return self._from_fixture(eco, raw, requested_version=req_ver)
        if self.fixtures.is_missing(eco, name):
            return PackageInfo(
                ecosystem=eco, name=name, version=req_ver, requested_version=req_ver,
                exists=False, not_found=True, source="fixture-missing", fixture=True,
                meta={"reason": "name is not present in the demo registry (missing fixture)"},
            )

        # 2) cache
        cache_key = f"{eco}:{name.lower()}" + (f"@{req_ver}" if req_ver else "")
        cached = self.cache.get(cache_key)
        if isinstance(cached, dict):
            try:
                info = PackageInfo.from_dict(cached)
                info.source = "cache"
                return info
            except Exception:
                pass

        # 3) live registry
        if not self.allow_live:
            return PackageInfo(
                ecosystem=eco, name=name, version=req_ver, requested_version=req_ver,
                exists=False, unreachable=True, source="unreachable",
                meta={"reason": "live registry disabled"},
            )
        try:
            if eco == "pypi":
                info = self._fetch_pypi(name, req_ver)
            elif eco == "npm":
                info = self._fetch_npm(name, req_ver)
            else:
                return PackageInfo(
                    ecosystem=eco, name=name, version=req_ver, exists=False, unreachable=True,
                    source="unreachable", meta={"reason": f"unsupported ecosystem {eco!r}"},
                )
        except _NotFound as exc:
            return PackageInfo(
                ecosystem=eco, name=name, version=req_ver, requested_version=req_ver,
                exists=False, not_found=True, source="live", meta={"reason": str(exc)},
            )
        except Exception as exc:  # network / parse failure → never silently allow
            return PackageInfo(
                ecosystem=eco, name=name, version=req_ver, requested_version=req_ver,
                exists=False, unreachable=True, source="unreachable",
                meta={"reason": f"registry lookup failed: {type(exc).__name__}: {str(exc)[:140]}"},
            )
        if info.not_found:
            return info
        self.cache.set(cache_key, info.to_dict())
        return info

    # ---------- fixtures ----------
    def _from_fixture(self, eco: str, raw: dict[str, Any], requested_version: str | None) -> PackageInfo:
        versions: dict[str, dict[str, Any]] = raw.get("versions", {}) or {}
        latest = raw.get("latest_version")
        chosen = requested_version if requested_version and requested_version in versions else (latest or (next(iter(versions), None)))
        version_data = versions.get(chosen, {}) if chosen else {}
        if requested_version and versions and requested_version not in versions:
            # version not present in fixture: still return latest metadata but note it
            meta = {"requested_version": requested_version, "resolved_version": chosen,
                    "note": f"fixture has no version {requested_version}; resolved latest"}
        else:
            meta = {}
        dep_map = version_data.get("dependencies", {}) or {}
        deps: list[DepSpec] = []
        if isinstance(dep_map, dict):
            for dname, dspec in dep_map.items():
                spec = dspec if isinstance(dspec, str) else None
                deps.append(DepSpec(name=dname, spec=spec, version=exact_version_from_spec(spec)))
        install_scripts = version_data.get("install_scripts") or raw.get("install_scripts") or {}
        install_scripts = {str(k): str(v) for k, v in dict(install_scripts).items() if isinstance(v, (str, int, float))}
        keywords = raw.get("keywords", [])
        if isinstance(keywords, str):
            keywords = [k.strip() for k in keywords.split(",") if k.strip()]
        summary = raw.get("summary", "")
        readme = raw.get("readme_excerpt", "")
        return PackageInfo(
            ecosystem=eco,
            name=raw.get("name", "?"),
            version=chosen,
            requested_version=requested_version,
            exists=True,
            not_found=False,
            unreachable=False,
            source="fixture",
            fixture=True,
            latest_version=latest or chosen,
            versions_count=int(raw.get("versions_count", len(versions)) or 0),
            first_published=_as_iso(raw.get("first_published")),
            latest_published=_as_iso(version_data.get("published")) or _as_iso(raw.get("latest_published")) or _as_iso(raw.get("first_published")),
            summary=summary,
            license=_clean_text(raw.get("license")),
            homepage=_clean_text(raw.get("homepage"), 300),
            repository=_clean_text(raw.get("repository"), 300),
            author=_clean_text(raw.get("author")),
            maintainers_count=int(raw.get("maintainers_count", 0) or 0),
            weekly_downloads=raw.get("weekly_downloads"),
            dependencies=deps,
            install_scripts=install_scripts,
            keywords=list(keywords),
            readme_excerpt=str(readme)[:1600],
            package_type=raw.get("package_type") or _infer_package_type(raw.get("name", ""), summary, list(keywords), str(readme)),
            meta=meta,
        )

    # ---------- live PyPI ----------
    def _fetch_pypi(self, name: str, version: str | None) -> PackageInfo:
        url = f"https://pypi.org/pypi/{quote(name)}/json"
        with httpx.Client(timeout=self.timeout, follow_redirects=True, headers={"User-Agent": "installgate/0.1 (hackathon demo)"}) as client:
            resp = client.get(url)
            if resp.status_code == 404:
                raise _NotFound(f"package {name!r} not found on PyPI")
            resp.raise_for_status()
            data = resp.json()
            info = data.get("info", {}) or {}
            releases = data.get("releases", {}) or {}
            latest = info.get("version")
            chosen = version or latest
            if chosen not in releases and chosen != latest:
                raise _NotFound(f"version {version!r} of {name!r} not found on PyPI")
            version_info = info
            if version and version != latest:
                try:
                    vresp = client.get(f"https://pypi.org/pypi/{quote(name)}/{quote(version)}/json")
                    if vresp.status_code == 200:
                        version_info = (vresp.json().get("info") or info)
                except Exception:
                    version_info = info

        times: list[str] = []
        for files in releases.values():
            for f in files or []:
                t = f.get("upload_time_iso_8601") or f.get("upload_time")
                if isinstance(t, str) and t:
                    times.append(t)
        first_published = min(times) if times else None
        chosen_files = releases.get(chosen) or []
        chosen_times = [f.get("upload_time_iso_8601") or f.get("upload_time") for f in chosen_files if isinstance(f, dict)]
        chosen_times = [t for t in chosen_times if isinstance(t, str) and t]
        latest_published = max(chosen_times) if chosen_times else first_published

        lic = version_info.get("license_expression") or ""
        if not lic:
            raw_lic = _clean_text(version_info.get("license"), 200)
            if raw_lic and len(raw_lic) <= 80:
                lic = raw_lic
            else:
                for c in version_info.get("classifiers", []) or []:
                    if isinstance(c, str) and c.startswith("License ::"):
                        lic = c.split("::")[-1].strip()
                        break
        if not lic:
            lic = _clean_text(version_info.get("license"), 80)

        urls = version_info.get("project_urls") or {}
        repo = ""
        for key in ("Source", "Source Code", "Repository", "Code", "GitHub", "Homepage"):
            for k, v in urls.items():
                if k and k.lower() == key.lower() and isinstance(v, str) and v.strip():
                    repo = v.strip()
                    break
            if repo and key not in {"Homepage"}:
                break
        homepage = _clean_text(version_info.get("home_page"), 300) or _clean_text((urls.get("Homepage") if isinstance(urls, dict) else ""), 300)
        if not repo:
            repo = _clean_text((urls.get("Source") or urls.get("Repository") or urls.get("Code")) if isinstance(urls, dict) else "", 300)
        kw_raw = version_info.get("keywords") or ""
        if isinstance(kw_raw, str):
            keywords = [k.strip() for k in re.split(r"[,;]", kw_raw) if k.strip()]
        elif isinstance(kw_raw, list):
            keywords = [str(k) for k in kw_raw]
        else:
            keywords = []
        summary = _clean_text(version_info.get("summary"), 300)
        readme = str(version_info.get("description") or "")[:1600]

        # Pick a deterministic archive for static inspection: wheel first, else sdist.
        def _file_rank(item: dict[str, Any]) -> tuple[int, int, str]:
            pkg_type = str(item.get("packagetype") or "")
            filename_i = str(item.get("filename") or "")
            return (
                0 if pkg_type == "bdist_wheel" else 1,
                1 if item.get("yanked") else 0,
                filename_i,
            )

        chosen_files_sorted = sorted(
            (f for f in chosen_files if isinstance(f, dict) and f.get("url")),
            key=_file_rank,
        )
        chosen_file = chosen_files_sorted[0] if chosen_files_sorted else {}
        digests = chosen_file.get("digests") if isinstance(chosen_file.get("digests"), dict) else {}
        return PackageInfo(
            ecosystem="pypi",
            artifact_url=str(chosen_file.get("url") or ""),
            artifact_filename=str(chosen_file.get("filename") or ""),
            artifact_sha256=str(digests.get("sha256") or ""),
            name=info.get("name") or name,
            version=chosen,
            requested_version=version,
            exists=True,
            source="live",
            latest_version=latest,
            versions_count=len(releases),
            first_published=first_published,
            latest_published=latest_published,
            summary=summary,
            license=lic,
            homepage=homepage,
            repository=repo,
            author=_clean_text(version_info.get("author") or version_info.get("author_email")),
            maintainers_count=0,
            weekly_downloads=None,
            dependencies=_pypi_deps(version_info.get("requires_dist")),
            install_scripts={},
            keywords=keywords,
            readme_excerpt=readme,
            package_type=_infer_package_type(info.get("name") or name, summary, keywords, readme),
        )

    # ---------- live npm ----------
    def _fetch_npm(self, name: str, version: str | None) -> PackageInfo:
        url = f"https://registry.npmjs.org/{quote(name, safe='@')}"
        with httpx.Client(timeout=self.timeout, follow_redirects=True, headers={"User-Agent": "installgate/0.1 (hackathon demo)"}) as client:
            resp = client.get(url)
            if resp.status_code == 404:
                raise _NotFound(f"package {name!r} not found on npm")
            resp.raise_for_status()
            data = resp.json()
            versions: dict[str, dict[str, Any]] = data.get("versions", {}) or {}
            dist_tags = data.get("dist-tags", {}) or {}
            latest = dist_tags.get("latest") or (next(reversed(versions)) if versions else None)
            chosen = version or latest
            if chosen not in versions:
                raise _NotFound(f"version {version!r} of {name!r} not found on npm")
            vdoc = versions.get(chosen, {}) or {}
            scripts = vdoc.get("scripts", {}) or data.get("scripts", {}) or {}
            install_scripts = {
                str(k): str(v)
                for k, v in scripts.items()
                if k in {"preinstall", "install", "postinstall", "prepare"} and isinstance(v, str)
            }
            dep_map = vdoc.get("dependencies", {}) or {}
            deps: list[DepSpec] = []
            if isinstance(dep_map, dict):
                for dname, dspec in dep_map.items():
                    spec = dspec if isinstance(dspec, str) else None
                    deps.append(DepSpec(name=dname, spec=spec, version=exact_version_from_spec(spec)))
            weekly = None
            try:
                dl = client.get(f"https://api.npmjs.org/downloads/point/last-week/{quote(name, safe='@')}", timeout=2.0)
                if dl.status_code == 200:
                    weekly = (dl.json() or {}).get("downloads")
            except Exception:
                weekly = None

        time_map = data.get("time", {}) or {}
        version_times = [t for k, t in time_map.items() if k not in {"created", "modified"} and isinstance(t, str)]
        first_published = _as_iso(time_map.get("created")) or (min(version_times) if version_times else None)
        latest_published = _as_iso(time_map.get(chosen)) or _as_iso(time_map.get("modified")) or first_published
        lic_raw = vdoc.get("license") or data.get("license")
        if isinstance(lic_raw, dict):
            lic_raw = lic_raw.get("type")
        lic = _clean_text(lic_raw, 80)
        repo_raw = vdoc.get("repository") or data.get("repository")
        if isinstance(repo_raw, dict):
            repo_raw = repo_raw.get("url")
        repo = _clean_text(repo_raw, 300)
        if repo.startswith("git+"):
            repo = repo[4:]
        homepage = _clean_text(vdoc.get("homepage") or data.get("homepage"), 300)
        author_raw = vdoc.get("author") or data.get("author")
        if isinstance(author_raw, dict):
            author_raw = author_raw.get("name")
        author = _clean_text(author_raw)
        maintainers = data.get("maintainers")
        maint_count = len(maintainers) if isinstance(maintainers, list) else 0
        kw_raw = vdoc.get("keywords") or data.get("keywords") or []
        if isinstance(kw_raw, str):
            keywords = [k.strip() for k in kw_raw.split(",") if k.strip()]
        elif isinstance(kw_raw, list):
            keywords = [str(k) for k in kw_raw]
        else:
            keywords = []
        summary = _clean_text(vdoc.get("description") or data.get("description"), 300)
        readme = str(data.get("readme") or summary)[:1600]
        dist = vdoc.get("dist") or data.get("dist") or {}
        if not isinstance(dist, dict):
            dist = {}
        tarball = str(dist.get("tarball") or "")
        tar_name = tarball.rsplit("/", 1)[-1].split("?", 1)[0] if tarball else ""
        return PackageInfo(
            ecosystem="npm",
            artifact_url=tarball,
            artifact_filename=tar_name or (f"{name}-{chosen}.tgz" if chosen else ""),
            artifact_integrity=str(dist.get("integrity") or ""),
            artifact_shasum=str(dist.get("shasum") or ""),
            name=data.get("name") or name,
            version=chosen,
            requested_version=version,
            exists=True,
            source="live",
            latest_version=latest,
            versions_count=len(versions),
            first_published=first_published,
            latest_published=latest_published,
            summary=summary,
            license=lic,
            homepage=homepage,
            repository=repo,
            author=author,
            maintainers_count=maint_count,
            weekly_downloads=weekly,
            dependencies=deps,
            install_scripts=install_scripts,
            keywords=keywords,
            readme_excerpt=readme,
            package_type=_infer_package_type(data.get("name") or name, summary, keywords, readme),
        )


class _NotFound(Exception):
    pass
