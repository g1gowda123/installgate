#!/usr/bin/env python3
"""Generate deterministic fixture archives for offline artifact inspection.

These are real tar/zip archives (tiny synthetic package snapshots) opened by
the same static inspector used for live npm tarballs / PyPI wheels. They are
fixtures, not claims about the real packages' contents.
"""

from __future__ import annotations

import gzip
import io
import json
import re
import tarfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
FIXTURES = ROOT / "src" / "installgate" / "fixtures"
REGISTRY = json.loads((FIXTURES / "registry.json").read_text())
OUT = FIXTURES / "artifacts"


def safe(name: str) -> str:
    return re.sub(r"[^A-Za-z0-9._-]+", "_", name)


def deterministic_tgz(files: dict[str, bytes]) -> bytes:
    tar_buf = io.BytesIO()
    with tarfile.open(fileobj=tar_buf, mode="w") as tf:
        for path, data in sorted(files.items()):
            info = tarfile.TarInfo(path)
            info.size = len(data)
            info.mtime = 0
            info.mode = 0o644
            info.uid = 0
            info.gid = 0
            info.uname = ""
            info.gname = ""
            tf.addfile(info, io.BytesIO(data))
    gz_buf = io.BytesIO()
    with gzip.GzipFile(fileobj=gz_buf, mode="wb", mtime=0) as gz:
        gz.write(tar_buf.getvalue())
    return gz_buf.getvalue()


def package_json_for(name: str, version: str, scripts: dict[str, str]) -> str:
    doc = {
        "name": name,
        "version": version,
        "description": "InstallGate offline fixture snapshot",
        "main": "index.js",
        "license": "MIT",
    }
    if scripts:
        doc["scripts"] = scripts
    return json.dumps(doc, indent=2, sort_keys=True) + "\n"


def pypi_snapshot(name: str, version: str) -> bytes:
    safe_name = safe(name)
    setup_py = (
        "from setuptools import setup\n\n"
        "setup(\n"
        f"    name={name!r},\n"
        f"    version={version!r},\n"
        "    py_modules=[\"module\"],\n"
        ")\n"
    )
    module = f"\"\"\"Offline InstallGate fixture snapshot for {name} {version}.\"\"\"\n\nVERSION = {version!r}\n"
    pkg_info = f"Metadata-Version: 2.1\nName: {name}\nVersion: {version}\nSummary: InstallGate offline fixture snapshot\n"
    return deterministic_tgz({
        f"{safe_name}-{version}/setup.py": setup_py.encode(),
        f"{safe_name}-{version}/module.py": module.encode(),
        f"{safe_name}-{version}/PKG-INFO": pkg_info.encode(),
    })


def npm_snapshot(name: str, version: str, scripts: dict[str, str]) -> bytes:
    pj = package_json_for(name, version, scripts)
    index_js = f"// Offline InstallGate fixture snapshot for {name} {version}\nmodule.exports = {{}};\n"
    return deterministic_tgz({
        "package/package.json": pj.encode(),
        "package/index.js": index_js.encode(),
    })


def main() -> int:
    (OUT / "pypi").mkdir(parents=True, exist_ok=True)
    (OUT / "npm").mkdir(parents=True, exist_ok=True)
    count = 0
    for key, raw in sorted(REGISTRY.get("packages", {}).items()):
        eco, name = key.split(":", 1)
        version = str(raw.get("latest_version") or "0.0.0")
        versions = raw.get("versions", {})
        vdata = versions.get(version, {}) if isinstance(versions, dict) else {}
        scripts = vdata.get("install_scripts") or raw.get("install_scripts") or {}
        scripts = {str(k): str(v) for k, v in scripts.items() if isinstance(v, (str, int, float))}
        if eco == "pypi":
            path = OUT / "pypi" / f"{safe(name)}-{safe(version)}.tar.gz"
            path.write_bytes(pypi_snapshot(name, version))
        else:
            path = OUT / "npm" / f"{safe(name)}-{safe(version)}.tgz"
            path.write_bytes(npm_snapshot(name, version, scripts))
        print(f"{key}@{version} -> {path.relative_to(ROOT)} ({path.stat().st_size} bytes)")
        count += 1
    print(f"wrote {count} fixture archives")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
