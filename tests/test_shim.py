"""End-to-end tests for the PATH shim boundary: real exec vs blocked install."""

from __future__ import annotations

import os
import shutil
import stat
import subprocess
from pathlib import Path

from installgate.runtime import Runtime
from installgate.shim import (
    SHIM_MARKER,
    find_real_binary,
    install_shims,
    is_shim_file,
    shim_exec,
    uninstall_shims,
)

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"


def _fake_real(directory: Path, name: str, label: str) -> Path:
    directory.mkdir(parents=True, exist_ok=True)
    path = directory / name
    path.write_text(f'#!/bin/sh\necho "{label} $*"\n', encoding="utf-8")
    path.chmod(path.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
    return path


def _env(shim_dir: Path, fake_dir: Path, data_dir: Path) -> dict[str, str]:
    env = dict(os.environ)
    env["PATH"] = os.pathsep.join([str(shim_dir), str(fake_dir), env.get("PATH", "")])
    env["INSTALLGATE_DATA"] = str(data_dir)
    env["INSTALLGATE_NO_LIVE"] = "1"
    env["PYTHONPATH"] = str(SRC) + (os.pathsep + env["PYTHONPATH"] if env.get("PYTHONPATH") else "")
    return env


def _run(cmd: list[str], env: dict[str, str]) -> subprocess.CompletedProcess[str]:
    return subprocess.run(cmd, env=env, capture_output=True, text=True, timeout=120, check=False)


def _runtime_data(data_dir: Path) -> Runtime:
    rt = Runtime(data_dir, allow_live=False)
    rt.passports.issue(
        {"subject": "claude-code", "ecosystems": ["pypi"], "packages": ["pypi:requests"], "ttl_minutes": 60},
        use=True,
    )
    return rt


def test_install_and_uninstall_shims(tmp_path):
    shim_dir = tmp_path / "bin"
    result = install_shims(shim_dir, data_dir=tmp_path / "data", tools=["pip", "pip3", "python", "python3"])
    assert result["count"] == 4
    assert result["shim_dir"] == str(shim_dir.resolve())
    for name in ("pip", "pip3", "python", "python3"):
        path = shim_dir / name
        assert path.is_file()
        assert os.access(path, os.X_OK)
        assert is_shim_file(path)
        text = path.read_text()
        assert SHIM_MARKER in text
        assert "-m installgate shim-exec --tool" in text
    assert is_shim_file(tmp_path / "missing") is False

    # Don't remove a user's unrelated file in the shim dir.
    unrelated = shim_dir / "keep.txt"
    unrelated.write_text("keep")
    removed = uninstall_shims(shim_dir)
    assert removed["count"] == 4
    assert unrelated.exists()
    assert not (shim_dir / "pip").exists()


def test_find_real_binary_skips_shim_dir(tmp_path, monkeypatch):
    shim_dir = tmp_path / "shim"
    fake_dir = tmp_path / "fake"
    install_shims(shim_dir, data_dir=tmp_path / "data", tools=["pip"])
    fake_real = _fake_real(fake_dir, "pip", "REAL-PIP")
    monkeypatch.setenv("PATH", os.pathsep.join([str(shim_dir), str(fake_dir)]))
    found = find_real_binary("pip", shim_dir=str(shim_dir))
    assert found == str(fake_real)


def test_shim_blocks_install_before_real_binary_runs(tmp_path):
    shim_dir = tmp_path / "bin"
    fake_dir = tmp_path / "fake"
    data_dir = tmp_path / "data"
    install_shims(shim_dir, data_dir=data_dir, tools=["pip", "python"])
    _fake_real(fake_dir, "pip", "REAL-PIP")
    _fake_real(fake_dir, "python", "REAL-PYTHON")
    _runtime_data(data_dir)
    env = _env(shim_dir, fake_dir, data_dir)

    blocked = _run([str(shim_dir / "pip"), "install", "reqeusts"], env)
    assert blocked.returncode != 0
    assert "REAL-PIP" not in blocked.stdout
    assert "InstallGate" in blocked.stderr

    # python -m pip is gated through the python wrapper too.
    blocked_py = _run([str(shim_dir / "python"), "-m", "pip", "install", "reqeusts"], env)
    assert blocked_py.returncode != 0
    assert "REAL-PYTHON" not in blocked_py.stdout
    assert "InstallGate" in blocked_py.stderr


def test_shim_execs_real_binary_for_allowed_and_non_install(tmp_path):
    shim_dir = tmp_path / "bin"
    fake_dir = tmp_path / "fake"
    data_dir = tmp_path / "data"
    install_shims(shim_dir, data_dir=data_dir, tools=["pip", "python"])
    _fake_real(fake_dir, "pip", "REAL-PIP")
    _fake_real(fake_dir, "python", "REAL-PYTHON")
    _runtime_data(data_dir)
    env = _env(shim_dir, fake_dir, data_dir)

    allowed = _run([str(shim_dir / "pip"), "install", "requests"], env)
    assert allowed.returncode == 0
    assert allowed.stdout.strip() == "REAL-PIP install requests"
    assert "InstallGate: ALLOW" in allowed.stderr

    allowed_py = _run([str(shim_dir / "python"), "-m", "pip", "install", "requests"], env)
    assert allowed_py.returncode == 0
    assert allowed_py.stdout.strip() == "REAL-PYTHON -m pip install requests"
    assert "InstallGate: ALLOW" in allowed_py.stderr

    version = _run([str(shim_dir / "pip"), "--version"], env)
    assert version.returncode == 0
    assert version.stdout.strip() == "REAL-PIP --version"
    assert version.stderr == ""

    py_version = _run([str(shim_dir / "python"), "--version"], env)
    assert py_version.returncode == 0
    assert py_version.stdout.strip() == "REAL-PYTHON --version"
    assert py_version.stderr == ""


def test_shim_exec_is_idempotent_approval_consumption(tmp_path, monkeypatch):
    data_dir = tmp_path / "data"
    rt = Runtime(data_dir, allow_live=False)
    rt.passports.issue(
        {"subject": "claude-code", "ecosystems": ["pypi"], "packages": ["pypi:*"], "ttl_minutes": 60},
        use=True,
    )
    blocked = rt.engine.decide_command("pip install reqeusts")
    rt.approvals.issue(blocked["receipts"][0], reason="owner approved exact package for shim test")

    shim_dir = tmp_path / "bin"
    fake_dir = tmp_path / "fake"
    install_shims(shim_dir, data_dir=data_dir, tools=["pip"])
    _fake_real(fake_dir, "pip", "REAL-PIP")
    env = _env(shim_dir, fake_dir, data_dir)

    first = _run([str(shim_dir / "pip"), "install", "reqeusts"], env)
    assert first.returncode == 0
    assert first.stdout.strip() == "REAL-PIP install reqeusts"
    assert "ALLOW_ONCE" in first.stderr

    replay = _run([str(shim_dir / "pip"), "install", "reqeusts"], env)
    assert replay.returncode != 0
    assert "REAL-PIP" not in replay.stdout
    assert "InstallGate" in replay.stderr


def test_shim_exec_function_returns_code_without_exec_for_missing_install(tmp_path):
    # Dry helper-level check: calling shim_exec in-process must not exec because
    # the command is denied; it returns the decision exit code.
    data_dir = tmp_path / "data"
    _runtime_data(data_dir)
    shim_dir = tmp_path / "bin"
    fake_dir = tmp_path / "fake"
    install_shims(shim_dir, data_dir=data_dir, tools=["pip"])
    _fake_real(fake_dir, "pip", "REAL-PIP")
    old_path = os.environ.get("PATH", "")
    old_data = os.environ.get("INSTALLGATE_DATA")
    old_shim = os.environ.get("INSTALLGATE_SHIM_DIR")
    old_live = os.environ.get("INSTALLGATE_NO_LIVE")
    try:
        os.environ["PATH"] = os.pathsep.join([str(shim_dir), str(fake_dir), old_path])
        os.environ["INSTALLGATE_DATA"] = str(data_dir)
        os.environ["INSTALLGATE_SHIM_DIR"] = str(shim_dir)
        os.environ["INSTALLGATE_NO_LIVE"] = "1"
        code = shim_exec("pip", ["install", "reqeusts"])
        assert code == 3
    finally:
        os.environ["PATH"] = old_path
        if old_data is None:
            os.environ.pop("INSTALLGATE_DATA", None)
        else:
            os.environ["INSTALLGATE_DATA"] = old_data
        if old_shim is None:
            os.environ.pop("INSTALLGATE_SHIM_DIR", None)
        else:
            os.environ["INSTALLGATE_SHIM_DIR"] = old_shim
        if old_live is None:
            os.environ.pop("INSTALLGATE_NO_LIVE", None)
        else:
            os.environ["INSTALLGATE_NO_LIVE"] = old_live


def test_shim_wrapper_missing_real_binary_returns_127(tmp_path):
    shim_dir = tmp_path / "bin"
    data_dir = tmp_path / "data"
    install_shims(shim_dir, data_dir=data_dir, tools=["pip"])
    # PATH only contains the shim dir: no real pip exists.
    env = _env(shim_dir, tmp_path / "nonexistent-fake", data_dir)
    env["PATH"] = str(shim_dir) + os.pathsep + "/usr/bin:/bin"
    if shutil.which("pip", path="/usr/bin:/bin"):
        # Extremely unlikely in this environment; skip strict assertion.
        return
    result = _run([str(shim_dir / "pip"), "--version"], env)
    assert result.returncode == 127
    assert "not found" in result.stderr.lower()
