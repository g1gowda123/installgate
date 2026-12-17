"""PATH shims that stop package managers before any package bytes execute.

``installgate shim install --dir ~/.local/share/installgate/bin`` writes small
``/bin/sh`` wrappers for pip/pip3/pipx/uv/npm/npx/yarn/pnpm/bun/bunx/poetry/pdm
(plus guarded python/python3 wrappers that only intercept ``-m pip``).

Each wrapper calls ``installgate shim-exec --tool <name> -- "$@"``. That command
vets the invocation. Non-install subcommands (``npm test``, ``pip list``,
``python script.py``) pass straight through to the real binary. Install
commands are scanned + passport-checked + approval-checked first; only an
explicitly allowed command ever reaches the real binary via ``execv``.
"""

from __future__ import annotations

import os
import shlex
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any, Iterable, Optional

from .enforce import EnforcementEngine, extract_install_segments
from .runtime import Runtime

SHIM_MARKER = "# InstallGate shim — generated"
DEFAULT_TOOLS = [
    "pip", "pip3", "pipx", "uv", "npm", "npx", "yarn", "pnpm", "bun", "bunx",
    "poetry", "pdm", "python", "python3",
]
_SHELL_SAFE_RE = None


def _wrapper_script(tool: str, shim_dir: Path, data_dir: Path, python_bin: str) -> str:
    return (
        "#!/bin/sh\n"
        f"{SHIM_MARKER}; do not edit. Real binary is later in PATH.\n"
        f"export INSTALLGATE_DATA={shlex.quote(str(data_dir))}\n"
        f"export INSTALLGATE_SHIM_DIR={shlex.quote(str(shim_dir))}\n"
        f"exec {shlex.quote(python_bin)} -m installgate shim-exec --tool {shlex.quote(tool)} -- \"$@\"\n"
    )


def is_shim_file(path: str | Path) -> bool:
    try:
        with open(path, "rb") as fh:
            head = fh.read(300)
        return SHIM_MARKER.encode("utf-8") in head
    except Exception:
        return False


def install_shims(
    directory: str | Path,
    *,
    data_dir: str | Path,
    tools: Optional[Iterable[str]] = None,
    python_bin: Optional[str] = None,
) -> dict[str, Any]:
    shim_dir = Path(directory).expanduser().resolve()
    shim_dir.mkdir(parents=True, exist_ok=True)
    data_path = Path(data_dir).expanduser().resolve()
    py = python_bin or sys.executable
    selected: list[str] = []
    for tool in tools or DEFAULT_TOOLS:
        name = str(tool).strip()
        if not name or "/" in name:
            continue
        target = shim_dir / name
        target.write_text(_wrapper_script(name, shim_dir, data_path, py), encoding="utf-8")
        os.chmod(target, 0o755)
        selected.append(name)
    return {
        "shim_dir": str(shim_dir),
        "data_dir": str(data_path),
        "python": py,
        "tools": selected,
        "export": f'export PATH="{shim_dir}:$PATH"',
        "count": len(selected),
    }


def uninstall_shims(directory: str | Path) -> dict[str, Any]:
    shim_dir = Path(directory).expanduser().resolve()
    removed: list[str] = []
    if shim_dir.exists():
        for path in sorted(shim_dir.iterdir()):
            if path.is_file() and is_shim_file(path):
                path.unlink()
                removed.append(path.name)
    return {"shim_dir": str(shim_dir), "removed": removed, "count": len(removed)}


def _is_pyenv_shim(candidate: Path) -> bool:
    try:
        with open(candidate, "rb") as fh:
            head = fh.read(600)
    except OSError:
        return False
    return b"pyenv" in head and (b"pyenv exec" in head or b"libexec/pyenv" in head)


def _resolve_pyenv_shim(candidate: Path, tool: str, shim_real: Optional[str]) -> Optional[str]:
    """Unwrap a pyenv shim to the real binary.

    pyenv shims re-resolve the command through ``PATH``; if our shim directory
    stays ahead of pyenv's shim directory this would loop forever. Ask pyenv
    for the real path using a PATH without our shim directory, then execute
    that binary directly (child processes still inherit the gated PATH).
    """
    try:
        entries = [e for e in (os.environ.get("PATH") or "").split(os.pathsep) if e]
        kept = []
        for entry in entries:
            try:
                if shim_real and str(Path(entry).expanduser().resolve()) == shim_real:
                    continue
            except Exception:
                pass
            kept.append(entry)
        clean_path = os.pathsep.join(kept)
        env = {**os.environ, "PATH": clean_path}
        pyenv = shutil.which("pyenv", path=clean_path)
        if not pyenv:
            root = env.get("PYENV_ROOT") or str(Path.home() / ".pyenv")
            for guess in (Path(root) / "bin" / "pyenv", Path(root) / "libexec" / "pyenv"):
                if guess.is_file():
                    pyenv = str(guess)
                    break
        if not pyenv:
            return None
        proc = subprocess.run(
            [pyenv, "which", tool],
            capture_output=True,
            text=True,
            timeout=8,
            env=env,
            check=False,
        )
        resolved = (proc.stdout or "").strip().splitlines()
        if proc.returncode != 0 or not resolved:
            return None
        path = Path(resolved[-1].strip())
        if not path.is_file() or not os.access(path, os.X_OK) or is_shim_file(path):
            return None
        try:
            if shim_real and str(path.expanduser().resolve()).startswith(shim_real + os.sep):
                return None
        except Exception:
            pass
        return str(path)
    except Exception:
        return None


def find_real_binary(tool: str, shim_dir: Optional[str] = None) -> Optional[str]:
    """Locate the real executable, skipping our shim directory and shim files."""
    shim_real = str(Path(shim_dir).expanduser().resolve()) if shim_dir else None
    entries = [entry for entry in (os.environ.get("PATH") or "").split(os.pathsep) if entry]
    for entry in entries:
        try:
            entry_real = str(Path(entry).expanduser().resolve())
        except Exception:
            entry_real = entry
        if shim_real and entry_real == shim_real:
            continue
        candidate = Path(entry) / tool
        if not (candidate.is_file() and os.access(candidate, os.X_OK) and not is_shim_file(candidate)):
            continue
        if _is_pyenv_shim(candidate):
            resolved = _resolve_pyenv_shim(candidate, tool, shim_real)
            if resolved:
                return resolved
            continue
        return str(candidate)
    return None


def _python_invokes_pip(args: list[str]) -> bool:
    for i, tok in enumerate(args):
        if tok == "-m" and i + 1 < len(args) and args[i + 1] in {"pip", "pip3"}:
            return True
        if tok in {"-mpip", "-mpip3"}:
            return True
    return False


def _allow_live_from_env() -> bool:
    value = os.environ.get("INSTALLGATE_NO_LIVE", "").strip().lower()
    return value not in {"1", "true", "yes", "on"}


def shim_exec(
    tool: str,
    args: list[str],
    *,
    cwd: Optional[str] = None,
    data_dir: Optional[str] = None,
    agent: Optional[str] = None,
    allow_live: Optional[bool] = None,
) -> int:
    """Run inside a shim wrapper. Returns exit code (or execs the real binary)."""
    tool = str(tool).strip()
    args = [str(a) for a in args]
    if args and args[0] == "--":
        args = args[1:]
    shim_dir = os.environ.get("INSTALLGATE_SHIM_DIR")
    real_bin = find_real_binary(tool, shim_dir=shim_dir)
    workdir = cwd or os.getcwd()
    debug_log = os.environ.get("INSTALLGATE_SHIM_DEBUG")
    if debug_log:
        try:
            with open(debug_log, "a", encoding="utf-8") as fh:
                fh.write(f"pid={os.getpid()} ppid={os.getppid()} tool={tool} real={real_bin} args={args!r}\n")
        except OSError:
            pass

    # python/python3 wrappers only gate `-m pip`; everything else execs immediately.
    if tool in {"python", "python3"} and not _python_invokes_pip(args):
        if real_bin is None:
            print(f"InstallGate shim: real {tool} not found on PATH", file=sys.stderr)
            return 127
        os.execv(real_bin, [real_bin, *args])
        return 127

    command = " ".join(shlex.quote(part) for part in [tool, *args])
    live = _allow_live_from_env() if allow_live is None else allow_live
    runtime = Runtime(data_dir or os.environ.get("INSTALLGATE_DATA"), allow_live=live)
    result = runtime.engine.decide_command(
        command,
        cwd=workdir,
        agent=agent or os.environ.get("INSTALLGATE_AGENT") or "coding-agent",
        passport_ref=os.environ.get("INSTALLGATE_PASSPORT") or None,
        use_active_passport=True,
        require_passport=True,
        consume_approval=True,
        save=True,
    )

    if not result.get("install_detected"):
        if real_bin is None:
            print(f"InstallGate shim: real {tool} not found on PATH", file=sys.stderr)
            return 127
        os.execv(real_bin, [real_bin, *args])
        return 127

    if not result.get("allowed"):
        print(EnforcementEngine.format_result(result), file=sys.stderr)
        return int(result.get("exit_code") or 3)

    # Allowed: show one concise audit line, then replace this process with the real binary.
    first = (result.get("packages") or [{}])[0]
    art = first.get("artifact") or {}
    print(
        f"InstallGate: {result.get('decision')} — {first.get('package', command)} "
        f"(receipt {first.get('receipt_id')}, artifact sha256 {(art.get('sha256') or 'n/a')[:16]}…, "
        f"ledger head {(result.get('event') or {}).get('hash', 'n/a')[:16]}…)",
        file=sys.stderr,
    )
    sys.stderr.flush()
    sys.stdout.flush()
    if real_bin is None:
        print(f"InstallGate shim: real {tool} not found on PATH", file=sys.stderr)
        return 127
    try:
        os.execv(real_bin, [real_bin, *args])
    except OSError as exc:
        print(f"InstallGate shim: failed to exec {real_bin}: {exc}", file=sys.stderr)
        return 126
    return 127


__all__ = [
    "DEFAULT_TOOLS",
    "SHIM_MARKER",
    "find_real_binary",
    "install_shims",
    "is_shim_file",
    "shim_exec",
    "uninstall_shims",
]
