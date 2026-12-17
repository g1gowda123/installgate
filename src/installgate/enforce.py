"""Real enforcement layer for AI coding agents' install commands.

This module is the decision point shared by:

  * PATH shims (``installgate shim install`` + ``shim-exec``)
  * the Claude Code ``PreToolUse`` hook (``installgate hook-pre``)
  * the MCP server tools (``vet_install`` / ``approve_install``)
  * ``installgate enforce`` and the web UI's Enforce tab

It parses install commands (including chained / wrapped / obfuscated shell
forms), runs the deterministic scanner + static artifact inspector for every
package, verifies the owner's signed Install Passport, consumes a one-time
approval ticket when one matches the exact version + artifact SHA-256, records
an enforcement event in the Custodian hash chain, and returns a fail-closed
decision. No LLM is involved anywhere.
"""

from __future__ import annotations

import json
import os
import re
import shlex
import time
import tomllib
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional

from .approvals import ApprovalManager, approval_eligibility
from .commands import (
    _PIP_VALUE_FLAGS,
    _SEMVERISH_RE,
    _parse_npm_args,
    _parse_pip_args,
)
from .kernel import CustodianKernel
from .models import PackageRef
from .passports import PassportError, PassportManager
from .paths import default_data_dir
from .policy import signal_arithmetic
from .scanner import Scanner

MAX_PACKAGES_PER_COMMAND = 25
LIFECYCLE_KEYS = ("preinstall", "install", "postinstall", "prepare")

_PYTHON_RE = re.compile(r"^(?:python|python3|py)(?:\d+(?:\.\d+)*)?$")
_PIP_RE = re.compile(r"^pip3?(?:\.\d+)*$")
_PIP_GLOBAL_VALUE_FLAGS = {
    "--proxy", "--retries", "--timeout", "--exists-action", "--trusted-host",
    "--cert", "--client-cert", "--cache-dir", "--log", "--log-file", "--python",
    "--implementation", "--platform", "--root", "--prefix", "--target",
}
_PIP_BAD_GLOBAL_FLAGS = {"--index-url", "-i", "--extra-index-url", "--find-links", "-f"}

_NPM_GLOBAL_VALUE_FLAGS = {
    "--prefix", "-C", "--registry", "--cache", "--userconfig", "--globalconfig",
    "--loglevel", "--workspace", "-w", "--omit", "--include", "--tag", "--before",
    "--otp", "--location",
}
_NPM_EXTRA_VALUE_FLAGS = {"--cwd", "--network-timeout", "--cache-folder", "--save-prefix"}

_SAFE_READER_FIRST = {
    "echo", "printf", "grep", "egrep", "fgrep", "rg", "ag", "cat", "head", "tail",
    "less", "more", "man", "which", "type", "whereis", "test", "[", "true", "false",
    "pwd", "ls", "find", "stat", "file", "wc", "sort", "uniq", "awk", "sed", "git",
    "curl", "wget",
}
_KNOWN_INSTALL_TOOLS = {
    "pip", "pipx", "uv", "uvx", "npm", "npx", "yarn", "pnpm", "bun", "bunx",
    "poetry", "pdm", "py",
}

_WRAPPER_WORDS = {
    "sudo", "doas", "env", "command", "builtin", "exec", "nohup", "time", "nice",
    "ionice", "setsid", "stdbuf", "unbuffer", "then", "do", "else", "elif", "if",
    "while", "until", "!", "{", "(", "}", ")",
}

_INSTALL_VECTOR_RE = re.compile(
    r"(?i)(?:^|[\s;&|(`\"'/$])(?:pip3?(?:\.\d+)?|pipx|uvx?|npm|npx|yarn|pnpm|bunx?|poetry|pdm)"
    r"(?=$|[\s;&|)`\"'])"
)
_INSTALL_ACTION_RE = re.compile(r"(?i)\b(?:install|i|add|ci|exec|dlx|run|sync|tool|uninstall)\b")
_SHELLS = {"bash", "sh", "zsh", "dash", "ksh", "ash", "fish"}
_INTERPRETERS = {
    "python", "python3", "py", "node", "nodejs", "deno", "bun", "ruby", "perl",
    "php", "lua",
}
_CUSTOM_REGISTRY_RE = re.compile(r"^https?://(?:registry\.npmjs\.org|registry\.yarnpkg\.com)/?$", re.I)
_NON_REGISTRY_RE = re.compile(r"^(?:git\+|hg\+|svn\+|bzr\+|https?://|file:|link:|portal:|workspace:|github:|gitlab:|bitbucket:|\.{0,2}/|~)")


@dataclass
class InstallSegment:
    raw: str
    ecosystem: str = ""
    installer: str = ""
    packages: list[PackageRef] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    error: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "raw": self.raw,
            "ecosystem": self.ecosystem,
            "installer": self.installer,
            "packages": [p.to_dict() for p in self.packages],
            "notes": list(self.notes),
            "error": self.error,
        }


# --------------------------------------------------------------------------- shell parsing


def _split_shell(command: str) -> list[str]:
    """Split a shell line on ; && || | & newlines, respecting quotes."""
    segments: list[str] = []
    buf: list[str] = []
    quote: Optional[str] = None
    i = 0
    n = len(command)
    while i < n:
        ch = command[i]
        if quote:
            buf.append(ch)
            if ch == quote and (i == 0 or command[i - 1] != "\\"):
                quote = None
            i += 1
            continue
        if ch in ("'", '"'):
            quote = ch
            buf.append(ch)
            i += 1
            continue
        if ch == "\\" and i + 1 < n:
            buf.append(ch)
            buf.append(command[i + 1])
            i += 2
            continue
        two = command[i : i + 2]
        if two in ("&&", "||"):
            segments.append("".join(buf))
            buf = []
            i += 2
            continue
        if ch in (";", "\n", "|", "&"):
            segments.append("".join(buf))
            buf = []
            i += 1
            continue
        buf.append(ch)
        i += 1
    segments.append("".join(buf))
    out: list[str] = []
    for seg in segments:
        s = seg.strip()
        if not s or s.startswith("#"):
            continue
        out.append(s)
    return out


_SUBST_RE = re.compile(r"\$\(([^()]*)\)|`([^`]*)`")


def _extract_substitutions(text: str) -> list[str]:
    out: list[str] = []
    for match in _SUBST_RE.finditer(text):
        inner = (match.group(1) or match.group(2) or "").strip()
        if inner and not inner.startswith("("):
            out.append(inner)
    return out


def _strip_outer(segment: str) -> str:
    s = segment.strip()
    while len(s) >= 2 and ((s[0] == "(" and s[-1] == ")") or (s[0] == "{" and s[-1] == "}")):
        inner = s[1:-1].strip()
        if not inner:
            break
        s = inner
    return s


def _strip_wrappers(tokens: list[str]) -> list[str]:
    t = list(tokens)
    i = 0
    while i < len(t):
        tok = t[i]
        base = os.path.basename(tok).lower() if tok else ""
        if re.match(r"^[A-Za-z_][A-Za-z0-9_]*=", tok):
            i += 1
            continue
        if base in {"sudo", "doas"}:
            i += 1
            while i < len(t) and t[i].startswith("-"):
                flag = t[i]
                i += 1
                if flag in {"-u", "-g", "-h", "-p", "-C", "-D", "-r", "-t", "-U"} and i < len(t):
                    i += 1
            continue
        if base == "env":
            i += 1
            while i < len(t) and (t[i].startswith("-") or re.match(r"^[A-Za-z_][A-Za-z0-9_]*=", t[i])):
                if t[i] in {"-u", "-C", "-S"} and i + 1 < len(t) and t[i] == "-u":
                    i += 2
                else:
                    i += 1
            continue
        if base in {"timeout"}:
            i += 1
            while i < len(t) and t[i].startswith("-"):
                i += 1
            if i < len(t) and re.match(r"^\d+(?:\.\d+)?[smhd]?$", t[i]):
                i += 1
            continue
        if base in {"nice", "ionice"}:
            i += 1
            while i < len(t) and t[i].startswith("-"):
                flag = t[i]
                i += 1
                if flag in {"-n", "-c", "-p"} and i < len(t):
                    i += 1
            continue
        if base in {"stdbuf", "setsid", "nohup", "unbuffer", "command", "builtin", "exec", "time"}:
            i += 1
            while i < len(t) and t[i].startswith("-"):
                flag = t[i]
                i += 1
                if flag in {"-i", "-o", "-e"} and base == "stdbuf" and i < len(t):
                    i += 1
            continue
        if base in {"then", "do", "else", "elif", "if", "while", "until", "!", "{", "(", "}", ")"}:
            i += 1
            continue
        break
    return t[i:]


def _shell_c_script(tokens: list[str]) -> Optional[str]:
    for idx, tok in enumerate(tokens[1:], start=1):
        if tok == "--":
            break
        if tok == "-c" or (tok.startswith("-") and not tok.startswith("--") and "c" in tok[1:]):
            if idx + 1 < len(tokens):
                return tokens[idx + 1]
            return ""
    return None


def _interp_code(tokens: list[str]) -> Optional[str]:
    for idx, tok in enumerate(tokens[1:], start=1):
        if tok in {"-c", "-e", "--eval", "-E", "-r"} and idx + 1 < len(tokens):
            return tokens[idx + 1]
    return None


def _heuristic_install(text: str) -> bool:
    return bool(_INSTALL_VECTOR_RE.search(text) and _INSTALL_ACTION_RE.search(text))


# --------------------------------------------------------------------------- package parsers


class _ParseFailure(Exception):
    pass


def _clean_npm_args(
    args: list[str],
    *,
    allow_registry: bool = False,
    extra_value_flags: Optional[set[str]] = None,
) -> list[str]:
    cleaned: list[str] = []
    value_flags = _NPM_GLOBAL_VALUE_FLAGS | _NPM_EXTRA_VALUE_FLAGS | (extra_value_flags or set())
    i = 0
    while i < len(args):
        tok = args[i]
        if tok == "--":
            cleaned.extend(args[i + 1 :])
            break
        if tok.startswith("-") and not tok.startswith("@"):
            if "=" in tok:
                flag, value = tok.split("=", 1)
                if flag == "--registry" and not (allow_registry and _CUSTOM_REGISTRY_RE.match(value)):
                    raise _ParseFailure(f"custom registry override is not inspectable: {flag}={value}")
                if flag in value_flags and flag != "--registry":
                    i += 1
                    continue
                i += 1
                continue
            if tok == "--registry":
                value = args[i + 1] if i + 1 < len(args) else ""
                if not (allow_registry and _CUSTOM_REGISTRY_RE.match(value)):
                    raise _ParseFailure(f"custom registry override is not inspectable: --registry {value}".strip())
                i += 2
                continue
            if tok in value_flags:
                i += 2
                continue
            i += 1
            continue
        cleaned.append(tok)
        i += 1
    return cleaned


def _parse_npm_packages(args: list[str], *, allow_registry: bool = False) -> tuple[list[PackageRef], list[str]]:
    for tok in args:
        low = tok.lower()
        if "npm:" in low or low.startswith(("file:", "link:", "workspace:", "portal:")):
            raise _ParseFailure(f"non-registry or alias package spec is not inspectable: {tok}")
    cleaned = _clean_npm_args(args, allow_registry=allow_registry)
    packages, notes = _parse_npm_args(cleaned)
    for note in notes:
        if "skipped non-registry" in note or "could not parse" in note:
            raise _ParseFailure(note)
    for pkg in packages:
        if "/" in pkg.name and not pkg.name.startswith("@"):
            raise _ParseFailure(f"non-registry shorthand is not inspectable: {pkg.name}")
    return packages, notes


def _parse_requirement_file(path_text: str, cwd: Optional[Path]) -> list[PackageRef]:
    if not path_text:
        raise _ParseFailure("missing requirements file path")
    path = Path(path_text).expanduser()
    if not path.is_absolute() and cwd is not None:
        path = cwd / path
    if not path.exists() or not path.is_file():
        raise _ParseFailure(f"requirements file not found: {path_text}")
    try:
        lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
    except Exception as exc:
        raise _ParseFailure(f"could not read requirements file {path_text}: {type(exc).__name__}") from exc
    packages: list[PackageRef] = []
    for lineno, raw_line in enumerate(lines, start=1):
        line = raw_line.split("#", 1)[0].strip()
        if not line:
            continue
        if line.startswith("-r") or line.startswith("--requirement"):
            _, _, nested = line.partition("=") if line.startswith("--requirement") else (None, None, line[2:])
            nested = nested.strip() or (line.split(None, 1)[1].strip() if " " in line else "")
            packages.extend(_parse_requirement_file(nested, cwd))
            continue
        if line.startswith(("-e", "--editable")):
            raise _ParseFailure(f"{path_text}:{lineno}: editable/local install source is not inspectable")
        if line.startswith("-"):
            # Options like --index-url are not requirements; custom registry or hash pins are rejected.
            if line.startswith(("--index-url", "-i ", "--extra-index-url", "--find-links", "-f ")):
                raise _ParseFailure(f"{path_text}:{lineno}: custom index/find-links override is not inspectable")
            continue
        if " @ " in line or _NON_REGISTRY_RE.match(line) or "npm:" in line.lower():
            raise _ParseFailure(f"{path_text}:{lineno}: non-registry install target is not inspectable: {line[:80]}")
        if ";" in line:
            line = line.split(";", 1)[0].strip()
        if not line:
            continue
        if line.startswith("pkg[") or line.startswith("-"):
            pass
        parsed, notes = _parse_pip_args([line])
        for note in notes:
            if "skipped non-registry" in note or "could not parse" in note:
                raise _ParseFailure(f"{path_text}:{lineno}: {note}")
        packages.extend(parsed)
    return packages


def _parse_pip_packages(args: list[str], cwd: Optional[Path], *, installer: str) -> tuple[list[PackageRef], list[str]]:
    packages: list[PackageRef] = []
    notes: list[str] = []
    i = 0
    while i < len(args):
        tok = args[i]
        if tok == "--":
            i += 1
            continue
        if tok in {"-e", "--editable"} or tok.startswith("--editable="):
            raise _ParseFailure("editable/local install source is not inspectable")
        if tok in _PIP_BAD_GLOBAL_FLAGS or any(tok.startswith(flag + "=") for flag in _PIP_BAD_GLOBAL_FLAGS):
            raise _ParseFailure(f"custom index/find-links override is not inspectable: {tok}")
        if tok in {"-r", "--requirement"} or tok.startswith("--requirement="):
            if "=" in tok:
                value = tok.split("=", 1)[1]
                i += 1
            else:
                value = args[i + 1] if i + 1 < len(args) else ""
                i += 2
            packages.extend(_parse_requirement_file(value, cwd))
            continue
        if tok in {"-c", "--constraint"} or tok.startswith("--constraint="):
            if "=" not in tok:
                i += 2
            else:
                i += 1
            continue
        if tok.startswith("-"):
            if "=" in tok:
                i += 1
                continue
            if tok in _PIP_VALUE_FLAGS:
                if tok in {"-i", "--extra-index-url", "-f", "--find-links"}:
                    raise _ParseFailure(f"custom index/find-links override is not inspectable: {tok}")
                i += 2
                continue
            i += 1
            continue
        if " @ " in tok or _NON_REGISTRY_RE.match(tok) or tok.lower().startswith("npm:"):
            raise _ParseFailure(f"non-registry install target is not inspectable: {tok}")
        parsed, more = _parse_pip_args([tok])
        for note in more:
            if "skipped non-registry" in note or "could not parse" in note:
                raise _ParseFailure(note)
        notes.extend(note for note in more if "version range" in note)
        if not parsed:
            raise _ParseFailure(f"could not parse requirement: {tok}")
        packages.extend(parsed)
        i += 1
    return packages, notes


def _parse_exec_packages(
    args: list[str],
    *,
    ecosystem: str,
    package_flags: set[str],
    value_flags: set[str],
) -> tuple[list[PackageRef], list[str]]:
    candidates: list[str] = []
    i = 0
    after_dashdash = False
    while i < len(args):
        tok = args[i]
        if tok == "--":
            after_dashdash = True
            i += 1
            if i < len(args) and not args[i].startswith("-"):
                candidates.append(args[i])
            break
        if tok.startswith("--") and "=" in tok:
            flag, value = tok.split("=", 1)
            if flag in package_flags:
                candidates.append(value)
            i += 1
            continue
        if tok in package_flags:
            if i + 1 < len(args):
                candidates.append(args[i + 1])
            i += 2
            continue
        if tok.startswith("-"):
            if tok in value_flags:
                i += 2
            else:
                i += 1
            continue
        if not candidates:
            candidates.append(tok)
        i += 1
        # Remaining args belong to the executed package's binary.
        if not after_dashdash:
            break
    if not candidates:
        raise _ParseFailure("no package specified for remote execution")
    packages: list[PackageRef] = []
    for cand in candidates:
        if _NON_REGISTRY_RE.match(cand) or "npm:" in cand.lower():
            raise _ParseFailure(f"non-registry exec target is not inspectable: {cand}")
        if ecosystem == "npm":
            parsed, more = _parse_npm_args([cand])
        else:
            parsed, more = _parse_pip_args([cand])
        for note in more:
            if "skipped non-registry" in note or "could not parse" in note:
                raise _ParseFailure(note)
        if not parsed:
            raise _ParseFailure(f"could not parse package spec: {cand}")
        packages.extend(parsed)
    return packages, []


def _npm_manifest_packages(cwd: Optional[Path]) -> list[PackageRef]:
    base = cwd or Path.cwd()
    path = base / "package.json"
    if not path.exists():
        raise _ParseFailure("bulk install without package names (no package.json in cwd)")
    try:
        doc = json.loads(path.read_text(encoding="utf-8"))
    except Exception as exc:
        raise _ParseFailure(f"package.json is unreadable: {type(exc).__name__}") from exc
    if not isinstance(doc, dict):
        raise _ParseFailure("package.json has an unexpected shape")
    packages: list[PackageRef] = []
    seen: set[str] = set()
    for section in ("dependencies", "devDependencies", "optionalDependencies"):
        deps = doc.get(section)
        if not isinstance(deps, dict):
            continue
        for name, spec in deps.items():
            if not isinstance(name, str) or not name.strip():
                continue
            low = str(spec or "").strip().lower()
            if low.startswith(("git", "http", "file:", "link:", "workspace:", "portal:", "github:", "npm:")):
                raise _ParseFailure(f"package.json dependency {name} uses a non-registry/alias spec: {spec}")
            version = None
            spec_text = str(spec or "").strip()
            if _SEMVERISH_RE.match(spec_text):
                version = spec_text
            key = name.lower()
            if key not in seen:
                seen.add(key)
                packages.append(PackageRef("npm", name, version))
    if not packages:
        raise _ParseFailure("package.json has no dependencies to vet")
    return packages


def _pypi_manifest_packages(cwd: Optional[Path]) -> list[PackageRef]:
    base = cwd or Path.cwd()
    path = base / "pyproject.toml"
    if not path.exists():
        raise _ParseFailure("bulk install without package names (no pyproject.toml in cwd)")
    try:
        doc = tomllib.loads(path.read_text(encoding="utf-8"))
    except Exception as exc:
        raise _ParseFailure(f"pyproject.toml is unreadable: {type(exc).__name__}") from exc
    packages: list[PackageRef] = []
    seen: set[str] = set()
    project = doc.get("project") if isinstance(doc, dict) else None
    deps = project.get("dependencies") if isinstance(project, dict) else None
    if isinstance(deps, list):
        for req in deps:
            if not isinstance(req, str):
                continue
            req_clean = req.split(";", 1)[0].strip()
            if not req_clean or _NON_REGISTRY_RE.match(req_clean) or " @ " in req_clean:
                raise _ParseFailure(f"dependency uses a non-registry target: {req_clean[:80]}")
            parsed, notes = _parse_pip_packages(shlex.split(req_clean), cwd, installer="pyproject")
            for pkg in parsed:
                if pkg.name.lower() not in seen:
                    seen.add(pkg.name.lower())
                    packages.append(pkg)
    poetry = (doc.get("tool") or {}).get("poetry") if isinstance(doc, dict) else None
    poetry_deps = poetry.get("dependencies") if isinstance(poetry, dict) else None
    if isinstance(poetry_deps, dict):
        for name, spec in poetry_deps.items():
            if str(name).lower() == "python":
                continue
            version = None
            if isinstance(spec, str):
                text = spec.strip()
                if text.startswith("=="):
                    version = text[2:].strip() or None
                elif _SEMVERISH_RE.match(text):
                    version = text
            elif isinstance(spec, dict):
                if any(k in spec for k in ("git", "url", "path")):
                    raise _ParseFailure(f"poetry dependency {name} uses a non-registry source")
                if isinstance(spec.get("version"), str) and str(spec["version"]).startswith("=="):
                    version = str(spec["version"])[2:].strip() or None
            if str(name).lower() not in seen:
                seen.add(str(name).lower())
                packages.append(PackageRef("pypi", str(name), version))
    if not packages:
        raise _ParseFailure("pyproject.toml has no dependencies to vet")
    return packages


# --------------------------------------------------------------------------- command recognition


def _consume_global_flags(rest: list[str], value_flags: set[str]) -> list[str]:
    i = 0
    while i < len(rest):
        tok = rest[i]
        if tok == "--":
            return rest[i + 1 :]
        if tok.startswith("-"):
            if "=" in tok:
                flag = tok.split("=", 1)[0]
                if flag in {"--registry", "-i", "--index-url", "--extra-index-url", "--find-links"}:
                    return rest[i:]  # let parser reject override
                i += 1
                continue
            if tok in value_flags:
                i += 2
                continue
            if tok in _PIP_BAD_GLOBAL_FLAGS:
                return rest[i:]
            i += 1
            continue
        return rest[i:]
    return []


def _drop_value_flags(args: list[str], value_flags: set[str]) -> list[str]:
    out: list[str] = []
    i = 0
    while i < len(args):
        tok = args[i]
        if tok == "--":
            out.extend(args[i + 1 :])
            break
        if tok in value_flags:
            i += 2
            continue
        if any(tok.startswith(flag + "=") for flag in value_flags):
            i += 1
            continue
        out.append(tok)
        i += 1
    return out


def _help_or_version_only(args: list[str]) -> bool:
    text = [a for a in args if a]
    if not text:
        return False
    if not any(a in {"--help", "-h", "--version", "-v", "-V"} for a in text):
        return False
    return all(a.startswith("-") for a in text)


def _make_npm_segment(raw: str, installer: str, args: list[str], cwd: Optional[Path]) -> InstallSegment:
    packages, notes = _parse_npm_packages(args)
    return InstallSegment(raw=raw, ecosystem="npm", installer=installer, packages=packages, notes=notes)


def _make_pypi_segment(raw: str, installer: str, args: list[str], cwd: Optional[Path]) -> InstallSegment:
    packages, notes = _parse_pip_packages(args, cwd, installer=installer)
    return InstallSegment(raw=raw, ecosystem="pypi", installer=installer, packages=packages, notes=notes)


def _analyze_install_tokens(tokens: list[str], raw: str, cwd: Optional[Path]) -> Optional[InstallSegment]:
    t = _strip_wrappers(tokens)
    if not t:
        return None
    first = os.path.basename(t[0]).lower()
    rest = t[1:]

    # python -m pip ... / py -m pip ...
    if _PYTHON_RE.match(first) or first == "py":
        for idx, tok in enumerate(rest[:10]):
            if tok == "-m" and idx + 1 < len(rest) and rest[idx + 1].lower() in {"pip", "pip3"}:
                return _analyze_install_tokens(["pip"] + rest[idx + 2 :], raw, cwd)
            if tok == "-mpip":
                return _analyze_install_tokens(["pip"] + rest[idx + 1 :], raw, cwd)
        return None

    # pip / pip3 / pip3.x
    if _PIP_RE.match(first):
        if "uninstall" in rest or "download" in rest:
            # uninstall is destructive but not an install; leave to policy outside scope
            if "install" not in rest:
                return None
        action_idx = None
        for idx, tok in enumerate(rest):
            if tok == "install":
                action_idx = idx
                break
            if not tok.startswith("-"):
                # a different pip subcommand (list/show/freeze/help/...) -> not install
                if tok in {"list", "show", "freeze", "check", "help", "config", "cache", "index", "inspect", "debug", "uninstall", "download", "wheel", "hash"}:
                    return None
        if action_idx is None:
            return None
        before = rest[:action_idx]
        for flag in _PIP_BAD_GLOBAL_FLAGS:
            if flag in before or any(tok.startswith(flag + "=") for tok in before):
                raise _ParseFailure(f"custom index/find-links override is not inspectable: {flag}")
        return _make_pypi_segment(raw, "pip", rest[action_idx + 1 :], cwd)

    if first == "pipx":
        if "install" in rest:
            idx = rest.index("install")
            return _make_pypi_segment(raw, "pipx", rest[idx + 1 :], cwd)
        if "run" in rest:
            idx = rest.index("run")
            pkgs, notes = _parse_exec_packages(
                rest[idx + 1 :], ecosystem="pypi", package_flags=set(),
                value_flags={"--python", "--spec", "--pip-args"},
            )
            return InstallSegment(raw=raw, ecosystem="pypi", installer="pipx-run", packages=pkgs, notes=notes)
        return None

    if first in {"uv", "uvx"}:
        if first == "uvx":
            pkgs, notes = _parse_exec_packages(
                rest, ecosystem="pypi", package_flags={"--from", "-p", "--package"},
                value_flags={"--python", "--with", "--index-url", "--extra-index-url"},
            )
            return InstallSegment(raw=raw, ecosystem="pypi", installer="uvx", packages=pkgs, notes=notes)
        if not rest:
            return None
        action = rest[0]
        if action == "pip" and len(rest) >= 2 and rest[1] == "install":
            return _make_pypi_segment(raw, "uv", rest[2:], cwd)
        if action == "add":
            args = _drop_value_flags(
                rest[1:],
                {"--group", "--extra", "--optional", "--python", "--package", "--directory", "--project", "--script"},
            )
            return _make_pypi_segment(raw, "uv", args, cwd)
        if action == "tool" and len(rest) >= 2 and rest[1] == "install":
            return _make_pypi_segment(raw, "uv", rest[2:], cwd)
        if action == "sync":
            pkgs = _pypi_manifest_packages(cwd)
            return InstallSegment(raw=raw, ecosystem="pypi", installer="uv-sync", packages=pkgs, notes=["resolved from pyproject.toml"])
        if action == "run":
            with_specs: list[str] = []
            i = 1
            while i < len(rest):
                tok = rest[i]
                if tok == "--with":
                    if i + 1 < len(rest):
                        with_specs.append(rest[i + 1])
                    i += 2
                    continue
                if tok.startswith("--with="):
                    with_specs.append(tok.split("=", 1)[1])
                    i += 1
                    continue
                i += 1
            if not with_specs:
                return None
            pkgs: list[PackageRef] = []
            for spec in with_specs:
                parsed, more = _parse_pip_packages([spec], cwd, installer="uv-run")
                pkgs.extend(parsed)
            return InstallSegment(raw=raw, ecosystem="pypi", installer="uv-run", packages=pkgs)
        return None

    if first in {"poetry", "pdm"}:
        if not rest:
            return None
        action = rest[0]
        if action == "add":
            args = _drop_value_flags(
                rest[1:],
                {"--group", "-G", "--source", "--python", "--platform", "--extras", "--markers", "--lockfile", "-C", "--directory"},
            )
            return _make_pypi_segment(raw, first, args, cwd)
        if action == "install":
            pkgs = _pypi_manifest_packages(cwd)
            return InstallSegment(raw=raw, ecosystem="pypi", installer=first, packages=pkgs, notes=["resolved from pyproject.toml"])
        return None

    if first in {"npm", "pnpm"}:
        value_flags = _NPM_GLOBAL_VALUE_FLAGS if first == "npm" else {
            "--dir", "-C", "--registry", "--store-dir", "--virtual-store-dir", "--filter", "-F",
            "--workspace-root", "-w", "--reporter", "--loglevel",
        }
        remaining = _consume_global_flags(rest, value_flags)
        if not remaining:
            if _help_or_version_only(rest):
                return None
            if first == "pnpm":
                pkgs = _npm_manifest_packages(cwd)
                return InstallSegment(raw=raw, ecosystem="npm", installer="pnpm", packages=pkgs, notes=["resolved from package.json"])
            return None
        action = remaining[0]
        args = remaining[1:]
        if action in {"install", "i", "add"}:
            # pnpm install with explicit package args is unusual; fail closed if non-flag args present
            if first == "pnpm" and action in {"install", "i"}:
                nonflags = [a for a in args if not a.startswith("-")]
                if not nonflags:
                    pkgs = _npm_manifest_packages(cwd)
                    return InstallSegment(raw=raw, ecosystem="npm", installer=first, packages=pkgs, notes=["resolved from package.json"])
                raise _ParseFailure(f"unrecognised pnpm install form: {' '.join(tokens)}")
            return _make_npm_segment(raw, first, args, cwd)
        if action == "ci":
            pkgs = _npm_manifest_packages(cwd)
            return InstallSegment(raw=raw, ecosystem="npm", installer=first, packages=pkgs, notes=["resolved from package.json"])
        if action in {"exec", "x"}:
            pkgs, notes = _parse_exec_packages(
                args, ecosystem="npm", package_flags={"--package", "-p"},
                value_flags={"--registry", "--cache", "--prefix", "--workspace", "-w"},
            )
            return InstallSegment(raw=raw, ecosystem="npm", installer=f"{first}-exec", packages=pkgs, notes=notes)
        if first == "pnpm" and action == "dlx":
            pkgs, notes = _parse_exec_packages(
                args, ecosystem="npm", package_flags=set(),
                value_flags={"--package", "--registry", "--dir", "-C"},
            )
            return InstallSegment(raw=raw, ecosystem="npm", installer="pnpm-dlx", packages=pkgs, notes=notes)
        return None

    if first == "npx":
        if _help_or_version_only(rest):
            return None
        pkgs, notes = _parse_exec_packages(
            rest, ecosystem="npm", package_flags={"--package", "-p"},
            value_flags={"--registry", "--cache", "--node-options", "--prefix"},
        )
        return InstallSegment(raw=raw, ecosystem="npm", installer="npx", packages=pkgs, notes=notes)

    if first == "yarn":
        # bare `yarn` or `yarn install` installs project deps
        if _help_or_version_only(rest):
            return None
        remaining = _consume_global_flags(rest, {"--cwd", "--registry", "--cache-folder", "--network-timeout", "--modules-folder"})
        if not remaining:
            pkgs = _npm_manifest_packages(cwd)
            return InstallSegment(raw=raw, ecosystem="npm", installer="yarn", packages=pkgs, notes=["resolved from package.json"])
        action = remaining[0]
        args = remaining[1:]
        if action in {"add"}:
            args = _drop_value_flags(args, {"--cwd", "--registry", "--tag", "--cache-folder", "--network-timeout"})
            return _make_npm_segment(raw, "yarn", args, cwd)
        if action == "install":
            pkgs = _npm_manifest_packages(cwd)
            return InstallSegment(raw=raw, ecosystem="npm", installer="yarn", packages=pkgs, notes=["resolved from package.json"])
        if action == "global" and args and args[0] == "add":
            args = _drop_value_flags(args[1:], {"--cwd", "--registry", "--tag"})
            return _make_npm_segment(raw, "yarn", args, cwd)
        if action == "dlx":
            pkgs, notes = _parse_exec_packages(
                args, ecosystem="npm", package_flags=set(),
                value_flags={"--registry", "--cache-folder", "--cwd"},
            )
            return InstallSegment(raw=raw, ecosystem="npm", installer="yarn-dlx", packages=pkgs, notes=notes)
        return None

    if first in {"bun", "bunx"}:
        if first == "bunx":
            if _help_or_version_only(rest):
                return None
            pkgs, notes = _parse_exec_packages(
                rest, ecosystem="npm", package_flags={"--package", "-p"},
                value_flags={"--registry", "--cwd", "--cache-dir"},
            )
            return InstallSegment(raw=raw, ecosystem="npm", installer="bunx", packages=pkgs, notes=notes)
        remaining = _consume_global_flags(rest, {"--cwd", "--registry", "--cache-dir"})
        if not remaining:
            return None
        action = remaining[0]
        args = remaining[1:]
        if action == "add":
            args = _drop_value_flags(args, {"--cwd", "--registry", "--tag", "--cache-dir"})
            return _make_npm_segment(raw, "bun", args, cwd)
        if action == "install":
            nonflags = [a for a in args if not a.startswith("-")]
            if not nonflags:
                pkgs = _npm_manifest_packages(cwd)
                return InstallSegment(raw=raw, ecosystem="npm", installer="bun", packages=pkgs, notes=["resolved from package.json"])
            return _make_npm_segment(raw, "bun", args, cwd)
        if action == "x":
            pkgs, notes = _parse_exec_packages(
                args, ecosystem="npm", package_flags=set(),
                value_flags={"--registry", "--cwd"},
            )
            return InstallSegment(raw=raw, ecosystem="npm", installer="bunx", packages=pkgs, notes=notes)
        return None

    return None


def analyze_segment(raw: str, cwd: Optional[Path] = None) -> list[InstallSegment]:
    """Return install segments for one shell segment (empty if not install-related)."""
    text = _strip_outer(raw)
    if not text:
        return []
    found: list[InstallSegment] = []

    # Command substitutions / backticks can hide real installs inside another command.
    for inner in _extract_substitutions(text):
        found.extend(analyze_segment(inner, cwd))

    try:
        tokens = shlex.split(text, posix=True)
    except ValueError:
        if _heuristic_install(text):
            return [InstallSegment(raw=text, error="shell quoting could not be parsed; refusing to guess")]
        return found

    t = _strip_wrappers(tokens)
    if not t:
        return found
    first = os.path.basename(t[0]).lower()

    # Shell wrappers: bash -c "..."
    if first in _SHELLS:
        script = _shell_c_script(t)
        if script is not None:
            for seg in _split_shell(script):
                found.extend(analyze_segment(seg, cwd))
            return found
        return found
    if first == "eval":
        if len(t) > 1:
            for seg in _split_shell(" ".join(t[1:])):
                found.extend(analyze_segment(seg, cwd))
        return found

    # Interpreter code (python -c, node -e) that references installs is unauditable -> fail closed.
    if _PYTHON_RE.match(first) or first in _INTERPRETERS:
        code = _interp_code(t)
        if code is not None:
            if _heuristic_install(code):
                found.append(
                    InstallSegment(
                        raw=text,
                        error="install command hidden inside interpreter code (-c/-e) cannot be inspected (fail-closed)",
                    )
                )
            return found

    try:
        seg = _analyze_install_tokens(t, text, cwd)
    except _ParseFailure as exc:
        return found + [InstallSegment(raw=text, error=str(exc))]

    if seg is not None:
        if not seg.error and not seg.packages:
            seg.error = "no package names found in install command (fail-closed)"
        found.append(seg)
        return found

    # Unknown wrapper / indirect execution containing an install phrase -> fail closed,
    # except obvious readers/printers where the phrase is data, not a command, and
    # tool families our parser understands and classified as non-install (npm run build).
    known_tool = (
        first in _KNOWN_INSTALL_TOOLS
        or bool(_PIP_RE.match(first))
        or bool(_PYTHON_RE.match(first))
    )
    if first not in _SAFE_READER_FIRST and not known_tool and _heuristic_install(text):
        found.append(
            InstallSegment(
                raw=text,
                error="install vector found in a command shape InstallGate cannot inspect (fail-closed)",
            )
        )
    return found


def extract_install_segments(command: str, cwd: Optional[str | Path] = None) -> list[InstallSegment]:
    cwd_path = Path(cwd).expanduser().resolve() if cwd else None
    segments: list[InstallSegment] = []
    for part in _split_shell(command or ""):
        segments.extend(analyze_segment(part, cwd_path))
    return segments


# --------------------------------------------------------------------------- engine


def _iso(now: Optional[datetime] = None) -> str:
    dt = now or datetime.now(timezone.utc)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


def _lifecycle_scripts(scripts: Any) -> dict[str, str]:
    if not isinstance(scripts, dict):
        return {}
    return {str(k): str(v) for k, v in scripts.items() if str(k) in LIFECYCLE_KEYS and str(v).strip()}


class EnforcementEngine:
    def __init__(
        self,
        scanner: Scanner,
        *,
        ledger: Any = None,
        passports: Optional[PassportManager] = None,
        approvals: Optional[ApprovalManager] = None,
        data_dir: Optional[str | Path] = None,
        kernel: Optional[CustodianKernel] = None,
    ):
        self.scanner = scanner
        self.data_dir = Path(data_dir).expanduser().resolve() if data_dir is not None else default_data_dir()
        self.kernel = kernel or CustodianKernel()
        self.ledger = ledger if ledger is not None else getattr(getattr(scanner, "store", None), "ledger", None)
        self.passports = passports or PassportManager(self.data_dir, kernel=self.kernel)
        self.approvals = approvals or ApprovalManager(self.data_dir, kernel=self.kernel, passports=self.passports)

    # ------------------------------------------------------------- helpers
    def _record_event(self, record: dict[str, Any]) -> Optional[dict[str, Any]]:
        if self.ledger is None:
            return None
        try:
            return self.ledger.append_event(record)
        except Exception:
            return None

    def _resolve_passport(
        self,
        passport_ref: Optional[str],
        *,
        use_active_passport: bool = True,
        require_passport: bool = True,
        now: Optional[datetime] = None,
    ) -> tuple[Optional[dict[str, Any]], str, Optional[dict[str, Any]]]:
        explicit = passport_ref or os.environ.get("INSTALLGATE_PASSPORT")
        record: Optional[dict[str, Any]] = None
        error = ""
        if explicit:
            try:
                record = self.passports.get(str(explicit))
            except PassportError as exc:
                error = str(exc)
        elif use_active_passport:
            try:
                record = self.passports.active()
            except PassportError as exc:
                error = str(exc)
        if record is not None:
            verified = self.passports.verify(record, now=now)
            summary = {
                "id": record.get("id"),
                "subject": record.get("subject"),
                "key_id": verified.get("key_id"),
                "sha256": verified.get("passport_sha256"),
                "valid": verified.get("valid"),
                "reason": verified.get("reason"),
                "expires_at": verified.get("expires_at"),
                "scope": verified.get("scope"),
            }
            return record, error, summary
        if require_passport and not error and not explicit:
            error = (
                "No active signed Install Passport. Owner must issue one "
                "(`installgate passport issue --subject <agent> --use`) or pass --passport <id>."
            )
        elif require_passport and not explicit:
            # active() returned None
            error = (
                "No active signed Install Passport. Owner must issue one "
                "(`installgate passport issue --subject <agent> --use`) or pass --passport <id>."
            )
        return None, error, None

    # ------------------------------------------------------------- decision
    def decide_command(
        self,
        command: str,
        *,
        cwd: Optional[str | Path] = None,
        agent: str = "coding-agent",
        passport_ref: Optional[str] = None,
        use_active_passport: bool = True,
        require_passport: bool = True,
        consume_approval: bool = True,
        save: bool = True,
        now: Optional[datetime] = None,
    ) -> dict[str, Any]:
        started = time.perf_counter()
        now_dt = now or datetime.now(timezone.utc)
        if now_dt.tzinfo is None:
            now_dt = now_dt.replace(tzinfo=timezone.utc)
        segments = extract_install_segments(command, cwd=cwd)
        if not segments:
            return {
                "decision": "PASS_THROUGH",
                "allowed": True,
                "install_detected": False,
                "exit_code": 0,
                "command": command,
                "agent": agent,
                "reasons": [],
                "packages": [],
                "receipts": [],
                "passport": None,
                "segments": [],
                "latency_ms": int((time.perf_counter() - started) * 1000),
            }

        passport_record, passport_error, passport_summary = self._resolve_passport(
            passport_ref,
            use_active_passport=use_active_passport,
            require_passport=require_passport,
            now=now_dt,
        )

        # Any unparsable / unsafe segment fails the whole command closed.
        errors = [seg.error for seg in segments if seg.error]
        if errors:
            reason = "Refused to execute: " + "; ".join(dict.fromkeys(errors))
            event = self._record_event(
                {
                    "actionId": "enf_" + uuid.uuid4().hex[:16],
                    "agent": agent,
                    "title": f"enforce: {command[:120]}",
                    "decision": "block",
                    "score": 100,
                    "at": _iso(now_dt),
                }
            )
            return {
                "decision": "DENY",
                "allowed": False,
                "install_detected": True,
                "exit_code": 3,
                "command": command,
                "agent": agent,
                "reasons": [reason],
                "reason_text": reason,
                "packages": [],
                "receipts": [],
                "passport": passport_summary,
                "segments": [seg.to_dict() for seg in segments],
                "unparsed": True,
                "event": event,
                "latency_ms": int((time.perf_counter() - started) * 1000),
            }

        # Deduplicate packages across segments, preserving order.
        unique: dict[str, tuple[PackageRef, str]] = {}
        for seg in segments:
            for ref in seg.packages:
                key = f"{ref.ecosystem}:{ref.name.lower()}@{ref.version or ''}"
                if key not in unique:
                    unique[key] = (ref, seg.raw)
        if not unique:
            reason = "Refused to execute: no package names found in install command (fail-closed)"
            return {
                "decision": "DENY",
                "allowed": False,
                "install_detected": True,
                "exit_code": 3,
                "command": command,
                "agent": agent,
                "reasons": [reason],
                "reason_text": reason,
                "packages": [],
                "receipts": [],
                "passport": passport_summary,
                "segments": [seg.to_dict() for seg in segments],
                "unparsed": True,
                "latency_ms": int((time.perf_counter() - started) * 1000),
            }
        if len(unique) > MAX_PACKAGES_PER_COMMAND:
            reason = (
                f"Refused to execute: {len(unique)} packages in one command exceeds the "
                f"{MAX_PACKAGES_PER_COMMAND}-package vetting cap (split into smaller batches)"
            )
            return {
                "decision": "DENY",
                "allowed": False,
                "install_detected": True,
                "exit_code": 3,
                "command": command,
                "agent": agent,
                "reasons": [reason],
                "reason_text": reason,
                "packages": [],
                "receipts": [],
                "passport": passport_summary,
                "segments": [seg.to_dict() for seg in segments],
                "unparsed": True,
                "latency_ms": int((time.perf_counter() - started) * 1000),
            }

        package_results: list[dict[str, Any]] = []
        receipt_dicts: list[dict[str, Any]] = []

        for ref, seg_raw in unique.values():
            receipt = self.scanner.scan(
                PackageRef(ref.ecosystem, ref.name, ref.version),
                command=seg_raw,
                save=save,
                now=now_dt,
            )
            receipt_dict = receipt.to_dict()
            receipt_dicts.append(receipt_dict)
            artifact = receipt_dict.get("artifact") if isinstance(receipt_dict.get("artifact"), dict) else {}
            artifact_sha = str(artifact.get("sha256") or "")
            root = receipt_dict.get("root") or {}
            version = str(root.get("version") or ref.version or "")
            eco = str(root.get("ecosystem") or ref.ecosystem)
            name = str(root.get("name") or ref.name)
            label = f"{eco}:{name}@{version}" if version else f"{eco}:{name}"

            root_node = next(iter(receipt_dict.get("tree") or []), {})
            scripts = {}
            scripts.update(_lifecycle_scripts(root_node.get("install_scripts")))
            scripts.update(_lifecycle_scripts(artifact.get("install_scripts")))
            has_install_scripts = bool(scripts)
            findings = artifact.get("findings") if isinstance(artifact.get("findings"), list) else []
            has_build_hooks = any(
                str(f.get("code") or "").startswith("ARTIFACT_BUILD") for f in findings if isinstance(f, dict)
            )
            tree_nodes = receipt_dict.get("tree") or []
            depth = max((int(n.get("depth") or 0) for n in tree_nodes if isinstance(n, dict)), default=0)
            nodes = max(1, len(tree_nodes))

            if passport_record is not None:
                passport_res = self.passports.check_install(
                    passport_record,
                    ecosystem=eco,
                    name=name,
                    version=version,
                    depth=depth,
                    nodes=nodes,
                    has_install_scripts=has_install_scripts,
                    has_build_hooks=has_build_hooks,
                    now=now_dt,
                )
            elif passport_error:
                passport_res = {
                    "allowed": False,
                    "reasons": [passport_error],
                    "passport_id": None,
                    "signature_valid": False,
                    "scope_ok": False,
                }
            else:
                passport_res = {
                    "allowed": True,
                    "reasons": [],
                    "passport_id": None,
                    "not_required": True,
                    "signature_valid": True,
                    "scope_ok": True,
                }

            policy_verdict = receipt.verdict
            policy_ok = policy_verdict == "ALLOW"
            policy_reasons = [f"Policy {policy_verdict} (score {receipt.score}/100)."] + list(receipt.meta.get("reasons") or [])[:4]
            approval: dict[str, Any] = {}
            reasons: list[str] = []

            if not passport_res.get("allowed", False):
                decision = "DENY"
                reasons = list(passport_res.get("reasons") or ["Passport check failed."])
                if not policy_ok:
                    reasons.extend(policy_reasons)
                approval = {
                    "available": False,
                    "consumed": False,
                    "reason": "A one-time approval never grants new authority; fix the signed passport scope first.",
                }
            elif policy_ok:
                decision = "ALLOW"
                reasons = policy_reasons
                approval = {"available": False, "consumed": False, "reason": "Not needed: policy ALLOW."}
            else:
                eligibility = approval_eligibility(receipt_dict)
                if not eligibility["eligible"]:
                    decision = "DENY"
                    reasons = policy_reasons + [eligibility["reason"]]
                    approval = {
                        "available": False,
                        "consumed": False,
                        "reason": eligibility["reason"],
                        "inalienable_codes": eligibility.get("inalienable_codes", []),
                    }
                else:
                    match = self.approvals.match(
                        ecosystem=eco,
                        name=name,
                        version=version,
                        artifact_sha256=artifact_sha,
                        now=now_dt,
                        consume=consume_approval,
                        agent=agent,
                    )
                    if match.get("ok"):
                        decision = "ALLOW_ONCE" if consume_approval else "ALLOW_ONCE_READY"
                        consumed = bool(match.get("consumed"))
                        reasons = policy_reasons + [
                            (
                                f"One-time approval {match.get('ticket_id')} "
                                + ("consumed" if consumed else "ready (not consumed by dry-run)")
                                + f" for exact {label} + artifact sha256 {artifact_sha[:16]}…"
                            )
                        ]
                        approval = match
                    else:
                        decision = "APPROVAL_REQUIRED"
                        reasons = policy_reasons + [
                            f"{match.get('reason')}. Owner can issue one with: installgate approve {eco}:{name}"
                        ]
                        approval = match

            package_results.append(
                {
                    "ecosystem": eco,
                    "name": name,
                    "version": version,
                    "package": label,
                    "decision": decision,
                    "allowed": decision in {"ALLOW", "ALLOW_ONCE", "ALLOW_ONCE_READY"},
                    "policy_verdict": policy_verdict,
                    "policy_score": int(receipt.score),
                    "verdict": policy_verdict,
                    "score": int(receipt.score),
                    "receipt_id": receipt.id,
                    "receipt_sha256": receipt.receipt_sha256,
                    "decision_sha256": receipt.decision_sha256,
                    "artifact": {
                        "available": bool(artifact.get("available")),
                        "sha256": artifact_sha,
                        "filename": artifact.get("filename", ""),
                        "source": artifact.get("source", ""),
                        "integrity_verified": artifact.get("integrity_verified"),
                        "size": artifact.get("size", 0),
                        "findings_count": len(findings),
                        "findings": findings,
                        "install_scripts": scripts,
                        "inspected_files_count": len(artifact.get("inspected_files") or []),
                        "error": artifact.get("error", ""),
                    },
                    "signals": [
                        {
                            "code": s.code,
                            "title": s.title,
                            "severity": s.severity,
                            "points": int(s.points),
                            "evidence": s.evidence,
                            "node": s.node,
                            "source": s.source,
                        }
                        for s in receipt.signals
                    ],
                    "arithmetic": signal_arithmetic(receipt),
                    "passport": passport_res,
                    "approval": approval,
                    "has_install_scripts": has_install_scripts,
                    "has_build_hooks": has_build_hooks,
                    "depth": depth,
                    "nodes": nodes,
                    "reasons": reasons,
                }
            )

        if any(p["decision"] == "DENY" for p in package_results):
            overall = "DENY"
        elif any(p["decision"] == "APPROVAL_REQUIRED" for p in package_results):
            overall = "APPROVAL_REQUIRED"
        elif any(p["decision"] in {"ALLOW_ONCE", "ALLOW_ONCE_READY"} for p in package_results):
            overall = "ALLOW_ONCE"
        else:
            overall = "ALLOW"
        allowed = overall in {"ALLOW", "ALLOW_ONCE"}
        exit_code = 0 if allowed else (2 if overall == "APPROVAL_REQUIRED" else 3)
        top_score = max((p["policy_score"] for p in package_results), default=0)
        chain_decision = "allow" if allowed else ("review" if overall == "APPROVAL_REQUIRED" else "block")
        event = self._record_event(
            {
                "actionId": "enf_" + uuid.uuid4().hex[:16],
                "agent": agent,
                "title": f"enforce: {command[:120]}",
                "decision": chain_decision,
                "score": top_score,
                "at": _iso(now_dt),
            }
        )
        primary_reasons: list[str] = []
        for pkg in package_results:
            for reason in pkg["reasons"]:
                if reason not in primary_reasons:
                    primary_reasons.append(reason)
        result = {
            "decision": overall,
            "allowed": allowed,
            "install_detected": True,
            "exit_code": exit_code,
            "command": command,
            "agent": agent,
            "reasons": primary_reasons,
            "reason_text": " | ".join(primary_reasons),
            "packages": package_results,
            "receipts": receipt_dicts,
            "passport": passport_summary,
            "segments": [seg.to_dict() for seg in segments],
            "event": event,
            "consume_approval": consume_approval,
            "latency_ms": int((time.perf_counter() - started) * 1000),
        }
        return result

    # ---------------------------------------------------------- package mode
    @staticmethod
    def command_for(ecosystem: str, name: str, version: Optional[str] = None) -> str:
        eco = (ecosystem or "pypi").strip().lower()
        if eco not in {"pypi", "npm"}:
            raise ValueError("ecosystem must be pypi or npm")
        spec = name.strip()
        if not spec:
            raise ValueError("package name is required")
        if version:
            spec = f"{spec}=={version}" if eco == "pypi" else f"{spec}@{version}"
        quoted = shlex.quote(spec)
        return f"pip install {quoted}" if eco == "pypi" else f"npm install {quoted}"

    def vet_package(
        self,
        ecosystem: str,
        name: str,
        version: Optional[str] = None,
        **kwargs: Any,
    ) -> dict[str, Any]:
        command = self.command_for(ecosystem, name, version)
        kwargs.setdefault("consume_approval", False)
        return self.decide_command(command, **kwargs)

    # --------------------------------------------------- human interpretation
    @staticmethod
    def format_result(result: dict[str, Any]) -> str:
        lines: list[str] = []
        decision = result.get("decision")
        if decision == "PASS_THROUGH":
            return f"InstallGate: PASS_THROUGH — no install command detected in: {result.get('command')}"
        icon = {
            "ALLOW": "ALLOW",
            "ALLOW_ONCE": "ALLOW_ONCE",
            "APPROVAL_REQUIRED": "APPROVAL_REQUIRED",
            "DENY": "DENY",
        }.get(decision, str(decision))
        lines.append(f"InstallGate: {icon} — {result.get('command')}")
        for pkg in result.get("packages") or []:
            lines.append(
                f"  {pkg['package']}: policy {pkg['policy_verdict']} {pkg['policy_score']}/100 → {pkg['decision']}"
            )
            art = pkg.get("artifact") or {}
            if art.get("sha256"):
                lines.append(
                    f"    artifact sha256: {art['sha256']} ({art.get('filename') or '?'}, "
                    f"{art.get('findings_count', 0)} static finding(s), integrity={art.get('integrity_verified')})"
                )
            passport = pkg.get("passport") or {}
            if passport.get("passport_id"):
                lines.append(
                    f"    passport: {passport.get('passport_id')} signature_valid={passport.get('signature_valid')} scope_ok={passport.get('scope_ok')}"
                )
            for reason in pkg.get("reasons") or []:
                lines.append(f"    - {reason}")
            for sig in pkg.get("signals") or []:
                if int(sig.get("points") or 0) > 0:
                    lines.append(f"      [{sig['severity']} +{sig['points']}] {sig['code']}: {sig['title']}")
                    if sig.get("evidence"):
                        lines.append(f"          {sig['evidence']}")
            for finding in (pkg.get("artifact") or {}).get("findings") or []:
                lines.append(
                    f"      [artifact {finding.get('severity')} +{finding.get('points')}] {finding.get('code')} @ "
                    f"{finding.get('file')}:{finding.get('line')}: {finding.get('snippet')}"
                )
        if decision in {"DENY", "APPROVAL_REQUIRED"}:
            lines.append("InstallGate: command NOT executed.")
            if decision == "APPROVAL_REQUIRED":
                first = (result.get("packages") or [{}])[0]
                if first.get("package"):
                    lines.append(f"To approve one exact install once: installgate approve {first.get('package')}")
        return "\n".join(lines)
