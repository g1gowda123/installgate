"""Parse install commands issued by coding agents.

Supported: pip / pip3 / pipx install, python -m pip install, uv pip install,
uv add, poetry add, pdm add, npm install/i/add, pnpm add/install, yarn add/install,
bun add/install.
"""

from __future__ import annotations

import re
import shlex
from typing import Optional

from .models import PackageRef, ParsedCommand


class CommandParseError(ValueError):
    """Raised when the text is not a recognised package-install command."""


# Flags that take a separate value token, per ecosystem.
_PIP_VALUE_FLAGS = {
    "-r", "--requirement", "-c", "--constraint", "-e", "--editable",
    "-i", "--index-url", "--extra-index-url", "-f", "--find-links",
    "-t", "--target", "--prefix", "--root", "--cache-dir", "--timeout",
    "--retries", "--trusted-host", "--python-version", "--platform",
    "--implementation", "--abi", "--log", "--proxy", "--cert", "--client-cert",
    "--src", "--upgrade-strategy", "--only-binary", "--no-binary",
}
_NPM_VALUE_FLAGS = {
    "--registry", "--prefix", "--cache", "--tag", "--workspace", "-w",
    "--filter", "--omit", "--include", "--save-prefix", "--otp", "--userconfig",
    "--location", "--before", "--loglevel", "--network-timeout",
}
_PIP_RE = re.compile(r"^([A-Za-z0-9][A-Za-z0-9._-]*)(?:\[[^\]]*\])?(.*)$")
_SEMVERISH_RE = re.compile(r"^v?\d+(?:\.\d+){0,3}(?:[-+][0-9A-Za-z.-]+)?$")


def _tokenize(raw: str) -> list[str]:
    text = raw.strip()
    try:
        tokens = shlex.split(text)
    except ValueError:
        tokens = text.split()
    # strip leading prompt markers / privilege / env assignments
    cleaned: list[str] = []
    i = 0
    while i < len(tokens):
        tok = tokens[i]
        if tok in {"$", "#", "sudo", "command", "env"}:
            i += 1
            continue
        if "=" in tok and not tok.startswith("-") and re.match(r"^[A-Za-z_][A-Za-z0-9_]*=", tok):
            i += 1
            continue
        cleaned = tokens[i:]
        break
    return cleaned


def _detect(tokens: list[str]) -> tuple[Optional[str], Optional[str], list[str]]:
    """Return (ecosystem, installer, remaining_tokens)."""
    t = list(tokens)
    # python -m pip ...
    if len(t) >= 3 and t[0] in {"python", "python3", "py"} and t[1] == "-m" and t[2] in {"pip", "pip3"}:
        t = t[2:]

    first = t[0] if t else ""
    if re.match(r"^pip3?(\.\d+)?$", first):
        if len(t) >= 2 and t[1] == "install":
            return "pypi", "pip", t[2:]
        return None, None, []
    if first == "pipx" and len(t) >= 2 and t[1] == "install":
        return "pypi", "pipx", t[2:]
    if first == "uv" and len(t) >= 2:
        if len(t) >= 3 and t[1] == "pip" and t[2] == "install":
            return "pypi", "uv", t[3:]
        if t[1] == "add":
            return "pypi", "uv", t[2:]
        return None, None, []
    if first in {"poetry", "pdm"} and len(t) >= 2 and t[1] == "add":
        return "pypi", first, t[2:]
    if first in {"npm", "pnpm", "bun"} and len(t) >= 2 and t[1] in {"install", "i", "add"}:
        return "npm", first, t[2:]
    if first == "yarn" and len(t) >= 2 and t[1] in {"add", "install"}:
        return "npm", "yarn", t[2:]
    return None, None, []


def _parse_pip_args(args: list[str]) -> tuple[list[PackageRef], list[str]]:
    packages: list[PackageRef] = []
    notes: list[str] = []
    i = 0
    while i < len(args):
        tok = args[i]
        if tok == "--":
            i += 1
            continue
        if tok.startswith("-"):
            if "=" in tok:
                i += 1
                continue
            if tok in _PIP_VALUE_FLAGS:
                if tok in {"-r", "--requirement", "-c", "--constraint", "-e", "--editable"}:
                    notes.append(f"skipped install source {tok} {args[i + 1] if i + 1 < len(args) else ''}".strip())
                i += 2
                continue
            i += 1
            continue
        # skip URLs / local paths / VCS specs
        if re.match(r"^(git\+|hg\+|svn\+|bzr\+|https?://|file:|\.{0,2}/)", tok):
            notes.append(f"skipped non-registry target: {tok}")
            i += 1
            continue
        m = _PIP_RE.match(tok)
        if not m:
            notes.append(f"could not parse pip argument: {tok}")
            i += 1
            continue
        name, spec = m.group(1), m.group(2).strip()
        version = None
        if spec.startswith("=="):
            version = spec[2:].strip() or None
        elif spec:
            notes.append(f"version range for {name} ({spec}) — scanning latest")
        packages.append(PackageRef(ecosystem="pypi", name=name, version=version))
        i += 1
    return packages, notes


def _parse_npm_args(args: list[str]) -> tuple[list[PackageRef], list[str]]:
    packages: list[PackageRef] = []
    notes: list[str] = []
    i = 0
    while i < len(args):
        tok = args[i]
        if tok == "--":
            i += 1
            continue
        if tok.startswith("-") and not tok.startswith("@"):
            if "=" in tok:
                i += 1
                continue
            if tok in _NPM_VALUE_FLAGS:
                i += 2
                continue
            i += 1
            continue
        if re.match(r"^(git\+|git:|github:|gitlab:|bitbucket:|https?://|file:|link:|portal:|workspace:)", tok):
            notes.append(f"skipped non-registry target: {tok}")
            i += 1
            continue
        if tok.startswith("@"):
            # @scope/name or @scope/name@version
            second_at = tok.find("@", 1)
            if second_at == -1:
                name, version = tok, None
            else:
                name, version_raw = tok[:second_at], tok[second_at + 1:]
                version = version_raw if _SEMVERISH_RE.match(version_raw) else None
            packages.append(PackageRef(ecosystem="npm", name=name, version=version))
        else:
            if "@" in tok:
                name, version_raw = tok.split("@", 1)
                version = version_raw if _SEMVERISH_RE.match(version_raw) else None
            else:
                name, version = tok, None
            packages.append(PackageRef(ecosystem="npm", name=name, version=version))
        i += 1
    return packages, notes


def parse_command(raw: str) -> ParsedCommand:
    tokens = _tokenize(raw)
    if not tokens:
        raise CommandParseError("empty command")
    ecosystem, installer, args = _detect(tokens)
    if not ecosystem:
        raise CommandParseError(
            "not a recognised package-install command (try: pip install <pkg> or npm install <pkg>)"
        )
    notes: list[str] = []
    if ecosystem == "pypi":
        packages, more = _parse_pip_args(args)
    else:
        packages, more = _parse_npm_args(args)
    notes.extend(more)
    if not packages:
        notes.append("no package names found in command")
    return ParsedCommand(
        raw=raw.strip(),
        ecosystem=ecosystem,
        installer=installer,
        packages=packages,
        notes=notes,
    )
