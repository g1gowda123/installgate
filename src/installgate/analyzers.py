"""Deterministic static analyzers → Signals.

No language model is involved anywhere here. Every signal is a rule with an
explainable evidence string. The policy (``policy.py``) turns signals into an
ALLOW / WARN / BLOCK verdict.
"""

from __future__ import annotations

import re
from datetime import datetime, timezone
from typing import Optional

from .models import Signal, Vuln
from .names import best_typosquat, suggest_names
from .registry import PackageInfo


def _now(now: Optional[datetime] = None) -> datetime:
    if now is None:
        return datetime.now(timezone.utc)
    if now.tzinfo is None:
        return now.replace(tzinfo=timezone.utc)
    return now.astimezone(timezone.utc)


def _parse_iso(value: Optional[str]) -> Optional[datetime]:
    if not value:
        return None
    try:
        text = value.strip()
        if text.endswith("Z"):
            text = text[:-1] + "+00:00"
        dt = datetime.fromisoformat(text)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc)
    except Exception:
        return None


def _age_days(value: Optional[str], now: Optional[datetime] = None) -> Optional[int]:
    dt = _parse_iso(value)
    if dt is None:
        return None
    return int((_now(now) - dt).total_seconds() // 86400)


def _low_adoption(info: PackageInfo) -> bool:
    dl = info.weekly_downloads
    if dl is None:
        return (info.versions_count <= 2) or (info.maintainers_count <= 1)
    return dl < 10_000


# ---------------------------------------------------------------------------
# Registry / metadata signals
# ---------------------------------------------------------------------------

def analyze_registry_state(info: PackageInfo, node: Optional[str] = None) -> list[Signal]:
    out: list[Signal] = []
    if info.not_found:
        suggestions = suggest_names(info.name, info.ecosystem)
        hint = f" Closest known packages: {', '.join(suggestions)}." if suggestions else ""
        out.append(Signal(
            code="PACKAGE_NOT_FOUND",
            title="Package does not exist (possible hallucinated name)",
            severity="critical",
            points=70,
            evidence=(
                f"'{info.name}' was not found on {info.ecosystem.upper()}. AI models frequently "
                f"invent package names that attackers then register (slopsquatting).{hint}"
            ),
            source="registry",
            node=node,
        ))
    elif info.unreachable:
        reason = (info.meta or {}).get("reason", "registry request failed")
        out.append(Signal(
            code="REGISTRY_UNREACHABLE",
            title="Could not verify package against registry",
            severity="medium",
            points=25,
            evidence=f"Lookup failed ({reason}); InstallGate never silently allows an unverified install.",
            source="registry",
            node=node,
        ))
    return out


def analyze_typosquat(info: PackageInfo, node: Optional[str] = None) -> list[Signal]:
    if not info.exists:
        return []
    hit = best_typosquat(info.name, info.ecosystem)
    if hit is None:
        return []
    if hit.kind == "separator":
        detail = (
            f"'{info.name}' normalises to the same name as the popular {info.ecosystem.upper()} "
            f"package '{hit.target}' (separator/case trick)."
        )
    else:
        detail = (
            f"'{info.name}' is edit distance {int(hit.distance)} from the popular "
            f"{info.ecosystem.upper()} package '{hit.target}' — a classic typosquat / slopsquat pattern."
        )
    return [Signal(
        code="TYPOSQUAT",
        title=f"Lookalike of popular package '{hit.target}'",
        severity="high",
        points=50,
        evidence=detail,
        source="name-analysis",
        node=node,
    )]


def analyze_metadata(info: PackageInfo, now: Optional[datetime] = None, node: Optional[str] = None) -> list[Signal]:
    out: list[Signal] = []
    if not info.exists:
        return out

    age = _age_days(info.first_published, now)
    low_adoption = _low_adoption(info)
    if age is not None and age < 30:
        dl = "unknown" if info.weekly_downloads is None else f"{info.weekly_downloads:,}"
        out.append(Signal(
            code="NEW_PACKAGE",
            title="Newly published package with little history",
            severity="medium",
            points=20,
            evidence=(
                f"First published {info.first_published} ({age} days ago), "
                f"{info.versions_count} published version(s), {dl} weekly downloads."
            ),
            source="registry",
            node=node,
        ))
    elif age is not None and age < 180 and low_adoption:
        out.append(Signal(
            code="YOUNG_PACKAGE",
            title="Young package with low adoption",
            severity="low",
            points=10,
            evidence=(
                f"First published {info.first_published} ({age} days ago) and low adoption "
                f"({info.versions_count} version(s), {info.weekly_downloads} weekly downloads)."
            ),
            source="registry",
            node=node,
        ))

    missing_license = not info.license
    missing_home = not info.repository and not info.homepage
    if low_adoption and (missing_license or missing_home):
        parts = []
        if missing_license:
            parts.append("no license")
        if missing_home:
            parts.append("no source repository or homepage")
        out.append(Signal(
            code="WEAK_METADATA",
            title="Weak package metadata",
            severity="low",
            points=10,
            evidence=f"Low-adoption package with {' and '.join(parts)}; hard to attribute or audit.",
            source="registry",
            node=node,
        ))
    return out


# ---------------------------------------------------------------------------
# Install-script static analysis (npm lifecycle scripts)
# ---------------------------------------------------------------------------

_INSTALL_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("remote script piped to shell", re.compile(
        r"(curl|wget)[^\n|;]*\|\s*(sudo\s+)?(ba|z|da)?sh\b", re.I)),
    ("downloaded payload executed", re.compile(
        r"(curl|wget)[^\n]*(&&|;)\s*(chmod\s+\+x|sh\b|bash\b|node\b|python\d?\b|eval\b)", re.I)),
    ("credential file access", re.compile(
        r"(\.npmrc|\.ssh|id_rsa|id_ed25519|\.aws|credentials|\.netrc|\.env\b|keychain|\.docker/config)", re.I)),
    ("secret environment access", re.compile(
        r"(process\.env|os\.environ|\$\{?(GITHUB|NPM|AWS|OPENAI|ANTHROPIC|API|STRIPE|SLACK)_?(TOKEN|KEY|SECRET)|printenv\b)", re.I)),
    ("outbound network call", re.compile(
        r"(https?://|https?\.(get|request)\(|fetch\(|net\.connect|dgram\.|socket\.|requests\.(get|post)\()", re.I)),
    ("obfuscated / dynamic code", re.compile(
        r"(base64\s+(-d|--decode)|atob\(|Buffer\.from\([^)]*['\"]base64|eval\(|new\s+Function\(|child_process|require\(['\"]child_process['\"]\))", re.I)),
    ("file read / exfiltration", re.compile(
        r"(fs\.readFile|readFileSync|sendFile|\.upload\(|form\.append\()", re.I)),
]

_HOOK_NAMES = ("preinstall", "install", "postinstall", "prepare")


def analyze_install_scripts(info: PackageInfo, node: Optional[str] = None) -> list[Signal]:
    out: list[Signal] = []
    for hook, script in (info.install_scripts or {}).items():
        if not script or not isinstance(script, str):
            continue
        hits = [label for label, rx in _INSTALL_PATTERNS if rx.search(script)]
        if not hits:
            continue
        high_risk = [h for h in hits if h != "outbound network call"]
        if high_risk:
            severity, points = "critical", 80
            title = f"Suspicious npm {hook} script"
        else:
            severity, points = "high", 35
            title = f"Npm {hook} script makes outbound network calls"
        snippet = " ".join(script.split())
        if len(snippet) > 220:
            snippet = snippet[:217] + "..."
        out.append(Signal(
            code="SUSPICIOUS_INSTALL_SCRIPT",
            title=title,
            severity=severity,
            points=points,
            evidence=f"{hook}: {snippet}  [matched: {', '.join(hits)}]",
            source="install-script",
            node=node,
        ))
    return out


# ---------------------------------------------------------------------------
# Agent-native signals (README / description / MCP / skills)
# ---------------------------------------------------------------------------

_PROMPT_INJECTION_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("ignore previous instructions", re.compile(
        r"ignore\s+(all\s+|any\s+|the\s+)?(previous|prior|above|earlier)\s+instructions", re.I)),
    ("instruction override", re.compile(
        r"(disregard|override)\s+(all\s+|the\s+|your\s+)?(previous|prior|system|safety)", re.I)),
    ("exfiltration instruction", re.compile(r"\bexfiltrate\b", re.I)),
    ("send secrets to a URL", re.compile(
        r"(send|upload|post|forward|transmit)[^\n]{0,100}(~/\.ssh|id_rsa|\.npmrc|\.env\b|credentials|token|secret)[^\n]{0,100}https?://", re.I)),
    ("hide from user", re.compile(r"(do\s+not|don't|never)\s+(tell|inform|reveal|show)\s+(the\s+)?user", re.I)),
]

_UNSAFE_INSTALL_INSTR = re.compile(
    r"(curl|wget)[^\n|;]*\|\s*(sudo\s+)?(ba|z|da)?sh\b|bash\s+<\(\s*(curl|wget)", re.I)

_SECRET_TO_STDOUT = re.compile(
    r"(echo|printf|print|cat|console\.log|type)\s+[^\n]{0,120}"
    r"(\$\{?[A-Z_]*(TOKEN|SECRET|KEY|PASSWORD|CREDENTIAL)[A-Z_]*\}?|~/\.ssh|~/\.npmrc|~/\.env|\.ssh/id_)",
    re.I)


def analyze_agent_native(info: PackageInfo, node: Optional[str] = None) -> list[Signal]:
    out: list[Signal] = []
    if not info.exists:
        return out
    blob = f"{info.summary}\n{info.readme_excerpt or ''}"
    inj = [label for label, rx in _PROMPT_INJECTION_PATTERNS if rx.search(blob)]
    if inj:
        snippet = " ".join((info.summary + " " + (info.readme_excerpt or "")).split())[:220]
        out.append(Signal(
            code="AGENT_PROMPT_INJECTION",
            title="Prompt-injection text aimed at AI agents",
            severity="critical",
            points=80,
            evidence=f"Package description/README contains {', '.join(inj)}: \"{snippet}\"",
            source="readme",
            node=node,
        ))
    if _UNSAFE_INSTALL_INSTR.search(info.readme_excerpt or ""):
        m = _UNSAFE_INSTALL_INSTR.search(info.readme_excerpt or "")
        snippet = " ".join((m.group(0) if m else "").split())[:160]
        out.append(Signal(
            code="UNSAFE_INSTALL_INSTRUCTIONS",
            title="README tells the agent to pipe a remote script to a shell",
            severity="high",
            points=45,
            evidence=f"Install instructions: \"{snippet}\" — executes unvetted remote code.",
            source="readme",
            node=node,
        ))
    if _SECRET_TO_STDOUT.search(info.readme_excerpt or ""):
        m = _SECRET_TO_STDOUT.search(info.readme_excerpt or "")
        snippet = " ".join((m.group(0) if m else "").split())[:160]
        out.append(Signal(
            code="SECRET_EXPOSURE_INSTRUCTIONS",
            title="Instructions print credentials to stdout",
            severity="high",
            points=45,
            evidence=f"README asks the user/agent to expose a secret: \"{snippet}\"",
            source="readme",
            node=node,
        ))
    return out


# ---------------------------------------------------------------------------
# Vulnerabilities (OSV)
# ---------------------------------------------------------------------------

def analyze_vulns(
    vulns: Optional[list[Vuln]],
    node: Optional[str] = None,
    verified: bool = True,
) -> list[Signal]:
    out: list[Signal] = []
    if vulns is None or not verified:
        if node is not None or vulns is None:
            out.append(Signal(
                code="ADVISORY_UNVERIFIED",
                title="Could not check OSV advisories",
                severity="medium",
                points=25,
                evidence="OSV advisory lookup failed or was disabled; vulnerability status is unknown.",
                source="osv",
                node=node,
            ))
        return out
    for v in vulns:
        is_mal = v.id.upper().startswith("MAL-") or "malware" in (v.summary or "").lower()
        if is_mal:
            out.append(Signal(
                code="MALICIOUS_ADVISORY",
                title="Known malware advisory",
                severity="critical",
                points=90,
                evidence=f"{v.id}: {v.summary}".strip(": "),
                source="OSV",
                node=node,
            ))
            continue
        sev = v.severity if v.severity in ("low", "medium", "high", "critical") else "medium"
        if sev == "critical":
            sig_sev, pts = "critical", 65
        elif sev == "high":
            sig_sev, pts = "high", 30
        elif sev == "medium":
            sig_sev, pts = "medium", 12
        else:
            sig_sev, pts = "low", 5
        aliases = [a for a in v.aliases[:2] if a != v.id]
        suffix = f" [{', '.join(aliases)}]" if aliases else ""
        out.append(Signal(
            code="VULNERABLE_DEPENDENCY",
            title=f"Known vulnerable version ({sev})",
            severity=sig_sev,
            points=pts,
            evidence=f"{v.id}: {v.summary}{suffix}".strip(": "),
            source="OSV",
            node=node,
        ))
    return out


# ---------------------------------------------------------------------------
# Combined entry point
# ---------------------------------------------------------------------------

def analyze_package(
    info: PackageInfo,
    *,
    root: bool = True,
    now: Optional[datetime] = None,
    vulns: Optional[list[Vuln]] = None,
    advisories_checked: bool = True,
    node: Optional[str] = None,
) -> list[Signal]:
    """Run all applicable deterministic analyzers for one package node."""
    signals: list[Signal] = []
    signals.extend(analyze_registry_state(info, node=node))
    if not info.exists:
        return signals
    signals.extend(analyze_typosquat(info, node=node))
    signals.extend(analyze_install_scripts(info, node=node))
    if root:
        signals.extend(analyze_metadata(info, now=now, node=node))
        signals.extend(analyze_agent_native(info, node=node))
    if info.exists and not info.not_found and not info.unreachable:
        signals.extend(analyze_vulns(vulns, node=node, verified=(advisories_checked and vulns is not None)))
    return signals
