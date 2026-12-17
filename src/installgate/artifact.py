"""Static artifact inspection — downloads/reads package bytes, never executes them.

Real coverage:
  * npm: registry tarball (``.tgz``), package.json lifecycle scripts and shipped JS.
  * PyPI: sdist / wheel bytes, setup.py / pyproject build hooks, ``.pth`` files,
    sitecustomize/usercustomize and shipped Python files.
  * DataDog malicious-package samples are inspected through the same
    ``inspect_members`` entry point after in-memory extraction (see scripts/realworld_eval.py).

Every finding is deterministic and carries file + line + snippet evidence. The
archive's SHA-256 is recorded and, when the registry declares a digest, verified.
"""

from __future__ import annotations

import base64
import hashlib
import io
import json
import re
import tarfile
import zipfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Optional
from urllib.parse import urlparse

import httpx

from .registry import PackageInfo

MAX_ARTIFACT_BYTES = 12 * 1024 * 1024
MAX_MEMBER_BYTES = 256 * 1024
MAX_TOTAL_READ = 2 * 1024 * 1024
MAX_MEMBERS = 400
MAX_CODE_FILES = 80
MAX_FINDINGS = 30

# ---------------------------------------------------------------------------
# Pattern catalogue
#
# NOTE ON PRECISION: these rules run on third-party package source. Broad
# "keyword anywhere in file" heuristics false-positive on popular benign
# libraries (HTTP clients legitimately call urllib/urlopen; minified bundles
# legitimately contain Function/exec tokens). Rules for shipped code therefore
# use precise call forms and require correlated matches on nearby lines.
# ---------------------------------------------------------------------------

# --- npm lifecycle / install-script patterns ---------------------------------
_SHELL_PIPE = re.compile(r"(curl|wget)\b[^\n|;]*\|\s*(sudo\s+)?(?:ba|z|da)?sh\b", re.I)
_SHELL_PIPE_RUN = re.compile(
    r"(curl|wget)\b[^\n]*(?:&&|;)\s*(?:chmod\s+\+x\s+[^\n;&]*[;&]\s*)?(?:sh|bash|node|python\d?|perl|ruby|eval)\b",
    re.I,
)
_CREDENTIAL_PATH = re.compile(
    r"(?:\.npmrc|\.ssh(?:/|\\|\b)|id_rsa|id_ed25519|\.aws(?:/|\\|\b)|\.netrc|\.docker/config|keychain|\.git-credentials|"
    r"/etc/(?:passwd|shadow)|/proc/(?:self|\d+)/environ|Login Data|logins\.json|key4\.db|wallet\.dat|"
    r"(?:^|/)Cookies(?:\.sqlite)?\b)",
    re.I,
)
_ENV_ACCESS = re.compile(
    r"(?:process\.env|os\.environ|os\.getenv|ENV\[|\$\{?(?:GITHUB|NPM|AWS|OPENAI|ANTHROPIC|STRIPE|SLACK|TWILIO|DISCORD|TELEGRAM|CI)_?(?:TOKEN|KEY|SECRET|PASSWORD|CREDENTIALS?)\b)",
    re.I,
)
_ENV_SECRET_NAME = re.compile(
    r"(?:TOKEN|SECRET|PASSWORD|CREDENTIALS?|API_KEY|ACCESS_KEY|PRIVATE_KEY|NPM_TOKEN|AWS_|GITHUB_TOKEN|OPENAI_API|ANTHROPIC_API|STRIPE_|SLACK_)",
    re.I,
)
# Script-context network usage: a URL literal in an install hook is already
# suspicious, so URLs count here. (Shipped code uses _NET_CALL below instead.)
_NETWORK_CALL = re.compile(
    r"(?:https?://|\bfetch\s*\(|axios\.|https?\.(?:get|request)\s*\(|net\.connect|dgram\.|socket\.|requests\.(?:get|post|put)|urllib\.request|httpx\.|http\.client|urlopen\s*\(|\bcurl\b|\bwget\b)",
    re.I,
)
_SENSITIVE_READ = re.compile(
    r"(?:readFileSync\s*\(|readFile\s*\(|createReadStream\s*\(|(?<![.\w])open\s*\([^)\n]*\)\.read\s*\(|os\.listdir\s*\(|glob\.glob\s*\(|process\.binding\s*\()",
    re.I,
)
_SEND_SINK = re.compile(
    r"(?:fetch\s*\(|axios\.|https?\.(?:get|request)\s*\(|requests\.(?:get|post|put)|urlopen\s*\(|net\.connect|socket\.send|form\.append\s*\(|sendFile\s*\(|https?\.get\s*\()",
    re.I,
)
_OBFUSCATION = re.compile(
    r"(?:base64\s+(?:-d|--decode|-D)|atob\s*\(|Buffer\.from\s*\([^)]*['\"](?:base64|hex)['\"]|base64\.(?:b64decode|decodebytes|standard_b64decode)\s*\(|codecs\.decode\s*\([^)]*base64|marshal\.loads|zlib\.decompress|bytes\.fromhex\s*\(|String\.fromCharCode\s*\(|chr\s*\(\s*\d+\s*\)\s*\+)",
    re.I,
)
_DYNAMIC_EXEC = re.compile(
    r"(?:(?<![.\w])eval\s*\(|(?<![.\w])exec\s*\(|new\s+Function\s*\(|(?<![.\w])Function\s*\()",
)
_SUBPROCESS = re.compile(
    r"(?:child_process(?:\s*\.\s*(?:exec|execSync|spawn)\s*\(|\s*\)\s*\.(?:exec|execSync|spawn)\s*\()?|(?<![.\w])execSync\s*\(|(?<![.\w])spawnSync\s*\(|(?<![.\w])execFileSync\s*\(|\.(?:execSync|execFileSync|spawnSync)\s*\(|subprocess\.(?:run|Popen|call|check_call|check_output|getoutput)\s*\(|os\.system\s*\(|os\.popen\s*\(|pty\.spawn\s*\(|commands\.getoutput\s*\()",
    re.I,
)
_BUILD_NETWORK = re.compile(
    r"(?:urllib\.request\.(?:urlopen|urlretrieve)\s*\(|(?<![.\w])url(?:open|retrieve)\s*\(|requests\.(?:get|post)\s*\(|httpx\.(?:get|post)\s*\(|http\.client\.HTTPS?Connection\b|\bcurl\b|\bwget\b)",
    re.I,
)

# --- shipped-code patterns (precise call forms; correlated by line window) --
_NET_CALL = re.compile(
    r"(?:(?<![.\w])fetch\s*\(|axios\.(?:get|post|put|patch|delete|request|head)\s*\(|"
    r"(?<![.\w])https?\.(?:get|request)\s*\(|net\.(?:connect|createConnection)\s*\(|new\s+net\.Socket\s*\(|"
    r"socket\.socket\s*\(|requests\.(?:get|post|put|patch|request|head)\s*\(|"
    r"httpx\.(?:get|post|put|request|Client|AsyncClient)\s*\(|"
    r"urllib\.request\.(?:urlopen|urlretrieve)\s*\(|(?<![.\w])url(?:open|retrieve)\s*\(|"
    r"http\.client\.(?:HTTPS?Connection|HTTPConnection)\b|http\.request\s*\(|https\.request\s*\(|"
    r"new\s+XMLHttpRequest\s*\(|WebSocket\s*\()",
    re.I,
)
_SHELL_NET = re.compile(
    r"\b(?:curl|wget|Invoke-WebRequest|iwr|bitsadmin|certutil)\b[^\n\"'`]{0,240}(?:https?://|\s-(?:o|O)\b|--output\b)",
    re.I,
)
# Full environment dump (serializing every env var). Combined with a network
# call this is credential/environment exfiltration, not a normal API request.
_ENV_DUMP = re.compile(
    r"(?:JSON\.stringify\s*\(\s*\{[^}]{0,600}(?:\.\.\.\s*process\.env|\bprocess\.env\b|\.\.\.\s*os\.environ)|"
    r"(?:Object\.assign|(?:\.\.\.))\s*\(?\s*\{\s*\}\s*,\s*process\.env\b|"
    r"json\.dumps\s*\([^)\n]{0,240}(?:os\.environ|dict\s*\(\s*os\.environ\s*\))|"
    r"os\.environ\.copy\s*\(|dict\s*\(\s*os\.environ\s*\))",
    re.I,
)
# Out-of-band collaborator / webhook destinations. Combined with host, secret,
# process or environment activity in the same file this is exfiltration.
_EXFIL_ENDPOINT = re.compile(
    r"(?:discord(?:app)?\.com/api/webhooks/|api\.telegram\.org/bot|hooks\.slack\.com/services/|"
    r"webhook\.site|[a-z0-9-]+\.m\.pipedream\.net\b|"
    r"(?:[a-z0-9-]+\.)*(?:oastify|oast(?:ify)?|interactsh|burpcollaborator|pipedream|requestbin|beeceptor|canarytokens|dnshook)\.[a-z.-]+)",
    re.I,
)
_ENV_SECRET_ACCESS = re.compile(
    r"(?:process\.env(?:\.|\s*\[\s*['\"]?)[A-Z0-9_]*(?:TOKEN|SECRET|PASSWORD|PASSWD|API_?KEY|ACCESS_?KEY|PRIVATE_?KEY|CREDENTIALS?|AUTH)[A-Z0-9_]*|"
    r"os\.environ(?:\.get\s*\(|\s*\[)\s*['\"][A-Z0-9_]*(?:TOKEN|SECRET|PASSWORD|PASSWD|API_?KEY|ACCESS_?KEY|PRIVATE_?KEY|CREDENTIALS?|AUTH)[A-Z0-9_]*['\"]|"
    r"os\.getenv\s*\(\s*['\"][A-Z0-9_]*(?:TOKEN|SECRET|PASSWORD|PASSWD|API_?KEY|ACCESS_?KEY|PRIVATE_?KEY|CREDENTIALS?|AUTH)[A-Z0-9_]*['\"]|"
    r"\$\{?(?:GITHUB|NPM|AWS|OPENAI|ANTHROPIC|STRIPE|SLACK|TWILIO|DISCORD|TELEGRAM|CI)_?(?:TOKEN|KEY|SECRET|PASSWORD|CREDENTIALS?)\b)",
    re.I,
)
_PY_DYN = re.compile(
    r"(?:(?<![.\w])eval\s*\(|(?<![.\w])exec\s*\(|(?<![.\w])compile\s*\(|__import__\s*\(|importlib\.import_module\s*\()",
)
_JS_DYN = re.compile(
    r"(?:(?<![.\w])eval\s*\(|new\s+Function\s*\(|(?<![.\w])Function\s*\(|setTimeout\s*\(\s*['\"]|setInterval\s*\(\s*['\"])",
)
_REMOTE_DYN_PY = re.compile(r"(?<![.\w])(?:eval|exec)\s*\(")
_REMOTE_DYN_JS = re.compile(r"(?:(?<![.\w])eval\s*\(|new\s+Function\s*\(|(?<![.\w])Function\s*\()")
_OBF_PY = re.compile(
    r"(?:base64\.(?:b64decode|decodebytes|standard_b64decode|urlsafe_b64decode|b32decode|b16decode|b85decode)\s*\(|"
    r"bytes\.fromhex\s*\(|bytes\.from\s*\([^)\n]*base64|codecs\.decode\s*\([^)\n]*base64|marshal\.loads\s*\(|"
    r"zlib\.decompress\s*\(|binascii\.(?:unhexlify|a2b_base64)\s*\(|chr\s*\(\s*\d+\s*\)\s*\+)",
    re.I,
)
_OBF_JS = re.compile(
    r"(?:atob\s*\(|Buffer\.from\s*\([^)\n]*['\"](?:base64|hex)['\"]|String\.fromCharCode\s*\(|"
    r"Uint8Array\.from\s*\([^)]*atob|eval\s*\(\s*(?:decodeURIComponent|unescape)\s*\()",
    re.I,
)
_DOWNLOAD_WRITE = re.compile(
    r"(?:(?<![.\w])open\s*\([^)\n]*['\"](?:w|wb|w\+|wb\+|ab|a)['\"]|writeFileSync\s*\(|writeFile\s*\(|createWriteStream\s*\(|"
    r"\.pipe\s*\(\s*fs\.createWriteStream\s*\(|shutil\.copyfileobj\s*\(|chmod\s+\+x\b|"
    r"os\.chmod\s*\([^)\n]*0o?7|fs\.chmodSync\s*\(|response\.pipe\s*\()",
    re.I,
)
_SHELL_DOWNLOAD_FILE = re.compile(
    r"\b(?:curl|wget)\b[^\n\"'`]{0,240}(?:--output(?:-document)?\s+|-O\s+|-o\s+)[^\n\"'`]{1,160}",
    re.I,
)
_SHELL_EXEC_AFTER = re.compile(
    r"(?:&&|;|\|)\s*(?:[^&\n]{0,40})?\b(?:chmod\s+\+x|start\b|cmd(?:\.exe)?\b|powershell\b|sh\b|bash\b|node\b|python[0-9.]*\b|exec\b)|\./|\bsudo\s+",
    re.I,
)
_HOST_FP = re.compile(
    r"(?:platform\.node\s*\(|getpass\.getuser\s*\(|socket\.gethostname\s*\(|os\.hostname\s*\(|os\.userInfo\s*\(|"
    r"os\.getcwd\s*\(|process\.cwd\s*\(|require\s*\(\s*['\"](?:node:)?os['\"]\s*\)\.(?:hostname|userInfo|homedir)\s*\(|"
    r"process\.env\.(?:USER|USERNAME|HOME|LOGNAME)\b|os\.environ(?:\.get\s*\(|\[)\s*['\"](?:USER|USERNAME|HOME|LOGNAME)['\"]|"
    r"['\"`]whoami['\"`])",
    re.I,
)
_QUERY_BUILD = re.compile(
    r"(?:urlencode\s*\(|URLSearchParams|qs\.stringify|querystring\.stringify|searchParams\.append|JSON\.stringify\s*\(|"
    r"form\.append\s*\(|new\s+FormData|['\"]\?[^'\"\n]*=\s*['\"]\s*\+|\+\s*['\"]\?[^'\"\n]*=)",
    re.I,
)
_JS_SOCKET = re.compile(r"(?:net\.Socket|new\s+net\.Socket|net\.connect|require\s*\(\s*['\"](?:node:)?net['\"]\s*\))", re.I)
_JS_SHELL_SPAWN = re.compile(
    r"(?:spawn|exec|execSync|execFile)\s*\(\s*['\"](?:/bin/)?(?:sh|bash|cmd(?:\.exe)?|powershell(?:\.exe)?)['\"]",
    re.I,
)
_JS_BARE_EXEC = re.compile(r"(?<![.\w])(?:exec|execSync|spawn|spawnSync|execFile)\s*\(")
_OBF_ID = re.compile(r"_0x[0-9a-fA-F]{4,}")
_OBF_LOOP = re.compile(r"while\s*\(\s*!!\[\]\s*\)|parseInt\s*\(\s*_0x[0-9a-fA-F]{4,}\s*\(")
_CMDCLASS_INSTALL_MAP = re.compile(r"cmdclass[\s\S]{0,600}?['\"]?(?:install|develop)['\"]?\s*[:=]\s*[A-Za-z_]")
_STEALER_COOKIE = re.compile(r"\b(?:browser[_-]?cookie3|pycookiecheat|rookiepy|browser[_-]?cookie)\b", re.I)
_STEALER_WEBHOOK = re.compile(r"\b(?:discordwebhook|discord[_-]webhook)\b", re.I)
_CUSTOM_INSTALL_CMD = re.compile(
    r"(?:from\s+setuptools\.command\.(?:install|develop)\s+import\s+(?:install|develop)\b|class\s+\w+\s*\(\s*(?:install|develop)\s*\)|cmdclass\s*=\s*\{[^}]*['\"](?:install|develop)['\"])",
    re.I | re.S,
)
_REVERSE_SHELL = re.compile(
    r"(?:pty\.spawn\s*\(\s*['\"](?:/bin/)?(?:ba)?sh|bash\s+-i\s+>&|/dev/tcp/|socket\.socket\s*\([^)]*\)[\s\S]{0,400}(?:dup2|pty\.spawn)|nc\s+(?:-e|-c)\s+|\bnc\b[^\n\"']{0,80}\s-e\s+/bin/(?:ba)?sh)",
    re.I,
)
_EXEC_LINE = re.compile(r"^\s*(?:import\s+[^#\n]+)", re.I)
_PTH_RISK = re.compile(
    r"(?:subprocess|os\.system|os\.popen|eval\s*\(|exec\s*\(|__import__\s*\(|runpy\.run_path|urllib\.request|requests\.|socket\.|base64\.|marshal\.loads|shutil\.rmtree|open\s*\()",
    re.I,
)
_LIFECYCLE_HOOKS = ("preinstall", "install", "postinstall", "prepare")
_ALL_SCRIPT_KEYS = ("preinstall", "install", "postinstall", "prepare", "prepublish", "prepublishOnly")

_PY_EXT = (".py", ".pth")
_JS_EXT = (".js", ".mjs", ".cjs", ".ts", ".jsx", ".tsx")


# ---------------------------------------------------------------------------
# Data model
# ---------------------------------------------------------------------------

@dataclass
class ArtifactFinding:
    code: str
    title: str
    severity: str
    points: int
    file: str
    line: int
    snippet: str
    rule: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "code": self.code,
            "title": self.title,
            "severity": self.severity,
            "points": self.points,
            "file": self.file,
            "line": self.line,
            "snippet": self.snippet,
            "rule": self.rule,
        }


@dataclass
class ArtifactResult:
    available: bool = False
    ecosystem: str = ""
    filename: str = ""
    source_url: str = ""
    source: str = ""
    sha256: str = ""
    size: int = 0
    integrity_verified: Optional[bool] = None
    registry_digest: str = ""
    integrity_note: str = ""
    inspected_files: list[str] = field(default_factory=list)
    findings: list[ArtifactFinding] = field(default_factory=list)
    install_scripts: dict[str, str] = field(default_factory=dict)
    members_seen: int = 0
    error: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "available": self.available,
            "ecosystem": self.ecosystem,
            "filename": self.filename,
            "source_url": self.source_url,
            "source": self.source,
            "sha256": self.sha256,
            "size": self.size,
            "integrity_verified": self.integrity_verified,
            "registry_digest": self.registry_digest,
            "integrity_note": self.integrity_note,
            "inspected_files": list(self.inspected_files),
            "findings": [finding.to_dict() for finding in self.findings],
            "install_scripts": dict(self.install_scripts),
            "members_seen": self.members_seen,
            "error": self.error,
        }


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _clean_snippet(text: str, limit: int = 200) -> str:
    return re.sub(r"\s+", " ", text).strip()[: limit - 3] + ("..." if len(re.sub(r"\s+", " ", text).strip()) > limit else "")


def _line_and_snippet(text: str, match: re.Match[str]) -> tuple[int, str]:
    line = text.count("\n", 0, match.start()) + 1
    start = text.rfind("\n", 0, match.start()) + 1
    end = text.find("\n", match.end())
    if end == -1:
        end = len(text)
    raw = text[start:end].strip()
    return line, _clean_snippet(raw or match.group(0))


def _hits(text: str, pattern: "re.Pattern[str]") -> list[tuple[int, "re.Match[str]"]]:
    """All (1-based line, match) pairs for a pattern."""
    return [(text.count("\n", 0, m.start()) + 1, m) for m in pattern.finditer(text)]


def _near_hits(a, b, window: int):
    """Return the closest (a_hit, b_hit) pair within ``window`` lines, if any."""
    best = None
    for la, ma in a:
        for lb, mb in b:
            d = abs(la - lb)
            if d <= window and (best is None or d < best[0]):
                best = (d, (la, ma), (lb, mb))
    return None if best is None else (best[1], best[2])


def _triple_near(a, b, c, window: int):
    """Return (a, b, c) hits that are all pairwise within ``window`` lines."""
    best = None
    for la, ma in a:
        for lb, mb in b:
            d1 = abs(la - lb)
            if d1 > window:
                continue
            for lc, mc in c:
                d2 = abs(lb - lc)
                d3 = abs(la - lc)
                if d2 <= window and d3 <= window:
                    score = d1 + d2 + d3
                    if best is None or score < best[0]:
                        best = (score, (la, ma), (lb, mb), (lc, mc))
    return None if best is None else best[1:]


def _line_snippet(text: str, line: int) -> str:
    lines = text.splitlines()
    raw = lines[line - 1] if 0 < line <= len(lines) else ""
    return _clean_snippet(raw)


def _rel(path: str) -> str:
    cleaned = path.replace("\\", "/")
    while cleaned.startswith("./"):
        cleaned = cleaned[2:]
    return cleaned


def _is_unsafe_member(name: str) -> bool:
    normalized = name.replace("\\", "/")
    if normalized.startswith("/") or re.match(r"^[A-Za-z]:/", normalized):
        return True
    parts = [part for part in normalized.split("/") if part not in ("", ".")]
    return ".." in parts


def _read_archive_members(data: bytes, filename: str) -> tuple[dict[str, bytes], int, list[str]]:
    """Return (members-to-inspect, members_seen, unsafe_paths). Never extracts to disk."""
    out: dict[str, bytes] = {}
    total = 0
    seen = 0
    unsafe: list[str] = []
    is_zip = filename.lower().endswith((".zip", ".whl", ".egg")) or data[:4] == b"PK\x03\x04"

    def consider(name: str) -> bool:
        nonlocal total
        if _is_unsafe_member(name):
            return False
        base = name.rsplit("/", 1)[-1]
        lower = name.lower()
        interesting = (
            base == "package.json"
            or base in {"setup.py", "pyproject.toml", "setup.cfg", "sitecustomize.py", "usercustomize.py"}
            or lower.endswith(".pth")
            or lower.endswith(_PY_EXT + _JS_EXT)
            or lower.endswith("entry_points.txt")
        )
        if not interesting:
            return False
        if len(out) >= MAX_CODE_FILES:
            return False
        return True

    if is_zip:
        with zipfile.ZipFile(io.BytesIO(data)) as zf:
            for info in sorted(zf.infolist(), key=lambda item: item.filename):
                if info.is_dir():
                    continue
                seen += 1
                if seen > 2000:
                    break
                if _is_unsafe_member(info.filename):
                    unsafe.append(info.filename)
                    continue
                if not consider(info.filename):
                    continue
                if info.file_size > MAX_MEMBER_BYTES or total + info.file_size > MAX_TOTAL_READ:
                    continue
                raw = zf.read(info)
                total += len(raw)
                out[_rel(info.filename)] = raw
    else:
        with tarfile.open(fileobj=io.BytesIO(data), mode="r:*") as tf:
            for member in sorted(tf.getmembers(), key=lambda item: item.name):
                if not member.isfile():
                    continue
                seen += 1
                if seen > 2000:
                    break
                if _is_unsafe_member(member.name):
                    unsafe.append(member.name)
                    continue
                if not consider(member.name):
                    continue
                if member.size > MAX_MEMBER_BYTES or total + member.size > MAX_TOTAL_READ:
                    continue
                fh = tf.extractfile(member)
                if fh is None:
                    continue
                raw = fh.read(MAX_MEMBER_BYTES)
                total += len(raw)
                out[_rel(member.name)] = raw
    return out, seen, unsafe


def _parse_package_json(members: dict[str, bytes]) -> dict[str, Any]:
    candidates = sorted(
        ((name, raw) for name, raw in members.items() if name.rsplit("/", 1)[-1] == "package.json"),
        key=lambda item: (item[0].count("/"), len(item[0])),
    )
    for _name, raw in candidates:
        try:
            data = json.loads(raw.decode("utf-8", errors="replace"))
            if isinstance(data, dict):
                return data
        except Exception:
            continue
    return {}


def _hash_file_members(members: dict[str, bytes]) -> str:
    """Deterministic digest of the inspected member map (for eval member-mode only)."""
    h = hashlib.sha256()
    for name in sorted(members):
        h.update(name.encode("utf-8", "replace"))
        h.update(b"\0")
        h.update(members[name])
        h.update(b"\0")
    return h.hexdigest()


# ---------------------------------------------------------------------------
# Member analysis
# ---------------------------------------------------------------------------

def inspect_members(
    members: dict[str, bytes],
    *,
    ecosystem: str,
    filename: str = "",
    source_url: str = "",
    source: str = "members",
    sha256: str = "",
    size: int = 0,
    unsigned_registry_digest: bool = False,
) -> ArtifactResult:
    """Inspect already-read member bytes (used by archive download and real-world eval)."""
    result = ArtifactResult(
        available=True,
        ecosystem=ecosystem,
        filename=filename,
        source_url=source_url,
        source=source,
        sha256=sha256,
        size=size,
        members_seen=len(members),
    )
    findings: list[ArtifactFinding] = []

    def add(code: str, title: str, severity: str, points: int, file: str, line: int, snippet: str, rule: str) -> None:
        if len(findings) >= MAX_FINDINGS:
            return
        key = (code, file, line)
        if any((f.code, f.file, f.line) == key for f in findings):
            return
        findings.append(ArtifactFinding(code, title, severity, points, file, line, snippet, rule))

    decoded: dict[str, str] = {}
    for name, raw in sorted(members.items()):
        try:
            decoded[name] = raw.decode("utf-8", errors="replace")
        except Exception:
            continue
    result.inspected_files = sorted(decoded)

    # --- npm lifecycle scripts from package.json -------------------------------
    pkg = _parse_package_json(members)
    scripts_raw = pkg.get("scripts") if isinstance(pkg, dict) else {}
    scripts: dict[str, str] = {}
    if isinstance(scripts_raw, dict):
        for key, value in scripts_raw.items():
            if key in _ALL_SCRIPT_KEYS and isinstance(value, str) and value.strip():
                scripts[str(key)] = value.strip()
    lifecycle = {k: v for k, v in scripts.items() if k in _LIFECYCLE_HOOKS}
    result.install_scripts = dict(scripts)

    # Resolve local files executed by npm lifecycle hooks (cross-file rule):
    # `postinstall: node dist/install.js` or `preinstall: index.js`.
    linked_files: set[str] = set()
    for _hook, script in lifecycle.items():
        for token in re.findall(r"[A-Za-z0-9_@./-]+\.(?:[cm]?js|tsx?|py|sh)\b", script):
            token = token.lstrip("./")
            for member in members:
                if member == token or member.endswith("/" + token):
                    linked_files.add(member)

    # Declared dependency combo: browser-cookie theft + Discord webhook exfil.
    for dep_name in sorted(decoded):
        dep_base = dep_name.lower().rsplit("/", 1)[-1]
        if dep_base in {"setup.py", "pyproject.toml", "setup.cfg", "requirements.txt"}:
            dep_text = decoded[dep_name]
            cookie_match = _STEALER_COOKIE.search(dep_text)
            if cookie_match and _STEALER_WEBHOOK.search(dep_text):
                dep_line, dep_snip = _line_and_snippet(dep_text, cookie_match)
                add("ARTIFACT_STEALER_DEPENDENCIES",
                    "Declared dependencies combine browser-cookie theft with webhook exfiltration",
                    "critical", 80, dep_name, dep_line, dep_snip, "cookie-theft+webhook-deps")

    for hook, script in lifecycle.items():
        script_file = "package.json"
        if _SHELL_PIPE.search(script) or _SHELL_PIPE_RUN.search(script):
            add("ARTIFACT_LIFECYCLE_SCRIPT", f"npm {hook} pipes/downloads remote code into a shell",
                "critical", 85, script_file, 1, _clean_snippet(script), "remote-script-pipe")
        if _CREDENTIAL_PATH.search(script):
            add("ARTIFACT_CREDENTIAL_ACCESS", f"npm {hook} reads credential files",
                "critical", 80, script_file, 1, _clean_snippet(script), "credential-path-in-lifecycle")
        if _ENV_ACCESS.search(script) and _ENV_SECRET_NAME.search(script):
            add("ARTIFACT_SECRET_EXFIL", f"npm {hook} accesses secret environment variables",
                "high", 45, script_file, 1, _clean_snippet(script), "secret-env-in-lifecycle")
        if _NETWORK_CALL.search(script):
            if _CREDENTIAL_PATH.search(script) or (_SENSITIVE_READ.search(script) and _SEND_SINK.search(script)):
                add("ARTIFACT_EXFILTRATION", f"npm {hook} reads local data and sends it out",
                    "critical", 85, script_file, 1, _clean_snippet(script), "lifecycle-exfil")
            else:
                add("ARTIFACT_LIFECYCLE_NETWORK", f"npm {hook} makes an outbound network call",
                    "high", 40, script_file, 1, _clean_snippet(script), "network-in-lifecycle")
        if _OBFUSCATION.search(script):
            add("ARTIFACT_OBFUSCATED_CODE", f"npm {hook} uses base64/encoded payloads",
                "high", 50, script_file, 1, _clean_snippet(script), "obfuscation-in-lifecycle")
        if _DYNAMIC_EXEC.search(script) and (_OBFUSCATION.search(script) or _SUBPROCESS.search(script) or _NETWORK_CALL.search(script)):
            add("ARTIFACT_DYNAMIC_EXEC", f"npm {hook} mixes dynamic execution with obfuscation/process/network",
                "critical", 80, script_file, 1, _clean_snippet(script), "dynamic-exec-in-lifecycle")

    # --- code files ------------------------------------------------------------
    for name, text in decoded.items():
        lower = name.lower()
        base = lower.rsplit("/", 1)[-1]
        is_js = lower.endswith(_JS_EXT)
        is_py = lower.endswith(".py")
        is_pth = lower.endswith(".pth")
        is_setup = base == "setup.py"
        is_build_doc = base in {"pyproject.toml", "setup.cfg"}

        # .pth files execute imports -> strong supply-chain vector
        if is_pth:
            for idx, line in enumerate(text.splitlines(), start=1):
                stripped = line.strip()
                if not stripped or stripped.startswith("#"):
                    continue
                if _EXEC_LINE.match(stripped) and _PTH_RISK.search(stripped):
                    add("ARTIFACT_PTH_EXEC", "Executable .pth line runs code at Python startup",
                        "critical", 85, name, idx, _clean_snippet(stripped), "pth-exec")
                elif _PTH_RISK.search(stripped) and not stripped.startswith(("import ", "from ")):
                    add("ARTIFACT_PTH_EXEC", "Non-path .pth content invokes code/processes",
                        "critical", 80, name, idx, _clean_snippet(stripped), "pth-non-import")

        if is_js or is_py or is_setup:
            # Language-appropriate dynamic-exec/obfuscation patterns. Shared
            # token regexes across Python and JS produced false positives
            # (re.compile, regex .exec(), JS `function (`).
            py_like = is_py or is_setup
            dyn_pat = _PY_DYN if py_like else _JS_DYN
            remote_dyn_pat = _REMOTE_DYN_PY if py_like else _REMOTE_DYN_JS
            obf_pat = _OBF_PY if py_like else _OBF_JS

            def hits(pattern):
                return _hits(text, pattern)

            cred_hits = hits(_CREDENTIAL_PATH)
            env_hits = hits(_ENV_SECRET_ACCESS)
            secret_hits = sorted(cred_hits + env_hits, key=lambda item: item[0])
            net_hits = sorted(hits(_NET_CALL) + hits(_SHELL_NET), key=lambda item: item[0])
            shell_net_hits = hits(_SHELL_NET)
            obf_hits = hits(obf_pat)
            dyn_hits = hits(dyn_pat)
            remote_dyn_hits = hits(remote_dyn_pat)
            proc_hits = hits(_SUBPROCESS)
            host_hits = hits(_HOST_FP)
            query_hits = hits(_QUERY_BUILD)
            write_hits = hits(_DOWNLOAD_WRITE)
            shellpipe_hits = sorted(hits(_SHELL_PIPE) + hits(_SHELL_PIPE_RUN), key=lambda item: item[0])
            dl_file_hits = hits(_SHELL_DOWNLOAD_FILE)
            dl_exec_hits = hits(_SHELL_EXEC_AFTER)
            env_dump_hits = hits(_ENV_DUMP)
            endpoint_hits = hits(_EXFIL_ENDPOINT)
            if is_js and "child_process" in text.lower():
                proc_hits = sorted(proc_hits + hits(_JS_BARE_EXEC), key=lambda item: item[0])
            is_linked = name in linked_files

            def emit(code: str, title: str, severity: str, points: int, line: int, rule: str, file_name: str = name) -> None:
                add(code, title, severity, points, file_name, line, _line_snippet(text, line), rule)

            # 1. Obfuscated dynamic execution: decode + eval/exec on nearby lines.
            pair = _near_hits(dyn_hits, obf_hits, 6)
            if pair:
                emit("ARTIFACT_OBFUSCATED_EXEC",
                     "Encoded payload is dynamically executed (eval/exec/Function + base64/marshal)",
                     "critical", 88, pair[0][0], "obfuscation+dynamic-exec")

            # 2. Remote code fetched and evaluated as code (supply-chain "loader").
            pair = _near_hits(remote_dyn_hits, net_hits, 10)
            if pair:
                emit("ARTIFACT_REMOTE_CODE_EXEC",
                     "Network response is passed to eval/exec/Function as code",
                     "critical", 86, pair[0][0], "remote-code-exec")

            # 3. Remote download written to disk and executed: all three
            #    operations must occur within the same small code window.
            triple = _triple_near(net_hits, write_hits, proc_hits, 18)
            if triple:
                emit("ARTIFACT_DOWNLOAD_EXEC",
                     "Code downloads a remote payload, writes it to disk and runs it",
                     "critical", 84, triple[2][0], "download+write+exec")

            # 3b. One-line shell download-to-file + execute.
            dl_pair = _near_hits(dl_file_hits, dl_exec_hits, 0)
            if dl_pair:
                emit("ARTIFACT_DOWNLOAD_EXEC",
                     "Code downloads a remote file and executes it in one shell command",
                     "critical", 84, dl_pair[0][0], "shell-download-exec")
            elif dl_file_hits and proc_hits:
                pair = _near_hits(dl_file_hits, proc_hits, 2)
                if pair:
                    emit("ARTIFACT_DOWNLOAD_EXEC",
                         "Code downloads a remote file through a shell command",
                         "critical", 84, pair[0][0], "shell-download")

            # 4. Inline shell pipe inside a process/exec call.
            if shellpipe_hits:
                pair = _near_hits(shellpipe_hits, proc_hits + dyn_hits + remote_dyn_hits, 5)
                if pair:
                    emit("ARTIFACT_DOWNLOAD_EXEC",
                         "Code pipes a remote download straight into a shell",
                         "critical", 85, pair[0][0], "inline-shell-pipe")

            # 5. Host/user fingerprint beaconed to a remote endpoint.
            if host_hits and net_hits:
                pair = _near_hits(host_hits, net_hits, 26)
                if pair:
                    (lh, mh), (ln, mn) = pair
                    beacon_line = None
                    if abs(lh - ln) <= 12:
                        beacon_line = lh
                    elif query_hits:
                        if _near_hits([(lh, mh)], query_hits, 26) or _near_hits([(ln, mn)], query_hits, 26):
                            beacon_line = lh
                    if beacon_line is not None:
                        emit("ARTIFACT_BEACON_EXFIL",
                             "Code fingerprints host/user/path and sends it to a remote endpoint",
                             "high", 55, beacon_line, "host-fingerprint+network")

            # 5b. Known webhook / out-of-band collaborator endpoint combined with
            #     fingerprinting, secrets, env dump or process execution.
            if endpoint_hits and net_hits and (host_hits or secret_hits or env_dump_hits or proc_hits):
                emit("ARTIFACT_EXFIL_ENDPOINT",
                     "Code contacts a webhook/collaborator endpoint alongside host, secret or process activity",
                     "critical", 82, endpoint_hits[0][0], "exfil-endpoint")

            # 5c. Full environment serialization sent over the network.
            if env_dump_hits and net_hits:
                pair = _near_hits(env_dump_hits, net_hits, 18)
                if pair:
                    emit("ARTIFACT_SECRET_EXFIL",
                         "Code serializes the full environment/credentials and sends it to a remote endpoint",
                         "critical", 86, pair[0][0], "env-dump+network")

            # 5d. npm lifecycle hook runs a bundled script that reaches the network.
            if is_linked and net_hits:
                emit("ARTIFACT_LIFECYCLE_NETWORK",
                     "npm lifecycle hook runs a bundled script that calls the network",
                     "high", 40, net_hits[0][0], "linked-lifecycle-network")
            if is_linked and proc_hits:
                emit("ARTIFACT_LIFECYCLE_PROCESS",
                     "npm lifecycle hook runs a bundled script that spawns processes",
                     "high", 55, proc_hits[0][0], "linked-lifecycle-process")

            # 5e. Heavily obfuscated JS bundle (obfuscator.io-style hex table).
            if is_js:
                id_count = len(_OBF_ID.findall(text))
                if id_count >= 20 and _OBF_LOOP.search(text):
                    m = _OBF_ID.search(text)
                    assert m is not None
                    obf_line, _ = _line_and_snippet(text, m)
                    add("ARTIFACT_OBFUSCATED_CODE",
                        f"Heavily obfuscated JavaScript bundle ({id_count} hex-identifier references)",
                        "high", 65, name, obf_line, _line_snippet(text, obf_line), "obfuscator-hex-table")

            # 5f. child_process execution combined with outbound network in JS.
            if is_js and proc_hits:
                if shell_net_hits:
                    pair = _near_hits(proc_hits, shell_net_hits, 12)
                    if pair:
                        emit("ARTIFACT_SHELL_NETWORK",
                             "Code runs a child process that invokes curl/wget against a remote URL",
                             "critical", 80, pair[1][0], "shell-net-in-process")
                if net_hits:
                    pair = _near_hits(proc_hits, net_hits, 40)
                    if pair:
                        emit("ARTIFACT_SHELL_NETWORK",
                             "Code combines child_process execution with an outbound network call",
                             "high", 55, pair[0][0], "child-process+network")

            # 6. Python build code overrides setuptools' install/develop command
            #    (runs at install time). The command class may live in another module.
            if is_py or is_setup:
                m = _CUSTOM_INSTALL_CMD.search(text)
                rule = "custom-install-cmdclass"
                if not m and "cmdclass" in text.lower():
                    m = _CMDCLASS_INSTALL_MAP.search(text)
                    rule = "cmdclass-install-override"
                if m:
                    line, snippet = _line_and_snippet(text, m)
                    add("ARTIFACT_INSTALL_CMD_HOOK",
                        "Python build code overrides the install/develop command to run custom code at install time",
                        "high", 50, name, line, snippet, rule)

            # 7. Reverse shells.
            m = _REVERSE_SHELL.search(text)
            if m:
                line, snippet = _line_and_snippet(text, m)
                add("ARTIFACT_REVERSE_SHELL",
                    "Code spawns an interactive shell or reverse shell",
                    "critical", 90, name, line, snippet, "reverse-shell")
            if is_js and _JS_SOCKET.search(text):
                pair = _near_hits(hits(_JS_SOCKET), hits(_JS_SHELL_SPAWN), 15)
                if pair:
                    emit("ARTIFACT_REVERSE_SHELL",
                         "Code connects a socket to a spawned interactive shell (reverse shell)",
                         "critical", 90, pair[1][0], "js-socket-shell")

            # 8. Secret / credential exfiltration: secret access + real network
            #    call within the same small window.
            if secret_hits and net_hits:
                pair = _near_hits(secret_hits, net_hits, 10)
                if pair:
                    emit("ARTIFACT_SECRET_EXFIL",
                         "Code reads credentials/local files and sends them over the network",
                         "critical", 86, pair[0][0], "credential/read+network")
            elif secret_hits and is_setup:
                # Credential mention in build code without an observed network send.
                emit("ARTIFACT_CREDENTIAL_ACCESS", "Build code accesses credential files",
                     "high", 50, secret_hits[0][0], "credential-in-build")

            # 9. child_process + secret access + outbound shell URL (JS).
            if is_js and proc_hits and secret_hits and shell_net_hits:
                if _near_hits(proc_hits, secret_hits, 12) and _near_hits(proc_hits, shell_net_hits, 12):
                    emit("ARTIFACT_SUBPROCESS_EXFIL",
                         "Code invokes child_process alongside credentials and remote URL",
                         "critical", 82, proc_hits[0][0], "child-process+cred+url")

            # 10. Build-time hooks / setup.py.
            if is_setup:
                build_net_hits = sorted(hits(_BUILD_NETWORK) + net_hits, key=lambda item: item[0])
                risky_trigger = sorted(proc_hits + dyn_hits + build_net_hits, key=lambda item: item[0])
                if risky_trigger:
                    if secret_hits or obf_hits or build_net_hits:
                        emit("ARTIFACT_BUILD_HOOK",
                             "setup.py runs a process/network/encoded payload at build time",
                             "critical", 82, risky_trigger[0][0], "build-hook+risky")
                    else:
                        emit("ARTIFACT_BUILD_HOOK",
                             "setup.py runs a subprocess/dynamic code at build time",
                             "high", 45, risky_trigger[0][0], "build-hook")
            if is_build_doc and re.search(r"(?:subprocess|os\.system|urllib\.request|requests\.(?:get|post)|curl\s|wget\s)", text, re.I):
                m = re.search(r"(?:subprocess|os\.system|urllib\.request|requests\.(?:get|post)|curl\s|wget\s)", text, re.I)
                assert m is not None
                line, snippet = _line_and_snippet(text, m)
                add("ARTIFACT_BUILD_HOOK", "Build configuration invokes process/network hooks",
                    "high", 45, name, line, snippet, "build-config-hook")

    result.findings = sorted(findings, key=lambda f: (-f.points, f.file, f.line, f.code))
    return result


# ---------------------------------------------------------------------------
# Archive + download inspection
# ---------------------------------------------------------------------------

def inspect_archive_bytes(
    data: bytes,
    *,
    ecosystem: str,
    filename: str,
    source_url: str = "",
    source: str = "download",
) -> ArtifactResult:
    sha = hashlib.sha256(data).hexdigest()
    try:
        members, seen, unsafe = _read_archive_members(data, filename)
    except Exception as exc:
        return ArtifactResult(
            available=False,
            ecosystem=ecosystem,
            filename=filename,
            source_url=source_url,
            source=source,
            sha256=sha,
            size=len(data),
            error=f"could not read archive: {type(exc).__name__}: {str(exc)[:120]}",
        )
    result = inspect_members(
        members,
        ecosystem=ecosystem,
        filename=filename,
        source_url=source_url,
        source=source,
        sha256=sha,
        size=len(data),
    )
    result.members_seen = seen
    if unsafe:
        result.findings.insert(
            0,
            ArtifactFinding(
                code="ARTIFACT_PATH_TRAVERSAL",
                title="Archive member escapes the package root",
                severity="critical",
                points=92,
                file=unsafe[0],
                line=0,
                snippet=_clean_snippet(unsafe[0]),
                rule="archive-path-traversal",
            ),
        )
    return result


def _verify_registry_digest(data: bytes, info: PackageInfo) -> tuple[Optional[bool], str, str]:
    """Verify bytes against registry-declared digest. Returns (verified, digest, note)."""
    integrity = getattr(info, "artifact_integrity", "") or ""
    shasum = getattr(info, "artifact_shasum", "") or ""
    declared_sha256 = getattr(info, "artifact_sha256", "") or ""
    if declared_sha256:
        actual = hashlib.sha256(data).hexdigest()
        ok = actual.lower() == declared_sha256.lower()
        return ok, f"sha256:{declared_sha256}", "PyPI declared sha256 matched" if ok else "PyPI declared sha256 mismatch"
    if integrity:
        alg, _, b64 = integrity.partition("-")
        if b64:
            try:
                digest = hashlib.new(alg, data).digest()
                actual = base64.b64encode(digest).decode("ascii")
                ok = actual == b64
                return ok, f"{alg}:{b64}", f"npm SRI {alg} matched" if ok else f"npm SRI {alg} mismatch"
            except Exception:
                pass
    if shasum:
        actual = hashlib.sha1(data).hexdigest()
        ok = actual.lower() == shasum.lower()
        return ok, f"sha1:{shasum}", "npm shasum matched" if ok else "npm shasum mismatch"
    return None, "", "registry did not declare a digest"


def _fixture_artifact_path(fixtures: Any, eco: str, name: str, version: Optional[str]) -> Optional[Path]:
    if fixtures is None or not hasattr(fixtures, "artifact_path"):
        return None
    try:
        path = fixtures.artifact_path(eco, name, version)
    except Exception:
        return None
    return path if path and Path(path).exists() else None


class ArtifactInspector:
    """Inspects the root package artifact. Never executes package code."""

    def __init__(self, fixtures: Any = None, allow_live: bool = True, timeout: float = 8.0, max_bytes: int = MAX_ARTIFACT_BYTES):
        self.fixtures = fixtures
        self.allow_live = allow_live
        self.timeout = timeout
        self.max_bytes = max_bytes

    def inspect(self, info: PackageInfo) -> ArtifactResult:
        eco = info.ecosystem
        if not info.exists:
            return ArtifactResult(available=False, ecosystem=eco, error="package not resolved on registry")
        if info.fixture:
            path = _fixture_artifact_path(self.fixtures, eco, info.name, info.version)
            if path is None:
                return ArtifactResult(available=False, ecosystem=eco, source="fixture-snapshot", error="no fixture artifact snapshot")
            data = path.read_bytes()
            result = inspect_archive_bytes(
                data,
                ecosystem=eco,
                filename=path.name,
                source_url=f"fixture://{eco}/{path.name}",
                source="fixture-snapshot",
            )
            result.integrity_verified = True
            result.integrity_note = "bundled deterministic fixture snapshot (pinned in repo)"
            result.registry_digest = f"fixture-sha256:{result.sha256}"
            return result

        local = getattr(info, "artifact_local_path", "") or ""
        if local and Path(local).is_file():
            path = Path(local)
            filename = getattr(info, "artifact_filename", "") or path.name
            if path.stat().st_size > self.max_bytes:
                return ArtifactResult(available=False, ecosystem=eco, source="local-snapshot", error=f"artifact exceeds {self.max_bytes} byte cap")
            data = path.read_bytes()
            result = inspect_archive_bytes(
                data,
                ecosystem=eco,
                filename=filename,
                source_url=f"local://{path.name}",
                source="local-snapshot",
            )
            verified, digest, note = _verify_registry_digest(data, info)
            result.integrity_verified = verified
            result.registry_digest = digest
            result.integrity_note = note
            if verified is False:
                result.findings.insert(
                    0,
                    ArtifactFinding(
                        code="ARTIFACT_DIGEST_MISMATCH",
                        title="Local artifact did not match the snapshot's declared digest",
                        severity="critical",
                        points=95,
                        file=filename,
                        line=0,
                        snippet=f"declared {digest} != local sha256:{result.sha256}",
                        rule="snapshot-digest-mismatch",
                    ),
                )
            return result

        url = getattr(info, "artifact_url", "") or ""
        if not url:
            return ArtifactResult(available=False, ecosystem=eco, source="registry", error="registry has no artifact URL")
        if not self.allow_live:
            return ArtifactResult(available=False, ecosystem=eco, source_url=url, source="registry", error="live download disabled (--no-live)")
        try:
            size = 0
            chunks: list[bytes] = []
            with httpx.Client(timeout=self.timeout, follow_redirects=True, headers={"User-Agent": "installgate/0.1 (static artifact inspection)"}) as client:
                with client.stream("GET", url) as resp:
                    if resp.status_code != 200:
                        return ArtifactResult(available=False, ecosystem=eco, source_url=url, source="registry", error=f"HTTP {resp.status_code}")
                    for chunk in resp.iter_bytes():
                        size += len(chunk)
                        if size > self.max_bytes:
                            return ArtifactResult(available=False, ecosystem=eco, source_url=url, source="registry", error=f"artifact exceeds {self.max_bytes} byte cap")
                        chunks.append(chunk)
            data = b"".join(chunks)
        except Exception as exc:
            return ArtifactResult(available=False, ecosystem=eco, source_url=url, source="registry", error=f"download failed: {type(exc).__name__}: {str(exc)[:100]}")

        filename = getattr(info, "artifact_filename", "") or Path(urlparse(url).path).name or f"{info.name}"
        result = inspect_archive_bytes(data, ecosystem=eco, filename=filename, source_url=url, source="live-download")
        verified, digest, note = _verify_registry_digest(data, info)
        result.integrity_verified = verified
        result.registry_digest = digest
        result.integrity_note = note
        if verified is False:
            result.findings.insert(
                0,
                ArtifactFinding(
                    code="ARTIFACT_DIGEST_MISMATCH",
                    title="Downloaded artifact did not match the registry digest",
                    severity="critical",
                    points=95,
                    file=filename,
                    line=0,
                    snippet=f"registry {digest} != downloaded sha256:{result.sha256}",
                    rule="registry-digest-mismatch",
                ),
            )
        return result


# ---------------------------------------------------------------------------
# Scanner integration
# ---------------------------------------------------------------------------

def artifact_signals(result: ArtifactResult, *, node: Optional[str] = None, existing_codes: Optional[set[str]] = None) -> list[Any]:
    """Map artifact findings → deterministic Signals, avoiding duplicate metadata signals."""
    from .models import Signal

    if not result or not result.findings:
        return []
    existing = existing_codes or set()
    out: list[Signal] = []
    seen_codes: set[str] = set()
    for finding in result.findings:
        # metadata analyzer already emitted a stronger/duplicate lifecycle signal
        if finding.code in {"ARTIFACT_LIFECYCLE_SCRIPT", "ARTIFACT_CREDENTIAL_ACCESS", "ARTIFACT_EXFILTRATION", "ARTIFACT_OBFUSCATED_CODE", "ARTIFACT_DYNAMIC_EXEC", "ARTIFACT_LIFECYCLE_NETWORK", "ARTIFACT_LIFECYCLE_PROCESS"}:
            if "SUSPICIOUS_INSTALL_SCRIPT" in existing:
                continue
        if finding.code in seen_codes:
            continue
        seen_codes.add(finding.code)
        evidence = f"{finding.file}:{finding.line} [{finding.rule}] {finding.snippet}"
        out.append(Signal(
            code=finding.code,
            title=finding.title,
            severity=finding.severity,
            points=finding.points,
            evidence=evidence,
            source="artifact",
            node=node,
        ))
    return out
