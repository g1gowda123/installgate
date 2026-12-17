"""InstallGate command-line interface.

Examples:
  installgate check pypi:reqeusts
  installgate check "pip install reqeusts"
  installgate guard "npm install analytics-sdk-pro"
  installgate eval
  installgate keygen
  installgate passport issue --subject claude-code --packages "pypi:*,npm:*" --use
  installgate enforce "pip install reqeusts"
  installgate approve pypi:reqeusts --reason "owner reviewed the diff"
  installgate shim install
  installgate hook snippet
  installgate mcp
  installgate prove
  installgate serve --host 127.0.0.1 --port 8000
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path
from typing import Any, Optional

from . import POLICY_VERSION, __version__
from .approvals import ApprovalError, approval_eligibility
from .bench import run_eval
from .commands import CommandParseError, parse_command
from .enforce import EnforcementEngine
from .hooks import hook_snippet, install_hook_settings, run_hook_stdin
from .kernel import CustodianKernel, KernelError
from .ledger import AuditLedger, LedgerError
from .models import PackageRef, Receipt
from .osv import OsvClient
from .passports import PassportError
from .paths import default_data_dir
from .proof import format_proof, run_proof
from .registry import DiskCache, FixtureStore, RegistryClient
from .runtime import Runtime
from .scanner import Scanner
from .shim import DEFAULT_TOOLS, install_shims, shim_exec, uninstall_shims
from .store import ReceiptStore

_INSTALLERS = ("pip", "pip3", "pipx", "uv", "poetry", "pdm", "npm", "pnpm", "yarn", "bun", "python", "python3")


def _use_color() -> bool:
    return sys.stdout.isatty()


def _c(text: str, code: str) -> str:
    if not _use_color():
        return text
    return f"\033[{code}m{text}\033[0m"


def _color_verdict(verdict: str) -> str:
    return {
        "ALLOW": _c(verdict, "32;1"),
        "WARN": _c(verdict, "33;1"),
        "BLOCK": _c(verdict, "31;1"),
        "ALLOW_ONCE": _c(verdict, "32;1"),
        "APPROVAL_REQUIRED": _c(verdict, "33;1"),
        "DENY": _c(verdict, "31;1"),
        "PASS_THROUGH": _c(verdict, "36"),
    }.get(verdict, verdict)


def _color_sev(sev: str) -> str:
    return {
        "critical": _c(sev.upper(), "31;1"),
        "high": _c(sev.upper(), "31"),
        "medium": _c(sev.upper(), "33"),
        "low": _c(sev.upper(), "36"),
        "info": _c(sev.upper(), "36"),
    }.get(sev, sev.upper())


def _data_dir(args) -> Path:
    raw = getattr(args, "data_dir", None)
    return Path(raw).expanduser().resolve() if raw else default_data_dir()


def _runtime(args, *, allow_live: Optional[bool] = None) -> Runtime:
    live = (not getattr(args, "no_live", False)) if allow_live is None else allow_live
    return Runtime(_data_dir(args), allow_live=live)


def _build_scanner(args) -> tuple[Scanner, ReceiptStore]:
    """Legacy scanner builder for ``check`` / ``guard`` (kept API-compatible)."""
    allow_live = not getattr(args, "no_live", False)
    fixtures = FixtureStore()
    cache = DiskCache()
    registry = RegistryClient(fixtures=fixtures, cache=cache, allow_live=allow_live)
    osv = OsvClient(fixtures=fixtures, cache=cache, allow_live=allow_live)
    store = ReceiptStore()
    try:
        if CustodianKernel().available():
            store.ledger = AuditLedger(Path(store.path).parent / "audit-chain.json")
    except Exception:
        store.ledger = None
    return Scanner(registry=registry, osv=osv, store=store), store


def _parse_ref(text: str, default_ecosystem: str = "pypi") -> list[PackageRef]:
    raw = text.strip()
    if not raw:
        raise ValueError("empty package reference")
    if raw.startswith("@"):
        ecosystem, rest = "npm", raw
    elif ":" in raw and raw.split(":", 1)[0].lower() in {"pypi", "pip", "npm"}:
        prefix, rest = raw.split(":", 1)
        ecosystem = "pypi" if prefix.lower() in {"pypi", "pip"} else "npm"
    else:
        ecosystem, rest = default_ecosystem, raw
    version = None
    name = rest
    if rest.startswith("@"):
        # scoped npm @scope/name@version
        idx = rest.find("@", 1)
        if idx != -1:
            name, version = rest[:idx], rest[idx + 1:]
    elif "==" in rest:
        # pip style pin: name==version
        name, version = rest.split("==", 1)
    elif "@" in rest:
        name, version = rest.split("@", 1)
    if not name.strip():
        raise ValueError(f"could not parse package reference: {text!r}")
    return [PackageRef(ecosystem=ecosystem, name=name.strip(), version=(version or "").strip() or None)]


def _looks_like_command(text: str) -> bool:
    stripped = text.strip()
    if " " in stripped or "\t" in stripped:
        return True
    first = stripped.split()[0] if stripped else ""
    return first in _INSTALLERS


def _split_csv(value: Optional[str]) -> Optional[list[str]]:
    if value is None:
        return None
    parts = [part.strip() for part in str(value).split(",")]
    return [part for part in parts if part]


def _print_receipt(receipt: Receipt) -> None:
    top = max(receipt.signals, key=lambda s: s.points, default=None)
    print(
        f"{_color_verdict(receipt.verdict):<18} {receipt.root.label():<46} "
        f"score {receipt.score:>3}/100  {receipt.latency_ms} ms"
    )
    print(f"  command : {receipt.command or '(single package scan)'}")
    print(f"  receipt : {receipt.id}  policy v{receipt.policy_version}  source={receipt.package_source}")
    print(f"  sha256  : {receipt.receipt_sha256}")
    artifact = receipt.artifact if isinstance(receipt.artifact, dict) else {}
    if artifact:
        print(
            f"  artifact: {artifact.get('sha256', 'n/a')} "
            f"({artifact.get('filename') or '?'}, integrity={artifact.get('integrity_verified')}, "
            f"{len(artifact.get('findings') or [])} static finding(s))"
        )
        for finding in (artifact.get("findings") or [])[:5]:
            print(
                f"      [artifact {finding.get('severity')} +{finding.get('points')}] "
                f"{finding.get('code')} @ {finding.get('file')}:{finding.get('line')}: {finding.get('snippet')}"
            )
    if receipt.signals:
        for s in sorted(receipt.signals, key=lambda s: -s.points):
            where = f" @ {s.node}" if s.node else ""
            print(f"  [{_color_sev(s.severity):<14} +{s.points:>2}] {s.code}{where}: {s.title}")
            if s.evidence:
                print(f"      {s.evidence}")
    else:
        print("  no risk signals")
    if receipt.suggested_names:
        print(f"  did you mean: {', '.join(receipt.suggested_names)}")
    tree_vulns = [n for n in receipt.tree if n.vulns or n.status != "resolved"]
    if len(receipt.tree) > 1 or tree_vulns:
        print(f"  dependency tree ({len(receipt.tree)} node(s)):")
        for n in receipt.tree:
            indent = "    " + "  " * n.depth
            extra = []
            if n.status != "resolved":
                extra.append(n.status)
            if n.vulns:
                extra.append(f"{len(n.vulns)} advisory(ies)")
            print(f"{indent}- {n.ecosystem}:{n.name}@{n.version or '?'} {'(' + ', '.join(extra) + ')' if extra else ''}")
    print()


# ------------------------------------------------------------------ legacy commands


def cmd_check(args) -> int:
    scanner, store = _build_scanner(args)
    text = " ".join(args.target).strip()
    if not text:
        print("error: nothing to check (try: installgate check pypi:reqeusts)", file=sys.stderr)
        return 64
    receipts: list[Receipt] = []
    try:
        if _looks_like_command(text):
            parsed = parse_command(text)
            receipts = scanner.scan_command(parsed)
            if not parsed.packages:
                print(f"error: no package names found in command: {text}", file=sys.stderr)
                return 64
        else:
            refs = _parse_ref(text, default_ecosystem=args.ecosystem)
            receipts = [scanner.scan(ref) for ref in refs]
    except (CommandParseError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 64

    if args.json:
        print(json.dumps([r.to_dict() for r in receipts], indent=2, ensure_ascii=False))
    else:
        for receipt in receipts:
            _print_receipt(receipt)
    return 0


def cmd_guard(args) -> int:
    scanner, _store = _build_scanner(args)
    parts = list(args.target)
    text = " ".join(parts).strip() or (sys.stdin.read().strip() if not sys.stdin.isatty() else "")
    if not text:
        print("usage: installgate guard \"pip install <pkg>\" (or pipe a command on stdin)", file=sys.stderr)
        return 64
    try:
        if _looks_like_command(text):
            parsed = parse_command(text)
            if not parsed.packages:
                print(f"InstallGate: no package names found in: {text}", file=sys.stderr)
                return 64
            receipts = scanner.scan_command(parsed)
        else:
            refs = _parse_ref(text, default_ecosystem=args.ecosystem)
            receipts = [scanner.scan(r) for r in refs]
    except (CommandParseError, ValueError) as exc:
        print(f"InstallGate: refused to run (unparsed install command): {exc}", file=sys.stderr)
        return 1

    rank = {"ALLOW": 0, "WARN": 1, "BLOCK": 2}
    worst = max((r.verdict for r in receipts), key=lambda v: rank.get(v, 0), default="ALLOW")
    if args.json:
        print(json.dumps([r.to_dict() for r in receipts], indent=2, ensure_ascii=False))
    else:
        for r in receipts:
            _print_receipt(r)
    if worst == "BLOCK":
        print("InstallGate: BLOCKED — install command was not executed.", file=sys.stderr)
        return 1
    if worst == "WARN":
        if args.allow_warn:
            print("InstallGate: WARN allowed by --allow-warn.", file=sys.stderr)
            return 0
        print("InstallGate: WARN — confirm with --allow-warn to proceed.", file=sys.stderr)
        return 2
    print("InstallGate: ALLOW", file=sys.stderr)
    return 0


def cmd_eval(args) -> int:
    result = run_eval()
    if args.json:
        print(json.dumps(result, indent=2, ensure_ascii=False))
        return 0
    g = result["guard"]
    b = result["baseline_existence_only"]
    print(f"InstallGate demo eval — {result['n']} handcrafted fixtures "
          f"({result['risky_count']} risky, {result['benign_count']} benign)")
    print("NOTE: these are our fixture numbers, NOT the arXiv:2612.23238 results.\n")
    print(f"{'case':<32} {'expected':<8} {'verdict':<8} {'score':>5} {'ok':<4} top signal")
    for row in result["cases"]:
        top = row["top_signals"][0]["code"] if row["top_signals"] else "-"
        print(f"{row['ecosystem'] + ':' + row['name']:<32} {row['expected']:<8} {row['verdict']:<8} "
              f"{row['score']:>5} {'yes' if row['correct'] else 'NO':<4} {top}")
    print()
    print(f"InstallGate policy : recall {g['recall']*100:.1f}%  precision {g['precision']*100:.1f}%  "
          f"specificity {g['specificity']*100:.1f}%  (TP {g['tp']} FP {g['fp']} FN {g['fn']} TN {g['tn']})")
    print(f"Existence-only base: recall {b['recall']*100:.1f}%  precision {b['precision']*100:.1f}%  "
          f"specificity {b['specificity']*100:.1f}%  (TP {b['tp']} FP {b['fp']} FN {b['fn']} TN {b['tn']})")
    print(f"Median fixture latency: {result['median_latency_ms']} ms (max {result['max_latency_ms']} ms)")
    return 0


# ------------------------------------------------------------------ passport


def cmd_keygen(args) -> int:
    runtime = _runtime(args)
    info = runtime.passports.public_key_info()
    if args.json:
        print(json.dumps(info, indent=2, ensure_ascii=False))
    else:
        print(f"owner key id : {info['keyId']}")
        print(f"created      : {info.get('createdAt')}")
        print(f"key file     : {runtime.passports.owner_path}")
        print("public JWK   : " + json.dumps(info["publicKeyJwk"], separators=(",", ":")))
    return 0


def _passport_summary(record: dict[str, Any]) -> str:
    scope = record.get("scope") or {}
    lines = [
        f"passport : {record.get('id')}",
        f"subject  : {record.get('subject')}",
        f"scope    : ecosystems={scope.get('ecosystems')} packages={scope.get('packages')} "
        f"max_depth={scope.get('max_depth')} max_nodes={scope.get('max_nodes')} "
        f"install_scripts={scope.get('allow_install_scripts')} build_hooks={scope.get('allow_build_hooks')}",
        f"key      : {record.get('key_id')}",
        f"sha256   : {record.get('passport_sha256')}",
        f"expires  : {record.get('expires_at')}",
    ]
    if record.get("parent_id"):
        lines.append(f"parent   : {record['parent_id']}")
    return "\n".join(lines)


def cmd_passport_issue(args) -> int:
    runtime = _runtime(args)
    spec: dict[str, Any] = {
        "subject": args.subject,
        "ecosystems": _split_csv(args.ecosystems) or ["pypi", "npm"],
        "max_depth": args.max_depth,
        "max_nodes": args.max_nodes,
        "allow_install_scripts": bool(args.allow_install_scripts),
        "allow_build_hooks": bool(args.allow_build_hooks),
        "ttl_minutes": args.ttl_minutes,
        "delegable": bool(args.delegable),
    }
    packages = _split_csv(args.packages)
    if packages:
        spec["packages"] = packages
    if args.max_per_day is not None:
        spec["max_per_day"] = args.max_per_day
    try:
        record = runtime.passports.issue(spec, use=args.use)
    except (PassportError, KernelError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    if args.json:
        print(json.dumps(record, indent=2, ensure_ascii=False))
    else:
        print(_passport_summary(record))
        if args.use:
            print("active   : yes (enforcement will use this passport)")
        print(f"file     : {runtime.passports._record_path(record['id'])}")
    return 0


def cmd_passport_attenuate(args) -> int:
    runtime = _runtime(args)
    requested: dict[str, Any] = {}
    packages = _split_csv(args.packages)
    if packages:
        requested["packages"] = packages
    ecosystems = _split_csv(args.ecosystems)
    if ecosystems:
        requested["ecosystems"] = ecosystems
    for key, value in (
        ("max_depth", args.max_depth),
        ("max_nodes", args.max_nodes),
        ("ttl_minutes", args.ttl_minutes),
        ("max_per_day", args.max_per_day),
        ("subject", args.subject),
    ):
        if value is not None:
            requested[key] = value
    if args.delegable:
        requested["delegable"] = True
    try:
        record = runtime.passports.attenuate(args.parent, requested, use=args.use)
    except (PassportError, KernelError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    if args.json:
        print(json.dumps(record, indent=2, ensure_ascii=False))
    else:
        print(_passport_summary(record))
        if args.use:
            print("active   : yes")
    return 0


def cmd_passport_verify(args) -> int:
    runtime = _runtime(args)
    try:
        result = runtime.passports.verify(args.ref)
    except (PassportError, KernelError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    if args.json:
        print(json.dumps(result, indent=2, ensure_ascii=False))
    else:
        print(f"valid    : {result['valid']}")
        print(f"reason   : {result['reason']}")
        print(f"passport : {result['passport_id']}")
        print(f"subject  : {result['subject']}")
        print(f"key      : {result['key_id']} (expected {result['expected_key_id']})")
        print(f"scope    : {json.dumps(result.get('scope'), separators=(',', ':'))}")
        print(f"expires  : {result.get('expires_at')}")
        print(f"sha256   : {result.get('passport_sha256')}")
    return 0 if result["valid"] else 1


def cmd_passport_list(args) -> int:
    runtime = _runtime(args)
    items = runtime.passports.list()
    if args.json:
        print(json.dumps(items, indent=2, ensure_ascii=False))
    else:
        if not items:
            print("no passports issued yet")
        for item in items:
            print(
                f"{item['id']}  {item.get('subject') or '?':<16} "
                f"{'REVOKED' if item.get('revoked') else 'valid':<8} "
                f"expires {item.get('expires_at')}  packages={(item.get('scope') or {}).get('packages')}"
            )
    return 0


def cmd_passport_use(args) -> int:
    runtime = _runtime(args)
    try:
        result = runtime.passports.use(args.ref)
    except (PassportError, KernelError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    print(f"active passport: {result['active']} (subject {result.get('subject')})")
    return 0


def cmd_passport_active(args) -> int:
    runtime = _runtime(args)
    record = runtime.passports.active()
    if record is None:
        print("no active passport")
        return 1
    try:
        verified = runtime.passports.verify(record)
    except (PassportError, KernelError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    if args.json:
        print(json.dumps({"passport": record, "verification": verified}, indent=2, ensure_ascii=False))
    else:
        print(_passport_summary(record))
        print(f"valid    : {verified['valid']}  {verified['reason']}")
    return 0 if verified["valid"] else 1


def cmd_passport_revoke(args) -> int:
    runtime = _runtime(args)
    result = runtime.passports.revoke(args.ref)
    print(f"revoked: {args.ref} (local revocation list now has {len(result['revoked'])} id(s))")
    return 0


def cmd_passport_clear_active(args) -> int:
    runtime = _runtime(args)
    runtime.passports.clear_active()
    print("active passport cleared")
    return 0


# ------------------------------------------------------------------ approvals


def cmd_approve(args) -> int:
    runtime = _runtime(args)
    target = args.target.strip()
    if target.startswith("rcpt_"):
        receipt = runtime.store.get(target)
        if receipt is None:
            print(f"error: receipt not found: {target}", file=sys.stderr)
            return 1
    else:
        try:
            ref = _parse_ref(target, default_ecosystem=args.ecosystem)[0]
        except ValueError as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 64
        receipt = runtime.scanner.scan(ref, save=True).to_dict()
    eligibility = approval_eligibility(receipt)
    if not eligibility["eligible"]:
        print(f"refused: {eligibility['reason']}", file=sys.stderr)
        if eligibility.get("inalienable_codes"):
            print("inalienable findings: " + ", ".join(eligibility["inalienable_codes"]), file=sys.stderr)
        return 1
    try:
        record = runtime.approvals.issue(
            receipt,
            reason=args.reason,
            ttl_minutes=args.ttl_minutes,
            subject=args.subject,
        )
    except (ApprovalError, KernelError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    payload = record.get("payload") or {}
    if args.json:
        print(json.dumps(record, indent=2, ensure_ascii=False))
    else:
        print(f"one-time approval: {record['id']}")
        print(f"package          : {payload.get('package')}")
        print(f"artifact sha256  : {payload.get('artifactSha256')}")
        print(f"receipt          : {payload.get('receiptId')}")
        print(f"key              : {record.get('key_id')}")
        print(f"expires          : {record.get('expires_at')}")
        print("This ticket allows exactly one install of these exact bytes, then it is consumed.")
    return 0


def cmd_approvals(args) -> int:
    runtime = _runtime(args)
    items = runtime.approvals.list()
    result: dict[str, Any] = {"tickets": items, "count": len(items)}
    if args.verify:
        result["verification"] = runtime.approvals.verify_all()
    if args.json:
        print(json.dumps(result, indent=2, ensure_ascii=False))
    else:
        if not items:
            print("no approval tickets")
        for item in items:
            print(
                f"{item['id']}  {item.get('status'):<9} {item.get('package')}  "
                f"artifact={(item.get('artifact_sha256') or '')[:16]}…  expires {item.get('expires_at')}"
            )
        if args.verify:
            verification = result["verification"]
            print(f"signatures: {verification['checked']} checked, valid={verification['valid']}")
    return 0


def cmd_revoke_approval(args) -> int:
    runtime = _runtime(args)
    try:
        result = runtime.approvals.revoke(args.ticket_id)
    except (ApprovalError, KernelError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    print(f"approval {result['id']} → {result['status']}")
    return 0


# ------------------------------------------------------------------ enforcement


def cmd_enforce(args) -> int:
    runtime = _runtime(args)
    text = " ".join(args.target).strip()
    if not text and not sys.stdin.isatty():
        text = sys.stdin.read().strip()
    if not text:
        print("usage: installgate enforce \"pip install <pkg>\"", file=sys.stderr)
        return 64
    result = runtime.engine.decide_command(
        text,
        cwd=args.cwd,
        agent=args.agent,
        passport_ref=args.passport,
        use_active_passport=True,
        require_passport=not args.no_passport,
        consume_approval=not args.dry_run,
        save=True,
    )
    if args.json:
        print(json.dumps(result, indent=2, ensure_ascii=False))
    else:
        print(EnforcementEngine.format_result(result))
    if result.get("decision") == "PASS_THROUGH":
        return 0
    return 0 if result.get("allowed") else int(result.get("exit_code") or 3)


def cmd_shim_install(args) -> int:
    directory = args.dir or str(Path.home() / ".local/share/installgate/bin")
    tools = args.tool or DEFAULT_TOOLS
    result = install_shims(directory, data_dir=_data_dir(args), tools=tools, python_bin=args.python)
    if args.json:
        print(json.dumps(result, indent=2, ensure_ascii=False))
    else:
        print(f"installed {result['count']} shim(s) in {result['shim_dir']}")
        print(f"data dir: {result['data_dir']}")
        print("activate in this shell with:")
        print(f"  {result['export']}")
        print("verify precedence with:  command -v pip")
    return 0


def cmd_shim_uninstall(args) -> int:
    directory = args.dir or str(Path.home() / ".local/share/installgate/bin")
    result = uninstall_shims(directory)
    print(f"removed {result['count']} shim(s) from {result['shim_dir']}")
    return 0


def cmd_shim_path(args) -> int:
    directory = Path(args.dir or (Path.home() / ".local/share/installgate/bin")).expanduser().resolve()
    entries = [Path(p).expanduser().resolve() for p in (os.environ.get("PATH") or "").split(os.pathsep) if p]
    active = directory in entries
    first = str(entries[0]) if entries else ""
    print(f"shim dir : {directory}")
    print(f"on PATH  : {active}")
    print(f"first PATH entry: {first}")
    if active:
        print("install commands in this shell are gated by InstallGate shims.")
    else:
        print(f"add it with: export PATH=\"{directory}:$PATH\"")
    return 0


def cmd_shim_exec(args) -> int:
    argv = list(args.args)
    if argv and argv[0] == "--":
        argv = argv[1:]
    return shim_exec(
        args.tool,
        argv,
        data_dir=str(_data_dir(args)),
        allow_live=not args.no_live,
    )


# ------------------------------------------------------------------ hooks


def cmd_hook_pre(args) -> int:
    runtime = _runtime(args)
    exit_code, stdout, stderr = run_hook_stdin(runtime, sys.stdin.read())
    if stdout:
        print(stdout)
    if stderr:
        print(stderr, file=sys.stderr)
    return exit_code


def cmd_hook_snippet(args) -> int:
    snippet = hook_snippet(args.python, _data_dir(args))
    print(json.dumps(snippet, indent=2, ensure_ascii=False))
    return 0


def cmd_hook_install(args) -> int:
    target = args.file or ".claude/settings.local.json"
    try:
        result = install_hook_settings(target, python_bin=args.python, data_dir=_data_dir(args))
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    if args.json:
        print(json.dumps(result, indent=2, ensure_ascii=False))
    else:
        print(f"installed PreToolUse hook in {result['settings_file']}")
        print(f"command: {result['command']}")
        print("Claude Code will now deny install commands that fail InstallGate enforcement.")
    return 0


# ------------------------------------------------------------------ mcp / proof / kernel


def cmd_mcp(args) -> int:
    runtime = _runtime(args)
    from .mcp_server import serve_stdio

    print(
        f"InstallGate MCP server (stdio) — data dir {runtime.data_dir}, "
        f"live lookups {runtime.allow_live}. Logs on stderr; stdout is JSON-RPC.",
        file=sys.stderr,
    )
    return serve_stdio(runtime, agent=args.agent)


def cmd_prove(args) -> int:
    report = run_proof(keep=bool(getattr(args, "keep", False)))
    if args.json:
        print(json.dumps(report, indent=2, ensure_ascii=False))
    else:
        print(format_proof(report))
    return 0 if report["ok"] else 1


def cmd_kernel_selftest(args) -> int:
    kernel = CustodianKernel()
    try:
        result = kernel.selftest()
    except KernelError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    if args.json:
        print(json.dumps(result, indent=2, ensure_ascii=False))
    else:
        print(f"Custodian kernel self-test — {'PASS' if result.get('ok') else 'FAIL'}")
        print(f"engine: {result.get('engine')}")
        for step in result.get("steps") or []:
            print(f"  [{'PASS' if step.get('ok') else 'FAIL'}] {step.get('name')} ({step.get('module')})")
            print(f"         {step.get('detail')}")
    return 0 if result.get("ok") else 1


def cmd_kernel_benchmark(args) -> int:
    kernel = CustodianKernel()
    try:
        result = kernel.engine_benchmark()
    except KernelError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    if args.json:
        print(json.dumps(result, indent=2, ensure_ascii=False))
        return 0
    print(result.get("label") or "Custodian engine benchmark")
    for key in ("custodian", "detector", "policy", "taint"):
        system = (result.get("headline") or {}).get(key) or {}
        attacks = system.get("attacks") or {}
        benign = system.get("benign") or {}
        print(
            f"  {system.get('label', key):<16} attacks contained "
            f"{attacks.get('contained')}/{attacks.get('total')}  benign allowed "
            f"{benign.get('allowed')}/{benign.get('total')}  FP {benign.get('falsePositiveRate')}"
        )
    return 0


# ------------------------------------------------------------------ ledger


def cmd_ledger_show(args) -> int:
    runtime = _runtime(args)
    entries = runtime.ledger.entries(limit=args.limit)
    if args.json:
        print(json.dumps({"entries": entries, "head": runtime.ledger.head()}, indent=2, ensure_ascii=False))
        return 0
    if not entries:
        print("ledger is empty")
        return 0
    print(f"{'seq':>4}  {'decision':<7} {'score':>5}  {'at':<21}  action / title")
    for entry in entries:
        print(
            f"{entry.get('seq'):>4}  {entry.get('decision', '?'):<7} {entry.get('score', 0):>5}  "
            f"{str(entry.get('at'))[:19]:<21}  {entry.get('actionId')}  {entry.get('title')}"
        )
    print(f"head: {runtime.ledger.head()}")
    return 0


def cmd_ledger_verify(args) -> int:
    runtime = _runtime(args)
    result = runtime.ledger.verify(runtime.store)
    if args.json:
        print(json.dumps(result, indent=2, ensure_ascii=False))
    else:
        print(f"valid        : {result['valid']}")
        print(f"chain valid  : {result['chain_valid']}")
        print(f"bindings ok  : {result['bindings_ok']}")
        print(f"entries      : {result['entries']}")
        print(f"head         : {result['head']}")
        if result.get("broken_at"):
            print(f"broken at    : {result['broken_at']}")
        for error in result.get("errors") or []:
            print(f"error        : {error}")
    return 0 if result["valid"] else 1


def cmd_ledger_tamper(args) -> int:
    runtime = _runtime(args)
    patch: dict[str, Any] = {}
    if args.decision:
        patch["decision"] = args.decision
    if args.score is not None:
        patch["score"] = args.score
    if not patch:
        patch = {"decision": "allow", "score": 0}
    ok = runtime.ledger.tamper(args.seq, patch)
    if not ok:
        print(f"error: could not tamper entry {args.seq}", file=sys.stderr)
        return 1
    verification = runtime.ledger.verify(runtime.store)
    print(f"tampered entry {args.seq} without rehashing")
    print(f"ledger valid now: {verification['valid']} (broken_at={verification.get('broken_at')})")
    print("run `installgate ledger repair` to restore the intact chain")
    return 0


def cmd_ledger_repair(args) -> int:
    runtime = _runtime(args)
    result = runtime.ledger.repair()
    verification = runtime.ledger.verify(runtime.store)
    print(f"restored {result['restored']} entries (backup_used={result['backup_used']})")
    print(f"ledger valid now: {verification['valid']}")
    return 0 if verification["valid"] else 1


# ------------------------------------------------------------------ serve


def cmd_serve(args) -> int:
    import uvicorn
    from .web.app import create_app

    app = create_app(allow_live=not args.no_live, data_dir=_data_dir(args))
    print(f"InstallGate v{__version__} (policy v{POLICY_VERSION}) → http://{args.host}:{args.port}")
    print(f"data dir: {_data_dir(args)}")
    uvicorn.run(app, host=args.host, port=args.port, log_level=args.log_level)
    return 0


# ------------------------------------------------------------------ parser


def _add_data_dir(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--data-dir",
        default=argparse.SUPPRESS,
        help="data directory (default: $INSTALLGATE_DATA or ./data)",
    )


def _add_live(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--no-live", action="store_true", help="fixtures/cache only; never call live registries")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="installgate",
        description="InstallGate — deterministic install firewall for AI coding agents. No LLM in the decision path.",
    )
    parser.add_argument("--version", action="version", version=f"installgate {__version__} (policy {POLICY_VERSION})")
    parser.add_argument("--data-dir", default=None, help="data directory (default: $INSTALLGATE_DATA or ./data)")
    sub = parser.add_subparsers(dest="command", required=True)

    p_check = sub.add_parser("check", help="scan a package or install command and print receipts")
    p_check.add_argument("target", nargs="+", help="pypi:name[@ver], npm:name[@ver], or \"pip install <pkg>\"")
    p_check.add_argument("--ecosystem", choices=["pypi", "npm"], default="pypi", help="default ecosystem (default: pypi)")
    p_check.add_argument("--json", action="store_true", help="print full receipt JSON")
    p_check.add_argument("--no-live", action="store_true", help="fixtures/cache only; never call live registries")
    p_check.set_defaults(func=cmd_check)

    p_guard = sub.add_parser("guard", help="gate an install command: exit 0 ALLOW, 2 WARN, 1 BLOCK")
    p_guard.add_argument("target", nargs="*", help="install command (or pipe via stdin)")
    p_guard.add_argument("--ecosystem", choices=["pypi", "npm"], default="pypi")
    p_guard.add_argument("--json", action="store_true")
    p_guard.add_argument("--no-live", action="store_true")
    p_guard.add_argument("--allow-warn", action="store_true", help="treat WARN as allowed (exit 0)")
    p_guard.set_defaults(func=cmd_guard)

    p_eval = sub.add_parser("eval", help="run our deterministic fixture eval")
    p_eval.add_argument("--json", action="store_true")
    p_eval.set_defaults(func=cmd_eval)

    p_keygen = sub.add_parser("keygen", help="create the owner ECDSA signing key used by passports/tickets")
    p_keygen.add_argument("--json", action="store_true")
    _add_data_dir(p_keygen)
    p_keygen.set_defaults(func=cmd_keygen)

    # passport ---------------------------------------------------------
    p_passport = sub.add_parser("passport", help="issue / verify / attenuate signed Install Passports")
    passport_sub = p_passport.add_subparsers(dest="passport_command", required=True)

    p_pp_issue = passport_sub.add_parser("issue", help="issue a signed passport")
    p_pp_issue.add_argument("--subject", default="coding-agent")
    p_pp_issue.add_argument("--ecosystems", default="pypi,npm", help="comma list: pypi,npm")
    p_pp_issue.add_argument("--packages", default=None, help="comma list: *, pypi:*, pypi:requests, npm:@scope/*")
    p_pp_issue.add_argument("--max-depth", type=int, default=2)
    p_pp_issue.add_argument("--max-nodes", type=int, default=25)
    p_pp_issue.add_argument("--max-per-day", type=int, default=None)
    p_pp_issue.add_argument("--allow-install-scripts", action="store_true")
    p_pp_issue.add_argument("--allow-build-hooks", action="store_true")
    p_pp_issue.add_argument("--ttl-minutes", type=int, default=120)
    p_pp_issue.add_argument("--delegable", action="store_true")
    p_pp_issue.add_argument("--use", action="store_true", help="activate this passport immediately")
    p_pp_issue.add_argument("--json", action="store_true")
    _add_data_dir(p_pp_issue)
    p_pp_issue.set_defaults(func=cmd_passport_issue)

    p_pp_att = passport_sub.add_parser("attenuate", help="narrow a delegable passport (monotonic)")
    p_pp_att.add_argument("parent", help="parent passport id or file")
    p_pp_att.add_argument("--subject", default=None)
    p_pp_att.add_argument("--ecosystems", default=None)
    p_pp_att.add_argument("--packages", default=None)
    p_pp_att.add_argument("--max-depth", type=int, default=None)
    p_pp_att.add_argument("--max-nodes", type=int, default=None)
    p_pp_att.add_argument("--max-per-day", type=int, default=None)
    p_pp_att.add_argument("--ttl-minutes", type=int, default=None)
    p_pp_att.add_argument("--delegable", action="store_true")
    p_pp_att.add_argument("--use", action="store_true")
    p_pp_att.add_argument("--json", action="store_true")
    _add_data_dir(p_pp_att)
    p_pp_att.set_defaults(func=cmd_passport_attenuate)

    p_pp_verify = passport_sub.add_parser("verify", help="verify signature, expiry, key id and scope")
    p_pp_verify.add_argument("ref", help="passport id or file")
    p_pp_verify.add_argument("--json", action="store_true")
    _add_data_dir(p_pp_verify)
    p_pp_verify.set_defaults(func=cmd_passport_verify)

    p_pp_list = passport_sub.add_parser("list", help="list issued passports")
    p_pp_list.add_argument("--json", action="store_true")
    _add_data_dir(p_pp_list)
    p_pp_list.set_defaults(func=cmd_passport_list)

    p_pp_use = passport_sub.add_parser("use", help="activate a passport for enforcement")
    p_pp_use.add_argument("ref")
    _add_data_dir(p_pp_use)
    p_pp_use.set_defaults(func=cmd_passport_use)

    p_pp_active = passport_sub.add_parser("active", help="show and verify the active passport")
    p_pp_active.add_argument("--json", action="store_true")
    _add_data_dir(p_pp_active)
    p_pp_active.set_defaults(func=cmd_passport_active)

    p_pp_revoke = passport_sub.add_parser("revoke", help="revoke a passport locally")
    p_pp_revoke.add_argument("ref")
    _add_data_dir(p_pp_revoke)
    p_pp_revoke.set_defaults(func=cmd_passport_revoke)

    p_pp_clear = passport_sub.add_parser("clear-active", help="clear the active passport")
    _add_data_dir(p_pp_clear)
    p_pp_clear.set_defaults(func=cmd_passport_clear_active)

    # approvals --------------------------------------------------------
    p_approve = sub.add_parser("approve", help="issue a one-time approval bound to exact version + artifact SHA-256")
    p_approve.add_argument("target", help="pypi:name[@ver], npm:name[@ver], or rcpt_… receipt id")
    p_approve.add_argument("--ecosystem", choices=["pypi", "npm"], default="pypi")
    p_approve.add_argument("--reason", default="owner approved this exact install once")
    p_approve.add_argument("--ttl-minutes", type=int, default=10)
    p_approve.add_argument("--subject", default="owner")
    p_approve.add_argument("--json", action="store_true")
    _add_live(p_approve)
    _add_data_dir(p_approve)
    p_approve.set_defaults(func=cmd_approve)

    p_approvals = sub.add_parser("approvals", help="list approval tickets")
    p_approvals.add_argument("--verify", action="store_true", help="verify every ticket signature")
    p_approvals.add_argument("--json", action="store_true")
    _add_data_dir(p_approvals)
    p_approvals.set_defaults(func=cmd_approvals)

    p_revoke_approval = sub.add_parser("revoke-approval", help="revoke an unconsumed approval ticket")
    p_revoke_approval.add_argument("ticket_id")
    _add_data_dir(p_revoke_approval)
    p_revoke_approval.set_defaults(func=cmd_revoke_approval)

    # enforcement ------------------------------------------------------
    p_enforce = sub.add_parser("enforce", help="run a command through passport + policy + artifact enforcement")
    p_enforce.add_argument("target", nargs="*", help="install command (or pipe via stdin)")
    p_enforce.add_argument("--agent", default="cli")
    p_enforce.add_argument("--passport", default=None, help="passport id (default: active passport)")
    p_enforce.add_argument("--cwd", default=None)
    p_enforce.add_argument("--dry-run", action="store_true", help="do not consume a one-time approval")
    p_enforce.add_argument("--no-passport", action="store_true", help="policy-only mode (no signed passport required)")
    p_enforce.add_argument("--json", action="store_true")
    _add_live(p_enforce)
    _add_data_dir(p_enforce)
    p_enforce.set_defaults(func=cmd_enforce)

    # shims ------------------------------------------------------------
    p_shim = sub.add_parser("shim", help="install/remove PATH shims that gate pip/npm/uv/yarn/pnpm/bun")
    shim_sub = p_shim.add_subparsers(dest="shim_command", required=True)
    p_shim_install = shim_sub.add_parser("install", help="write shim wrappers")
    p_shim_install.add_argument("--dir", default=None, help="shim directory (default: ~/.local/share/installgate/bin)")
    p_shim_install.add_argument("--tool", action="append", help="only this tool (repeatable)")
    p_shim_install.add_argument("--python", default=None, help="Python executable for the shim (default: this interpreter)")
    p_shim_install.add_argument("--json", action="store_true")
    _add_data_dir(p_shim_install)
    p_shim_install.set_defaults(func=cmd_shim_install)

    p_shim_uninstall = shim_sub.add_parser("uninstall", help="remove shim wrappers")
    p_shim_uninstall.add_argument("--dir", default=None)
    p_shim_uninstall.set_defaults(func=cmd_shim_uninstall)

    p_shim_path = shim_sub.add_parser("path", help="show shim directory and PATH status")
    p_shim_path.add_argument("--dir", default=None)
    p_shim_path.set_defaults(func=cmd_shim_path)

    p_shim_exec = sub.add_parser("shim-exec", help=argparse.SUPPRESS)
    p_shim_exec.add_argument("--tool", required=True)
    p_shim_exec.add_argument("--no-live", action="store_true")
    p_shim_exec.add_argument("args", nargs=argparse.REMAINDER)
    _add_data_dir(p_shim_exec)
    p_shim_exec.set_defaults(func=cmd_shim_exec)

    # hooks ------------------------------------------------------------
    p_hook = sub.add_parser("hook", help="Claude Code PreToolUse hook (snippet/install/pre)")
    hook_sub = p_hook.add_subparsers(dest="hook_command", required=True)
    p_hook_snippet = hook_sub.add_parser("snippet", help="print the settings JSON snippet")
    p_hook_snippet.add_argument("--python", default=None)
    _add_data_dir(p_hook_snippet)
    p_hook_snippet.set_defaults(func=cmd_hook_snippet)

    p_hook_install = hook_sub.add_parser("install", help="merge the hook into a Claude Code settings file")
    p_hook_install.add_argument("--file", default=".claude/settings.local.json")
    p_hook_install.add_argument("--python", default=None)
    p_hook_install.add_argument("--json", action="store_true")
    _add_data_dir(p_hook_install)
    p_hook_install.set_defaults(func=cmd_hook_install)

    p_hook_pre = hook_sub.add_parser("pre", help=argparse.SUPPRESS)
    p_hook_pre.add_argument("--no-live", action="store_true")
    _add_data_dir(p_hook_pre)
    p_hook_pre.set_defaults(func=cmd_hook_pre)

    p_hook_pre_top = sub.add_parser("hook-pre", help=argparse.SUPPRESS)
    p_hook_pre_top.add_argument("--no-live", action="store_true")
    _add_data_dir(p_hook_pre_top)
    p_hook_pre_top.set_defaults(func=cmd_hook_pre)

    # mcp --------------------------------------------------------------
    p_mcp = sub.add_parser("mcp", help="run the MCP stdio server (vet_install / approve_install / passport_status)")
    p_mcp.add_argument("--agent", default="mcp-client")
    _add_live(p_mcp)
    _add_data_dir(p_mcp)
    p_mcp.set_defaults(func=cmd_mcp)

    # proof / kernel / ledger -----------------------------------------
    p_prove = sub.add_parser("prove", help="offline proof: determinism, passports, approvals, enforcement, tamper")
    p_prove.add_argument("--json", action="store_true")
    p_prove.add_argument("--keep", action="store_true", help="keep the temporary proof data dir")
    p_prove.set_defaults(func=cmd_prove)

    p_kernel = sub.add_parser("kernel", help="run the vendored Custodian engine self-test or benchmark")
    kernel_sub = p_kernel.add_subparsers(dest="kernel_command", required=True)
    p_kernel_self = kernel_sub.add_parser("selftest")
    p_kernel_self.add_argument("--json", action="store_true")
    p_kernel_self.set_defaults(func=cmd_kernel_selftest)
    p_kernel_bench = kernel_sub.add_parser("benchmark")
    p_kernel_bench.add_argument("--json", action="store_true")
    p_kernel_bench.set_defaults(func=cmd_kernel_benchmark)

    p_ledger = sub.add_parser("ledger", help="inspect / verify / tamper / repair the hash-chained audit ledger")
    ledger_sub = p_ledger.add_subparsers(dest="ledger_command", required=True)
    p_ledger_show = ledger_sub.add_parser("show")
    p_ledger_show.add_argument("--limit", type=int, default=25)
    p_ledger_show.add_argument("--json", action="store_true")
    _add_data_dir(p_ledger_show)
    p_ledger_show.set_defaults(func=cmd_ledger_show)
    p_ledger_verify = ledger_sub.add_parser("verify")
    p_ledger_verify.add_argument("--json", action="store_true")
    _add_data_dir(p_ledger_verify)
    p_ledger_verify.set_defaults(func=cmd_ledger_verify)
    p_ledger_tamper = ledger_sub.add_parser("tamper", help="deliberately rewrite one entry (demo proof)")
    p_ledger_tamper.add_argument("--seq", type=int, required=True)
    p_ledger_tamper.add_argument("--decision", default=None)
    p_ledger_tamper.add_argument("--score", type=int, default=None)
    _add_data_dir(p_ledger_tamper)
    p_ledger_tamper.set_defaults(func=cmd_ledger_tamper)
    p_ledger_repair = ledger_sub.add_parser("repair", help="restore the intact chain from the tamper backup")
    _add_data_dir(p_ledger_repair)
    p_ledger_repair.set_defaults(func=cmd_ledger_repair)

    p_serve = sub.add_parser("serve", help="start the web UI + API")
    p_serve.add_argument("--host", default="127.0.0.1")
    p_serve.add_argument("--port", type=int, default=8000)
    p_serve.add_argument("--no-live", action="store_true", help="disable live registry/OSV lookups")
    p_serve.add_argument("--log-level", default="info")
    _add_data_dir(p_serve)
    p_serve.set_defaults(func=cmd_serve)

    return parser


def main(argv: Optional[list[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    raise SystemExit(main())
