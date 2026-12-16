"""InstallGate command-line interface.

Examples:
  installgate check pypi:reqeusts
  installgate check "pip install reqeusts"
  installgate check "npm install analytics-sdk-pro"
  installgate check npm:lodash@4.17.15 --json
  installgate guard "pip install reqeusts"      # exit 0 ALLOW / 2 WARN / 1 BLOCK
  installgate eval
  installgate serve --host 127.0.0.1 --port 8000
"""

from __future__ import annotations

import argparse
import json
import sys
from typing import Optional

from . import POLICY_VERSION, __version__
from .bench import run_eval
from .commands import CommandParseError, parse_command
from .models import PackageRef, Receipt
from .osv import OsvClient
from .registry import DiskCache, FixtureStore, RegistryClient
from .scanner import Scanner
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
    }.get(verdict, verdict)


def _color_sev(sev: str) -> str:
    return {
        "critical": _c(sev.upper(), "31;1"),
        "high": _c(sev.upper(), "31"),
        "medium": _c(sev.upper(), "33"),
        "low": _c(sev.upper(), "36"),
        "info": _c(sev.upper(), "36"),
    }.get(sev, sev.upper())


def _build_scanner(args) -> tuple[Scanner, ReceiptStore]:
    allow_live = not getattr(args, "no_live", False)
    fixtures = FixtureStore()
    cache = DiskCache()
    registry = RegistryClient(fixtures=fixtures, cache=cache, allow_live=allow_live)
    osv = OsvClient(fixtures=fixtures, cache=cache, allow_live=allow_live)
    store = ReceiptStore()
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


def _print_receipt(receipt: Receipt) -> None:
    top = max(receipt.signals, key=lambda s: s.points, default=None)
    print(
        f"{_color_verdict(receipt.verdict):<18} {receipt.root.label():<46} "
        f"score {receipt.score:>3}/100  {receipt.latency_ms} ms"
    )
    print(f"  command : {receipt.command or '(single package scan)'}")
    print(f"  receipt : {receipt.id}  policy v{receipt.policy_version}  source={receipt.package_source}")
    print(f"  sha256  : {receipt.receipt_sha256}")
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


def cmd_serve(args) -> int:
    import uvicorn
    from .web.app import create_app

    app = create_app(allow_live=not args.no_live)
    print(f"InstallGate v{__version__} (policy v{POLICY_VERSION}) → http://{args.host}:{args.port}")
    uvicorn.run(app, host=args.host, port=args.port, log_level=args.log_level)
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="installgate",
        description="InstallGate — antivirus for what AI coding agents install.",
    )
    parser.add_argument("--version", action="version", version=f"installgate {__version__} (policy {POLICY_VERSION})")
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

    p_serve = sub.add_parser("serve", help="start the web UI + API")
    p_serve.add_argument("--host", default="127.0.0.1")
    p_serve.add_argument("--port", type=int, default=8000)
    p_serve.add_argument("--no-live", action="store_true", help="disable live registry/OSV lookups")
    p_serve.add_argument("--log-level", default="info")
    p_serve.set_defaults(func=cmd_serve)

    return parser


def main(argv: Optional[list[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    raise SystemExit(main())
