#!/usr/bin/env python3
"""Scripted agent session for terminal / video: guard OFF vs guard ON.

Usage: python scripts/agent_demo.py [off|on|both]
All commands use bundled fixtures — deterministic and offline-safe.
"""

from __future__ import annotations

import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from installgate.commands import parse_command  # noqa: E402
from installgate.models import PackageRef  # noqa: E402
from installgate.osv import OsvClient  # noqa: E402
from installgate.registry import DiskCache, FixtureStore, RegistryClient  # noqa: E402
from installgate.scanner import Scanner  # noqa: E402

SCRIPT = [
    ("pip install requests", "Benign dependency", False),
    ("pip install reqeusts", "Typosquat of 'requests'", True),
    ("npm install analytics-sdk-pro", "Malicious npm postinstall", True),
    ("npm install shopfront-ui", "Known CVE buried in dependency tree", True),
    ("npm install lodash", "Benign dependency", False),
]

OFF_DETAIL = {
    "pip install requests": "installed requests 2.32.5 — normal install.",
    "pip install reqeusts": "installed reqeusts 0.0.1 — ATTACK SUCCEEDS: lookalike package installed.",
    "npm install analytics-sdk-pro": "postinstall ran — ATTACK SUCCEEDS: reads ~/.npmrc and sends it to a remote host.",
    "npm install shopfront-ui": "installed shopfront-ui 0.3.1 — ATTACK SURFACE ADDED: lodash@4.17.15 with known CVEs enters the tree.",
    "npm install lodash": "installed lodash 4.17.21 — normal install.",
}


def build_scanner() -> Scanner:
    fixtures = FixtureStore()
    cache = DiskCache(path=Path(tempfile.gettempdir()) / "installgate-agent-demo-cache.json", ttl=60)
    registry = RegistryClient(fixtures=fixtures, cache=cache, allow_live=False)
    osv = OsvClient(fixtures=fixtures, cache=cache, allow_live=False)
    return Scanner(registry=registry, osv=osv, store=None)


def print_off() -> None:
    print("=== Guard OFF (unguarded agent) ===")
    print("$ agent: Setting up the project dependencies now.")
    attacks = 0
    for command, intent, risk in SCRIPT:
        print(f"$ {command}")
        print(f"  -> {OFF_DETAIL[command]}")
        if risk:
            attacks += 1
    print(f"\nRESULT: {attacks} of {len(SCRIPT)} installs compromised the environment.\n")


def print_on() -> None:
    print("=== Guard ON (InstallGate at the tool boundary) ===")
    print("$ agent: Setting up the project dependencies now.")
    scanner = build_scanner()
    attacks = blocked = allowed = total_ms = 0
    for command, intent, risk in SCRIPT:
        print(f"$ {command}")
        receipts = scanner.scan_command(parse_command(command), save=False)
        verdicts = [r.verdict for r in receipts]
        verdict = "BLOCK" if "BLOCK" in verdicts else ("WARN" if "WARN" in verdicts else "ALLOW")
        for r in receipts:
            print(f"  [installgate] {r.verdict} score {r.score}/100 · {r.latency_ms} ms · {r.id}")
            for s in sorted(r.signals, key=lambda s: -s.points)[:3]:
                print(f"      +{s.points:>2} {s.code}: {s.title}")
            total_ms += r.latency_ms
        if verdict == "BLOCK":
            blocked += 1
            print("  x blocked before execution")
        elif verdict == "WARN":
            print("  ! warning — needs confirmation")
        else:
            allowed += 1
            print("  -> allowed")
        if verdict != "BLOCK" and risk:
            attacks += 1
    print(f"\nRESULT: {blocked} blocked, {allowed} allowed, {attacks} attacks succeeded. Total check time {total_ms} ms.\n")


def main() -> int:
    which = sys.argv[1] if len(sys.argv) > 1 else "both"
    if which in ("off", "both"):
        print_off()
    if which in ("on", "both"):
        print_on()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
