from __future__ import annotations

from installgate.models import PackageRef
from installgate.registry import DiskCache, FixtureStore, RegistryClient


def test_scan_clean_package_allows(scanner, store):
    receipt = scanner.scan(PackageRef("pypi", "requests"))
    assert receipt.verdict == "ALLOW"
    assert receipt.score == 0
    assert receipt.signals == []
    assert receipt.command is None
    assert receipt.fixture is True
    assert len(receipt.receipt_sha256) == 64
    assert receipt.id.startswith("rcpt_")
    assert store.count() == 1


def test_scan_typosquat_blocks_with_signal_evidence(scanner):
    receipt = scanner.scan(PackageRef("pypi", "reqeusts"))
    assert receipt.verdict == "BLOCK"
    assert receipt.score == 80
    assert receipt.root.label() == "pypi:reqeusts@0.0.1"
    found = {s.code: s for s in receipt.signals}
    assert {"TYPOSQUAT", "NEW_PACKAGE", "WEAK_METADATA"} <= set(found)
    assert found["TYPOSQUAT"].points == 50
    assert "requests" in found["TYPOSQUAT"].evidence


def test_scan_transitive_cve_tree(scanner):
    receipt = scanner.scan(PackageRef("npm", "shopfront-ui"), command="npm install shopfront-ui")
    assert receipt.verdict == "BLOCK"
    assert receipt.command == "npm install shopfront-ui"
    assert len(receipt.tree) == 2
    root, dep = receipt.tree
    assert root.depth == 0 and root.name == "shopfront-ui"
    assert dep.depth == 1 and dep.parent == "npm:shopfront-ui@0.3.1"
    assert dep.name == "lodash" and dep.version == "4.17.15"
    assert len(dep.vulns) == 2
    transitive = [s for s in receipt.signals if s.code == "VULNERABLE_DEPENDENCY" and s.node == "npm:lodash@4.17.15"]
    assert len(transitive) == 2
    assert receipt.meta["nodes_scanned"] == 2


def test_scan_vulnerable_transitive_but_full_metadata_warns(scanner):
    receipt = scanner.scan(PackageRef("npm", "legacy-chart-widget"))
    assert receipt.verdict == "WARN"
    assert 40 <= receipt.score < 60
    assert all(s.code != "NEW_PACKAGE" for s in receipt.signals)


def test_scan_install_script_critical_blocks(scanner):
    receipt = scanner.scan(PackageRef("npm", "analytics-sdk-pro"))
    assert receipt.verdict == "BLOCK"
    assert receipt.score == 100
    script = [s for s in receipt.signals if s.code == "SUSPICIOUS_INSTALL_SCRIPT"][0]
    assert script.severity == "critical"
    assert "credential file access" in script.evidence


def test_scan_mcp_prompt_injection_blocks(scanner):
    receipt = scanner.scan(PackageRef("npm", "mcp-github-helper"))
    assert receipt.verdict == "BLOCK"
    assert "AGENT_PROMPT_INJECTION" in {s.code for s in receipt.signals}
    assert receipt.meta["package_type"] == "mcp"


def test_scan_skill_blocks(scanner):
    receipt = scanner.scan(PackageRef("pypi", "skill-browser-automation"))
    assert receipt.verdict == "BLOCK"
    assert {"UNSAFE_INSTALL_INSTRUCTIONS", "SECRET_EXPOSURE_INSTRUCTIONS"} <= {s.code for s in receipt.signals}


def test_scan_hallucinated_name_blocks(scanner):
    receipt = scanner.scan(PackageRef("pypi", "installgate-demo-hallucinated-pkg"))
    assert receipt.verdict == "BLOCK"
    assert receipt.score == 70
    [sig] = receipt.signals
    assert sig.code == "PACKAGE_NOT_FOUND"
    assert receipt.tree[0].status == "missing"


def test_scan_command_scans_every_package(scanner):
    from installgate.commands import parse_command

    parsed = parse_command("pip install requests reqeusts")
    receipts = scanner.scan_command(parsed)
    assert [r.verdict for r in receipts] == ["ALLOW", "BLOCK"]
    assert all(r.command == "pip install requests reqeusts" for r in receipts)


def test_scan_unreachable_registry_warns_not_allows(fixtures, store, tmp_path):
    cache = DiskCache(path=tmp_path / "c.json", ttl=60)
    registry = RegistryClient(fixtures=fixtures, cache=cache, allow_live=False)
    from installgate.osv import OsvClient
    from installgate.scanner import Scanner

    scanner = Scanner(registry=registry, osv=OsvClient(fixtures=fixtures, cache=cache, allow_live=False), store=store)
    receipt = scanner.scan(PackageRef("npm", "some-unknown-npm-package"))
    assert receipt.verdict == "WARN"
    assert "REGISTRY_UNREACHABLE" in {s.code for s in receipt.signals}


def test_scan_without_saving_does_not_touch_store(scanner, store):
    scanner.scan(PackageRef("pypi", "requests"), save=False)
    assert store.count() == 0
