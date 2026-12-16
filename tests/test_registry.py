from __future__ import annotations

from installgate.registry import (
    DiskCache,
    FixtureStore,
    RegistryClient,
    exact_version_from_spec,
)


def test_exact_version_from_spec():
    assert exact_version_from_spec("==1.2.3") == "1.2.3"
    assert exact_version_from_spec("== 2.32.5") == "2.32.5"
    assert exact_version_from_spec("1.2.3") == "1.2.3"
    assert exact_version_from_spec("^1.2.3") is None
    assert exact_version_from_spec(">=1.0,<2.0") is None
    assert exact_version_from_spec("") is None


def test_fixture_package_metadata(fixtures):
    client = RegistryClient(fixtures=fixtures, cache=DiskCache(":memory:"), allow_live=False)
    info = client.get_package("pypi", "requests")
    assert info.exists and info.fixture and info.source == "fixture"
    assert info.latest_version == "2.32.5"
    assert info.license == "Apache-2.0"
    assert info.repository.startswith("https://github.com/psf/requests")
    assert info.weekly_downloads and info.weekly_downloads > 1_000_000
    assert info.dependencies == []


def test_fixture_pinned_dependency_version(fixtures):
    client = RegistryClient(fixtures=fixtures, cache=DiskCache(":memory:"), allow_live=False)
    info = client.get_package("npm", "shopfront-ui")
    assert info.exists
    assert [(d.name, d.version) for d in info.dependencies] == [("lodash", "4.17.15")]
    lodash = client.get_package("npm", "lodash", "4.17.15")
    assert lodash.version == "4.17.15"
    assert lodash.latest_version == "4.17.21"


def test_fixture_missing_package(fixtures):
    client = RegistryClient(fixtures=fixtures, cache=DiskCache(":memory:"), allow_live=False)
    info = client.get_package("pypi", "installgate-demo-hallucinated-pkg")
    assert not info.exists and info.not_found and info.source == "fixture-missing"


def test_live_disabled_unknown_package_is_unreachable_not_not_found(fixtures):
    client = RegistryClient(fixtures=fixtures, cache=DiskCache(":memory:"), allow_live=False)
    info = client.get_package("pypi", "some-real-package-not-in-fixtures")
    assert info.unreachable and not info.not_found


def test_fixture_osv_lookup(fixtures):
    assert fixtures.osv("npm", "lodash", "4.17.15")
    assert fixtures.osv("npm", "lodash", "4.17.21") == []
    assert fixtures.osv("pypi", "requests", "2.32.5") is None


def test_disk_cache_roundtrip_and_ttl(tmp_path):
    cache = DiskCache(path=tmp_path / "cache.json", ttl=60)
    cache.set("k", {"a": 1})
    assert cache.get("k") == {"a": 1}
    cache2 = DiskCache(path=tmp_path / "cache.json", ttl=60)
    assert cache2.get("k") == {"a": 1}
    cache2.ttl = -1
    assert cache2.get("k") is None


def test_chips_and_eval_cases_are_consistent(fixtures):
    chips = fixtures.chips()
    cases = fixtures.eval_cases()
    assert len(cases) == 16
    assert sum(1 for c in cases if c["expected"] == "risky") == 8
    assert sum(1 for c in cases if c["expected"] == "benign") == 8
    assert len(chips) >= 8
    orders = [c["order"] for c in chips]
    assert orders == sorted(orders)
