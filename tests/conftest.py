"""Shared pytest fixtures. All tests are offline (fixtures + in-memory stores)."""

from __future__ import annotations

import sys
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from installgate.osv import OsvClient  # noqa: E402
from installgate.registry import DiskCache, FixtureStore, RegistryClient  # noqa: E402
from installgate.scanner import Scanner  # noqa: E402
from installgate.store import ReceiptStore  # noqa: E402
from installgate.web.app import create_app  # noqa: E402


@pytest.fixture()
def fixtures() -> FixtureStore:
    return FixtureStore()


@pytest.fixture()
def store() -> ReceiptStore:
    return ReceiptStore(":memory:")


@pytest.fixture()
def scanner(fixtures, store, tmp_path):
    cache = DiskCache(path=tmp_path / "cache.json", ttl=60)
    registry = RegistryClient(fixtures=fixtures, cache=cache, allow_live=False)
    osv = OsvClient(fixtures=fixtures, cache=cache, allow_live=False)
    return Scanner(registry=registry, osv=osv, store=store)


@pytest.fixture()
def client(fixtures, store, tmp_path):
    cache = DiskCache(path=tmp_path / "cache.json", ttl=60)
    app = create_app(fixtures=fixtures, store=store, cache=cache, allow_live=False, data_dir=tmp_path / "data")
    with TestClient(app) as test_client:
        yield test_client
