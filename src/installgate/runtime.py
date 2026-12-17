"""Shared runtime wiring: scanner + ledger + passports + approvals + enforcement."""

from __future__ import annotations

from pathlib import Path
from typing import Optional

from .approvals import ApprovalManager
from .artifact import ArtifactInspector
from .enforce import EnforcementEngine
from .kernel import CustodianKernel
from .ledger import AuditLedger
from .osv import OsvClient
from .passports import PassportManager
from .paths import default_data_dir
from .registry import DiskCache, FixtureStore, RegistryClient
from .scanner import Scanner
from .store import ReceiptStore


class Runtime:
    def __init__(
        self,
        data_dir: Optional[str | Path] = None,
        *,
        allow_live: bool = True,
        kernel: Optional[CustodianKernel] = None,
        store: Optional[ReceiptStore] = None,
        fixtures: Optional[FixtureStore] = None,
    ):
        self.data_dir = Path(data_dir).expanduser().resolve() if data_dir is not None else default_data_dir()
        self.data_dir.mkdir(parents=True, exist_ok=True)
        self.kernel = kernel or CustodianKernel()
        self.fixtures = fixtures or FixtureStore()
        self.cache = DiskCache(path=self.data_dir / "cache.json")
        self.registry = RegistryClient(fixtures=self.fixtures, cache=self.cache, allow_live=allow_live)
        self.osv = OsvClient(fixtures=self.fixtures, cache=self.cache, allow_live=allow_live)
        self.store = store or ReceiptStore(self.data_dir / "receipts.db")
        self.ledger = AuditLedger(self.data_dir / "audit-chain.json", kernel=self.kernel)
        if self.store.ledger is None:
            self.store.ledger = self.ledger
        self.artifacts = ArtifactInspector(fixtures=self.fixtures, allow_live=allow_live)
        self.scanner = Scanner(
            registry=self.registry,
            osv=self.osv,
            store=self.store,
            artifacts=self.artifacts,
        )
        self.passports = PassportManager(self.data_dir, kernel=self.kernel)
        self.approvals = ApprovalManager(self.data_dir, kernel=self.kernel, passports=self.passports)
        self.engine = EnforcementEngine(
            self.scanner,
            ledger=self.ledger,
            passports=self.passports,
            approvals=self.approvals,
            data_dir=self.data_dir,
            kernel=self.kernel,
        )
        self.allow_live = allow_live
