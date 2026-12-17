"""Python client for the vendored Custodian JS kernel (``custodian/kernel.mjs``).

Every call is one JSON request/response over stdin/stdout. No LLM, no network.
The Node process is stateless: state lives in the data directory so it can be
audited, backed up and tampered with deliberately in proofs.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
from pathlib import Path
from typing import Any, Optional

_KERNEL = Path(__file__).resolve().parent / "custodian" / "kernel.mjs"


class KernelError(RuntimeError):
    """Raised when the JS kernel rejects a command or cannot be reached."""


class CustodianKernel:
    def __init__(self, node_bin: Optional[str] = None, kernel_path: Optional[Path] = None, timeout: float = 20.0):
        self.node_bin = node_bin or os.environ.get("INSTALLGATE_NODE") or shutil.which("node") or "node"
        self.kernel_path = Path(kernel_path) if kernel_path is not None else _KERNEL
        self.timeout = timeout

    def available(self) -> bool:
        return Path(self.node_bin).exists() or shutil.which(self.node_bin) is not None

    def call(self, command: str, payload: Optional[dict[str, Any]] = None) -> dict[str, Any]:
        if not self.kernel_path.exists():
            raise KernelError(f"Custodian kernel not found at {self.kernel_path}")
        try:
            proc = subprocess.run(
                [self.node_bin, str(self.kernel_path), command],
                input=json.dumps(payload or {}, ensure_ascii=False),
                text=True,
                capture_output=True,
                timeout=self.timeout,
                check=False,
            )
        except FileNotFoundError as exc:
            raise KernelError(
                "Node.js is required for the vendored Custodian engine (install Node >= 20)"
            ) from exc
        except subprocess.TimeoutExpired as exc:
            raise KernelError(f"Custodian kernel timed out on {command}") from exc
        raw = (proc.stdout or "").strip()
        if not raw:
            detail = (proc.stderr or "").strip()[:300]
            raise KernelError(f"Custodian kernel returned no output for {command}: {detail}")
        try:
            data = json.loads(raw)
        except json.JSONDecodeError as exc:
            raise KernelError(f"Custodian kernel returned invalid JSON for {command}: {raw[:200]}") from exc
        if proc.returncode != 0 or data.get("ok") is False:
            detail = data.get("error")
            if not detail and data.get("errors"):
                detail = "; ".join(
                    str(item.get("message") if isinstance(item, dict) else item)
                    for item in data["errors"]
                )
            raise KernelError(str(detail or f"kernel command failed: {command}"))
        return data

    # ---------------------------------------------------------------- convenience
    def selftest(self) -> dict[str, Any]:
        return self.call("selftest")

    def keygen(self) -> dict[str, Any]:
        return self.call("keygen")

    def passport_issue(self, owner_key: dict[str, Any], spec: dict[str, Any], now: Optional[str] = None) -> dict[str, Any]:
        return self.call("passport_issue", {"owner_key": owner_key, "spec": spec, "now": now})

    def passport_verify(
        self,
        passport: dict[str, Any],
        expected_key_id: Optional[str] = None,
        now: Optional[str] = None,
    ) -> dict[str, Any]:
        return self.call(
            "passport_verify",
            {"passport": passport, "expected_key_id": expected_key_id, "now": now},
        )

    def passport_attenuate(
        self,
        owner_key: dict[str, Any],
        parent: dict[str, Any],
        requested: dict[str, Any],
        now: Optional[str] = None,
    ) -> dict[str, Any]:
        return self.call(
            "passport_attenuate",
            {"owner_key": owner_key, "parent": parent, "requested": requested, "now": now},
        )

    def policy_compile(self, source: str) -> dict[str, Any]:
        return self.call("policy_compile", {"source": source})

    def enforce_eval(
        self,
        *,
        source: str,
        scope: dict[str, Any],
        labels: dict[str, Any],
        review_times: list[str],
        now: Optional[str] = None,
    ) -> dict[str, Any]:
        return self.call(
            "enforce_eval",
            {
                "source": source,
                "scope": scope,
                "labels": labels,
                "review_times": review_times,
                "now": now,
            },
        )

    def audit_append(self, entries: list[dict[str, Any]], record: dict[str, Any]) -> dict[str, Any]:
        return self.call("audit_append", {"entries": entries, "record": record})

    def audit_verify(self, entries: list[dict[str, Any]]) -> dict[str, Any]:
        return self.call("audit_verify", {"entries": entries})

    def ticket_issue(self, owner_key: dict[str, Any], ticket: dict[str, Any], now: Optional[str] = None) -> dict[str, Any]:
        return self.call("ticket_issue", {"owner_key": owner_key, "ticket": ticket, "now": now})

    def ticket_verify(
        self,
        ticket: dict[str, Any],
        expected_key_id: Optional[str] = None,
        now: Optional[str] = None,
    ) -> dict[str, Any]:
        return self.call(
            "ticket_verify",
            {"ticket": ticket, "expected_key_id": expected_key_id, "now": now},
        )

    def capability_check(
        self,
        grant: dict[str, Any],
        action: dict[str, Any],
        now: Optional[str] = None,
    ) -> dict[str, Any]:
        return self.call("capability_check", {"grant": grant, "action": action, "now": now})

    def engine_benchmark(self, now: Optional[str] = None) -> dict[str, Any]:
        return self.call("engine_benchmark", {"now": now} if now else {})
