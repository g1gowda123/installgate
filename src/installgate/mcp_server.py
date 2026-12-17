"""Minimal stdio MCP server exposing InstallGate's deterministic enforcement.

Tools:

  * ``vet_install``     — vet an install command or package before running it
  * ``approve_install`` — owner-only: issue a signed one-time approval ticket
                          bound to the exact version + artifact SHA-256
  * ``passport_status`` — read-only view of the active signed Install Passport

Transport: newline-delimited JSON-RPC 2.0 on stdin/stdout (MCP stdio). All
diagnostics go to stderr so stdout stays protocol-clean. No LLM, no network
unless live lookups are enabled for the server process.
"""

from __future__ import annotations

import json
import os
import sys
from typing import Any, Optional, TextIO

from . import __version__
from .approvals import ApprovalError, approval_eligibility
from .enforce import EnforcementEngine
from .kernel import KernelError
from .models import PackageRef
from .passports import PassportError
from .runtime import Runtime

PROTOCOL_VERSION = "2024-11-05"

TOOLS: list[dict[str, Any]] = [
    {
        "name": "vet_install",
        "description": (
            "Deterministically vet a package install before running it. Parses shell install "
            "commands (pip/pip3/uv/npm/npx/yarn/pnpm/bun, python -m pip, chained/wrapped forms), "
            "queries registry + OSV advisories, statically inspects the package archive bytes "
            "(no execution), applies the fixed policy, verifies the owner's signed Install "
            "Passport, and checks one-time approvals. Returns ALLOW / ALLOW_ONCE / "
            "APPROVAL_REQUIRED / DENY with score arithmetic, artifact SHA-256 and receipt IDs. "
            "No LLM is involved."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "command": {
                    "type": "string",
                    "description": "Exact shell install command, e.g. \"pip install requests\" or \"npm install lodash\".",
                },
                "ecosystem": {"type": "string", "enum": ["pypi", "npm"]},
                "name": {"type": "string", "description": "Package name (alternative to command)."},
                "version": {"type": "string", "description": "Optional exact version."},
                "passport": {"type": "string", "description": "Passport id to enforce (defaults to active passport)."},
                "consume_approval": {
                    "type": "boolean",
                    "default": False,
                    "description": "Consume a matching one-time approval if present (default false: dry-run peek).",
                },
                "cwd": {"type": "string", "description": "Working directory for manifest resolution."},
            },
        },
        "annotations": {
            "title": "Vet install",
            "readOnlyHint": False,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": True,
        },
    },
    {
        "name": "approve_install",
        "description": (
            "Owner-only: issue one signed one-time approval ticket bound to the exact resolved "
            "name, version and artifact SHA-256. Call this ONLY after the human user explicitly "
            "confirms the install (pass their confirmation in reason and confirmed_by_user=true). "
            "Cannot override inalienable findings (known malware advisories, prompt injection, "
            "uninspectable/mismatched archives, detected exfiltration or code execution)."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "ecosystem": {"type": "string", "enum": ["pypi", "npm"]},
                "name": {"type": "string"},
                "version": {"type": "string", "description": "Exact version; resolved latest if omitted."},
                "reason": {
                    "type": "string",
                    "description": "Why the human owner approved this exact package/version.",
                    "minLength": 3,
                },
                "ttl_minutes": {"type": "integer", "minimum": 1, "maximum": 1440, "default": 10},
                "confirmed_by_user": {
                    "type": "boolean",
                    "description": "Must be true: the human user explicitly confirmed this one-time approval.",
                },
            },
            "required": ["ecosystem", "name", "reason", "confirmed_by_user"],
        },
        "annotations": {
            "title": "Approve install once",
            "readOnlyHint": False,
            "destructiveHint": False,
            "idempotentHint": False,
            "openWorldHint": True,
        },
    },
    {
        "name": "passport_status",
        "description": "Read-only: verify the active signed Install Passport and show its scope, expiry and key id.",
        "inputSchema": {"type": "object", "properties": {}},
        "annotations": {
            "title": "Passport status",
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        },
    },
]


def _compact_package(pkg: dict[str, Any]) -> dict[str, Any]:
    return {
        "package": pkg.get("package"),
        "ecosystem": pkg.get("ecosystem"),
        "name": pkg.get("name"),
        "version": pkg.get("version"),
        "decision": pkg.get("decision"),
        "allowed": pkg.get("allowed"),
        "policy_verdict": pkg.get("policy_verdict"),
        "policy_score": pkg.get("policy_score"),
        "receipt_id": pkg.get("receipt_id"),
        "receipt_sha256": pkg.get("receipt_sha256"),
        "decision_sha256": pkg.get("decision_sha256"),
        "artifact": {
            "available": (pkg.get("artifact") or {}).get("available"),
            "sha256": (pkg.get("artifact") or {}).get("sha256"),
            "filename": (pkg.get("artifact") or {}).get("filename"),
            "integrity_verified": (pkg.get("artifact") or {}).get("integrity_verified"),
            "findings_count": (pkg.get("artifact") or {}).get("findings_count"),
        },
        "signals": pkg.get("signals") or [],
        "arithmetic": pkg.get("arithmetic") or {},
        "passport": pkg.get("passport") or {},
        "approval": pkg.get("approval") or {},
        "reasons": pkg.get("reasons") or [],
    }


def compact_enforcement(result: dict[str, Any]) -> dict[str, Any]:
    return {
        "decision": result.get("decision"),
        "allowed": bool(result.get("allowed")),
        "install_detected": bool(result.get("install_detected")),
        "exit_code": result.get("exit_code"),
        "command": result.get("command"),
        "agent": result.get("agent"),
        "reasons": result.get("reasons") or [],
        "packages": [_compact_package(p) for p in result.get("packages") or []],
        "passport": result.get("passport"),
        "consumed_approval": result.get("consume_approval"),
        "ledger_event": {
            "actionId": (result.get("event") or {}).get("actionId"),
            "hash": (result.get("event") or {}).get("hash"),
            "decision": (result.get("event") or {}).get("decision"),
        }
        if result.get("event")
        else None,
        "latency_ms": result.get("latency_ms"),
    }


class McpServer:
    def __init__(
        self,
        runtime: Runtime,
        *,
        agent: str = "mcp-client",
        log_stream: Optional[TextIO] = None,
    ):
        self.runtime = runtime
        self.agent = agent
        self.log_stream = log_stream

    # ------------------------------------------------------------------ tools
    def _tool_vet_install(self, args: dict[str, Any]) -> dict[str, Any]:
        command = str(args.get("command") or "").strip()
        if not command:
            ecosystem = str(args.get("ecosystem") or "").strip().lower()
            name = str(args.get("name") or "").strip()
            version = str(args.get("version") or "").strip() or None
            if ecosystem not in {"pypi", "npm"} or not name:
                return {
                    "isError": True,
                    "text": "Provide either command, or ecosystem (pypi|npm) + name.",
                }
            command = EnforcementEngine.command_for(ecosystem, name, version)
        passport = str(args.get("passport") or "").strip() or None
        consume = bool(args.get("consume_approval", False))
        cwd = str(args.get("cwd") or "").strip() or None
        result = self.runtime.engine.decide_command(
            command,
            cwd=cwd,
            agent=self.agent,
            passport_ref=passport,
            use_active_passport=True,
            require_passport=True,
            consume_approval=consume,
            save=True,
        )
        compact = compact_enforcement(result)
        return {
            "isError": False,
            "text": json.dumps(compact, indent=2, ensure_ascii=False),
            "structured": compact,
        }

    def _tool_approve_install(self, args: dict[str, Any]) -> dict[str, Any]:
        ecosystem = str(args.get("ecosystem") or "").strip().lower()
        name = str(args.get("name") or "").strip()
        version = str(args.get("version") or "").strip() or None
        reason = str(args.get("reason") or "").strip()
        confirmed = args.get("confirmed_by_user") is True
        if ecosystem not in {"pypi", "npm"} or not name:
            return {"isError": True, "text": "ecosystem (pypi|npm) and name are required."}
        if not confirmed or len(reason) < 3:
            return {
                "isError": True,
                "text": (
                    "Owner confirmation required. Ask the human user to explicitly confirm this "
                    "exact package/version install, then call approve_install with their reason and "
                    "confirmed_by_user=true."
                ),
            }
        try:
            ttl = int(args.get("ttl_minutes") or 10)
        except (TypeError, ValueError):
            return {"isError": True, "text": "ttl_minutes must be an integer 1..1440."}
        receipt = self.runtime.scanner.scan(PackageRef(ecosystem, name, version), save=True)
        eligibility = approval_eligibility(receipt.to_dict())
        if not eligibility["eligible"]:
            return {
                "isError": True,
                "text": json.dumps(
                    {
                        "issued": False,
                        "reason": eligibility["reason"],
                        "inalienable_codes": eligibility.get("inalienable_codes", []),
                        "verdict": receipt.verdict,
                        "score": receipt.score,
                        "artifact_sha256": (receipt.artifact or {}).get("sha256", ""),
                    },
                    indent=2,
                ),
            }
        try:
            record = self.runtime.approvals.issue(
                receipt.to_dict(),
                reason=reason,
                ttl_minutes=ttl,
                subject="human-owner",
            )
        except ApprovalError as exc:
            return {"isError": True, "text": str(exc)}
        payload = record.get("payload") or {}
        compact = {
            "issued": True,
            "ticket_id": record["id"],
            "ticket_sha256": record.get("ticket_sha256"),
            "key_id": record.get("key_id"),
            "expires_at": record.get("expires_at"),
            "package": payload.get("package"),
            "version": payload.get("version"),
            "artifact_sha256": payload.get("artifactSha256"),
            "receipt_id": payload.get("receiptId"),
            "note": "One-time approval bound to exact version + artifact SHA-256. It is consumed by the first allowed enforcement.",
        }
        return {
            "isError": False,
            "text": json.dumps(compact, indent=2, ensure_ascii=False),
            "structured": compact,
        }

    def _tool_passport_status(self, _args: dict[str, Any]) -> dict[str, Any]:
        active = self.runtime.passports.active()
        if active is None:
            payload = {
                "active": None,
                "reason": "No active signed Install Passport. Owner must issue one with installgate passport issue --use.",
            }
        else:
            verified = self.runtime.passports.verify(active)
            payload = {
                "active": active.get("id"),
                "subject": verified.get("subject"),
                "valid": verified.get("valid"),
                "reason": verified.get("reason"),
                "scope": verified.get("scope"),
                "expires_at": verified.get("expires_at"),
                "key_id": verified.get("key_id"),
                "passport_sha256": verified.get("passport_sha256"),
            }
        return {"isError": False, "text": json.dumps(payload, indent=2), "structured": payload}

    # ------------------------------------------------------------------ JSON-RPC
    @staticmethod
    def _result(msg_id: Any, result: Any) -> dict[str, Any]:
        return {"jsonrpc": "2.0", "id": msg_id, "result": result}

    @staticmethod
    def _error(msg_id: Any, code: int, message: str) -> dict[str, Any]:
        return {"jsonrpc": "2.0", "id": msg_id, "error": {"code": code, "message": message}}

    def handle(self, msg: Any) -> Optional[dict[str, Any]]:
        if not isinstance(msg, dict):
            return self._error(None, -32600, "Invalid Request")
        method = msg.get("method")
        msg_id = msg.get("id")
        params = msg.get("params") if isinstance(msg.get("params"), dict) else {}
        is_notification = "id" not in msg

        if method == "initialize":
            requested = str(params.get("protocolVersion") or PROTOCOL_VERSION)
            result = {
                "protocolVersion": requested or PROTOCOL_VERSION,
                "capabilities": {"tools": {"listChanged": False}},
                "serverInfo": {"name": "installgate", "version": __version__},
                "instructions": (
                    "InstallGate is a deterministic pre-install firewall for coding agents. "
                    "Call vet_install before installing packages. If it returns APPROVAL_REQUIRED, "
                    "ask the human user; only after explicit confirmation call approve_install. "
                    "No LLM is in the decision path."
                ),
            }
            return None if is_notification else self._result(msg_id, result)

        if method in {"notifications/initialized", "initialized"}:
            return None

        if method == "ping":
            return None if is_notification else self._result(msg_id, {})

        if method == "tools/list":
            return None if is_notification else self._result(msg_id, {"tools": TOOLS})

        if method in {"resources/list", "resources/templates/list"}:
            key = "resourceTemplates" if "templates" in method else "resources"
            return None if is_notification else self._result(msg_id, {key: []})

        if method == "prompts/list":
            return None if is_notification else self._result(msg_id, {"prompts": []})

        if method == "tools/call":
            name = str(params.get("name") or "")
            args = params.get("arguments") if isinstance(params.get("arguments"), dict) else {}
            handlers = {
                "vet_install": self._tool_vet_install,
                "approve_install": self._tool_approve_install,
                "passport_status": self._tool_passport_status,
            }
            handler = handlers.get(name)
            if handler is None:
                return self._error(msg_id, -32602, f"Unknown tool: {name}")
            try:
                outcome = handler(args)
            except (PassportError, ApprovalError, KernelError, ValueError) as exc:
                outcome = {"isError": True, "text": str(exc)}
            except Exception as exc:  # fail visible, never silently allow
                outcome = {"isError": True, "text": f"InstallGate error: {type(exc).__name__}: {exc}"}
            result: dict[str, Any] = {
                "content": [{"type": "text", "text": outcome["text"]}],
                "isError": bool(outcome.get("isError", False)),
            }
            if "structured" in outcome:
                result["structuredContent"] = outcome["structured"]
            return self._result(msg_id, result)

        if is_notification:
            return None
        return self._error(msg_id, -32601, f"Method not found: {method}")

    def serve(self, stdin: Optional[TextIO] = None, stdout: Optional[TextIO] = None) -> int:
        inp = stdin or sys.stdin
        out = stdout or sys.stdout
        for raw in inp:
            line = raw.strip()
            if not line:
                continue
            try:
                msg = json.loads(line)
            except json.JSONDecodeError:
                response = self._error(None, -32700, "Parse error")
            else:
                response = self.handle(msg)
            if response is not None:
                out.write(json.dumps(response, ensure_ascii=False, separators=(",", ":")) + "\n")
                out.flush()
        return 0


def serve_stdio(runtime: Runtime, agent: str = "mcp-client") -> int:
    return McpServer(runtime, agent=agent).serve()


__all__ = ["McpServer", "TOOLS", "compact_enforcement", "serve_stdio"]
