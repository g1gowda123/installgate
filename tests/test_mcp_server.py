"""Tests for the stdio MCP server (vet_install / approve_install / passport_status)."""

from __future__ import annotations

import io
import json

from installgate.mcp_server import McpServer, TOOLS, compact_enforcement
from installgate.runtime import Runtime


def _setup(tmp_path, **passport_spec):
    rt = Runtime(tmp_path / "data", allow_live=False)
    spec = {"subject": "claude-code", "ttl_minutes": 60, **passport_spec}
    if spec.get("packages"):
        rt.passports.issue(spec, use=True)
    return rt, McpServer(rt, agent="mcp-test")


def _call(server: McpServer, name: str, arguments: dict, msg_id: int = 1) -> dict:
    return server.handle(
        {
            "jsonrpc": "2.0",
            "id": msg_id,
            "method": "tools/call",
            "params": {"name": name, "arguments": arguments},
        }
    )


def test_initialize_and_tools_list(tmp_path):
    _rt, server = _setup(tmp_path)
    init = server.handle(
        {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-06-18"}}
    )
    assert init["result"]["serverInfo"]["name"] == "installgate"
    assert "deterministic" in init["result"]["instructions"].lower()

    listed = server.handle({"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
    names = [tool["name"] for tool in listed["result"]["tools"]]
    assert names == ["vet_install", "approve_install", "passport_status"]
    assert names == [tool["name"] for tool in TOOLS]
    assert listed["result"]["tools"][0]["inputSchema"]["type"] == "object"

    ping = server.handle({"jsonrpc": "2.0", "id": 3, "method": "ping"})
    assert ping == {"jsonrpc": "2.0", "id": 3, "result": {}}
    # Notifications produce no response.
    assert server.handle({"jsonrpc": "2.0", "method": "notifications/initialized"}) is None
    assert server.handle({"jsonrpc": "2.0", "id": 4, "method": "resources/list"})["result"] == {"resources": []}
    assert server.handle({"jsonrpc": "2.0", "id": 5, "method": "prompts/list"})["result"] == {"prompts": []}


def test_unknown_method_and_tool_return_jsonrpc_errors(tmp_path):
    _rt, server = _setup(tmp_path)
    unknown_method = server.handle({"jsonrpc": "2.0", "id": 1, "method": "bogus/method"})
    assert unknown_method["error"]["code"] == -32601
    unknown_tool = _call(server, "nope", {}, msg_id=2)
    assert unknown_tool["error"]["code"] == -32602
    parse_error = server.handle("not an object")
    assert parse_error["error"]["code"] == -32600


def test_vet_install_command_allows_with_passport(tmp_path):
    _rt, server = _setup(tmp_path, ecosystems=["pypi"], packages=["pypi:requests"])
    resp = _call(server, "vet_install", {"command": "pip install requests"})
    result = resp["result"]
    assert result["isError"] is False
    structured = result["structuredContent"]
    assert structured["decision"] == "ALLOW"
    assert structured["allowed"] is True
    assert structured["packages"][0]["package"] == "pypi:requests@2.32.5"
    assert len(structured["packages"][0]["artifact"]["sha256"]) == 64
    assert "sha256" in result["content"][0]["text"]
    assert structured["ledger_event"]["hash"]


def test_vet_install_by_ecosystem_and_name(tmp_path):
    _rt, server = _setup(tmp_path, ecosystems=["pypi"], packages=["pypi:requests"])
    resp = _call(server, "vet_install", {"ecosystem": "pypi", "name": "requests", "version": "2.32.5"})
    structured = resp["result"]["structuredContent"]
    assert structured["decision"] == "ALLOW"
    assert structured["command"] == "pip install requests==2.32.5"


def test_vet_install_without_passport_denies(tmp_path):
    _rt, server = _setup(tmp_path)
    resp = _call(server, "vet_install", {"command": "pip install requests"})
    structured = resp["result"]["structuredContent"]
    assert structured["decision"] == "DENY"
    assert structured["allowed"] is False
    assert structured["exit_code"] == 3


def test_vet_install_invalids(tmp_path):
    _rt, server = _setup(tmp_path)
    missing = _call(server, "vet_install", {})
    assert missing["result"]["isError"] is True
    assert "Provide either" in missing["result"]["content"][0]["text"]


def test_approve_install_requires_confirmation_and_reason(tmp_path):
    _rt, server = _setup(tmp_path, ecosystems=["pypi"], packages=["pypi:*"])
    unconfirmed = _call(server, "approve_install", {"ecosystem": "pypi", "name": "reqeusts", "reason": "owner said ok"})
    assert unconfirmed["result"]["isError"] is True
    assert "confirmed_by_user=true" in unconfirmed["result"]["content"][0]["text"]

    no_reason = _call(
        server,
        "approve_install",
        {"ecosystem": "pypi", "name": "reqeusts", "reason": "", "confirmed_by_user": True},
    )
    assert no_reason["result"]["isError"] is True


def test_approve_install_issues_then_allows_once(tmp_path):
    _rt, server = _setup(tmp_path, ecosystems=["pypi"], packages=["pypi:*"])
    created = _call(
        server,
        "approve_install",
        {"ecosystem": "pypi", "name": "reqeusts", "reason": "human confirmed exact package", "confirmed_by_user": True},
    )
    result = created["result"]
    assert result["isError"] is False
    structured = result["structuredContent"]
    assert structured["issued"] is True
    assert structured["package"] == "pypi:reqeusts@0.0.1"
    assert structured["version"] == "0.0.1"
    assert len(structured["artifact_sha256"]) == 64

    # Dry-run first: approval visible but not consumed.
    dry = _call(server, "vet_install", {"command": "pip install reqeusts", "consume_approval": False})
    assert dry["result"]["structuredContent"]["decision"] == "ALLOW_ONCE"
    assert dry["result"]["structuredContent"]["packages"][0]["approval"]["consumed"] is False

    real = _call(server, "vet_install", {"command": "pip install reqeusts", "consume_approval": True})
    assert real["result"]["structuredContent"]["decision"] == "ALLOW_ONCE"
    assert real["result"]["structuredContent"]["packages"][0]["approval"]["consumed"] is True

    replay = _call(server, "vet_install", {"command": "pip install reqeusts", "consume_approval": True})
    assert replay["result"]["structuredContent"]["decision"] == "APPROVAL_REQUIRED"


def test_approve_install_refuses_inalienable_findings(tmp_path):
    _rt, server = _setup(tmp_path)
    resp = _call(
        server,
        "approve_install",
        {
            "ecosystem": "npm",
            "name": "analytics-sdk-pro",
            "reason": "human asked to override",
            "confirmed_by_user": True,
        },
    )
    result = resp["result"]
    assert result["isError"] is True
    payload = json.loads(result["content"][0]["text"])
    assert payload["issued"] is False
    assert "ARTIFACT_EXFILTRATION" in payload["inalienable_codes"]


def test_passport_status_reports_active_and_missing(tmp_path):
    _rt, server = _setup(tmp_path)
    empty = _call(server, "passport_status", {})
    assert json.loads(empty["result"]["content"][0]["text"])["active"] is None

    _rt2, server2 = _setup(tmp_path, ecosystems=["pypi"], packages=["pypi:requests"])
    present = _call(server2, "passport_status", {})
    structured = present["result"]["structuredContent"]
    assert structured["active"].startswith("ppt_")
    assert structured["valid"] is True
    assert structured["scope"]["packages"] == ["pypi:requests"]


def test_serve_processes_jsonl_stream(tmp_path):
    _rt, server = _setup(tmp_path)
    stdin = io.StringIO(
        json.dumps({"jsonrpc": "2.0", "id": 1, "method": "ping"})
        + "\n"
        + "not json\n"
        + json.dumps({"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
        + "\n"
    )
    stdout = io.StringIO()
    assert server.serve(stdin, stdout) == 0
    lines = [json.loads(line) for line in stdout.getvalue().splitlines() if line.strip()]
    assert lines[0]["result"] == {}
    assert lines[1]["error"]["code"] == -32700
    assert len(lines[2]["result"]["tools"]) == 3


def test_compact_enforcement_hides_heavy_fields():
    payload = compact_enforcement(
        {
            "decision": "ALLOW",
            "allowed": True,
            "install_detected": True,
            "exit_code": 0,
            "command": "pip install requests",
            "reasons": [],
            "receipts": [{"id": "rcpt_1", "heavy": True}],
            "segments": [{"raw": "pip install requests"}],
            "packages": [
                {
                    "package": "pypi:requests@2.32.5",
                    "decision": "ALLOW",
                    "artifact": {
                        "available": True,
                        "sha256": "a" * 64,
                        "findings": [{"code": "X"}],
                        "findings_count": 1,
                        "install_scripts": {},
                        "error": "",
                    },
                    "signals": [{"code": "NEW_PACKAGE", "points": 20}],
                    "approval": {},
                    "reasons": [],
                }
            ],
            "event": {"hash": "b" * 64},
        }
    )
    assert payload["decision"] == "ALLOW"
    assert "receipts" not in payload
    assert "segments" not in payload
    assert payload["packages"][0]["artifact"]["sha256"] == "a" * 64
    assert payload["packages"][0]["artifact"]["findings_count"] == 1
    assert payload["ledger_event"]["hash"] == "b" * 64
