"""Tests for the Claude Code PreToolUse hook integration."""

from __future__ import annotations

import json

from installgate.hooks import (
    HOOK_EVENT,
    evaluate_hook,
    extract_hook_command,
    hook_command,
    hook_snippet,
    install_hook_settings,
    run_hook_stdin,
)
from installgate.runtime import Runtime


def _runtime(tmp_path) -> Runtime:
    return Runtime(tmp_path / "data", allow_live=False)


def _bash(command: str) -> dict:
    return {"tool_name": "Bash", "tool_input": {"command": command}}


def test_non_install_command_passes_through(tmp_path):
    rt = _runtime(tmp_path)
    verdict = evaluate_hook(_bash("ls -la"), rt)
    assert verdict["decision"] == "PASS_THROUGH"
    assert verdict["exit_code"] == 0
    assert verdict["output"] == {}
    assert verdict["install_detected"] is False


def test_non_bash_tools_are_ignored(tmp_path):
    rt = _runtime(tmp_path)
    payload = {"tool_name": "Read", "tool_input": {"file_path": "/etc/passwd"}}
    assert extract_hook_command(payload) == ""
    verdict = evaluate_hook(payload, rt)
    assert verdict["decision"] == "PASS_THROUGH"
    assert verdict["exit_code"] == 0


def test_install_without_passport_is_denied_with_exit_two(tmp_path):
    rt = _runtime(tmp_path)
    verdict = evaluate_hook(_bash("pip install reqeusts"), rt)
    assert verdict["decision"] == "DENY"
    assert verdict["exit_code"] == 2
    out = verdict["output"]["hookSpecificOutput"]
    assert out["hookEventName"] == HOOK_EVENT
    assert out["permissionDecision"] == "deny"
    assert "InstallGate" in out["permissionDecisionReason"]
    assert verdict["install_detected"] is True


def test_install_inside_allowed_passport_is_allowed_with_json(tmp_path):
    rt = _runtime(tmp_path)
    rt.passports.issue(
        {"subject": "claude-code", "ecosystems": ["pypi"], "packages": ["pypi:requests"], "ttl_minutes": 60},
        use=True,
    )
    verdict = evaluate_hook(_bash("pip install requests"), rt)
    assert verdict["decision"] == "ALLOW"
    assert verdict["exit_code"] == 0
    out = verdict["output"]["hookSpecificOutput"]
    assert out["hookEventName"] == HOOK_EVENT
    assert out["permissionDecision"] == "allow"
    assert "requests" in out["permissionDecisionReason"]
    assert "artifact sha256" in out["permissionDecisionReason"]


def test_risky_in_scope_install_is_denied_pending_approval(tmp_path):
    rt = _runtime(tmp_path)
    rt.passports.issue(
        {"subject": "claude-code", "ecosystems": ["pypi"], "packages": ["pypi:*"], "ttl_minutes": 60},
        use=True,
    )
    verdict = evaluate_hook(_bash("python -m pip install reqeusts"), rt)
    assert verdict["decision"] == "APPROVAL_REQUIRED"
    assert verdict["exit_code"] == 2
    out = verdict["output"]["hookSpecificOutput"]
    assert out["permissionDecision"] == "deny"
    assert "approval" in out["permissionDecisionReason"].lower()


def test_malformed_hook_input_fails_closed(tmp_path):
    rt = _runtime(tmp_path)
    code, stdout, stderr = run_hook_stdin(rt, "{not valid json")
    assert code == 2
    payload = json.loads(stdout)
    assert payload["hookSpecificOutput"]["permissionDecision"] == "deny"
    assert "fail-closed" in payload["hookSpecificOutput"]["permissionDecisionReason"]

    code_list, stdout_list, _ = run_hook_stdin(rt, "[]")
    assert code_list == 2
    assert json.loads(stdout_list)["hookSpecificOutput"]["permissionDecision"] == "deny"

    code_empty, stdout_empty, stderr_empty = run_hook_stdin(rt, "   ")
    assert (code_empty, stdout_empty, stderr_empty) == (0, "", "")


def test_stdin_roundtrip_denies_risky_command(tmp_path):
    rt = _runtime(tmp_path)
    code, stdout, stderr = run_hook_stdin(rt, json.dumps(_bash("pip install reqeusts")))
    assert code == 2
    payload = json.loads(stdout)
    assert payload["hookSpecificOutput"]["permissionDecision"] == "deny"
    assert stderr


def test_hook_snippet_and_idempotent_settings_install(tmp_path):
    settings = tmp_path / "settings.json"
    settings.write_text(json.dumps({"theme": "dark", "hooks": {"PreToolUse": [{"matcher": "Write", "hooks": [{"type": "command", "command": "echo other"}]}]}}))
    snippet = hook_snippet(python_bin="/venv/bin/python", data_dir=tmp_path / "data")
    entry = snippet["hooks"]["PreToolUse"][0]
    assert entry["matcher"] == "Bash"
    assert entry["hooks"][0]["type"] == "command"
    assert "-m installgate hook-pre" in entry["hooks"][0]["command"]

    first = install_hook_settings(settings, python_bin="/venv/bin/python", data_dir=tmp_path / "data")
    assert first["installed"] is True
    second = install_hook_settings(settings, python_bin="/venv/bin/python", data_dir=tmp_path / "data")
    assert second["installed"] is True
    data = json.loads(settings.read_text())
    assert data["theme"] == "dark"
    pre = data["hooks"]["PreToolUse"]
    # Preserves unrelated hook and doesn't duplicate the InstallGate hook.
    assert any(item.get("matcher") == "Write" for item in pre)
    assert sum(1 for item in pre if "installgate" in json.dumps(item)) == 1


def test_hook_command_embeds_data_dir(tmp_path):
    cmd = hook_command(python_bin="/venv/bin/python", data_dir=tmp_path / "d")
    assert "INSTALLGATE_DATA=" in cmd
    assert str(tmp_path / "d") in cmd
    assert cmd.endswith("-m installgate hook-pre")
