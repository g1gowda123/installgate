"""Claude Code ``PreToolUse`` hook — blocks unsafe installs before Bash runs.

Claude Code calls the configured hook command for every ``Bash`` tool call,
piping a JSON payload on stdin that includes ``tool_input.command`` and
``cwd``. We run the same deterministic enforcement engine as the PATH shims and
MCP server.

Responses follow the documented ``PreToolUse`` contract:

* not an install command → exit 0, no output (normal permission flow)
* allowed install         → exit 0 + JSON ``permissionDecision: "allow"``
* denied / needs approval → exit 2 + JSON ``permissionDecision: "deny"``

Exit code 2 is also used deliberately: it blocks in every Claude Code mode,
including modes where a JSON ``"ask"`` can be auto-approved.
"""

from __future__ import annotations

import json
import os
import shlex
import sys
from pathlib import Path
from typing import Any, Optional

from .enforce import EnforcementEngine
from .paths import default_data_dir
from .runtime import Runtime

HOOK_EVENT = "PreToolUse"
HOOK_MARKER = "installgate hook-pre"
_BASH_TOOLS = {"bash", "shell", "terminal", "run_command"}


def hook_command(
    python_bin: Optional[str] = None,
    data_dir: Optional[str | Path] = None,
    entrypoint: str = "hook-pre",
) -> str:
    py = python_bin or sys.executable
    data = Path(data_dir).expanduser().resolve() if data_dir is not None else default_data_dir()
    return f"INSTALLGATE_DATA={shlex.quote(str(data))} {shlex.quote(py)} -m installgate {entrypoint}"


def hook_snippet(
    python_bin: Optional[str] = None,
    data_dir: Optional[str | Path] = None,
) -> dict[str, Any]:
    return {
        "hooks": {
            "PreToolUse": [
                {
                    "matcher": "Bash",
                    "hooks": [
                        {
                            "type": "command",
                            "command": hook_command(python_bin, data_dir),
                            "timeout": 120,
                        }
                    ],
                }
            ]
        }
    }


def _is_installgate_hook(entry: Any) -> bool:
    if not isinstance(entry, dict):
        return False
    hooks = entry.get("hooks")
    if not isinstance(hooks, list):
        return False
    for hook in hooks:
        if isinstance(hook, dict) and HOOK_MARKER in str(hook.get("command") or ""):
            return True
    return False


def install_hook_settings(
    path: str | Path,
    *,
    python_bin: Optional[str] = None,
    data_dir: Optional[str | Path] = None,
) -> dict[str, Any]:
    """Merge the PreToolUse hook into a Claude Code settings JSON file."""
    target = Path(path).expanduser().resolve()
    existing: dict[str, Any] = {}
    if target.exists():
        try:
            loaded = json.loads(target.read_text(encoding="utf-8"))
            if isinstance(loaded, dict):
                existing = loaded
        except Exception as exc:
            raise ValueError(f"existing settings file is not valid JSON: {target}") from exc
    hooks = existing.get("hooks") if isinstance(existing.get("hooks"), dict) else {}
    pre = hooks.get("PreToolUse") if isinstance(hooks.get("PreToolUse"), list) else []
    snippet_entries = hook_snippet(python_bin, data_dir)["hooks"]["PreToolUse"]
    merged = [item for item in pre if not _is_installgate_hook(item)]
    merged.extend(snippet_entries)
    hooks["PreToolUse"] = merged
    existing["hooks"] = hooks
    target.parent.mkdir(parents=True, exist_ok=True)
    tmp = target.with_name(target.name + f".tmp.{os.getpid()}")
    tmp.write_text(json.dumps(existing, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    os.replace(tmp, target)
    return {
        "settings_file": str(target),
        "installed": True,
        "command": snippet_entries[0]["hooks"][0]["command"],
        "hook": snippet_entries[0],
    }


def extract_hook_command(payload: dict[str, Any]) -> str:
    """Return the Bash command to gate, or ``""`` for non-shell tools."""
    if not isinstance(payload, dict):
        return ""
    tool = str(payload.get("tool_name") or payload.get("toolName") or "").strip().lower()
    tool_input = payload.get("tool_input")
    if not isinstance(tool_input, dict):
        tool_input = payload.get("toolInput")
    if not isinstance(tool_input, dict):
        return ""
    command = tool_input.get("command")
    if not isinstance(command, str) or not command.strip():
        return ""
    # The hook is installed with matcher "Bash", but if a user wires it to every
    # tool we only gate shell-like tools (a Read tool has no command anyway).
    if tool and tool not in _BASH_TOOLS and "bash" not in tool:
        return ""
    return command


def evaluate_hook(payload: dict[str, Any], runtime: Runtime) -> dict[str, Any]:
    """Evaluate one PreToolUse payload. Returns decision + hook output."""
    command = extract_hook_command(payload)
    if not command:
        return {
            "decision": "PASS_THROUGH",
            "exit_code": 0,
            "output": {},
            "stderr": "",
            "install_detected": False,
        }
    cwd = payload.get("cwd") if isinstance(payload.get("cwd"), str) else None
    agent = str(payload.get("agent") or os.environ.get("INSTALLGATE_AGENT") or "claude-code")
    result = runtime.engine.decide_command(
        command,
        cwd=cwd,
        agent=agent,
        passport_ref=os.environ.get("INSTALLGATE_PASSPORT") or None,
        use_active_passport=True,
        require_passport=True,
        consume_approval=True,
        save=True,
    )
    decision = str(result.get("decision") or "DENY")
    if decision == "PASS_THROUGH":
        return {
            "decision": "PASS_THROUGH",
            "exit_code": 0,
            "output": {},
            "stderr": "",
            "install_detected": False,
        }
    if result.get("allowed"):
        first = (result.get("packages") or [{}])[0]
        art = first.get("artifact") or {}
        reason = (
            f"InstallGate {decision}: {first.get('package', command)} — policy "
            f"{first.get('policy_verdict')} {first.get('policy_score')}/100; "
            f"artifact sha256 {(art.get('sha256') or 'n/a')[:16]}…; "
            f"receipt {first.get('receipt_id', 'n/a')}."
        )
        output = {
            "hookSpecificOutput": {
                "hookEventName": HOOK_EVENT,
                "permissionDecision": "allow",
                "permissionDecisionReason": reason,
            }
        }
        return {
            "decision": decision,
            "exit_code": 0,
            "output": output,
            "stderr": "",
            "install_detected": True,
            "reason": reason,
        }
    reason = EnforcementEngine.format_result(result)
    output = {
        "hookSpecificOutput": {
            "hookEventName": HOOK_EVENT,
            "permissionDecision": "deny",
            "permissionDecisionReason": reason[:6000],
        }
    }
    return {
        "decision": decision,
        "exit_code": 2,
        "output": output,
        "stderr": reason,
        "install_detected": True,
        "reason": reason,
    }


def run_hook_stdin(runtime: Runtime, stdin_text: str) -> tuple[int, str, str]:
    """Process raw stdin text. Returns (exit_code, stdout, stderr)."""
    raw = (stdin_text or "").strip()
    if not raw:
        return 0, "", ""
    try:
        payload = json.loads(raw)
    except Exception as exc:
        reason = f"InstallGate hook could not parse hook input (fail-closed): {type(exc).__name__}"
        out = {
            "hookSpecificOutput": {
                "hookEventName": HOOK_EVENT,
                "permissionDecision": "deny",
                "permissionDecisionReason": reason,
            }
        }
        return 2, json.dumps(out), reason
    if not isinstance(payload, dict):
        reason = "InstallGate hook received a non-object payload (fail-closed)"
        out = {
            "hookSpecificOutput": {
                "hookEventName": HOOK_EVENT,
                "permissionDecision": "deny",
                "permissionDecisionReason": reason,
            }
        }
        return 2, json.dumps(out), reason
    verdict = evaluate_hook(payload, runtime)
    text = json.dumps(verdict["output"]) if verdict["output"] else ""
    return int(verdict["exit_code"]), text, str(verdict["stderr"] or "")


__all__ = [
    "HOOK_EVENT",
    "evaluate_hook",
    "extract_hook_command",
    "hook_command",
    "hook_snippet",
    "install_hook_settings",
    "run_hook_stdin",
]
