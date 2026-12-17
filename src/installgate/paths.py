"""Shared path helpers for InstallGate's local data directory."""

from __future__ import annotations

import os
from pathlib import Path


def default_data_dir() -> Path:
    """Data directory used by the CLI, API, shims and hooks.

    ``INSTALLGATE_DATA`` wins; otherwise ``./data`` (the same default the MVP
    used). Generated shims/hooks bake an absolute path into their environment
    so they keep using one ledger regardless of the agent's working directory.
    """
    return Path(os.environ.get("INSTALLGATE_DATA") or (Path.cwd() / "data")).expanduser().resolve()
