from __future__ import annotations

import pytest

from installgate.commands import CommandParseError, parse_command


def test_pip_install_basic():
    parsed = parse_command("pip install requests")
    assert parsed.ecosystem == "pypi"
    assert parsed.installer == "pip"
    assert [(p.name, p.version) for p in parsed.packages] == [("requests", None)]


def test_pip_install_multiple_with_pin_and_flags():
    parsed = parse_command("pip install --quiet --upgrade requests==2.32.5 flask>=3.0 -i https://pypi.org/simple")
    assert [p.name for p in parsed.packages] == ["requests", "flask"]
    assert parsed.packages[0].version == "2.32.5"
    assert parsed.packages[1].version is None  # range → scan latest
    assert any("flask" in n for n in parsed.notes)


def test_python_m_pip_and_sudo_prefix():
    parsed = parse_command("sudo python3 -m pip install reqeusts")
    assert parsed.ecosystem == "pypi"
    assert parsed.packages[0].name == "reqeusts"


def test_uv_and_poetry_and_pipx():
    assert parse_command("uv add httpx").packages[0].name == "httpx"
    assert parse_command("uv pip install httpx").ecosystem == "pypi"
    assert parse_command("poetry add pydantic").ecosystem == "pypi"
    assert parse_command("pipx install ruff").packages[0].name == "ruff"


def test_npm_scoped_package_with_version():
    parsed = parse_command("npm install @types/node@22.10.0")
    assert parsed.ecosystem == "npm"
    assert parsed.installer == "npm"
    pkg = parsed.packages[0]
    assert pkg.name == "@types/node"
    assert pkg.version == "22.10.0"


def test_npm_plain_and_pnpm_yarn_bun():
    for cmd in ("npm i lodash", "pnpm add lodash", "yarn add lodash", "bun add lodash"):
        parsed = parse_command(cmd)
        assert parsed.ecosystem == "npm"
        assert parsed.packages[0].name == "lodash"
        assert parsed.packages[0].version is None


def test_npm_skips_urls_and_value_flags():
    parsed = parse_command("npm install --registry https://registry.npmjs.org git+https://github.com/a/b.git express@5.1.0")
    assert [p.name for p in parsed.packages] == ["express"]
    assert parsed.packages[0].version == "5.1.0"
    assert any("skipped non-registry" in n for n in parsed.notes)


def test_pip_skips_urls_and_records_requirement_file():
    parsed = parse_command("pip install -r requirements.txt https://example.com/pkg.whl flask")
    assert [p.name for p in parsed.packages] == ["flask"]
    assert any("requirements.txt" in n for n in parsed.notes)
    assert any("non-registry" in n for n in parsed.notes)


def test_npm_install_with_no_packages_has_empty_list():
    parsed = parse_command("npm install")
    assert parsed.packages == []
    assert parsed.notes


def test_non_install_command_raises():
    with pytest.raises(CommandParseError):
        parse_command("ls -la")
    with pytest.raises(CommandParseError):
        parse_command("pip list")
    with pytest.raises(CommandParseError):
        parse_command("")
