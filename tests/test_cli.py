from __future__ import annotations

from installgate.cli import _parse_ref


def test_parse_ref_prefix_without_version():
    refs = _parse_ref("pypi:reqeusts")
    assert len(refs) == 1
    assert refs[0].ecosystem == "pypi"
    assert refs[0].name == "reqeusts"
    assert refs[0].version is None


def test_parse_ref_pip_pin():
    refs = _parse_ref("requests==2.32.5")
    assert refs[0].ecosystem == "pypi"
    assert refs[0].name == "requests"
    assert refs[0].version == "2.32.5"


def test_parse_ref_npm_prefix_and_version():
    refs = _parse_ref("npm:lodash@4.17.15")
    assert refs[0].ecosystem == "npm"
    assert refs[0].name == "lodash"
    assert refs[0].version == "4.17.15"


def test_parse_ref_scoped_npm():
    refs = _parse_ref("@types/node@20.0.0")
    assert refs[0].ecosystem == "npm"
    assert refs[0].name == "@types/node"
    assert refs[0].version == "20.0.0"


def test_parse_ref_plain_defaults_to_pypi():
    refs = _parse_ref("reqeusts")
    assert refs[0].ecosystem == "pypi"
    assert refs[0].name == "reqeusts"
    assert refs[0].version is None
