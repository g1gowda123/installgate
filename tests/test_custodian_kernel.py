"""Tests for the vendored Custodian JS kernel bridge."""

from __future__ import annotations

import pytest

from installgate.kernel import CustodianKernel, KernelError


def test_kernel_selftest_runs_all_custodian_modules():
    result = CustodianKernel().selftest()
    assert result["ok"] is True
    steps = result["steps"]
    assert len(steps) == 6
    assert all(step["ok"] for step in steps)
    modules = " ".join(step["module"] for step in steps)
    for expected in ("audit.js", "capabilities.js", "policyLang.js", "taint.js", "obfuscation.js", "riskEngine.js"):
        assert expected in modules


def test_kernel_benchmark_is_labelled_as_custodian_fixed_corpus():
    result = CustodianKernel().engine_benchmark()
    assert result["ok"] is True
    assert "not InstallGate real-world eval" in result["label"]
    custodian = result["headline"]["custodian"]
    assert custodian["attacks"]["total"] == 54
    assert custodian["attacks"]["contained"] == 54
    assert custodian["attacks"]["missed"] == 0
    assert custodian["benign"]["total"] == 22
    assert custodian["benign"]["allowed"] == 22
    assert custodian["benign"]["falsePositiveRate"] == 0


def test_kernel_keygen_and_policy_compile():
    kernel = CustodianKernel()
    key = kernel.keygen()
    assert key["keyId"]
    assert key["privateKeyJwk"]["kty"] == "EC"
    assert key["publicKeyJwk"]["kty"] == "EC"
    # The default policy compiles; an unknown field is rejected with line/column info.
    good = kernel.policy_compile('policy "demo" v1 { allow any; }')
    assert good["ok"] is True
    assert good["rules"]
    with pytest.raises(KernelError, match="Unknown field"):
        kernel.policy_compile('policy "demo" v1 { deny any where action.monkey == 1; }')
