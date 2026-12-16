from __future__ import annotations

from installgate.names import (
    best_typosquat,
    damerau_levenshtein,
    normalize_name,
    suggest_names,
    typosquat_hits,
)


def test_damerau_levenshtein_handles_transposition():
    assert damerau_levenshtein("reqeusts", "requests") == 1
    assert damerau_levenshtein("lodahs", "lodash") == 1
    assert damerau_levenshtein("same", "same") == 0
    assert damerau_levenshtein("kitten", "sitting") == 3


def test_typosquat_detects_reqeusts_as_requests():
    hits = typosquat_hits("reqeusts", "pypi")
    assert hits
    assert hits[0].target == "requests"
    assert hits[0].distance == 1.0
    assert hits[0].confidence == "high"


def test_typosquat_separator_normalisation():
    assert normalize_name("scikit_learn") == normalize_name("scikit-learn")
    hits = typosquat_hits("scikit_learn", "pypi")
    assert any(h.target == "scikit-learn" and h.kind == "separator" for h in hits)


def test_popular_packages_are_not_flagged_as_typosquats():
    assert typosquat_hits("requests", "pypi") == []
    assert typosquat_hits("lodash", "npm") == []
    assert typosquat_hits("react", "npm") == []


def test_scoped_npm_names_are_skipped():
    assert typosquat_hits("@scope/react", "npm") == []
    assert best_typosquat("@scope/react", "npm") is None


def test_suggest_names_for_hallucinated_name():
    suggestions = suggest_names("reqeusts", "pypi")
    assert "requests" in suggestions
    assert len(suggestions) <= 3


def test_no_suggestions_for_empty_or_unrelated_long_name():
    assert suggest_names("", "pypi") == []
    assert "requests" not in suggest_names("zzzzzzzzzzzzzzzzzzzzzzzzzz", "pypi")
