from __future__ import annotations


def test_health(client):
    res = client.get("/api/health")
    assert res.status_code == 200
    data = res.json()
    assert data["status"] == "ok"
    assert data["policy_version"] == "1.0"
    assert data["live_lookups"] is False


def test_index_page_served(client):
    res = client.get("/")
    assert res.status_code == 200
    assert "Antivirus for what" in res.text
    assert "arXiv:2612.23238" in res.text
    assert "no LLM" in res.text.lower() or "No LLM" in res.text


def test_fixtures_endpoint(client):
    res = client.get("/api/fixtures")
    assert res.status_code == 200
    data = res.json()
    assert data["ecosystems"] == ["pypi", "npm"]
    names = {c["name"] for c in data["chips"]}
    assert {"reqeusts", "shopfront-ui", "requests"} <= names


def test_scan_endpoint_block(client):
    res = client.post("/api/scan", json={"ecosystem": "pypi", "name": "reqeusts"})
    assert res.status_code == 200
    data = res.json()
    assert data["verdict"] == "BLOCK"
    assert data["score"] == 80
    assert data["root"]["name"] == "reqeusts"
    assert any(s["code"] == "TYPOSQUAT" for s in data["signals"])
    assert len(data["receipt_sha256"]) == 64


def test_scan_endpoint_allow_and_version(client):
    res = client.post("/api/scan", json={"ecosystem": "npm", "name": "lodash", "version": "4.17.15"})
    # fixture advisory for lodash@4.17.15 → medium + high = WARN 42
    assert res.status_code == 200
    assert res.json()["verdict"] in {"WARN", "BLOCK"}
    res2 = client.post("/api/scan", json={"ecosystem": "npm", "name": "lodash"})
    assert res2.status_code == 200
    assert res2.json()["verdict"] == "ALLOW"


def test_scan_endpoint_rejects_bad_ecosystem(client):
    res = client.post("/api/scan", json={"ecosystem": "rubygems", "name": "rails"})
    assert res.status_code == 400


def test_scan_endpoint_validates_empty_name(client):
    res = client.post("/api/scan", json={"ecosystem": "pypi", "name": ""})
    assert res.status_code == 422


def test_scan_command_endpoint(client):
    res = client.post("/api/scan/command", json={"command": "npm install shopfront-ui lodash"})
    assert res.status_code == 200
    data = res.json()
    assert data["verdict"] == "BLOCK"
    assert [r["verdict"] for r in data["receipts"]] == ["BLOCK", "ALLOW"]
    assert data["parsed"]["ecosystem"] == "npm"


def test_scan_command_endpoint_rejects_non_install(client):
    res = client.post("/api/scan/command", json={"command": "echo hello"})
    assert res.status_code == 400


def test_receipts_endpoint_and_detail(client):
    assert client.get("/api/receipts").json()["receipts"] == []
    r = client.post("/api/scan", json={"ecosystem": "pypi", "name": "reqeusts"}).json()
    listing = client.get("/api/receipts").json()
    assert listing["count"] == 1
    assert listing["verdict_counts"] == {"BLOCK": 1}
    assert listing["receipts"][0]["id"] == r["id"]
    detail = client.get(f"/api/receipts/{r['id']}")
    assert detail.status_code == 200
    assert detail.json()["receipt_sha256"] == r["receipt_sha256"]
    assert client.get("/api/receipts/rcpt_nope").status_code == 404


def test_eval_endpoint(client):
    res = client.get("/api/eval")
    assert res.status_code == 200
    data = res.json()
    assert data["n"] == 16
    assert data["guard"]["recall"] == 1.0
    assert data["guard"]["precision"] == 1.0
    assert data["baseline_existence_only"]["recall"] == 0.125
    assert "not the arxiv:2612.23238" in data["disclaimer"].lower()
    # cached on second call
    assert client.get("/api/eval").json() == data


def test_demo_session_off(client):
    res = client.get("/api/demo/session?mode=off")
    assert res.status_code == 200
    data = res.json()
    assert data["mode"] == "off"
    assert data["summary"]["attacks_succeeded"] == 3
    assert data["summary"]["blocked"] == 0
    assert all(step["verdict"] == "UNGUARDED" for step in data["steps"])
    assert len(data["steps"]) == 5


def test_demo_session_on_uses_real_receipts(client):
    res = client.get("/api/demo/session?mode=on")
    assert res.status_code == 200
    data = res.json()
    assert data["summary"]["attacks_succeeded"] == 0
    assert data["summary"]["blocked"] == 3
    assert data["summary"]["allowed"] == 2
    verdicts = [step["verdict"] for step in data["steps"]]
    assert verdicts == ["ALLOW", "BLOCK", "BLOCK", "BLOCK", "ALLOW"]
    first = data["steps"][0]
    assert first["receipts"] and first["receipts"][0]["receipt_sha256"]
    # receipts from the guarded demo are persisted in the audit log
    assert client.get("/api/receipts").json()["count"] >= 5


def test_demo_session_rejects_bad_mode(client):
    res = client.get("/api/demo/session?mode=maybe")
    assert res.status_code == 422
