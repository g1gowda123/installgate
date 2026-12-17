"""API tests for enforce / passport / approval / ledger / proof endpoints."""

from __future__ import annotations


def _issue_passport(client, **spec):
    payload = {"subject": "claude-code", "ttl_minutes": 60, **spec}
    resp = client.post("/api/passports", json=payload)
    assert resp.status_code == 200, resp.text
    return resp.json()


def test_health_reports_kernel_ledger_and_data_dir(client):
    body = client.get("/api/health").json()
    assert body["status"] == "ok"
    assert body["kernel_available"] is True
    assert body["ledger_entries"] == 0
    assert len(body["ledger_head"]) == 64
    assert body["active_passport"] is None
    assert body["data_dir"]


def test_enforce_requires_signed_passport_via_api(client):
    denied = client.post("/api/enforce", json={"command": "pip install requests"}).json()
    assert denied["decision"] == "DENY"
    assert denied["allowed"] is False

    passport = _issue_passport(client, ecosystems=["pypi"], packages=["pypi:requests"], use=True)
    assert passport["id"].startswith("ppt_")
    allowed = client.post("/api/enforce", json={"command": "pip install requests", "agent": "claude-code"}).json()
    assert allowed["decision"] == "ALLOW"
    assert allowed["allowed"] is True
    pkg = allowed["packages"][0]
    assert pkg["package"] == "pypi:requests@2.32.5"
    assert len(pkg["artifact"]["sha256"]) == 64
    assert pkg["receipt_id"].startswith("rcpt_")
    assert allowed["event"]["hash"]
    assert allowed["passport"]["id"] == passport["id"]


def test_api_passport_attenuation_scope_and_revocation(client):
    parent = _issue_passport(
        client,
        ecosystems=["pypi"],
        packages=["pypi:*"],
        delegable=True,
        use=True,
    )
    child = client.post(
        f"/api/passports/{parent['id']}/attenuate",
        json={"packages": ["pypi:requests"], "ttl_minutes": 30, "use": True},
    )
    assert child.status_code == 200, child.text
    child_id = child.json()["id"]
    active = client.get("/api/passports/active").json()
    assert active["active"] == child_id
    assert active["verification"]["valid"] is True
    assert active["verification"]["scope"]["packages"] == ["pypi:requests"]

    # Narrowing pypi:* to pypi:flask is legal attenuation...
    narrow = client.post(f"/api/passports/{parent['id']}/attenuate", json={"packages": ["pypi:flask"], "use": False})
    assert narrow.status_code == 200
    # ...but widening beyond the parent's ecosystems/packages is rejected.
    widen = client.post(f"/api/passports/{parent['id']}/attenuate", json={"packages": ["npm:*"], "use": False})
    assert widen.status_code == 400

    revoked = client.post(f"/api/passports/{parent['id']}/revoke")
    assert revoked.status_code == 200
    after = client.get(f"/api/passports/{child_id}").json()
    assert after["verification"]["valid"] is False
    assert "revoked" in after["verification"]["reason"].lower()

    cleared = client.post("/api/passports/active/clear")
    assert cleared.json() == {"active": None}


def test_api_approval_flow_is_one_time(client):
    _issue_passport(client, ecosystems=["pypi"], packages=["pypi:*"], use=True)
    first = client.post("/api/enforce", json={"command": "pip install reqeusts"}).json()
    assert first["decision"] == "APPROVAL_REQUIRED"
    assert first["exit_code"] == 2
    sha = first["receipts"][0]["artifact"]["sha256"]

    ticket_resp = client.post(
        "/api/approvals",
        json={
            "ecosystem": "pypi",
            "name": "reqeusts",
            "version": "0.0.1",
            "reason": "owner reviewed the exact artifact",
            "ttl_minutes": 10,
        },
    )
    assert ticket_resp.status_code == 200, ticket_resp.text
    ticket = ticket_resp.json()
    assert ticket["payload"]["artifactSha256"] == sha
    assert ticket["payload"]["version"] == "0.0.1"

    verified = client.get("/api/approvals?verify=true").json()
    assert verified["verification"]["valid"] is True
    assert verified["verification"]["checked"] == 1

    dry = client.post("/api/enforce", json={"command": "pip install reqeusts", "consume_approval": False}).json()
    assert dry["decision"] == "ALLOW_ONCE"
    assert dry["packages"][0]["approval"]["consumed"] is False

    allowed = client.post("/api/enforce", json={"command": "pip install reqeusts"}).json()
    assert allowed["decision"] == "ALLOW_ONCE"
    assert allowed["allowed"] is True
    assert allowed["packages"][0]["approval"]["consumed"] is True
    assert allowed["packages"][0]["approval"]["ticket_id"] == ticket["id"]

    replay = client.post("/api/enforce", json={"command": "pip install reqeusts"}).json()
    assert replay["decision"] == "APPROVAL_REQUIRED"
    assert replay["allowed"] is False


def test_api_approval_rejects_inalienable_with_409(client):
    resp = client.post(
        "/api/approvals",
        json={
            "ecosystem": "npm",
            "name": "analytics-sdk-pro",
            "reason": "try to override exfiltration",
            "ttl_minutes": 10,
        },
    )
    assert resp.status_code == 409
    detail = resp.json()["detail"]
    assert "ARTIFACT_EXFILTRATION" in detail["inalienable_codes"]
    assert "Inalienable" in detail["message"]

    # Clean package needs no approval -> 400.
    clean = client.post(
        "/api/approvals",
        json={"ecosystem": "pypi", "name": "requests", "reason": "unnecessary approval"},
    )
    assert clean.status_code == 400


def test_api_approval_revoke(client):
    resp = client.post(
        "/api/approvals",
        json={"ecosystem": "npm", "name": "legacy-chart-widget", "reason": "owner reviewed"},
    )
    assert resp.status_code == 200, resp.text
    ticket_id = resp.json()["id"]
    revoked = client.post(f"/api/approvals/{ticket_id}/revoke")
    assert revoked.status_code == 200
    assert revoked.json()["status"] == "revoked"
    missing = client.post("/api/approvals/apr_missing/revoke")
    assert missing.status_code == 404


def test_api_ledger_tamper_and_repair(client):
    _issue_passport(client, ecosystems=["pypi"], packages=["pypi:*"], use=True)
    client.post("/api/enforce", json={"command": "pip install requests"})
    client.post("/api/enforce", json={"command": "pip install reqeusts"})

    ledger = client.get("/api/ledger").json()
    assert ledger["verification"]["valid"] is True
    assert len(ledger["entries"]) >= 3  # receipt entries + enforcement event
    head = ledger["head"]
    assert len(head) == 64

    tampered = client.post("/api/ledger/tamper", json={}).json()
    assert tampered["verification"]["valid"] is False
    assert tampered["verification"]["broken_at"] is not None

    repaired = client.post("/api/ledger/repair").json()
    assert repaired["verification"]["valid"] is True
    assert repaired["verification"]["broken_at"] is None
    assert repaired["head"] == head


def test_api_kernel_selftest_and_proof(client):
    selftest = client.get("/api/kernel/selftest").json()
    assert selftest["ok"] is True
    assert len(selftest["steps"]) == 6

    benchmark = client.get("/api/kernel/benchmark").json()
    assert benchmark["ok"] is True
    attacks = benchmark["headline"]["custodian"]["attacks"]
    assert attacks["contained"] == attacks["total"] == 54

    proof = client.get("/api/prove?refresh=true").json()
    assert proof["ok"] is True
    assert proof["summary"] == {"passed": 8, "failed": 0, "total": 8}
    assert proof["no_llm"] is True
    cached = client.get("/api/prove").json()
    assert cached["duration_ms"] == proof["duration_ms"]
