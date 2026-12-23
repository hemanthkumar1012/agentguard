from fastapi.testclient import TestClient

from app.config import settings
from app.main import app


client = TestClient(app)


def test_viewer_can_read_but_cannot_mutate(monkeypatch):
    monkeypatch.setattr(settings, "api_key", None)
    monkeypatch.setattr(settings, "operators", "viewer-key:viewer")

    read = client.get("/api/v1/control-plane/snapshot", headers={"x-api-key": "viewer-key"})
    assert read.status_code == 200

    write = client.post(
        "/api/v1/agents",
        headers={"x-api-key": "viewer-key"},
        json={"name": "blocked", "owner": "operator", "permissions": []},
    )
    assert write.status_code == 403


def test_reviewer_can_decide_approvals_but_not_register_agents(monkeypatch):
    monkeypatch.setattr(settings, "api_key", None)
    monkeypatch.setattr(settings, "operators", "review-key:reviewer")

    created = client.post(
        "/api/v1/approvals",
        headers={"x-api-key": "review-key"},
        json={"requested_by": "agt_demo"},
    )
    assert created.status_code == 403

    decision = client.post(
        "/api/v1/approvals/missing/decision",
        headers={"x-api-key": "review-key"},
        json={"approved": True, "decided_by": "operator"},
    )
    assert decision.status_code == 404

    write = client.post(
        "/api/v1/agents",
        headers={"x-api-key": "review-key"},
        json={"name": "blocked", "owner": "operator", "permissions": []},
    )
    assert write.status_code == 403


def test_legacy_api_key_remains_admin(monkeypatch):
    monkeypatch.setattr(settings, "operators", None)
    monkeypatch.setattr(settings, "api_key", "legacy-admin")

    response = client.post(
        "/api/v1/agents",
        headers={"x-api-key": "legacy-admin"},
        json={"name": "legacy-admin-agent", "owner": "operator", "permissions": []},
    )
    assert response.status_code == 201


def test_an_operator_can_ask_who_they_are(monkeypatch):
    monkeypatch.setattr(settings, "api_key", None)
    monkeypatch.setattr(settings, "operators", "view-key:viewer,review-key:reviewer")
    ids = set()
    for key, role in (("view-key", "viewer"), ("review-key", "reviewer")):
        me = client.get("/api/v1/operators/me", headers={"x-api-key": key}).json()
        assert me["role"] == role and me["authentication"] is True and key not in str(me)
        ids.add(me["operator_id"])
    assert len(ids) == 2
    assert client.get("/api/v1/operators/me", headers={"x-api-key": "nope"}).status_code == 401
    monkeypatch.setattr(settings, "operators", None)
    assert client.get("/api/v1/operators/me").json() == {"role": "admin", "operator_id": None, "authentication": False}


def test_a_decision_is_recorded_under_the_key_not_the_typed_name(monkeypatch):
    from app.operator_auth import operator_id
    monkeypatch.setattr(settings, "api_key", None)
    monkeypatch.setattr(settings, "operators", "admin-key:admin,review-key:reviewer")

    def decide(typed):
        created = client.post("/api/v1/approvals", headers={"x-api-key": "admin-key"}, json={"requested_by": "agt"}).json()
        return client.post(f"/api/v1/approvals/{created['approval_id']}/decision", headers={"x-api-key": "review-key"},
                           json={"approved": True, "decided_by": typed}).json()["decided_by"]

    me = operator_id("review-key")
    assert decide("the CEO") == f"{me} (the CEO)" and decide(me) == me
