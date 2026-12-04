import re
import time
from datetime import datetime
from threading import Event

import pytest
from fastapi.testclient import TestClient

from backend import assessments, bootstrap
from backend.analysis import demo_snapshot
from backend.auth import HASHER
from backend.db import Base, Session, User, make_engine
from backend.directory import check_cancel
from backend.main import create_app

ORIGIN = "http://localhost:5173"
PASSWORD = " a generated password 91! "
DEMO = {"source": "demo", "profile": "comprehensive"}


@pytest.fixture
def context(tmp_path):
    url = f"sqlite:///{(tmp_path / 'test.db').as_posix()}"
    engine = make_engine(url)
    Base.metadata.create_all(engine)
    engine.dispose()
    mail = tmp_path / "mail"
    app = create_app(url, ORIGIN, str(mail))
    with TestClient(app, headers={"Origin": ORIGIN}) as client:
        yield app, client, mail


def new_user(app, name, role="USER"):
    with app.state.db.begin() as db:
        user = User(
            full_name=name.title(),
            username=name,
            email=f"{name}@example.com",
            password_hash=HASHER.hash(PASSWORD),
            role=role,
            verified=True,
        )
        db.add(user)
        db.flush()
        return user.id


def sign_in(client, username):
    result = client.post("/api/auth/login", json={"identity": username, "password": PASSWORD})
    assert result.status_code == 200, result.text
    client.headers["X-CSRF-Token"] = result.json()["csrf"]
    return result


def post_run(client, body=DEMO):
    result = client.post("/api/assessments", json=body)
    assert result.status_code == 202, result.text
    return result.json()["id"]


def wait_for(client, ident, target="completed"):
    for _ in range(100):
        row = client.get(f"/api/assessments/{ident}").json()
        if row["status"] == target:
            return row
        if row["status"] in {"failed", "cancelled", "completed"}:
            pytest.fail(str(row))
        time.sleep(0.03)
    pytest.fail(f"Assessment {ident} did not reach {target}")


def token(mail, path):
    files = [item.read_text() for item in mail.glob("*.eml")]
    return next(re.search(r"token=([\w-]+)", item).group(1) for item in files if path in item)


def test_registration_email_reset_csrf_and_revocation(context):
    app, client, mail = context
    body = {
        "username": "analyst",
        "email": "analyst@example.com",
        "full_name": "Lab Analyst",
        "password": PASSWORD,
        "confirm_password": PASSWORD,
        "terms": True,
    }
    assert client.post("/api/auth/register", json=body | {"role": "SUPER_ADMIN"}).status_code == 422
    assert client.post("/api/auth/register", json=body).status_code == 201
    assert client.post("/api/auth/register", json=body | {"username": "ANALYST"}).status_code == 409
    assert (
        client.post(
            "/api/auth/login", json={"identity": "analyst", "password": PASSWORD}
        ).status_code
        == 401
    )
    verify = {"token": token(mail, "verify-email")}
    assert client.post("/api/auth/verify-email", json=verify).status_code == 200
    assert client.post("/api/auth/verify-email", json=verify).status_code == 400
    result = sign_in(client, "analyst")
    assert result.json()["user"]["role"] == "USER"
    assert "httponly" in result.headers["Set-Cookie"].lower()
    assert "samesite=strict" in result.headers["Set-Cookie"].lower()
    assert (
        client.post("/api/assessments", json=DEMO, headers={"X-CSRF-Token": "bad"}).status_code
        == 403
    )
    assert (
        client.post(
            "/api/assessments", json=DEMO, headers={"Origin": "https://evil.example"}
        ).status_code
        == 403
    )
    assert (
        client.post("/api/auth/forgot-password", json={"email": body["email"]}).status_code == 200
    )
    reset = {
        "token": token(mail, "reset-password"),
        "password": "a different generated password 52!",
    }
    assert client.post("/api/auth/reset-password", json=reset).status_code == 200
    assert client.post("/api/auth/reset-password", json=reset).status_code == 400
    assert client.get("/api/auth/me").status_code == 401
    with app.state.db() as db:
        assert db.query(Session).count() == 0
        user = db.query(User).one()
        assert user.password_hash.startswith("$argon2id$")


def test_assessment_inventory_findings_history_reports_and_isolation(context):
    app, client, _ = context
    owner = new_user(app, "owner")
    new_user(app, "other")
    sign_in(client, "owner")
    first = post_run(client)
    result = wait_for(client, first)
    assert result["synthetic"] and result["snapshot"]["synthetic"]
    assert {node["kind"] for node in result["snapshot"]["nodes"]} >= {
        "user",
        "group",
        "controller",
        "ou",
    }
    assert result["risk"]["privileged_accounts"] == 3
    assert 0 < result["risk"]["coverage"] < 100
    assert any(f["category"] == "policy" for f in result["findings"])
    assert any(f["category"] == "controller" for f in result["findings"])
    finding = result["findings"][0]["id"]
    changed = client.patch(
        f"/api/findings/{finding}",
        json={"status": "Resolved", "notes": "Lab review", "assignee": owner},
    )
    assert changed.status_code == 200
    assert (
        client.get(f"/api/findings/{finding}/history").json()[0]["updated"]["status"] == "Resolved"
    )
    second = post_run(client)
    wait_for(client, second)
    assert client.get(f"/api/assessments/{second}/compare/{first}").json()["new_privileged"] == []
    for report in [
        "executive",
        "assessment",
        "privilege",
        "policy",
        "controller",
        "remediation",
        "comparison",
    ]:
        for ext in ["pdf", "csv"]:
            response = client.get(
                f"/api/assessments/{second}/reports/{report}.{ext}?previous={first}"
            )
            assert response.status_code == 200, response.text
            assert "attachment" in response.headers["Content-Disposition"]
            assert (
                response.content.startswith(b"%PDF-")
                if ext == "pdf"
                else b"SYNTHETIC" in response.content
            )
            assert b"svc-build" not in response.content
    sign_in(client, "other")
    assert client.get(f"/api/assessments/{first}").status_code == 404
    assert client.get(f"/api/assessments/{first}/reports/assessment.pdf").status_code == 404
    assert client.patch(f"/api/findings/{finding}", json={"status": "Open"}).status_code == 404
    assert client.get("/api/admin/users").status_code == 403
    assert client.get("/api/assessments").json() == []


def test_admin_staff_grants_blocking_and_sessions(context):
    app, client, _ = context
    new_user(app, "admin", "SUPER_ADMIN")
    analyst = new_user(app, "analyst", "SECURITY_ANALYST")
    reviewer = new_user(app, "reviewer", "AUDITOR")
    sign_in(client, "analyst")
    ident = post_run(client)
    run = wait_for(client, ident)
    session_cookie = client.cookies.get("adg_session")
    sign_in(client, "admin")
    assert (
        client.put(
            f"/api/admin/assessments/{ident}/access", json={"user_id": reviewer, "allowed": True}
        ).status_code
        == 200
    )
    assert (
        client.patch(
            f"/api/admin/users/{analyst}", json={"role": "SECURITY_ANALYST", "blocked": True}
        ).status_code
        == 200
    )
    assert client.get("/api/admin/audit").json()[0]["action"] == "staff.updated"
    client.cookies.set("adg_session", session_cookie, domain="testserver.local", path="/")
    assert client.get("/api/auth/me").status_code == 401
    sign_in(client, "reviewer")
    assert client.get(f"/api/assessments/{ident}").status_code == 200
    assert client.post("/api/assessments", json=DEMO).status_code == 403
    assert (
        client.patch(
            f"/api/findings/{run['findings'][0]['id']}", json={"status": "Open"}
        ).status_code
        == 403
    )
    assert client.post("/api/auth/revoke").status_code == 200
    assert client.get("/api/auth/me").status_code == 401


def test_offline_validation_and_persistence(context):
    app, client, _ = context
    new_user(app, "importer")
    sign_in(client, "importer")
    data = demo_snapshot(int(datetime.now().timestamp())).model_dump()
    offline = {"source": "offline", "profile": "policy", "authorized": True, "snapshot": data}
    assert client.post("/api/assessments", json=offline | {"authorized": False}).status_code == 422
    bad = data | {
        "edges": [{"source": "missing", "target": "admin", "kind": "member", "evidence": "x"}]
    }
    assert client.post("/api/assessments", json=offline | {"snapshot": bad}).status_code == 422
    ident = post_run(client, offline)
    row = wait_for(client, ident)
    assert row["synthetic"] and row["source"] == "offline"
    assert all(f["category"] in {"policy", "controller"} for f in row["findings"])
    with app.state.db() as db:
        from backend.db import Assessment

        assert db.get(Assessment, ident).snapshot["nodes"] == data["nodes"]


def test_live_scope_and_cancellation(context, monkeypatch):
    app, client, _ = context
    monkeypatch.setenv("ADG_LDAPS_ENDPOINTS", "dc01.lab.test:636")
    ready = Event()
    observed = []

    def collect(_domain, scope, password, _profile, stop):
        observed.append((scope, password))
        ready.set()
        assert stop.wait(3)
        check_cancel(stop)

    monkeypatch.setattr(assessments, "collect", collect)
    new_user(app, "admin", "SUPER_ADMIN")
    sign_in(client, "admin")
    scope = "OU=Approved,DC=lab,DC=test"
    approval = {
        "name": "lab.test",
        "host": "dc01.lab.test",
        "bind_identity": "reader@lab.test",
        "approved_ous": [scope],
    }
    assert (
        client.put("/api/admin/domains", json=approval | {"host": "other.lab.test"}).status_code
        == 422
    )
    assert (
        client.put(
            "/api/admin/domains", json=approval | {"approved_ous": ["OU=Approved,DC=else,DC=test"]}
        ).status_code
        == 422
    )
    response = client.put("/api/admin/domains", json=approval)
    assert response.status_code == 200, response.text
    run = {
        "source": "ldaps",
        "profile": "identity",
        "authorized": True,
        "scope": [scope],
        "domain_id": response.json()["id"],
        "password": " scoped-credential ",
    }
    assert (
        client.post(
            "/api/assessments", json=run | {"scope": ["OU=Other,DC=lab,DC=test"]}
        ).status_code
        == 422
    )
    ident = post_run(client, run)
    assert ready.wait(3)
    assert client.post("/api/assessments", json=run).status_code == 429
    assert client.post(f"/api/assessments/{ident}/cancel").status_code == 200
    row = wait_for(client, ident, "cancelled")
    assert row["snapshot"] is None and row["findings"] == []
    assert observed == [([scope], " scoped-credential ")]
    assert "scoped-credential" not in str(row)


def test_bootstrap_is_idempotent_and_rejects_public_account_conflicts(context, monkeypatch):
    app, client, _ = context
    url = str(app.state.db.kw["bind"].url)
    values = {
        "ADG_DATABASE_URL": url,
        "ADG_ADMIN_FULL_NAME": "Lab Administrator",
        "ADG_ADMIN_USERNAME": "lab-admin",
        "ADG_ADMIN_EMAIL": "lab-admin@example.com",
        "ADG_ADMIN_PASSWORD": PASSWORD,
    }
    for key, value in values.items():
        monkeypatch.setenv(key, value)
    bootstrap.main()
    bootstrap.main()
    assert sign_in(client, "lab-admin").json()["user"]["role"] == "SUPER_ADMIN"
    assert len(client.get("/api/admin/users").json()) == 1
    new_user(app, "ordinary")
    monkeypatch.setenv("ADG_ADMIN_USERNAME", "ordinary")
    monkeypatch.setenv("ADG_ADMIN_EMAIL", "ordinary@example.com")
    with pytest.raises(SystemExit, match="conflicts"):
        bootstrap.main()
