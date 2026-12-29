"""Tests for sign-in, roles and user management."""

import sys
from datetime import timedelta

import pytest
import yaml
from fastapi.routing import APIRoute
from fastapi.testclient import TestClient
from streamlit.testing.v1 import AppTest

from api.main import app
from api.sign_in import PUBLIC_PATHS
from auth import accounts, manage
from auth.accounts import AccountError, NotAllowed, Role
from db.database import PROJECT_ROOT, SessionLocal, load_seed_data
from db.models_db import DBActivity, DBSignIn, DBUser
from mcp_tools import tools
from tests.helpers import PASSWORD, make_user, signed_in_client, token_for

anonymous = TestClient(app)
VOLUME = "vol-04d5e6f7a8b9c0d1e"
SERVER = "i-0d4e5f6a7b8c9d0e1"


@pytest.fixture
def db():
    session = SessionLocal()
    yield session
    session.close()


@pytest.fixture(autouse=True)
def clean_resources():
    yield
    load_seed_data(force_reload=True)


def _user(db, email):
    db.expire_all()
    return db.query(DBUser).filter(DBUser.email == email).one()


def _login(email, password=PASSWORD):
    return anonymous.post("/login", json={"email": email, "password": password})


def _routes():
    return [
        (method, route.path.replace("{resource_id}", VOLUME).replace("{user_id}", "1"))
        for route in app.routes if isinstance(route, APIRoute) and route.path not in PUBLIC_PATHS
        for method in route.methods
    ]


# ── Nothing is open without signing in ───────────────────────────────────────

@pytest.mark.parametrize("method, path", _routes())
def test_every_route_needs_a_signed_in_user(method, path):
    for headers in ({}, {"Authorization": "Bearer wrong"}, {"Authorization": "Basic d3Jvbmc="}):
        assert anonymous.request(method, path, headers=headers, json={}).status_code == 401


def test_only_health_and_login_are_public():
    assert PUBLIC_PATHS == {"/health", "/login"}
    assert anonymous.get("/health").status_code == 200


# ── What each role can do ────────────────────────────────────────────────────

ACTIONS = [
    (f"/resources/{VOLUME}/quarantine", {}),
    (f"/resources/{SERVER}/stop", {}),
    (f"/resources/{VOLUME}/rollback", {"reason": "x"}),
    (f"/resources/{VOLUME}/owner/confirm", {"confirmed": True}),
]
ADMIN_ONLY = [("GET", "/users"), ("POST", "/users"), ("PATCH", "/users/1"), ("POST", "/users/1/reset-password"), ("GET", "/activity")]


@pytest.mark.parametrize("path, body", ACTIONS)
def test_viewer_can_look_but_not_change_anything(path, body):
    viewer = signed_in_client(Role.VIEWER)
    assert viewer.get(f"/resources/{VOLUME}/verdict").status_code == 200
    refused = viewer.post(path, json=body)
    assert refused.status_code == 403 and "'approver' role" in refused.json()["detail"]
    assert viewer.get(f"/resources/{VOLUME}/audit").json()["quarantine_workflows"] == []


@pytest.mark.parametrize("path, body", ACTIONS)
@pytest.mark.parametrize("role", [Role.APPROVER, Role.ADMIN])
def test_approver_and_admin_get_past_the_role_check(role, path, body):
    assert signed_in_client(role).post(path, json=body).status_code not in (401, 403)


@pytest.mark.parametrize("method, path", ADMIN_ONLY)
def test_only_admins_manage_users(method, path):
    body = {"email": "new@example.com", "name": "New", "role": "admin"}
    for role in (Role.VIEWER, Role.APPROVER):
        assert signed_in_client(role).request(method, path, json=body).status_code == 403


def test_rules_hold_below_the_api_too(db):
    approver = _user(db, make_user(Role.APPROVER))
    for call in (
        lambda: accounts.list_users(db, approver),
        lambda: accounts.recent_activity(db, approver),
        lambda: accounts.add_user(db, approver, "x@example.com", "X", Role.ADMIN),
        lambda: accounts.reset_password(db, approver, approver),
        lambda: accounts.update_user(db, approver, approver, role=Role.ADMIN),
    ):
        with pytest.raises(NotAllowed):
            call()


# ── Signing in ───────────────────────────────────────────────────────────────

def test_sign_in_use_and_sign_out(db):
    email = make_user()
    answer = _login(f"  {email.upper()} ").json()
    client = TestClient(app, headers={"Authorization": f"Bearer {answer['token']}"})
    me = client.get("/me").json()
    assert me["email"] == email and not any("password_hash" in key for key in me)
    assert client.post("/logout").status_code == 200
    assert client.get("/me").status_code == 401


def test_wrong_password_and_unknown_email_get_the_same_answer():
    wrong, unknown = _login(make_user(), "wrong password here"), _login("nobody@example.com")
    assert wrong.status_code == unknown.status_code == 401
    assert wrong.json() == unknown.json()


def test_account_locks_after_wrong_passwords_and_opens_again(db):
    email = make_user()
    for _ in range(accounts.MAX_WRONG_PASSWORDS):
        assert _login(email, "wrong password here").status_code == 401
    assert _login(email).status_code == 401, "locked, so even the right password is refused"
    user = _user(db, email)
    user.locked_until -= accounts.LOCK_TIME
    db.commit()
    assert _login(email).status_code == 200
    assert _user(db, email).wrong_passwords == 0


def test_guesses_sent_at_the_same_moment_are_counted_first(db):
    email = make_user()
    _user(db, email).wrong_passwords = accounts.MAX_WRONG_PASSWORDS
    db.commit()
    assert _login(email).status_code == 401
    assert _user(db, email).locked_until, "locked for a while, never forever"


def test_session_expires(db):
    client = signed_in_client(email=(email := make_user()))
    assert client.get("/me").status_code == 200
    db.query(DBSignIn).filter(DBSignIn.user_id == _user(db, email).id).one().expires_at -= accounts.SESSION_LENGTH + timedelta(seconds=1)
    db.commit()
    assert client.get("/me").status_code == 401


def test_database_holds_no_usable_secrets(db):
    email = make_user()
    token = _login(email).json()["token"]
    assert PASSWORD not in _user(db, email).password_hash
    assert db.get(DBSignIn, token) is None
    assert accounts.hash_password(PASSWORD) != accounts.hash_password(PASSWORD), "every hash has its own salt"


# ── Passwords and managing users ─────────────────────────────────────────────

def test_new_user_must_choose_a_password_first():
    admin = signed_in_client(Role.ADMIN)
    email = make_user().replace("approver", "new")
    created = admin.post("/users", json={"email": email, "name": "New", "role": "approver"})
    temporary = created.json()["temporary_password"]
    assert created.status_code == 201 and "password_hash" not in created.text
    new = TestClient(app, headers={"Authorization": f"Bearer {_login(email, temporary).json()['token']}"})
    assert new.get("/resources").status_code == 403
    assert new.post("/me/password", json={"current_password": temporary, "new_password": "short"}).status_code == 400
    assert new.post("/me/password", json={"current_password": "wrong", "new_password": PASSWORD}).status_code == 400
    assert new.post("/me/password", json={"current_password": temporary, "new_password": PASSWORD}).status_code == 200
    assert new.get("/resources").status_code == 200
    assert _login(email, temporary).status_code == 401 and _login(email).status_code == 200


def test_changing_the_password_ends_other_sessions():
    email = make_user()
    here, elsewhere = signed_in_client(email=email), signed_in_client(email=email)
    here.post("/me/password", json={"current_password": PASSWORD, "new_password": "another long password"})
    assert here.get("/me").status_code == 200
    assert elsewhere.get("/me").status_code == 401


@pytest.mark.parametrize("password", ["short", "a" * 20, "ababababababababab", "me@example.com me@example.com", "x1y2z3" * 30])
def test_weak_passwords_are_refused(password):
    with pytest.raises(AccountError):
        accounts.check_new_password(password, "me@example.com")


def test_role_and_account_changes_work_at_once(db):
    admin, email = signed_in_client(Role.ADMIN), make_user(Role.APPROVER)
    client, user_id = signed_in_client(email=email), _user(db, email).id
    assert admin.patch(f"/users/{user_id}", json={"role": "viewer"}).json()["role"] == "viewer"
    assert client.post(f"/resources/{VOLUME}/quarantine", json={}).status_code == 403
    admin.patch(f"/users/{user_id}", json={"is_active": False})
    assert client.get("/me").status_code == 401
    assert _login(email).status_code == 401
    admin.patch(f"/users/{user_id}", json={"is_active": True})
    assert client.get("/me").status_code == 401, "old sessions stay closed"
    assert _login(email).status_code == 200


def test_reset_password_signs_the_user_out(db):
    admin, email = signed_in_client(Role.ADMIN), make_user()
    client = signed_in_client(email=email)
    temporary = admin.post(f"/users/{_user(db, email).id}/reset-password").json()["temporary_password"]
    assert client.get("/me").status_code == 401
    assert _login(email).status_code == 401 and _login(email, temporary).status_code == 200


def test_admin_mistakes_are_refused(db):
    email = make_user(Role.ADMIN)
    admin, user_id = signed_in_client(email=email), _user(db, email).id
    assert admin.patch(f"/users/{user_id}", json={"role": "viewer"}).status_code == 400
    assert admin.patch(f"/users/{user_id}", json={"is_active": False}).status_code == 400
    assert admin.post("/users", json={"email": email, "name": "Twice"}).status_code == 400
    assert admin.post("/users", json={"email": "not-an-email", "name": "X"}).status_code == 400
    assert admin.post("/users", json={"email": "x@example.com", "name": "X", "role": "boss"}).status_code == 422
    assert admin.patch("/users/999999", json={}).status_code == 404


def test_decisions_are_logged_with_the_real_person():
    email = make_user()
    client = signed_in_client(email=email)
    client.post(f"/resources/{SERVER}/quarantine", json={})
    client.post(f"/resources/{SERVER}/stop", json={})
    client.post(f"/resources/{SERVER}/rollback", json={"reason": "needed"})
    client.post(f"/resources/{SERVER}/owner/confirm", json={"confirmed": False, "corrected_owner": "Data Team"})
    log = [a["action"] for a in signed_in_client(Role.ADMIN).get("/activity").json() if a["who"] == email]
    assert log == ["answered owner question", "rolled back", "stopped server", "started quarantine"]
    workflow = client.get(f"/resources/{SERVER}/audit").json()["quarantine_workflows"][0]
    assert any(f"Stop approved by {email}" in line for line in workflow["logs"])
    assert any(f"ROLLBACK TRIGGERED by {email}" in line for line in workflow["logs"])


# ── Command line, AI agent and dashboard ─────────────────────────────────────

def test_first_admin_from_the_command_line(db, monkeypatch, capsys):
    email = make_user().replace("approver", "first")
    monkeypatch.setattr(sys, "argv", ["manage", "add-admin", "--email", email, "--name", "First"])
    assert manage.main() == 0
    assert manage.main() == 1, "an email can be used only once"
    assert _user(db, email).role == "admin" and _user(db, email).must_change_password
    monkeypatch.setattr(sys, "argv", ["manage", "reset-password", "--email", email])
    capsys.readouterr()
    assert manage.main() == 0
    password = capsys.readouterr().out.split("Temporary password: ")[1].split()[0]
    assert _login(email, password).status_code == 200


def test_ai_agent_gets_only_read_tools():
    config = yaml.safe_load((PROJECT_ROOT / "agent" / "agent-orchestration.yaml").read_text(encoding="utf-8"))
    names = {tool["name"] for tool in config["tools"]}
    assert all(callable(getattr(tools, name, None)) for name in names)
    assert not names & {"start_safe_quarantine", "stop_quarantined_server", "rollback_quarantine"}


def test_actions_from_the_dashboard_need_a_session():
    assert tools.start_safe_quarantine("wrong", VOLUME) == {"detail": "Sign in first."}
    assert "role" in tools.start_safe_quarantine(token_for(make_user(Role.VIEWER)), VOLUME)["detail"]
    assert tools.start_safe_quarantine(token_for(make_user()), VOLUME)["status"] == "watching"


def _dashboard():
    return AppTest.from_file(str(PROJECT_ROOT / "ui" / "app.py"), default_timeout=30)


def test_dashboard_shows_nothing_before_sign_in():
    screen = _dashboard().run()
    assert not screen.exception
    assert [t.label for t in screen.text_input] == ["Email", "Password"]
    assert not screen.dataframe and not screen.metric and not screen.sidebar.radio


def test_dashboard_sign_in_and_viewer_limits(db):
    email = make_user(Role.VIEWER)
    screen = _dashboard().run()
    screen.text_input[0].input(email)
    screen.text_input[1].input(PASSWORD)
    screen.button[0].click().run()
    screen.sidebar.radio[1].set_value("Seed Sandbox Data").run()
    assert not screen.exception
    assert screen.sidebar.radio[0].options == ["Resources", "My Password"], "no Users page for a viewer"
    locked = {b.label: b.disabled for b in screen.button}
    assert locked["✅ Confirm Correct Owner"] and locked["🚨 Roll Back Quarantine Immediately"]
    assert next(v for k, v in locked.items() if "Cut Network" in k or "Start Reversible" in k)
    next(b for b in screen.button if b.label == "✅ Confirm Correct Owner").click().run()
    assert db.query(DBActivity).filter(DBActivity.who == email, DBActivity.action != "signed in").count() == 0
    next(b for b in screen.button if b.label == "Sign Out").click().run()
    assert [t.label for t in screen.text_input] == ["Email", "Password"]
