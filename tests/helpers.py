"""Signed-in API clients for tests."""

import uuid

from fastapi.testclient import TestClient

from api.main import app
from auth import accounts
from auth.accounts import Role
from db.database import SessionLocal
from db.models_db import DBUser

PASSWORD = "correct horse battery"
PASSWORD_HASH = accounts.hash_password(PASSWORD)  # Slow on purpose, so computed once


def make_user(role=Role.APPROVER, email=None):
    """Add a user who has already chosen a password. Returns the email."""
    db = SessionLocal()
    try:
        email = email or f"{role.value}-{uuid.uuid4().hex[:8]}@example.com"
        user, _ = accounts.add_user(db, None, email, role.value.title(), role)
        user.password_hash, user.must_change_password = PASSWORD_HASH, False
        db.commit()
        return email
    finally:
        db.close()


def token_for(email):
    db = SessionLocal()
    try:
        return accounts.start_session(db, db.query(DBUser).filter(DBUser.email == email).one())
    finally:
        db.close()


def signed_in_client(role=Role.APPROVER, email=None):
    token = token_for(email or make_user(role))
    return TestClient(app, headers={"Authorization": f"Bearer {token}"})
