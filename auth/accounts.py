"""Accounts, roles and sign-in, shared by the API, the dashboard and the command line.

Every rule is enforced here, on the server. Passwords are stored only as scrypt hashes and session
tokens only as SHA-256 hashes, so a leaked database gives nobody a working login.
"""

import hashlib
import hmac
import re
import secrets
from datetime import datetime, timedelta, timezone
from enum import Enum
from functools import lru_cache
from typing import List, Optional, Tuple

from sqlalchemy.orm import Session

from db.models_db import DBActivity, DBSignIn, DBUser

SESSION_LENGTH = timedelta(hours=8)
MAX_WRONG_PASSWORDS = 5
LOCK_TIME = timedelta(minutes=15)
MIN_PASSWORD_LENGTH = 15
MAX_PASSWORD_LENGTH = 128

# One of the scrypt settings recommended by the OWASP password storage cheat sheet.
SCRYPT = {"n": 2**14, "r": 8, "p": 5}

COMMAND_LINE = "command line"


class Role(str, Enum):
    VIEWER = "viewer"
    APPROVER = "approver"
    ADMIN = "admin"


# Each role can do everything the roles before it can.
ROLE_ORDER = [Role.VIEWER, Role.APPROVER, Role.ADMIN]
ROLE_HELP = {
    Role.VIEWER: "Can see everything and check who is knocking. Cannot change anything.",
    Role.APPROVER: "Can also confirm owners, cut a server's network, stop it and undo it.",
    Role.ADMIN: "Can also add users, change roles and see the activity log.",
}


class AccountError(Exception):
    """The request cannot be done. The message is safe to show to the user."""


class NotAllowed(AccountError):
    """The user's role does not allow this."""


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _utc(value: datetime) -> datetime:
    """SQLite returns times without a time zone. They are always stored as UTC."""
    return value if value.tzinfo else value.replace(tzinfo=timezone.utc)


# ── Passwords ────────────────────────────────────────────────────────────────

def _scrypt(password: str, salt: bytes) -> bytes:
    return hashlib.scrypt(password.encode("utf-8"), salt=salt, **SCRYPT)


def hash_password(password: str) -> str:
    salt = secrets.token_bytes(16)
    return f"{salt.hex()}${_scrypt(password, salt).hex()}"


def _password_matches(password: str, stored: str) -> bool:
    salt, expected = stored.split("$")
    return hmac.compare_digest(_scrypt(password, bytes.fromhex(salt)), bytes.fromhex(expected))


@lru_cache(maxsize=1)
def _nobodys_hash() -> str:
    """Checked when an account does not exist, so the answer takes equally long."""
    return hash_password(secrets.token_hex(16))


def check_new_password(password: str, email: str) -> None:
    """Length matters most, so there are no rules about symbols or capital letters."""
    if len(password) < MIN_PASSWORD_LENGTH:
        raise AccountError(f"Use at least {MIN_PASSWORD_LENGTH} characters. A short sentence works well.")
    if len(password) > MAX_PASSWORD_LENGTH:
        raise AccountError(f"Use at most {MAX_PASSWORD_LENGTH} characters.")
    if len(set(password.lower())) < 6 or email.lower() in password.lower():
        raise AccountError("This password is too easy to guess. Choose a different one.")


# ── Activity log ─────────────────────────────────────────────────────────────

def record(db: Session, who: str, action: str, detail: str = "") -> None:
    """Add a line to the activity log. The caller commits."""
    db.add(DBActivity(at=_now(), who=who, action=action, detail=detail))


def recent_activity(db: Session, actor: DBUser, limit: int = 200) -> List[DBActivity]:
    require(actor, Role.ADMIN)
    return db.query(DBActivity).order_by(DBActivity.id.desc()).limit(limit).all()


# ── Roles ────────────────────────────────────────────────────────────────────

def allows(user: DBUser, role: Role) -> bool:
    return ROLE_ORDER.index(Role(user.role)) >= ROLE_ORDER.index(role)


def require(user: DBUser, role: Role) -> None:
    if not allows(user, role):
        raise NotAllowed(f"You need the '{role.value}' role for this. Your role is '{user.role}'.")


# ── Signing in and out ───────────────────────────────────────────────────────

def find_user(db: Session, email: str) -> Optional[DBUser]:
    return db.query(DBUser).filter(DBUser.email == email.strip().lower()).first()


def start_session(db: Session, user: DBUser) -> str:
    """Create a session and return its token. Only a hash of the token is stored."""
    now = _now()
    db.query(DBSignIn).filter(DBSignIn.expires_at < now).delete()
    token = secrets.token_urlsafe(32)
    db.add(DBSignIn(token_hash=_token_hash(token), user_id=user.id, expires_at=now + SESSION_LENGTH))
    db.commit()
    return token


def _token_hash(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def sign_in(db: Session, email: str, password: str) -> Optional[str]:
    """Return a session token, or None. The caller never learns which part was wrong."""
    password = password[:MAX_PASSWORD_LENGTH + 1]
    user = find_user(db, email)
    now = _now()
    if user and user.locked_until and _utc(user.locked_until) <= now:
        user.locked_until, user.wrong_passwords = None, 0
        db.commit()  # Saved now, because the counter below is increased inside the database.
    if not user or not user.is_active or user.locked_until:
        _password_matches(password, _nobodys_hash())
        return None

    # Counted before the password is checked, so many guesses at the same moment cannot slip through.
    user.wrong_passwords = DBUser.wrong_passwords + 1
    db.commit()
    db.refresh(user)
    attempt = user.wrong_passwords
    if attempt > MAX_WRONG_PASSWORDS:
        user.locked_until = now + LOCK_TIME
        db.commit()
        return None
    if not _password_matches(password, user.password_hash):
        record(db, user.email, "wrong password")
        if attempt == MAX_WRONG_PASSWORDS:
            user.locked_until = now + LOCK_TIME
            record(db, user.email, "account locked", f"{MAX_WRONG_PASSWORDS} wrong passwords")
        db.commit()
        return None

    user.wrong_passwords, user.last_sign_in_at = 0, now
    record(db, user.email, "signed in")
    return start_session(db, user)


def user_for_token(db: Session, token: Optional[str]) -> Optional[DBUser]:
    """The active user behind a session token, or None if it is wrong, expired or signed out."""
    if not token:
        return None
    session = db.query(DBSignIn).filter(DBSignIn.token_hash == _token_hash(token)).first()
    if not session or _utc(session.expires_at) <= _now():
        return None
    user = db.get(DBUser, session.user_id)
    return user if user and user.is_active else None


def sign_out(db: Session, token: str) -> None:
    user = user_for_token(db, token)
    if user:
        record(db, user.email, "signed out")
    db.query(DBSignIn).filter(DBSignIn.token_hash == _token_hash(token)).delete()
    db.commit()


def _end_sessions(db: Session, user: DBUser, keep_token: Optional[str] = None) -> None:
    sessions = db.query(DBSignIn).filter(DBSignIn.user_id == user.id)
    if keep_token:
        sessions = sessions.filter(DBSignIn.token_hash != _token_hash(keep_token))
    sessions.delete()


def change_password(db: Session, user: DBUser, current: str, new: str, token: str) -> None:
    """Change your own password. Signs you out everywhere else."""
    if not _password_matches(current[:MAX_PASSWORD_LENGTH + 1], user.password_hash):
        raise AccountError("Your current password is not right.")
    if new == current:
        raise AccountError("Choose a password you are not using now.")
    check_new_password(new, user.email)
    user.password_hash, user.must_change_password = hash_password(new), False
    _end_sessions(db, user, keep_token=token)
    record(db, user.email, "changed password")
    db.commit()


# ── Managing users ───────────────────────────────────────────────────────────

def list_users(db: Session, actor: DBUser) -> List[DBUser]:
    require(actor, Role.ADMIN)
    return db.query(DBUser).order_by(DBUser.email).all()


def _authorise(actor: Optional[DBUser]) -> str:
    """Admins may manage users. No actor means the command line on the server itself."""
    if actor is None:
        return COMMAND_LINE
    require(actor, Role.ADMIN)
    return actor.email


def add_user(db: Session, actor: Optional[DBUser], email: str, name: str, role: Role) -> Tuple[DBUser, str]:
    """Add a user and return a temporary password. It is shown once and must be changed at first sign-in."""
    who = _authorise(actor)
    email, name = email.strip().lower(), name.strip()
    if not re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", email) or len(email) > 254:
        raise AccountError("Enter a valid email address.")
    if not name or len(name) > 120:
        raise AccountError("Enter a name of at most 120 characters.")
    if find_user(db, email):
        raise AccountError(f"{email} already has an account.")
    temporary = secrets.token_urlsafe(12)
    user = DBUser(
        email=email, name=name, role=Role(role).value, password_hash=hash_password(temporary),
        must_change_password=True,
    )
    db.add(user)
    record(db, who, "added user", f"{email} as {user.role}")
    db.commit()
    return user, temporary


def reset_password(db: Session, actor: Optional[DBUser], user: DBUser) -> str:
    """Give a user a new temporary password, unlock the account and sign it out everywhere."""
    who = _authorise(actor)
    temporary = secrets.token_urlsafe(12)
    user.password_hash, user.must_change_password = hash_password(temporary), True
    user.wrong_passwords, user.locked_until = 0, None
    _end_sessions(db, user)
    record(db, who, "reset password", user.email)
    db.commit()
    return temporary


def update_user(
    db: Session, actor: DBUser, user: DBUser, role: Optional[Role] = None, is_active: Optional[bool] = None,
) -> None:
    """Change a role or turn an account on or off. Works at once, also for people who are signed in."""
    who = _authorise(actor)
    if user.id == actor.id:
        # This also guarantees that at least one admin is always left.
        raise AccountError("You cannot change your own role or turn off your own account. Ask another admin.")
    if role is not None and Role(role).value != user.role:
        record(db, who, "changed role", f"{user.email}: {user.role} to {Role(role).value}")
        user.role = Role(role).value
    if is_active is not None and is_active != user.is_active:
        record(db, who, "turned account on" if is_active else "turned account off", user.email)
        user.is_active = is_active
        if not is_active:
            _end_sessions(db, user)
    db.commit()
