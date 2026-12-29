"""Sign-in for the API: who is calling, what their role allows, and the account routes."""

from datetime import datetime
from typing import List, Optional

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy.orm import Session

from auth import accounts
from auth.accounts import AccountError, NotAllowed, Role
from db.database import get_db
from db.models_db import DBUser

# Everything else needs a signed-in user, including routes added later.
PUBLIC_PATHS = {"/health", "/login"}
# What someone with a temporary password can do before choosing their own.
NEW_USER_PATHS = {"/me", "/me/password", "/logout"}

bearer = HTTPBearer(auto_error=False, description="The token returned by POST /login")


def signed_in_user(
    request: Request,
    credentials: Optional[HTTPAuthorizationCredentials] = Depends(bearer),
    db: Session = Depends(get_db),
) -> Optional[DBUser]:
    """Applied to the whole app. Refuses every request without a valid session, except PUBLIC_PATHS."""
    path = request.url.path
    if path in PUBLIC_PATHS:
        return None
    user = accounts.user_for_token(db, credentials.credentials if credentials else None)
    if not user:
        raise HTTPException(401, "Sign in first.", headers={"WWW-Authenticate": "Bearer"})
    if user.must_change_password and path not in NEW_USER_PATHS:
        raise HTTPException(403, "Choose your own password first (POST /me/password).")
    return user


def _needs(role: Role):
    def check(user: DBUser = Depends(signed_in_user)) -> DBUser:
        try:
            accounts.require(user, role)
        except NotAllowed as e:
            raise HTTPException(403, str(e))
        return user
    return check


approver = _needs(Role.APPROVER)
admin = _needs(Role.ADMIN)

router = APIRouter(tags=["Accounts"])


class LoginRequest(BaseModel):
    email: str = Field(..., max_length=254)
    password: str = Field(..., max_length=1000)


class PasswordChange(BaseModel):
    current_password: str = Field(..., max_length=1000)
    new_password: str = Field(..., max_length=1000)


class NewUser(BaseModel):
    email: str
    name: str
    role: Role = Role.VIEWER


class UserUpdate(BaseModel):
    role: Optional[Role] = None
    is_active: Optional[bool] = None


class UserOut(BaseModel):
    """A user as shown to others. Never contains the password hash."""
    model_config = ConfigDict(from_attributes=True)
    id: int
    email: str
    name: str
    role: Role
    is_active: bool
    must_change_password: bool
    last_sign_in_at: Optional[datetime]


class ActivityOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    at: datetime
    who: str
    action: str
    detail: str


def _user_or_404(db: Session, user_id: int) -> DBUser:
    user = db.get(DBUser, user_id)
    if not user:
        raise HTTPException(404, "User not found")
    return user


@router.post("/login")
def login(payload: LoginRequest, db: Session = Depends(get_db)):
    """Sign in. Send the returned token with every request as "Authorization: Bearer <token>"."""
    token = accounts.sign_in(db, payload.email, payload.password)
    if not token:
        raise HTTPException(401, "Wrong email or password, or the account is locked for a few minutes.")
    return {"token": token, "expires_in_seconds": int(accounts.SESSION_LENGTH.total_seconds())}


@router.post("/logout")
def logout(credentials: HTTPAuthorizationCredentials = Depends(bearer), db: Session = Depends(get_db)):
    accounts.sign_out(db, credentials.credentials)
    return {"status": "signed out"}


@router.get("/me", response_model=UserOut)
def me(user: DBUser = Depends(signed_in_user)):
    return user


@router.post("/me/password")
def change_my_password(
    payload: PasswordChange,
    user: DBUser = Depends(signed_in_user),
    credentials: HTTPAuthorizationCredentials = Depends(bearer),
    db: Session = Depends(get_db),
):
    try:
        accounts.change_password(db, user, payload.current_password, payload.new_password, credentials.credentials)
    except AccountError as e:
        raise HTTPException(400, str(e))
    return {"status": "password changed"}


@router.get("/users", response_model=List[UserOut])
def list_users(user: DBUser = Depends(admin), db: Session = Depends(get_db)):
    return accounts.list_users(db, user)


@router.post("/users", status_code=201)
def add_user(payload: NewUser, user: DBUser = Depends(admin), db: Session = Depends(get_db)):
    """Add a user. The temporary password is returned once and cannot be read again."""
    try:
        new_user, password = accounts.add_user(db, user, payload.email, payload.name, payload.role)
    except AccountError as e:
        raise HTTPException(400, str(e))
    return {"user": UserOut.model_validate(new_user), "temporary_password": password}


@router.patch("/users/{user_id}", response_model=UserOut)
def update_user(user_id: int, payload: UserUpdate, user: DBUser = Depends(admin), db: Session = Depends(get_db)):
    target = _user_or_404(db, user_id)
    try:
        accounts.update_user(db, user, target, payload.role, payload.is_active)
    except AccountError as e:
        raise HTTPException(400, str(e))
    return target


@router.post("/users/{user_id}/reset-password")
def reset_password(user_id: int, user: DBUser = Depends(admin), db: Session = Depends(get_db)):
    return {"temporary_password": accounts.reset_password(db, user, _user_or_404(db, user_id))}


@router.get("/activity", response_model=List[ActivityOut])
def activity(limit: int = Query(200, ge=1, le=1000), user: DBUser = Depends(admin), db: Session = Depends(get_db)):
    """Who did what: sign-ins, account changes and every quarantine decision."""
    return accounts.recent_activity(db, user, limit)
