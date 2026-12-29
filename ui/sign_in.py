"""Sign-in, password and user management screens of the dashboard."""

import pandas as pd
import streamlit as st

from auth import accounts
from auth.accounts import AccountError, Role
from db.models_db import DBUser

ROLE_LABELS = {Role.VIEWER: "👁️ Viewer", Role.APPROVER: "✍️ Approver", Role.ADMIN: "🔑 Admin"}


def _start_over(message: str = "") -> None:
    """Forget everything on this screen, so nothing carries over to the next person."""
    st.session_state.clear()
    if message:
        st.session_state["sign_in_message"] = message
    st.rerun()


def require_sign_in(db) -> DBUser:
    """Return the signed-in user, or show the sign-in screen and stop. Nothing is loaded before this."""
    token = st.session_state.get("token")
    if token:
        user = accounts.user_for_token(db, token)
        if not user:
            _start_over("Your session has ended. Please sign in again.")
        if user.must_change_password:
            _centered(lambda: _password_form(db, user, first_time=True))
            st.stop()
        return user
    _centered(lambda: _sign_in_form(db))
    st.stop()


def _centered(show) -> None:
    with st.columns([1, 1.4, 1])[1]:
        st.markdown("## 🔍 Cloud Resource Archaeologist")
        show()


def _sign_in_form(db) -> None:
    if not db.query(DBUser).first():
        st.info("There are no accounts yet. Create the first admin on the server, then come back here:")
        st.code("python -m auth.manage add-admin", language="bash")
        return
    message = st.session_state.pop("sign_in_message", None)
    if message:
        st.info(message)
    with st.form("sign_in"):
        email = st.text_input("Email", autocomplete="username")
        password = st.text_input("Password", type="password", autocomplete="current-password")
        submitted = st.form_submit_button("Sign In", type="primary", use_container_width=True)
    if submitted:
        token = accounts.sign_in(db, email, password)
        if token:
            st.session_state["token"] = token
            st.rerun()
        st.error("Wrong email or password, or the account is locked for a few minutes.")
    st.caption("Forgot your password? Ask your admin for a new one.")


def _password_form(db, user: DBUser, first_time: bool = False) -> None:
    if first_time:
        st.markdown(f"**Welcome, {user.name}.** Choose your own password to continue.")
    with st.form("change_password", clear_on_submit=True):
        current = st.text_input(
            "Temporary password" if first_time else "Current password", type="password", autocomplete="current-password")
        new = st.text_input(
            "New password", type="password", autocomplete="new-password",
            help=f"At least {accounts.MIN_PASSWORD_LENGTH} characters. A short sentence works well.")
        again = st.text_input("New password again", type="password", autocomplete="new-password")
        submitted = st.form_submit_button("Save Password", type="primary", use_container_width=True)
    if not submitted:
        return
    if new != again:
        st.error("The two new passwords are not the same.")
        return
    try:
        accounts.change_password(db, user, current, new, st.session_state["token"])
    except AccountError as e:
        st.error(str(e))
        return
    if first_time:
        st.rerun()
    st.success("Password changed. You were signed out everywhere else.")


def account_sidebar(db, user: DBUser) -> str:
    """Show who is signed in. Returns the page to show."""
    st.sidebar.markdown(f"**{user.name}** · {ROLE_LABELS[Role(user.role)]}")
    st.sidebar.caption(user.email)
    if st.sidebar.button("Sign Out", use_container_width=True):
        accounts.sign_out(db, st.session_state["token"])
        _start_over("You are signed out.")
    pages = ["Resources", "My Password"]
    if accounts.allows(user, Role.ADMIN):
        pages.insert(1, "Users")
    page = st.sidebar.radio("Page", pages, key="page")
    st.sidebar.divider()
    return page


def password_page(db, user: DBUser) -> None:
    st.subheader("🔒 My Password")
    with st.columns([1, 1])[0]:
        _password_form(db, user)


def users_page(db, user: DBUser) -> None:
    """Add users, change roles and read the activity log. The accounts module checks the role again."""
    st.subheader("👥 Users")
    # Kept in session state because st.rerun() would otherwise erase it before anyone can read it.
    done = st.session_state.pop("users_message", None)
    if done:
        st.success(done["text"])
        if done.get("password"):
            st.code(done["password"], language="text")
            st.caption("This temporary password is shown only once. Send it to the person in a safe way.")

    people = accounts.list_users(db, user)
    st.dataframe(pd.DataFrame([{
        "Name": p.name,
        "Email": p.email,
        "Role": ROLE_LABELS[Role(p.role)],
        "Account": "On" if p.is_active else "Off",
        "Last Sign-In (UTC)": p.last_sign_in_at.strftime("%d %b %Y, %H:%M") if p.last_sign_in_at else "Never",
    } for p in people]), use_container_width=True, hide_index=True)

    left, right = st.columns(2)
    with left:
        st.markdown("##### ➕ Add a User")
        with st.form("add_user"):
            name = st.text_input("Name")
            email = st.text_input("Email")
            role = st.selectbox("Role", list(ROLE_LABELS), format_func=ROLE_LABELS.get)
            if st.form_submit_button("Add User", type="primary"):
                try:
                    _, password = accounts.add_user(db, user, email, name, role)
                except AccountError as e:
                    st.error(str(e))
                else:
                    _done(f"{email.strip().lower()} was added.", password)
        for each_role, label in ROLE_LABELS.items():
            st.caption(f"{label}: {accounts.ROLE_HELP[each_role]}")

    with right:
        st.markdown("##### ✏️ Change a User")
        others = [p for p in people if p.id != user.id]
        if not others:
            st.info("There are no other users yet.")
        else:
            _change_user(db, user, others)

    st.markdown("##### 📜 Activity")
    st.dataframe(pd.DataFrame([{
        "When (UTC)": a.at.strftime("%d %b %Y, %H:%M"), "Who": a.who, "What": a.action, "Details": a.detail,
    } for a in accounts.recent_activity(db, user)]), use_container_width=True, hide_index=True)


def _done(text: str, password: str = "") -> None:
    st.session_state["users_message"] = {"text": text, "password": password}
    st.rerun()


def _change_user(db, user: DBUser, others) -> None:
    by_email = {p.email: p for p in others}
    person = by_email[st.selectbox("User", list(by_email), format_func=lambda e: f"{by_email[e].name} ({e})")]
    role = st.selectbox(
        "New role", list(ROLE_LABELS), index=list(ROLE_LABELS).index(Role(person.role)),
        format_func=ROLE_LABELS.get, key=f"role_{person.id}_{person.role}",
    )
    save, switch, reset = st.columns(3)
    try:
        if save.button("Save Role", disabled=role.value == person.role, use_container_width=True):
            accounts.update_user(db, user, person, role=role)
            _done(f"{person.email} is now {role.value}.")
        if switch.button("Turn Off" if person.is_active else "Turn On", use_container_width=True):
            accounts.update_user(db, user, person, is_active=not person.is_active)
            _done(f"The account of {person.email} is now {'on' if person.is_active else 'off'}.")
        if reset.button("Reset Password", use_container_width=True):
            _done(f"{person.email} has a new temporary password.", accounts.reset_password(db, user, person))
    except AccountError as e:
        st.error(str(e))
