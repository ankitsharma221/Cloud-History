"""Command line for accounts, run on the server itself.

    python -m auth.manage add-admin        create an admin, for example the first one
    python -m auth.manage reset-password   give someone a new temporary password
"""

import argparse
import sys

from auth import accounts
from db.database import SessionLocal, init_db


def main() -> int:
    parser = argparse.ArgumentParser(prog="python -m auth.manage", description="Manage dashboard accounts.")
    parser.add_argument("command", choices=["add-admin", "reset-password"])
    parser.add_argument("--email")
    parser.add_argument("--name")
    args = parser.parse_args()

    init_db()
    db = SessionLocal()
    try:
        email = args.email or input("Email: ")
        if args.command == "add-admin":
            _, password = accounts.add_user(db, None, email, args.name or input("Name: "), accounts.Role.ADMIN)
        else:
            user = accounts.find_user(db, email)
            if not user:
                raise accounts.AccountError(f"{email} has no account.")
            password = accounts.reset_password(db, None, user)
    except accounts.AccountError as e:
        print(f"Error: {e}", file=sys.stderr)
        return 1
    finally:
        db.close()

    print(f"\nEmail:              {email.strip().lower()}")
    print(f"Temporary password: {password}")
    print("\nSign in to the dashboard with it. You will choose your own password there.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
