import os

from email_validator import validate_email
from sqlalchemy import or_, select

from .auth import HASHER, Registration
from .db import User, database_url, make_engine, record, session_factory


def main():
    fields = {
        key: os.environ[f"ADG_ADMIN_{key.upper()}"]
        for key in ("full_name", "username", "email", "password")
    }
    fields["email"] = validate_email(fields["email"], check_deliverability=False).normalized
    body = Registration(**fields, confirm_password=fields["password"], terms=True)
    username, email = body.username.lower(), body.email.lower()
    factory = session_factory(make_engine(database_url()))
    with factory.begin() as db:
        existing = list(
            db.scalars(select(User).where(or_(User.username == username, User.email == email)))
        )
        if existing:
            if len(existing) != 1 or not (
                existing[0].role == "SUPER_ADMIN"
                and existing[0].email == email
                and existing[0].username == username
                and not existing[0].blocked
            ):
                raise SystemExit("Bootstrap identity conflicts with an existing account")
            print("Administrator already exists.")
            return
        user = User(
            full_name=body.full_name,
            username=username,
            email=email,
            password_hash=HASHER.hash(body.password),
            role="SUPER_ADMIN",
            verified=True,
        )
        db.add(user)
        db.flush()
        record(db, user.id, "admin.bootstrapped", user.id)
    print("Administrator created.")


if __name__ == "__main__":
    try:
        main()
    except (KeyError, ValueError):
        raise SystemExit(
            "Set valid ADG_ADMIN_FULL_NAME, USERNAME, EMAIL and PASSWORD values."
        ) from None
