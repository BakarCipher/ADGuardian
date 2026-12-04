import hashlib
import os
import secrets
import smtplib
import ssl
from collections import OrderedDict, deque
from email.message import EmailMessage
from pathlib import Path
from threading import Lock
from time import monotonic
from typing import Annotated
from urllib.parse import urlencode

from argon2 import PasswordHasher
from argon2.exceptions import VerificationError
from fastapi import APIRouter, Depends, HTTPException, Request, Response
from pydantic import EmailStr, Field, StringConstraints
from sqlalchemy import delete, or_, select
from sqlalchemy.exc import IntegrityError

from .db import Session, Token, User, now, record
from .directory import Strict

router = APIRouter(prefix="/api/auth")
PASSWORD = Annotated[str, StringConstraints(strip_whitespace=False, min_length=12, max_length=128)]
HASHER = PasswordHasher()
DUMMY_HASH = HASHER.hash(secrets.token_urlsafe(32))
SESSION_SECONDS = 8 * 3600


def digest(value):
    return hashlib.sha256(value.encode()).hexdigest()


def verify(encoded, password):
    try:
        return HASHER.verify(encoded, password)
    except VerificationError:
        return False


def db_session(request: Request):
    with request.app.state.db() as db:
        yield db


def origin(request: Request):
    expected = request.app.state.origin
    if request.headers.get("origin") != expected:
        raise HTTPException(403, "Untrusted request origin")


class RateLimit:
    def __init__(self):
        self.entries = OrderedDict()
        self.lock = Lock()

    def check(self, key, limit, seconds=600):
        current = monotonic()
        with self.lock:
            attempts = self.entries.setdefault(key, deque())
            self.entries.move_to_end(key)
            if len(self.entries) > 10000:
                self.entries.popitem(last=False)
            while attempts and attempts[0] <= current - seconds:
                attempts.popleft()
            if len(attempts) >= limit:
                raise HTTPException(429, "Too many attempts. Try again later.")
            attempts.append(current)


def limit(request, route, count, identity=""):
    limiter = request.app.state.limiter
    limiter.check((route, request.client.host if request.client else ""), count)
    if identity:
        limiter.check((route, "identity", digest(identity)), 10)


def public_user(user):
    return {
        key: getattr(user, key)
        for key in ("id", "full_name", "username", "email", "role", "verified", "blocked")
    }


def session_user(request, db):
    raw = request.cookies.get("adg_session")
    session = db.get(Session, digest(raw)) if raw and len(raw) <= 128 else None
    user = db.get(User, session.user_id) if session and session.expires_at > now() else None
    if not user or not user.verified or user.blocked:
        raise HTTPException(401, "Sign in to continue")
    return session, user


def signed_in(request: Request, db=Depends(db_session)):
    return session_user(request, db)[1]


def writable(request: Request, db=Depends(db_session)):
    origin(request)
    session, user = session_user(request, db)
    token = request.headers.get("x-csrf-token", "")
    if not secrets.compare_digest(session.csrf.encode(), token.encode()):
        raise HTTPException(403, "Invalid CSRF token")
    return user


def revoke(db, user_id):
    db.execute(delete(Session).where(Session.user_id == user_id))


class Registration(Strict):
    full_name: str = Field(min_length=2, max_length=120)
    username: str = Field(pattern=r"^[a-zA-Z0-9_.-]{3,40}$")
    email: EmailStr
    password: PASSWORD
    confirm_password: PASSWORD
    terms: bool


class Login(Strict):
    identity: str = Field(min_length=1, max_length=254)
    password: Annotated[
        str, StringConstraints(strip_whitespace=False, min_length=1, max_length=128)
    ]


class EmailInput(Strict):
    email: EmailStr


class TokenInput(Strict):
    token: str = Field(min_length=32, max_length=128)


class Reset(TokenInput):
    password: PASSWORD


class Profile(Strict):
    full_name: str = Field(min_length=2, max_length=120)


def issue(db, user, purpose):
    raw = secrets.token_urlsafe(32)
    db.execute(delete(Token).where(Token.user_id == user.id, Token.purpose == purpose))
    db.add(Token(digest=digest(raw), purpose=purpose, user_id=user.id, expires_at=now() + 1800))
    return raw


def deliver(request, email, purpose, token):
    path = "/verify-email" if purpose == "verify" else "/reset-password"
    url = request.app.state.origin + path + "?" + urlencode({"token": token})
    smtp_host = os.getenv("ADG_SMTP_HOST")
    message = EmailMessage()
    message["From"] = os.getenv("ADG_SMTP_FROM", "adguardian@localhost")
    message["To"] = email
    message["Subject"] = (
        "ADGuardian account verification" if purpose == "verify" else "ADGuardian password reset"
    )
    message.set_content(f"Open this link within 30 minutes:\n\n{url}\n", cte="8bit")
    if smtp_host:
        with smtplib.SMTP(smtp_host, int(os.getenv("ADG_SMTP_PORT", "587")), timeout=8) as smtp:
            smtp.starttls(context=ssl.create_default_context())
            if os.getenv("ADG_SMTP_USER"):
                smtp.login(os.environ["ADG_SMTP_USER"], os.environ["ADG_SMTP_PASSWORD"])
            smtp.send_message(message)
    elif request.app.state.dev_mail:
        outbox = Path(request.app.state.dev_mail)
        outbox.mkdir(parents=True, exist_ok=True)
        with (outbox / f"{secrets.token_hex(16)}.eml").open("xb") as file:
            file.write(message.as_bytes())
    else:
        raise HTTPException(503, "Account email delivery is unavailable")


def send_token(request, db, user, purpose):
    raw = issue(db, user, purpose)
    try:
        deliver(request, user.email, purpose, raw)
    except (OSError, smtplib.SMTPException) as exc:
        raise HTTPException(503, "Account email delivery is unavailable") from exc


@router.post("/register", status_code=201, dependencies=[Depends(origin)])
def register(body: Registration, request: Request, db=Depends(db_session)):
    limit(request, "register", 8)
    if not body.terms or body.password != body.confirm_password:
        raise HTTPException(422, "Accept the terms and confirm your password")
    user = User(
        full_name=body.full_name,
        username=body.username.lower(),
        email=body.email.lower(),
        password_hash=HASHER.hash(body.password),
        role="USER",
    )
    db.add(user)
    try:
        db.flush()
    except IntegrityError as exc:
        raise HTTPException(409, "The username or email is unavailable") from exc
    send_token(request, db, user, "verify")
    record(db, user.id, "account.registered", user.id)
    db.commit()
    return {"message": "Check your email to verify your account."}


@router.post("/login", dependencies=[Depends(origin)])
def login(body: Login, request: Request, response: Response, db=Depends(db_session)):
    identity = body.identity.lower()
    limit(request, "login", 30, identity)
    user = db.scalar(select(User).where(or_(User.username == identity, User.email == identity)))
    encoded = user.password_hash if user else DUMMY_HASH
    valid = verify(encoded, body.password)
    if not valid or not user or user.blocked or not user.verified:
        record(db, user.id if user else None, "login.denied")
        db.commit()
        raise HTTPException(401, "Sign-in failed. Verify your email and check your credentials.")
    # Lock and refresh before creating a session so a concurrent revocation or password reset wins.
    db.refresh(user, with_for_update=True)
    if user.blocked or not user.verified or user.password_hash != encoded:
        raise HTTPException(401, "Sign-in failed")
    if HASHER.check_needs_rehash(user.password_hash):
        user.password_hash = HASHER.hash(body.password)
    raw = secrets.token_urlsafe(32)
    csrf = secrets.token_urlsafe(32)
    db.add(
        Session(digest=digest(raw), user_id=user.id, csrf=csrf, expires_at=now() + SESSION_SECONDS)
    )
    record(db, user.id, "login.success", user.id)
    db.commit()
    response.set_cookie(
        "adg_session",
        raw,
        max_age=SESSION_SECONDS,
        httponly=True,
        secure=request.app.state.secure_cookie,
        samesite="strict",
    )
    return {"user": public_user(user), "csrf": csrf}


@router.get("/me")
def me(request: Request, db=Depends(db_session)):
    session, user = session_user(request, db)
    return {"user": public_user(user), "csrf": session.csrf}


@router.post("/logout")
def logout(request: Request, response: Response, user=Depends(writable), db=Depends(db_session)):
    db.execute(delete(Session).where(Session.digest == digest(request.cookies["adg_session"])))
    record(db, user.id, "session.revoked", user.id)
    db.commit()
    response.delete_cookie(
        "adg_session", secure=request.app.state.secure_cookie, httponly=True, samesite="strict"
    )
    return {"message": "Signed out."}


@router.post("/revoke")
def revoke_all(
    response: Response, request: Request, user=Depends(writable), db=Depends(db_session)
):
    revoke(db, user.id)
    record(db, user.id, "session.revoke_all", user.id)
    db.commit()
    response.delete_cookie(
        "adg_session", secure=request.app.state.secure_cookie, httponly=True, samesite="strict"
    )
    return {"message": "All sessions revoked."}


@router.patch("/profile")
def update_profile(body: Profile, user=Depends(writable), db=Depends(db_session)):
    user.full_name = body.full_name
    record(db, user.id, "account.profile_updated", user.id)
    db.commit()
    return public_user(user)


def request_link(body, request, db, purpose):
    email = body.email.lower()
    limit(request, purpose, 12, email)
    user = db.scalar(select(User).where(User.email == email).with_for_update())
    if user and not user.blocked and user.verified == (purpose == "reset"):
        send_token(request, db, user, purpose)
        db.commit()
    return {"message": "If the account is eligible, an email will arrive shortly."}


@router.post("/forgot-password", dependencies=[Depends(origin)])
def forgot(body: EmailInput, request: Request, db=Depends(db_session)):
    return request_link(body, request, db, "reset")


@router.post("/resend-verification", dependencies=[Depends(origin)])
def resend(body: EmailInput, request: Request, db=Depends(db_session)):
    return request_link(body, request, db, "verify")


def consume(db, raw, purpose):
    token_id = digest(raw)
    user_id = db.scalar(select(Token.user_id).where(Token.digest == token_id))
    user = db.scalar(select(User).where(User.id == user_id).with_for_update()) if user_id else None
    if not user or user.blocked:
        raise HTTPException(400, "This link is invalid or expired")
    token = db.execute(
        delete(Token)
        .where(
            Token.digest == token_id,
            Token.purpose == purpose,
            Token.expires_at > now(),
        )
        .returning(Token.user_id)
    ).scalar_one_or_none()
    if token is None:
        raise HTTPException(400, "This link is invalid or expired")
    return user


@router.post("/verify-email", dependencies=[Depends(origin)])
def confirm_email(body: TokenInput, request: Request, db=Depends(db_session)):
    limit(request, "confirm", 20)
    user = consume(db, body.token, "verify")
    user.verified = True
    record(db, user.id, "account.verified", user.id)
    db.commit()
    return {"message": "Email verified. You can sign in."}


@router.post("/reset-password", dependencies=[Depends(origin)])
def reset_password(body: Reset, request: Request, db=Depends(db_session)):
    limit(request, "reset_password", 20)
    user = consume(db, body.token, "reset")
    user.password_hash = HASHER.hash(body.password)
    revoke(db, user.id)
    record(db, user.id, "account.password_reset", user.id)
    db.commit()
    return {"message": "Password updated. Sign in again on your devices."}
