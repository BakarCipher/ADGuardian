from typing import Literal

from fastapi import APIRouter, Depends, HTTPException
from pydantic import Field, field_validator
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError

from .assessments import public_domain
from .auth import db_session, public_user, revoke, signed_in, writable
from .db import Assessment, AssessmentGrant, Audit, Domain, User, record
from .directory import DEFAULT_BASELINE, Strict, Text, dns_name, validate_endpoint, validate_scope

router = APIRouter(prefix="/api/admin")
Role = Literal["USER", "AUDITOR", "SECURITY_ANALYST", "SUPER_ADMIN"]


class Staff(Strict):
    role: Role
    blocked: bool


class Approval(Strict):
    name: str
    host: str
    port: int = Field(default=636, ge=1, le=65535)
    bind_identity: str = Field(min_length=1, max_length=254)
    approved_ous: list[Text] = Field(min_length=1, max_length=20)
    readers: list[int] = Field(default_factory=list, max_length=1000)
    timeout: int = Field(default=10, ge=3, le=20)
    description: str = Field(default="", max_length=1000)
    baseline: dict[str, int] = Field(default_factory=dict)
    active: bool = True

    _dns = field_validator("name", "host")(dns_name)

    @field_validator("baseline")
    @classmethod
    def policy_bounds(cls, value):
        if any(key not in DEFAULT_BASELINE or not 1 <= v <= 3650 for key, v in value.items()):
            raise ValueError("Invalid assessment baseline")
        return value


class Grant(Strict):
    user_id: int
    allowed: bool


def assert_admin(user):
    if user.role != "SUPER_ADMIN":
        raise HTTPException(403, "Administrator access is required")
    return user


def admin_read(user=Depends(signed_in)):
    return assert_admin(user)


def admin_write(user=Depends(writable)):
    return assert_admin(user)


@router.get("/users")
def list_users(_=Depends(admin_read), db=Depends(db_session)):
    return [public_user(row) for row in db.scalars(select(User).order_by(User.id).limit(1000))]


@router.patch("/users/{ident}")
def staff(ident: int, body: Staff, actor=Depends(admin_write), db=Depends(db_session)):
    if ident == actor.id:
        raise HTTPException(422, "Use another administrator account to change this account")
    user = db.scalar(select(User).where(User.id == ident).with_for_update())
    if not user:
        raise HTTPException(404, "Account not found")
    record(
        db,
        actor.id,
        "staff.updated",
        ident,
        previous={"role": user.role, "blocked": user.blocked},
        updated=body.model_dump(),
    )
    user.role, user.blocked = body.role, body.blocked
    revoke(db, ident)
    db.commit()
    return public_user(user)


@router.put("/domains")
def approve(body: Approval, actor=Depends(admin_write), db=Depends(db_session)):
    try:
        validate_scope(body.name, body.approved_ous, body.approved_ous)
        if body.active:
            validate_endpoint(body.host, body.port)
    except ValueError as exc:
        raise HTTPException(422, str(exc)) from exc
    if body.readers:
        known = set(db.scalars(select(User.id).where(User.id.in_(body.readers))))
        if known != set(body.readers):
            raise HTTPException(422, "A domain member does not exist")
    row = db.scalar(select(Domain).where(Domain.name == body.name).with_for_update())
    if not row:
        row = Domain()
        db.add(row)
    for key, value in body.model_dump().items():
        setattr(row, key, value)
    record(db, actor.id, "domain.approval_saved", body.name, active=body.active)
    try:
        db.commit()
    except IntegrityError as exc:
        raise HTTPException(
            409, "Domain approval changed concurrently. Refresh and retry."
        ) from exc
    return public_domain(row)


@router.put("/assessments/{ident}/access")
def grant(ident: int, body: Grant, actor=Depends(admin_write), db=Depends(db_session)):
    row = db.scalar(select(Assessment).where(Assessment.id == ident).with_for_update())
    user = db.get(User, body.user_id)
    if not row or not user:
        raise HTTPException(404, "Assessment or account not found")
    current = db.get(AssessmentGrant, (ident, body.user_id))
    if body.allowed and not current:
        db.add(AssessmentGrant(assessment_id=ident, user_id=body.user_id))
    elif current and not body.allowed:
        db.delete(current)
    record(db, actor.id, "assessment.access_updated", ident, **body.model_dump())
    db.commit()
    return {"allowed": body.allowed}


@router.get("/audit")
def audit(_=Depends(admin_read), db=Depends(db_session)):
    return [
        {key: getattr(row, key) for key in ("id", "actor_id", "action", "target", "timestamp")}
        for row in db.scalars(select(Audit).order_by(Audit.id.desc()).limit(250))
    ]


@router.get("/settings")
def settings(_=Depends(admin_read)):
    return {
        "assessment_workers": 2,
        "session_hours": 8,
        "collection": "Read-only LDAPS",
        "default_baseline": DEFAULT_BASELINE,
    }
