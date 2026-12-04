from concurrent.futures import ThreadPoolExecutor
from threading import Event, Lock
from typing import Literal

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import Field, StringConstraints
from sqlalchemy import or_, select, update
from typing_extensions import Annotated

from .analysis import analyze, demo_snapshot
from .auth import db_session, signed_in, writable
from .db import Assessment, AssessmentEvent, AssessmentGrant, Domain, Finding, User, now, record
from .directory import (
    Cancelled,
    CollectionError,
    Snapshot,
    Strict,
    Text,
    check_cancel,
    collect,
    validate_endpoint,
    validate_scope,
)

router = APIRouter(prefix="/api")
PROFILE = Literal["identity", "privilege", "policy", "comprehensive"]
STATUS = Literal["Open", "In Progress", "Resolved", "Accepted Risk", "False Positive"]
IN_PROGRESS = ("queued", "running")


class Start(Strict):
    source: Literal["demo", "offline", "ldaps"]
    profile: PROFILE
    description: str = Field(default="", max_length=1000)
    snapshot: Snapshot | None = None
    domain_id: int | None = None
    scope: list[Text] = Field(default_factory=list, max_length=20)
    password: Annotated[str, StringConstraints(strip_whitespace=False, max_length=256)] | None = (
        None
    )
    authorized: bool = False


class ChangeFinding(Strict):
    status: STATUS
    notes: str = Field(default="", max_length=2000)
    assignee: int | None = None


def event(db, ident, message, progress):
    db.add(AssessmentEvent(assessment_id=ident, message=message, progress=progress))


class Jobs:
    def __init__(self, factory):
        self.factory = factory
        self.executor = ThreadPoolExecutor(max_workers=2, thread_name_prefix="assessment")
        self.active = {}
        self.lock = Lock()

    def reserve(self, owner_id):
        with self.lock:
            if len(self.active) >= 2 or any(owner == owner_id for owner, _ in self.active.values()):
                raise HTTPException(
                    429, "Assessment capacity reached. Wait for an active run to finish."
                )
            stop = Event()
            self.active[stop] = (owner_id, None)
            return stop

    def submit(self, stop, ident, body):
        with self.lock:
            self.active[stop] = (self.active[stop][0], ident)
        self.executor.submit(self.run, stop, ident, body)

    def release(self, stop):
        with self.lock:
            self.active.pop(stop, None)

    def cancel(self, ident):
        with self.lock:
            for stop, (_, active_id) in self.active.items():
                if active_id == ident:
                    stop.set()

    def shutdown(self):
        with self.lock:
            for stop in self.active:
                stop.set()
        self.executor.shutdown(wait=True)

    def run(self, stop, ident, body):
        try:
            with self.factory() as db:
                row = db.get(Assessment, ident)
                started = db.execute(
                    update(Assessment)
                    .where(
                        Assessment.id == ident,
                        Assessment.status == "queued",
                    )
                    .values(status="running")
                ).rowcount
                if not started:
                    return
                event(db, ident, "Validating assessment scope", 10)
                db.commit()
                check_cancel(stop)
                baseline = None
                if body.source == "demo":
                    snapshot = demo_snapshot(row.created_at)
                elif body.source == "offline":
                    snapshot = body.snapshot
                else:
                    domain = db.get(Domain, row.domain_id)
                    owner = db.get(User, row.owner_id)
                    if not domain or not domain.active or not can_collect(owner, domain):
                        raise CollectionError("The domain or collection permission was revoked.")
                    baseline = domain.baseline
                    db.commit()
                    snapshot = collect(domain, body.scope, body.password, body.profile, stop)
                check_cancel(stop)
                event(db, ident, "Evaluating observed evidence", 75)
                db.commit()
                findings, risk = analyze(snapshot, body.profile, row.created_at, baseline)
                check_cancel(stop)
                done = db.execute(
                    update(Assessment)
                    .where(
                        Assessment.id == ident,
                        Assessment.status == "running",
                    )
                    .values(
                        status="completed",
                        finished_at=now(),
                        snapshot=snapshot.model_dump(),
                        risk=risk,
                    )
                ).rowcount
                if done:
                    db.add_all(Finding(assessment_id=ident, **finding) for finding in findings)
                    event(db, ident, "Assessment completed", 100)
                    db.commit()
        except Exception as exc:
            status = "cancelled" if isinstance(exc, Cancelled) else "failed"
            message = (
                str(exc)
                if isinstance(exc, CollectionError) and str(exc)
                else "Assessment cancelled"
                if status == "cancelled"
                else "Assessment failed during validation, directory transport or analysis."
            )
            with self.factory() as db:
                changed = db.execute(
                    update(Assessment)
                    .where(
                        Assessment.id == ident,
                        Assessment.status.in_(IN_PROGRESS),
                    )
                    .values(status=status, finished_at=now())
                ).rowcount
                if changed:
                    event(db, ident, message, 100)
                    db.commit()
        finally:
            self.release(stop)


def allowed_domain(user, domain):
    return user.role == "SUPER_ADMIN" or user.id in domain.readers


def can_collect(user, domain):
    return (
        user is not None
        and user.verified
        and not user.blocked
        and user.role in {"SUPER_ADMIN", "SECURITY_ANALYST"}
        and allowed_domain(user, domain)
    )


def allowed_assessments(user):
    query = select(Assessment)
    if user.role == "SUPER_ADMIN":
        return query
    granted = select(AssessmentGrant.assessment_id).where(AssessmentGrant.user_id == user.id)
    return query.where(or_(Assessment.owner_id == user.id, Assessment.id.in_(granted)))


def get_assessment(db, user, ident):
    row = db.scalar(allowed_assessments(user).where(Assessment.id == ident))
    if not row:
        raise HTTPException(404, "Assessment not found")
    return row


def public_assessment(row, include_snapshot=False):
    fields = (
        "id",
        "owner_id",
        "domain",
        "source",
        "profile",
        "description",
        "scope",
        "status",
        "created_at",
        "finished_at",
        "risk",
    )
    result = {key: getattr(row, key) for key in fields}
    result["synthetic"] = row.source == "demo" or bool(row.snapshot and row.snapshot["synthetic"])
    if include_snapshot:
        result["snapshot"] = row.snapshot
    elif result["risk"]:
        result["risk"] = {
            key: value for key, value in result["risk"].items() if key != "privileged"
        }
    return result


def public_finding(row):
    return {
        key: getattr(row, key)
        for key in (
            "id",
            "key",
            "title",
            "object_id",
            "category",
            "severity",
            "confidence",
            "evidence",
            "explanation",
            "remediation",
            "status",
            "notes",
            "assignee",
        )
    }


@router.get("/assessments")
def list_assessments(user=Depends(signed_in), db=Depends(db_session)):
    rows = db.scalars(allowed_assessments(user).order_by(Assessment.id.desc()).limit(250))
    return [public_assessment(row) for row in rows]


@router.post("/assessments", status_code=202)
def start_assessment(body: Start, request: Request, user=Depends(writable), db=Depends(db_session)):
    if user.role == "AUDITOR":
        raise HTTPException(403, "Auditors have read-only access")
    domain_id = None
    scope = []
    if body.source == "offline":
        if not body.snapshot or not body.authorized:
            raise HTTPException(422, "Provide a sanitized export and attest to authorization")
        domain_name = body.snapshot.domain
    elif body.source == "ldaps":
        domain = db.get(Domain, body.domain_id) if body.domain_id else None
        if not domain or not domain.active or not can_collect(user, domain):
            raise HTTPException(403, "Collection access has not been granted for this domain")
        if not body.password or not body.authorized:
            raise HTTPException(422, "Provide the collection password and attest to authorization")
        try:
            validate_endpoint(domain.host, domain.port)
            validate_scope(domain.name, domain.approved_ous, body.scope)
        except ValueError as exc:
            raise HTTPException(422, str(exc)) from exc
        domain_id, domain_name, scope = domain.id, domain.name, body.scope
    else:
        domain_name = "demo.test"
    if body.source != "ldaps" and (body.password or body.scope or body.domain_id):
        raise HTTPException(422, "Collection fields are only valid for the LDAPS source")
    if body.source != "offline" and body.snapshot is not None:
        raise HTTPException(422, "An uploaded snapshot requires the offline source")
    jobs = request.app.state.jobs
    stop = jobs.reserve(user.id)
    try:
        row = Assessment(
            owner_id=user.id,
            domain_id=domain_id,
            domain=domain_name,
            source=body.source,
            profile=body.profile,
            description=body.description,
            scope=scope,
            status="queued",
        )
        db.add(row)
        db.flush()
        event(db, row.id, "Assessment queued", 0)
        record(db, user.id, "assessment.created", row.id, source=body.source)
        db.commit()
        jobs.submit(stop, row.id, body)
    except Exception:
        jobs.release(stop)
        raise
    return public_assessment(row)


@router.get("/assessments/{ident}")
def assessment_detail(ident: int, user=Depends(signed_in), db=Depends(db_session)):
    row = get_assessment(db, user, ident)
    events = db.scalars(
        select(AssessmentEvent)
        .where(AssessmentEvent.assessment_id == ident)
        .order_by(AssessmentEvent.id)
    )
    findings = db.scalars(
        select(Finding).where(Finding.assessment_id == ident).order_by(Finding.id)
    )
    return {
        **public_assessment(row, include_snapshot=True),
        "events": [
            {"message": e.message, "progress": e.progress, "timestamp": e.timestamp} for e in events
        ],
        "findings": [public_finding(f) for f in findings],
    }


@router.post("/assessments/{ident}/cancel")
def cancel_assessment(ident: int, request: Request, user=Depends(writable), db=Depends(db_session)):
    row = get_assessment(db, user, ident)
    if user.role == "AUDITOR":
        raise HTTPException(403, "Auditors have read-only access")
    if user.role != "SUPER_ADMIN" and row.owner_id != user.id:
        raise HTTPException(403, "Only the assessment owner may cancel the run")
    changed = db.execute(
        update(Assessment)
        .where(
            Assessment.id == row.id,
            Assessment.status.in_(IN_PROGRESS),
        )
        .values(status="cancelled", finished_at=now())
    ).rowcount
    if not changed:
        raise HTTPException(409, "This assessment is no longer running")
    event(db, ident, "Assessment cancelled", 100)
    record(db, user.id, "assessment.cancelled", ident)
    db.commit()
    request.app.state.jobs.cancel(ident)
    return {"status": "cancelled"}


@router.patch("/findings/{ident}")
def update_finding(ident: int, body: ChangeFinding, user=Depends(writable), db=Depends(db_session)):
    if user.role == "AUDITOR":
        raise HTTPException(403, "Auditors have read-only access")
    row = db.scalar(select(Finding).where(Finding.id == ident).with_for_update())
    if not row:
        raise HTTPException(404, "Finding not found")
    assessment = get_assessment(db, user, row.assessment_id)
    if body.assignee not in (None, assessment.owner_id):
        assignee = db.get(User, body.assignee)
        if (
            not assignee
            or assignee.blocked
            or assignee.role != "SECURITY_ANALYST"
            or not db.get(AssessmentGrant, (assessment.id, assignee.id))
        ):
            raise HTTPException(422, "Assign findings to the owner or a granted security analyst")
    record(
        db,
        user.id,
        "finding.updated",
        ident,
        previous={key: getattr(row, key) for key in body.model_fields_set},
        updated=body.model_dump(),
    )
    row.status, row.notes, row.assignee = body.status, body.notes, body.assignee
    db.commit()
    return public_finding(row)


@router.get("/findings/{ident}/history")
def finding_history(ident: int, user=Depends(signed_in), db=Depends(db_session)):
    from .db import Audit

    row = db.get(Finding, ident)
    if not row:
        raise HTTPException(404, "Finding not found")
    get_assessment(db, user, row.assessment_id)
    events = db.scalars(
        select(Audit)
        .where(Audit.action == "finding.updated", Audit.target == str(ident))
        .order_by(Audit.id.desc())
    )
    return [{"actor_id": e.actor_id, "timestamp": e.timestamp, **e.detail} for e in events]


def compare_runs(db, previous, current):
    if any(row.status != "completed" for row in (previous, current)) or (
        previous.id >= current.id
        or previous.domain != current.domain
        or previous.profile != current.profile
        or previous.source != current.source
        or set(previous.scope) != set(current.scope)
        or previous.snapshot["synthetic"] != current.snapshot["synthetic"]
    ):
        raise HTTPException(
            422, "Select completed runs with the same domain, profile, source and scope"
        )
    before, after = set(previous.risk["privileged"]), set(current.risk["privileged"])

    def memberships(row):
        return {(e["source"], e["target"]) for e in row.snapshot["edges"] if e["kind"] == "member"}

    prior_links, current_links = memberships(previous), memberships(current)

    def found(row):
        return {
            f.key: f.title + " · " + f.object_id
            for f in db.scalars(select(Finding).where(Finding.assessment_id == row.id))
        }

    earlier, later = found(previous), found(current)
    return {
        "new_privileged": sorted(after - before),
        "no_longer_observed_privileged": sorted(before - after),
        "new_memberships": sorted(current_links - prior_links),
        "no_longer_observed_memberships": sorted(prior_links - current_links),
        "new_findings": [later[key] for key in sorted(later.keys() - earlier.keys())],
        "no_longer_observed_findings": [
            earlier[key] for key in sorted(earlier.keys() - later.keys())
        ],
        "policy_changed": previous.snapshot["policies"] != current.snapshot["policies"],
        "configuration_changed": previous.snapshot["observations"]
        != current.snapshot["observations"],
        "limitations": "A missing observation may reflect collection coverage. Confirm changes in the directory.",
    }


@router.get("/assessments/{ident}/compare/{other}")
def compare(ident: int, other: int, user=Depends(signed_in), db=Depends(db_session)):
    return compare_runs(db, get_assessment(db, user, other), get_assessment(db, user, ident))


@router.get("/domains")
def domains(user=Depends(signed_in), db=Depends(db_session)):
    return [
        public_domain(row)
        for row in db.scalars(select(Domain).order_by(Domain.name))
        if allowed_domain(user, row)
    ]


def public_domain(row):
    return {
        key: getattr(row, key)
        for key in (
            "id",
            "name",
            "host",
            "port",
            "bind_identity",
            "approved_ous",
            "readers",
            "timeout",
            "description",
            "baseline",
            "active",
        )
    }
