import os
import time
from pathlib import Path

from sqlalchemy import JSON, BigInteger, Boolean, ForeignKey, String, Text, create_engine, event
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, sessionmaker


def now() -> int:
    return int(time.time())


class Base(DeclarativeBase):
    pass


class User(Base):
    __tablename__ = "users"
    id: Mapped[int] = mapped_column(primary_key=True)
    full_name: Mapped[str] = mapped_column(String(120))
    username: Mapped[str] = mapped_column(String(40), unique=True)
    email: Mapped[str] = mapped_column(String(254), unique=True)
    password_hash: Mapped[str] = mapped_column(Text)
    role: Mapped[str] = mapped_column(String(20), default="USER")
    verified: Mapped[bool] = mapped_column(Boolean, default=False)
    blocked: Mapped[bool] = mapped_column(Boolean, default=False)
    terms_at: Mapped[int] = mapped_column(BigInteger, default=now)


class Session(Base):
    __tablename__ = "sessions"
    digest: Mapped[str] = mapped_column(String(64), primary_key=True)
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), index=True)
    csrf: Mapped[str] = mapped_column(String(64))
    expires_at: Mapped[int] = mapped_column(BigInteger)


class Token(Base):
    __tablename__ = "auth_tokens"
    digest: Mapped[str] = mapped_column(String(64), primary_key=True)
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), index=True)
    purpose: Mapped[str] = mapped_column(String(12))
    expires_at: Mapped[int] = mapped_column(BigInteger)


class Audit(Base):
    __tablename__ = "audit_logs"
    id: Mapped[int] = mapped_column(primary_key=True)
    actor_id: Mapped[int | None] = mapped_column(ForeignKey("users.id"), index=True)
    action: Mapped[str] = mapped_column(String(60))
    target: Mapped[str] = mapped_column(String(254), default="")
    detail: Mapped[dict] = mapped_column(JSON, default=dict)
    timestamp: Mapped[int] = mapped_column(BigInteger, default=now, index=True)


class Domain(Base):
    __tablename__ = "approved_domains"
    id: Mapped[int] = mapped_column(primary_key=True)
    name: Mapped[str] = mapped_column(String(253), unique=True)
    host: Mapped[str] = mapped_column(String(253))
    port: Mapped[int]
    bind_identity: Mapped[str] = mapped_column(String(254))
    approved_ous: Mapped[list] = mapped_column(JSON)
    readers: Mapped[list] = mapped_column(JSON)
    timeout: Mapped[int]
    description: Mapped[str] = mapped_column(Text)
    baseline: Mapped[dict] = mapped_column(JSON)
    active: Mapped[bool] = mapped_column(Boolean, default=True)


class Assessment(Base):
    __tablename__ = "assessments"
    id: Mapped[int] = mapped_column(primary_key=True)
    owner_id: Mapped[int] = mapped_column(ForeignKey("users.id"), index=True)
    domain_id: Mapped[int | None] = mapped_column(ForeignKey("approved_domains.id"), index=True)
    domain: Mapped[str] = mapped_column(String(253))
    source: Mapped[str] = mapped_column(String(12))
    profile: Mapped[str] = mapped_column(String(25))
    description: Mapped[str] = mapped_column(Text)
    scope: Mapped[list] = mapped_column(JSON)
    status: Mapped[str] = mapped_column(String(12), index=True)
    created_at: Mapped[int] = mapped_column(BigInteger, default=now)
    finished_at: Mapped[int | None] = mapped_column(BigInteger)
    snapshot: Mapped[dict | None] = mapped_column(JSON)
    risk: Mapped[dict | None] = mapped_column(JSON)


class AssessmentEvent(Base):
    __tablename__ = "assessment_events"
    id: Mapped[int] = mapped_column(primary_key=True)
    assessment_id: Mapped[int] = mapped_column(ForeignKey("assessments.id"), index=True)
    message: Mapped[str] = mapped_column(String(200))
    progress: Mapped[int]
    timestamp: Mapped[int] = mapped_column(BigInteger, default=now)


class AssessmentGrant(Base):
    __tablename__ = "assessment_grants"
    assessment_id: Mapped[int] = mapped_column(ForeignKey("assessments.id"), primary_key=True)
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id"), primary_key=True, index=True)


class Finding(Base):
    __tablename__ = "security_findings"
    id: Mapped[int] = mapped_column(primary_key=True)
    assessment_id: Mapped[int] = mapped_column(ForeignKey("assessments.id"), index=True)
    key: Mapped[str] = mapped_column(String(64))
    title: Mapped[str] = mapped_column(String(160))
    object_id: Mapped[str] = mapped_column(String(1024))
    category: Mapped[str] = mapped_column(String(40))
    severity: Mapped[str] = mapped_column(String(16), index=True)
    confidence: Mapped[str] = mapped_column(String(12))
    evidence: Mapped[dict] = mapped_column(JSON)
    explanation: Mapped[str] = mapped_column(Text)
    remediation: Mapped[str] = mapped_column(Text)
    status: Mapped[str] = mapped_column(String(20), default="Open")
    notes: Mapped[str] = mapped_column(Text, default="")
    assignee: Mapped[int | None] = mapped_column(ForeignKey("users.id"))


class ReportExport(Base):
    __tablename__ = "report_exports"
    id: Mapped[int] = mapped_column(primary_key=True)
    assessment_id: Mapped[int] = mapped_column(ForeignKey("assessments.id"), index=True)
    actor_id: Mapped[int] = mapped_column(ForeignKey("users.id"), index=True)
    previous_id: Mapped[int | None] = mapped_column(ForeignKey("assessments.id"))
    report: Mapped[str] = mapped_column(String(20))
    format: Mapped[str] = mapped_column(String(3))
    created_at: Mapped[int] = mapped_column(BigInteger, default=now)


def database_url() -> str:
    return os.getenv("ADG_DATABASE_URL", "sqlite:///data/adguardian.db")


def make_engine(url: str):
    if url.startswith("sqlite:///") and not url.endswith(":memory:"):
        Path(url.removeprefix("sqlite:///")).resolve().parent.mkdir(parents=True, exist_ok=True)
    engine = create_engine(url, pool_pre_ping=True)
    if url.startswith("sqlite"):

        @event.listens_for(engine, "connect")
        def configure_sqlite(connection, _record):
            cursor = connection.cursor()
            cursor.execute("PRAGMA foreign_keys=ON")
            cursor.execute("PRAGMA busy_timeout=10000")
            cursor.close()

    return engine


def session_factory(engine):
    return sessionmaker(engine, expire_on_commit=False)


def record(db, actor_id, action, target="", **detail):
    db.add(Audit(actor_id=actor_id, action=action, target=str(target), detail=detail))
