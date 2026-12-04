import os
from contextlib import asynccontextmanager
from urllib.parse import urlsplit

from fastapi import FastAPI
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from sqlalchemy import select
from starlette.middleware.trustedhost import TrustedHostMiddleware

from . import admin, assessments, auth, reports
from .assessments import IN_PROGRESS, Jobs, event
from .auth import RateLimit
from .db import Assessment, database_url, make_engine, now, session_factory

MAX_BODY = 12 * 1024 * 1024


class RequestGuards:
    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        async def secure_send(message):
            if message["type"] == "http.response.start":
                message["headers"].extend(
                    [
                        (b"cache-control", b"no-store"),
                        (b"x-content-type-options", b"nosniff"),
                        (b"x-frame-options", b"DENY"),
                        (b"referrer-policy", b"no-referrer"),
                    ]
                )
            await send(message)

        if scope["method"] in {"POST", "PATCH", "PUT"}:
            headers = dict(scope["headers"])
            length = headers.get(b"content-length", b"0")
            if not length.isdigit() or int(length) > MAX_BODY:
                await JSONResponse({"detail": "Request is too large"}, 413)(
                    scope, receive, secure_send
                )
                return
            if headers.get(b"origin", b"").decode("latin1") != scope["app"].state.origin:
                await JSONResponse({"detail": "Untrusted request origin"}, 403)(
                    scope, receive, secure_send
                )
                return
            data = bytearray()
            while True:
                message = await receive()
                if message["type"] == "http.disconnect":
                    return
                data.extend(message.get("body", b""))
                if len(data) > MAX_BODY:
                    await JSONResponse({"detail": "Request is too large"}, 413)(
                        scope, receive, secure_send
                    )
                    return
                if not message.get("more_body"):
                    break
            delivered = False
            upstream_receive = receive

            async def buffered_receive():
                nonlocal delivered
                if delivered:
                    return await upstream_receive()
                delivered = True
                return {"type": "http.request", "body": bytes(data), "more_body": False}

            receive = buffered_receive
        await self.app(scope, receive, secure_send)


def create_app(url=None, origin=None, dev_mail=None):
    origin = (origin or os.getenv("ADG_ORIGIN", "http://localhost:5173")).rstrip("/")
    public_url = urlsplit(origin)
    loopback = public_url.hostname in {"localhost", "127.0.0.1", "::1"}
    if public_url.scheme != "https" and not (loopback and public_url.scheme == "http"):
        raise ValueError("Non-local deployments require an HTTPS ADG_ORIGIN")
    dev_mail = dev_mail or os.getenv("ADG_DEV_MAIL")
    if dev_mail and not loopback:
        raise ValueError("The file outbox is restricted to local development")
    engine = make_engine(url or database_url())
    db = session_factory(engine)

    @asynccontextmanager
    async def lifespan(app):
        with db() as connection:
            for row in connection.scalars(
                select(Assessment).where(Assessment.status.in_(IN_PROGRESS))
            ):
                row.status = "failed"
                row.finished_at = now()
                event(connection, row.id, "Assessment interrupted by a service restart", 100)
            connection.commit()
        app.state.jobs = Jobs(db)
        try:
            yield
        finally:
            app.state.jobs.shutdown()
            engine.dispose()

    app = FastAPI(
        title="BakarCipher ADGuardian",
        version="1.0.0",
        lifespan=lifespan,
        docs_url=None,
        redoc_url=None,
        openapi_url=None,
    )
    app.state.db = db
    app.state.origin = origin
    app.state.dev_mail = dev_mail
    app.state.secure_cookie = public_url.scheme == "https"
    app.state.limiter = RateLimit()
    app.add_middleware(
        TrustedHostMiddleware,
        allowed_hosts=[
            public_url.hostname,
            "localhost",
            "127.0.0.1",
            "testserver",
        ],
    )
    app.add_middleware(RequestGuards)

    @app.exception_handler(RequestValidationError)
    async def validation_error(_request, exc):
        # Never echo Pydantic's input or context, which may contain credentials.
        details = [
            {"field": ".".join(map(str, e["loc"][1:])), "message": e["msg"]} for e in exc.errors()
        ]
        return JSONResponse({"detail": details}, status_code=422)

    @app.get("/api/health")
    def health():
        return {"status": "ok"}

    for router in (auth.router, assessments.router, reports.router, admin.router):
        app.include_router(router)
    return app
