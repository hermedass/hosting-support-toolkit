"""ASGI entry point, periodic retention and API error envelope."""
import asyncio
import contextlib
import logging
import secrets
from pathlib import Path

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from fastapi.staticfiles import StaticFiles
from sqlalchemy import delete, select
from starlette.exceptions import HTTPException

from . import assistant, identity, ingest, jobs, live, reporting, views
from .access import audit
from .db import BrowserSession, LogEvent, Operation, Receipt, Sample, now, transaction
from .security import key
from .http import BodyLimit


def prune():
    timestamp = now()
    with transaction() as db:
        live.prune(db, timestamp)
        for cls, date, days in ((Sample,Sample.observed,7),(Receipt,Receipt.created,8),(LogEvent,LogEvent.observed,30)):
            db.execute(delete(cls).where(date < timestamp-days*86400))
        db.execute(delete(BrowserSession).where(BrowserSession.expires < timestamp))
        expired = select(Operation).where(((Operation.status=="running") & (Operation.updated < timestamp-86400)) |
                                          ((Operation.status=="pending") & (Operation.created < timestamp-900))).with_for_update()
        for row in db.scalars(expired):
            row.status,row.updated,row.result = "failed",timestamp,{"reason":"Confirmation timed out; verify Agent before retry"}
            audit(db,"central","operation_timeout",row.id,row.server_id)


async def maintenance():
    while True:
        try:
            await asyncio.to_thread(prune)
        except Exception:
            logging.getLogger("hst").exception("Retention pass failed")
        await asyncio.sleep(900)


@contextlib.asynccontextmanager
async def lifespan(app):
    key()
    live.ensure_schema()
    task = asyncio.create_task(maintenance())
    try:
        yield
    finally:
        task.cancel()
        with contextlib.suppress(asyncio.CancelledError):
            await task


app = FastAPI(title="Hosting Support Toolkit",version="1.0.0",lifespan=lifespan,
              docs_url=None,redoc_url=None,openapi_url=None)
app.add_middleware(BodyLimit)


@app.middleware("http")
async def metadata(request:Request, call_next):
    request.state.trace = secrets.token_hex(8)
    response = await call_next(request)
    response.headers["X-Request-ID"] = request.state.trace
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    if request.url.path.startswith("/api/"):
        response.headers["Cache-Control"] = "no-store"
    return response


@app.exception_handler(HTTPException)
async def failed(request,error):
    return JSONResponse({"code":error.status_code,"detail":error.detail,"request_id":request.state.trace},
                        status_code=error.status_code,headers=error.headers)


@app.exception_handler(RequestValidationError)
async def invalid(request,error):
    # ValidationError.input may contain passwords or enrollment secrets.
    fields = [{"field":".".join(map(str,item["loc"])),"reason":item["type"]} for item in error.errors()[:20]]
    return JSONResponse({"code":422,"detail":"Invalid request","fields":fields,"request_id":request.state.trace},422)


@app.get("/api/v1/health")
def health():
    from .db import Operator
    with transaction() as db:
        configured = db.scalar(select(Operator.id).limit(1)) is not None
    return {"status":"ok","configured":configured}


for handler in (identity,ingest,views,jobs,live,reporting,assistant):
    app.include_router(handler.router,prefix="/api/v1")

static = Path(__file__).resolve().parents[1] / "web" / "dist"
if static.is_dir():
    app.mount("/",StaticFiles(directory=static,html=True),name="web")

