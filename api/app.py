"""PERSEPTOR backend: app setup. Routes live in api/routes/, the analysis in modules/pipeline/."""

import os
import sys
import time
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from starlette.exceptions import HTTPException

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from modules.config import config
from modules.logging_config import generate_request_id, get_logger, setup_logging

setup_logging(level=config.logging.level, log_format=config.logging.format, file_path=config.logging.file_path)
logger = get_logger("api")
http_logger = get_logger("http")

from modules.database import init_db
from modules.security import SECURITY_HEADERS
from modules.sigma_matcher import warm_up as warm_sigma_index

import routes
from routes.common import SIGMA_CORPUS_DIR


@asynccontextmanager
async def lifespan(app: FastAPI):
    init_db()
    logger.info("Database initialized")
    warm_sigma_index(SIGMA_CORPUS_DIR)
    yield


app = FastAPI(title=config.app_name, version=config.version, lifespan=lifespan, docs_url="/api/docs", redoc_url=None,
              openapi_url="/api/openapi.json")
app.add_middleware(
    CORSMiddleware, allow_origins=config.security.cors_origins, allow_credentials=True,
    allow_methods=["*"], allow_headers=["*"], expose_headers=["X-Job-ID", "X-Request-ID"],
)


@app.middleware("http")
async def log_and_harden(request: Request, call_next):
    request_id = generate_request_id()
    started = time.perf_counter()
    response = await call_next(request)
    for header, value in SECURITY_HEADERS.items():
        response.headers.setdefault(header, value)
    response.headers["X-Request-ID"] = request_id
    if request.url.path.startswith("/api/"):
        http_logger.info(
            f"{request.method} {request.url.path} -> {response.status_code}",
            extra={"request_id": request_id, "endpoint": request.url.path, "status_code": response.status_code,
                   "duration_ms": (time.perf_counter() - started) * 1000},
        )
    return response


# Errors keep the shape the UI reads: {"error": "..."}.
@app.exception_handler(HTTPException)
async def http_error(request: Request, exc: HTTPException):
    return JSONResponse({"error": exc.detail}, status_code=exc.status_code, headers=getattr(exc, "headers", None))


@app.exception_handler(RequestValidationError)
async def validation_error(request: Request, exc: RequestValidationError):
    first = exc.errors()[0] if exc.errors() else {}
    where = ".".join(str(p) for p in first.get("loc", []) if p != "body")
    return JSONResponse({"error": f"{where}: {first.get('msg', 'invalid request')}" if where else "Invalid request"}, status_code=400)


@app.exception_handler(Exception)
async def unexpected_error(request: Request, exc: Exception):
    logger.error(f"{request.method} {request.url.path} failed: {exc}", exc_info=exc)
    return JSONResponse({"error": str(exc) or type(exc).__name__}, status_code=500)


routes.register(app)


if __name__ == "__main__":
    import uvicorn

    logger.info(f"Starting {config.app_name} v{config.version} on http://{config.host}:{config.port}")
    # No auto-reload: a file change mid-analysis would restart the server and end running jobs.
    uvicorn.run(app, host=config.host, port=config.port, log_level="warning", timeout_graceful_shutdown=5)
