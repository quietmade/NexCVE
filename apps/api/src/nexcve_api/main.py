import logging
import time
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse

from nexcve_api.analytics_api import router as analytics_router
from nexcve_api.config import get_settings
from nexcve_api.public_api import router as public_router
from nexcve_api.quality_api import router as quality_router
from nexcve_api.timeline_api import router as timeline_router

logging.basicConfig(
    level=get_settings().log_level,
    format="%(asctime)s %(levelname)s %(name)s %(message)s",
)
logger = logging.getLogger(__name__)


@asynccontextmanager
async def lifespan(_: FastAPI):
    logger.info("starting %s", get_settings().app_name)
    yield
    logger.info("stopping %s", get_settings().app_name)


app = FastAPI(title=get_settings().app_name, lifespan=lifespan)
app.include_router(timeline_router)
app.include_router(quality_router)
app.include_router(public_router)
app.include_router(analytics_router)

_rate_state: dict[str, tuple[float, int]] = {}
_RATE_WINDOW = 60.0
_RATE_LIMIT = 120


@app.middleware("http")
async def public_rate_limit(request: Request, call_next):
    if request.url.path.startswith("/v1/"):
        key = request.client.host if request.client else "unknown"
        now = time.monotonic()
        window, count = _rate_state.get(key, (now, 0))
        if now - window >= _RATE_WINDOW:
            window, count = now, 0
        if len(_rate_state) > 10_000:
            _rate_state.clear()
        count += 1
        _rate_state[key] = (window, count)
        if count > _RATE_LIMIT:
            return JSONResponse(
                status_code=429,
                content={"error": {"code": "rate_limited", "message": "rate limit exceeded"}},
                headers={"Retry-After": str(int(_RATE_WINDOW - (now - window)) + 1)},
            )
    return await call_next(request)


@app.exception_handler(RequestValidationError)
async def validation_error(_: Request, exc: RequestValidationError):
    return JSONResponse(
        status_code=422,
        content={
            "error": {
                "code": "validation_error",
                "message": "request validation failed",
                "details": exc.errors(),
            }
        },
    )


@app.get("/health", tags=["operations"])
def health() -> dict[str, str]:
    return {"status": "ok"}
