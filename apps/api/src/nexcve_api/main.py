import logging
from contextlib import asynccontextmanager

from fastapi import FastAPI

from nexcve_api.config import get_settings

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


@app.get("/health", tags=["operations"])
def health() -> dict[str, str]:
    return {"status": "ok"}
