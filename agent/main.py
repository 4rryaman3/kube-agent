import logging

from fastapi import FastAPI

from agent.api.errors import register_exception_handlers
from agent.api.routes import protected_router, public_router
from agent.config.logging import setup_logging
from agent.config.settings import get_settings

settings = get_settings()
setup_logging(settings.log_level)

logger = logging.getLogger(__name__)

docs_url = "/docs" if settings.enable_docs else None
redoc_url = "/redoc" if settings.enable_docs else None
openapi_url = "/openapi.json" if settings.enable_docs else None

app = FastAPI(
    title=settings.app_name,
    version=settings.app_version,
    docs_url=docs_url,
    redoc_url=redoc_url,
    openapi_url=openapi_url,
)

app.include_router(public_router)
app.include_router(protected_router)
register_exception_handlers(app)

logger.info("Kubernetes agent started")
