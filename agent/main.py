import logging
import asyncio

from fastapi import FastAPI

from agent.api.errors import register_exception_handlers
from agent.api.routes import protected_router, public_router
from agent.config.logging import setup_logging
from agent.config.settings import get_settings
from agent.kubernetes.client import create_apps_v1_api, create_batch_v1_api, create_core_v1_api, create_rbac_v1_api, create_version_api
from agent.services.nhi_service import NhiService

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

_scheduler_task: asyncio.Task | None = None


def _build_nhi_service() -> NhiService:
    core = create_core_v1_api(in_cluster=settings.in_cluster, kubeconfig_path=settings.kubeconfig_path)
    return NhiService(settings, core, create_apps_v1_api(), create_batch_v1_api(), create_rbac_v1_api(), create_version_api())


@app.on_event("startup")
async def _startup_scheduler() -> None:
    global _scheduler_task
    if not settings.scheduler_enabled:
        return

    async def _loop() -> None:
        service = _build_nhi_service()
        while True:
            try:
                await service.import_to_pam()
            except Exception as exc:
                logger.error("scheduled NHI import failed", extra={"error": str(exc)})
            await asyncio.sleep(settings.discovery_interval_seconds)

    _scheduler_task = asyncio.create_task(_loop(), name="nhi-import-scheduler")


@app.on_event("shutdown")
async def _shutdown_scheduler() -> None:
    global _scheduler_task
    if _scheduler_task:
        _scheduler_task.cancel()
