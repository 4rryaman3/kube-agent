from typing import Annotated

from fastapi import APIRouter, Depends

from agent.api.dependencies import get_reveal_service, get_secret_service
from agent.auth.dependencies import require_auth
from agent.config.settings import Settings, get_settings
from agent.schemas.common import AgentInfoResponse, HealthResponse, ValidationResponse
from agent.schemas.reveal import RevealRequest
from agent.schemas.secrets import SecretListResponse, SecretMetadata, SecretRevealResponse
from agent.services.reveal_service import RevealService
from agent.services.secret_service import SecretService

router = APIRouter(dependencies=[Depends(require_auth)])


@router.get("/health", response_model=HealthResponse)
def health() -> HealthResponse:
    return HealthResponse(status="ok")


@router.get("/agent/info", response_model=AgentInfoResponse)
def agent_info(settings: Annotated[Settings, Depends(get_settings)]) -> AgentInfoResponse:
    return AgentInfoResponse(
        app_name=settings.app_name,
        version=settings.app_version,
        in_cluster=settings.in_cluster,
    )


@router.get("/secrets", response_model=SecretListResponse)
def list_secrets(
    secret_service: Annotated[SecretService, Depends(get_secret_service)],
) -> SecretListResponse:
    return SecretListResponse(items=secret_service.list_secret_metadata())


@router.get("/secrets/{namespace}/{name}", response_model=SecretMetadata)
def get_secret(
    namespace: str,
    name: str,
    secret_service: Annotated[SecretService, Depends(get_secret_service)],
) -> SecretMetadata:
    return secret_service.get_secret_metadata(namespace=namespace, name=name)


@router.post("/validate-request", response_model=ValidationResponse)
def validate_request(
    body: RevealRequest,
    reveal_service: Annotated[RevealService, Depends(get_reveal_service)],
) -> ValidationResponse:
    reveal_service.validate_request(body)
    return ValidationResponse(valid=True, message="Request is valid for reveal flow")


@router.post("/reveal", response_model=SecretRevealResponse)
def reveal_secret(
    body: RevealRequest,
    reveal_service: Annotated[RevealService, Depends(get_reveal_service)],
) -> SecretRevealResponse:
    return reveal_service.reveal(body)

