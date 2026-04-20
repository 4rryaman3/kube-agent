import logging
from functools import lru_cache
from typing import Annotated

from fastapi import Depends, Header, Request

from agent.api.errors import UnauthorizedError
from agent.auth.providers import AuthProvider, build_auth_provider
from agent.config.settings import Settings, get_settings

logger = logging.getLogger(__name__)


@lru_cache(maxsize=1)
def _get_auth_provider_cached(
    client_id: str,
    client_secret: str,
    auth_provider_class: str | None,
) -> AuthProvider:
    settings = Settings(
        client_id=client_id,
        client_secret=client_secret,
        auth_provider_class=auth_provider_class,
    )
    return build_auth_provider(settings)


def get_auth_provider(settings: Settings = Depends(get_settings)) -> AuthProvider:
    return _get_auth_provider_cached(
        settings.client_id,
        settings.client_secret,
        settings.auth_provider_class,
    )


def require_auth(
    request: Request,
    x_client_id: Annotated[str | None, Header(alias="X-Client-Id")] = None,
    x_client_secret: Annotated[str | None, Header(alias="X-Client-Secret")] = None,
    auth_provider: AuthProvider = Depends(get_auth_provider),
) -> None:
    if not x_client_id or not x_client_secret:
        raise UnauthorizedError("Missing authentication headers")

    if not auth_provider.validate(x_client_id, x_client_secret):
        logger.warning("Authentication failed for client", extra={"client_id": x_client_id})
        raise UnauthorizedError("Invalid client credentials")

    request.state.client_id = x_client_id

