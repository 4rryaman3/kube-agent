import base64
import binascii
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
    x_client_auth: Annotated[str | None, Header(alias="X-Client-Auth")] = None,
    authorization: Annotated[str | None, Header(alias="Authorization")] = None,
    auth_provider: AuthProvider = Depends(get_auth_provider),
) -> None:
    resolved_client_id = (x_client_id or "").strip()
    resolved_client_secret = (x_client_secret or "").strip()

    if (not resolved_client_id or not resolved_client_secret) and (x_client_auth or authorization):
        encoded = x_client_auth or authorization
        if encoded and encoded.lower().startswith("basic "):
            encoded = encoded[6:].strip()

        try:
            decoded = base64.b64decode((encoded or "").strip()).decode("utf-8")
            resolved_client_id, resolved_client_secret = decoded.split(":", maxsplit=1)
            resolved_client_id = resolved_client_id.strip()
            resolved_client_secret = resolved_client_secret.strip()
        except (ValueError, UnicodeDecodeError, binascii.Error):
            raise UnauthorizedError("Invalid base64 authentication header")

    if not resolved_client_id or not resolved_client_secret:
        raise UnauthorizedError("Missing authentication headers")

    if not auth_provider.validate(resolved_client_id, resolved_client_secret):
        logger.warning("Authentication failed for client", extra={"client_id": resolved_client_id})
        raise UnauthorizedError("Invalid client credentials")

    request.state.client_id = resolved_client_id
