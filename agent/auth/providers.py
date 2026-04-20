import importlib
import secrets
from typing import Protocol

from agent.config.settings import Settings


class AuthProvider(Protocol):
    def validate(self, client_id: str, client_secret: str) -> bool:
        ...


class EnvAuthProvider:
    def __init__(self, settings: Settings) -> None:
        self._client_id = settings.client_id
        self._client_secret = settings.client_secret

    def validate(self, client_id: str, client_secret: str) -> bool:
        return secrets.compare_digest(client_id, self._client_id) and secrets.compare_digest(
            client_secret, self._client_secret
        )


def build_auth_provider(settings: Settings) -> AuthProvider:
    if not settings.auth_provider_class:
        return EnvAuthProvider(settings)

    module_name, class_name = settings.auth_provider_class.rsplit(".", maxsplit=1)
    module = importlib.import_module(module_name)
    provider_class = getattr(module, class_name)
    return provider_class(settings)

