from functools import lru_cache

from fastapi import Depends
from kubernetes.client import CoreV1Api

from agent.config.settings import Settings, get_settings
from agent.kubernetes.client import create_core_v1_api
from agent.services.reveal_service import RevealService
from agent.services.secret_service import SecretService


@lru_cache(maxsize=1)
def _get_core_v1_api_cached(
    in_cluster: bool,
    kubeconfig_path: str | None,
) -> CoreV1Api:
    return create_core_v1_api(
        in_cluster=in_cluster,
        kubeconfig_path=kubeconfig_path,
    )


def get_kubernetes_client(settings: Settings = Depends(get_settings)) -> CoreV1Api:
    return _get_core_v1_api_cached(
        settings.in_cluster,
        settings.kubeconfig_path,
    )


def get_secret_service(core_v1_api: CoreV1Api = Depends(get_kubernetes_client)) -> SecretService:
    return SecretService(core_v1_api)


def get_reveal_service(secret_service: SecretService = Depends(get_secret_service)) -> RevealService:
    return RevealService(secret_service)
