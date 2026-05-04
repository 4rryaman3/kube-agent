from functools import lru_cache

from fastapi import Depends
from kubernetes.client import AppsV1Api, CoreV1Api, RbacAuthorizationV1Api

from agent.config.settings import Settings, get_settings
from agent.kubernetes.client import create_apps_v1_api, create_core_v1_api
from agent.kubernetes.client import create_rbac_v1_api
from agent.services.guardian_service import GuardianService
from agent.services.django_config_service import DjangoConfigService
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


def get_kubernetes_apps_client(_: CoreV1Api = Depends(get_kubernetes_client)) -> AppsV1Api:
    # Ensure cluster config is loaded through core client dependency first.
    return create_apps_v1_api()


def get_django_config_service(settings: Settings = Depends(get_settings)) -> DjangoConfigService:
    return DjangoConfigService(settings)


def get_kubernetes_rbac_client(_: CoreV1Api = Depends(get_kubernetes_client)) -> RbacAuthorizationV1Api:
    # Ensure cluster config is loaded through core client dependency first.
    return create_rbac_v1_api()


def get_guardian_service(
    core_v1_api: CoreV1Api = Depends(get_kubernetes_client),
    rbac_api: RbacAuthorizationV1Api = Depends(get_kubernetes_rbac_client),
) -> GuardianService:
    return GuardianService(core_v1_api, rbac_api)
