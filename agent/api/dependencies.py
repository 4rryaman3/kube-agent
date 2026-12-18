from functools import lru_cache

from fastapi import Depends
from kubernetes.client import AppsV1Api, BatchV1Api, CoreV1Api, RbacAuthorizationV1Api, VersionApi

from agent.config.settings import Settings, get_settings
from agent.kubernetes.client import create_apps_v1_api, create_core_v1_api
from agent.kubernetes.client import create_batch_v1_api, create_rbac_v1_api, create_version_api
from agent.services.guardian_service import GuardianService
from agent.services.django_config_service import DjangoConfigService
from agent.services.reveal_service import RevealService
from agent.services.secret_service import SecretService
from agent.services.nhi_service import NhiService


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


def get_kubernetes_batch_client(_: CoreV1Api = Depends(get_kubernetes_client)) -> BatchV1Api:
    return create_batch_v1_api()


def get_kubernetes_version_client(_: CoreV1Api = Depends(get_kubernetes_client)) -> VersionApi:
    return create_version_api()


def get_guardian_service(
    core_v1_api: CoreV1Api = Depends(get_kubernetes_client),
    rbac_api: RbacAuthorizationV1Api = Depends(get_kubernetes_rbac_client),
) -> GuardianService:
    return GuardianService(core_v1_api, rbac_api)


def get_nhi_service(
    settings: Settings = Depends(get_settings),
    core_v1_api: CoreV1Api = Depends(get_kubernetes_client),
    apps_v1_api: AppsV1Api = Depends(get_kubernetes_apps_client),
    batch_v1_api: BatchV1Api = Depends(get_kubernetes_batch_client),
    rbac_api: RbacAuthorizationV1Api = Depends(get_kubernetes_rbac_client),
    version_api: VersionApi = Depends(get_kubernetes_version_client),
) -> NhiService:
    if not hasattr(get_nhi_service, "_instance"):
        get_nhi_service._instance = NhiService(settings, core_v1_api, apps_v1_api, batch_v1_api, rbac_api, version_api)  # type: ignore[attr-defined]
    return get_nhi_service._instance  # type: ignore[attr-defined]
