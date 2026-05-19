import logging

from kubernetes import client, config
from kubernetes.client import AppsV1Api, CoreV1Api, RbacAuthorizationV1Api

logger = logging.getLogger(__name__)


def create_core_v1_api(*, in_cluster: bool, kubeconfig_path: str | None) -> CoreV1Api:
    try:
        config.load_incluster_config()
        logger.info("Loaded in-cluster Kubernetes config")
    except Exception:
        config.load_kube_config(config_file=kubeconfig_path)
        logger.info("Loaded local Kubernetes config")
    return client.CoreV1Api()


def create_apps_v1_api() -> AppsV1Api:
    return client.AppsV1Api()


def create_rbac_v1_api() -> RbacAuthorizationV1Api:
    return client.RbacAuthorizationV1Api()


def create_batch_v1_api() -> client.BatchV1Api:
    return client.BatchV1Api()


def create_version_api() -> client.VersionApi:
    return client.VersionApi()
