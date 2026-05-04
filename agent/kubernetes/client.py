import logging

from kubernetes import client, config
from kubernetes.client import AppsV1Api, CoreV1Api, RbacAuthorizationV1Api

logger = logging.getLogger(__name__)


def create_core_v1_api(*, in_cluster: bool, kubeconfig_path: str | None) -> CoreV1Api:
    if in_cluster:
        config.load_incluster_config()
        logger.info("Loaded in-cluster Kubernetes config")
    else:
        config.load_kube_config(config_file=kubeconfig_path)
        logger.info("Loaded local Kubernetes config")
    return client.CoreV1Api()


def create_apps_v1_api() -> AppsV1Api:
    return client.AppsV1Api()


def create_rbac_v1_api() -> RbacAuthorizationV1Api:
    return client.RbacAuthorizationV1Api()
