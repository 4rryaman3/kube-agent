from pathlib import Path
from datetime import datetime, timezone

from kubernetes.client import AppsV1Api, CoreV1Api, V1ObjectMeta, V1Secret
from kubernetes.client.exceptions import ApiException

from agent.api.errors import AppError
from agent.config.settings import Settings
from agent.schemas.config_ui import DjangoEnvConfigRequest, DjangoEnvConfigResponse


class DjangoConfigService:
    def __init__(self, settings: Settings) -> None:
        self._settings = settings

    def get_default_agent_url(self) -> str:
        return (
            f"http://{self._settings.kube_service_name}."
            f"{self._settings.kube_service_namespace}.svc.cluster.local:"
            f"{self._settings.kube_service_port}"
        )

    def write_django_env_file(self, request: DjangoEnvConfigRequest) -> DjangoEnvConfigResponse:
        output_path = Path(self._settings.django_env_output_path).resolve()
        output_path.parent.mkdir(parents=True, exist_ok=True)

        lines = [
            f"KUBE_AGENT_URL={request.agent_url}",
            f"KUBE_AGENT_CLIENT_ID={request.client_id}",
            f"KUBE_AGENT_CLIENT_SECRET={request.client_secret}",
            "",
        ]
        output_path.write_text("\n".join(lines), encoding="utf-8")

        return DjangoEnvConfigResponse(
            output_path=str(output_path),
            agent_url=request.agent_url,
            exported_keys=[
                "KUBE_AGENT_URL",
                "KUBE_AGENT_CLIENT_ID",
                "KUBE_AGENT_CLIENT_SECRET",
            ],
        )

    def sync_auth_to_kubernetes(self, request: DjangoEnvConfigRequest, core_v1_api: CoreV1Api) -> None:
        namespace = self._settings.kube_service_namespace
        secret_name = self._settings.auth_secret_name
        secret_payload = {
            "AGENT_CLIENT_ID": request.client_id,
            "AGENT_CLIENT_SECRET": request.client_secret,
        }

        try:
            existing = core_v1_api.read_namespaced_secret(name=secret_name, namespace=namespace)
            existing.string_data = secret_payload
            core_v1_api.patch_namespaced_secret(
                name=secret_name,
                namespace=namespace,
                body=existing,
            )
        except ApiException as exc:
            if exc.status == 404:
                new_secret = V1Secret(
                    metadata=V1ObjectMeta(name=secret_name, namespace=namespace),
                    type="Opaque",
                    string_data=secret_payload,
                )
                core_v1_api.create_namespaced_secret(namespace=namespace, body=new_secret)
                return
            raise AppError(
                code="k8s_secret_sync_failed",
                message="Failed to sync auth secret to Kubernetes",
                status_code=500,
                details={"namespace": namespace, "secret_name": secret_name},
            ) from exc

    def restart_agent_deployment(self, apps_v1_api: AppsV1Api) -> None:
        namespace = self._settings.kube_service_namespace
        deployment_name = self._settings.deployment_name
        restarted_at = datetime.now(timezone.utc).isoformat()
        patch = {
            "spec": {
                "template": {
                    "metadata": {
                        "annotations": {
                            "kubectl.kubernetes.io/restartedAt": restarted_at,
                        }
                    }
                }
            }
        }

        try:
            apps_v1_api.patch_namespaced_deployment(
                name=deployment_name,
                namespace=namespace,
                body=patch,
            )
        except ApiException as exc:
            raise AppError(
                code="k8s_deployment_restart_failed",
                message="Failed to restart Kubernetes deployment",
                status_code=500,
                details={"namespace": namespace, "deployment_name": deployment_name},
            ) from exc
