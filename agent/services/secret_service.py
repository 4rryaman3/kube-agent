import base64
from datetime import datetime, timezone

from kubernetes.client import CoreV1Api, V1Secret
from kubernetes.client.exceptions import ApiException

from agent.api.errors import AppError
from agent.schemas.secrets import SecretMetadata, SecretSyncItem, SecretSyncResponse


class SecretService:
    def __init__(self, core_v1_api: CoreV1Api) -> None:
        self._core_v1_api = core_v1_api

    @staticmethod
    def _to_secret_metadata(secret: V1Secret) -> SecretMetadata:
        data = secret.data or {}
        binary_data = getattr(secret, "binary_data", None) or {}
        key_names = sorted(set(list(data.keys()) + list(binary_data.keys())))
        return SecretMetadata(
            namespace=secret.metadata.namespace,
            name=secret.metadata.name,
            type=secret.type,
            labels=secret.metadata.labels or {},
            annotations=secret.metadata.annotations or {},
            key_names=key_names,
            creation_timestamp=secret.metadata.creation_timestamp,
        )

    def list_secret_metadata(self) -> list[SecretMetadata]:
        response = self._core_v1_api.list_secret_for_all_namespaces(watch=False)
        return [self._to_secret_metadata(secret) for secret in response.items]

    def sync_secrets(
        self,
        namespaces: list[str] | None = None,
        include_secret_data: bool = False,
    ) -> SecretSyncResponse:
        namespace_filter = set(namespaces or [])
        response = self._core_v1_api.list_secret_for_all_namespaces(watch=False)
        items: list[SecretSyncItem] = []

        for secret in response.items:
            ns = secret.metadata.namespace
            if namespace_filter and ns not in namespace_filter:
                continue
            metadata = self._to_secret_metadata(secret)
            data: dict[str, str] = {}
            if include_secret_data:
                data = self.reveal_secret_data(namespace=ns, name=secret.metadata.name)
            items.append(SecretSyncItem(metadata=metadata, data=data))

        return SecretSyncResponse(
            synced_at=datetime.now(timezone.utc),
            total=len(items),
            items=items,
        )

    def get_secret_metadata(self, namespace: str, name: str) -> SecretMetadata:
        secret = self._read_secret(namespace, name)
        return self._to_secret_metadata(secret)

    def reveal_secret_data(self, namespace: str, name: str) -> dict[str, str]:
        secret = self._read_secret(namespace, name)
        data = secret.data or {}
        binary_data = getattr(secret, "binary_data", None) or {}
        revealed: dict[str, str] = {}

        for key, value in data.items():
            decoded = base64.b64decode(value).decode("utf-8", errors="replace")
            revealed[key] = decoded
        for key, value in binary_data.items():
            decoded = base64.b64decode(value).decode("utf-8", errors="replace")
            revealed[key] = decoded

        return revealed

    def _read_secret(self, namespace: str, name: str) -> V1Secret:
        try:
            return self._core_v1_api.read_namespaced_secret(name=name, namespace=namespace)
        except ApiException as exc:
            if exc.status == 404:
                raise AppError(
                    code="secret_not_found",
                    message="Secret not found",
                    status_code=404,
                    details={"namespace": namespace, "name": name},
                ) from exc
            raise
