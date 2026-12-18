import os
from functools import lru_cache

from pydantic import Field
from pydantic import model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=".env",
        env_prefix="AGENT_",
        case_sensitive=False,
        extra="ignore",
    )

    app_name: str = "kube-agent"
    app_version: str = "1.0.0"
    log_level: str = "INFO"
    in_cluster: bool = True
    kubeconfig_path: str | None = None
    client_id: str | None = Field(default=None, description="Valid API client id")
    client_secret: str | None = Field(default=None, description="Valid API client secret")
    auth_provider_class: str | None = None
    enable_docs: bool = False
    enable_config_ui: bool = False
    django_env_output_path: str = ".env.django"
    kube_service_name: str = "kube-agent"
    kube_service_namespace: str = "kube-agent"
    kube_service_port: int = 8080
    restart_on_env_write: bool = True
    restart_delay_seconds: float = 0.5
    sync_auth_to_k8s: bool = True
    auth_secret_name: str = "kube-agent-auth"
    deployment_name: str = "kube-agent"
    pam_server_url: str = ""
    agent_client_id: str | None = None
    agent_client_secret: str | None = None
    cluster_name: str = "unknown-cluster"
    cluster_id: str | None = None
    target_namespaces_raw: str = "kube-system"
    discovery_interval_seconds: int = 300
    import_secret_metadata: bool = True
    parse_tls_cert_expiry: bool = True
    scheduler_enabled: bool = True
    policy_enabled: bool = True
    policy_max_risk_level: str = "HIGH"
    policy_disallow_secret_read: bool = True
    policy_disallow_wildcards: bool = True
    policy_disallow_cluster_admin: bool = True

    @model_validator(mode="after")
    def validate_auth_credentials(self):
        self.client_id = (self.client_id or os.getenv("KUBE_AGENT_CLIENT_ID") or "").strip() or None
        self.client_secret = (self.client_secret or os.getenv("KUBE_AGENT_CLIENT_SECRET") or "").strip() or None
        if not self.client_id or not self.client_secret:
            raise ValueError(
                "Missing client credentials. Set AGENT_CLIENT_ID/AGENT_CLIENT_SECRET "
                "or KUBE_AGENT_CLIENT_ID/KUBE_AGENT_CLIENT_SECRET."
            )
        self.pam_server_url = (self.pam_server_url or os.getenv("PAM_SERVER_URL") or "").strip()
        self.agent_client_id = (self.agent_client_id or os.getenv("AGENT_CLIENT_ID") or "").strip() or None
        self.agent_client_secret = (self.agent_client_secret or os.getenv("AGENT_CLIENT_SECRET") or "").strip() or None
        self.cluster_name = (self.cluster_name or os.getenv("CLUSTER_NAME") or "unknown-cluster").strip()
        self.cluster_id = (self.cluster_id or os.getenv("CLUSTER_ID") or self.cluster_name).strip()
        return self

    @property
    def target_namespaces(self) -> list[str]:
        return [part.strip() for part in self.target_namespaces_raw.split(",") if part.strip()] or ["kube-system"]


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    return Settings()
