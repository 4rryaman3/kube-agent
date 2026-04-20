from functools import lru_cache

from pydantic import Field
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
    client_id: str = Field(..., description="Valid API client id")
    client_secret: str = Field(..., description="Valid API client secret")
    auth_provider_class: str | None = None
    enable_docs: bool = False


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    return Settings()

