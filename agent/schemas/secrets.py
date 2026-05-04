from datetime import datetime

from pydantic import BaseModel, Field


class SecretMetadata(BaseModel):
    namespace: str
    name: str
    type: str | None = None
    labels: dict[str, str]
    annotations: dict[str, str]
    key_names: list[str]
    creation_timestamp: datetime | None = None


class SecretListResponse(BaseModel):
    items: list[SecretMetadata]


class SecretRevealResponse(BaseModel):
    namespace: str
    secret_name: str
    data: dict[str, str]


class SecretSyncRequest(BaseModel):
    namespaces: list[str] | None = None
    include_secret_data: bool = False


class SecretSyncItem(BaseModel):
    metadata: SecretMetadata
    data: dict[str, str] = Field(default_factory=dict)


class SecretSyncResponse(BaseModel):
    synced_at: datetime
    total: int
    items: list[SecretSyncItem]
