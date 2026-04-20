from datetime import datetime

from pydantic import BaseModel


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

