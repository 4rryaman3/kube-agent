from pydantic import BaseModel, ConfigDict, field_validator


class DjangoEnvConfigRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    client_id: str
    client_secret: str
    agent_url: str

    @field_validator("client_id", "client_secret", "agent_url")
    @classmethod
    def validate_non_empty(cls, value: str) -> str:
        cleaned = value.strip()
        if not cleaned:
            raise ValueError("must be a non-empty string")
        return cleaned


class DjangoEnvConfigResponse(BaseModel):
    output_path: str
    agent_url: str
    exported_keys: list[str]


class DefaultAgentUrlResponse(BaseModel):
    agent_url: str

