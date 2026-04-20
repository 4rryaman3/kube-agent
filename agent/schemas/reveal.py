from pydantic import BaseModel, ConfigDict, field_validator


class RevealRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    namespace: str
    secret_name: str
    action: str
    requester: str
    reason: str

    @field_validator("namespace", "secret_name", "requester", "reason")
    @classmethod
    def validate_non_empty(cls, value: str) -> str:
        cleaned = value.strip()
        if not cleaned:
            raise ValueError("must be a non-empty string")
        return cleaned

    @field_validator("action")
    @classmethod
    def validate_action(cls, value: str) -> str:
        if value != "reveal_secret":
            raise ValueError("must equal 'reveal_secret'")
        return value

