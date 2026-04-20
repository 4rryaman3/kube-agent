from pydantic import BaseModel, ConfigDict


class HealthResponse(BaseModel):
    status: str


class AgentInfoResponse(BaseModel):
    app_name: str
    version: str
    in_cluster: bool


class ValidationResponse(BaseModel):
    valid: bool
    message: str


class ErrorDetail(BaseModel):
    code: str
    message: str
    details: object | None = None


class ErrorResponse(BaseModel):
    model_config = ConfigDict(extra="ignore")
    error: ErrorDetail

