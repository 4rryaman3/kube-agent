from datetime import datetime

from pydantic import BaseModel, Field


class GuardianPlanResponse(BaseModel):
    mode: str = "plan"
    checks: list[str]
    default_old_secret_days: int
    note: str


class SecretConsumerPodRef(BaseModel):
    namespace: str
    name: str
    service_account: str
    consume_modes: list[str]


class SecretRiskFinding(BaseModel):
    code: str
    message: str


class SecretGuardianReport(BaseModel):
    namespace: str
    name: str
    created_by: str | None = None
    changed_by: str | None = None
    consuming_pods: list[SecretConsumerPodRef]
    service_accounts_with_access: list[str]
    is_old: bool
    age_days: int | None = None
    old_threshold_days: int
    is_unused: bool
    risky_mounts: list[SecretRiskFinding]
    requires_pod_restart_on_change: bool
    analyzed_at: datetime


class GuardianExecuteResponse(BaseModel):
    mode: str = "execute"
    old_secret_days: int
    items: list[SecretGuardianReport]
    count: int = Field(ge=0)

