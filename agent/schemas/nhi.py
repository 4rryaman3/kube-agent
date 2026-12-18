from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Dict, List, Literal, Optional

from pydantic import BaseModel, Field


RiskLevel = Literal["LOW", "MEDIUM", "HIGH", "CRITICAL"]
PolicyStatus = Literal["pass", "fail"]


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


class RbacRule(BaseModel):
    apiGroups: List[str] = Field(default_factory=list)
    resources: List[str] = Field(default_factory=list)
    verbs: List[str] = Field(default_factory=list)
    resourceNames: List[str] = Field(default_factory=list)
    nonResourceURLs: List[str] = Field(default_factory=list)


class RbacFlags(BaseModel):
    has_cluster_admin: bool = False
    can_get_secrets: bool = False
    can_list_secrets: bool = False
    can_watch_secrets: bool = False
    has_wildcard_verbs: bool = False
    has_wildcard_resources: bool = False
    has_create_pods: bool = False
    has_exec_like_access: bool = False
    cluster_wide_access: bool = False


class ServiceAccountRbac(BaseModel):
    role_bindings: List[str] = Field(default_factory=list)
    cluster_role_bindings: List[str] = Field(default_factory=list)
    rules: List[RbacRule] = Field(default_factory=list)
    flags: RbacFlags = Field(default_factory=RbacFlags)


class WorkloadRef(BaseModel):
    kind: str
    name: str
    namespace: str
    service_account_name: str
    pod_count: Optional[int] = None
    node_name: Optional[str] = None
    container_names: List[str] = Field(default_factory=list)
    images: List[str] = Field(default_factory=list)
    privileged: bool = False
    hostNetwork: bool = False
    hostPID: bool = False
    hostIPC: bool = False
    hostPath: bool = False
    secret_volume_refs: List[str] = Field(default_factory=list)
    envfrom_secret_refs: List[str] = Field(default_factory=list)
    env_secret_key_refs: List[str] = Field(default_factory=list)
    projected_service_account_token: bool = False


class RiskInfo(BaseModel):
    risk_level: RiskLevel
    risk_score: int
    risk_reasons: List[str] = Field(default_factory=list)
    recommendations: List[str] = Field(default_factory=list)


class PolicyViolation(BaseModel):
    policy_id: str
    severity: Literal["LOW", "MEDIUM", "HIGH", "CRITICAL"]
    message: str
    recommendation: str | None = None


class PolicyEvaluation(BaseModel):
    status: PolicyStatus = "pass"
    violations: List[PolicyViolation] = Field(default_factory=list)


class IdentityRecord(BaseModel):
    identity_type: str = "service_account"
    identity_category: str
    full_identity: str
    namespace: str
    name: str
    uid: str
    created_at: Optional[str] = None
    labels: Dict[str, str] = Field(default_factory=dict)
    annotations: Dict[str, str] = Field(default_factory=dict)
    automount_service_account_token: Optional[bool] = None
    image_pull_secrets: List[str] = Field(default_factory=list)
    workloads: List[WorkloadRef] = Field(default_factory=list)
    rbac: ServiceAccountRbac = Field(default_factory=ServiceAccountRbac)
    secrets_used: List[str] = Field(default_factory=list)
    risk: Optional[RiskInfo] = None
    policy: PolicyEvaluation = Field(default_factory=PolicyEvaluation)


class SecretMetadataRecord(BaseModel):
    namespace: str
    name: str
    uid: str
    type: str
    created_at: Optional[str] = None
    labels: Dict[str, str] = Field(default_factory=dict)
    annotations: Dict[str, str] = Field(default_factory=dict)
    key_names: List[str] = Field(default_factory=list)
    used_by_workloads: List[str] = Field(default_factory=list)
    used_as_env: bool = False
    used_as_volume: bool = False
    used_as_image_pull_secret: bool = False
    tls_cert_expiry: Optional[str] = None


class Summary(BaseModel):
    service_account_count: int = 0
    workload_count: int = 0
    secret_metadata_count: int = 0
    high_risk_count: int = 0
    critical_risk_count: int = 0
    policy_failed_count: int = 0
    policy_critical_violations: int = 0


class DiscoveryPayload(BaseModel):
    agent: Dict[str, str] = Field(default_factory=lambda: {"name": "kube-agent", "version": "1.0.0"})
    cluster: Dict[str, str]
    target_namespaces: List[str]
    summary: Summary
    identities: List[IdentityRecord] = Field(default_factory=list)
    secrets: List[SecretMetadataRecord] = Field(default_factory=list)
    errors: List[str] = Field(default_factory=list)


class ImportResponse(BaseModel):
    imported: bool
    pam_status_code: Optional[int] = None
    message: str
    payload: DiscoveryPayload


class LastRunState(BaseModel):
    timestamp: Optional[str] = None
    action: Optional[Literal["discover", "import"]] = None
    success: bool = False
    summary: Summary = Field(default_factory=Summary)
    errors: List[str] = Field(default_factory=list)
    pam_status_code: Optional[int] = None
    pam_response: Optional[Dict[str, Any]] = None
