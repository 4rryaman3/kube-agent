from __future__ import annotations

from agent.config.settings import Settings
from agent.schemas.nhi import IdentityRecord, PolicyEvaluation, PolicyViolation

_RISK_RANK = {"LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}


class PolicyService:
    """Evaluates identity records against configurable NHI security policies."""

    def __init__(self, settings: Settings) -> None:
        self._settings = settings
        self._max_risk_rank = _RISK_RANK.get(settings.policy_max_risk_level.upper(), _RISK_RANK["HIGH"])

    def evaluate(self, identity: IdentityRecord) -> PolicyEvaluation:
        if not self._settings.policy_enabled:
            return PolicyEvaluation(status="pass", violations=[])

        violations: list[PolicyViolation] = []
        flags = identity.rbac.flags
        risk = identity.risk

        if self._settings.policy_disallow_cluster_admin and flags.has_cluster_admin:
            violations.append(
                PolicyViolation(
                    policy_id="no_cluster_admin",
                    severity="CRITICAL",
                    message="Service account is bound to cluster-admin.",
                    recommendation="Replace cluster-admin with least-privilege Role/ClusterRole.",
                )
            )

        if self._settings.policy_disallow_wildcards and flags.has_wildcard_resources and flags.has_wildcard_verbs:
            violations.append(
                PolicyViolation(
                    policy_id="no_wildcard_rbac",
                    severity="CRITICAL",
                    message="RBAC grants wildcard resources and wildcard verbs.",
                    recommendation="Pin RBAC resources and verbs to the minimum required set.",
                )
            )

        if self._settings.policy_disallow_secret_read and (flags.can_get_secrets or flags.can_list_secrets or flags.can_watch_secrets):
            violations.append(
                PolicyViolation(
                    policy_id="no_secret_read_access",
                    severity="HIGH",
                    message="Identity can read/list/watch Kubernetes secrets.",
                    recommendation="Remove direct secret-read permissions or scope them to strict namespace/resourceNames.",
                )
            )

        if risk and _RISK_RANK.get(risk.risk_level, 0) >= self._max_risk_rank:
            violations.append(
                PolicyViolation(
                    policy_id="max_risk_level",
                    severity=risk.risk_level,
                    message=f"Identity risk level {risk.risk_level} exceeds configured threshold {self._settings.policy_max_risk_level.upper()}.",
                    recommendation="Reduce RBAC/workload privileges until risk drops below policy threshold.",
                )
            )

        return PolicyEvaluation(status="fail" if violations else "pass", violations=violations)
