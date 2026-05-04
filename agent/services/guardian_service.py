from datetime import UTC, datetime

from kubernetes.client import CoreV1Api, RbacAuthorizationV1Api, V1Pod, V1Secret

from agent.schemas.guardian import (
    GuardianExecuteResponse,
    GuardianPlanResponse,
    SecretConsumerPodRef,
    SecretGuardianReport,
    SecretRiskFinding,
)


class GuardianService:
    def __init__(self, core_v1_api: CoreV1Api, rbac_api: RbacAuthorizationV1Api) -> None:
        self._core_v1_api = core_v1_api
        self._rbac_api = rbac_api

    def plan(self, old_secret_days: int = 90) -> GuardianPlanResponse:
        return GuardianPlanResponse(
            checks=[
                "who_created_secret",
                "who_changed_secret",
                "which_pods_consume_secret",
                "which_service_accounts_can_access_secret",
                "whether_secret_is_old",
                "whether_secret_is_unused",
                "whether_secret_is_mounted_in_risky_ways",
                "whether_secret_change_requires_pod_restart",
            ],
            default_old_secret_days=old_secret_days,
            note="Execute mode analyzes imported cluster secrets with best-effort identity and RBAC inference.",
        )

    def execute(self, old_secret_days: int = 90) -> GuardianExecuteResponse:
        secrets = self._core_v1_api.list_secret_for_all_namespaces(watch=False).items
        pods = self._core_v1_api.list_pod_for_all_namespaces(watch=False).items
        sa_access = self._service_accounts_with_secret_access()
        now = datetime.now(UTC)

        items = [self._analyze_secret(secret, pods, sa_access, old_secret_days, now) for secret in secrets]
        return GuardianExecuteResponse(old_secret_days=old_secret_days, items=items, count=len(items))

    def _analyze_secret(
        self,
        secret: V1Secret,
        pods: list[V1Pod],
        sa_access: set[str],
        old_secret_days: int,
        now: datetime,
    ) -> SecretGuardianReport:
        namespace = secret.metadata.namespace
        name = secret.metadata.name

        consuming_pods, restart_required, risky_mounts = self._find_secret_consumers(namespace, name, pods)
        inferred_access = sorted(set(sa_access) | {f"{pod.namespace}/{pod.service_account}" for pod in consuming_pods})
        age_days = None
        is_old = False
        if secret.metadata.creation_timestamp:
            created = secret.metadata.creation_timestamp
            if created.tzinfo is None:
                created = created.replace(tzinfo=UTC)
            age_days = max((now - created).days, 0)
            is_old = age_days >= old_secret_days

        created_by, changed_by = self._infer_actor_from_managed_fields(secret)
        return SecretGuardianReport(
            namespace=namespace,
            name=name,
            created_by=created_by,
            changed_by=changed_by,
            consuming_pods=consuming_pods,
            service_accounts_with_access=inferred_access,
            is_old=is_old,
            age_days=age_days,
            old_threshold_days=old_secret_days,
            is_unused=len(consuming_pods) == 0,
            risky_mounts=risky_mounts,
            requires_pod_restart_on_change=restart_required,
            analyzed_at=now,
        )

    def _find_secret_consumers(
        self,
        secret_namespace: str,
        secret_name: str,
        pods: list[V1Pod],
    ) -> tuple[list[SecretConsumerPodRef], bool, list[SecretRiskFinding]]:
        consumers: list[SecretConsumerPodRef] = []
        restart_required = False
        risky: list[SecretRiskFinding] = []

        for pod in pods:
            if pod.metadata.namespace != secret_namespace:
                continue
            modes: set[str] = set()

            volume_names: set[str] = set()
            for volume in pod.spec.volumes or []:
                if volume.secret and volume.secret.secret_name == secret_name:
                    modes.add("volume")
                    volume_names.add(volume.name)

            containers = (pod.spec.init_containers or []) + (pod.spec.containers or [])
            for container in containers:
                for env in container.env or []:
                    if env.value_from and env.value_from.secret_key_ref and env.value_from.secret_key_ref.name == secret_name:
                        modes.add("env")
                        restart_required = True
                        risky.append(
                            SecretRiskFinding(
                                code="secret_exposed_as_env",
                                message=f"{pod.metadata.namespace}/{pod.metadata.name}:{container.name} uses secret as env var",
                            )
                        )
                for env_from in container.env_from or []:
                    if env_from.secret_ref and env_from.secret_ref.name == secret_name:
                        modes.add("env_from")
                        restart_required = True
                        risky.append(
                            SecretRiskFinding(
                                code="secret_exposed_as_env_from",
                                message=f"{pod.metadata.namespace}/{pod.metadata.name}:{container.name} imports full secret via envFrom",
                            )
                        )
                for mount in container.volume_mounts or []:
                    if mount.name in volume_names and (mount.read_only is False):
                        risky.append(
                            SecretRiskFinding(
                                code="secret_volume_not_read_only",
                                message=f"{pod.metadata.namespace}/{pod.metadata.name}:{container.name} mounts secret volume without readOnly",
                            )
                        )
                    if mount.name in volume_names and mount.sub_path:
                        restart_required = True
                        risky.append(
                            SecretRiskFinding(
                                code="secret_volume_subpath_restart_risk",
                                message=f"{pod.metadata.namespace}/{pod.metadata.name}:{container.name} uses subPath; secret updates need restart",
                            )
                        )

            for image_pull_secret in pod.spec.image_pull_secrets or []:
                if image_pull_secret.name == secret_name:
                    modes.add("image_pull_secret")

            if modes:
                consumers.append(
                    SecretConsumerPodRef(
                        namespace=pod.metadata.namespace,
                        name=pod.metadata.name,
                        service_account=pod.spec.service_account_name or "default",
                        consume_modes=sorted(modes),
                    )
                )

        deduped_risks: list[SecretRiskFinding] = []
        seen = set()
        for finding in risky:
            key = (finding.code, finding.message)
            if key not in seen:
                seen.add(key)
                deduped_risks.append(finding)
        return consumers, restart_required, deduped_risks

    def _service_accounts_with_secret_access(self) -> set[str]:
        accounts: set[str] = set()
        role_allows_secret_read: set[tuple[str, str]] = set()
        cluster_role_allows_secret_read: set[str] = set()

        for role in self._rbac_api.list_role_for_all_namespaces(watch=False).items:
            if self._rules_allow_secret_read(role.rules or []):
                role_allows_secret_read.add((role.metadata.namespace, role.metadata.name))

        for cluster_role in self._rbac_api.list_cluster_role(watch=False).items:
            if self._rules_allow_secret_read(cluster_role.rules or []):
                cluster_role_allows_secret_read.add(cluster_role.metadata.name)

        for rb in self._rbac_api.list_role_binding_for_all_namespaces(watch=False).items:
            role_ref = rb.role_ref
            if role_ref.kind != "Role":
                continue
            if (rb.metadata.namespace, role_ref.name) not in role_allows_secret_read:
                continue
            for subject in rb.subjects or []:
                if subject.kind == "ServiceAccount":
                    sa_ns = subject.namespace or rb.metadata.namespace
                    accounts.add(f"{sa_ns}/{subject.name}")

        for crb in self._rbac_api.list_cluster_role_binding(watch=False).items:
            role_ref = crb.role_ref
            if role_ref.kind != "ClusterRole":
                continue
            if role_ref.name not in cluster_role_allows_secret_read:
                continue
            for subject in crb.subjects or []:
                if subject.kind == "ServiceAccount":
                    sa_ns = subject.namespace or "default"
                    accounts.add(f"{sa_ns}/{subject.name}")

        return accounts

    @staticmethod
    def _rules_allow_secret_read(rules: list) -> bool:
        allowed_verbs = {"get", "list", "*"}
        for rule in rules:
            resources = set(rule.resources or [])
            if "secrets" not in resources and "*" not in resources:
                continue
            verbs = set(rule.verbs or [])
            if verbs & allowed_verbs:
                return True
        return False

    @staticmethod
    def _infer_actor_from_managed_fields(secret: V1Secret) -> tuple[str | None, str | None]:
        fields = secret.metadata.managed_fields or []
        if not fields:
            return None, None
        sorted_fields = sorted(fields, key=lambda f: f.time or datetime.min.replace(tzinfo=UTC))
        created_by = sorted_fields[0].manager
        changed_by = sorted_fields[-1].manager
        return created_by, changed_by

