from __future__ import annotations

from collections import defaultdict
from typing import Iterable

from kubernetes.client import RbacAuthorizationV1Api

from agent.schemas.nhi import RbacFlags, RbacRule, ServiceAccountRbac


def _uniq(values: list[str]) -> list[str]:
    return sorted(set(v for v in values if v))


class PermissionExtractorService:
    """Extracts per-service-account RBAC permissions for NHI discovery."""

    def __init__(self, rbac_api: RbacAuthorizationV1Api, target_namespaces: list[str]) -> None:
        self._rbac_api = rbac_api
        self._target_namespaces = set(target_namespaces)

    def extract(self) -> tuple[dict[tuple[str, str], ServiceAccountRbac], list[str]]:
        errors: list[str] = []
        out: defaultdict[tuple[str, str], ServiceAccountRbac] = defaultdict(ServiceAccountRbac)

        role_rules, role_errors = self._load_role_rules()
        errors.extend(role_errors)
        cluster_role_rules, cluster_role_errors = self._load_cluster_role_rules()
        errors.extend(cluster_role_errors)

        rb_errors = self._apply_role_bindings(out, role_rules, cluster_role_rules)
        errors.extend(rb_errors)
        crb_errors = self._apply_cluster_role_bindings(out, cluster_role_rules)
        errors.extend(crb_errors)

        for entry in out.values():
            entry.role_bindings = _uniq(entry.role_bindings)
            entry.cluster_role_bindings = _uniq(entry.cluster_role_bindings)
            entry.rules = self._dedupe_rules(entry.rules)
        return dict(out), errors

    def _load_role_rules(self) -> tuple[dict[tuple[str, str], list[RbacRule]], list[str]]:
        rules: dict[tuple[str, str], list[RbacRule]] = {}
        errors: list[str] = []
        try:
            for role in self._rbac_api.list_role_for_all_namespaces().items:
                ns = role.metadata.namespace
                name = role.metadata.name
                if not ns or not name:
                    continue
                rules[(ns, name)] = [self._to_rule(rule) for rule in (role.rules or [])]
        except Exception as exc:
            errors.append(f"role discovery failed: {exc}")
        return rules, errors

    def _load_cluster_role_rules(self) -> tuple[dict[str, list[RbacRule]], list[str]]:
        rules: dict[str, list[RbacRule]] = {}
        errors: list[str] = []
        try:
            for cluster_role in self._rbac_api.list_cluster_role().items:
                name = cluster_role.metadata.name
                if not name:
                    continue
                rules[name] = [self._to_rule(rule) for rule in (cluster_role.rules or [])]
        except Exception as exc:
            errors.append(f"clusterrole discovery failed: {exc}")
        return rules, errors

    def _apply_role_bindings(
        self,
        out: defaultdict[tuple[str, str], ServiceAccountRbac],
        role_rules: dict[tuple[str, str], list[RbacRule]],
        cluster_role_rules: dict[str, list[RbacRule]],
    ) -> list[str]:
        errors: list[str] = []
        try:
            for role_binding in self._rbac_api.list_role_binding_for_all_namespaces().items:
                binding_ns = role_binding.metadata.namespace
                if not binding_ns or binding_ns not in self._target_namespaces:
                    continue

                role_ref = role_binding.role_ref
                role_name = role_ref.name
                if not role_name:
                    continue
                if role_ref.kind == "Role":
                    rules = role_rules.get((binding_ns, role_name), [])
                elif role_ref.kind == "ClusterRole":
                    rules = cluster_role_rules.get(role_name, [])
                else:
                    rules = []

                for subject in role_binding.subjects or []:
                    if subject.kind != "ServiceAccount" or not subject.name:
                        continue
                    subject_ns = subject.namespace or binding_ns
                    if subject_ns not in self._target_namespaces:
                        continue
                    entry = out[(subject_ns, subject.name)]
                    entry.role_bindings.append(f"{binding_ns}/{role_binding.metadata.name}")
                    if role_ref.kind == "ClusterRole":
                        entry.flags.cluster_wide_access = True
                    for rule in rules:
                        entry.rules.append(rule)
                        self._apply_flags(entry.flags, rule, role_name if role_ref.kind == "ClusterRole" else None)
        except Exception as exc:
            errors.append(f"rolebinding discovery failed: {exc}")
        return errors

    def _apply_cluster_role_bindings(
        self,
        out: defaultdict[tuple[str, str], ServiceAccountRbac],
        cluster_role_rules: dict[str, list[RbacRule]],
    ) -> list[str]:
        errors: list[str] = []
        try:
            for binding in self._rbac_api.list_cluster_role_binding().items:
                role_ref = binding.role_ref
                if role_ref.kind != "ClusterRole" or not role_ref.name:
                    continue
                rules = cluster_role_rules.get(role_ref.name, [])
                for subject in binding.subjects or []:
                    if subject.kind != "ServiceAccount" or not subject.name:
                        continue
                    if not subject.namespace or subject.namespace not in self._target_namespaces:
                        continue
                    entry = out[(subject.namespace, subject.name)]
                    entry.cluster_role_bindings.append(binding.metadata.name)
                    entry.flags.cluster_wide_access = True
                    for rule in rules:
                        entry.rules.append(rule)
                        self._apply_flags(entry.flags, rule, role_ref.name)
        except Exception as exc:
            errors.append(f"clusterrolebinding discovery failed: {exc}")
        return errors

    @staticmethod
    def _to_rule(rule) -> RbacRule:
        non_resource_urls = getattr(rule, "non_resource_urls", None)
        if non_resource_urls is None:
            non_resource_urls = getattr(rule, "non_resource_u_r_ls", None)
        return RbacRule(
            apiGroups=_uniq(list(rule.api_groups or [])),
            resources=_uniq(list(rule.resources or [])),
            verbs=_uniq(list(rule.verbs or [])),
            resourceNames=_uniq(list(rule.resource_names or [])),
            nonResourceURLs=_uniq(list(non_resource_urls or [])),
        )

    @staticmethod
    def _apply_flags(flags: RbacFlags, rule: RbacRule, source_name: str | None = None) -> None:
        resources = set(rule.resources)
        verbs = set(rule.verbs)

        if source_name == "cluster-admin":
            flags.has_cluster_admin = True
        flags.has_wildcard_verbs = flags.has_wildcard_verbs or ("*" in verbs)
        flags.has_wildcard_resources = flags.has_wildcard_resources or ("*" in resources)

        if "secrets" in resources or "*" in resources:
            flags.can_get_secrets = flags.can_get_secrets or ("get" in verbs or "*" in verbs)
            flags.can_list_secrets = flags.can_list_secrets or ("list" in verbs or "*" in verbs)
            flags.can_watch_secrets = flags.can_watch_secrets or ("watch" in verbs or "*" in verbs)

        if "pods" in resources or "*" in resources:
            flags.has_create_pods = flags.has_create_pods or ("create" in verbs or "*" in verbs)

        if resources.intersection({"pods/exec", "pods/portforward", "pods/log"}) or "*" in resources:
            flags.has_exec_like_access = True

    @staticmethod
    def _dedupe_rules(rules: Iterable[RbacRule]) -> list[RbacRule]:
        seen: set[tuple[tuple[str, ...], tuple[str, ...], tuple[str, ...], tuple[str, ...], tuple[str, ...]]] = set()
        deduped: list[RbacRule] = []
        for rule in rules:
            key = (
                tuple(rule.apiGroups),
                tuple(rule.resources),
                tuple(rule.verbs),
                tuple(rule.resourceNames),
                tuple(rule.nonResourceURLs),
            )
            if key in seen:
                continue
            seen.add(key)
            deduped.append(rule)
        return deduped
