from __future__ import annotations

import asyncio
import base64
import logging
from collections import defaultdict
from datetime import timezone
from typing import Dict, List, Tuple

import httpx
from cryptography import x509
from cryptography.hazmat.backends import default_backend
from kubernetes.client import AppsV1Api, BatchV1Api, CoreV1Api, RbacAuthorizationV1Api, VersionApi

from agent.config.settings import Settings
from agent.schemas.nhi import DiscoveryPayload, IdentityRecord, ImportResponse, LastRunState, RbacRule, RiskInfo, SecretMetadataRecord, ServiceAccountRbac, Summary, WorkloadRef, utc_now_iso

logger = logging.getLogger(__name__)


def _uniq(values: List[str]) -> List[str]:
    return sorted(set(v for v in values if v))


def _iso(dt) -> str | None:
    if dt is None:
        return None
    return dt.isoformat().replace("+00:00", "Z")


def _category(name: str) -> str:
    n = name.lower()
    if "coredns" in n:
        return "dns"
    if "kube-proxy" in n:
        return "proxy"
    if "metrics-server" in n or "kube-state-metrics" in n:
        return "metrics"
    if any(t in n for t in ["aws-node", "calico", "cilium", "flannel", "weave", "antrea"]):
        return "cni"
    if any(t in n for t in ["csi", "ebs", "efs", "azure-disk", "gce-pd"]):
        return "csi"
    if "cluster-autoscaler" in n:
        return "autoscaler"
    if "cloud-controller" in n:
        return "cloud-controller"
    if any(t in n for t in ["webhook", "gatekeeper", "kyverno", "policy"]):
        return "admission-controller"
    if "ingress" in n:
        return "ingress-controller"
    if "controller" in n or "scheduler" in n:
        return "system-controller"
    return "unknown"


class NhiService:
    def __init__(
        self,
        settings: Settings,
        core: CoreV1Api,
        apps: AppsV1Api,
        batch: BatchV1Api,
        rbac: RbacAuthorizationV1Api,
        version_api: VersionApi,
    ) -> None:
        self.settings = settings
        self.core = core
        self.apps = apps
        self.batch = batch
        self.rbac = rbac
        self.version_api = version_api
        self.last_run = LastRunState()

    async def discover(self) -> DiscoveryPayload:
        errors: List[str] = []
        workloads, secret_use, w_errors = self._discover_workloads()
        errors.extend(w_errors)
        rbac_map, r_errors = self._discover_rbac()
        errors.extend(r_errors)

        secrets: List[SecretMetadataRecord] = []
        if self.settings.import_secret_metadata:
            secrets, s_errors = self._discover_secrets(secret_use)
            errors.extend(s_errors)

        identities: List[IdentityRecord] = []
        for ns in self.settings.target_namespaces:
            try:
                sa_list = self.core.list_namespaced_service_account(ns).items
            except Exception as exc:
                errors.append(f"serviceaccount discovery failed in {ns}: {exc}")
                continue
            for sa in sa_list:
                key = (ns, sa.metadata.name)
                wl = workloads.get(key, [])
                image_pull = [s.name for s in (sa.image_pull_secrets or []) if getattr(s, "name", None)]
                secret_refs: List[str] = image_pull.copy()
                for w in wl:
                    secret_refs.extend(w.secret_volume_refs)
                    secret_refs.extend(w.envfrom_secret_refs)
                    secret_refs.extend(w.env_secret_key_refs)
                rec = IdentityRecord(
                    identity_category=_category(sa.metadata.name),
                    full_identity=f"system:serviceaccount:{ns}:{sa.metadata.name}",
                    namespace=ns,
                    name=sa.metadata.name,
                    uid=sa.metadata.uid,
                    created_at=_iso(sa.metadata.creation_timestamp),
                    labels=sa.metadata.labels or {},
                    annotations=sa.metadata.annotations or {},
                    automount_service_account_token=sa.automount_service_account_token,
                    image_pull_secrets=_uniq(image_pull),
                    workloads=wl,
                    rbac=rbac_map.get(key, ServiceAccountRbac()),
                    secrets_used=_uniq(secret_refs),
                )
                rec.risk = self._risk(rec)
                identities.append(rec)

        kube_version = "unknown"
        try:
            kube_version = self.version_api.get_code().git_version
        except Exception as exc:
            errors.append(f"kubernetes version query failed: {exc}")

        summary = Summary(
            service_account_count=len(identities),
            workload_count=sum(len(i.workloads) for i in identities),
            secret_metadata_count=len(secrets),
            high_risk_count=sum(1 for i in identities if i.risk and i.risk.risk_level == "HIGH"),
            critical_risk_count=sum(1 for i in identities if i.risk and i.risk.risk_level == "CRITICAL"),
        )
        return DiscoveryPayload(
            cluster={
                "cluster_id": self.settings.cluster_id,
                "cluster_name": self.settings.cluster_name,
                "kubernetes_version": kube_version,
                "timestamp": utc_now_iso(),
            },
            target_namespaces=self.settings.target_namespaces,
            summary=summary,
            identities=identities,
            secrets=secrets,
            errors=errors,
        )

    async def import_to_pam(self) -> ImportResponse:
        payload = await self.discover()
        status_code, body = await self._post_payload(payload.model_dump(mode="json"))
        ok = 200 <= status_code < 300
        self.last_run = LastRunState(
            timestamp=utc_now_iso(),
            action="import",
            success=ok,
            summary=payload.summary,
            errors=payload.errors,
            pam_status_code=status_code,
            pam_response=body,
        )
        return ImportResponse(imported=ok, pam_status_code=status_code, message="imported" if ok else "import failed", payload=payload)

    async def _post_payload(self, payload: Dict) -> tuple[int, Dict]:
        if not self.settings.pam_server_url.lower().startswith("https://"):
            raise ValueError("PAM_SERVER_URL must use HTTPS")
        url = f"{self.settings.pam_server_url.rstrip('/')}/api/kubernetes/nhi/import"
        headers = {
            "X-Agent-Client-ID": self.settings.agent_client_id,
            "X-Agent-Client-Secret": self.settings.agent_client_secret,
            "Content-Type": "application/json",
        }
        last_exc = None
        for i in range(3):
            try:
                async with httpx.AsyncClient(timeout=15.0) as client:
                    resp = await client.post(url, headers=headers, json=payload)
                    try:
                        return resp.status_code, resp.json()
                    except Exception:
                        return resp.status_code, {"text": resp.text[:2048]}
            except (httpx.TimeoutException, httpx.HTTPError) as exc:
                last_exc = exc
                if i < 2:
                    await asyncio.sleep(2 ** (i + 1))
        raise RuntimeError(f"PAM import failed: {last_exc}")

    def _discover_workloads(self):
        workloads = defaultdict(list)
        secret_use = defaultdict(lambda: {"used_by_workloads": [], "used_as_env": False, "used_as_volume": False, "used_as_image_pull_secret": False})
        errors: List[str] = []

        def track(ns: str, sec: str, w: str, *, env=False, vol=False, pull=False):
            e = secret_use[(ns, sec)]
            e["used_by_workloads"].append(w)
            e["used_as_env"] = e["used_as_env"] or env
            e["used_as_volume"] = e["used_as_volume"] or vol
            e["used_as_image_pull_secret"] = e["used_as_image_pull_secret"] or pull

        def add(kind: str, name: str, ns: str, spec, pod_count=None, node_name=None):
            sa = getattr(spec, "service_account_name", None) or "default"
            host_path = False
            sec_vols: List[str] = []
            env_refs: List[str] = []
            projected_token = False
            for vol in (getattr(spec, "volumes", None) or []):
                if getattr(vol, "host_path", None) is not None:
                    host_path = True
                if getattr(vol, "secret", None) and getattr(vol.secret, "secret_name", None):
                    sec_vols.append(vol.secret.secret_name)
                proj = getattr(vol, "projected", None)
                for src in (getattr(proj, "sources", None) or []):
                    if getattr(src, "service_account_token", None) is not None:
                        projected_token = True
                    if getattr(src, "secret", None) and getattr(src.secret, "name", None):
                        sec_vols.append(src.secret.name)
            privileged = False
            containers = getattr(spec, "containers", None) or []
            for c in containers:
                sc = getattr(c, "security_context", None)
                if sc and getattr(sc, "privileged", False):
                    privileged = True
                for env_from in (getattr(c, "env_from", None) or []):
                    sr = getattr(env_from, "secret_ref", None)
                    if sr and getattr(sr, "name", None):
                        env_refs.append(sr.name)
                for env in (getattr(c, "env", None) or []):
                    vf = getattr(env, "value_from", None)
                    if vf and getattr(vf, "secret_key_ref", None) and getattr(vf.secret_key_ref, "name", None):
                        env_refs.append(vf.secret_key_ref.name)
            for ips in (getattr(spec, "image_pull_secrets", None) or []):
                if getattr(ips, "name", None):
                    track(ns, ips.name, f"{kind}:{ns}/{name}", pull=True)
            for s in _uniq(sec_vols):
                track(ns, s, f"{kind}:{ns}/{name}", vol=True)
            for s in _uniq(env_refs):
                track(ns, s, f"{kind}:{ns}/{name}", env=True)
            workloads[(ns, sa)].append(WorkloadRef(kind=kind, name=name, namespace=ns, service_account_name=sa, pod_count=pod_count, node_name=node_name, container_names=[c.name for c in containers], images=[c.image for c in containers if getattr(c, "image", None)], privileged=privileged, hostNetwork=bool(getattr(spec, "host_network", False)), hostPID=bool(getattr(spec, "host_pid", False)), hostIPC=bool(getattr(spec, "host_ipc", False)), hostPath=host_path, secret_volume_refs=_uniq(sec_vols), envfrom_secret_refs=_uniq(env_refs), env_secret_key_refs=_uniq(env_refs), projected_service_account_token=projected_token))

        for ns in self.settings.target_namespaces:
            try:
                for pod in self.core.list_namespaced_pod(ns).items:
                    add("Pod", pod.metadata.name, ns, pod.spec, pod_count=1, node_name=getattr(pod.spec, "node_name", None))
            except Exception as exc:
                errors.append(f"pod discovery failed in {ns}: {exc}")
            listers = [
                ("Deployment", self.apps.list_namespaced_deployment, lambda o: o.spec.template.spec, lambda o: o.spec.replicas or 0),
                ("StatefulSet", self.apps.list_namespaced_stateful_set, lambda o: o.spec.template.spec, lambda o: o.spec.replicas or 0),
                ("DaemonSet", self.apps.list_namespaced_daemon_set, lambda o: o.spec.template.spec, lambda o: None),
                ("ReplicaSet", self.apps.list_namespaced_replica_set, lambda o: o.spec.template.spec, lambda o: o.spec.replicas or 0),
                ("Job", self.batch.list_namespaced_job, lambda o: o.spec.template.spec, lambda o: o.spec.parallelism or 0),
                ("CronJob", self.batch.list_namespaced_cron_job, lambda o: o.spec.job_template.spec.template.spec, lambda o: None),
            ]
            for kind, fn, gs, gc in listers:
                try:
                    for obj in fn(ns).items:
                        add(kind, obj.metadata.name, ns, gs(obj), pod_count=gc(obj))
                except Exception as exc:
                    errors.append(f"{kind} discovery failed in {ns}: {exc}")

        for entry in secret_use.values():
            entry["used_by_workloads"] = _uniq(entry["used_by_workloads"])
        return workloads, secret_use, errors

    def _discover_rbac(self):
        errors: List[str] = []
        out = defaultdict(ServiceAccountRbac)
        role_rules = {}
        cluster_role_rules = {}
        try:
            for role in self.rbac.list_role_for_all_namespaces().items:
                role_rules[(role.metadata.namespace, role.metadata.name)] = [RbacRule(apiGroups=r.api_groups or [], resources=r.resources or [], verbs=r.verbs or [], resourceNames=r.resource_names or [], nonResourceURLs=r.non_resource_u_r_ls or []) for r in (role.rules or [])]
        except Exception as exc:
            errors.append(f"role discovery failed: {exc}")
        try:
            for cr in self.rbac.list_cluster_role().items:
                cluster_role_rules[cr.metadata.name] = [RbacRule(apiGroups=r.api_groups or [], resources=r.resources or [], verbs=r.verbs or [], resourceNames=r.resource_names or [], nonResourceURLs=r.non_resource_u_r_ls or []) for r in (cr.rules or [])]
        except Exception as exc:
            errors.append(f"clusterrole discovery failed: {exc}")

        def apply_flags(flags, rule, source_name=None):
            res, verbs = set(rule.resources), set(rule.verbs)
            if source_name == "cluster-admin":
                flags.has_cluster_admin = True
            flags.has_wildcard_verbs = flags.has_wildcard_verbs or ("*" in verbs)
            flags.has_wildcard_resources = flags.has_wildcard_resources or ("*" in res)
            if "secrets" in res or "*" in res:
                flags.can_get_secrets = flags.can_get_secrets or ("get" in verbs or "*" in verbs)
                flags.can_list_secrets = flags.can_list_secrets or ("list" in verbs or "*" in verbs)
                flags.can_watch_secrets = flags.can_watch_secrets or ("watch" in verbs or "*" in verbs)
            if "pods" in res or "*" in res:
                flags.has_create_pods = flags.has_create_pods or ("create" in verbs or "*" in verbs)
            if res.intersection({"pods/exec", "pods/portforward", "pods/log"}) or "*" in res:
                flags.has_exec_like_access = True

        try:
            for rb in self.rbac.list_role_binding_for_all_namespaces().items:
                ns = rb.metadata.namespace
                if ns not in self.settings.target_namespaces:
                    continue
                rr = rb.role_ref
                rules = role_rules.get((ns, rr.name), []) if rr.kind == "Role" else cluster_role_rules.get(rr.name, [])
                for s in (rb.subjects or []):
                    if s.kind == "ServiceAccount" and s.namespace and s.name and s.namespace in self.settings.target_namespaces:
                        e = out[(s.namespace, s.name)]
                        e.role_bindings.append(f"{ns}/{rb.metadata.name}")
                        if rr.kind == "ClusterRole":
                            e.flags.cluster_wide_access = True
                        for r in rules:
                            e.rules.append(r)
                            apply_flags(e.flags, r, rr.name if rr.kind == "ClusterRole" else None)
        except Exception as exc:
            errors.append(f"rolebinding discovery failed: {exc}")

        try:
            for crb in self.rbac.list_cluster_role_binding().items:
                rr = crb.role_ref
                rules = cluster_role_rules.get(rr.name, []) if rr.kind == "ClusterRole" else []
                for s in (crb.subjects or []):
                    if s.kind == "ServiceAccount" and s.namespace and s.name and s.namespace in self.settings.target_namespaces:
                        e = out[(s.namespace, s.name)]
                        e.cluster_role_bindings.append(crb.metadata.name)
                        e.flags.cluster_wide_access = True
                        for r in rules:
                            e.rules.append(r)
                            apply_flags(e.flags, r, rr.name)
        except Exception as exc:
            errors.append(f"clusterrolebinding discovery failed: {exc}")

        for e in out.values():
            e.role_bindings = _uniq(e.role_bindings)
            e.cluster_role_bindings = _uniq(e.cluster_role_bindings)
        return out, errors

    def _discover_secrets(self, secret_use):
        out: List[SecretMetadataRecord] = []
        errors: List[str] = []
        for ns in self.settings.target_namespaces:
            try:
                for s in self.core.list_namespaced_secret(ns).items:
                    usage = secret_use.get((ns, s.metadata.name), {})
                    exp = None
                    if self.settings.parse_tls_cert_expiry and s.type == "kubernetes.io/tls" and s.data and "tls.crt" in s.data:
                        try:
                            cert = x509.load_pem_x509_certificate(base64.b64decode(s.data["tls.crt"]), default_backend())
                            exp = cert.not_valid_after.replace(tzinfo=timezone.utc).isoformat().replace("+00:00", "Z")
                        except Exception:
                            exp = None
                    out.append(SecretMetadataRecord(namespace=ns, name=s.metadata.name, uid=s.metadata.uid, type=s.type or "Opaque", created_at=_iso(s.metadata.creation_timestamp), labels=s.metadata.labels or {}, annotations=s.metadata.annotations or {}, key_names=sorted((s.data or {}).keys()), used_by_workloads=_uniq(list(usage.get("used_by_workloads", []))), used_as_env=bool(usage.get("used_as_env", False)), used_as_volume=bool(usage.get("used_as_volume", False)), used_as_image_pull_secret=bool(usage.get("used_as_image_pull_secret", False)), tls_cert_expiry=exp))
            except Exception as exc:
                errors.append(f"secret metadata discovery failed in {ns}: {exc}")
        return out, errors

    def _risk(self, i: IdentityRecord) -> RiskInfo:
        flags = i.rbac.flags
        reasons: List[str] = []
        recs: List[str] = []
        level = "LOW"
        score = 20
        if flags.has_cluster_admin:
            level, score = "CRITICAL", 100
            reasons.append("Service account is bound to cluster-admin.")
            recs.append("Avoid cluster-admin binding for this service account.")
        if flags.has_wildcard_verbs and flags.has_wildcard_resources:
            level, score = "CRITICAL", max(score, 95)
            reasons.append("RBAC grants wildcard verbs and wildcard resources.")
        if flags.can_get_secrets or flags.can_list_secrets or flags.can_watch_secrets:
            if level != "CRITICAL":
                level = "HIGH"
            score = max(score, 80)
            reasons.append("RBAC allows reading Kubernetes secrets APIs.")
            recs.append("Remove secret read permissions unless explicitly required.")
            recs.append("Use external secret injection instead of broad Kubernetes Secret read access.")
        if any(w.privileged for w in i.workloads):
            if level != "CRITICAL":
                level = "HIGH"
            score = max(score, 78)
            reasons.append("Used by workload with privileged container.")
        if any(w.kind == "DaemonSet" and (w.hostNetwork or w.hostPath) for w in i.workloads):
            if level != "CRITICAL":
                level = "HIGH"
            score = max(score, 82)
            reasons.append("Used by DaemonSet with hostNetwork or hostPath.")
            recs.append("Review DaemonSet hostPath and privileged access.")
        if flags.cluster_wide_access and i.namespace == "kube-system":
            if level != "CRITICAL":
                level = "HIGH"
            score = max(score, 76)
            reasons.append("Cluster-wide RBAC access in kube-system.")
        if bool(i.automount_service_account_token) and not i.rbac.rules and level == "LOW":
            level, score = "MEDIUM", max(score, 50)
            reasons.append("Token automount enabled though API usage is not evident.")
            recs.append("Disable automountServiceAccountToken where API access is not needed.")
        if i.image_pull_secrets and level == "LOW":
            level, score = "MEDIUM", max(score, 45)
            reasons.append("Image pull secrets attached to service account.")
        if i.name == "default":
            recs.append("Avoid using default service account for system workloads.")
        return RiskInfo(risk_level=level, risk_score=min(score, 100), risk_reasons=_uniq(reasons), recommendations=_uniq(recs))
