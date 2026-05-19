import logging
import os
import time
from typing import Annotated

from fastapi import APIRouter, BackgroundTasks, Depends, Query
from fastapi.responses import HTMLResponse

from agent.api.dependencies import (
    get_nhi_service,
    get_kubernetes_apps_client,
    get_kubernetes_client,
    get_django_config_service,
    get_guardian_service,
    get_reveal_service,
    get_secret_service,
)
from agent.api.errors import AppError
from agent.auth.dependencies import require_auth
from agent.config.settings import Settings, get_settings
from agent.schemas.common import AgentInfoResponse, HealthResponse, ValidationResponse
from agent.schemas.nhi import DiscoveryPayload, ImportResponse, LastRunState
from agent.schemas.config_ui import (
    DefaultAgentUrlResponse,
    DjangoEnvConfigRequest,
    DjangoEnvConfigResponse,
)
from agent.schemas.reveal import RevealRequest
from agent.schemas.guardian import GuardianExecuteResponse, GuardianPlanResponse
from agent.schemas.secrets import (
    SecretListResponse,
    SecretMetadata,
    SecretRevealResponse,
    SecretSyncRequest,
    SecretSyncResponse,
)
from agent.services.django_config_service import DjangoConfigService
from agent.services.guardian_service import GuardianService
from agent.services.reveal_service import RevealService
from agent.services.secret_service import SecretService
from agent.services.nhi_service import NhiService
from kubernetes.client import AppsV1Api, CoreV1Api

logger = logging.getLogger(__name__)
protected_router = APIRouter(dependencies=[Depends(require_auth)])
public_router = APIRouter()


def _restart_process_after_delay(delay_seconds: float) -> None:
    time.sleep(max(delay_seconds, 0.0))
    os._exit(0)


@public_router.get("/config/default-url", response_model=DefaultAgentUrlResponse)
def get_default_agent_url(
    settings: Annotated[Settings, Depends(get_settings)],
    config_service: Annotated[DjangoConfigService, Depends(get_django_config_service)],
) -> DefaultAgentUrlResponse:
    if not settings.enable_config_ui:
        raise AppError(
            code="not_found",
            message="Not found",
            status_code=404,
        )
    return DefaultAgentUrlResponse(agent_url=config_service.get_default_agent_url())


@public_router.post("/config/env", response_model=DjangoEnvConfigResponse)
def write_django_env(
    background_tasks: BackgroundTasks,
    body: DjangoEnvConfigRequest,
    settings: Annotated[Settings, Depends(get_settings)],
    config_service: Annotated[DjangoConfigService, Depends(get_django_config_service)],
    core_v1_api: Annotated[CoreV1Api, Depends(get_kubernetes_client)],
    apps_v1_api: Annotated[AppsV1Api, Depends(get_kubernetes_apps_client)],
) -> DjangoEnvConfigResponse:
    if not settings.enable_config_ui:
        raise AppError(
            code="not_found",
            message="Not found",
            status_code=404,
        )
    response = config_service.write_django_env_file(body)
    if settings.sync_auth_to_k8s and settings.in_cluster:
        config_service.sync_auth_to_kubernetes(core_v1_api)
        config_service.restart_agent_deployment(apps_v1_api)
        return response
    if settings.restart_on_env_write:
        logger.info("Restart scheduled after env write")
        background_tasks.add_task(_restart_process_after_delay, settings.restart_delay_seconds)
    return response


@public_router.get("/config/ui", response_class=HTMLResponse)
def config_ui(settings: Annotated[Settings, Depends(get_settings)]) -> str:
    if not settings.enable_config_ui:
        raise AppError(
            code="not_found",
            message="Not found",
            status_code=404,
        )
    return """
<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width,initial-scale=1" />
  <title>Kube Agent Django Config</title>
  <style>
    :root {
      --bg: #f6f8fc;
      --panel: #ffffff;
      --text: #0f172a;
      --muted: #4b5563;
      --accent: #065f46;
      --border: #dbeafe;
      --danger: #b91c1c;
    }
    body {
      margin: 0;
      background: radial-gradient(circle at top right, #dbeafe, #f6f8fc 40%);
      font-family: "Segoe UI", Tahoma, Geneva, Verdana, sans-serif;
      color: var(--text);
    }
    .wrap {
      max-width: 760px;
      margin: 40px auto;
      padding: 24px;
    }
    .card {
      background: var(--panel);
      border: 1px solid var(--border);
      border-radius: 14px;
      padding: 20px;
      box-shadow: 0 10px 28px rgba(2, 6, 23, 0.08);
    }
    h1 {
      margin: 0 0 10px;
      font-size: 1.45rem;
    }
    p {
      color: var(--muted);
      margin-top: 0;
    }
    label {
      display: block;
      font-weight: 600;
      margin: 14px 0 6px;
    }
    input {
      width: 100%;
      box-sizing: border-box;
      border: 1px solid #cbd5e1;
      border-radius: 10px;
      padding: 10px 12px;
      font-size: 14px;
    }
    .actions {
      display: flex;
      gap: 10px;
      margin-top: 18px;
      flex-wrap: wrap;
    }
    button {
      border: 0;
      border-radius: 10px;
      padding: 10px 16px;
      cursor: pointer;
      color: #fff;
      font-weight: 600;
      background: var(--accent);
    }
    button.secondary {
      background: #334155;
    }
    .status {
      margin-top: 14px;
      font-weight: 600;
    }
    .status.error {
      color: var(--danger);
    }
    pre {
      margin-top: 16px;
      background: #0b1220;
      color: #e2e8f0;
      border-radius: 12px;
      padding: 14px;
      overflow: auto;
    }
  </style>
</head>
<body>
  <div class="wrap">
    <div class="card">
      <h1>Django Kube-Agent Env Config</h1>
      <p>Enter Kubernetes service URL, then generate/store a Django env file. Client credentials are sourced from Kubernetes secret only.</p>

      <label for="agent_url">Kube Agent URL (inside Kubernetes)</label>
      <input id="agent_url" placeholder="http://kube-agent.kube-agent.svc.cluster.local:8080" />

      <div class="actions">
        <button id="save_btn">Save .env.django</button>
        <button id="copy_btn" class="secondary" type="button">Copy Env Block</button>
      </div>

      <div id="status" class="status"></div>
      <pre id="env_preview"></pre>
    </div>
  </div>

  <script>
    const keys = {
      url: "kube_agent_url",
    };

    const agentUrlInput = document.getElementById("agent_url");
    const statusEl = document.getElementById("status");
    const previewEl = document.getElementById("env_preview");

    async function loadDefaultUrl() {
      try {
        const resp = await fetch("/config/default-url");
        if (!resp.ok) return;
        const data = await resp.json();
        if (!localStorage.getItem(keys.url)) {
          agentUrlInput.value = data.agent_url || "";
        }
      } catch (_) {}
    }

    function loadFromStorage() {
      const url = localStorage.getItem(keys.url);
      if (url) agentUrlInput.value = url;
      refreshPreview();
    }

    function refreshPreview() {
      const block = [
        `KUBE_AGENT_URL=${agentUrlInput.value || ""}`,
        `KUBE_AGENT_CLIENT_ID=<from-kubernetes-secret>`,
        `KUBE_AGENT_CLIENT_SECRET=<from-kubernetes-secret>`,
      ].join("\\n");
      previewEl.textContent = block;
    }

    function persistToBrowser() {
      localStorage.setItem(keys.url, agentUrlInput.value.trim());
    }

    async function saveEnvFile() {
      statusEl.classList.remove("error");
      statusEl.textContent = "";
      persistToBrowser();
      refreshPreview();

      const payload = {
        agent_url: agentUrlInput.value.trim(),
      };

      try {
        const resp = await fetch("/config/env", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify(payload),
        });
        const data = await resp.json();
        if (!resp.ok) {
          statusEl.classList.add("error");
          statusEl.textContent = data?.error?.message || "Failed to save env file";
          return;
        }
        statusEl.textContent = `Saved: ${data.output_path}`;
      } catch (_) {
        statusEl.classList.add("error");
        statusEl.textContent = "Network error while saving env file";
      }
    }

    async function copyEnvBlock() {
      persistToBrowser();
      refreshPreview();
      try {
        await navigator.clipboard.writeText(previewEl.textContent);
        statusEl.classList.remove("error");
        statusEl.textContent = "Env block copied";
      } catch (_) {
        statusEl.classList.add("error");
        statusEl.textContent = "Clipboard copy failed";
      }
    }

    document.getElementById("save_btn").addEventListener("click", saveEnvFile);
    document.getElementById("copy_btn").addEventListener("click", copyEnvBlock);
    [agentUrlInput].forEach((el) => {
      el.addEventListener("input", refreshPreview);
    });

    loadFromStorage();
    loadDefaultUrl().then(refreshPreview);
  </script>
</body>
</html>
"""


@protected_router.get("/health", response_model=HealthResponse)
def health() -> HealthResponse:
    return HealthResponse(status="ok")


@protected_router.get("/ready")
def ready(
    settings: Annotated[Settings, Depends(get_settings)],
    core_v1_api: Annotated[CoreV1Api, Depends(get_kubernetes_client)],
) -> dict:
    missing = []
    if not settings.pam_server_url:
        missing.append("PAM_SERVER_URL")
    if not settings.agent_client_id:
        missing.append("AGENT_CLIENT_ID")
    if not settings.agent_client_secret:
        missing.append("AGENT_CLIENT_SECRET")
    try:
        core_v1_api.get_api_resources()
    except Exception as exc:
        raise AppError(code="k8s_unreachable", message=f"Kubernetes API not reachable: {exc}", status_code=503)
    return {"ready": len(missing) == 0, "missing_config": missing}


@protected_router.post("/discover/nhi", response_model=DiscoveryPayload)
async def discover_nhi(
    nhi_service: Annotated[NhiService, Depends(get_nhi_service)],
) -> DiscoveryPayload:
    payload = await nhi_service.discover()
    nhi_service.last_run = LastRunState(
        timestamp=payload.cluster.get("timestamp"),
        action="discover",
        success=True,
        summary=payload.summary,
        errors=payload.errors,
    )
    return payload


@protected_router.post("/import/nhi", response_model=ImportResponse)
async def import_nhi(
    nhi_service: Annotated[NhiService, Depends(get_nhi_service)],
) -> ImportResponse:
    return await nhi_service.import_to_pam()


@protected_router.get("/last-run", response_model=LastRunState)
def get_last_run(
    nhi_service: Annotated[NhiService, Depends(get_nhi_service)],
) -> LastRunState:
    return nhi_service.last_run


@protected_router.get("/agent/info", response_model=AgentInfoResponse)
def agent_info(settings: Annotated[Settings, Depends(get_settings)]) -> AgentInfoResponse:
    return AgentInfoResponse(
        app_name=settings.app_name,
        version=settings.app_version,
        in_cluster=settings.in_cluster,
    )


@protected_router.get("/secrets", response_model=SecretListResponse)
def list_secrets(
    secret_service: Annotated[SecretService, Depends(get_secret_service)],
) -> SecretListResponse:
    return SecretListResponse(items=secret_service.list_secret_metadata())


@protected_router.post("/secrets/sync", response_model=SecretSyncResponse)
def sync_secrets(
    body: SecretSyncRequest,
    secret_service: Annotated[SecretService, Depends(get_secret_service)],
) -> SecretSyncResponse:
    return secret_service.sync_secrets(
        namespaces=body.namespaces,
        include_secret_data=body.include_secret_data,
    )


@protected_router.get("/secrets/{namespace}/{name}", response_model=SecretMetadata)
def get_secret(
    namespace: str,
    name: str,
    secret_service: Annotated[SecretService, Depends(get_secret_service)],
) -> SecretMetadata:
    return secret_service.get_secret_metadata(namespace=namespace, name=name)


@protected_router.post("/validate-request", response_model=ValidationResponse)
def validate_request(
    body: RevealRequest,
    reveal_service: Annotated[RevealService, Depends(get_reveal_service)],
) -> ValidationResponse:
    reveal_service.validate_request(body)
    return ValidationResponse(valid=True, message="Request is valid for reveal flow")


@protected_router.post("/reveal", response_model=SecretRevealResponse)
def reveal_secret(
    body: RevealRequest,
    reveal_service: Annotated[RevealService, Depends(get_reveal_service)],
) -> SecretRevealResponse:
    return reveal_service.reveal(body)


@protected_router.get("/secrets/guardian/import/plan", response_model=GuardianPlanResponse)
def guardian_import_plan(
    guardian_service: Annotated[GuardianService, Depends(get_guardian_service)],
    old_secret_days: int = Query(90, ge=1, le=3650),
) -> GuardianPlanResponse:
    return guardian_service.plan(old_secret_days=old_secret_days)


@protected_router.post("/secrets/guardian/import/execute", response_model=GuardianExecuteResponse)
def guardian_import_execute(
    guardian_service: Annotated[GuardianService, Depends(get_guardian_service)],
    old_secret_days: int = Query(90, ge=1, le=3650),
) -> GuardianExecuteResponse:
    return guardian_service.execute(old_secret_days=old_secret_days)
