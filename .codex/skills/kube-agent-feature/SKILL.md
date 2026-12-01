# Kube Agent Feature Implementation Skill

## When to use
Use this skill when implementing or modifying features in the `kube-agent` repository.

## Repository map
- `agent/main.py`: FastAPI app bootstrap, router registration, scheduler startup/shutdown.
- `agent/api/routes.py`: Public/protected HTTP endpoints; endpoint-to-service wiring.
- `agent/api/dependencies.py`: Dependency providers for settings, Kubernetes clients, and services.
- `agent/config/settings.py`: Environment-driven settings and validation.
- `agent/auth/*`: Request authentication strategy.
- `agent/services/*`: Business logic (NHI import, secrets, reveal, guardian, django config).
- `agent/schemas/*`: Pydantic request/response contracts.
- `agent/kubernetes/client.py`: Kubernetes client/config loaders.
- `k8s/*.yaml`: Runtime Kubernetes manifests and RBAC.

## Runtime shape
- API framework: FastAPI with JSON error wrappers from `agent/api/errors.py`.
- Auth: All protected routes require `require_auth` (`X-Client-Id`/`X-Client-Secret` or basic-style encoded header).
- Settings: `AGENT_`-prefixed env vars; also accepts `KUBE_AGENT_CLIENT_ID`/`KUBE_AGENT_CLIENT_SECRET` fallbacks.
- Scheduler: If `AGENT_SCHEDULER_ENABLED=true`, a startup loop runs `NhiService.import_to_pam()` every `AGENT_DISCOVERY_INTERVAL_SECONDS`.
- Kubernetes config: Tries in-cluster first, then local kubeconfig.

## Feature implementation workflow
1. Define contract first in `agent/schemas/`.
2. Implement core behavior in the most specific `agent/services/` module.
3. Add/update dependency wiring in `agent/api/dependencies.py` only if new constructor deps are needed.
4. Expose endpoint in `agent/api/routes.py` with appropriate router:
   - `public_router` for unauthenticated endpoints.
   - `protected_router` for authenticated endpoints.
5. Raise `AppError` (or domain-specific error) for expected failures instead of raw exceptions.
6. Extend `.env.example` with any new `AGENT_*` settings.
7. If Kubernetes permissions/resources change, update matching files in `k8s/` (especially RBAC/deployment env vars).

## Existing feature boundaries
- `NhiService`: Discovery/import pipeline, risk scoring, PAM push (HTTPS required), scheduler target.
- `SecretService`: Secret metadata listing/sync and optional data reveal.
- `RevealService`: Validation + audited reveal flow.
- `GuardianService`: Secret hygiene/risk analysis and inferred RBAC access.
- `DjangoConfigService`: Writes Django env file, syncs auth secret to Kubernetes, restarts deployment.

## Safety invariants
- Do not log raw Kubernetes secret values.
- Keep sensitive responses explicit and intentional (only endpoints meant to reveal data should do so).
- Preserve HTTPS enforcement for PAM import paths.
- Keep auth checks on all non-public endpoints.
- Avoid broadening RBAC rules unless required by the feature.

## Local dev commands
- Install deps: `pip install -r requirements.txt`
- Run app: `uvicorn agent.main:app --host 0.0.0.0 --port 8080`
- Docker build/run:
  - `docker build -t kube-agent:latest .`
  - `docker run --rm -p 8080:8080 kube-agent:latest`

## Quick implementation checklist
- [ ] Schema added/updated in `agent/schemas`.
- [ ] Service logic added/updated in `agent/services`.
- [ ] Route added/updated with correct auth boundary.
- [ ] Error handling uses `AppError`-style responses.
- [ ] New env vars documented in `.env.example`.
- [ ] Kubernetes manifest/RBAC changes reflected in `k8s/`.
- [ ] Manual endpoint smoke test done (`/health`, affected endpoint, and auth path).

## Notes for NHI-related changes
- `NhiService` stores process-local `last_run`; restarting process resets it.
- Import retries are exponential backoff for transient HTTP errors (3 attempts).
- Discovery scope is controlled by `target_namespaces` derived from `AGENT_TARGET_NAMESPACES`.
