# Kubernetes FastAPI Agent

Production-oriented FastAPI agent (Python 3.11) for:
- authenticated secret metadata discovery
- conditional secret reveal based on validated request body

The agent is designed for in-cluster Kubernetes execution and uses the Kubernetes Python client.

## Features
- Header auth on every API endpoint (`X-Client-Id`, `X-Client-Secret`)
- Pluggable auth provider support (defaults to env-based provider)
- Metadata-only secret discovery:
  - namespace, name, type, labels, annotations, key names, creation timestamp
- Kubernetes NHI Guardian (plan + execute during secret import):
  - who created/changed a secret (best-effort from managed fields)
  - which pods consume it
  - which service accounts can access it (RBAC + workload inference)
  - whether it is old
  - whether it is unused
  - whether it is mounted in risky ways
  - whether a change requires pod restart
- Conditional reveal flow:
  - validates required fields before any Kubernetes secret data fetch
- Structured JSON logging
- Consistent JSON error responses
- Dependency injection for auth, Kubernetes client, and reveal service

## Environment Variables
Copy `.env.example` to `.env` and set values:

- `AGENT_CLIENT_ID` (required)
- `AGENT_CLIENT_SECRET` (required)
- `AGENT_APP_NAME` (default: `kube-agent`)
- `AGENT_LOG_LEVEL` (default: `INFO`)
- `AGENT_IN_CLUSTER` (default: `true`)
- `AGENT_KUBECONFIG_PATH` (optional, local dev)
- `AGENT_AUTH_PROVIDER_CLASS` (optional, import path for custom provider)
- `AGENT_ENABLE_DOCS` (default: `false`)
- `AGENT_ENABLE_CONFIG_UI` (default: `true`)
- `AGENT_DJANGO_ENV_OUTPUT_PATH` (default: `.env.django`)
- `AGENT_KUBE_SERVICE_NAME` (default: `kube-agent`)
- `AGENT_KUBE_SERVICE_NAMESPACE` (default: `kube-agent`)
- `AGENT_KUBE_SERVICE_PORT` (default: `8080`)
- `AGENT_RESTART_ON_ENV_WRITE` (default: `true`)
- `AGENT_RESTART_DELAY_SECONDS` (default: `0.5`)
- `AGENT_SYNC_AUTH_TO_K8S` (default: `true`)
- `AGENT_AUTH_SECRET_NAME` (default: `kube-agent-auth`)
- `AGENT_DEPLOYMENT_NAME` (default: `kube-agent`)

## API Endpoints
- `GET /health`
- `GET /agent/info`
- `GET /secrets` (metadata only)
- `POST /secrets/sync` (manual sync for table actions; metadata-only by default)
- `GET /secrets/{namespace}/{name}` (metadata only)
- `POST /validate-request` (auth + body validation only)
- `POST /reveal` (auth + body validation + decoded secret data)
- `GET /secrets/guardian/import/plan` (plan checks before import execution)
- `POST /secrets/guardian/import/execute` (run Guardian checks while importing secrets)
- `GET /config/ui` (frontend for Django env config)
- `GET /config/default-url` (returns default in-cluster service URL)
- `POST /config/env` (writes Django env file)

## Required Headers
You can use either format:

Option A (existing):
```
X-Client-Id: my-client
X-Client-Secret: super-secret
```

Option B (base64 `client_id:client_secret`):
```
X-Client-Auth: bXktY2xpZW50OnN1cGVyLXNlY3JldA==
```

Option C (also supported):
```
Authorization: Basic bXktY2xpZW50OnN1cGVyLXNlY3JldA==
```

## Reveal Request Body
```json
{
  "namespace": "default",
  "secret_name": "db-creds",
  "action": "reveal_secret",
  "requester": "django-control-plane",
  "reason": "jit approved request"
}
```

Validation rules:
- `action` must be `reveal_secret`
- `namespace`, `secret_name`, `requester`, `reason` must be non-empty

If any required field is missing/invalid, request is rejected and secret data is not fetched.

## Local Run
1. Create and activate a Python 3.11 virtualenv.
2. Install dependencies:
   ```bash
   pip install -r requirements.txt
   ```
3. Configure local env:
   - copy `.env.example` to `.env`
   - set `AGENT_IN_CLUSTER=false`
   - optionally set `AGENT_KUBECONFIG_PATH`
4. Start server:
   ```bash
   uvicorn agent.main:app --host 0.0.0.0 --port 8080
   ```

## Example curl
Metadata discovery:
```bash
curl -sS http://localhost:8080/secrets \
  -H "X-Client-Id: my-client" \
  -H "X-Client-Secret: super-secret"
```

Metadata discovery with base64 auth:
```bash
curl -sS http://localhost:8080/secrets \
  -H "X-Client-Auth: bXktY2xpZW50OnN1cGVyLXNlY3JldA=="
```

Manual sync (safe default: metadata only):
```bash
curl -sS -X POST http://localhost:8080/secrets/sync \
  -H "Content-Type: application/json" \
  -H "X-Client-Id: my-client" \
  -H "X-Client-Secret: super-secret" \
  -d '{
    "namespaces": ["default"],
    "include_secret_data": false
  }'
```

Validate request (no reveal):
```bash
curl -sS -X POST http://localhost:8080/validate-request \
  -H "Content-Type: application/json" \
  -H "X-Client-Id: my-client" \
  -H "X-Client-Secret: super-secret" \
  -d '{
    "namespace":"default",
    "secret_name":"db-creds",
    "action":"reveal_secret",
    "requester":"django-control-plane",
    "reason":"jit approved request"
  }'
```

Reveal:
```bash
curl -sS -X POST http://localhost:8080/reveal \
  -H "Content-Type: application/json" \
  -H "X-Client-Id: my-client" \
  -H "X-Client-Secret: super-secret" \
  -d '{
    "namespace":"default",
    "secret_name":"db-creds",
    "action":"reveal_secret",
    "requester":"django-control-plane",
    "reason":"jit approved request"
  }'
```

## Frontend Config For Django
Open:
```bash
http://localhost:8080/config/ui
```

Use the UI to enter:
- `client_id`
- `client_secret`
- agent URL (default in-cluster format):  
  `http://kube-agent.kube-agent.svc.cluster.local:8080`

Click `Save .env.django` to write:
- `KUBE_AGENT_URL`
- `KUBE_AGENT_CLIENT_ID`
- `KUBE_AGENT_CLIENT_SECRET`

Default output file path is `.env.django` (configurable via `AGENT_DJANGO_ENV_OUTPUT_PATH`).
By default, after writing the env file, the app exits and restarts (in Kubernetes this means pod/container restart). Disable with `AGENT_RESTART_ON_ENV_WRITE=false`.
When running in-cluster, config save also updates Kubernetes auth secret (`kube-agent-auth`) and triggers deployment restart so new credentials become active.

## Docker
Build:
```bash
docker build -t kube-agent:latest .
```

Run (local kubeconfig mode example):
```bash
docker run --rm -p 8080:8080 \
  -e AGENT_CLIENT_ID=my-client \
  -e AGENT_CLIENT_SECRET=super-secret \
  -e AGENT_IN_CLUSTER=false \
  kube-agent:latest
```

## Kubernetes Deployment Notes
1. Deploy this agent in-cluster with `AGENT_IN_CLUSTER=true`.
2. Set `AGENT_CLIENT_ID` and `AGENT_CLIENT_SECRET` via Kubernetes Secret or external secret manager.
3. Bind a ServiceAccount with minimal RBAC required to list/get secrets.

Example RBAC scope:
- verbs: `get`, `list`
- resource: `secrets`
- namespaces: only those required for your use case

4. Expose via internal ClusterIP service, API gateway, or service mesh.
5. Enforce network policies so only authorized workloads can call the agent.

## Local Kubernetes Setup (Kind or Minikube)
Manifests are included in the `k8s/` directory:
- `00-namespace.yaml`
- `01-agent-auth-secret.yaml`
- `02-rbac.yaml`
- `03-sample-target-secret.yaml`
- `04-deployment.yaml`
- `05-service.yaml`

1. Build image:
   ```bash
   docker build -t kube-agent:local .
   ```
2. Load image into your local cluster:
   - Kind:
     ```bash
     kind load docker-image kube-agent:local
     ```
   - Minikube:
     ```bash
     minikube image load kube-agent:local
     ```
3. Apply manifests:
   ```bash
   kubectl apply -f k8s/
   ```
4. Wait for pod readiness:
   ```bash
   kubectl -n kube-agent get pods -w
   ```
5. Port-forward for local API checks:
   ```bash
   kubectl -n kube-agent port-forward svc/kube-agent 8080:8080
   ```
6. Verify metadata endpoint:
   ```bash
   curl -sS http://localhost:8080/secrets/default/db-creds \
     -H "X-Client-Id: my-client" \
     -H "X-Client-Secret: super-secret"
   ```
7. Verify reveal endpoint:
   ```bash
   curl -sS -X POST http://localhost:8080/reveal \
     -H "Content-Type: application/json" \
     -H "X-Client-Id: my-client" \
     -H "X-Client-Secret: super-secret" \
     -d '{
       "namespace":"default",
       "secret_name":"db-creds",
       "action":"reveal_secret",
       "requester":"django-control-plane",
       "reason":"jit approved request"
     }'
   ```

## Security Notes
- Client secret is never logged.
- Secret values are never logged.
- Metadata endpoints never return secret values.
- Only `/reveal` returns decoded secret data after auth + request validation.
