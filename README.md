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

## API Endpoints
- `GET /health`
- `GET /agent/info`
- `GET /secrets` (metadata only)
- `GET /secrets/{namespace}/{name}` (metadata only)
- `POST /validate-request` (auth + body validation only)
- `POST /reveal` (auth + body validation + decoded secret data)

## Required Headers
```
X-Client-Id: my-client
X-Client-Secret: super-secret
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
