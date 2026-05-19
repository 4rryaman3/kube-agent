# kube-agent

This repository runs a FastAPI Kubernetes agent from `agent.main`.

## Added in existing app

NHI import module integrated into current authenticated API:

- `POST /discover/nhi`
- `POST /import/nhi`
- `GET /last-run`
- `GET /ready`

These are on the existing protected router, so your current auth headers are still required (`X-Client-Id` / `X-Client-Secret`, or existing basic header flow).

## Security guarantees

- No Kubernetes Secret values are exported by NHI discovery/import.
- No secret values are logged.
- Secret export includes metadata only (type, key names, usage refs, optional `tls.crt` expiry).
- PAM import requires HTTPS and uses:
  - `X-Agent-Client-ID`
  - `X-Agent-Client-Secret`

## Environment variables used by NHI module

- `PAM_SERVER_URL`
- `AGENT_CLIENT_ID`
- `AGENT_CLIENT_SECRET`
- `CLUSTER_NAME`
- `CLUSTER_ID` (optional)
- `TARGET_NAMESPACES` (default `kube-system`, comma-separated)
- `DISCOVERY_INTERVAL_SECONDS` (default `300`)
- `IMPORT_SECRET_METADATA` (default `true`)
- `PARSE_TLS_CERT_EXPIRY` (default `true`)
- `SCHEDULER_ENABLED` (default `true`)

## Run

```bash
pip install -r requirements.txt
uvicorn agent.main:app --host 0.0.0.0 --port 8080
```

## Docker

```bash
docker build -t kube-agent:latest .
docker run --rm -p 8080:8080 kube-agent:latest
```