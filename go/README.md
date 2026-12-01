# Securden Kubernetes access gateway and agent

This directory is a Go module that builds two separately deployed binaries. The gateway registers as a dedicated Application Server in Securden PAM; it is not an independent control plane and it never connects to the PAM database.

- `gateway`: the central HTTPS/mTLS control plane and Kubernetes reverse proxy.
- `agent`: an in-cluster process that enrolls once, opens an outbound WebSocket-over-mTLS tunnel, discovers metadata, and proxies authorized Kubernetes API traffic.

## Gateway Application Server registration

Create the gateway from **Kubernetes > Agents** in the PAM admin UI. PAM creates an Application Server entry with service type `KUBERNETES_GATEWAY` and displays these values once:

- `PAM_BASE_URL`
- `GATEWAY_PUBLIC_URL`
- `APP_SERVER_ID`
- `REGISTRATION_KEY`

Provide them to the separately installed gateway process. On first startup, the gateway exchanges the one-time registration key over validated HTTPS and persists its Application Server credential in `STATE_DIR/app_server_registration.json` with mode `0600`. It then sends an authenticated heartbeat every 30 seconds. Regenerating registration does not interrupt the active gateway; its old token is replaced only when a new service completes registration.

`PAM_CA_FILE` may point to a PEM CA bundle when PAM uses a private CA. TLS verification cannot be disabled.

## Trust and agent enrollment

The gateway creates a private CA and server identity under `STATE_DIR/pki`. Export `ca.crt` to the agent deployment as `securden-kube-agent-gateway-ca`; never export `ca.key`.

For an externally named gateway, mount a certificate valid for that DNS name and set both `SERVER_CERT_FILE` and `SERVER_KEY_FILE`. The generated development certificate covers localhost and the sample in-cluster service names only.

Django authenticates control calls with the encrypted Application Server credential created during registration:

1. `POST /v1/control/enrollment-tokens` with `{"agent_id":"...","expires_at":"RFC3339"}` returns the raw token once. The gateway persists only its SHA-256 digest and consumed state. Django should also store a digest and render the raw value once.
2. The agent generates its own RSA key and sends `POST /v1/enroll` with `agent_id`, the one-time `token`, and `csr_pem`.
3. The token is atomically consumed before a client certificate is issued. A signed, metadata-only `enrolled` webhook is sent to Django.
4. The agent connects outbound to `wss://gateway/v1/agents/connect`. The gateway verifies that the certificate CN is `agent:<agent_id>`.
5. After the tunnel is initialized, the agent immediately sends a discovery snapshot. Django idempotently imports namespaces and ServiceAccount metadata into PAM accounts and records one Account Activity for the completed import.

Webhook bodies have `Data` and `Headers` removed and are signed as `X-Securden-Signature: sha256=<hex HMAC-SHA256>`. The signing key is domain-separated from the registered Application Server token. Requests also carry `X-Securden-AppServer-ID`; Django verifies both the Application Server token and signature before accessing persisted state.

## Django control contract

- `POST /v1/control/agents/{agent_id}/commands` accepts a v1 envelope. `correlation_id` and `idempotency_key` are required. Discovery uses `type: "discover"` and returns a `snapshot`.
- `POST /v1/control/sessions` registers an expiring session.
- `DELETE /v1/control/sessions/{session_id}` revokes it and immediately cancels all active streams.
- `GET /v1/control/status` returns non-secret runtime health for the PAM admin panel.
- `/clusters/{cluster_uid}/*` is the kubeconfig server base URL.

The kubeconfig bearer credential is self-routing: `<session_id>.<random-secret>`. Register either that full token or only its random-secret portion in the session payload; the gateway accepts both forms in constant time. The optional `X-Securden-Session` header remains for non-kubectl clients.

Example session payload:

```json
{
  "id": "01J...",
  "agent_id": "agent-uuid",
  "token": "01J....high-entropy-secret",
  "user_id": "42",
  "org_id": "7",
  "cluster_uid": "kube-system-namespace-uid",
  "expires_at": "2026-10-14T15:30:00Z",
  "rules": [{
    "effect": "ALLOW",
    "verbs": ["get", "list", "watch"],
    "api_groups": ["", "apps"],
    "resources": ["pods", "deployments"],
    "namespaces": ["team-a"],
    "allow_watch": true
  }]
}
```

Rules are Kubernetes-aware and default-deny. Classification includes verb, API group, resource, subresource, namespace, name, watch, and connection upgrade. For a `REQUIRE_APPROVAL` rule, the gateway holds the original Kubernetes request for up to five minutes (and never beyond the session expiry), sends the exact-operation fingerprint to PAM, and resumes that same request only after an administrator approves it. A denial returns HTTP 403 and an unanswered request returns HTTP 504. Approvals are consumed once and must exactly match the canonical request and body hash. Request bodies above 1 MiB are denied because they cannot be safely inspected.

The fingerprint is lowercase SHA-256 hex of these newline-separated fields: `verb`, `api_group`, `version`, `namespace`, `resource`, `name`, `subresource`, watch (`0|1`), upgrade (`0|1`), and the lowercase SHA-256 hex of the exact body bytes. PAM sends `decision: "approved"` or `decision: "denied"` to `POST /v1/control/sessions/{session_id}/approvals`; the gateway signals the matching in-memory waiter without polling. Restarting the single-replica gateway cancels requests that are currently awaiting a decision.

Discovery imports namespace and ServiceAccount metadata only. Secret objects, legacy token-secret references, bearer tokens, kubeconfig material, and certificate keys are never included. Cluster type is inferred as generic Kubernetes, GKE, or OpenShift.

## Build and test

```sh
go test ./...
docker build -f deploy/Dockerfile --target gateway -t securden/kube-gateway:dev .
docker build -f deploy/Dockerfile --target agent -t securden/kube-agent:dev .
```

The sample RBAC intentionally grants only common discovery, workload, exec, attach, and port-forward operations. Extend it for additional API groups only after matching PAM policy is configured. The agent's Kubernetes RBAC is always an upper bound on broker permissions.

## Current boundaries

- Gateway state is single-replica local/PVC state. HA needs a transactional shared token/session store and coordinated tunnel ownership.
- Broker-only access is implemented. Direct temporary ServiceAccount, TokenRequest, Role, and RoleBinding provisioning is not enabled; the Django lifecycle rows and scheduler do not claim a grant was revoked when the agent rejects that unsupported command.
- Generic Kubernetes, GKE, and OpenShift are detected, but provider IAM/OAuth user enumeration is intentionally not attempted.
- Linux WebSSH records the terminal stream, but unrestricted `exec`/`rsh` content is not a reliable shell-command enforcement boundary.
- Policy body handling fingerprints the complete payload and enforces a size limit; schema-aware admission checks are an extension point.
- The tunnel supports HTTP streaming and RFC 6455 upgrades. Kubernetes clients that negotiate legacy SPDY should be validated against the target Kubernetes version; modern WebSocket streaming is preferred.
