package gateway

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	v1 "securden.com/pam/kube-agent/api/v1"
	"securden.com/pam/kube-agent/internal/policy"
	"securden.com/pam/kube-agent/internal/session"
	"securden.com/pam/kube-agent/internal/tunnel"
)

func TestCloneSafeHeadersDropsCredentialsAndImpersonation(t *testing.T) {
	in := http.Header{
		"Authorization":        []string{"Bearer must-not-forward"},
		"Cookie":               []string{"session=must-not-forward"},
		"Impersonate-User":     []string{"system:admin"},
		"X-Securden-Session":   []string{"session"},
		"X-Kubernetes-Request": []string{"safe"},
	}
	out := cloneSafeHeaders(in)
	if len(out) != 1 || out["X-Kubernetes-Request"][0] != "safe" {
		t.Fatalf("unsafe proxy headers: %#v", out)
	}
}

func TestProtectedNodeProxyRequest(t *testing.T) {
	proxy := policy.Request{Verb: "get", Resource: "nodes", Name: "n1", Subresource: "proxy"}
	base := "/api/v1/nodes/n1/proxy"
	tests := []struct {
		name, path, query string
		request           policy.Request
		want              bool
	}{
		{"agent logs", base + "/containerLogs/securden-kube-agent/securden-kube-agent-0/agent", "", proxy, true},
		{"agent in query", base + "/logs/", "query=securden%2Dkube-agent", proxy, true},
		{"encoded path", base + "/run/securden%2Dkube-agent/x/y", "", proxy, true},
		{"other pod", base + "/containerLogs/default/web/app", "tailLines=5", proxy, false},
		{"node object", "/api/v1/nodes/securden-kube-agent", "", policy.Request{Verb: "get", Resource: "nodes"}, false},
	}
	for _, test := range tests {
		if got := isProtectedNodeProxyRequest(test.request, test.path, test.query); got != test.want {
			t.Errorf("%s: got %v, want %v", test.name, got, test.want)
		}
	}
}

func TestProtectedAgentMutation(t *testing.T) {
	tests := []struct {
		name    string
		request policy.Request
		want    bool
	}{
		{"delete agent pod", policy.Request{Verb: "delete", Namespace: "securden-kube-agent", Resource: "pods", Name: "securden-kube-agent-0"}, true},
		{"patch agent statefulset", policy.Request{Verb: "patch", APIGroup: "apps", Namespace: "securden-kube-agent", Resource: "statefulsets", Name: "securden-kube-agent"}, true},
		{"delete agent namespace", policy.Request{Verb: "delete", Resource: "namespaces", Name: "securden-kube-agent"}, true},
		{"delete agent cluster role", policy.Request{Verb: "delete", APIGroup: "rbac.authorization.k8s.io", Resource: "clusterroles", Name: "securden-kube-agent"}, true},
		{"read agent pod", policy.Request{Verb: "get", Namespace: "securden-kube-agent", Resource: "pods", Name: "securden-kube-agent-0"}, true},
		{"list agent secrets", policy.Request{Verb: "list", Namespace: "securden-kube-agent", Resource: "secrets"}, true},
		{"delete workload in another namespace", policy.Request{Verb: "delete", Namespace: "production", Resource: "deployments", Name: "api"}, false},
		{"list namespaces", policy.Request{Verb: "list", Resource: "namespaces"}, false},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if got := isProtectedAgentAccess(test.request); got != test.want {
				t.Fatalf("isProtectedAgentAccess(%+v) = %v, want %v", test.request, got, test.want)
			}
		})
	}
}

func TestProtectedAgentFieldSelectorAndListFiltering(t *testing.T) {
	req := policy.Request{Verb: "list", Resource: "pods"}
	if !isProtectedAgentRequest(req, "fieldSelector=metadata.namespace%3Dsecurden-kube-agent") {
		t.Fatal("expected fieldSelector targeting securden-kube-agent to be blocked")
	}
	if !isProtectedAgentRequest(req, "fieldSelector=status.phase%3DRunning,metadata.namespace%3D%3Dsecurden-kube-agent") {
		t.Fatal("expected compound fieldSelector targeting securden-kube-agent to be blocked")
	}
	if isProtectedAgentRequest(req, "fieldSelector=metadata.namespace!%3Dsecurden-kube-agent") {
		t.Fatal("did not expect != fieldSelector to be blocked")
	}

	listJSON := []byte(`{"kind":"SecretList","items":[{"metadata":{"name":"app-secret","namespace":"default"}},{"metadata":{"name":"securden-kube-agent-enrollment","namespace":"securden-kube-agent"}}]}`)
	filtered, changed := filterProtectedListBody(listJSON, "secrets")
	if !changed || strings.Contains(string(filtered), "securden-kube-agent-enrollment") || !strings.Contains(string(filtered), "app-secret") {
		t.Fatalf("unexpected filtered SecretList: changed=%v body=%s", changed, string(filtered))
	}

	tableJSON := []byte(`{"kind":"Table","columnDefinitions":[{"name":"Name"},{"name":"Namespace"}],"rows":[{"cells":["app-pod","default"],"object":{"metadata":{"name":"app-pod","namespace":"default"}}},{"cells":["securden-kube-agent-0","securden-kube-agent"],"object":{"metadata":{"name":"securden-kube-agent-0","namespace":"securden-kube-agent"}}}]}`)
	filteredTable, changedTable := filterProtectedListBody(tableJSON, "pods")
	if !changedTable || strings.Contains(string(filteredTable), "securden-kube-agent-0") || !strings.Contains(string(filteredTable), "app-pod") {
		t.Fatalf("unexpected filtered Table: changed=%v body=%s", changedTable, string(filteredTable))
	}

	if !isProtectedWatchEventLine([]byte(`{"type":"ADDED","object":{"metadata":{"name":"securden-kube-agent-0","namespace":"securden-kube-agent"}}}`), "pods") {
		t.Fatal("expected protected watch event to be filtered")
	}
	if isProtectedWatchEventLine([]byte(`{"type":"ADDED","object":{"metadata":{"name":"app-0","namespace":"default"}}}`), "pods") {
		t.Fatal("did not expect normal watch event to be filtered")
	}
}

func TestAuditEmitRetriesOnTransientError(t *testing.T) {
	attempts := 0
	webhook := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		attempts++
		if attempts < 3 {
			http.Error(w, "temporary error", http.StatusBadGateway)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer webhook.Close()

	server := &Server{
		WebhookURL:     webhook.URL,
		WebhookSecret:  "secret",
		HTTP:           webhook.Client(),
		auditRetryBase: 5 * time.Millisecond,
	}
	server.emitWithRetry(v1.Envelope{Type: v1.TypeProxyAudit, CorrelationID: "retry-test"})
	if attempts != 3 {
		t.Fatalf("expected 3 attempts, got %d", attempts)
	}
}

func TestStatusRequiresInternalAuthenticationAndReportsRuntime(t *testing.T) {
	server := &Server{
		Sessions:        session.NewStore(),
		Hub:             tunnel.NewHub(nil),
		InternalKey:     "registered-token",
		AppServerID:     42,
		Version:         "test-version",
		EnrollmentCAPEM: "public-gateway-ca",
		StartedAt:       time.Now().UTC(),
		commandResults:  map[string]v1.Envelope{},
		activeBySession: map[string]int{},
	}
	handler := server.Routes()

	unauthorized := httptest.NewRecorder()
	handler.ServeHTTP(unauthorized, httptest.NewRequest(http.MethodGet, "/v1/control/status", nil))
	if unauthorized.Code != http.StatusUnauthorized {
		t.Fatalf("status without token = %d, want %d", unauthorized.Code, http.StatusUnauthorized)
	}

	request := httptest.NewRequest(http.MethodGet, "/v1/control/status", nil)
	request.Header.Set("X-Securden-Internal-Key", "registered-token")
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("status with token = %d, want %d", response.Code, http.StatusOK)
	}
	var payload struct {
		Status          string `json:"status"`
		Version         string `json:"version"`
		AppServerID     int64  `json:"app_server_id"`
		ConnectedAgents int    `json:"connected_agents"`
		EnrollmentCAPEM string `json:"enrollment_ca_pem"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &payload); err != nil {
		t.Fatal(err)
	}
	if payload.Status != "ok" || payload.Version != "test-version" || payload.AppServerID != 42 ||
		payload.ConnectedAgents != 0 || payload.EnrollmentCAPEM != "public-gateway-ca" {
		t.Fatalf("unexpected status payload: %#v", payload)
	}
}

func TestApprovalStatusUsesOpaqueActiveSessionIDAndReportsPendingState(t *testing.T) {
	store := session.NewStore()
	if err := store.Put(v1.Session{ID: "session-status", AgentID: "agent", Token: "session-status.secret", ExpiresAt: time.Now().Add(time.Minute)}); err != nil {
		t.Fatal(err)
	}
	server := &Server{
		Sessions:        store,
		Hub:             tunnel.NewHub(nil),
		commandResults:  map[string]v1.Envelope{},
		activeBySession: map[string]int{},
	}
	server.setPendingApproval("session-status", "request-1", true)

	request := httptest.NewRequest(http.MethodGet, "/v1/sessions/session-status/approval-status", nil)
	response := httptest.NewRecorder()
	server.Routes().ServeHTTP(response, request)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), `"pending":true`) {
		t.Fatalf("unexpected approval status: code=%d body=%s", response.Code, response.Body.String())
	}

	missing := httptest.NewRecorder()
	server.Routes().ServeHTTP(missing, httptest.NewRequest(http.MethodGet, "/v1/sessions/unknown/approval-status", nil))
	if missing.Code != http.StatusNotFound {
		t.Fatalf("status for unknown session = %d, want %d", missing.Code, http.StatusNotFound)
	}
}

func TestApprovalDecisionEndpointWakesPendingRequest(t *testing.T) {
	store := session.NewStore()
	if err := store.Put(v1.Session{ID: "session-approval", AgentID: "agent", Token: "token", ExpiresAt: time.Now().Add(time.Minute)}); err != nil {
		t.Fatal(err)
	}
	server := &Server{
		Sessions:        store,
		Hub:             tunnel.NewHub(nil),
		InternalKey:     "registered-token",
		commandResults:  map[string]v1.Envelope{},
		activeBySession: map[string]int{},
	}
	waiting := make(chan struct{})
	decision := make(chan error, 1)
	go func() {
		decision <- store.WaitForApproval(context.Background(), "session-approval", "fingerprint", func() error {
			close(waiting)
			return nil
		})
	}()
	<-waiting

	body, _ := json.Marshal(v1.OperationApproval{Fingerprint: "fingerprint", Decision: "denied", ExpiresAt: time.Now().Add(time.Minute)})
	request := httptest.NewRequest(http.MethodPost, "/v1/control/sessions/session-approval/approvals", bytes.NewReader(body))
	request.Header.Set("X-Securden-Internal-Key", "registered-token")
	response := httptest.NewRecorder()
	server.Routes().ServeHTTP(response, request)

	if response.Code != http.StatusCreated {
		t.Fatalf("decision response = %d, want %d", response.Code, http.StatusCreated)
	}
	if err := <-decision; !errors.Is(err, session.ErrApprovalDenied) {
		t.Fatalf("pending request returned %v", err)
	}
}

func TestApprovalDecisionEndpointRejectsLateDecision(t *testing.T) {
	store := session.NewStore()
	if err := store.Put(v1.Session{ID: "session-late", AgentID: "agent", Token: "token", ExpiresAt: time.Now().Add(time.Minute)}); err != nil {
		t.Fatal(err)
	}
	server := &Server{
		Sessions:        store,
		Hub:             tunnel.NewHub(nil),
		InternalKey:     "registered-token",
		commandResults:  map[string]v1.Envelope{},
		activeBySession: map[string]int{},
	}
	body, _ := json.Marshal(v1.OperationApproval{Fingerprint: "fingerprint", Decision: "approved", ExpiresAt: time.Now().Add(time.Minute)})
	request := httptest.NewRequest(http.MethodPost, "/v1/control/sessions/session-late/approvals", bytes.NewReader(body))
	request.Header.Set("X-Securden-Internal-Key", "registered-token")
	response := httptest.NewRecorder()
	server.Routes().ServeHTTP(response, request)

	if response.Code != http.StatusBadRequest {
		t.Fatalf("late decision response = %d, want %d", response.Code, http.StatusBadRequest)
	}
}
