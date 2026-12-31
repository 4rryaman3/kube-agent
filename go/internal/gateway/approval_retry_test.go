package gateway

import (
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
	"time"

	v1 "securden.com/pam/kube-agent/api/v1"
	"securden.com/pam/kube-agent/internal/tunnel"
	"securden.com/pam/kube-agent/internal/websocket"
)

// Drives the real proxy handler the way kubectl exec does: GET first, then
// POST to the same URL once the GET is refused.
func TestRejectedExecIsNotAskedAgainOnRetry(t *testing.T) {
	approvals := make(chan v1.Envelope, 8)
	pam := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var event v1.Envelope
		_ = json.NewDecoder(r.Body).Decode(&event)
		if event.Audit != nil && event.Audit.Decision == "REQUIRE_APPROVAL" {
			approvals <- event
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer pam.Close()

	server := New(nil, nil, "key", pam.URL, "secret")
	sess := v1.Session{ID: "s1", AgentID: "a1", ClusterUID: "c1", Token: "token", ExpiresAt: time.Now().Add(15 * time.Second),
		Rules: []v1.PolicyRule{{PolicyRuleID: 7, Effect: "REQUIRE_APPROVAL", Verbs: []string{"*"}, APIGroups: []string{"*"}, Resources: []string{"*"}, Subresources: []string{"*"}, Namespaces: []string{"*"}, AllowUpgrade: true}}}
	if err := server.Sessions.Put(sess); err != nil {
		t.Fatal(err)
	}
	routes := server.Routes()
	gateway := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/agents/connect") {
			r.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{{Subject: pkix.Name{CommonName: "agent:a1"}}}}
		}
		routes.ServeHTTP(w, r)
	}))
	defer gateway.Close()
	conn, err := websocket.Dial("wss"+strings.TrimPrefix(gateway.URL, "https")+"/v1/agents/connect", &tls.Config{InsecureSkipVerify: true})
	if err != nil {
		t.Fatal(err)
	}
	agent := tunnel.NewWebSocketTransport(conn)
	defer agent.Close()
	if err := agent.Write(v1.Envelope{Type: v1.TypeHello, AgentID: "a1"}); err != nil {
		t.Fatal(err)
	}
	for i := 0; server.Hub.Count() == 0; i++ {
		if i > 200 {
			t.Fatal("agent did not connect")
		}
		time.Sleep(10 * time.Millisecond)
	}

	type result struct {
		status int
		body   string
	}
	send := func(method, command string) <-chan result {
		out := make(chan result, 1)
		go func() {
			req, _ := http.NewRequest(method, gateway.URL+"/clusters/c1/api/v1/namespaces/default/pods/web/exec?command=sh&command="+command, nil)
			req.Header.Set("Authorization", "Bearer "+sess.ID+".token")
			req.Header.Set("Connection", "Upgrade")
			req.Header.Set("Upgrade", "websocket")
			resp, err := gateway.Client().Do(req)
			if err != nil {
				out <- result{0, err.Error()}
				return
			}
			defer resp.Body.Close()
			body, _ := io.ReadAll(resp.Body)
			out <- result{resp.StatusCode, string(body)}
		}()
		return out
	}
	rejectNext := func(want []string) {
		t.Helper()
		select {
		case event := <-approvals:
			if !reflect.DeepEqual(event.Audit.Command, want) {
				t.Fatalf("approver sees command %q, want %q", event.Audit.Command, want)
			}
			if err := server.Sessions.ResolveApproval("s1", v1.OperationApproval{Fingerprint: event.Audit.Fingerprint, Decision: "denied"}); err != nil {
				t.Fatal(err)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("no approval request was raised")
		}
	}
	expectDenied := func(got result) {
		t.Helper()
		if got.status != http.StatusForbidden || !strings.Contains(got.body, "denied by an approver") {
			t.Fatalf("unexpected response: %+v", got)
		}
	}

	first := send(http.MethodGet, "one")
	rejectNext([]string{"sh", "one"})
	expectDenied(<-first)

	// Another command is not covered by that rejection.
	other := send(http.MethodPost, "two")
	rejectNext([]string{"sh", "two"})
	expectDenied(<-other)

	// The retry is refused without asking anyone.
	select {
	case got := <-send(http.MethodPost, "one"):
		expectDenied(got)
	case event := <-approvals:
		t.Fatalf("the retry raised a second approval request: %+v", event.Audit)
	case <-time.After(5 * time.Second):
		t.Fatal("the retry hung")
	}

	// Running the command again is a fresh request.
	again := send(http.MethodGet, "one")
	rejectNext([]string{"sh", "one"})
	expectDenied(<-again)

	// A short-lived session bounds the approval wait without a five-minute test.
	sess.ID = "s2"
	sess.ExpiresAt = time.Now().Add(time.Second)
	if err := server.Sessions.Put(sess); err != nil {
		t.Fatal(err)
	}
	select {
	case got := <-send(http.MethodGet, "expired"):
		var status struct {
			Kind    string
			Message string
		}
		if err := json.Unmarshal([]byte(got.body), &status); err != nil || got.status != http.StatusForbidden ||
			status.Kind != "Status" || !strings.Contains(status.Message, "approval request expired") {
			t.Fatalf("unexpected expired approval response: %+v", got)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("approval did not expire")
	}
}
