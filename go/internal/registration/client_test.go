package registration

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
)

func TestLoadOrRegisterPersistsAppServerCredentials(t *testing.T) {
	var received Request
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/kubernetes/internal/gateway/register" {
			t.Fatalf("unexpected path %s", r.URL.Path)
		}
		if err := json.NewDecoder(r.Body).Decode(&received); err != nil {
			t.Fatal(err)
		}
		w.WriteHeader(http.StatusCreated)
		json.NewEncoder(w).Encode(Credentials{AppServerID: 41, ServiceOrgID: 7, AuthToken: "registered-token", WebhookURL: "https://pam.example/kubernetes/internal/events"})
	}))
	defer server.Close()

	stateDir := t.TempDir()
	credentials, err := LoadOrRegister(server.Client(), stateDir, server.URL, "https://gateway.example:8443", 41, "one-time-key", "1.2.3")
	if err != nil {
		t.Fatal(err)
	}
	if credentials.AuthToken != "registered-token" || received.RegistrationKey != "one-time-key" || received.GatewayBaseURL != "https://gateway.example:8443" {
		t.Fatalf("unexpected registration: credentials=%#v request=%#v", credentials, received)
	}
	data, err := os.ReadFile(filepath.Join(stateDir, stateFileName))
	if err != nil || len(data) == 0 {
		t.Fatalf("registration state was not persisted: %v", err)
	}

	server.Close()
	reloaded, err := LoadOrRegister(http.DefaultClient, stateDir, "https://unreachable.invalid", "", 0, "", "1.2.3")
	if err != nil || reloaded.AuthToken != credentials.AuthToken {
		t.Fatalf("saved registration was not reused: %#v %v", reloaded, err)
	}
}

func TestOriginRejectsNonHTTPSAndCredentialedURLs(t *testing.T) {
	for _, value := range []string{"http://gateway.example", "https://user:password@gateway.example", "https://gateway.example/path"} {
		if _, err := origin(value); err == nil {
			t.Fatalf("expected %q to be rejected", value)
		}
	}
}

func TestWebhookSecretIsDeterministicAndScoped(t *testing.T) {
	first := WebhookSecret("token")
	if first == "token" || first != WebhookSecret("token") || first == WebhookSecret("different") {
		t.Fatalf("unexpected derived webhook secret")
	}
}

func TestHeartbeatSendsTheGatewayCA(t *testing.T) {
	var body map[string]string
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Securden-Internal-Key") != "token" {
			t.Errorf("heartbeat was not authenticated")
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Error(err)
		}
	}))
	defer server.Close()

	sendHeartbeat(context.Background(), server.Client(), server.URL, "1.2.3", "ca-pem", Credentials{AppServerID: 1, AuthToken: "token"})

	if body["gateway_ca_pem"] != "ca-pem" {
		t.Fatalf("unexpected heartbeat body: %#v", body)
	}
}

func trustedClient(server *httptest.Server) *http.Client {
	pool := x509.NewCertPool()
	pool.AddCert(server.Certificate())
	return &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool}}}
}
