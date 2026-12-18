package tunnel

import (
	"context"
	"io"
	"net/http/httptest"
	"testing"
	"time"

	v1 "securden.com/pam/kube-agent/api/v1"
)

type testTransport struct {
	writes chan v1.Envelope
}

func (t *testTransport) Read() (v1.Envelope, error) { return v1.Envelope{}, io.EOF }
func (t *testTransport) Write(message v1.Envelope) error {
	t.writes <- message
	return nil
}
func (t *testTransport) Close() error { return nil }

func TestAgentConnectionRequiresClientCertificate(t *testing.T) {
	hub := NewHub(nil)
	request := httptest.NewRequest("GET", "/v1/agents/connect", nil)
	response := httptest.NewRecorder()
	hub.ConnectHTTP(response, request)
	if response.Code != 401 {
		t.Fatalf("connection without mTLS identity returned %d", response.Code)
	}
}

func TestRevokeCancelsAndClosesActiveSessionStream(t *testing.T) {
	transport := &testTransport{writes: make(chan v1.Envelope, 1)}
	connection := &AgentConn{ID: "agent", t: transport, pending: map[string]chan v1.Envelope{}, sessions: map[string]string{}, closed: make(chan struct{})}
	hub := NewHub(nil)
	hub.agents["agent"] = connection
	stream, err := connection.Open("request", "session")
	if err != nil {
		t.Fatal(err)
	}
	hub.Revoke("session")
	select {
	case message := <-transport.writes:
		if message.Type != v1.TypeProxyCancel || message.SessionID != "session" {
			t.Fatalf("unexpected cancellation: %+v", message)
		}
	case <-time.After(time.Second):
		t.Fatal("revocation did not cancel the agent stream")
	}
	if _, err = Wait(context.Background(), stream); err != io.EOF {
		t.Fatalf("revoked stream remained open: %v", err)
	}
}
