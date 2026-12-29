package session

import (
	"context"
	"errors"
	"net/http"
	v1 "securden.com/pam/kube-agent/api/v1"
	"securden.com/pam/kube-agent/internal/policy"
	"testing"
	"time"
)

func TestAuthorizationRevocationAndPolicy(t *testing.T) {
	s := NewStore()
	in := v1.Session{ID: "s1", AgentID: "a1", ClusterUID: "c1", Token: "secret", ExpiresAt: time.Now().Add(time.Minute), AllowedMethods: []string{"GET"}, AllowedPathPrefixes: []string{"/api/"}}
	if e := s.Put(in); e != nil {
		t.Fatal(e)
	}
	got, e := s.Authorize("s1", "secret", "a1")
	if e != nil {
		t.Fatal(e)
	}
	if !Allowed(got, "GET", "/api/v1/pods", false) {
		t.Fatal("expected request to be allowed")
	}
	if Allowed(got, "DELETE", "/api/v1/pods", false) || Allowed(got, "GET", "/apis/apps", false) || Allowed(got, "GET", "/api/v1/pods", true) {
		t.Fatal("policy failed closed")
	}
	s.Revoke("s1")
	if _, e = s.Authorize("s1", "secret", "a1"); e == nil {
		t.Fatal("revoked session authorized")
	}
}

func TestRealtimeApprovalWakesPendingOperation(t *testing.T) {
	store := NewStore()
	request, _ := policy.Classify(http.MethodDelete, "/api/v1/namespaces/team/pods/p1", "", http.Header{})
	fingerprint := policy.Fingerprint(request, "", nil)
	expiresAt := time.Now().Add(time.Minute)
	if err := store.Put(v1.Session{
		ID: "realtime-approved", AgentID: "agent", Token: "token", ExpiresAt: expiresAt,
		Rules: []v1.PolicyRule{{Effect: "REQUIRE_APPROVAL", Verbs: []string{"delete"}, APIGroups: []string{""}, Resources: []string{"pods"}, Namespaces: []string{"team"}}},
	}); err != nil {
		t.Fatal(err)
	}

	waiting := make(chan struct{})
	result := make(chan error, 1)
	go func() {
		result <- store.WaitForApproval(context.Background(), "realtime-approved", fingerprint, func() error {
			close(waiting)
			return nil
		})
	}()
	<-waiting
	if err := store.AddApproval("realtime-approved", v1.OperationApproval{Fingerprint: fingerprint, ExpiresAt: expiresAt}); err != nil {
		t.Fatal(err)
	}
	if err := <-result; err != nil {
		t.Fatalf("approval waiter failed: %v", err)
	}
	if err := store.AuthorizePolicy("realtime-approved", request, fingerprint); err != nil {
		t.Fatalf("approved operation was not authorized: %v", err)
	}
}

func TestRealtimeDenialWakesPendingOperation(t *testing.T) {
	store := NewStore()
	fingerprint := "denied-fingerprint"
	if err := store.Put(v1.Session{ID: "realtime-denied", AgentID: "agent", Token: "token", ExpiresAt: time.Now().Add(time.Minute)}); err != nil {
		t.Fatal(err)
	}

	waiting := make(chan struct{})
	result := make(chan error, 1)
	go func() {
		result <- store.WaitForApproval(context.Background(), "realtime-denied", fingerprint, func() error {
			close(waiting)
			return nil
		})
	}()
	<-waiting
	if err := store.DenyApproval("realtime-denied", fingerprint); err != nil {
		t.Fatal(err)
	}
	if err := <-result; !errors.Is(err, ErrApprovalDenied) {
		t.Fatalf("denial waiter returned %v", err)
	}
}

func TestKubernetesPolicyAndApprovalAreDefaultDenyAndSingleUse(t *testing.T) {
	s := NewStore()
	req, _ := policy.Classify(http.MethodDelete, "/api/v1/namespaces/team/pods/p1", "", http.Header{})
	fingerprint := policy.Fingerprint(req, "", nil)
	in := v1.Session{ID: "s2", AgentID: "a", Token: "token", ExpiresAt: time.Now().Add(time.Minute), Rules: []v1.PolicyRule{{Effect: "REQUIRE_APPROVAL", Verbs: []string{"delete"}, APIGroups: []string{""}, Resources: []string{"pods"}, Namespaces: []string{"team"}}}, Approvals: []v1.OperationApproval{{Fingerprint: fingerprint, ExpiresAt: time.Now().Add(time.Minute)}}}
	if err := s.Put(in); err != nil {
		t.Fatal(err)
	}
	if err := s.AuthorizePolicy("s2", req, fingerprint); err != nil {
		t.Fatalf("approved request denied: %v", err)
	}
	if err := s.AuthorizePolicy("s2", req, fingerprint); err == nil {
		t.Fatal("single-use approval was reused")
	}
	other, _ := policy.Classify(http.MethodGet, "/api/v1/namespaces/team/secrets", "", http.Header{})
	if err := s.AuthorizePolicy("s2", other, policy.Fingerprint(other, "", nil)); err == nil {
		t.Fatal("unmatched request was not denied")
	}
}
