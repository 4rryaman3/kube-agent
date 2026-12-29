package session

import (
	"net/http"
	"strings"
	"testing"
	"time"

	v1 "securden.com/pam/kube-agent/api/v1"
	"securden.com/pam/kube-agent/internal/policy"
)

func TestApprovalCanBeAddedAfterDenialAndConsumedOnce(t *testing.T) {
	store := NewStore()
	expires := time.Now().Add(time.Minute)
	request, ok := policy.Classify(http.MethodDelete, "/api/v1/namespaces/prod/pods/web", "", http.Header{})
	if !ok {
		t.Fatal("request did not classify")
	}
	fingerprint := policy.Fingerprint(request, "", nil)
	err := store.Put(v1.Session{
		ID: "session", AgentID: "agent", Token: "token", ExpiresAt: expires,
		Rules: []v1.PolicyRule{{PolicyRuleID: 42, Effect: "REQUIRE_APPROVAL", Verbs: []string{"delete"}, APIGroups: []string{""}, Resources: []string{"pods"}, Namespaces: []string{"prod"}}},
	})
	if err != nil {
		t.Fatal(err)
	}
	ruleID, err := store.AuthorizePolicyWithRule("session", request, fingerprint)
	if err == nil || ruleID != 42 || !strings.Contains(err.Error(), ErrApprovalRequired.Error()) {
		t.Fatalf("expected approval requirement for rule 42, got rule=%d err=%v", ruleID, err)
	}
	if err = store.AddApproval("session", v1.OperationApproval{Fingerprint: fingerprint, ExpiresAt: expires.Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	if err = store.AuthorizePolicy("session", request, fingerprint); err != nil {
		t.Fatalf("approved operation denied: %v", err)
	}
	if err = store.AuthorizePolicy("session", request, fingerprint); err == nil {
		t.Fatal("approval replay succeeded")
	}
}

func TestExpiredSessionIsRejected(t *testing.T) {
	store := NewStore()
	if err := store.Put(v1.Session{ID: "expired", AgentID: "agent", Token: "token", ExpiresAt: time.Now().Add(-time.Second)}); err == nil {
		t.Fatal("expired session was accepted")
	}
}

func TestDiscoveryRuleDoesNotBypassResourceApproval(t *testing.T) {
	store := NewStore()
	expires := time.Now().Add(time.Minute)
	request, ok := policy.Classify(http.MethodGet, "/api/v1/namespaces/default/pods", "", http.Header{})
	if !ok {
		t.Fatal("resource request did not classify")
	}
	if err := store.Put(v1.Session{
		ID: "discovery-rule", AgentID: "agent", Token: "token", ExpiresAt: expires,
		Rules: []v1.PolicyRule{
			{Effect: "ALLOW", Verbs: []string{"get", "list"}, APIGroups: []string{"*"}, Resources: []string{"*"}, NonResourceURLs: []string{"/api", "/apis"}},
			{PolicyRuleID: 99, Effect: "REQUIRE_APPROVAL", Verbs: []string{"list"}, APIGroups: []string{"*"}, Resources: []string{"pods"}, Namespaces: []string{"default"}},
		},
	}); err != nil {
		t.Fatal(err)
	}

	ruleID, err := store.AuthorizePolicyWithRule("discovery-rule", request, policy.Fingerprint(request, "", nil))
	if err == nil || ruleID != 99 || !strings.Contains(err.Error(), ErrApprovalRequired.Error()) {
		t.Fatalf("expected approval requirement from rule 99, got rule=%d err=%v", ruleID, err)
	}
}

func TestDeniedStreamBlocksOnlyTheOtherTransportOnce(t *testing.T) {
	store := NewStore()
	if err := store.Put(v1.Session{ID: "s", AgentID: "a", Token: "t", ExpiresAt: time.Now().Add(time.Minute)}); err != nil {
		t.Fatal(err)
	}
	if store.ConsumeDeniedStream("s", "key", "create") {
		t.Fatal("nothing was denied yet")
	}
	store.DenyStream("s", "key", "get")
	if store.ConsumeDeniedStream("s", "key", "get") || store.ConsumeDeniedStream("s", "other", "create") {
		t.Fatal("a new attempt or another command must not be blocked")
	}
	if !store.ConsumeDeniedStream("s", "key", "create") {
		t.Fatal("the retry must be blocked")
	}
	if store.ConsumeDeniedStream("s", "key", "create") {
		t.Fatal("a denial must block one retry only")
	}
}
