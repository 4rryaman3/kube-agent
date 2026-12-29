package session

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	v1 "securden.com/pam/kube-agent/api/v1"
	"securden.com/pam/kube-agent/internal/policy"
	"strings"
	"sync"
	"time"
)

var ErrApprovalRequired = errors.New("matching one-time approval required")
var ErrApprovalDenied = errors.New("operation approval denied")

type stored struct {
	v1.Session
	TokenHash string
	Revoked   bool
	// deniedStreams maps a policy.StreamKey to its latest refusal.
	deniedStreams map[string]deniedStream
}

type deniedStream struct {
	verb  string
	until time.Time
}

// deniedStreamWindow only needs to outlast kubectl's immediate retry.
const deniedStreamWindow = 30 * time.Second

type Store struct {
	mu       sync.RWMutex
	sessions map[string]stored
	waiters  map[string]map[string]chan string
}

func NewStore() *Store {
	return &Store{
		sessions: map[string]stored{},
		waiters:  map[string]map[string]chan string{},
	}
}
func (s *Store) Put(in v1.Session) error {
	if in.ID == "" || in.AgentID == "" || in.Token == "" || !in.ExpiresAt.After(time.Now()) {
		return errors.New("invalid session")
	}
	h := sha256.Sum256([]byte(in.Token))
	hash := hex.EncodeToString(h[:])
	in.Token = ""
	s.mu.Lock()
	defer s.mu.Unlock()
	if existing, ok := s.sessions[in.ID]; ok {
		if subtle.ConstantTimeCompare([]byte(existing.TokenHash), []byte(hash)) == 1 {
			return nil
		}
		return errors.New("session id already exists")
	}
	s.sessions[in.ID] = stored{Session: in, TokenHash: hash}
	return nil
}
func (s *Store) Authorize(id, token, agentID string) (v1.Session, error) {
	s.mu.RLock()
	v, ok := s.sessions[id]
	s.mu.RUnlock()
	h := sha256.Sum256([]byte(token))
	if !ok || v.Revoked || time.Now().After(v.ExpiresAt) || (agentID != "" && v.AgentID != agentID) || subtle.ConstantTimeCompare([]byte(v.TokenHash), []byte(hex.EncodeToString(h[:]))) != 1 {
		return v1.Session{}, errors.New("session is unauthorized, expired, or revoked")
	}
	return v.Session, nil
}

// Active reports whether an opaque session identifier still represents a live
// broker session.  It intentionally does not expose the stored session or its
// token, and is used only by the launcher approval-status hint endpoint.
func (s *Store) Active(id string) bool {
	s.mu.RLock()
	v, ok := s.sessions[id]
	s.mu.RUnlock()
	return ok && !v.Revoked && time.Now().Before(v.ExpiresAt)
}
func (s *Store) Revoke(id string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	v, ok := s.sessions[id]
	if ok {
		v.Revoked = true
		s.sessions[id] = v
	}
	for _, waiter := range s.waiters[id] {
		select {
		case waiter <- "revoked":
		default:
		}
	}
	delete(s.waiters, id)
}

func (s *Store) Counts() (active, revoked, expired int) {
	now := time.Now()
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, current := range s.sessions {
		switch {
		case current.Revoked:
			revoked++
		case now.After(current.ExpiresAt):
			expired++
		default:
			active++
		}
	}
	return
}

func Allowed(session v1.Session, method, path string, upgrade bool) bool {
	if upgrade && !session.AllowUpgrade {
		return false
	}
	methodOK := false
	for _, candidate := range session.AllowedMethods {
		if candidate == "*" || strings.EqualFold(candidate, method) {
			methodOK = true
			break
		}
	}
	if !methodOK {
		return false
	}
	for _, prefix := range session.AllowedPathPrefixes {
		if prefix != "" && strings.HasPrefix(path, prefix) {
			return true
		}
	}
	return false
}

func (s *Store) AuthorizePolicy(id string, request policy.Request, fingerprint string) error {
	_, err := s.AuthorizePolicyWithRule(id, request, fingerprint)
	return err
}

func (s *Store) AuthorizePolicyWithRule(id string, request policy.Request, fingerprint string) (int64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	current, ok := s.sessions[id]
	if !ok || current.Revoked || time.Now().After(current.ExpiresAt) {
		return 0, errors.New("session unavailable")
	}
	for _, rule := range current.Rules {
		if !matches(rule, request) {
			continue
		}
		switch strings.ToUpper(rule.Effect) {
		case "ALLOW":
			return rule.PolicyRuleID, nil
		case "REQUIRE_APPROVAL":
			for i := range current.Approvals {
				a := &current.Approvals[i]
				if a.Fingerprint == fingerprint && !a.Used && time.Now().Before(a.ExpiresAt) {
					a.Used = true
					s.sessions[id] = current
					return rule.PolicyRuleID, nil
				}
			}
			return rule.PolicyRuleID, errors.New(ErrApprovalRequired.Error() + " for fingerprint " + fingerprint)
		default:
			return rule.PolicyRuleID, errors.New("policy denied request")
		}
	}
	return 0, errors.New("policy denied request")
}

// DenyStream remembers that an approver refused a streaming operation, so the
// client's retry over its other transport is refused too.
func (s *Store) DenyStream(id, key, verb string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	current, ok := s.sessions[id]
	if !ok {
		return
	}
	now := time.Now()
	if current.deniedStreams == nil {
		current.deniedStreams = map[string]deniedStream{}
	}
	for existing, denied := range current.deniedStreams {
		if now.After(denied.until) {
			delete(current.deniedStreams, existing)
		}
	}
	current.deniedStreams[key] = deniedStream{verb: verb, until: now.Add(deniedStreamWindow)}
	s.sessions[id] = current
}

// ConsumeDeniedStream reports whether this is the other-transport retry of a
// refused operation. It matches once; running the command again with the same
// verb is a new request that an approver can decide on.
func (s *Store) ConsumeDeniedStream(id, key, verb string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	denied, ok := s.sessions[id].deniedStreams[key]
	if !ok || denied.verb == verb {
		return false
	}
	delete(s.sessions[id].deniedStreams, key)
	return time.Now().Before(denied.until)
}

func (s *Store) AddApproval(id string, approval v1.OperationApproval) error {
	if approval.Fingerprint == "" || !approval.ExpiresAt.After(time.Now()) {
		return errors.New("invalid approval")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	current, ok := s.sessions[id]
	if !ok || current.Revoked || time.Now().After(current.ExpiresAt) {
		return errors.New("session unavailable")
	}
	if approval.ExpiresAt.After(current.ExpiresAt) {
		approval.ExpiresAt = current.ExpiresAt
	}
	for _, existing := range current.Approvals {
		if existing.Fingerprint == approval.Fingerprint && !existing.Used && time.Now().Before(existing.ExpiresAt) {
			s.notifyWaiterLocked(id, approval.Fingerprint, "approved")
			return nil
		}
	}
	current.Approvals = append(current.Approvals, approval)
	s.sessions[id] = current
	s.notifyWaiterLocked(id, approval.Fingerprint, "approved")
	return nil
}

func (s *Store) DenyApproval(id, fingerprint string) error {
	if fingerprint == "" {
		return errors.New("invalid approval decision")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	current, ok := s.sessions[id]
	if !ok || current.Revoked || time.Now().After(current.ExpiresAt) {
		return errors.New("session unavailable")
	}
	s.notifyWaiterLocked(id, fingerprint, "denied")
	return nil
}

// ResolveApproval applies an administrator decision only while the exact
// operation is still waiting. This prevents a late approval from authorizing a
// later retry after the original client request has already gone away.
func (s *Store) ResolveApproval(id string, approval v1.OperationApproval) error {
	if approval.Fingerprint == "" {
		return errors.New("invalid approval decision")
	}
	decision := strings.ToLower(approval.Decision)
	if decision == "" {
		decision = "approved"
	}
	if decision != "approved" && decision != "denied" {
		return errors.New("invalid approval decision")
	}
	if decision == "approved" && !approval.ExpiresAt.After(time.Now()) {
		return errors.New("invalid approval")
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	current, ok := s.sessions[id]
	if !ok || current.Revoked || time.Now().After(current.ExpiresAt) {
		return errors.New("session unavailable")
	}
	if s.waiters[id] == nil || s.waiters[id][approval.Fingerprint] == nil {
		return errors.New("operation is no longer awaiting approval")
	}
	if decision == "approved" {
		if approval.ExpiresAt.After(current.ExpiresAt) {
			approval.ExpiresAt = current.ExpiresAt
		}
		approval.Decision = ""
		current.Approvals = append(current.Approvals, approval)
		s.sessions[id] = current
	}
	s.notifyWaiterLocked(id, approval.Fingerprint, decision)
	return nil
}

func (s *Store) WaitForApproval(ctx context.Context, id, fingerprint string, onWaiting func() error) error {
	if fingerprint == "" {
		return errors.New("invalid approval fingerprint")
	}
	waiter := make(chan string, 1)
	s.mu.Lock()
	current, ok := s.sessions[id]
	if !ok || current.Revoked || time.Now().After(current.ExpiresAt) {
		s.mu.Unlock()
		return errors.New("session unavailable")
	}
	if s.waiters[id] == nil {
		s.waiters[id] = map[string]chan string{}
	}
	if _, exists := s.waiters[id][fingerprint]; exists {
		s.mu.Unlock()
		return errors.New("an identical operation is already awaiting approval")
	}
	s.waiters[id][fingerprint] = waiter
	s.mu.Unlock()

	defer func() {
		s.mu.Lock()
		if sessionWaiters := s.waiters[id]; sessionWaiters != nil && sessionWaiters[fingerprint] == waiter {
			delete(sessionWaiters, fingerprint)
			if len(sessionWaiters) == 0 {
				delete(s.waiters, id)
			}
		}
		s.mu.Unlock()
	}()
	if onWaiting != nil {
		if err := onWaiting(); err != nil {
			return err
		}
	}

	select {
	case decision := <-waiter:
		if decision == "approved" {
			return nil
		}
		if decision == "denied" {
			return ErrApprovalDenied
		}
		return errors.New("session unavailable")
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (s *Store) notifyWaiterLocked(id, fingerprint, decision string) {
	waiter := s.waiters[id][fingerprint]
	if waiter == nil {
		return
	}
	select {
	case waiter <- decision:
	default:
	}
}

func matches(rule v1.PolicyRule, r policy.Request) bool {
	if r.NonResourceURL != "" {
		return member(rule.Verbs, r.Verb) && urlMember(rule.NonResourceURLs, r.NonResourceURL)
	}
	// A rule scoped to non-resource URLs (for example Kubernetes API
	// discovery endpoints such as /api and /apis) must never authorize a
	// resource request. Without this guard, the discovery ALLOW rule has
	// resources=["*"] and is evaluated before policy command rules, which
	// bypasses REQUIRE_APPROVAL for requests such as /api/v1/.../pods.
	if len(rule.NonResourceURLs) > 0 {
		return false
	}
	if r.Watch && !rule.AllowWatch {
		return false
	}
	if r.Upgrade && !rule.AllowUpgrade {
		return false
	}
	return member(rule.Verbs, r.Verb) && member(rule.APIGroups, r.APIGroup) && member(rule.Resources, r.Resource) && optionalMember(rule.Subresources, r.Subresource) && optionalMember(rule.Namespaces, r.Namespace) && optionalMember(rule.ResourceNames, r.Name)
}
func urlMember(values []string, want string) bool {
	for _, v := range values {
		if v == "*" || v == want || (strings.HasSuffix(v, "*") && strings.HasPrefix(want, strings.TrimSuffix(v, "*"))) {
			return true
		}
	}
	return false
}
func member(values []string, want string) bool {
	for _, v := range values {
		if v == "*" || v == want {
			return true
		}
	}
	return false
}
func optionalMember(values []string, want string) bool {
	if len(values) == 0 {
		return true
	}
	return member(values, want)
}
