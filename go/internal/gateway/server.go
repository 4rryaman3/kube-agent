package gateway

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	v1 "securden.com/pam/kube-agent/api/v1"
	"securden.com/pam/kube-agent/internal/enrollment"
	"securden.com/pam/kube-agent/internal/pki"
	"securden.com/pam/kube-agent/internal/policy"
	"securden.com/pam/kube-agent/internal/session"
	"securden.com/pam/kube-agent/internal/tunnel"
	"strings"
	"sync"
	"time"
)

type Server struct {
	CA                        *pki.Authority
	Enrollments               *enrollment.Store
	Sessions                  *session.Store
	Hub                       *tunnel.Hub
	InternalKey               string
	WebhookURL, WebhookSecret string
	AppServerID               int64
	Version                   string
	EnrollmentCAPEM           string
	StartedAt                 time.Time
	HTTP                      *http.Client
	commandMu                 sync.Mutex
	commandResults            map[string]v1.Envelope
	activeMu                  sync.Mutex
	activeBySession           map[string]int
	approvalMu                sync.RWMutex
	pendingApprovals          map[string]map[string]struct{}
	auditOnce                 sync.Once
	auditQueue                chan v1.Envelope
	auditRetryBase            time.Duration
}

func New(ca *pki.Authority, enroll *enrollment.Store, key, webhook, secret string) *Server {
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.MaxIdleConns = 64
	transport.MaxIdleConnsPerHost = 32
	s := &Server{CA: ca, Enrollments: enroll, Sessions: session.NewStore(), InternalKey: key, WebhookURL: webhook, WebhookSecret: secret, HTTP: &http.Client{Timeout: 15 * time.Second, Transport: transport}, StartedAt: time.Now().UTC(), commandResults: map[string]v1.Envelope{}, activeBySession: map[string]int{}, pendingApprovals: map[string]map[string]struct{}{}}
	s.Hub = tunnel.NewHub(s.emit)
	return s
}
func (s *Server) Routes() *http.ServeMux {
	m := http.NewServeMux()
	m.HandleFunc("POST /v1/enroll", s.enroll)
	m.HandleFunc("GET /v1/agents/connect", s.Hub.ConnectHTTP)
	m.HandleFunc("POST /v1/control/enrollment-tokens", s.internal(s.createToken))
	m.HandleFunc("POST /v1/control/sessions", s.internal(s.createSession))
	m.HandleFunc("POST /v1/control/sessions/{id}/approvals", s.internal(s.addApproval))
	m.HandleFunc("DELETE /v1/control/sessions/{id}", s.internal(s.revokeSession))
	m.HandleFunc("POST /v1/control/agents/{id}/commands", s.internal(s.command))
	m.HandleFunc("GET /v1/control/status", s.internal(s.status))
	m.HandleFunc("GET /v1/sessions/{id}/approval-status", s.approvalStatus)
	m.HandleFunc("/clusters/{clusterID}/", s.proxy)
	m.HandleFunc("/clusters/{clusterID}", s.proxy)
	m.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) { w.Write([]byte("ok")) })
	return m
}

// approvalStatus exposes only a Boolean for an active opaque session ID.  The
// ID is already part of the connection-scoped kubeconfig server path; no
// bearer credential is read, logged, or sent by the terminal helper.
func (s *Server) approvalStatus(w http.ResponseWriter, r *http.Request) {
	sessionID := r.PathValue("id")
	if sessionID == "" || !s.Sessions.Active(sessionID) {
		http.NotFound(w, r)
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"pending": s.hasPendingApproval(sessionID)})
}

func (s *Server) setPendingApproval(sessionID, requestID string, pending bool) {
	s.approvalMu.Lock()
	defer s.approvalMu.Unlock()
	if s.pendingApprovals == nil {
		s.pendingApprovals = map[string]map[string]struct{}{}
	}
	if pending {
		if s.pendingApprovals[sessionID] == nil {
			s.pendingApprovals[sessionID] = map[string]struct{}{}
		}
		s.pendingApprovals[sessionID][requestID] = struct{}{}
		return
	}
	delete(s.pendingApprovals[sessionID], requestID)
	if len(s.pendingApprovals[sessionID]) == 0 {
		delete(s.pendingApprovals, sessionID)
	}
}

func (s *Server) hasPendingApproval(sessionID string) bool {
	s.approvalMu.RLock()
	defer s.approvalMu.RUnlock()
	return len(s.pendingApprovals[sessionID]) > 0
}

func (s *Server) status(w http.ResponseWriter, _ *http.Request) {
	active, revoked, expired := s.Sessions.Counts()
	writeJSON(w, http.StatusOK, map[string]any{
		"status":            "ok",
		"version":           s.Version,
		"app_server_id":     s.AppServerID,
		"started_at":        s.StartedAt,
		"connected_agents":  s.Hub.Count(),
		"enrollment_ca_pem": s.EnrollmentCAPEM,
		"sessions":          map[string]int{"active": active, "revoked": revoked, "expired": expired},
	})
}
func (s *Server) internal(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if s.InternalKey == "" || !hmac.Equal([]byte(r.Header.Get("X-Securden-Internal-Key")), []byte(s.InternalKey)) {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		next(w, r)
	}
}
func (s *Server) enroll(w http.ResponseWriter, r *http.Request) {
	var in v1.EnrollRequest
	if !decode(w, r, &in) {
		return
	}
	if in.AgentID == "" || len(in.CSRPEM) > 64<<10 {
		http.Error(w, "invalid enrollment request", 400)
		return
	}
	if e := s.Enrollments.Consume(in.AgentID, in.Token); e != nil {
		http.Error(w, e.Error(), http.StatusUnauthorized)
		return
	}
	cert, expires, e := s.CA.SignCSR([]byte(in.CSRPEM), "agent:"+in.AgentID, true, 365*24*time.Hour)
	if e != nil {
		http.Error(w, "invalid CSR", 400)
		return
	}
	writeJSON(w, 201, v1.EnrollResponse{CertificatePEM: string(cert), CAPEM: string(s.CA.CertPEM), ExpiresAt: expires.Format(time.RFC3339)})
	go s.emit(context.Background(), v1.Envelope{Type: v1.TypeEnrolled, AgentID: in.AgentID, SentAt: time.Now().UTC()})
}
func (s *Server) createToken(w http.ResponseWriter, r *http.Request) {
	var in v1.TokenRequest
	if !decode(w, r, &in) {
		return
	}
	if in.ExpiresAt.IsZero() {
		in.ExpiresAt = time.Now().Add(15 * time.Minute)
	}
	token, e := s.Enrollments.Create(in.AgentID, in.ExpiresAt)
	if e != nil {
		http.Error(w, e.Error(), 500)
		return
	}
	writeJSON(w, 201, map[string]any{"agent_id": in.AgentID, "token": token, "expires_at": in.ExpiresAt})
}
func (s *Server) createSession(w http.ResponseWriter, r *http.Request) {
	var in v1.Session
	if !decode(w, r, &in) {
		return
	}
	if e := s.Sessions.Put(in); e != nil {
		http.Error(w, e.Error(), 400)
		return
	}
	log.Printf("kubernetes gateway session created: session_id=%s agent_id=%s cluster_uid=%s rule_count=%d expires_at=%s", in.ID, in.AgentID, in.ClusterUID, len(in.Rules), in.ExpiresAt.UTC().Format(time.RFC3339))
	in.Token = ""
	writeJSON(w, 201, in)
}
func (s *Server) revokeSession(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	s.Sessions.Revoke(id)
	s.Hub.Revoke(id)
	w.WriteHeader(204)
}
func (s *Server) addApproval(w http.ResponseWriter, r *http.Request) {
	var in v1.OperationApproval
	if !decode(w, r, &in) {
		return
	}
	sessionID := r.PathValue("id")
	log.Printf("kubernetes operation decision received: session_id=%s decision=%s fingerprint_prefix=%.12s", sessionID, in.Decision, in.Fingerprint)
	if err := s.Sessions.ResolveApproval(sessionID, in); err != nil {
		log.Printf("kubernetes operation decision rejected: session_id=%s decision=%s fingerprint_prefix=%.12s error=%v", sessionID, in.Decision, in.Fingerprint, err)
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	log.Printf("kubernetes operation decision accepted: session_id=%s decision=%s fingerprint_prefix=%.12s", sessionID, in.Decision, in.Fingerprint)
	writeJSON(w, http.StatusCreated, map[string]any{"accepted": true})
}
func (s *Server) command(w http.ResponseWriter, r *http.Request) {
	agentID := r.PathValue("id")
	var cmd v1.Envelope
	if !decode(w, r, &cmd) {
		return
	}
	if cmd.CorrelationID == "" || cmd.IdempotencyKey == "" {
		http.Error(w, "correlation_id and idempotency_key are required", 400)
		return
	}
	cacheKey := agentID + "\x00" + cmd.IdempotencyKey
	s.commandMu.Lock()
	cached, seen := s.commandResults[cacheKey]
	s.commandMu.Unlock()
	if seen {
		writeJSON(w, 200, cached)
		return
	}
	a, ok := s.Hub.Agent(agentID)
	if !ok {
		http.Error(w, "agent offline", 503)
		return
	}
	cmd.AgentID = agentID
	if cmd.RequestID == "" {
		cmd.RequestID = cmd.CorrelationID
	}
	ch, e := a.Open(cmd.RequestID, "")
	if e != nil {
		http.Error(w, e.Error(), 409)
		return
	}
	defer a.Finish(cmd.RequestID)
	if e = a.Send(cmd); e != nil {
		http.Error(w, e.Error(), 502)
		return
	}
	reply, e := tunnel.Wait(r.Context(), ch)
	if e != nil {
		http.Error(w, e.Error(), 504)
		return
	}
	s.commandMu.Lock()
	if len(s.commandResults) >= 10000 {
		for key := range s.commandResults {
			delete(s.commandResults, key)
			break
		}
	}
	s.commandResults[cacheKey] = reply
	s.commandMu.Unlock()
	writeJSON(w, 200, reply)
}

func (s *Server) proxy(w http.ResponseWriter, r *http.Request) {
	clusterID := r.PathValue("clusterID")
	sessionID := r.Header.Get("X-Securden-Session")
	token := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
	if token == r.Header.Get("Authorization") {
		http.Error(w, "session credentials required", 401)
		return
	}
	secret := token
	if sessionID == "" {
		parts := strings.SplitN(token, ".", 2)
		if len(parts) != 2 || parts[0] == "" || parts[1] == "" {
			http.Error(w, "self-routing session token required", 401)
			return
		}
		sessionID = parts[0]
		secret = parts[1]
	}
	sess, e := s.Sessions.Authorize(sessionID, token, "")
	if e != nil && secret != token {
		sess, e = s.Sessions.Authorize(sessionID, secret, "")
	}
	path := strings.TrimPrefix(r.URL.Path, "/clusters/"+clusterID)
	log.Printf("kubernetes proxy received: session_id=%s cluster_id=%s method=%s path=%s", sessionID, clusterID, r.Method, path)
	if path == "" {
		path = "/"
	}
	upgrade := strings.EqualFold(r.Header.Get("Connection"), "upgrade") || r.Header.Get("Upgrade") != ""
	if e != nil || sess.ClusterUID != clusterID {
		http.Error(w, "unauthorized or revoked session", 401)
		return
	}
	if !s.acquireSessionRequest(sessionID) {
		http.Error(w, "session concurrency limit exceeded", http.StatusTooManyRequests)
		return
	}
	defer s.releaseSessionRequest(sessionID)
	body, readErr := io.ReadAll(io.LimitReader(r.Body, (1<<20)+1))
	if readErr != nil || len(body) > 1<<20 {
		http.Error(w, "request body exceeds policy inspection limit", http.StatusRequestEntityTooLarge)
		return
	}
	r.Body = io.NopCloser(bytes.NewReader(body))
	classified, ok := policy.Classify(r.Method, path, r.URL.RawQuery, r.Header)
	if !ok {
		http.Error(w, "unclassified Kubernetes request denied", http.StatusForbidden)
		return
	}
	a, connected := s.Hub.Agent(sess.AgentID)
	if !connected {
		log.Printf("kubernetes proxy rejected: session_id=%s agent_id=%s reason=agent_offline", sessionID, sess.AgentID)
		http.Error(w, "cluster agent offline", http.StatusServiceUnavailable)
		return
	}
	fingerprint := policy.Fingerprint(classified, r.URL.RawQuery, body)
	requestID := fmt.Sprintf("%s-%d", sessionID, time.Now().UnixNano())
	audit := &v1.ProxyAudit{SessionID: sessionID, UserID: sess.UserID, OrgID: sess.OrgID, ClusterUID: clusterID, Verb: classified.Verb, APIGroup: classified.APIGroup, Resource: classified.Resource, Subresource: classified.Subresource, Namespace: classified.Namespace, Name: classified.Name, NonResourceURL: classified.NonResourceURL, Fingerprint: fingerprint}
	policyRuleID, policyErr := s.Sessions.AuthorizePolicyWithRule(sessionID, classified, fingerprint)
	audit.PolicyRuleID = policyRuleID
	log.Printf("kubernetes policy evaluated: session_id=%s request_id=%s rule_id=%d verb=%s api_group=%s resource=%s subresource=%s namespace=%s name=%s watch=%t upgrade=%t result=%v", sessionID, requestID, policyRuleID, classified.Verb, classified.APIGroup, classified.Resource, classified.Subresource, classified.Namespace, classified.Name, classified.Watch, classified.Upgrade, policyErr)
	if isProtectedAgentRequest(classified, r.URL.RawQuery) || isProtectedNodeProxyRequest(classified, path, r.URL.RawQuery) {
		log.Printf("kubernetes proxy rejected: session_id=%s request_id=%s reason=protected_agent_resource", sessionID, requestID)
		audit.Decision = "DENY"
		audit.ResponseStatus = http.StatusForbidden
		go s.emit(context.Background(), v1.Envelope{Type: v1.TypeProxyAudit, AgentID: sess.AgentID, SessionID: sessionID, OrgID: sess.OrgID, ClusterUID: clusterID, CorrelationID: requestID, IdempotencyKey: requestID, Audit: audit, SentAt: time.Now().UTC()})
		http.Error(w, "Securden Kubernetes agent resources cannot be accessed or modified through a broker session", http.StatusForbidden)
		return
	}
	streamKey := policy.StreamKey(classified, r.URL.RawQuery)
	if classified.Upgrade && s.Sessions.ConsumeDeniedStream(sessionID, streamKey, classified.Verb) {
		log.Printf("kubernetes proxy rejected: session_id=%s request_id=%s reason=retry_of_denied_operation", sessionID, requestID)
		audit.Decision = "DENY"
		audit.ResponseStatus = http.StatusForbidden
		go s.emit(context.Background(), v1.Envelope{Type: v1.TypeProxyAudit, AgentID: sess.AgentID, SessionID: sessionID, OrgID: sess.OrgID, ClusterUID: clusterID, CorrelationID: requestID, IdempotencyKey: requestID, Audit: audit, SentAt: time.Now().UTC()})
		http.Error(w, "Kubernetes operation was denied by an approver", http.StatusForbidden)
		return
	}
	if policyErr != nil {
		log.Printf("kubernetes proxy rejected: session_id=%s request_id=%s reason=%v", sessionID, requestID, policyErr)
		if !strings.Contains(policyErr.Error(), session.ErrApprovalRequired.Error()) {
			audit.Decision = "DENY"
			audit.ResponseStatus = http.StatusForbidden
			go s.emit(context.Background(), v1.Envelope{Type: v1.TypeProxyAudit, AgentID: sess.AgentID, SessionID: sessionID, OrgID: sess.OrgID, ClusterUID: clusterID, CorrelationID: requestID, IdempotencyKey: requestID, Audit: audit, SentAt: time.Now().UTC()})
			http.Error(w, policyErr.Error(), http.StatusForbidden)
			return
		}

		audit.Decision = "REQUIRE_APPROVAL"
		audit.ResponseStatus = 0
		details := policy.Describe(classified, r.URL.RawQuery, body)
		approvalAudit := *audit
		approvalAudit.Command = details.Command
		approvalAudit.CommandOmittedBytes = details.CommandOmittedBytes
		approvalAudit.Container = details.Container
		approvalAudit.ObjectName = details.ObjectName
		approvalEvent := v1.Envelope{Type: v1.TypeProxyAudit, AgentID: sess.AgentID, SessionID: sessionID, OrgID: sess.OrgID, ClusterUID: clusterID, CorrelationID: requestID, IdempotencyKey: requestID + "-approval", Audit: &approvalAudit, SentAt: time.Now().UTC()}
		approvalDeadline := time.Now().Add(5 * time.Minute)
		if sess.ExpiresAt.Before(approvalDeadline) {
			approvalDeadline = sess.ExpiresAt
		}
		approvalContext, cancelApprovalWait := context.WithDeadline(r.Context(), approvalDeadline)
		approvalErr := s.Sessions.WaitForApproval(approvalContext, sessionID, fingerprint, func() error {
			// A terminal can disconnect immediately after submitting a command.
			// PAM must still receive the idempotent approval event so it can
			// accurately record and subsequently cancel that operation.  Do not
			// bind webhook delivery to the client request context.
			deliveryDeadline := time.Now().Add(15 * time.Second)
			if approvalDeadline.Before(deliveryDeadline) {
				deliveryDeadline = approvalDeadline
			}
			deliveryContext, cancelDelivery := context.WithDeadline(context.Background(), deliveryDeadline)
			defer cancelDelivery()
			if err := s.emitSync(deliveryContext, approvalEvent); err != nil {
				return err
			}
			// Mark the request pending only after PAM has accepted the event.
			// The authenticated launcher status endpoint relies on this to avoid
			// displaying an approval message for ordinary Kubernetes commands.
			s.setPendingApproval(sessionID, requestID, true)
			log.Printf("kubernetes proxy waiting for approver: session_id=%s request_id=%s policy_rule_id=%d verb=%s api_group=%s resource=%s subresource=%s namespace=%s name=%s approval_deadline=%s", sessionID, requestID, policyRuleID, classified.Verb, classified.APIGroup, classified.Resource, classified.Subresource, classified.Namespace, classified.Name, approvalDeadline.UTC().Format(time.RFC3339))
			return nil
		})
		s.setPendingApproval(sessionID, requestID, false)
		cancelApprovalWait()
		if approvalErr != nil {
			if errors.Is(approvalErr, context.Canceled) {
				// Client cancellation is not an approval-delivery failure.  Mark
				// the exact pending operation cancelled in PAM; the correlation and
				// idempotency keys prevent this notification affecting another retry.
				audit.Decision = "CANCELLED"
				audit.ResponseStatus = 499
				log.Printf("kubernetes proxy approval wait cancelled: session_id=%s request_id=%s policy_rule_id=%d", sessionID, requestID, policyRuleID)
				go s.emit(context.Background(), v1.Envelope{Type: v1.TypeProxyAudit, AgentID: sess.AgentID, SessionID: sessionID, OrgID: sess.OrgID, ClusterUID: clusterID, CorrelationID: requestID, IdempotencyKey: requestID + "-approval-cancelled", Audit: audit, SentAt: time.Now().UTC()})
				http.Error(w, "Kubernetes approval wait cancelled", 499)
				return
			}
			if errors.Is(approvalErr, session.ErrApprovalDenied) {
				if classified.Upgrade {
					s.Sessions.DenyStream(sessionID, streamKey, classified.Verb)
				}
				log.Printf("kubernetes proxy approval denied: session_id=%s request_id=%s policy_rule_id=%d", sessionID, requestID, policyRuleID)
				audit.Decision = "DENY"
				audit.ResponseStatus = http.StatusForbidden
				go s.emit(context.Background(), v1.Envelope{Type: v1.TypeProxyAudit, AgentID: sess.AgentID, SessionID: sessionID, OrgID: sess.OrgID, ClusterUID: clusterID, CorrelationID: requestID, IdempotencyKey: requestID, Audit: audit, SentAt: time.Now().UTC()})
				http.Error(w, "Kubernetes operation was denied by an approver", http.StatusForbidden)
				return
			}
			var webhookForbidden *webhookForbiddenError
			if errors.As(approvalErr, &webhookForbidden) {
				log.Printf("kubernetes proxy approval rejected by PAM: session_id=%s request_id=%s policy_rule_id=%d reason=%s", sessionID, requestID, policyRuleID, webhookForbidden.Message)
				http.Error(w, webhookForbidden.Message, http.StatusForbidden)
				return
			}
			if errors.Is(approvalErr, context.DeadlineExceeded) || errors.Is(approvalErr, context.Canceled) {
				log.Printf("kubernetes proxy approval timed out: session_id=%s request_id=%s policy_rule_id=%d", sessionID, requestID, policyRuleID)
				writeJSON(w, http.StatusForbidden, map[string]any{
					"apiVersion": "v1", "kind": "Status", "status": "Failure",
					"reason": "Forbidden", "code": http.StatusForbidden,
					"message": "The approval request expired. Run the command again to request approval.",
				})
				return
			}
			log.Printf("kubernetes approval wait failed: session_id=%s request_id=%s error=%v", sessionID, requestID, approvalErr)
			http.Error(w, "Kubernetes approval request could not be delivered", http.StatusBadGateway)
			return
		}
		policyRuleID, policyErr = s.Sessions.AuthorizePolicyWithRule(sessionID, classified, fingerprint)
		audit.PolicyRuleID = policyRuleID
		if policyErr != nil {
			http.Error(w, "approved Kubernetes operation could not be authorized", http.StatusForbidden)
			return
		}
		log.Printf("kubernetes proxy approval received: session_id=%s request_id=%s", sessionID, requestID)
	}
	audit.Decision = "ALLOW"
	ch, e := a.Open(requestID, sessionID)
	if e != nil {
		http.Error(w, e.Error(), 503)
		return
	}
	defer a.Finish(requestID)
	headers := cloneSafeHeaders(r.Header)
	filterProtectedResponse := needsProtectedNamespaceFilter(classified)
	if filterProtectedResponse {
		for k := range headers {
			if strings.EqualFold(k, "Accept-Encoding") {
				delete(headers, k)
			}
		}
	}
	if upgrade {
		headers["Connection"] = []string{"Upgrade"}
		headers["Upgrade"] = append([]string(nil), r.Header.Values("Upgrade")...)
	}
	open := v1.Envelope{Type: v1.TypeProxyOpen, AgentID: sess.AgentID, RequestID: requestID, SessionID: sessionID, OrgID: sess.OrgID, ClusterUID: clusterID, Method: r.Method, Path: path, RawQuery: r.URL.RawQuery, Headers: headers}
	if e = a.Send(open); e != nil {
		log.Printf("kubernetes proxy failed to open agent stream: session_id=%s request_id=%s error=%v", sessionID, requestID, e)
		http.Error(w, "agent tunnel unavailable", 502)
		return
	}
	bodyDone := make(chan error, 1)
	go func() {
		buf := make([]byte, 32<<10)
		for {
			n, e := r.Body.Read(buf)
			if n > 0 {
				if x := a.Send(v1.Envelope{Type: v1.TypeProxyData, RequestID: requestID, SessionID: sessionID, Data: append([]byte(nil), buf[:n]...)}); x != nil {
					bodyDone <- x
					return
				}
			}
			if e != nil {
				_ = a.Send(v1.Envelope{Type: v1.TypeProxyEnd, RequestID: requestID, SessionID: sessionID})
				if e == io.EOF {
					e = nil
				}
				bodyDone <- e
				return
			}
		}
	}()
	first, e := tunnel.Wait(r.Context(), ch)
	if e != nil {
		log.Printf("kubernetes proxy did not receive agent response: session_id=%s request_id=%s error=%v", sessionID, requestID, e)
		_ = a.Send(v1.Envelope{Type: v1.TypeProxyCancel, RequestID: requestID})
		http.Error(w, "proxy response unavailable", 502)
		return
	}
	if first.Type == v1.TypeError {
		log.Printf("kubernetes proxy agent error: session_id=%s request_id=%s error=%s", sessionID, requestID, first.Error)
		http.Error(w, first.Error, 502)
		return
	}
	if first.Type != v1.TypeProxyResponse {
		log.Printf("kubernetes proxy invalid agent response: session_id=%s request_id=%s type=%s", sessionID, requestID, first.Type)
		http.Error(w, "invalid agent response", 502)
		return
	}
	audit.ResponseStatus = first.Status
	log.Printf("kubernetes proxy agent response: session_id=%s request_id=%s status=%d", sessionID, requestID, first.Status)
	go s.emit(context.Background(), v1.Envelope{Type: v1.TypeProxyAudit, AgentID: sess.AgentID, SessionID: sessionID, OrgID: sess.OrgID, ClusterUID: clusterID, CorrelationID: requestID, IdempotencyKey: requestID, Audit: audit, SentAt: time.Now().UTC()})
	if first.Status == http.StatusSwitchingProtocols {
		s.proxyUpgrade(w, r, a, ch, requestID, sessionID, first.Headers)
		return
	}
	if filterProtectedResponse && first.Status >= 200 && first.Status < 300 && isJSONContentType(first.Headers) {
		if classified.Watch {
			s.proxyFilteredWatch(w, r, a, ch, requestID, first, classified.Resource)
		} else {
			s.proxyFilteredList(w, r, a, ch, requestID, first, classified.Resource)
		}
		return
	}
	copyHeaders(w.Header(), first.Headers)
	w.WriteHeader(first.Status)
	flusher, _ := w.(http.Flusher)
	for {
		m, e := tunnel.Wait(r.Context(), ch)
		if e != nil {
			return
		}
		switch m.Type {
		case v1.TypeProxyData:
			if _, e = w.Write(m.Data); e != nil {
				_ = a.Send(v1.Envelope{Type: v1.TypeProxyCancel, RequestID: requestID})
				return
			}
			if flusher != nil {
				flusher.Flush()
			}
		case v1.TypeProxyEnd:
			return
		case v1.TypeError:
			return
		}
	}
}

const protectedAgentNamespace = "securden-kube-agent"

func isProtectedAgentAccess(request policy.Request) bool {
	// The agent namespace is reserved exclusively for the broker's own
	// StatefulSet, identity PVC, enrollment Secret, and ServiceAccount.
	// End users must not read, exec into, or modify any resource inside it.
	if request.Namespace == protectedAgentNamespace {
		return true
	}
	// Block accessing or deleting the agent namespace object itself.
	if request.Resource == "namespaces" && request.Name == protectedAgentNamespace {
		return true
	}
	// These cluster-scoped RBAC objects are the agent's own identity.
	return (request.Resource == "clusterroles" || request.Resource == "clusterrolebindings") &&
		request.Name == protectedAgentNamespace
}

func isProtectedAgentRequest(request policy.Request, rawQuery string) bool {
	if isProtectedAgentAccess(request) {
		return true
	}
	if rawQuery == "" {
		return false
	}
	values, err := url.ParseQuery(rawQuery)
	if err != nil {
		return false
	}
	for _, selector := range values["fieldSelector"] {
		for _, part := range strings.Split(selector, ",") {
			trimmed := strings.TrimSpace(part)
			if trimmed == "" || strings.Contains(trimmed, "!=") {
				continue
			}
			key, val, ok := splitFieldSelectorEquality(trimmed)
			if !ok {
				continue
			}
			if key == "metadata.namespace" && val == protectedAgentNamespace {
				return true
			}
			if key == "metadata.name" && val == protectedAgentNamespace &&
				(request.Resource == "namespaces" || request.Resource == "clusterroles" || request.Resource == "clusterrolebindings") {
				return true
			}
		}
	}
	return false
}

// isProtectedNodeProxyRequest blocks node proxy (kubelet) requests that name the
// agent namespace, for example /containerLogs/{namespace}/... or /run/{namespace}/...
// The namespace is part of the proxied path there, so the policy request does not
// carry it. A path that is still percent-encoded could hide the name, so it is refused.
func isProtectedNodeProxyRequest(request policy.Request, path, rawQuery string) bool {
	if request.Resource != "nodes" || request.Subresource != "proxy" {
		return false
	}
	query, err := url.QueryUnescape(rawQuery)
	return err != nil || strings.Contains(path, "%") ||
		strings.Contains(path, protectedAgentNamespace) || strings.Contains(query, protectedAgentNamespace)
}

func splitFieldSelectorEquality(part string) (string, string, bool) {
	if idx := strings.Index(part, "=="); idx > 0 {
		return strings.TrimSpace(part[:idx]), strings.TrimSpace(part[idx+2:]), true
	}
	if idx := strings.Index(part, "="); idx > 0 {
		return strings.TrimSpace(part[:idx]), strings.TrimSpace(part[idx+1:]), true
	}
	return "", "", false
}

func needsProtectedNamespaceFilter(request policy.Request) bool {
	return request.Namespace == "" && (request.Verb == "list" || request.Watch)
}

func isJSONContentType(headers map[string][]string) bool {
	for k, vals := range headers {
		if strings.EqualFold(k, "Content-Type") {
			for _, v := range vals {
				if strings.Contains(strings.ToLower(v), "json") {
					return true
				}
			}
		}
	}
	return false
}

func isProtectedKubernetesObject(obj any, resource string) bool {
	m, ok := obj.(map[string]any)
	if !ok || m == nil {
		return false
	}
	meta, _ := m["metadata"].(map[string]any)
	if meta == nil {
		return false
	}
	ns, _ := meta["namespace"].(string)
	if ns == protectedAgentNamespace {
		return true
	}
	name, _ := meta["name"].(string)
	if name != protectedAgentNamespace {
		return false
	}
	kind, _ := m["kind"].(string)
	return kind == "Namespace" || kind == "ClusterRole" || kind == "ClusterRoleBinding" ||
		resource == "namespaces" || resource == "clusterroles" || resource == "clusterrolebindings"
}

func filterProtectedListBody(body []byte, resource string) ([]byte, bool) {
	var doc map[string]any
	if err := json.Unmarshal(body, &doc); err != nil {
		return body, false
	}
	changed := false
	if items, ok := doc["items"].([]any); ok {
		filtered := make([]any, 0, len(items))
		for _, item := range items {
			if isProtectedKubernetesObject(item, resource) {
				changed = true
				continue
			}
			filtered = append(filtered, item)
		}
		if changed {
			doc["items"] = filtered
		}
	}
	if rows, ok := doc["rows"].([]any); ok {
		nsCol, nameCol := -1, -1
		if cols, ok := doc["columnDefinitions"].([]any); ok {
			for i, col := range cols {
				if cm, ok := col.(map[string]any); ok {
					colName, _ := cm["name"].(string)
					if strings.EqualFold(colName, "Namespace") {
						nsCol = i
					} else if strings.EqualFold(colName, "Name") {
						nameCol = i
					}
				}
			}
		}
		filtered := make([]any, 0, len(rows))
		for _, row := range rows {
			rm, ok := row.(map[string]any)
			if !ok {
				filtered = append(filtered, row)
				continue
			}
			if isProtectedKubernetesObject(rm["object"], resource) {
				changed = true
				continue
			}
			if cells, ok := rm["cells"].([]any); ok {
				if nsCol >= 0 && nsCol < len(cells) {
					if s, ok := cells[nsCol].(string); ok && s == protectedAgentNamespace {
						changed = true
						continue
					}
				}
				if nameCol >= 0 && nameCol < len(cells) &&
					(resource == "namespaces" || resource == "clusterroles" || resource == "clusterrolebindings") {
					if s, ok := cells[nameCol].(string); ok && s == protectedAgentNamespace {
						changed = true
						continue
					}
				}
			}
			filtered = append(filtered, row)
		}
		if changed {
			doc["rows"] = filtered
		}
	}
	if !changed {
		return body, false
	}
	out, err := json.Marshal(doc)
	if err != nil {
		return body, false
	}
	return out, true
}

func isProtectedWatchEventLine(line []byte, resource string) bool {
	trimmed := bytes.TrimSpace(line)
	if len(trimmed) == 0 {
		return false
	}
	var ev map[string]any
	if err := json.Unmarshal(trimmed, &ev); err != nil {
		return false
	}
	return isProtectedKubernetesObject(ev["object"], resource)
}

func (s *Server) proxyFilteredList(w http.ResponseWriter, r *http.Request, a *tunnel.AgentConn, ch <-chan v1.Envelope, requestID string, first v1.Envelope, resource string) {
	const maxListBuffer = 32 << 20
	var buf bytes.Buffer
	for {
		m, e := tunnel.Wait(r.Context(), ch)
		if e != nil {
			_ = a.Send(v1.Envelope{Type: v1.TypeProxyCancel, RequestID: requestID})
			return
		}
		switch m.Type {
		case v1.TypeProxyData:
			if buf.Len()+len(m.Data) > maxListBuffer {
				_ = a.Send(v1.Envelope{Type: v1.TypeProxyCancel, RequestID: requestID})
				http.Error(w, "list response exceeds gateway filter limit", http.StatusBadGateway)
				return
			}
			buf.Write(m.Data)
		case v1.TypeProxyEnd:
			filtered, _ := filterProtectedListBody(buf.Bytes(), resource)
			copyHeaders(w.Header(), first.Headers)
			w.Header().Del("Content-Length")
			w.Header().Del("Content-Encoding")
			w.WriteHeader(first.Status)
			_, _ = w.Write(filtered)
			return
		case v1.TypeError:
			http.Error(w, m.Error, http.StatusBadGateway)
			return
		}
	}
}

func (s *Server) proxyFilteredWatch(w http.ResponseWriter, r *http.Request, a *tunnel.AgentConn, ch <-chan v1.Envelope, requestID string, first v1.Envelope, resource string) {
	copyHeaders(w.Header(), first.Headers)
	w.Header().Del("Content-Length")
	w.Header().Del("Content-Encoding")
	w.WriteHeader(first.Status)
	flusher, _ := w.(http.Flusher)
	var pending []byte
	for {
		m, e := tunnel.Wait(r.Context(), ch)
		if e != nil {
			_ = a.Send(v1.Envelope{Type: v1.TypeProxyCancel, RequestID: requestID})
			return
		}
		switch m.Type {
		case v1.TypeProxyData:
			pending = append(pending, m.Data...)
			for {
				idx := bytes.IndexByte(pending, '\n')
				if idx < 0 {
					break
				}
				line := pending[:idx+1]
				pending = pending[idx+1:]
				if isProtectedWatchEventLine(line, resource) {
					continue
				}
				if _, e = w.Write(line); e != nil {
					_ = a.Send(v1.Envelope{Type: v1.TypeProxyCancel, RequestID: requestID})
					return
				}
				if flusher != nil {
					flusher.Flush()
				}
			}
		case v1.TypeProxyEnd:
			if len(pending) > 0 && !isProtectedWatchEventLine(pending, resource) {
				_, _ = w.Write(pending)
				if flusher != nil {
					flusher.Flush()
				}
			}
			return
		case v1.TypeError:
			return
		}
	}
}

func (s *Server) acquireSessionRequest(sessionID string) bool {
	s.activeMu.Lock()
	defer s.activeMu.Unlock()
	if s.activeBySession[sessionID] >= 32 {
		return false
	}
	s.activeBySession[sessionID]++
	return true
}

func (s *Server) releaseSessionRequest(sessionID string) {
	s.activeMu.Lock()
	defer s.activeMu.Unlock()
	if s.activeBySession[sessionID] <= 1 {
		delete(s.activeBySession, sessionID)
		return
	}
	s.activeBySession[sessionID]--
}

func (s *Server) proxyUpgrade(w http.ResponseWriter, r *http.Request, a *tunnel.AgentConn, ch <-chan v1.Envelope, requestID, sessionID string, headers map[string][]string) {
	h, ok := w.(http.Hijacker)
	if !ok {
		http.Error(w, "upgrade unsupported", http.StatusNotImplemented)
		return
	}
	raw, rw, err := h.Hijack()
	if err != nil {
		return
	}
	defer raw.Close()
	fmt.Fprint(rw, "HTTP/1.1 101 Switching Protocols\r\n")
	for k, values := range headers {
		if strings.EqualFold(k, "Upgrade") || strings.EqualFold(k, "Connection") || strings.HasPrefix(strings.ToLower(k), "sec-websocket-") {
			for _, v := range values {
				fmt.Fprintf(rw, "%s: %s\r\n", k, v)
			}
		}
	}
	fmt.Fprint(rw, "\r\n")
	if err = rw.Flush(); err != nil {
		return
	}
	readDone := make(chan struct{})
	go func() {
		defer close(readDone)
		buf := make([]byte, 32<<10)
		for {
			n, e := rw.Read(buf)
			if n > 0 {
				if a.Send(v1.Envelope{Type: v1.TypeProxyData, RequestID: requestID, SessionID: sessionID, Data: append([]byte(nil), buf[:n]...)}) != nil {
					return
				}
			}
			if e != nil {
				_ = a.Send(v1.Envelope{Type: v1.TypeProxyEnd, RequestID: requestID, SessionID: sessionID})
				return
			}
		}
	}()
	for {
		select {
		case <-readDone:
			return
		case m, open := <-ch:
			if !open {
				return
			}
			switch m.Type {
			case v1.TypeProxyData:
				if _, err = raw.Write(m.Data); err != nil {
					return
				}
			case v1.TypeProxyEnd, v1.TypeError:
				return
			}
		case <-r.Context().Done():
			_ = a.Send(v1.Envelope{Type: v1.TypeProxyCancel, RequestID: requestID, SessionID: sessionID})
			return
		}
	}
}

func (s *Server) startAuditWorkers() {
	s.auditOnce.Do(func() {
		s.auditQueue = make(chan v1.Envelope, 4096)
		for i := 0; i < 4; i++ {
			go func() {
				for event := range s.auditQueue {
					s.emitWithRetry(event)
				}
			}()
		}
	})
}

func (s *Server) emitWithRetry(event v1.Envelope) {
	base := s.auditRetryBase
	if base <= 0 {
		base = 150 * time.Millisecond
	}
	var lastErr error
	for attempt := 0; attempt < 5; attempt++ {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		err := s.emitSync(ctx, event)
		cancel()
		if err == nil {
			return
		}
		lastErr = err
		var forbidden *webhookForbiddenError
		if errors.As(err, &forbidden) {
			break
		}
		if attempt < 4 {
			time.Sleep(base << attempt)
		}
	}
	log.Printf("kubernetes gateway event delivery failed after retries: type=%s correlation_id=%s error=%v", event.Type, event.CorrelationID, lastErr)
}

func (s *Server) emit(_ context.Context, event v1.Envelope) {
	if s.WebhookURL == "" {
		return
	}
	s.startAuditWorkers()
	select {
	case s.auditQueue <- event:
	default:
		// Queue saturated: deliver asynchronously with retries rather than dropping.
		go s.emitWithRetry(event)
	}
}

func (s *Server) emitSync(ctx context.Context, event v1.Envelope) error {
	if s.WebhookURL == "" {
		return errors.New("PAM webhook URL is not configured")
	}
	event.Headers = nil
	event.Data = nil
	b, _ := json.Marshal(event)
	req, e := http.NewRequestWithContext(ctx, http.MethodPost, s.WebhookURL, strings.NewReader(string(b)))
	if e != nil {
		return e
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Securden-Internal-Key", s.InternalKey)
	if s.AppServerID > 0 {
		req.Header.Set("X-Securden-AppServer-ID", fmt.Sprint(s.AppServerID))
	}
	if s.Version != "" {
		req.Header.Set("X-Securden-Gateway-Version", s.Version)
	}
	mac := hmac.New(sha256.New, []byte(s.WebhookSecret))
	mac.Write(b)
	req.Header.Set("X-Securden-Signature", "sha256="+hex.EncodeToString(mac.Sum(nil)))
	resp, e := s.HTTP.Do(req)
	if e != nil {
		return e
	}
	defer resp.Body.Close()
	responseBody, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		responseMessage := strings.TrimSpace(string(responseBody))
		if resp.StatusCode == http.StatusForbidden {
			var errPayload struct {
				Error string `json:"error"`
			}
			msg := "Kubernetes operation approval cannot be fulfilled"
			if json.Unmarshal(responseBody, &errPayload) == nil && strings.TrimSpace(errPayload.Error) != "" {
				msg = strings.TrimSpace(errPayload.Error)
			} else if responseMessage != "" {
				msg = responseMessage
			}
			return &webhookForbiddenError{Message: msg}
		}
		if responseMessage != "" {
			return fmt.Errorf("PAM webhook returned HTTP %d: %s", resp.StatusCode, responseMessage)
		}
		return fmt.Errorf("PAM webhook returned HTTP %d", resp.StatusCode)
	}
	return nil
}

type webhookForbiddenError struct {
	Message string
}

func (e *webhookForbiddenError) Error() string {
	return e.Message
}
func decode(w http.ResponseWriter, r *http.Request, out any) bool {
	defer r.Body.Close()
	if e := json.NewDecoder(io.LimitReader(r.Body, 2<<20)).Decode(out); e != nil {
		http.Error(w, "invalid JSON", 400)
		return false
	}
	return true
}
func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(v)
}
func cloneSafeHeaders(in http.Header) map[string][]string {
	out := map[string][]string{}
	for k, v := range in {
		lower := strings.ToLower(k)
		if lower == "authorization" || lower == "cookie" || lower == "x-securden-session" || strings.HasPrefix(lower, "impersonate-") || hopHeader(lower) {
			continue
		}
		out[k] = append([]string(nil), v...)
	}
	return out
}
func copyHeaders(dst http.Header, src map[string][]string) {
	for k, v := range src {
		if !hopHeader(strings.ToLower(k)) && strings.ToLower(k) != "set-cookie" {
			dst[k] = append([]string(nil), v...)
		}
	}
}
func hopHeader(k string) bool {
	switch k {
	case "connection", "proxy-connection", "keep-alive", "proxy-authenticate", "proxy-authorization", "te", "trailer", "transfer-encoding", "upgrade":
		return true
	}
	return false
}
