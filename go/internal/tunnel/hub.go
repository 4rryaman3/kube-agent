package tunnel

import (
	"context"
	"crypto/x509"
	"errors"
	"io"
	"log"
	"net/http"
	v1 "securden.com/pam/kube-agent/api/v1"
	"securden.com/pam/kube-agent/internal/websocket"
	"sync"
	"time"
)

type EventSink func(context.Context, v1.Envelope)
type Hub struct {
	mu     sync.RWMutex
	agents map[string]*AgentConn
	sink   EventSink
}
type AgentConn struct {
	ID       string
	t        Transport
	mu       sync.Mutex
	pending  map[string]chan v1.Envelope
	sessions map[string]string
	closed   chan struct{}
}

func NewHub(sink EventSink) *Hub { return &Hub{agents: map[string]*AgentConn{}, sink: sink} }

func (h *Hub) ConnectHTTP(w http.ResponseWriter, r *http.Request) {
	cert := peerCertificate(r)
	if cert == nil {
		http.Error(w, "agent client certificate required", http.StatusUnauthorized)
		return
	}
	wc, e := websocket.Upgrade(w, r)
	if e != nil {
		http.Error(w, e.Error(), http.StatusBadRequest)
		return
	}
	t := NewWebSocketTransport(wc)
	hello, e := t.Read()
	if e != nil || hello.Type != v1.TypeHello || hello.AgentID == "" || cert.Subject.CommonName != "agent:"+hello.AgentID {
		t.Close()
		return
	}
	a := &AgentConn{ID: hello.AgentID, t: t, pending: map[string]chan v1.Envelope{}, sessions: map[string]string{}, closed: make(chan struct{})}
	log.Printf("kubernetes agent connected: agent_id=%s", a.ID)
	h.mu.Lock()
	old := h.agents[a.ID]
	h.agents[a.ID] = a
	h.mu.Unlock()
	if old != nil {
		old.Close()
	}
	if h.sink != nil {
		go h.sink(context.Background(), hello)
	}
	defer func() {
		log.Printf("kubernetes agent disconnected: agent_id=%s", a.ID)
		h.mu.Lock()
		if h.agents[a.ID] == a {
			delete(h.agents, a.ID)
		}
		h.mu.Unlock()
		a.Close()
	}()
	for {
		m, e := t.Read()
		if e != nil {
			return
		}
		a.mu.Lock()
		ch := a.pending[m.RequestID]
		a.mu.Unlock()
		if ch != nil {
			if !safePendingSend(ch, a.closed, m) {
				return
			}
		} else {
			if h.sink != nil {
				go h.sink(context.Background(), m)
			}
		}
	}
}

func safePendingSend(ch chan v1.Envelope, closed <-chan struct{}, message v1.Envelope) (ok bool) {
	defer func() {
		if recover() != nil {
			ok = false
		}
	}()
	select {
	case ch <- message:
		return true
	case <-closed:
		return false
	}
}
func (h *Hub) Agent(id string) (*AgentConn, bool) {
	h.mu.RLock()
	defer h.mu.RUnlock()
	a, ok := h.agents[id]
	return a, ok
}
func (h *Hub) Count() int {
	h.mu.RLock()
	defer h.mu.RUnlock()
	return len(h.agents)
}
func (h *Hub) Revoke(sessionID string) {
	h.mu.RLock()
	agents := make([]*AgentConn, 0, len(h.agents))
	for _, a := range h.agents {
		agents = append(agents, a)
	}
	h.mu.RUnlock()
	for _, a := range agents {
		a.Revoke(sessionID)
	}
}
func (a *AgentConn) Open(requestID, sessionID string) (<-chan v1.Envelope, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	select {
	case <-a.closed:
		return nil, errors.New("agent disconnected")
	default:
	}
	if _, ok := a.pending[requestID]; ok {
		return nil, errors.New("duplicate request id")
	}
	ch := make(chan v1.Envelope, 32)
	a.pending[requestID] = ch
	a.sessions[requestID] = sessionID
	return ch, nil
}
func (a *AgentConn) Send(m v1.Envelope) error { m.SentAt = time.Now().UTC(); return a.t.Write(m) }
func (a *AgentConn) Finish(id string) {
	a.mu.Lock()
	if ch := a.pending[id]; ch != nil {
		delete(a.pending, id)
		delete(a.sessions, id)
		close(ch)
	}
	a.mu.Unlock()
}
func (a *AgentConn) Revoke(sessionID string) {
	a.mu.Lock()
	ids := []string{}
	for id, s := range a.sessions {
		if s == sessionID {
			ids = append(ids, id)
		}
	}
	a.mu.Unlock()
	for _, id := range ids {
		_ = a.Send(v1.Envelope{Type: v1.TypeProxyCancel, RequestID: id, SessionID: sessionID})
		a.Finish(id)
	}
}
func (a *AgentConn) Close() {
	select {
	case <-a.closed:
		return
	default:
		close(a.closed)
		a.t.Close()
	}
	a.mu.Lock()
	for id, ch := range a.pending {
		delete(a.pending, id)
		close(ch)
	}
	a.mu.Unlock()
}
func peerCertificate(r *http.Request) *x509.Certificate {
	if r.TLS == nil || len(r.TLS.PeerCertificates) == 0 {
		return nil
	}
	return r.TLS.PeerCertificates[0]
}

func Wait(ctx context.Context, ch <-chan v1.Envelope) (v1.Envelope, error) {
	select {
	case m, ok := <-ch:
		if !ok {
			return m, io.EOF
		}
		return m, nil
	case <-ctx.Done():
		return v1.Envelope{}, ctx.Err()
	}
}
