package agent

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	v1 "securden.com/pam/kube-agent/api/v1"
	"securden.com/pam/kube-agent/internal/discovery"
	"securden.com/pam/kube-agent/internal/tunnel"
	"securden.com/pam/kube-agent/internal/websocket"
	"strings"
	"sync"
	"time"
)

const DefaultVersion = "0.1.0"

type Agent struct {
	ID, Version, GatewayURL, StateDir string
	BootstrapCA                       string
	Kube                              *discovery.Client
	t                                 tunnel.Transport
	mu                                sync.Mutex
	streams                           map[string]*stream
}

func (a *Agent) agentVersion() string {
	if v := strings.TrimSpace(a.Version); v != "" {
		return v
	}
	return DefaultVersion
}
type stream struct {
	mu     sync.Mutex
	writer io.WriteCloser
	cancel context.CancelFunc
}

func (a *Agent) Run(ctx context.Context, token string) error {
	if a.ID == "" || a.GatewayURL == "" || a.Kube == nil {
		return errors.New("agent_id, gateway_url, and Kubernetes client are required")
	}
	a.streams = map[string]*stream{}
	cert, pool, e := a.identity(ctx, token)
	if e != nil {
		return e
	}
	u, e := url.Parse(a.GatewayURL)
	if e != nil {
		return e
	}
	u.Scheme = "wss"
	u.Path = "/v1/agents/connect"
	wc, e := websocket.Dial(u.String(), &tls.Config{Certificates: []tls.Certificate{cert}, RootCAs: pool, MinVersion: tls.VersionTLS12, ServerName: u.Hostname()})
	if e != nil {
		return e
	}
	a.t = tunnel.NewWebSocketTransport(wc)
	defer a.t.Close()
	if e = a.send(v1.Envelope{Type: v1.TypeHello, AgentID: a.ID, AgentVersion: a.agentVersion()}); e != nil {
		return e
	}
	startupRequestID := fmt.Sprintf("startup-discovery-%s-%d", a.ID, time.Now().UnixNano())
	go a.discover(ctx, v1.Envelope{
		Type:           v1.TypeDiscover,
		AgentID:        a.ID,
		RequestID:      startupRequestID,
		CorrelationID:  startupRequestID,
		IdempotencyKey: startupRequestID,
	})
	go a.heartbeats(ctx)
	for {
		m, e := a.t.Read()
		if e != nil {
			return e
		}
		switch m.Type {
		case v1.TypeDiscover:
			go a.discover(ctx, m)
		case v1.TypeProxyOpen:
			log.Printf("kubernetes proxy open received: request_id=%s session_id=%s method=%s path=%s", m.RequestID, m.SessionID, m.Method, m.Path)
			a.startProxy(ctx, m)
		case v1.TypeProxyData:
			a.writeStream(m.RequestID, m.Data)
		case v1.TypeProxyEnd:
			log.Printf("kubernetes proxy request body completed: request_id=%s", m.RequestID)
			a.closeWriter(m.RequestID)
		case v1.TypeProxyCancel:
			a.cancel(m.RequestID)
		}
	}
}
func (a *Agent) discover(ctx context.Context, m v1.Envelope) {
	snap, e := a.Kube.Snapshot(ctx)
	reply := v1.Envelope{Type: v1.TypeDiscoveryResult, AgentID: a.ID, RequestID: m.RequestID, CorrelationID: m.CorrelationID, IdempotencyKey: m.IdempotencyKey, Snapshot: &snap}
	if e != nil {
		reply.Type = v1.TypeError
		reply.Error = e.Error()
	}
	a.send(reply)
}
func (a *Agent) heartbeats(ctx context.Context) {
	tick := time.NewTicker(30 * time.Second)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
			a.send(v1.Envelope{Type: v1.TypeHeartbeat, AgentID: a.ID, AgentVersion: a.agentVersion()})
		}
	}
}
func (a *Agent) startProxy(parent context.Context, m v1.Envelope) {
	ctx, cancel := context.WithCancel(parent)
	pr, pw := io.Pipe()
	st := &stream{writer: pw, cancel: cancel}
	a.mu.Lock()
	a.streams[m.RequestID] = st
	a.mu.Unlock()
	go a.openProxy(ctx, m, pr, st)
}

func (a *Agent) openProxy(ctx context.Context, m v1.Envelope, pr *io.PipeReader, st *stream) {
	log.Printf("kubernetes proxy request started: request_id=%s method=%s path=%s", m.RequestID, m.Method, m.Path)
	defer func() {
		a.mu.Lock()
		delete(a.streams, m.RequestID)
		a.mu.Unlock()
		st.cancel()
	}()
	target := a.Kube.BaseURL + m.Path
	if m.RawQuery != "" {
		target += "?" + m.RawQuery
	}
	req, e := http.NewRequestWithContext(ctx, m.Method, target, pr)
	if e != nil {
		a.proxyError(m, e)
		return
	}
	for k, v := range m.Headers {
		lower := strings.ToLower(k)
		if lower == "authorization" || strings.HasPrefix(lower, "impersonate-") {
			continue
		}
		req.Header[k] = append([]string(nil), v...)
	}
	req.Header.Set("Authorization", "Bearer "+a.Kube.Token)
	proxyClient := *a.Kube.HTTP
	proxyClient.Timeout = 0
	resp, e := proxyClient.Do(req)
	if e != nil {
		log.Printf("kubernetes proxy request failed: request_id=%s error=%v", m.RequestID, e)
		a.proxyError(m, e)
		return
	}
	log.Printf("kubernetes proxy response received: request_id=%s status=%d", m.RequestID, resp.StatusCode)
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusSwitchingProtocols {
		if rw, ok := resp.Body.(io.ReadWriteCloser); ok {
			st.mu.Lock()
			if st.writer != nil {
				_ = st.writer.Close()
			}
			st.writer = rw
			st.mu.Unlock()
		}
	}
	a.send(v1.Envelope{Type: v1.TypeProxyResponse, RequestID: m.RequestID, SessionID: m.SessionID, Status: resp.StatusCode, Headers: map[string][]string(resp.Header)})
	buf := make([]byte, 32<<10)
	for {
		n, e := resp.Body.Read(buf)
		if n > 0 {
			if x := a.send(v1.Envelope{Type: v1.TypeProxyData, RequestID: m.RequestID, SessionID: m.SessionID, Data: append([]byte(nil), buf[:n]...)}); x != nil {
				return
			}
		}
		if e != nil {
			if e != io.EOF {
				a.proxyError(m, e)
			} else {
				a.send(v1.Envelope{Type: v1.TypeProxyEnd, RequestID: m.RequestID, SessionID: m.SessionID})
			}
			return
		}
	}
}
func (a *Agent) proxyError(m v1.Envelope, e error) {
	a.send(v1.Envelope{Type: v1.TypeError, RequestID: m.RequestID, SessionID: m.SessionID, Error: e.Error()})
}
func (a *Agent) writeStream(id string, b []byte) {
	a.mu.Lock()
	s := a.streams[id]
	a.mu.Unlock()
	if s != nil {
		s.mu.Lock()
		if s.writer != nil {
			_, _ = s.writer.Write(b)
		}
		s.mu.Unlock()
	}
}
func (a *Agent) closeWriter(id string) {
	a.mu.Lock()
	s := a.streams[id]
	a.mu.Unlock()
	if s != nil {
		s.mu.Lock()
		if s.writer != nil {
			s.writer.Close()
			s.writer = nil
		}
		s.mu.Unlock()
	}
}
func (a *Agent) cancel(id string) {
	a.mu.Lock()
	s := a.streams[id]
	a.mu.Unlock()
	if s != nil {
		s.cancel()
		a.closeWriter(id)
	}
}
func (a *Agent) send(m v1.Envelope) error { m.SentAt = time.Now().UTC(); return a.t.Write(m) }

func (a *Agent) identity(ctx context.Context, token string) (tls.Certificate, *x509.CertPool, error) {
	certPath, keyPath, caPath := filepath.Join(a.StateDir, "agent.crt"), filepath.Join(a.StateDir, "agent.key"), filepath.Join(a.StateDir, "ca.crt")
	if cert, e := tls.LoadX509KeyPair(certPath, keyPath); e == nil {
		ca, e := os.ReadFile(caPath)
		if e != nil {
			return cert, nil, e
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(ca) {
			return cert, nil, errors.New("invalid saved CA")
		}
		return cert, pool, nil
	}
	if token == "" {
		return tls.Certificate{}, nil, errors.New("enrollment token required")
	}
	if e := os.MkdirAll(a.StateDir, 0700); e != nil {
		return tls.Certificate{}, nil, e
	}
	key, e := rsa.GenerateKey(rand.Reader, 3072)
	if e != nil {
		return tls.Certificate{}, nil, e
	}
	csrDER, e := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: "agent:" + a.ID}}, key)
	if e != nil {
		return tls.Certificate{}, nil, e
	}
	body, _ := json.Marshal(v1.EnrollRequest{AgentID: a.ID, Token: token, CSRPEM: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csrDER}))})
	u := strings.TrimRight(a.GatewayURL, "/") + "/v1/enroll"
	req, _ := http.NewRequestWithContext(ctx, http.MethodPost, u, strings.NewReader(string(body)))
	req.Header.Set("Content-Type", "application/json")
	client := http.DefaultClient
	if a.BootstrapCA != "" {
		ca, readErr := os.ReadFile(a.BootstrapCA)
		if readErr != nil {
			return tls.Certificate{}, nil, readErr
		}
		roots := x509.NewCertPool()
		if !roots.AppendCertsFromPEM(ca) {
			return tls.Certificate{}, nil, errors.New("invalid bootstrap CA")
		}
		uParsed, _ := url.Parse(a.GatewayURL)
		client = &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots, ServerName: uParsed.Hostname(), MinVersion: tls.VersionTLS12}}, Timeout: 30 * time.Second}
	}
	resp, e := client.Do(req)
	if e != nil {
		return tls.Certificate{}, nil, e
	}
	defer resp.Body.Close()
	if resp.StatusCode != 201 {
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return tls.Certificate{}, nil, errors.New(strings.TrimSpace(string(b)))
	}
	var out v1.EnrollResponse
	if e = json.NewDecoder(resp.Body).Decode(&out); e != nil {
		return tls.Certificate{}, nil, e
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)})
	if e = os.WriteFile(keyPath, keyPEM, 0600); e != nil {
		return tls.Certificate{}, nil, e
	}
	if e = os.WriteFile(certPath, []byte(out.CertificatePEM), 0600); e != nil {
		return tls.Certificate{}, nil, e
	}
	serverCAPEM := []byte(out.CAPEM)
	if a.BootstrapCA != "" {
		if configured, readErr := os.ReadFile(a.BootstrapCA); readErr == nil {
			serverCAPEM = configured
		} else {
			return tls.Certificate{}, nil, readErr
		}
	}
	if e = os.WriteFile(caPath, serverCAPEM, 0600); e != nil {
		return tls.Certificate{}, nil, e
	}
	cert, e := tls.X509KeyPair([]byte(out.CertificatePEM), keyPEM)
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(serverCAPEM)
	return cert, pool, e
}
