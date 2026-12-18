package tunnel

import (
	"encoding/json"
	"errors"
	v1 "securden.com/pam/kube-agent/api/v1"
	"securden.com/pam/kube-agent/internal/websocket"
	"sync"
)

type Transport interface {
	Read() (v1.Envelope, error)
	Write(v1.Envelope) error
	Close() error
}
type WebSocketTransport struct {
	conn    *websocket.Conn
	writeMu sync.Mutex
}

func NewWebSocketTransport(c *websocket.Conn) *WebSocketTransport {
	return &WebSocketTransport{conn: c}
}
func (t *WebSocketTransport) Read() (v1.Envelope, error) {
	b, e := t.conn.ReadMessage()
	if e != nil {
		return v1.Envelope{}, e
	}
	var m v1.Envelope
	if e = json.Unmarshal(b, &m); e != nil {
		return m, e
	}
	if m.Version != v1.ProtocolVersion {
		return m, errors.New("unsupported protocol version")
	}
	return m, nil
}
func (t *WebSocketTransport) Write(m v1.Envelope) error {
	t.writeMu.Lock()
	defer t.writeMu.Unlock()
	m.Version = v1.ProtocolVersion
	b, e := json.Marshal(m)
	if e != nil {
		return e
	}
	return t.conn.WriteMessage(b)
}
func (t *WebSocketTransport) Close() error { return t.conn.Close() }
