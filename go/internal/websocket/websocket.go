// Package websocket implements the small RFC 6455 subset required by the
// agent control tunnel. It intentionally supports binary messages only.
package websocket

import (
	"bufio"
	"crypto/rand"
	"crypto/sha1"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
)

const maxMessage = 8 << 20

type Conn struct {
	net.Conn
	r      *bufio.Reader
	client bool
	mu     sync.Mutex
}

func Upgrade(w http.ResponseWriter, r *http.Request) (*Conn, error) {
	if !strings.EqualFold(r.Header.Get("Upgrade"), "websocket") || !strings.Contains(strings.ToLower(r.Header.Get("Connection")), "upgrade") {
		return nil, errors.New("websocket upgrade required")
	}
	key := r.Header.Get("Sec-WebSocket-Key")
	if key == "" {
		return nil, errors.New("missing websocket key")
	}
	h, ok := w.(http.Hijacker)
	if !ok {
		return nil, errors.New("hijacking unsupported")
	}
	raw, rw, e := h.Hijack()
	if e != nil {
		return nil, e
	}
	accept := acceptKey(key)
	fmt.Fprintf(rw, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: %s\r\n\r\n", accept)
	if e = rw.Flush(); e != nil {
		raw.Close()
		return nil, e
	}
	return &Conn{Conn: raw, r: rw.Reader}, nil
}

func Dial(rawURL string, tlsConfig *tls.Config) (*Conn, error) {
	u, e := url.Parse(rawURL)
	if e != nil {
		return nil, e
	}
	host := u.Host
	if !strings.Contains(host, ":") {
		host += ":443"
	}
	raw, e := tls.Dial("tcp", host, tlsConfig)
	if e != nil {
		return nil, e
	}
	keyBytes := make([]byte, 16)
	rand.Read(keyBytes)
	key := base64.StdEncoding.EncodeToString(keyBytes)
	path := u.RequestURI()
	fmt.Fprintf(raw, "GET %s HTTP/1.1\r\nHost: %s\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: %s\r\n\r\n", path, u.Host, key)
	br := bufio.NewReader(raw)
	resp, e := http.ReadResponse(br, &http.Request{Method: http.MethodGet})
	if e != nil {
		raw.Close()
		return nil, e
	}
	if resp.StatusCode != 101 || resp.Header.Get("Sec-WebSocket-Accept") != acceptKey(key) {
		raw.Close()
		return nil, fmt.Errorf("websocket handshake failed: %s", resp.Status)
	}
	return &Conn{Conn: raw, r: br, client: true}, nil
}

func (c *Conn) ReadMessage() ([]byte, error) {
	for {
		b1, e := c.r.ReadByte()
		if e != nil {
			return nil, e
		}
		b2, e := c.r.ReadByte()
		if e != nil {
			return nil, e
		}
		opcode := b1 & 0x0f
		if b1&0x80 == 0 {
			return nil, errors.New("fragmented websocket messages unsupported")
		}
		n := uint64(b2 & 0x7f)
		if n == 126 {
			var x [2]byte
			if _, e = io.ReadFull(c.r, x[:]); e != nil {
				return nil, e
			}
			n = uint64(x[0])<<8 | uint64(x[1])
		} else if n == 127 {
			var x [8]byte
			if _, e = io.ReadFull(c.r, x[:]); e != nil {
				return nil, e
			}
			for _, v := range x {
				n = n<<8 | uint64(v)
			}
		}
		if n > maxMessage {
			return nil, errors.New("websocket message too large")
		}
		var mask [4]byte
		if b2&0x80 != 0 {
			if _, e = io.ReadFull(c.r, mask[:]); e != nil {
				return nil, e
			}
		}
		p := make([]byte, n)
		if _, e = io.ReadFull(c.r, p); e != nil {
			return nil, e
		}
		if b2&0x80 != 0 {
			for i := range p {
				p[i] ^= mask[i%4]
			}
		}
		switch opcode {
		case 2:
			return p, nil
		case 8:
			return nil, io.EOF
		case 9:
			if e = c.writeFrame(10, p); e != nil {
				return nil, e
			}
		default:
		}
	}
}
func (c *Conn) WriteMessage(p []byte) error { return c.writeFrame(2, p) }
func (c *Conn) writeFrame(op byte, p []byte) error {
	if len(p) > maxMessage {
		return errors.New("websocket message too large")
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	head := []byte{0x80 | op}
	maskBit := byte(0)
	if c.client {
		maskBit = 0x80
	}
	n := len(p)
	if n < 126 {
		head = append(head, maskBit|byte(n))
	} else if n <= 65535 {
		head = append(head, maskBit|126, byte(n>>8), byte(n))
	} else {
		head = append(head, maskBit|127, 0, 0, 0, 0, byte(uint64(n)>>24), byte(n>>16), byte(n>>8), byte(n))
	}
	if _, e := c.Conn.Write(head); e != nil {
		return e
	}
	if c.client {
		var mask [4]byte
		rand.Read(mask[:])
		if _, e := c.Conn.Write(mask[:]); e != nil {
			return e
		}
		q := append([]byte(nil), p...)
		for i := range q {
			q[i] ^= mask[i%4]
		}
		_, e := c.Conn.Write(q)
		return e
	}
	_, e := c.Conn.Write(p)
	return e
}
func acceptKey(k string) string {
	h := sha1.Sum([]byte(k + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"))
	return base64.StdEncoding.EncodeToString(h[:])
}
