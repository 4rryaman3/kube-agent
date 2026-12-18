package enrollment

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"time"
)

type record struct {
	AgentID, Hash string
	ExpiresAt     time.Time
	UsedAt        *time.Time
}
type Store struct {
	mu      sync.Mutex
	path    string
	Records map[string]record
}

func Open(path string) (*Store, error) {
	s := &Store{path: path, Records: map[string]record{}}
	b, e := os.ReadFile(path)
	if e == nil {
		e = json.Unmarshal(b, &s.Records)
	}
	if errors.Is(e, os.ErrNotExist) {
		e = nil
	}
	return s, e
}

func (s *Store) Create(agentID string, expires time.Time) (string, error) {
	b := make([]byte, 32)
	if _, e := rand.Read(b); e != nil {
		return "", e
	}
	token := hex.EncodeToString(b)
	h := sum(token)
	s.mu.Lock()
	defer s.mu.Unlock()
	s.Records[agentID] = record{AgentID: agentID, Hash: h, ExpiresAt: expires}
	return token, s.save()
}

func (s *Store) Consume(agentID, token string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	r, ok := s.Records[agentID]
	if !ok || r.UsedAt != nil || time.Now().After(r.ExpiresAt) || subtle.ConstantTimeCompare([]byte(r.Hash), []byte(sum(token))) != 1 {
		return errors.New("invalid, expired, or previously used enrollment token")
	}
	now := time.Now().UTC()
	r.UsedAt = &now
	s.Records[agentID] = r
	return s.save()
}

func (s *Store) save() error {
	if e := os.MkdirAll(filepath.Dir(s.path), 0700); e != nil {
		return e
	}
	b, e := json.MarshalIndent(s.Records, "", "  ")
	if e != nil {
		return e
	}
	tmp := s.path + ".tmp"
	if e = os.WriteFile(tmp, b, 0600); e != nil {
		return e
	}
	return os.Rename(tmp, s.path)
}
func sum(v string) string { h := sha256.Sum256([]byte(v)); return hex.EncodeToString(h[:]) }
