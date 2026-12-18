package enrollment

import (
	"path/filepath"
	"testing"
	"time"
)

func TestTokenIsOneTimeAndPersistent(t *testing.T) {
	path := filepath.Join(t.TempDir(), "tokens.json")
	s, e := Open(path)
	if e != nil {
		t.Fatal(e)
	}
	token, e := s.Create("agent-1", time.Now().Add(time.Minute))
	if e != nil {
		t.Fatal(e)
	}
	if e = s.Consume("agent-1", token); e != nil {
		t.Fatalf("first consume: %v", e)
	}
	s, e = Open(path)
	if e != nil {
		t.Fatal(e)
	}
	if e = s.Consume("agent-1", token); e == nil {
		t.Fatal("used token was accepted")
	}
}
