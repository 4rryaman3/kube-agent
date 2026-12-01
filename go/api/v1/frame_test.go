package v1

import (
	"bytes"
	"testing"
)

func TestFrameRoundTrip(t *testing.T) {
	var b bytes.Buffer
	writer := NewFramer(&b, &b)
	want := Envelope{Type: TypeHeartbeat, AgentID: "agent-1"}
	if e := writer.Write(want); e != nil {
		t.Fatal(e)
	}
	reader := NewFramer(&b, &b)
	got, e := reader.Read()
	if e != nil {
		t.Fatal(e)
	}
	if got.AgentID != want.AgentID || got.Version != ProtocolVersion {
		t.Fatalf("got %+v", got)
	}
}
