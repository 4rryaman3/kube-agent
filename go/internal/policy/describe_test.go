package policy

import (
	"net/http"
	"reflect"
	"strings"
	"testing"
)

func TestDescribeExecCommand(t *testing.T) {
	r := Request{Verb: "get", Resource: "pods", Subresource: "exec", Name: "web"}
	got := Describe(r, "command=sh&command=-c&command=echo+hi&container=app&stdout=true", nil)
	if !reflect.DeepEqual(got.Command, []string{"sh", "-c", "echo hi"}) || got.Container != "app" || got.CommandOmittedBytes != 0 {
		t.Fatalf("unexpected details: %+v", got)
	}
	long := Describe(r, "command=sh&command="+strings.Repeat("a", 5000)+"&command=tail", nil)
	shown := len(strings.Join(long.Command, ""))
	if shown != maxDescribedCommandBytes || shown+long.CommandOmittedBytes != 2+5000+4 {
		t.Fatalf("shown=%d omitted=%d", shown, long.CommandOmittedBytes)
	}
}

func TestDescribeNewObjectName(t *testing.T) {
	r := Request{Verb: "create", Resource: "configmaps"}
	for body, want := range map[string]string{
		`{"metadata":{"name":"settings"}}`:               "settings",
		`{"metadata":{"name":"real","Name":"disguise"}}`: "real",
		`{"metadata":{"generateName":"job-"}}`:           "",
		"k8s\x00binary":                                  "",
		"":                                               "",
	} {
		if got := Describe(r, "", []byte(body)).ObjectName; got != want {
			t.Fatalf("%q: name = %q, want %q", body, got, want)
		}
	}
}

func TestFingerprintCoversCommandAndStreamKeyIgnoresMethod(t *testing.T) {
	const path = "/api/v1/namespaces/default/pods/web/exec"
	headers := http.Header{"Upgrade": []string{"websocket"}, "Connection": []string{"Upgrade"}}
	get, _ := Classify(http.MethodGet, path, "command=ls", headers)
	post, _ := Classify(http.MethodPost, path, "command=ls", headers)
	if Fingerprint(get, "command=ls", nil) == Fingerprint(get, "command=rm", nil) {
		t.Fatal("different commands share a fingerprint")
	}
	if StreamKey(get, "command=ls") != StreamKey(post, "command=ls") || StreamKey(get, "command=ls") == StreamKey(get, "command=rm") {
		t.Fatal("stream key must follow the command and ignore the method")
	}
}
