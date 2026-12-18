package policy

import (
	"net/http"
	"testing"
)

func TestClassifyNamespacedSubresourceAndWatch(t *testing.T) {
	r, ok := Classify("POST", "/api/v1/namespaces/team-a/pods/p1/exec", "", http.Header{"Connection": []string{"Upgrade"}})
	if !ok || r.Verb != "create" || r.Resource != "pods" || r.Subresource != "exec" || r.Namespace != "team-a" || !r.Upgrade {
		t.Fatalf("unexpected: %+v", r)
	}
	w, ok := Classify("GET", "/apis/apps/v1/namespaces/team-a/deployments", "watch=true", http.Header{})
	if !ok || w.Verb != "watch" || w.APIGroup != "apps" || w.Resource != "deployments" {
		t.Fatalf("unexpected watch: %+v", w)
	}
}
func TestClassifyDiscoveryURL(t *testing.T) {
	r, ok := Classify("GET", "/apis/apps/v1", "", http.Header{})
	if !ok || r.NonResourceURL != "/apis/apps/v1" || r.Verb != "list" {
		t.Fatalf("unexpected: %+v", r)
	}
}

func TestAlternateAndMalformedPathsFailClosed(t *testing.T) {
	for _, path := range []string{"/proxy/api/v1/pods", "/api", "/apisx/apps/v1/pods", "/api/v1/watch/namespaces/team"} {
		request, ok := Classify(http.MethodDelete, path, "watch=true", http.Header{})
		if ok && request.Resource != "" {
			t.Fatalf("unexpectedly classified bypass path %q as %+v", path, request)
		}
	}
}

func TestClassifyNamespaceObjectAndMutation(t *testing.T) {
	for _, subresource := range []string{"", "status", "finalize"} {
		path := "/api/v1/namespaces/team"
		if subresource != "" {
			path += "/" + subresource
		}
		request, ok := Classify(http.MethodPatch, path, "watch=true", http.Header{})
		if !ok || request.Verb != "patch" || request.Watch || request.Resource != "namespaces" ||
			request.Namespace != "" || request.Name != "team" || request.Subresource != subresource {
			t.Fatalf("unexpected Namespace request for %q: %+v", path, request)
		}
	}
}
