package discovery

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestSnapshotContainsOnlyServiceAccountMetadata(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/version", func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte(`{"gitVersion":"v1.31.0"}`)) })
	mux.HandleFunc("/api", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"versions":["v1"]}`))
	})
	mux.HandleFunc("/api/v1", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"resources":[{"name":"pods/log","namespaced":true,"verbs":["get"]}]}`))
	})
	mux.HandleFunc("/apis", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"groups":[{"name":"example.io","versions":[{"version":"v1"}]}]}`))
	})
	mux.HandleFunc("/apis/example.io/v1", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"resources":[{"name":"widgets","namespaced":false,"verbs":["get","patch"]}]}`))
	})
	mux.HandleFunc("/api/v1/namespaces", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"items":[{"metadata":{"uid":"cluster-uid","name":"kube-system"}}]}`))
	})
	mux.HandleFunc("/api/v1/serviceaccounts", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"items": []any{
			map[string]any{
				"metadata": map[string]any{"uid": "sa-uid", "name": "builder", "namespace": "default", "labels": map[string]string{"app": "x"}},
				"secrets":  []any{map[string]string{"name": "must-not-leak"}},
			},
			map[string]any{
				"metadata": map[string]any{"uid": "broker-uid", "name": "securden-kube-agent", "namespace": "securden-kube-agent"},
			},
		}})
	})
	mux.HandleFunc("/apis/rbac.authorization.k8s.io/v1/rolebindings", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"items":[{"metadata":{"name":"edit","namespace":"default"},"roleRef":{"kind":"Role","name":"pod-editor"},"subjects":[{"kind":"ServiceAccount","name":"builder","namespace":"default"}]}]}`))
	})
	mux.HandleFunc("/apis/rbac.authorization.k8s.io/v1/clusterrolebindings", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"items":[]}`))
	})
	server := httptest.NewServer(mux)
	defer server.Close()
	c := &Client{BaseURL: server.URL, Token: "cluster-token", HTTP: server.Client()}
	snapshot, err := c.Snapshot(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(snapshot)
	text := string(b)
	if strings.Contains(text, "must-not-leak") || strings.Contains(text, "cluster-token") {
		t.Fatalf("secret material leaked: %s", text)
	}
	if len(snapshot.ServiceAccounts) != 2 || snapshot.ServiceAccounts[0].UID != "sa-uid" || snapshot.ServiceAccounts[1].UID != "broker-uid" {
		t.Fatalf("unexpected snapshot: %+v", snapshot)
	}
	if len(snapshot.ServiceAccounts[0].Roles) != 1 || snapshot.ServiceAccounts[0].Roles[0] != "default:Role/pod-editor" {
		t.Fatalf("RBAC metadata was not associated: %+v", snapshot.ServiceAccounts[0])
	}
	resources := snapshot.APIResources
	if snapshot.APICatalogPartial || len(resources) != 2 || resources[0].Group != "" ||
		resources[0].Name != "pods/log" || !resources[0].Namespaced ||
		resources[1].Group != "example.io" || resources[1].Name != "widgets" ||
		resources[1].Namespaced || strings.Join(resources[1].Verbs, ",") != "get,patch" {
		t.Fatalf("unexpected API catalog: %+v", snapshot)
	}
}
