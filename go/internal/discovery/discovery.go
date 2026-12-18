package discovery

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"regexp"
	v1 "securden.com/pam/kube-agent/api/v1"
	"sort"
	"strings"
	"time"
)

type Client struct {
	BaseURL, Token       string
	BrokerNamespace      string
	BrokerServiceAccount string
	HTTP                 *http.Client
}

func defaultBrokerIdentity() (string, string) {
	ns := strings.TrimSpace(os.Getenv("SECURDEN_AGENT_NAMESPACE"))
	if ns == "" {
		ns = strings.TrimSpace(os.Getenv("POD_NAMESPACE"))
	}
	if ns == "" {
		if raw, err := os.ReadFile("/var/run/secrets/kubernetes.io/serviceaccount/namespace"); err == nil {
			ns = strings.TrimSpace(string(raw))
		}
	}
	if ns == "" {
		ns = "securden-kube-agent"
	}
	sa := strings.TrimSpace(os.Getenv("SECURDEN_AGENT_SERVICE_ACCOUNT"))
	if sa == "" {
		sa = "securden-kube-agent"
	}
	return ns, sa
}

func InCluster() (*Client, error) {
	base := os.Getenv("KUBERNETES_SERVICE_HOST")
	port := os.Getenv("KUBERNETES_SERVICE_PORT_HTTPS")
	if port == "" {
		port = "443"
	}
	if base == "" {
		return nil, errors.New("KUBERNETES_SERVICE_HOST is not set")
	}
	token, err := os.ReadFile("/var/run/secrets/kubernetes.io/serviceaccount/token")
	if err != nil {
		return nil, err
	}
	ca, err := os.ReadFile("/var/run/secrets/kubernetes.io/serviceaccount/ca.crt")
	if err != nil {
		return nil, err
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(ca) {
		return nil, errors.New("invalid Kubernetes CA")
	}
	brokerNS, brokerSA := defaultBrokerIdentity()
	return &Client{
		BaseURL:              "https://" + base + ":" + port,
		Token:                strings.TrimSpace(string(token)),
		BrokerNamespace:      brokerNS,
		BrokerServiceAccount: brokerSA,
		HTTP:                 &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}}, Timeout: 45 * time.Second},
	}, nil
}

func (c *Client) Snapshot(ctx context.Context) (v1.DiscoverySnapshot, error) {
	var version struct {
		GitVersion string `json:"gitVersion"`
	}
	if err := c.get(ctx, "/version", &version); err != nil {
		return v1.DiscoverySnapshot{}, err
	}
	var ns struct {
		Items []struct {
			Metadata meta `json:"metadata"`
		} `json:"items"`
	}
	if err := c.get(ctx, "/api/v1/namespaces", &ns); err != nil {
		return v1.DiscoverySnapshot{}, err
	}
	uid := clusterUID(c.BaseURL, ns.Items)
	out := v1.DiscoverySnapshot{
		ClusterUID:    uid,
		ClusterType:   detectType(ns.Items),
		ServerVersion: version.GitVersion,
		APIServer:     c.BaseURL,
		DiscoveredAt:  time.Now().UTC(),
	}
	for _, n := range ns.Items {
		out.Namespaces = append(out.Namespaces, v1.Namespace{UID: n.Metadata.UID, Name: n.Metadata.Name, Labels: n.Metadata.Labels})
	}
	var sa struct {
		Items []struct {
			Metadata         meta `json:"metadata"`
			ImagePullSecrets []struct {
				Name string `json:"name"`
			} `json:"imagePullSecrets"`
			Automount *bool `json:"automountServiceAccountToken"`
		} `json:"items"`
	}
	if err := c.get(ctx, "/api/v1/serviceaccounts?limit=10000", &sa); err != nil {
		return v1.DiscoverySnapshot{}, err
	}
	type binding struct {
		Metadata meta `json:"metadata"`
		RoleRef  struct {
			Kind string `json:"kind"`
			Name string `json:"name"`
		} `json:"roleRef"`
		Subjects []struct {
			Kind      string `json:"kind"`
			Name      string `json:"name"`
			Namespace string `json:"namespace"`
		} `json:"subjects"`
	}
	var roleBindings struct {
		Items []binding `json:"items"`
	}
	_ = c.get(ctx, "/apis/rbac.authorization.k8s.io/v1/rolebindings?limit=10000", &roleBindings)
	var clusterRoleBindings struct {
		Items []binding `json:"items"`
	}
	_ = c.get(ctx, "/apis/rbac.authorization.k8s.io/v1/clusterrolebindings?limit=10000", &clusterRoleBindings)
	rolesByServiceAccount := map[string][]string{}
	collectBindings := func(bindings []binding, clusterWide bool) {
		for _, b := range bindings {
			role := b.RoleRef.Kind + "/" + b.RoleRef.Name
			if !clusterWide {
				role = b.Metadata.Namespace + ":" + role
			}
			for _, subject := range b.Subjects {
				if subject.Kind != "ServiceAccount" || subject.Name == "" {
					continue
				}
				namespace := subject.Namespace
				if namespace == "" {
					namespace = b.Metadata.Namespace
				}
				key := namespace + "/" + subject.Name
				rolesByServiceAccount[key] = append(rolesByServiceAccount[key], role)
			}
		}
	}
	collectBindings(roleBindings.Items, false)
	collectBindings(clusterRoleBindings.Items, true)
	brokerNS, brokerSA := c.BrokerNamespace, c.BrokerServiceAccount
	if brokerNS == "" || brokerSA == "" {
		defNS, defSA := defaultBrokerIdentity()
		if brokerNS == "" {
			brokerNS = defNS
		}
		if brokerSA == "" {
			brokerSA = defSA
		}
	}
	hasBroker := false
	for _, a := range sa.Items {
		item := v1.ServiceAccount{
			UID:            a.Metadata.UID,
			Name:           a.Metadata.Name,
			Namespace:      a.Metadata.Namespace,
			Labels:         a.Metadata.Labels,
			AutomountToken: a.Automount,
			Roles:          rolesByServiceAccount[a.Metadata.Namespace+"/"+a.Metadata.Name],
		}
		if a.Metadata.Namespace == brokerNS && a.Metadata.Name == brokerSA {
			hasBroker = true
		}
		out.ServiceAccounts = append(out.ServiceAccounts, item)
	}
	if !hasBroker {
		out.ServiceAccounts = append(out.ServiceAccounts, v1.ServiceAccount{
			UID:       "cluster-broker:" + uid,
			Name:      brokerSA,
			Namespace: brokerNS,
			Roles:     rolesByServiceAccount[brokerNS+"/"+brokerSA],
		})
	}
	out.APIResources, out.APICatalogPartial = c.apiResources(ctx)
	return out, nil
}

var discoverySegment = regexp.MustCompile(`^[a-z0-9][a-z0-9.-]*$`)

func (c *Client) apiResources(ctx context.Context) ([]v1.APIResource, bool) {
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	var core struct{ Versions []string }
	var named struct {
		Groups []struct {
			Name     string
			Versions []struct{ Version string }
		}
	}
	groups := make(map[string][]string)
	partial := false
	if c.get(ctx, "/api", &core) == nil {
		groups[""] = core.Versions
	} else {
		partial = true
	}
	if c.get(ctx, "/apis", &named) == nil {
		for _, group := range named.Groups {
			if discoverySegment.MatchString(group.Name) {
				for _, version := range group.Versions {
					groups[group.Name] = append(groups[group.Name], version.Version)
				}
			}
		}
	} else {
		partial = true
	}
	groupNames := make([]string, 0, len(groups))
	for group := range groups {
		groupNames = append(groupNames, group)
	}
	sort.Strings(groupNames)
	var resources []v1.APIResource
	for _, group := range groupNames {
		prefix := "/api/"
		if group != "" {
			prefix = "/apis/" + group + "/"
		}
		for _, version := range groups[group] {
			if !discoverySegment.MatchString(version) {
				continue
			}
			var result struct{ Resources []v1.APIResource }
			if c.get(ctx, prefix+version, &result) != nil {
				partial = true
				continue
			}
			for _, resource := range result.Resources {
				resource.Group = group
				resources = append(resources, resource)
			}
		}
	}
	return resources, partial
}

type meta struct {
	UID, Name, Namespace string
	Labels               map[string]string
}

func (m *meta) UnmarshalJSON(b []byte) error {
	var v struct {
		UID, Name, Namespace string
		Labels               map[string]string
	}
	if err := json.Unmarshal(b, &v); err != nil {
		return err
	}
	m.UID = v.UID
	m.Name = v.Name
	m.Namespace = v.Namespace
	m.Labels = v.Labels
	return nil
}
func (c *Client) get(ctx context.Context, path string, out any) error {
	req, e := http.NewRequestWithContext(ctx, http.MethodGet, c.BaseURL+path, nil)
	if e != nil {
		return e
	}
	req.Header.Set("Authorization", "Bearer "+c.Token)
	resp, e := c.HTTP.Do(req)
	if e != nil {
		return e
	}
	defer resp.Body.Close()
	if resp.StatusCode/100 != 2 {
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return fmt.Errorf("Kubernetes API %s: %s", resp.Status, strings.TrimSpace(string(b)))
	}
	return json.NewDecoder(io.LimitReader(resp.Body, 32<<20)).Decode(out)
}
func clusterUID(base string, items []struct {
	Metadata meta `json:"metadata"`
}) string {
	for _, n := range items {
		if n.Metadata.Name == "kube-system" && n.Metadata.UID != "" {
			return n.Metadata.UID
		}
	}
	h := sha256.Sum256([]byte(base))
	return hex.EncodeToString(h[:16])
}
func detectType(items []struct {
	Metadata meta `json:"metadata"`
}) string {
	for _, n := range items {
		if strings.HasPrefix(n.Metadata.Name, "openshift-") {
			return "openshift"
		}
		if n.Metadata.Name == "gke-system" {
			return "gke"
		}
	}
	return "kubernetes"
}
