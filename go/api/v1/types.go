package v1

import "time"

const ProtocolVersion = "v1"

const (
	TypeHello           = "hello"
	TypeHeartbeat       = "heartbeat"
	TypeDiscover        = "discover"
	TypeDiscoveryResult = "discovery_result"
	TypeProxyOpen       = "proxy_open"
	TypeProxyResponse   = "proxy_response"
	TypeProxyData       = "proxy_data"
	TypeProxyEnd        = "proxy_end"
	TypeProxyCancel     = "proxy_cancel"
	TypeError           = "error"
	TypeEnrolled        = "enrolled"
	TypeProxyAudit      = "proxy_audit"
)

type Envelope struct {
	Version        string              `json:"version"`
	AgentVersion   string              `json:"agent_version,omitempty"`
	Type           string              `json:"type"`
	AgentID        string              `json:"agent_id,omitempty"`
	RequestID      string              `json:"request_id,omitempty"`
	SessionID      string              `json:"session_id,omitempty"`
	OrgID          string              `json:"org_id,omitempty"`
	ClusterUID     string              `json:"cluster_uid,omitempty"`
	CorrelationID  string              `json:"correlation_id,omitempty"`
	IdempotencyKey string              `json:"idempotency_key,omitempty"`
	Method         string              `json:"method,omitempty"`
	Path           string              `json:"path,omitempty"`
	RawQuery       string              `json:"raw_query,omitempty"`
	Headers        map[string][]string `json:"headers,omitempty"`
	Status         int                 `json:"status,omitempty"`
	Data           []byte              `json:"data,omitempty"`
	End            bool                `json:"end,omitempty"`
	Error          string              `json:"error,omitempty"`
	Snapshot       *DiscoverySnapshot  `json:"snapshot,omitempty"`
	Audit          *ProxyAudit         `json:"audit,omitempty"`
	SentAt         time.Time           `json:"sent_at"`
}

type ProxyAudit struct {
	SessionID      string `json:"session_id"`
	UserID         string `json:"user_id"`
	OrgID          string `json:"org_id"`
	ClusterUID     string `json:"cluster_uid"`
	Verb           string `json:"verb"`
	APIGroup       string `json:"api_group"`
	Resource       string `json:"resource"`
	Subresource    string `json:"subresource,omitempty"`
	Namespace      string `json:"namespace,omitempty"`
	Name           string `json:"name,omitempty"`
	NonResourceURL string `json:"non_resource_url,omitempty"`
	Fingerprint    string `json:"fingerprint"`
	Decision       string `json:"decision"`
	PolicyRuleID   int64  `json:"policy_rule_id,omitempty"`
	ResponseStatus int    `json:"response_status,omitempty"`
	// Set only on approval requests, so approvers can see what they decide on.
	Command             []string `json:"command,omitempty"`
	CommandOmittedBytes int      `json:"command_omitted_bytes,omitempty"`
	Container           string   `json:"container,omitempty"`
	ObjectName          string   `json:"object_name,omitempty"`
}

type EnrollRequest struct {
	AgentID string `json:"agent_id"`
	Token   string `json:"token"`
	CSRPEM  string `json:"csr_pem"`
}

type EnrollResponse struct {
	CertificatePEM string `json:"certificate_pem"`
	CAPEM          string `json:"ca_pem"`
	ExpiresAt      string `json:"expires_at"`
}

type ServiceAccount struct {
	UID              string            `json:"uid"`
	Name             string            `json:"name"`
	Namespace        string            `json:"namespace"`
	Labels           map[string]string `json:"labels,omitempty"`
	ImagePullSecrets []string          `json:"image_pull_secrets,omitempty"`
	AutomountToken   *bool             `json:"automount_service_account_token,omitempty"`
	Roles            []string          `json:"roles,omitempty"`
}

type Namespace struct {
	UID    string            `json:"uid"`
	Name   string            `json:"name"`
	Labels map[string]string `json:"labels,omitempty"`
}

type DiscoverySnapshot struct {
	ClusterUID        string           `json:"cluster_uid"`
	ClusterType       string           `json:"cluster_type"`
	ServerVersion     string           `json:"server_version"`
	APIServer         string           `json:"api_server"`
	Namespaces        []Namespace      `json:"namespaces"`
	ServiceAccounts   []ServiceAccount `json:"service_accounts"`
	APIResources      []APIResource    `json:"api_resources,omitempty"`
	APICatalogPartial bool             `json:"api_catalog_partial,omitempty"`
	DiscoveredAt      time.Time        `json:"discovered_at"`
}

type APIResource struct {
	Group      string   `json:"group"`
	Name       string   `json:"name"`
	Namespaced bool     `json:"namespaced"`
	Verbs      []string `json:"verbs"`
}

type Session struct {
	ID                  string              `json:"id"`
	AgentID             string              `json:"agent_id"`
	Token               string              `json:"token"`
	UserID              string              `json:"user_id"`
	OrgID               string              `json:"org_id"`
	ClusterUID          string              `json:"cluster_uid"`
	AllowedMethods      []string            `json:"allowed_methods"`
	AllowedPathPrefixes []string            `json:"allowed_path_prefixes"`
	AllowUpgrade        bool                `json:"allow_upgrade"`
	Rules               []PolicyRule        `json:"rules"`
	Approvals           []OperationApproval `json:"approvals,omitempty"`
	ExpiresAt           time.Time           `json:"expires_at"`
}

type PolicyRule struct {
	PolicyRuleID    int64    `json:"policy_rule_id,omitempty"`
	Effect          string   `json:"effect"`
	Verbs           []string `json:"verbs"`
	APIGroups       []string `json:"api_groups"`
	Resources       []string `json:"resources"`
	Subresources    []string `json:"subresources,omitempty"`
	Namespaces      []string `json:"namespaces,omitempty"`
	ResourceNames   []string `json:"resource_names,omitempty"`
	NonResourceURLs []string `json:"non_resource_urls,omitempty"`
	AllowWatch      bool     `json:"allow_watch,omitempty"`
	AllowUpgrade    bool     `json:"allow_upgrade,omitempty"`
}

type OperationApproval struct {
	Fingerprint string    `json:"fingerprint"`
	Decision    string    `json:"decision,omitempty"`
	ExpiresAt   time.Time `json:"expires_at"`
	Used        bool      `json:"used,omitempty"`
}

type TokenRequest struct {
	AgentID   string    `json:"agent_id"`
	Token     string    `json:"token,omitempty"`
	ExpiresAt time.Time `json:"expires_at"`
}
