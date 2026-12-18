package registration

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const stateFileName = "app_server_registration.json"

type Credentials struct {
	AppServerID  int64  `json:"app_server_id"`
	ServiceOrgID int64  `json:"service_org_id"`
	AuthToken    string `json:"auth_token"`
	WebhookURL   string `json:"webhook_url"`
}

type Request struct {
	AppServerID     int64  `json:"app_server_id"`
	RegistrationKey string `json:"registration_key"`
	GatewayBaseURL  string `json:"gateway_base_url"`
	Version         string `json:"version,omitempty"`
}

func LoadOrRegister(client *http.Client, stateDir, pamBaseURL, gatewayURL string, appServerID int64, installKey, version string) (Credentials, error) {
	statePath := filepath.Join(stateDir, stateFileName)
	if credentials, err := load(statePath); err == nil {
		return credentials, nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return Credentials{}, err
	}
	if appServerID <= 0 || installKey == "" {
		return Credentials{}, errors.New("APP_SERVER_ID and REGISTRATION_KEY are required for first registration")
	}
	pamURL, err := origin(pamBaseURL)
	if err != nil {
		return Credentials{}, fmt.Errorf("invalid PAM_BASE_URL: %w", err)
	}
	publicURL, err := origin(gatewayURL)
	if err != nil {
		return Credentials{}, fmt.Errorf("invalid GATEWAY_PUBLIC_URL: %w", err)
	}
	body, _ := json.Marshal(Request{AppServerID: appServerID, RegistrationKey: installKey, GatewayBaseURL: publicURL, Version: version})
	req, err := http.NewRequest(http.MethodPost, pamURL+"/kubernetes/internal/gateway/register", bytes.NewReader(body))
	if err != nil {
		return Credentials{}, err
	}
	req.Header.Set("Content-Type", "application/json")
	response, err := client.Do(req)
	if err != nil {
		return Credentials{}, err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusCreated {
		message, _ := io.ReadAll(io.LimitReader(response.Body, 4096))
		return Credentials{}, fmt.Errorf("gateway registration failed (%d): %s", response.StatusCode, strings.TrimSpace(string(message)))
	}
	var credentials Credentials
	if err = json.NewDecoder(io.LimitReader(response.Body, 64<<10)).Decode(&credentials); err != nil {
		return Credentials{}, err
	}
	if credentials.AppServerID != appServerID || credentials.AuthToken == "" {
		return Credentials{}, errors.New("PAM returned incomplete gateway credentials")
	}
	credentials.WebhookURL = pamURL + "/kubernetes/internal/events"
	if err = save(statePath, credentials); err != nil {
		return Credentials{}, err
	}
	return credentials, nil
}

// Heartbeat reports the gateway as alive. caPEM is the public CA that signed its serving
// certificate, which PAM needs to call the gateway; it is empty for operator-supplied certificates.
func Heartbeat(ctx context.Context, client *http.Client, pamBaseURL, version, caPEM string, credentials Credentials, interval time.Duration) {
	pamURL, err := origin(pamBaseURL)
	if err != nil {
		return
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		sendHeartbeat(ctx, client, pamURL, version, caPEM, credentials)
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

func WebhookSecret(authToken string) string {
	mac := hmac.New(sha256.New, []byte(authToken))
	mac.Write([]byte("securden-kubernetes-gateway-webhook-v1"))
	return hex.EncodeToString(mac.Sum(nil))
}

func sendHeartbeat(ctx context.Context, client *http.Client, pamBaseURL, version, caPEM string, credentials Credentials) {
	body, _ := json.Marshal(map[string]string{"gateway_ca_pem": caPEM})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, pamBaseURL+"/kubernetes/internal/gateway/heartbeat", bytes.NewReader(body))
	if err != nil {
		return
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Securden-AppServer-ID", fmt.Sprint(credentials.AppServerID))
	req.Header.Set("X-Securden-Internal-Key", credentials.AuthToken)
	req.Header.Set("X-Securden-Gateway-Version", version)
	response, err := client.Do(req)
	if err == nil {
		io.Copy(io.Discard, io.LimitReader(response.Body, 4096))
		response.Body.Close()
	}
}

func origin(raw string) (string, error) {
	parsed, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || parsed.Scheme != "https" || parsed.Hostname() == "" || parsed.User != nil || parsed.RawQuery != "" || parsed.Fragment != "" || (parsed.Path != "" && parsed.Path != "/") {
		return "", errors.New("HTTPS origin required")
	}
	return strings.TrimSuffix(parsed.String(), "/"), nil
}

func load(path string) (Credentials, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return Credentials{}, err
	}
	var credentials Credentials
	if err = json.Unmarshal(data, &credentials); err != nil {
		return Credentials{}, err
	}
	if credentials.AppServerID <= 0 || credentials.AuthToken == "" || credentials.WebhookURL == "" {
		return Credentials{}, errors.New("invalid saved gateway registration")
	}
	return credentials, nil
}

func save(path string, credentials Credentials) error {
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return err
	}
	data, err := json.Marshal(credentials)
	if err != nil {
		return err
	}
	temporary := path + ".tmp"
	if err = os.WriteFile(temporary, data, 0600); err != nil {
		return err
	}
	return os.Rename(temporary, path)
}
