package servicenow

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"time"

	"github.com/akeylesslabs/custom-producer/go/rotator/internal/netguard"
)

type Client struct {
	instanceURL string
	adminUser   string
	adminPass   string
	httpClient  *http.Client
}

func NewClient(instanceURL, adminUser, adminPass string) (*Client, error) {
	validURL, err := netguard.BaseURL(instanceURL)
	if err != nil {
		return nil, err
	}
	return &Client{
		instanceURL: validURL, adminUser: adminUser, adminPass: adminPass,
		httpClient: netguard.NewHTTPClient(30 * time.Second),
	}, nil
}

// RotateClientSecret updates the client_secret on a ServiceNow OAuth application record.
func (c *Client) RotateClientSecret(ctx context.Context, appSysID, newSecret string) error {
	sysID, err := netguard.PathSegment(appSysID)
	if err != nil {
		return err
	}
	url := fmt.Sprintf("%s/api/now/table/oauth_entity/%s", c.instanceURL, sysID)
	body, _ := json.Marshal(map[string]string{"client_secret": newSecret})
	req, err := http.NewRequestWithContext(ctx, http.MethodPatch, url, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.SetBasicAuth(c.adminUser, c.adminPass)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		respBody, _ := io.ReadAll(resp.Body)
		return fmt.Errorf("update client secret (HTTP %d): %s", resp.StatusCode, string(respBody))
	}
	return nil
}

// GenerateSecret creates a cryptographically random hex string.
func GenerateSecret(length int) (string, error) {
	b := make([]byte, length)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}
