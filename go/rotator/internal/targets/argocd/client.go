package argocd

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"time"

	"github.com/akeylesslabs/custom-producer/go/rotator/internal/netguard"
)

type Client struct {
	baseURL    string
	adminToken string
	httpClient *http.Client
}

type TokenResponse struct {
	Token    string `json:"token"`
	IssuedAt string `json:"iat,omitempty"`
}

func NewClient(baseURL, adminToken string, skipTLSVerify bool) (*Client, error) {
	validURL, err := netguard.BaseURL(baseURL)
	if err != nil {
		return nil, err
	}
	return &Client{
		baseURL: validURL, adminToken: adminToken,
		httpClient: netguard.NewDirectHTTPClient(30*time.Second, skipTLSVerify),
	}, nil
}

func (c *Client) CreateToken(ctx context.Context, account string, expiresIn int) (*TokenResponse, error) {
	payload, _ := json.Marshal(map[string]interface{}{
		"expiresIn": expiresIn,
	})
	name, err := netguard.PathSegment(account)
	if err != nil {
		return nil, err
	}
	url := fmt.Sprintf("%s/api/v1/account/%s/token", c.baseURL, name)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(payload))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Cookie", "argocd.token="+c.adminToken)
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("create token (HTTP %d): %s", resp.StatusCode, string(body))
	}
	var token TokenResponse
	if err := json.Unmarshal(body, &token); err != nil {
		return nil, err
	}
	return &token, nil
}

func (c *Client) DeleteToken(ctx context.Context, account, tokenID string) error {
	name, err := netguard.PathSegment(account)
	if err != nil {
		return err
	}
	id, err := netguard.PathSegment(tokenID)
	if err != nil {
		return err
	}
	url := fmt.Sprintf("%s/api/v1/account/%s/token/%s", c.baseURL, name, id)
	req, err := http.NewRequestWithContext(ctx, http.MethodDelete, url, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Cookie", "argocd.token="+c.adminToken)
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusNoContent {
		body, _ := io.ReadAll(resp.Body)
		return fmt.Errorf("delete token (HTTP %d): %s", resp.StatusCode, string(body))
	}
	return nil
}
