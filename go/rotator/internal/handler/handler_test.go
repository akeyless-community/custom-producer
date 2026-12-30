package handler

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/akeylesslabs/custom-producer/go/rotator/internal/registry"
	"github.com/akeylesslabs/custom-producer/go/rotator/internal/targets/echo"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// fakeAuthService stands in for the Akeyless auth service. It accepts only
// "good-creds", which belong to "p-test", and counts the calls made to it.
func fakeAuthService(t *testing.T) *int {
	t.Helper()
	calls := 0
	original := http.DefaultTransport
	http.DefaultTransport = roundTripFunc(func(r *http.Request) (*http.Response, error) {
		calls++
		var in map[string]string
		if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
			return nil, err
		}
		status, body := http.StatusUnauthorized, `{}`
		if in["creds"] == "good-creds" {
			status, body = http.StatusOK, `{"access_id":"p-test"}`
		}
		return &http.Response{StatusCode: status, Body: io.NopCloser(strings.NewReader(body))}, nil
	})
	t.Cleanup(func() { http.DefaultTransport = original })
	return &calls
}

func serve(t *testing.T, cfg Config, method, path, creds string) int {
	t.Helper()
	reg := registry.New()
	reg.Register(echo.New())
	req := httptest.NewRequestWithContext(context.Background(), method, path,
		strings.NewReader(`{"payload":"{\"type\":\"echo\"}","ids":["a"]}`))
	if creds != "" {
		req.Header.Set(credsHeader, creds)
	}
	rec := httptest.NewRecorder()
	New(reg, cfg).ServeHTTP(rec, req)
	return rec.Code
}

func TestSyncAuth(t *testing.T) {
	cases := []struct {
		name  string
		cfg   Config
		creds string
		want  int
	}{
		{"access ID unset", Config{}, "anything", http.StatusUnauthorized},
		{"access ID unset, no header", Config{}, "", http.StatusUnauthorized},
		{"access ID unset, item name set", Config{ItemName: "/item"}, "good-creds", http.StatusUnauthorized},
		{"no header", Config{AccessID: "p-test"}, "", http.StatusUnauthorized},
		{"bad creds", Config{AccessID: "p-test"}, "bad-creds", http.StatusUnauthorized},
		{"other access ID", Config{AccessID: "p-other"}, "good-creds", http.StatusUnauthorized},
		{"valid creds", Config{AccessID: "p-test"}, "good-creds", http.StatusOK},
		{"explicit SKIP_AUTH", Config{SkipAuth: true}, "", http.StatusOK},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			calls := fakeAuthService(t)
			for _, path := range []string{"/sync/create", "/sync/revoke", "/sync/rotate"} {
				if got := serve(t, tc.cfg, http.MethodPost, path, tc.creds); got != tc.want {
					t.Errorf("POST %s = %d; want %d", path, got, tc.want)
				}
			}
			if tc.cfg.AccessID == "" && *calls != 0 {
				t.Errorf("auth service called %d times without an access ID", *calls)
			}
		})
	}
}

func TestHealthNeedsNoAccessID(t *testing.T) {
	if got := serve(t, Config{}, http.MethodGet, "/health", ""); got != http.StatusOK {
		t.Errorf("GET /health = %d; want %d", got, http.StatusOK)
	}
}
