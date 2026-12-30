package netguard

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestBaseURL(t *testing.T) {
	t.Setenv(AllowedHostsEnv, "")
	allowed := []string{
		"https://gitlab.com",
		"https://gitlab.example.com/gitlab/",
		"http://openobserve.observability.svc:5080",
		"http://10.0.0.5:3000",
		"http://localhost:8080",
		"https://[fd12:3456::1]:8443",
		"HTTPS://Example.COM",
		"https://user:pass@proxy.example.com",
	}
	for _, raw := range allowed {
		got, err := BaseURL(raw)
		if err != nil || got != raw {
			t.Errorf("BaseURL(%q) = %q, %v; want unchanged", raw, got, err)
		}
	}
	rejected := []string{
		"",
		"example.com",
		"file:///etc/passwd",
		"gopher://example.com",
		"https://",
		"https://example.com?x=",
		"https://example.com/path#",
		`https://example.com\@evil.example`,
		"http://169.254.169.254",
		"http://169.254.169.254./",
		"http://[fe80::1%25eth0]",
		"http://[::ffff:169.254.169.254]",
		"http://[fd00:ec2::254]",
		"http://100.100.100.200",
		"http://0.0.0.0:8080",
		"http://Metadata.Google.Internal",
	}
	for _, raw := range rejected {
		if _, err := BaseURL(raw); err == nil {
			t.Errorf("BaseURL(%q) succeeded; want error", raw)
		}
	}
}

func TestBaseURLAllowlist(t *testing.T) {
	t.Setenv(AllowedHostsEnv, "gitlab.example.com, *.corp.example, 10.0.0.5")
	cases := map[string]bool{
		"https://gitlab.example.com":           true,
		"https://GitLab.Example.com.:8443/api": true,
		"https://a.b.corp.example":             true,
		"http://10.0.0.5:3000":                 true,
		"https://corp.example":                 false,
		"https://evilcorp.example":             false,
		"https://gitlab.example.com.evil.test": false,
		"https://gitlab.example.com@evil.test": false,
		"http://10.0.0.6":                      false,
	}
	for raw, want := range cases {
		if _, err := BaseURL(raw); (err == nil) != want {
			t.Errorf("BaseURL(%q) error = %v; want allowed=%v", raw, err, want)
		}
	}
}

func TestPathSegment(t *testing.T) {
	for value, want := range map[string]string{
		"at-AbC123":               "at-AbC123",
		"dyn-17+x@sol.local":      "dyn-17+x@sol.local",
		"my org":                  "my%20org",
		"550e8400-e29b-41d4-a716": "550e8400-e29b-41d4-a716",
	} {
		if got, err := PathSegment(value); err != nil || got != want {
			t.Errorf("PathSegment(%q) = %q, %v; want %q", value, got, err, want)
		}
	}
	for _, value := range []string{"", ".", "..", "a/b", "../admin", `a\b`, "a?b", "a#b", "a\nb"} {
		if _, err := PathSegment(value); err == nil {
			t.Errorf("PathSegment(%q) succeeded; want error", value)
		}
	}
}

func get(t *testing.T, client *http.Client, target string) error {
	t.Helper()
	req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, target, nil)
	if err != nil {
		t.Fatalf("build request: %v", err)
	}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	return resp.Body.Close()
}

func TestHTTPClientGuards(t *testing.T) {
	t.Setenv(AllowedHostsEnv, "")
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/redirect" {
			http.Redirect(w, r, "http://169.254.169.254/latest/meta-data/", http.StatusFound)
		}
	}))
	defer srv.Close()

	for name, client := range map[string]*http.Client{
		"proxied": NewHTTPClient(5 * time.Second),
		"direct":  NewDirectHTTPClient(5*time.Second, false),
	} {
		if err := get(t, client, srv.URL); err != nil {
			t.Fatalf("%s: loopback request failed: %v", name, err)
		}
		err := get(t, client, srv.URL+"/redirect")
		if err == nil || !strings.Contains(err.Error(), "not allowed") {
			t.Errorf("%s: redirect to metadata: error = %v; want not allowed", name, err)
		}
	}

	if err := checkDial("tcp", "169.254.169.254:80", nil); err == nil {
		t.Error("dial to metadata address succeeded; want error")
	}
}
