// Package netguard constrains the outbound requests the rotator makes to
// targets named in a rotated secret's payload.
//
// Self-hosted targets on private, loopback and in-cluster addresses are a
// supported setup, so those stay reachable. Link-local and cloud metadata
// addresses are always refused. Operators can further restrict the reachable
// hosts with the ROTATOR_ALLOWED_HOSTS environment variable.
package netguard

import (
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"regexp"
	"slices"
	"strings"
	"syscall"
	"time"
)

// AllowedHostsEnv names the optional comma-separated host allowlist. An entry
// is an exact host name or IP address, or "*.example.com" for any subdomain.
// Ports are not part of the match. When unset, any non-blocked host is allowed.
const AllowedHostsEnv = "ROTATOR_ALLOWED_HOSTS"

const maxRedirects = 10

var (
	// baseURLPattern accepts an absolute http(s) URL with an optional path. A
	// query or fragment is refused because it would swallow the API path the
	// caller appends.
	baseURLPattern = regexp.MustCompile(`^(?i:https?)://[^/?#\\\s]+(/[^?#\\\s]*)?$`)

	// pathSegmentPattern refuses characters that would let a value leave its
	// position in a URL path.
	pathSegmentPattern = regexp.MustCompile(`^[^/\\?#\x00-\x1f\x7f]+$`)

	blockedAddrs = []netip.Addr{
		netip.MustParseAddr("fd00:ec2::254"),   // AWS metadata over IPv6
		netip.MustParseAddr("100.100.100.200"), // Alibaba Cloud metadata
		netip.MustParseAddr("168.63.129.16"),   // Azure platform endpoint
		netip.MustParseAddr("192.0.0.192"),     // Oracle Cloud metadata
	}

	blockedNames = []string{"metadata", "metadata.google.internal"}

	proxiedTransport = newTransport()
)

// BaseURL validates a payload-supplied base URL and returns it unchanged.
// Errors do not echo the input, which may embed credentials.
func BaseURL(raw string) (string, error) {
	if !baseURLPattern.MatchString(raw) {
		return "", errors.New("invalid target URL: must be an absolute http(s) URL without query or fragment")
	}
	u, err := url.Parse(raw)
	if err != nil {
		return "", errors.New("invalid target URL: cannot be parsed")
	}
	if err := checkHost(u.Hostname()); err != nil {
		return "", err
	}
	return raw, nil
}

// PathSegment validates a value destined for a single URL path segment and
// returns it escaped.
func PathSegment(value string) (string, error) {
	if value == "." || value == ".." || !pathSegmentPattern.MatchString(value) {
		return "", fmt.Errorf("invalid URL path segment %q", value)
	}
	return url.PathEscape(value), nil
}

// NewHTTPClient returns a client for payload-supplied targets. It honors the
// standard proxy environment variables.
func NewHTTPClient(timeout time.Duration) *http.Client {
	return newClient(timeout, proxiedTransport)
}

// NewDirectHTTPClient returns a client that ignores proxy environment variables
// and can optionally skip TLS certificate verification.
func NewDirectHTTPClient(timeout time.Duration, skipTLSVerify bool) *http.Client {
	tr := newTransport()
	tr.Proxy = nil
	tr.TLSClientConfig = &tls.Config{InsecureSkipVerify: skipTLSVerify}
	tr.ForceAttemptHTTP2 = false
	return newClient(timeout, tr)
}

// newTransport clones the default transport and checks every address it dials,
// after DNS resolution, so a host name cannot point at a blocked address.
func newTransport() *http.Transport {
	tr := http.DefaultTransport.(*http.Transport).Clone()
	dialer := &net.Dialer{Timeout: 30 * time.Second, KeepAlive: 30 * time.Second, Control: checkDial}
	tr.DialContext = dialer.DialContext
	return tr
}

func newClient(timeout time.Duration, tr *http.Transport) *http.Client {
	return &http.Client{
		Timeout:   timeout,
		Transport: tr,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= maxRedirects {
				return fmt.Errorf("stopped after %d redirects", maxRedirects)
			}
			return checkHost(req.URL.Hostname())
		},
	}
}

func checkDial(_, address string, _ syscall.RawConn) error {
	addrPort, err := netip.ParseAddrPort(address)
	if err != nil {
		return fmt.Errorf("unexpected dial address %q: %w", address, err)
	}
	if blocked(addrPort.Addr()) {
		return fmt.Errorf("target address %s is not allowed", addrPort.Addr())
	}
	return nil
}

func checkHost(host string) error {
	name := strings.TrimSuffix(strings.ToLower(host), ".")
	if name == "" {
		return errors.New("invalid target URL: missing host")
	}
	if addr, err := netip.ParseAddr(name); (err == nil && blocked(addr)) || slices.Contains(blockedNames, name) {
		return fmt.Errorf("target host %q is not allowed", host)
	}
	if !allowlisted(name, os.Getenv(AllowedHostsEnv)) {
		return fmt.Errorf("target host %q is not listed in %s", host, AllowedHostsEnv)
	}
	return nil
}

func blocked(addr netip.Addr) bool {
	addr = addr.Unmap().WithZone("")
	return addr.IsUnspecified() || addr.IsMulticast() || addr.IsLinkLocalUnicast() ||
		slices.Contains(blockedAddrs, addr)
}

func allowlisted(name, list string) bool {
	if strings.TrimSpace(list) == "" {
		return true
	}
	for _, entry := range strings.Split(list, ",") {
		entry = strings.ToLower(strings.TrimSpace(entry))
		if suffix, ok := strings.CutPrefix(entry, "*"); ok {
			if strings.HasPrefix(suffix, ".") && strings.HasSuffix(name, suffix) {
				return true
			}
			continue
		}
		if entry != "" && name == strings.Trim(entry, "[]") {
			return true
		}
	}
	return false
}
