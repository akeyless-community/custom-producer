package auth

import (
	"context"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// fakeService replaces the Akeyless auth service and counts the calls to it.
func fakeService(t *testing.T, status int, body string, err error) *int {
	t.Helper()
	calls := 0
	original := authClient.Transport
	authClient.Transport = roundTripFunc(func(*http.Request) (*http.Response, error) {
		calls++
		if err != nil {
			return nil, err
		}
		return &http.Response{StatusCode: status, Body: io.NopCloser(strings.NewReader(body))}, nil
	})
	t.Cleanup(func() { authClient.Transport = original })
	return &calls
}

func TestAuthenticateRefusesEmptyAccessID(t *testing.T) {
	// Even a service response that would match the empty string is not trusted.
	calls := fakeService(t, http.StatusOK, `{"access_id":""}`, nil)
	if err := Authenticate(context.Background(), "fake-creds", ""); err == nil {
		t.Fatal("Authenticate with an empty access ID succeeded")
	}
	if *calls != 0 {
		t.Errorf("auth service called %d times; want 0", *calls)
	}
}

func TestAuthenticate(t *testing.T) {
	cases := []struct {
		name   string
		status int
		body   string
		err    error
		ok     bool
	}{
		{name: "matching access ID", status: http.StatusOK, body: `{"access_id":"p-test"}`, ok: true},
		{name: "other access ID", status: http.StatusOK, body: `{"access_id":"p-other"}`},
		{name: "no access ID", status: http.StatusOK, body: `{}`},
		{name: "null body", status: http.StatusOK, body: `null`},
		{name: "not JSON", status: http.StatusOK, body: `ok`},
		{name: "rejected", status: http.StatusUnauthorized, body: `{"access_id":"p-test"}`},
		{name: "service unreachable", err: errors.New("connection refused")},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fakeService(t, tc.status, tc.body, tc.err)
			err := Authenticate(context.Background(), "fake-creds", "p-test")
			if (err == nil) != tc.ok {
				t.Errorf("Authenticate error = %v; want success=%v", err, tc.ok)
			}
		})
	}
}
