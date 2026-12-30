package datadog

import "testing"

func TestNewClientSite(t *testing.T) {
	for site, want := range map[string]string{
		"":                  "https://api.datadoghq.com",
		"datadoghq.com":     "https://api.datadoghq.com",
		"us3.datadoghq.com": "https://api.us3.datadoghq.com",
		"us5.datadoghq.com": "https://api.us5.datadoghq.com",
		"ap1.datadoghq.com": "https://api.ap1.datadoghq.com",
		"datadoghq.eu":      "https://api.datadoghq.eu",
		"ddog-gov.com":      "https://api.ddog-gov.com",
		"US5.DatadogHQ.com": "https://api.US5.DatadogHQ.com",
	} {
		c, err := NewClient(site, "api", "app")
		if err != nil {
			t.Errorf("NewClient(%q): %v", site, err)
			continue
		}
		if got := c.base(); got != want {
			t.Errorf("NewClient(%q) base = %q; want %q", site, got, want)
		}
	}
	for _, site := range []string{
		"attacker.example",
		"evildatadoghq.com",
		"datadoghq.com.attacker.example",
		"attacker.example/.datadoghq.com",
		"attacker.example?.datadoghq.com",
		"attacker.example#.datadoghq.com",
		"datadoghq.com@attacker.example",
		"datadoghq.com:8443",
	} {
		if _, err := NewClient(site, "api", "app"); err == nil {
			t.Errorf("NewClient(%q) succeeded; want error", site)
		}
	}
}
