package config

import (
	"bytes"
	"strings"
	"testing"
)

func mapEnv(m map[string]string) func(string) string {
	return func(k string) string {
		return m[k]
	}
}

func TestBlankTLSHostsUsesInternalFallback(t *testing.T) {
	var warn bytes.Buffer
	cfg, err := LoadFromLookup(mapEnv(map[string]string{
		"UPSTREAM_URL": "http://127.0.0.1:9120",
	}), &warn)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !strings.Contains(warn.String(), "TLS_HOSTS is empty") {
		t.Fatalf("expected warning about empty TLS_HOSTS, got %q", warn.String())
	}
	rendered, err := RenderCaddyfile(cfg)
	if err != nil {
		t.Fatalf("render error: %v", err)
	}
	if !strings.Contains(rendered, "tls internal {") || strings.Contains(rendered, "dns porkbun") {
		t.Fatalf("unexpected Caddyfile:\n%s", rendered)
	}
	if !strings.Contains(rendered, "reverse_proxy http://127.0.0.1:9120") {
		t.Fatalf("expected upstream reverse_proxy, got:\n%s", rendered)
	}
}

func TestPorkbunACMEWithMultiLevelSubdomainsAndIPFallback(t *testing.T) {
	var warn bytes.Buffer
	cfg, err := LoadFromLookup(mapEnv(map[string]string{
		"TLS_HOSTS":          "fitz.example.net, fitz-hermes.example.net , fitz.osiris.example.net",
		"DNS_API_PROVIDER":   "porkbun",
		"DNS_API_KEY":        "pk1_secret_value_not_rendered",
		"DNS_API_SECRET_KEY": "sk1_secret_value_not_rendered",
		"ACME_EMAIL":         "ops@example.net",
		"UPSTREAM_URL":       "http://127.0.0.1:9120",
	}), &warn)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if warn.Len() != 0 {
		t.Fatalf("expected no warnings, got %q", warn.String())
	}
	rendered, err := RenderCaddyfile(cfg)
	if err != nil {
		t.Fatalf("render error: %v", err)
	}
	if strings.Contains(rendered, "pk1_secret_value") || strings.Contains(rendered, "sk1_secret_value") {
		t.Fatalf("raw DNS secrets must not appear in rendered Caddyfile:\n%s", rendered)
	}
	for _, want := range []string{
		"admin off",
		"auto_https disable_redirects",
		"email ops@example.net",
		"fitz.example.net:443, fitz-hermes.example.net:443, fitz.osiris.example.net:443 {",
		"api_key {env.DNS_API_KEY}",
		"api_secret_key {env.DNS_API_SECRET_KEY}",
		":443 {",
		"tls internal {",
	} {
		if !strings.Contains(rendered, want) {
			t.Fatalf("missing %q in rendered Caddyfile:\n%s", want, rendered)
		}
	}
}

func TestProxyRoutesEnabledAndDisabled(t *testing.T) {
	routesJSON := `[
		{"name":"webhook","enabled_env":"WEBHOOK_ENABLED","disabled_status":404,"paths":["/webhooks/*","/p/*/webhooks/*"],"upstream":"127.0.0.1:8644"},
		{"name":"api_bearer","enabled_env":"API_SERVER_ENABLED","disabled_status":404,"paths":["/api/model/options","/api/sessions/*"],"header_prefix":{"Authorization":"Bearer "},"upstream":"127.0.0.1:8642"}
	]`
	cfg, err := LoadFromLookup(mapEnv(map[string]string{
		"UPSTREAM_URL":       "http://127.0.0.1:9120",
		"PROXY_ROUTES":       routesJSON,
		"WEBHOOK_ENABLED":    "true",
		"API_SERVER_ENABLED": "false",
	}), nil)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	rendered, err := RenderCaddyfile(cfg)
	if err != nil {
		t.Fatalf("render error: %v", err)
	}
	for _, want := range []string{
		"path /webhooks/* /p/*/webhooks/*",
		"reverse_proxy 127.0.0.1:8644",
		"header Authorization \"Bearer *\"",
		"respond 404",
		"reverse_proxy http://127.0.0.1:9120",
	} {
		if !strings.Contains(rendered, want) {
			t.Fatalf("missing %q in rendered Caddyfile:\n%s", want, rendered)
		}
	}
}

func TestValidationErrors(t *testing.T) {
	cases := []struct {
		name string
		env  map[string]string
	}{
		{
			name: "missing DNS key when TLS_HOSTS set",
			env: map[string]string{
				"TLS_HOSTS":    "fitz.example.net",
				"UPSTREAM_URL": "127.0.0.1:9120",
			},
		},
		{
			name: "unknown DNS provider",
			env: map[string]string{
				"TLS_HOSTS":          "fitz.example.net",
				"DNS_API_PROVIDER":   "unknown",
				"DNS_API_KEY":        "k",
				"DNS_API_SECRET_KEY": "s",
				"UPSTREAM_URL":       "127.0.0.1:9120",
			},
		},
		{
			name: "IP in TLS_HOSTS rejected",
			env: map[string]string{
				"TLS_HOSTS":          "192.168.1.50",
				"DNS_API_KEY":        "k",
				"DNS_API_SECRET_KEY": "s",
				"UPSTREAM_URL":       "127.0.0.1:9120",
			},
		},
		{
			name: "missing routing",
			env:  map[string]string{},
		},
		{
			name: "invalid bool in enabled_env",
			env: map[string]string{
				"UPSTREAM_URL":    "127.0.0.1:9120",
				"PROXY_ROUTES":    `[{"name":"w","enabled_env":"WEBHOOK_ENABLED","paths":["/webhooks/*"],"upstream":"127.0.0.1:8644"}]`,
				"WEBHOOK_ENABLED": "maybe",
			},
		},
		{
			name: "upstream host without upstream url",
			env: map[string]string{
				"UPSTREAM_HOST": "fitz.internal",
				"PROXY_ROUTES":  `[{"name":"w","paths":["/webhooks/*"],"upstream":"127.0.0.1:8644"}]`,
			},
		},
		{
			name: "invalid upstream host with scheme",
			env: map[string]string{
				"UPSTREAM_URL":  "http://127.0.0.1:9120",
				"UPSTREAM_HOST": "https://fitz.internal",
			},
		},
		{
			name: "invalid upstream external port",
			env: map[string]string{
				"UPSTREAM_URL":           "http://127.0.0.1:9120",
				"UPSTREAM_HOST":          "fitz.internal",
				"UPSTREAM_EXTERNAL_PORT": "99999",
			},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := LoadFromLookup(mapEnv(tc.env), nil); err == nil {
				t.Fatalf("expected error for case %s", tc.name)
			}
		})
	}
}

func TestEffectiveUpstreamHostAndRewriteRendering(t *testing.T) {
	cfgBlank, err := LoadFromLookup(mapEnv(map[string]string{
		"UPSTREAM_URL":           "http://127.0.0.1:9120",
		"UPSTREAM_HOST":          "fitz.internal",
		"UPSTREAM_USE_TLS_HOST":  "true",
		"UPSTREAM_EXTERNAL_PORT": "443",
	}), nil)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if got := EffectiveUpstreamHost(cfgBlank); got != "fitz.internal" {
		t.Fatalf("expected fitz.internal, got %q", got)
	}
	renderedBlank, err := RenderCaddyfile(cfgBlank)
	if err != nil {
		t.Fatalf("render error: %v", err)
	}
	for _, want := range []string{
		"request_header @same_origin_https Origin https://fitz.internal",
		"header_up Host fitz.internal",
	} {
		if !strings.Contains(renderedBlank, want) {
			t.Fatalf("missing %q in:\n%s", want, renderedBlank)
		}
	}

	cfgWildcardAndPort, err := LoadFromLookup(mapEnv(map[string]string{
		"TLS_HOSTS":              "*.example.net, fitz.osiris.example.net",
		"DNS_API_KEY":            "pk1_val",
		"DNS_API_SECRET_KEY":     "sk1_val",
		"UPSTREAM_URL":           "http://127.0.0.1:9120",
		"UPSTREAM_HOST":          "fitz.internal",
		"UPSTREAM_USE_TLS_HOST":  "true",
		"UPSTREAM_EXTERNAL_PORT": "8443",
	}), nil)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if got := EffectiveUpstreamHost(cfgWildcardAndPort); got != "fitz.osiris.example.net:8443" {
		t.Fatalf("expected fitz.osiris.example.net:8443, got %q", got)
	}
	renderedPort, err := RenderCaddyfile(cfgWildcardAndPort)
	if err != nil {
		t.Fatalf("render error: %v", err)
	}
	for _, want := range []string{
		"request_header @same_origin_https Origin https://fitz.osiris.example.net:8443",
		"header_up Host fitz.osiris.example.net:8443",
	} {
		if !strings.Contains(renderedPort, want) {
			t.Fatalf("missing %q in:\n%s", want, renderedPort)
		}
	}
}
