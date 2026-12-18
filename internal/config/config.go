package config

import (
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

const (
	DefaultHTTPSPort       = 443
	DefaultDNSProvider     = "porkbun"
	DefaultOnDemandAskPort = 2029
	DefaultCaddyfilePath   = "/tmp/Caddyfile"
	DefaultCaddyBinary     = "/usr/bin/caddy"
)

var (
	hostLabelRE  = regexp.MustCompile(`^[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?$`)
	headerNameRE = regexp.MustCompile(`^[A-Za-z0-9-]+$`)
	durationRE   = regexp.MustCompile(`^[0-9]+(ms|s|m|h)$`)
)

// ProxyRoute describes a conditional HTTP route inside generated Caddy site blocks.
type ProxyRoute struct {
	Name           string            `json:"name"`
	EnabledEnv     string            `json:"enabled_env,omitempty"`
	DisabledStatus int               `json:"disabled_status,omitempty"`
	Paths          []string          `json:"paths"`
	HeaderPrefix   map[string]string `json:"header_prefix,omitempty"`
	Upstream       string            `json:"upstream"`
}

// Config captures validated runtime settings for generating a Caddyfile.
type Config struct {
	HTTPSPort             int
	TLSHosts              []string
	DNSAPIProvider        string
	DNSAPIKey             string
	DNSAPISecretKey       string
	ACMEEmail             string
	ACMECA                string
	DNSPropagationTimeout string
	AllowIPFallback       bool
	OnDemandAskPort       int
	AdminOff              bool
	UpstreamURL           string
	UpstreamHost          string
	UpstreamUseTLSHost    bool
	UpstreamExternalPort  int
	ProxyRoutes           []ProxyRoute
	CaddyRoutes           string
	CaddyRoutesFile       string
	CaddyfilePath         string
	CaddyBinary           string
	Env                   map[string]string
}

type dnsProviderRenderer func(cfg Config) (string, error)

var dnsProviders = map[string]dnsProviderRenderer{
	"porkbun": func(cfg Config) (string, error) {
		if strings.TrimSpace(cfg.DNSAPIKey) == "" {
			return "", fmt.Errorf("DNS_API_KEY is required when TLS_HOSTS is set and DNS_API_PROVIDER=porkbun")
		}
		if strings.TrimSpace(cfg.DNSAPISecretKey) == "" {
			return "", fmt.Errorf("DNS_API_SECRET_KEY is required when TLS_HOSTS is set and DNS_API_PROVIDER=porkbun")
		}
		var b strings.Builder
		b.WriteString("\tdns porkbun {\n")
		b.WriteString("\t\tapi_key {env.DNS_API_KEY}\n")
		b.WriteString("\t\tapi_secret_key {env.DNS_API_SECRET_KEY}\n")
		b.WriteString("\t}\n")
		return b.String(), nil
	},
}

// SupportedDNSProviders returns the sorted list of compiled DNS-01 providers.
func SupportedDNSProviders() []string {
	names := make([]string, 0, len(dnsProviders))
	for k := range dnsProviders {
		names = append(names, k)
	}
	sort.Strings(names)
	return names
}

// ParseBool parses common boolean environment strings strictly.
func ParseBool(raw string, defaultVal bool) (bool, error) {
	v := strings.TrimSpace(strings.ToLower(raw))
	if v == "" {
		return defaultVal, nil
	}
	switch v {
	case "true", "1", "yes", "on":
		return true, nil
	case "false", "0", "no", "off":
		return false, nil
	default:
		return false, fmt.Errorf("invalid boolean value %q (expected true/false/1/0/yes/no/on/off)", raw)
	}
}

// LoadFromLookup builds and validates Config from an environment lookup function.
func LoadFromLookup(getenv func(string) string, warnOut io.Writer) (Config, error) {
	var err error
	cfg := Config{
		HTTPSPort:       DefaultHTTPSPort,
		DNSAPIProvider:  DefaultDNSProvider,
		AllowIPFallback: true,
		OnDemandAskPort: DefaultOnDemandAskPort,
		AdminOff:        true,
		CaddyfilePath:   DefaultCaddyfilePath,
		CaddyBinary:     DefaultCaddyBinary,
		Env:             make(map[string]string),
	}

	if raw := strings.TrimSpace(getenv("HTTPS_PORT")); raw != "" {
		p, convErr := strconv.Atoi(raw)
		if convErr != nil || p < 1 || p > 65535 {
			return cfg, fmt.Errorf("invalid HTTPS_PORT %q: must be an integer between 1 and 65535", raw)
		}
		cfg.HTTPSPort = p
	}

	if raw := strings.TrimSpace(getenv("ON_DEMAND_ASK_PORT")); raw != "" {
		p, convErr := strconv.Atoi(raw)
		if convErr != nil || p < 1 || p > 65535 || p == cfg.HTTPSPort {
			return cfg, fmt.Errorf("invalid ON_DEMAND_ASK_PORT %q", raw)
		}
		cfg.OnDemandAskPort = p
	}

	cfg.AdminOff, err = ParseBool(getenv("CADDY_ADMIN_OFF"), true)
	if err != nil {
		return cfg, fmt.Errorf("CADDY_ADMIN_OFF: %w", err)
	}

	cfg.AllowIPFallback, err = ParseBool(getenv("ALLOW_IP_FALLBACK"), true)
	if err != nil {
		return cfg, fmt.Errorf("ALLOW_IP_FALLBACK: %w", err)
	}

	cfg.TLSHosts, err = parseTLSHosts(getenv("TLS_HOSTS"))
	if err != nil {
		return cfg, err
	}

	if raw := strings.TrimSpace(strings.ToLower(getenv("DNS_API_PROVIDER"))); raw != "" {
		cfg.DNSAPIProvider = raw
	}
	cfg.DNSAPIKey = strings.TrimSpace(getenv("DNS_API_KEY"))
	cfg.DNSAPISecretKey = strings.TrimSpace(getenv("DNS_API_SECRET_KEY"))
	cfg.ACMEEmail = strings.TrimSpace(getenv("ACME_EMAIL"))
	cfg.ACMECA = strings.TrimSpace(getenv("ACME_CA"))
	cfg.DNSPropagationTimeout = strings.TrimSpace(getenv("DNS_PROPAGATION_TIMEOUT"))

	if cfg.ACMEEmail != "" {
		if err := validateEmail(cfg.ACMEEmail); err != nil {
			return cfg, err
		}
	}
	if cfg.ACMECA != "" {
		if err := validateHTTPURL(cfg.ACMECA, "ACME_CA"); err != nil {
			return cfg, err
		}
	}
	if cfg.DNSPropagationTimeout != "" && !durationRE.MatchString(cfg.DNSPropagationTimeout) {
		return cfg, fmt.Errorf("invalid DNS_PROPAGATION_TIMEOUT %q: expected Go duration like 2m or 120s", cfg.DNSPropagationTimeout)
	}

	if len(cfg.TLSHosts) > 0 {
		renderer, ok := dnsProviders[cfg.DNSAPIProvider]
		if !ok {
			return cfg, fmt.Errorf("unsupported DNS_API_PROVIDER %q (supported: %s)", cfg.DNSAPIProvider, strings.Join(SupportedDNSProviders(), ", "))
		}
		if _, err := renderer(cfg); err != nil {
			return cfg, err
		}
	} else if warnOut != nil {
		fmt.Fprintf(warnOut, "warning: TLS_HOSTS is empty; serving fallback self-signed HTTPS on :%d without ACME DNS-01\n", cfg.HTTPSPort)
	}

	cfg.UpstreamURL = strings.TrimSpace(getenv("UPSTREAM_URL"))
	if cfg.UpstreamURL != "" {
		if err := validateUpstream(cfg.UpstreamURL, "UPSTREAM_URL"); err != nil {
			return cfg, err
		}
	}

	cfg.UpstreamHost = strings.TrimSpace(getenv("UPSTREAM_HOST"))
	if cfg.UpstreamHost != "" {
		if err := validateUpstreamHost(cfg.UpstreamHost); err != nil {
			return cfg, err
		}
	}

	cfg.UpstreamUseTLSHost, err = ParseBool(getenv("UPSTREAM_USE_TLS_HOST"), false)
	if err != nil {
		return cfg, fmt.Errorf("UPSTREAM_USE_TLS_HOST: %w", err)
	}

	if raw := strings.TrimSpace(getenv("UPSTREAM_EXTERNAL_PORT")); raw != "" {
		p, convErr := strconv.Atoi(raw)
		if convErr != nil || p < 1 || p > 65535 {
			return cfg, fmt.Errorf("invalid UPSTREAM_EXTERNAL_PORT %q: must be an integer between 1 and 65535", raw)
		}
		cfg.UpstreamExternalPort = p
	}

	if (cfg.UpstreamHost != "" || cfg.UpstreamUseTLSHost) && cfg.UpstreamURL == "" {
		return cfg, fmt.Errorf("UPSTREAM_URL is required when UPSTREAM_HOST or UPSTREAM_USE_TLS_HOST is set")
	}

	if raw := strings.TrimSpace(getenv("PROXY_ROUTES")); raw != "" {
		var routes []ProxyRoute
		if err := json.Unmarshal([]byte(raw), &routes); err != nil {
			return cfg, fmt.Errorf("invalid PROXY_ROUTES JSON: %w", err)
		}
		for i, r := range routes {
			if err := validateRoute(i, r, getenv, cfg.Env); err != nil {
				return cfg, err
			}
		}
		cfg.ProxyRoutes = routes
	}

	cfg.CaddyRoutesFile = strings.TrimSpace(getenv("CADDY_ROUTES_FILE"))
	if cfg.CaddyRoutesFile != "" {
		if strings.ContainsAny(cfg.CaddyRoutesFile, "\r\n{}") {
			return cfg, fmt.Errorf("invalid CADDY_ROUTES_FILE %q", cfg.CaddyRoutesFile)
		}
		info, statErr := os.Stat(cfg.CaddyRoutesFile)
		if statErr != nil || info.IsDir() {
			return cfg, fmt.Errorf("CADDY_ROUTES_FILE %q is not a readable file", cfg.CaddyRoutesFile)
		}
	}

	cfg.CaddyRoutes = strings.TrimSpace(getenv("CADDY_ROUTES"))

	if cfg.UpstreamURL == "" && len(cfg.ProxyRoutes) == 0 && cfg.CaddyRoutesFile == "" && cfg.CaddyRoutes == "" {
		return cfg, fmt.Errorf("no routing configured: set UPSTREAM_URL, PROXY_ROUTES, CADDY_ROUTES_FILE, or CADDY_ROUTES")
	}

	if raw := strings.TrimSpace(getenv("CADDYFILE_PATH")); raw != "" {
		cfg.CaddyfilePath = raw
	}
	if raw := strings.TrimSpace(getenv("CADDY_BINARY")); raw != "" {
		cfg.CaddyBinary = raw
	}

	return cfg, nil
}

// EffectiveUpstreamHost returns the fallback upstream authority for Host and Origin rewriting.
func EffectiveUpstreamHost(cfg Config) string {
	base := ""
	if cfg.UpstreamUseTLSHost {
		for _, host := range cfg.TLSHosts {
			if !strings.HasPrefix(host, "*.") {
				base = host
				break
			}
		}
	}
	if base == "" {
		base = cfg.UpstreamHost
	}
	if base == "" {
		return ""
	}
	if cfg.UpstreamExternalPort > 0 && cfg.UpstreamExternalPort != 443 && !hasExplicitPort(base) {
		if ip := net.ParseIP(base); ip != nil && ip.To4() == nil {
			return net.JoinHostPort(base, strconv.Itoa(cfg.UpstreamExternalPort))
		}
		return fmt.Sprintf("%s:%d", base, cfg.UpstreamExternalPort)
	}
	return base
}

func hasExplicitPort(authority string) bool {
	if strings.HasPrefix(authority, "[") {
		return strings.Contains(authority, "]:")
	}
	return strings.Count(authority, ":") == 1
}

func parseTLSHosts(raw string) ([]string, error) {
	if strings.TrimSpace(raw) == "" {
		return nil, nil
	}
	seen := make(map[string]struct{})
	var hosts []string
	for _, part := range strings.Split(raw, ",") {
		host := strings.TrimSpace(part)
		if host == "" {
			continue
		}
		if err := validateTLSHost(host); err != nil {
			return nil, err
		}
		lower := strings.ToLower(host)
		if _, exists := seen[lower]; exists {
			continue
		}
		seen[lower] = struct{}{}
		hosts = append(hosts, lower)
	}
	return hosts, nil
}

func validateTLSHost(host string) error {
	if strings.Contains(host, "://") || strings.ContainsAny(host, " \t\r\n/:{}") {
		return fmt.Errorf("invalid TLS_HOSTS entry %q: expected bare FQDN without scheme, port, or path", host)
	}
	if net.ParseIP(host) != nil {
		return fmt.Errorf("invalid TLS_HOSTS entry %q: IP addresses cannot use ACME DNS-01 (IP access uses fallback automatically)", host)
	}
	check := strings.TrimPrefix(host, "*.")
	if !strings.Contains(check, ".") {
		return fmt.Errorf("invalid TLS_HOSTS entry %q: must be an FQDN with at least one dot", host)
	}
	labels := strings.Split(check, ".")
	for _, lbl := range labels {
		if !hostLabelRE.MatchString(lbl) {
			return fmt.Errorf("invalid TLS_HOSTS entry %q: malformed DNS label %q", host, lbl)
		}
	}
	return nil
}

func validateUpstreamHost(raw string) error {
	if strings.Contains(raw, "://") || strings.ContainsAny(raw, " 	\r\n{};/\"'") {
		return fmt.Errorf("invalid UPSTREAM_HOST %q: expected bare hostname, IP, or host:port", raw)
	}
	host := raw
	if hasExplicitPort(raw) {
		splitHost, portStr, err := net.SplitHostPort(raw)
		if err != nil || splitHost == "" {
			return fmt.Errorf("invalid UPSTREAM_HOST %q: expected valid host:port", raw)
		}
		p, err := strconv.Atoi(portStr)
		if err != nil || p < 1 || p > 65535 {
			return fmt.Errorf("invalid UPSTREAM_HOST %q: port must be between 1 and 65535", raw)
		}
		host = splitHost
	} else if strings.Contains(raw, ":") {
		unbracketed := strings.TrimSuffix(strings.TrimPrefix(raw, "["), "]")
		if net.ParseIP(unbracketed) == nil {
			return fmt.Errorf("invalid UPSTREAM_HOST %q", raw)
		}
		return nil
	}
	if net.ParseIP(host) != nil {
		return nil
	}
	for _, lbl := range strings.Split(host, ".") {
		if !hostLabelRE.MatchString(lbl) {
			return fmt.Errorf("invalid UPSTREAM_HOST %q: malformed DNS label %q", raw, lbl)
		}
	}
	return nil
}

func validateEmail(email string) error {
	if strings.ContainsAny(email, " \t\r\n{}") {
		return fmt.Errorf("invalid ACME_EMAIL %q", email)
	}
	parts := strings.Split(email, "@")
	if len(parts) != 2 || parts[0] == "" || !strings.Contains(parts[1], ".") {
		return fmt.Errorf("invalid ACME_EMAIL %q", email)
	}
	return nil
}

func validateHTTPURL(raw, name string) error {
	if strings.ContainsAny(raw, " \t\r\n{}") {
		return fmt.Errorf("invalid %s %q", name, raw)
	}
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return fmt.Errorf("invalid %s %q: expected http(s):// URL", name, raw)
	}
	return nil
}

func validateUpstream(raw, name string) error {
	if strings.ContainsAny(raw, " \t\r\n{};") {
		return fmt.Errorf("invalid %s %q", name, raw)
	}
	if strings.Contains(raw, "://") {
		u, err := url.Parse(raw)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			return fmt.Errorf("invalid %s %q", name, raw)
		}
		return nil
	}
	if _, _, err := net.SplitHostPort(raw); err != nil {
		return fmt.Errorf("invalid %s %q: expected host:port or http(s)://host:port", name, raw)
	}
	return nil
}

func validateRoute(idx int, r ProxyRoute, getenv func(string) string, envCache map[string]string) error {
	if len(r.Paths) == 0 {
		return fmt.Errorf("PROXY_ROUTES[%d] (%s): paths must not be empty", idx, r.Name)
	}
	for _, p := range r.Paths {
		if !strings.HasPrefix(p, "/") || strings.ContainsAny(p, " \t\r\n{}") {
			return fmt.Errorf("PROXY_ROUTES[%d] (%s): invalid path %q", idx, r.Name, p)
		}
	}
	for k, v := range r.HeaderPrefix {
		if !headerNameRE.MatchString(k) {
			return fmt.Errorf("PROXY_ROUTES[%d] (%s): invalid header name %q", idx, r.Name, k)
		}
		if strings.ContainsAny(v, "\r\n\"{}") {
			return fmt.Errorf("PROXY_ROUTES[%d] (%s): invalid header prefix for %q", idx, r.Name, k)
		}
	}
	if err := validateUpstream(r.Upstream, fmt.Sprintf("PROXY_ROUTES[%d].upstream", idx)); err != nil {
		return err
	}
	if r.DisabledStatus < -1 || r.DisabledStatus > 599 || (r.DisabledStatus > 0 && r.DisabledStatus < 100) {
		return fmt.Errorf("PROXY_ROUTES[%d] (%s): invalid disabled_status %d", idx, r.Name, r.DisabledStatus)
	}
	if r.EnabledEnv != "" {
		raw := getenv(r.EnabledEnv)
		if _, err := ParseBool(raw, false); err != nil {
			return fmt.Errorf("env %s for PROXY_ROUTES[%d]: %w", r.EnabledEnv, idx, err)
		}
		envCache[r.EnabledEnv] = raw
	}
	return nil
}

// RenderCaddyfile produces a deterministic Caddyfile for the validated Config.
func RenderCaddyfile(cfg Config) (string, error) {
	var b strings.Builder

	needsOnDemand := len(cfg.TLSHosts) == 0 || cfg.AllowIPFallback

	b.WriteString("{\n")
	if cfg.AdminOff {
		b.WriteString("\tadmin off\n")
	}
	b.WriteString("\tauto_https disable_redirects\n")
	if cfg.ACMEEmail != "" {
		b.WriteString("\temail " + cfg.ACMEEmail + "\n")
	}
	if cfg.ACMECA != "" {
		b.WriteString("\tacme_ca " + cfg.ACMECA + "\n")
	}
	if needsOnDemand {
		b.WriteString("\ton_demand_tls {\n")
		b.WriteString(fmt.Sprintf("\t\task http://127.0.0.1:%d/ask\n", cfg.OnDemandAskPort))
		b.WriteString("\t}\n")
	}
	b.WriteString("}\n\n")

	if needsOnDemand {
		b.WriteString(fmt.Sprintf("http://127.0.0.1:%d {\n", cfg.OnDemandAskPort))
		b.WriteString("\tbind 127.0.0.1\n")
		b.WriteString("\t@allowed expression `{query.domain} == \"\" || {query.domain} == \"localhost\" || {query.domain}.matches(\"^([0-9]{1,3}\\\\.){3}[0-9]{1,3}$\") || {query.domain}.matches(\"^[0-9a-fA-F:]*:[0-9a-fA-F:]*:[0-9a-fA-F:]*$\")`\n")
		b.WriteString("\trespond @allowed \"ok\" 200\n")
		b.WriteString("\trespond \"denied\" 403\n")
		b.WriteString("}\n\n")
	}

	b.WriteString("(proxy_routes) {\n")
	if cfg.CaddyRoutesFile != "" {
		b.WriteString("\timport " + cfg.CaddyRoutesFile + "\n")
	}
	if cfg.CaddyRoutes != "" {
		for _, line := range strings.Split(cfg.CaddyRoutes, "\n") {
			if strings.TrimSpace(line) == "" {
				continue
			}
			b.WriteString("\t" + strings.TrimRight(line, " \t\r") + "\n")
		}
	}
	for i, r := range cfg.ProxyRoutes {
		enabled := true
		if r.EnabledEnv != "" {
			var parseErr error
			enabled, parseErr = ParseBool(cfg.Env[r.EnabledEnv], false)
			if parseErr != nil {
				return "", parseErr
			}
		}
		if !enabled && r.DisabledStatus < 0 {
			continue
		}
		matcher := fmt.Sprintf("@route_%d", i)
		b.WriteString("\t" + matcher + " {\n")
		b.WriteString("\t\tpath " + strings.Join(r.Paths, " ") + "\n")
		if len(r.HeaderPrefix) > 0 {
			keys := make([]string, 0, len(r.HeaderPrefix))
			for k := range r.HeaderPrefix {
				keys = append(keys, k)
			}
			sort.Strings(keys)
			for _, k := range keys {
				b.WriteString(fmt.Sprintf("\t\theader %s \"%s*\"\n", k, r.HeaderPrefix[k]))
			}
		}
		b.WriteString("\t}\n")
		b.WriteString("\thandle " + matcher + " {\n")
		if enabled {
			b.WriteString("\t\treverse_proxy " + r.Upstream + "\n")
		} else {
			status := r.DisabledStatus
			if status == 0 {
				status = 404
			}
			b.WriteString(fmt.Sprintf("\t\trespond %d\n", status))
		}
		b.WriteString("\t}\n")
	}
	if cfg.UpstreamURL != "" {
		effectiveHost := EffectiveUpstreamHost(cfg)
		if effectiveHost != "" {
			b.WriteString("\thandle {\n")
			b.WriteString("\t\t@same_origin_https expression `{header.Origin} == \"https://\" + {http.request.hostport} || {header.Origin} == \"https://\" + {http.request.host}`\n")
			b.WriteString(fmt.Sprintf("\t\trequest_header @same_origin_https Origin https://%s\n", effectiveHost))
			b.WriteString(fmt.Sprintf("\t\treverse_proxy %s {\n", cfg.UpstreamURL))
			b.WriteString(fmt.Sprintf("\t\t\theader_up Host %s\n", effectiveHost))
			b.WriteString("\t\t}\n")
			b.WriteString("\t}\n")
		} else if len(cfg.ProxyRoutes) > 0 {
			b.WriteString("\thandle {\n")
			b.WriteString("\t\treverse_proxy " + cfg.UpstreamURL + "\n")
			b.WriteString("\t}\n")
		} else {
			b.WriteString("\treverse_proxy " + cfg.UpstreamURL + "\n")
		}
	}
	b.WriteString("}\n")

	if len(cfg.TLSHosts) > 0 {
		tlsBlock, err := dnsProviders[cfg.DNSAPIProvider](cfg)
		if err != nil {
			return "", err
		}
		var addrs []string
		for _, h := range cfg.TLSHosts {
			addrs = append(addrs, fmt.Sprintf("%s:%d", h, cfg.HTTPSPort))
		}
		b.WriteString("\n" + strings.Join(addrs, ", ") + " {\n")
		b.WriteString("\ttls {\n")
		for _, line := range strings.Split(strings.TrimSuffix(tlsBlock, "\n"), "\n") {
			b.WriteString("\t" + line + "\n")
		}
		if cfg.DNSPropagationTimeout != "" {
			b.WriteString("\t\tpropagation_timeout " + cfg.DNSPropagationTimeout + "\n")
		}
		b.WriteString("\t}\n")
		b.WriteString("\timport proxy_routes\n")
		b.WriteString("}\n")
	}

	if needsOnDemand {
		b.WriteString(fmt.Sprintf("\n:%d {\n", cfg.HTTPSPort))
		b.WriteString("\ttls internal {\n")
		b.WriteString("\t\ton_demand\n")
		b.WriteString("\t}\n")
		b.WriteString("\timport proxy_routes\n")
		b.WriteString("}\n")
	}

	return b.String(), nil
}
