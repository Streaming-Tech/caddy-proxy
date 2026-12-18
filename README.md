# Caddy DNS-01 reverse proxy

Reusable multi-arch Caddy image built with `github.com/caddy-dns/porkbun` and an environment-driven entrypoint (`caddy-proxy`) for LAN-only ACME DNS-01 TLS and conditional reverse proxying.

## Environment variables

| Variable | Default | Purpose |
| --- | --- | --- |
| `HTTPS_PORT` | `443` | Container HTTPS listen port; set `8443` when running unprivileged with `cap_drop: [ALL]`. |
| `TLS_HOSTS` | empty | Comma-separated FQDNs (single- or multi-level subdomains) for ACME DNS-01; blank falls back to `tls internal` self-signed TLS. |
| `DNS_API_PROVIDER` | `porkbun` | DNS-01 provider compiled into Caddy; required when `TLS_HOSTS` is non-empty. |
| `DNS_API_KEY` | empty | Provider API key; required when `TLS_HOSTS` is set and `DNS_API_PROVIDER=porkbun`. |
| `DNS_API_SECRET_KEY` | empty | Provider secret key; required when `TLS_HOSTS` is set and `DNS_API_PROVIDER=porkbun`. |
| `ACME_EMAIL` | empty | Optional ACME account email address. |
| `ACME_CA` | empty | Optional custom ACME directory URL. |
| `DNS_PROPAGATION_TIMEOUT` | empty | Optional Caddy DNS propagation timeout (for example `2m` or `120s`). |
| `ALLOW_IP_FALLBACK` | `true` | Serve an on-demand `tls internal` fallback block for direct IPv4/IPv6/localhost access alongside `TLS_HOSTS`. |
| `ON_DEMAND_ASK_PORT` | `2029` | Loopback port for the local `on_demand_tls` ask gate. |
| `UPSTREAM_URL` | empty | Fallback `reverse_proxy` upstream (for example `http://127.0.0.1:9120`). |
| `UPSTREAM_HOST` | empty | Fallback `Host` and same-origin `Origin` authority when forwarding `UPSTREAM_URL`. |
| `UPSTREAM_USE_TLS_HOST` | `false` | Prefer the first non-wildcard `TLS_HOSTS` entry over `UPSTREAM_HOST`. |
| `UPSTREAM_EXTERNAL_PORT` | empty | External HTTPS port appended to the rewritten `Host`/`Origin` authority when non-empty and not `443`. |
| `PROXY_ROUTES` | empty | JSON array of conditional path/header routes (`name`, `enabled_env`, `disabled_status`, `paths`, `header_prefix`, `upstream`). |
| `CADDY_ROUTES` | empty | Optional inline Caddyfile directives included at the start of `(proxy_routes)`. |
| `CADDY_ROUTES_FILE` | empty | Optional Caddyfile snippet path imported at the start of `(proxy_routes)`. |
| `CADDY_ADMIN_OFF` | `true` | Disable Caddy's admin endpoint. |

## Runtime notes

The container sets `XDG_DATA_HOME=/data` and `XDG_CONFIG_HOME=/tmp/caddy-config`, pre-creating `/data` and `/config` for UID/GID `1000:1000` so read-only containers only need a persistent `/data` volume and `/tmp` tmpfs.
