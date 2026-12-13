# Synapside Guard Bouncer

**Zero-dependency, fail-open L7 WAF & traffic telemetry bouncer plugin for Traefik v3 and Coolify.**

[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](./LICENSE)

`guard-bouncer` (`github.com/getSynapside/guard-bouncer`) is the data-plane middleware for **[Synapside Guard](https://github.com/GetSynapside/guard)**. It runs directly inside Traefik v3 (100% compatible with Traefik's **Yaegi** Go interpreter) with zero external Go dependencies and zero extra sidecar containers.

---

## Features

- **Zero External Dependencies:** Built exclusively with the Go standard library (`go 1.22+`), ensuring clean execution in Traefik v3's Yaegi interpreter.
- **Lock-Free In-Memory Hot Path:** Request evaluation uses immutable RAM snapshots (`atomic.Value`) and a CIDR trie—legitimate traffic never waits on network or disk I/O.
- **Absolute Fail-Open:** If the Synapside Guard control plane is unreachable or slow, Traefik continues serving traffic normally using its last valid snapshot (with local TTL expiration) and reconnects with exponential backoff.
- **Anti-Spoofing IP Extraction:** Supports `trustedHeader` (e.g., `CF-Connecting-IP`, `X-Forwarded-For`) gated by `trustedIPs` CIDRs so attackers cannot spoof client IPs.
- **Layer 0 Edge Protection:** Instant URL probe blocking (`disableURLProbes` to opt out) and a local burst circuit breaker (`localBurstLimit` / `localBurstWindow` with `burstExcludePaths`).
- **Anti-DDoS Telemetry Aggregation:** Aggregates events locally in `flushInterval` windows (default `5s`) and ships compressed gzip batches instead of one request per hit.
- **Privacy by Default (GDPR / LGPD):** Never collects request bodies, cookies, `Authorization` headers, or query strings.

---

## Configuration

| Option | Default | Description |
| :--- | :--- | :--- |
| `backendURL` | *(required)* | Base URL of your Synapside Guard control plane. |
| `apiKey` | `""` | Edge agent API key generated in the Synapside Guard dashboard. |
| `agentID` | `"traefik-agent"` | Identifier for this Traefik instance. |
| `syncInterval` | `"5s"` | Interval for incremental decision snapshot sync (`GET /v1/sync`). |
| `flushInterval` | `"5s"` | Interval for aggregated gzipped telemetry flush (`POST /v1/events`). |
| `failOpen` | `true` | Allow traffic through if the control plane is unavailable. |
| `trustedHeader` | `""` | Header to read the real client IP from when behind a trusted proxy/CDN. |
| `trustedIPs` | `[]` | List of trusted proxy CIDRs allowed to supply `trustedHeader`. |
| `disableURLProbes` | `false` | Disable built-in Layer 0 suspicious URL probe blocking. |
| `localBurstLimit` | `200` | Max requests per IP within `localBurstWindow` before the local circuit breaker trips. |
| `localBurstWindow` | `"5s"` | Sliding window duration for `localBurstLimit`. |
| `burstExcludePaths` | `[]` | Path prefixes excluded from local burst rate limiting. |

---

## Traefik v3 Usage

### Static Configuration (`traefik.yml`)

```yaml
experimental:
  plugins:
    synapsideguard:
      moduleName: github.com/getSynapside/guard-bouncer
      version: v0.1.1
```

### Dynamic Configuration (e.g. `/data/coolify/proxy/dynamic/synapside-guard.yml`)

```yaml
http:
  middlewares:
    synapsideguard:
      plugin:
        synapsideguard:
          backendURL: "https://guard.example.com"
          apiKey: "your-agent-api-key"
          agentID: "coolify-vps-01"
          syncInterval: "5s"
          flushInterval: "5s"
          failOpen: true
          localBurstLimit: 200
          localBurstWindow: "5s"
```

---

## Testing

```bash
go test -v -race -bench=. ./...
```

---

## Control Plane

This plugin pairs with the **Synapside Guard** control plane (Go backend, PostgreSQL 18, and Rails 8 dashboard):
- https://github.com/GetSynapside/guard

## License

`guard-bouncer` is licensed under the **MIT License**. See [LICENSE](./LICENSE) for full terms.
