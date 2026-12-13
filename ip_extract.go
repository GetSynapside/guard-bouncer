package guard_bouncer

import (
	"net"
	"net/http"
	"net/netip"
	"strings"
)

// IPExtractor resolves the real client IP while preventing IP spoofing.
// Client-supplied headers (e.g. CF-Connecting-IP, X-Forwarded-For) are ONLY
// trusted when the TCP RemoteAddr belongs to one of trustedPrefixes.
type IPExtractor struct {
	trustedHeader   string
	trustedPrefixes []netip.Prefix
}

func NewIPExtractor(trustedHeader string, trustedIPs []string) (*IPExtractor, error) {
	prefixes := make([]netip.Prefix, 0, len(trustedIPs))
	for _, raw := range trustedIPs {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			continue
		}
		if strings.Contains(raw, "/") {
			p, err := netip.ParsePrefix(raw)
			if err != nil {
				return nil, err
			}
			prefixes = append(prefixes, p.Masked())
		} else {
			addr, err := netip.ParseAddr(raw)
			if err != nil {
				return nil, err
			}
			addr = addr.Unmap()
			prefixes = append(prefixes, netip.PrefixFrom(addr, addr.BitLen()))
		}
	}
	return &IPExtractor{
		trustedHeader:   strings.TrimSpace(trustedHeader),
		trustedPrefixes: prefixes,
	}, nil
}

// Extract returns the normalized client netip.Addr from the HTTP request.
func (e *IPExtractor) Extract(r *http.Request) (netip.Addr, bool) {
	remoteAddr, ok := parseAddrFromHostPort(r.RemoteAddr)
	if !ok {
		return netip.Addr{}, false
	}

	if e.trustedHeader != "" && e.isTrusted(remoteAddr) {
		if headerVal := r.Header.Get(e.trustedHeader); headerVal != "" {
			// X-Forwarded-For may contain a comma-separated chain: "client, proxy1, ..."
			candidate := strings.TrimSpace(strings.Split(headerVal, ",")[0])
			if parsed, err := netip.ParseAddr(candidate); err == nil {
				return parsed.Unmap(), true
			}
		}
	}

	return remoteAddr, true
}

func (e *IPExtractor) isTrusted(addr netip.Addr) bool {
	for _, p := range e.trustedPrefixes {
		if p.Contains(addr) {
			return true
		}
	}
	return false
}

func parseAddrFromHostPort(raw string) (netip.Addr, bool) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return netip.Addr{}, false
	}
	host := raw
	if h, _, err := net.SplitHostPort(raw); err == nil {
		host = h
	}
	// Strip IPv6 zone if present
	if idx := strings.IndexByte(host, '%'); idx >= 0 {
		host = host[:idx]
	}
	addr, err := netip.ParseAddr(host)
	if err != nil {
		return netip.Addr{}, false
	}
	return addr.Unmap(), true
}

func normalizeHost(raw string) string {
	raw = strings.TrimSpace(raw)
	if h, _, err := net.SplitHostPort(raw); err == nil {
		raw = h
	}
	return strings.ToLower(strings.TrimSuffix(raw, "."))
}
