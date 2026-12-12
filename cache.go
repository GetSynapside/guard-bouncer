package guard_bouncer

import (
	"net/netip"
	"strings"
	"sync/atomic"
)

// systemBaselineAllowCIDRs guarantees Invariant #5 (Allowlist protection for loopback and
// RFC1918 private networks) even during cold start or while the backend is unreachable.
var systemBaselineAllowCIDRs = []netip.Prefix{
	netip.MustParsePrefix("127.0.0.0/8"),
	netip.MustParsePrefix("::1/128"),
	netip.MustParsePrefix("10.0.0.0/8"),
	netip.MustParsePrefix("172.16.0.0/12"),
	netip.MustParsePrefix("192.168.0.0/16"),
}

// BlockRule represents an active block decision cached in RAM.
type BlockRule struct {
	StatusCode int
	ExpiresAt  int64 // Unix seconds; 0 = permanent
}

// DecisionSnapshot is an immutable point-in-time view of all active blocks, allowlist entries,
// and route burst policies. It is swapped atomically so ServeHTTP never acquires locks.
type DecisionSnapshot struct {
	ips            map[netip.Addr]BlockRule
	cidrs          map[netip.Prefix]BlockRule
	cidrTrie       *cidrTrie
	domains        map[string]BlockRule
	allowIPs       map[netip.Addr]struct{}
	allowCIDRs     map[netip.Prefix]struct{}
	allowTrie      *cidrTrie
	allowDomains   map[string]struct{}
	policies       []compiledPolicy
	globalExcludes []string
}

func newEmptySnapshot(baselineExcludes []string) *DecisionSnapshot {
	compiled, globalEx := compileRoutePolicies(nil, baselineExcludes)
	s := &DecisionSnapshot{
		ips:            make(map[netip.Addr]BlockRule),
		cidrs:          make(map[netip.Prefix]BlockRule),
		cidrTrie:       newCIDRTrie(),
		domains:        make(map[string]BlockRule),
		allowIPs:       make(map[netip.Addr]struct{}),
		allowCIDRs:     make(map[netip.Prefix]struct{}, len(systemBaselineAllowCIDRs)),
		allowTrie:      newCIDRTrie(),
		allowDomains:   make(map[string]struct{}),
		policies:       compiled,
		globalExcludes: globalEx,
	}
	addSystemBaselineAllowlist(s)
	for p := range s.allowCIDRs {
		s.allowTrie.Insert(p, BlockRule{})
	}
	return s
}

func addSystemBaselineAllowlist(s *DecisionSnapshot) {
	for _, p := range systemBaselineAllowCIDRs {
		s.allowCIDRs[p] = struct{}{}
	}
}

// DecisionCache holds the current immutable snapshot via atomic.Value (Yaegi-safe).
type DecisionCache struct {
	snap             atomic.Value // stores *DecisionSnapshot
	baselineExcludes []string
}

func NewDecisionCache() *DecisionCache {
	return NewDecisionCacheWithConfig(nil)
}

func NewDecisionCacheWithConfig(baselineExcludes []string) *DecisionCache {
	cp := make([]string, len(baselineExcludes))
	copy(cp, baselineExcludes)
	c := &DecisionCache{baselineExcludes: cp}
	c.snap.Store(newEmptySnapshot(cp))
	return c
}

// EvaluateBurstPolicy performs a single atomic snapshot load and evaluates allowlist,
// active block decisions, and scoped local burst policies for the request.
func (c *DecisionCache) EvaluateBurstPolicy(ip netip.Addr, host, method, path string, nowUnix int64) (BlockRule, bool, bool, bool, *compiledPolicy) {
	s, ok := c.snap.Load().(*DecisionSnapshot)
	if !ok || s == nil {
		return BlockRule{}, false, false, false, nil
	}

	if s.isAllowlisted(ip, host) {
		return BlockRule{}, false, true, false, nil
	}

	if rule, blocked := s.matchBlocked(ip, host, nowUnix); blocked {
		return rule, true, false, false, nil
	}

	skipBurst, matchedPol := evaluatePolicies(s.policies, s.globalExcludes, host, method, path)
	return BlockRule{}, false, false, skipBurst, matchedPol
}

// MatchOrAllowlisted performs a single atomic snapshot load and evaluates allowlist and active blocks.
func (c *DecisionCache) MatchOrAllowlisted(ip netip.Addr, host string, nowUnix int64) (BlockRule, bool, bool) {
	s, ok := c.snap.Load().(*DecisionSnapshot)
	if !ok || s == nil {
		return BlockRule{}, false, false
	}
	if s.isAllowlisted(ip, host) {
		return BlockRule{}, false, true
	}
	if rule, blocked := s.matchBlocked(ip, host, nowUnix); blocked {
		return rule, true, false
	}
	return BlockRule{}, false, false
}

// Match checks IP, CIDR, and Host against the current snapshot without locks.
// Allowlisted targets are never blocked. Expired rules are ignored locally even if the backend is unreachable.
func (c *DecisionCache) Match(ip netip.Addr, host string, nowUnix int64) (BlockRule, bool) {
	rule, blocked, _ := c.MatchOrAllowlisted(ip, host, nowUnix)
	return rule, blocked
}

// IsAllowlisted checks whether ip or host is protected by the synced system/tenant allowlist.
func (c *DecisionCache) IsAllowlisted(ip netip.Addr, host string) bool {
	s, ok := c.snap.Load().(*DecisionSnapshot)
	if !ok || s == nil {
		return false
	}
	return s.isAllowlisted(ip, host)
}

func (s *DecisionSnapshot) matchBlocked(ip netip.Addr, host string, nowUnix int64) (BlockRule, bool) {
	if ip.IsValid() {
		ip = ip.Unmap()
		if rule, found := s.ips[ip]; found && !isExpired(rule, nowUnix) {
			return rule, true
		}
		if rule, found := s.cidrTrie.Lookup(ip, nowUnix); found {
			return rule, true
		}
	}

	if host != "" && len(s.domains) > 0 {
		if rule, found := s.domains[host]; found && !isExpired(rule, nowUnix) {
			return rule, true
		}
		// Check wildcard suffix match (*.example.com)
		if idx := strings.IndexByte(host, '.'); idx > 0 {
			wildcard := "*" + host[idx:]
			if rule, found := s.domains[wildcard]; found && !isExpired(rule, nowUnix) {
				return rule, true
			}
		}
	}

	return BlockRule{}, false
}

func (s *DecisionSnapshot) isAllowlisted(ip netip.Addr, host string) bool {
	if ip.IsValid() {
		ip = ip.Unmap()
		if _, ok := s.allowIPs[ip]; ok {
			return true
		}
		if s.allowTrie.Contains(ip) {
			return true
		}
	}
	if host != "" && len(s.allowDomains) > 0 {
		if _, ok := s.allowDomains[host]; ok {
			return true
		}
		if idx := strings.IndexByte(host, '.'); idx > 0 {
			wildcard := "*" + host[idx:]
			if _, ok := s.allowDomains[wildcard]; ok {
				return true
			}
		}
	}
	return false
}

// ApplyChanges clones the current snapshot (or starts fresh if reset==true),
// applies the ordered delta changes, and atomically swaps the active snapshot.
func (c *DecisionCache) ApplyChanges(changes []DecisionChange, reset bool, nowUnix int64) {
	c.ApplySyncFull(changes, nil, nil, reset, nowUnix)
}

// ApplySync applies decision deltas and optional allowlist replacement.
func (c *DecisionCache) ApplySync(changes []DecisionChange, allowlist []AllowlistEntry, reset bool, nowUnix int64) {
	c.ApplySyncFull(changes, allowlist, nil, reset, nowUnix)
}

// ApplySyncFull applies decision deltas, optional allowlist replacement, and optional route policy replacement,
// lazily rebuilding only the structures that actually changed and atomically swapping the active snapshot.
func (c *DecisionCache) ApplySyncFull(changes []DecisionChange, allowlist []AllowlistEntry, policies []RoutePolicy, reset bool, nowUnix int64) {
	cur, _ := c.snap.Load().(*DecisionSnapshot)

	var next *DecisionSnapshot
	cidrChanged := reset
	allowChanged := allowlist != nil
	policiesChanged := policies != nil

	if reset {
		next = newEmptySnapshot(c.baselineExcludes)
		if allowlist == nil && cur != nil {
			// Preserve existing allowlist on reset if backend omitted it.
			copyAllowlist(cur, next)
			next.allowTrie = cur.allowTrie
		}
		if policies == nil && cur != nil {
			next.policies = cur.policies
			next.globalExcludes = cur.globalExcludes
		}
	} else {
		var cidrsExpired bool
		next, cidrsExpired = cloneSnapshot(cur, c.baselineExcludes, nowUnix)
		if cidrsExpired {
			cidrChanged = true
		}
	}

	for _, ch := range changes {
		statusCode := ch.StatusCode
		if statusCode != 403 && statusCode != 429 {
			statusCode = 403
		}
		rule := BlockRule{
			StatusCode: statusCode,
			ExpiresAt:  ch.ExpiresAt,
		}

		switch ch.TargetType {
		case "ip":
			addr, err := netip.ParseAddr(strings.TrimSpace(ch.Target))
			if err != nil {
				continue
			}
			addr = addr.Unmap()
			if ch.Action == "ban" && !isExpired(rule, nowUnix) {
				next.ips[addr] = rule
			} else if ch.Action == "unban" {
				delete(next.ips, addr)
			}
		case "cidr":
			prefix, err := netip.ParsePrefix(strings.TrimSpace(ch.Target))
			if err != nil {
				continue
			}
			prefix = prefix.Masked()
			if ch.Action == "ban" && !isExpired(rule, nowUnix) {
				next.cidrs[prefix] = rule
				cidrChanged = true
			} else if ch.Action == "unban" {
				if _, existed := next.cidrs[prefix]; existed {
					delete(next.cidrs, prefix)
					cidrChanged = true
				}
			}
		case "domain":
			dom := normalizeHost(ch.Target)
			if dom == "" {
				continue
			}
			if ch.Action == "ban" && !isExpired(rule, nowUnix) {
				next.domains[dom] = rule
			} else if ch.Action == "unban" {
				delete(next.domains, dom)
			}
		}
	}

	if allowChanged {
		next.allowIPs = make(map[netip.Addr]struct{})
		next.allowCIDRs = make(map[netip.Prefix]struct{}, len(systemBaselineAllowCIDRs))
		next.allowDomains = make(map[string]struct{})
		addSystemBaselineAllowlist(next)
		for _, entry := range allowlist {
			switch entry.TargetType {
			case "ip":
				addr, err := netip.ParseAddr(strings.TrimSpace(entry.Target))
				if err != nil {
					continue
				}
				next.allowIPs[addr.Unmap()] = struct{}{}
			case "cidr":
				prefix, err := netip.ParsePrefix(strings.TrimSpace(entry.Target))
				if err != nil {
					continue
				}
				next.allowCIDRs[prefix.Masked()] = struct{}{}
			case "domain":
				dom := normalizeHost(entry.Target)
				if dom != "" {
					next.allowDomains[dom] = struct{}{}
				}
			}
		}
	}

	if policiesChanged {
		next.policies, next.globalExcludes = compileRoutePolicies(policies, c.baselineExcludes)
	}

	if cidrChanged || cur == nil || cur.cidrTrie == nil {
		next.cidrTrie = newCIDRTrie()
		for p, r := range next.cidrs {
			next.cidrTrie.Insert(p, r)
		}
	} else {
		next.cidrTrie = cur.cidrTrie
	}

	if allowChanged || cur == nil || cur.allowTrie == nil {
		next.allowTrie = newCIDRTrie()
		for p := range next.allowCIDRs {
			next.allowTrie.Insert(p, BlockRule{})
		}
	} else {
		next.allowTrie = cur.allowTrie
	}

	c.snap.Store(next)
}

func copyAllowlist(src, dst *DecisionSnapshot) {
	if src == nil {
		return
	}
	for k := range src.allowIPs {
		dst.allowIPs[k] = struct{}{}
	}
	for k := range src.allowCIDRs {
		dst.allowCIDRs[k] = struct{}{}
	}
	for k := range src.allowDomains {
		dst.allowDomains[k] = struct{}{}
	}
}

func cloneSnapshot(src *DecisionSnapshot, baselineExcludes []string, nowUnix int64) (*DecisionSnapshot, bool) {
	dst := &DecisionSnapshot{
		ips:          make(map[netip.Addr]BlockRule),
		cidrs:        make(map[netip.Prefix]BlockRule),
		domains:      make(map[string]BlockRule),
		allowIPs:     make(map[netip.Addr]struct{}),
		allowCIDRs:   make(map[netip.Prefix]struct{}, len(systemBaselineAllowCIDRs)),
		allowDomains: make(map[string]struct{}),
	}
	if src == nil {
		addSystemBaselineAllowlist(dst)
		dst.policies, dst.globalExcludes = compileRoutePolicies(nil, baselineExcludes)
		return dst, false
	}
	cidrsExpired := false
	for k, v := range src.ips {
		if !isExpired(v, nowUnix) {
			dst.ips[k] = v
		}
	}
	for k, v := range src.cidrs {
		if !isExpired(v, nowUnix) {
			dst.cidrs[k] = v
		} else {
			cidrsExpired = true
		}
	}
	for k, v := range src.domains {
		if !isExpired(v, nowUnix) {
			dst.domains[k] = v
		}
	}
	copyAllowlist(src, dst)
	addSystemBaselineAllowlist(dst)
	dst.policies = src.policies
	dst.globalExcludes = src.globalExcludes
	return dst, cidrsExpired
}

func isExpired(rule BlockRule, nowUnix int64) bool {
	return rule.ExpiresAt > 0 && nowUnix > rule.ExpiresAt
}
