package guard_bouncer

import (
	"sort"
	"strconv"
	"strings"
)

type compiledPolicy struct {
	id              string
	scopeID         uint32
	hosts           []string
	methods         []string
	pathPrefixes    []string
	excludePrefixes []string
	burstLimit      int
	burstWindowSec  int64
	retryAfter      string
	specificity     int
}

func scopeIDForPolicy(id string) uint32 {
	var h uint32 = 2166136261
	for i := 0; i < len(id); i++ {
		h ^= uint32(id[i])
		h *= 16777619
	}
	if h == 0 {
		return 1
	}
	return h
}

func normalizePathPrefix(raw string) string {
	p := strings.TrimSpace(raw)
	if idx := strings.IndexAny(p, "?#"); idx >= 0 {
		p = p[:idx]
	}
	if p == "" {
		return ""
	}
	if !strings.HasPrefix(p, "/") {
		p = "/" + p
	}
	return strings.ToLower(p)
}

func compileRoutePolicies(raw []RoutePolicy, baselineExcludes []string) ([]compiledPolicy, []string) {
	globalExcludes := make([]string, 0, len(baselineExcludes))
	for _, ex := range baselineExcludes {
		if norm := normalizePathPrefix(ex); norm != "" {
			globalExcludes = append(globalExcludes, norm)
		}
	}

	compiled := make([]compiledPolicy, 0, len(raw))
	for _, rp := range raw {
		hosts := make([]string, 0, len(rp.Hosts))
		for _, h := range rp.Hosts {
			if nh := normalizeHost(h); nh != "" {
				hosts = append(hosts, nh)
			}
		}
		methods := make([]string, 0, len(rp.Methods))
		for _, m := range rp.Methods {
			if nm := strings.ToUpper(strings.TrimSpace(m)); nm != "" {
				methods = append(methods, nm)
			}
		}
		paths := make([]string, 0, len(rp.PathPrefixes))
		maxPathLen := 0
		for _, p := range rp.PathPrefixes {
			if np := normalizePathPrefix(p); np != "" {
				paths = append(paths, np)
				if len(np) > maxPathLen {
					maxPathLen = len(np)
				}
			}
		}
		excludes := make([]string, 0, len(rp.ExcludePathPrefixes))
		for _, ex := range rp.ExcludePathPrefixes {
			if nex := normalizePathPrefix(ex); nex != "" {
				excludes = append(excludes, nex)
			}
		}

		// Global exclusion-only rule (e.g. high_rate_ip exclude_path_prefixes without scoped hosts/paths)
		if rp.BurstLimit <= 0 && len(hosts) == 0 && len(methods) == 0 && len(paths) == 0 && len(excludes) > 0 {
			globalExcludes = append(globalExcludes, excludes...)
			continue
		}

		// Only policies with a local burst limit (or scoped excludes) affect the edge circuit-breaker.
		if rp.BurstLimit <= 0 && len(excludes) == 0 {
			continue
		}

		winSec := int64(rp.BurstWindowSec)
		if winSec <= 0 {
			winSec = 5
		}

		spec := maxPathLen
		if len(hosts) > 0 {
			spec += 4000
		}
		if len(methods) > 0 {
			spec += 2000
		}
		if len(paths) > 0 {
			spec += 1000
		}

		compiled = append(compiled, compiledPolicy{
			id:              rp.ID,
			scopeID:         scopeIDForPolicy(rp.ID),
			hosts:           hosts,
			methods:         methods,
			pathPrefixes:    paths,
			excludePrefixes: excludes,
			burstLimit:      rp.BurstLimit,
			burstWindowSec:  winSec,
			retryAfter:      strconv.FormatInt(winSec, 10),
			specificity:     spec,
		})
	}

	sort.Slice(compiled, func(i, j int) bool {
		if compiled[i].specificity != compiled[j].specificity {
			return compiled[i].specificity > compiled[j].specificity
		}
		return compiled[i].id < compiled[j].id
	})

	return compiled, globalExcludes
}

// evaluatePolicies inspects compiled route policies without heap allocations.
// Returns (skipBurst, matchedPolicy). A non-nil matchedPolicy has burstLimit > 0.
func evaluatePolicies(policies []compiledPolicy, globalExcludes []string, host, method, path string) (bool, *compiledPolicy) {
	if matchPrefixFoldAny(path, globalExcludes) {
		return true, nil
	}
	for i := range policies {
		p := &policies[i]
		if len(p.hosts) > 0 && !matchHostList(host, p.hosts) {
			continue
		}
		if len(p.methods) > 0 && !matchMethodList(method, p.methods) {
			continue
		}
		if len(p.pathPrefixes) > 0 && !matchPrefixFoldAny(path, p.pathPrefixes) {
			continue
		}
		if len(p.excludePrefixes) > 0 && matchPrefixFoldAny(path, p.excludePrefixes) {
			if p.burstLimit <= 0 {
				return true, nil
			}
			// Scoped burst rule exclusion only opts out of this specific rule;
			// continue evaluating less-specific policies and global burst.
			continue
		}
		if p.burstLimit > 0 {
			return false, p
		}
	}
	return false, nil
}

func matchHostList(host string, patterns []string) bool {
	if host == "" {
		return false
	}
	for _, pat := range patterns {
		if pat == host {
			return true
		}
		if strings.HasPrefix(pat, "*.") {
			suffix := pat[1:] // ".example.com"
			if len(host) > len(suffix) && strings.HasSuffix(host, suffix) {
				return true
			}
		}
	}
	return false
}

func matchMethodList(method string, methods []string) bool {
	for _, m := range methods {
		if strings.EqualFold(method, m) {
			return true
		}
	}
	return false
}

func matchPrefixFoldAny(path string, prefixes []string) bool {
	for _, pre := range prefixes {
		if hasPrefixFoldASCII(path, pre) {
			return true
		}
	}
	return false
}

// hasPrefixFoldASCII checks whether s begins with lowerPrefix without allocating.
// lowerPrefix MUST already be lowercase.
func hasPrefixFoldASCII(s, lowerPrefix string) bool {
	if len(s) < len(lowerPrefix) {
		return false
	}
	for i := 0; i < len(lowerPrefix); i++ {
		c := s[i]
		if c >= 'A' && c <= 'Z' {
			c += 'a' - 'A'
		}
		if c != lowerPrefix[i] {
			return false
		}
	}
	return true
}
