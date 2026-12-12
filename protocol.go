package guard_bouncer

// EventBatch is sent asynchronously (gzip-compressed JSON) to POST /v1/events.
type EventBatch struct {
	AgentID      string            `json:"agent_id"`
	AgentType    string            `json:"agent_type"`
	WindowStart  int64             `json:"window_start"`
	WindowSec    int               `json:"window_sec"`
	DroppedLocal uint64            `json:"dropped_local"`
	Events       []AggregatedEvent `json:"events"`
}

// AggregatedEvent represents a rolled-up tuple of requests within a window.
type AggregatedEvent struct {
	IP       string `json:"ip"`
	Host     string `json:"host"`
	Method   string `json:"method"`
	Path     string `json:"path"`
	UA       string `json:"ua"`
	Status   int    `json:"status"`
	Count    int    `json:"count"`
	AvgDurMs int    `json:"avg_dur_ms"`
	Blocked  bool   `json:"blocked"`
	RuleHint string `json:"rule_hint,omitempty"`
}

// DecisionsResponse is returned by GET /v1/decisions?since={cursor}&limit={limit}.
type DecisionsResponse struct {
	NextCursor    int64            `json:"next_cursor"`
	Reset         bool             `json:"reset"`
	HasMore       bool             `json:"has_more"`
	ServerTime    int64            `json:"server_time"`
	Changes       []DecisionChange `json:"changes"`
	AllowlistHash string           `json:"allowlist_hash,omitempty"`
	Allowlist     []AllowlistEntry `json:"allowlist"`
	PoliciesHash  string           `json:"policies_hash,omitempty"`
	Policies      []RoutePolicy    `json:"policies"`
}

// RoutePolicy represents a scoped rate/burst policy synced from the backend.
type RoutePolicy struct {
	ID                  string   `json:"id"`
	Hosts               []string `json:"hosts,omitempty"`
	Methods             []string `json:"methods,omitempty"`
	PathPrefixes        []string `json:"path_prefixes,omitempty"`
	ExcludePathPrefixes []string `json:"exclude_path_prefixes,omitempty"`
	BurstLimit          int      `json:"burst_limit,omitempty"`
	BurstWindowSec      int      `json:"burst_window_sec,omitempty"`
}

// AllowlistEntry represents a system or tenant allowlist target synced to the plugin.
type AllowlistEntry struct {
	TargetType string `json:"target_type"` // "ip", "cidr", "domain"
	Target     string `json:"target"`
}

// DecisionChange represents a single ban or unban delta.
type DecisionChange struct {
	Rev        int64  `json:"rev"`
	Action     string `json:"action"`      // "ban" or "unban"
	Scope      string `json:"scope"`       // "global" or "tenant"
	TargetType string `json:"target_type"` // "ip", "cidr", "domain"
	Target     string `json:"target"`
	StatusCode int    `json:"status_code"`
	ExpiresAt  int64  `json:"expires_at"` // Unix seconds; 0 = permanent
}
