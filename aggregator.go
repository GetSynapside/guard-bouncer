package guard_bouncer

import (
	"strings"
)

const (
	maxPathLen = 256
	maxUALen   = 256
)

// RawEvent is pushed from ServeHTTP into the non-blocking telemetry channel.
type RawEvent struct {
	IP       string
	Host     string
	Method   string
	Path     string
	UA       string
	Status   int
	DurMs    int64
	Blocked  bool
	RuleHint string
}

type aggKey struct {
	IP       string
	Host     string
	Method   string
	Path     string
	Status   int
	Blocked  bool
	RuleHint string
}

type aggValue struct {
	UA         string
	Count      int
	TotalDurMs int64
}

// WindowAggregator rolls up identical events within a short window to prevent
// DDoS amplification and enforces LGPD privacy sanitization.
type WindowAggregator struct {
	maxKeys int
	buckets map[aggKey]*aggValue
	dropped uint64
}

func NewWindowAggregator(maxKeys int) *WindowAggregator {
	if maxKeys <= 0 {
		maxKeys = 5000
	}
	return &WindowAggregator{
		maxKeys: maxKeys,
		buckets: make(map[aggKey]*aggValue, 256),
	}
}

// SanitizePath strips query strings/fragments (LGPD) and truncates length.
func SanitizePath(rawPath string) string {
	if idx := strings.IndexAny(rawPath, "?#"); idx >= 0 {
		rawPath = rawPath[:idx]
	}
	if len(rawPath) > maxPathLen {
		rawPath = rawPath[:maxPathLen]
	}
	if rawPath == "" {
		return "/"
	}
	return rawPath
}

// SanitizeUA truncates User-Agent to a safe maximum length.
func SanitizeUA(ua string) string {
	if len(ua) > maxUALen {
		return ua[:maxUALen]
	}
	return ua
}

// Add folds a RawEvent into the current aggregation window.
func (a *WindowAggregator) Add(ev RawEvent) {
	key := aggKey{
		IP:       ev.IP,
		Host:     ev.Host,
		Method:   ev.Method,
		Path:     SanitizePath(ev.Path),
		Status:   ev.Status,
		Blocked:  ev.Blocked,
		RuleHint: ev.RuleHint,
	}

	if existing, ok := a.buckets[key]; ok {
		existing.Count++
		existing.TotalDurMs += ev.DurMs
		return
	}

	if len(a.buckets) >= a.maxKeys {
		a.dropped++
		return
	}

	a.buckets[key] = &aggValue{
		UA:         SanitizeUA(ev.UA),
		Count:      1,
		TotalDurMs: ev.DurMs,
	}
}

// Flush drains the current aggregation window into a slice of AggregatedEvent
// and returns the count of events dropped due to maxKeys cap.
func (a *WindowAggregator) Flush() ([]AggregatedEvent, uint64) {
	if len(a.buckets) == 0 {
		dropped := a.dropped
		a.dropped = 0
		return nil, dropped
	}

	out := make([]AggregatedEvent, 0, len(a.buckets))
	for k, v := range a.buckets {
		avg := 0
		if v.Count > 0 {
			avg = int(v.TotalDurMs / int64(v.Count))
		}
		out = append(out, AggregatedEvent{
			IP:       k.IP,
			Host:     k.Host,
			Method:   k.Method,
			Path:     k.Path,
			UA:       v.UA,
			Status:   k.Status,
			Count:    v.Count,
			AvgDurMs: avg,
			Blocked:  k.Blocked,
			RuleHint: k.RuleHint,
		})
	}

	dropped := a.dropped
	a.buckets = make(map[aggKey]*aggValue, 256)
	a.dropped = 0
	return out, dropped
}
