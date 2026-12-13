package guard_bouncer

import (
	"context"
	"fmt"
	"net/http"
	"strconv"
	"time"
)

// Config holds the Traefik plugin configuration.
type Config struct {
	BackendURL        string   `json:"backendURL,omitempty"`
	APIKey            string   `json:"apiKey,omitempty"`
	AgentID           string   `json:"agentID,omitempty"`
	SyncInterval      string   `json:"syncInterval,omitempty"`
	FlushInterval     string   `json:"flushInterval,omitempty"`
	FailOpen          bool     `json:"failOpen,omitempty"`
	TrustedHeader     string   `json:"trustedHeader,omitempty"`
	TrustedIPs        []string `json:"trustedIPs,omitempty"`
	DisableURLProbes  bool     `json:"disableURLProbes,omitempty"`
	LocalBurstLimit   int      `json:"localBurstLimit,omitempty"`
	LocalBurstWindow  string   `json:"localBurstWindow,omitempty"`
	BurstExcludePaths []string `json:"burstExcludePaths,omitempty"`
}

// CreateConfig returns the default plugin configuration.
func CreateConfig() *Config {
	return &Config{
		SyncInterval:     "5s",
		FlushInterval:    "5s",
		FailOpen:         true,
		AgentID:          "traefik-agent",
		LocalBurstLimit:  200,
		LocalBurstWindow: "5s",
	}
}

// Bouncer is the Traefik HTTP middleware implementing Synapside Guard.
type Bouncer struct {
	next             http.Handler
	name             string
	extractor        *IPExtractor
	cache            *DecisionCache
	telemetry        *telemetryWorker
	syncer           *syncWorker
	limiter          *localCircuitBreaker
	retryAfter       string
	disableURLProbes bool
}

// New creates a new Bouncer middleware instance and launches background workers.
func New(ctx context.Context, next http.Handler, cfg *Config, name string) (http.Handler, error) {
	if cfg == nil {
		return nil, fmt.Errorf("config must not be nil")
	}
	if cfg.BackendURL == "" {
		return nil, fmt.Errorf("backendURL is required")
	}

	syncInterval := parseDurationOrDefault(cfg.SyncInterval, 5*time.Second)
	flushInterval := parseDurationOrDefault(cfg.FlushInterval, 5*time.Second)
	burstWindow := parseDurationOrDefault(cfg.LocalBurstWindow, 5*time.Second)
	burstWindowSec := int64(burstWindow.Seconds())
	if burstWindowSec < 1 {
		burstWindowSec = 1
	}

	extractor, err := NewIPExtractor(cfg.TrustedHeader, cfg.TrustedIPs)
	if err != nil {
		return nil, fmt.Errorf("invalid trustedIPs: %w", err)
	}

	httpClient := &http.Client{
		Timeout: 5 * time.Second,
		Transport: &http.Transport{
			MaxIdleConns:        16,
			MaxIdleConnsPerHost: 8,
			IdleConnTimeout:     60 * time.Second,
		},
	}

	cache := NewDecisionCacheWithConfig(cfg.BurstExcludePaths)
	agentID := cfg.AgentID
	if agentID == "" {
		agentID = "traefik-agent"
	}

	tw := newTelemetryWorker(cfg.BackendURL, cfg.APIKey, agentID, flushInterval, httpClient)
	sw := newSyncWorker(cfg.BackendURL, cfg.APIKey, agentID, syncInterval, httpClient, cache)
	cb := newLocalCircuitBreaker(cfg.LocalBurstLimit, burstWindowSec, defaultMaxBurstKeys)

	go tw.Run(ctx)
	go sw.Run(ctx)

	return &Bouncer{
		next:             next,
		name:             name,
		extractor:        extractor,
		cache:            cache,
		telemetry:        tw,
		syncer:           sw,
		limiter:          cb,
		retryAfter:       strconv.FormatInt(burstWindowSec, 10),
		disableURLProbes: cfg.DisableURLProbes,
	}, nil
}

// ServeHTTP executes the hot path (<100µs, zero external I/O).
func (b *Bouncer) ServeHTTP(rw http.ResponseWriter, req *http.Request) {
	start := time.Now()

	ip, hasIP := b.extractor.Extract(req)
	host := normalizeHost(req.Host)

	rule, blocked, allowlisted, skipBurst, matchedPol := b.cache.EvaluateBurstPolicy(ip, host, req.Method, req.URL.Path, start.Unix())
	if blocked {
		rw.Header().Set("X-Synapside-Guard", "blocked")
		http.Error(rw, http.StatusText(rule.StatusCode), rule.StatusCode)

		ipStr := ""
		if hasIP {
			ipStr = ip.String()
		}
		b.telemetry.Enqueue(RawEvent{
			IP:      ipStr,
			Host:    host,
			Method:  req.Method,
			Path:    req.URL.Path,
			UA:      req.UserAgent(),
			Status:  rule.StatusCode,
			DurMs:   time.Since(start).Milliseconds(),
			Blocked: true,
		})
		return
	}

	if !allowlisted {
		if !b.disableURLProbes && isHighConfidenceProbe(req.URL.Path, req.URL.RawPath, req.URL.RawQuery) {
			rw.Header().Set("X-Synapside-Guard", "blocked")
			http.Error(rw, http.StatusText(http.StatusForbidden), http.StatusForbidden)

			ipStr := ""
			if hasIP {
				ipStr = ip.String()
			}
			b.telemetry.Enqueue(RawEvent{
				IP:       ipStr,
				Host:     host,
				Method:   req.Method,
				Path:     req.URL.Path,
				UA:       req.UserAgent(),
				Status:   http.StatusForbidden,
				DurMs:    time.Since(start).Milliseconds(),
				Blocked:  true,
				RuleHint: "bad_url_probe",
			})
			return
		}

		if !skipBurst && b.limiter != nil && hasIP {
			var tripped bool
			retryAfter := b.retryAfter
			if matchedPol != nil && matchedPol.burstLimit > 0 {
				tripped = b.limiter.TripScoped(ip, matchedPol.scopeID, matchedPol.burstLimit, matchedPol.burstWindowSec, start.Unix())
				retryAfter = matchedPol.retryAfter
			} else {
				tripped = b.limiter.Trip(ip, start.Unix())
			}
			if tripped {
				rw.Header().Set("X-Synapside-Guard", "blocked")
				rw.Header().Set("Retry-After", retryAfter)
				http.Error(rw, http.StatusText(http.StatusTooManyRequests), http.StatusTooManyRequests)

				b.telemetry.Enqueue(RawEvent{
					IP:       ip.String(),
					Host:     host,
					Method:   req.Method,
					Path:     req.URL.Path,
					UA:       req.UserAgent(),
					Status:   http.StatusTooManyRequests,
					DurMs:    time.Since(start).Milliseconds(),
					Blocked:  true,
					RuleHint: "local_circuit_breaker",
				})
				return
			}
		}
	}

	rec := &statusRecorder{ResponseWriter: rw, statusCode: http.StatusOK}
	b.next.ServeHTTP(rec, req)

	ipStr := ""
	if hasIP {
		ipStr = ip.String()
	}
	b.telemetry.Enqueue(RawEvent{
		IP:      ipStr,
		Host:    host,
		Method:  req.Method,
		Path:    req.URL.Path,
		UA:      req.UserAgent(),
		Status:  rec.statusCode,
		DurMs:   time.Since(start).Milliseconds(),
		Blocked: false,
	})
}

type statusRecorder struct {
	http.ResponseWriter
	statusCode  int
	wroteHeader bool
}

func (r *statusRecorder) WriteHeader(code int) {
	if !r.wroteHeader {
		r.statusCode = code
		r.wroteHeader = true
	}
	r.ResponseWriter.WriteHeader(code)
}

func (r *statusRecorder) Write(p []byte) (int, error) {
	if !r.wroteHeader {
		r.wroteHeader = true
	}
	return r.ResponseWriter.Write(p)
}

func parseDurationOrDefault(raw string, def time.Duration) time.Duration {
	if raw == "" {
		return def
	}
	d, err := time.ParseDuration(raw)
	if err != nil || d <= 0 {
		return def
	}
	return d
}
