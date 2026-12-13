package guard_bouncer

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

const (
	maxDecisionsBodyBytes = 4 << 20 // 4 MB safety cap
	maxBackoff            = 60 * time.Second
)

type syncWorker struct {
	backendURL    string
	apiKey        string
	agentID       string
	syncInterval  time.Duration
	client        *http.Client
	cache         *DecisionCache
	cursor        int64
	allowlistHash string
	policiesHash  string
}

func newSyncWorker(backendURL, apiKey, agentID string, syncInterval time.Duration, client *http.Client, cache *DecisionCache) *syncWorker {
	return &syncWorker{
		backendURL:   strings.TrimRight(backendURL, "/"),
		apiKey:       apiKey,
		agentID:      agentID,
		syncInterval: syncInterval,
		client:       client,
		cache:        cache,
	}
}

func (s *syncWorker) Run(ctx context.Context) {
	// Immediate initial sync on startup (non-blocking relative to ServeHTTP).
	backoff := s.syncInterval
	if err := s.syncOnce(ctx); err == nil {
		backoff = s.syncInterval
	} else {
		backoff = nextBackoff(backoff, s.syncInterval)
	}

	timer := time.NewTimer(backoff)
	defer timer.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
			if err := s.syncOnce(ctx); err == nil {
				backoff = s.syncInterval
			} else {
				backoff = nextBackoff(backoff, s.syncInterval)
			}
			timer.Reset(backoff)
		}
	}
}

func (s *syncWorker) syncOnce(ctx context.Context) error {
	for page := 0; page < 20; page++ {
		reqCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
		url := fmt.Sprintf("%s/v1/decisions?since=%d&limit=2000", s.backendURL, s.cursor)
		if s.allowlistHash != "" {
			url += "&allowlist_hash=" + s.allowlistHash
		}
		if s.policiesHash != "" {
			url += "&policies_hash=" + s.policiesHash
		}

		req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, url, nil)
		if err != nil {
			cancel()
			return err
		}
		req.Header.Set("Authorization", "Bearer "+s.apiKey)
		req.Header.Set("User-Agent", "synapside-guard-traefik/0.1.0")
		req.Header.Set("X-Agent-ID", s.agentID)

		resp, err := s.client.Do(req)
		if err != nil {
			cancel()
			return err
		}

		if resp.StatusCode != http.StatusOK {
			_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
			_ = resp.Body.Close()
			cancel()
			return fmt.Errorf("sync status %d", resp.StatusCode)
		}

		var payload DecisionsResponse
		decErr := json.NewDecoder(io.LimitReader(resp.Body, maxDecisionsBodyBytes)).Decode(&payload)
		_ = resp.Body.Close()
		cancel()
		if decErr != nil {
			return decErr
		}

		nowUnix := time.Now().Unix()
		if payload.Reset || len(payload.Changes) > 0 || payload.Allowlist != nil || payload.Policies != nil {
			s.cache.ApplySyncFull(payload.Changes, payload.Allowlist, payload.Policies, payload.Reset, nowUnix)
		}
		if payload.AllowlistHash != "" {
			s.allowlistHash = payload.AllowlistHash
		}
		if payload.PoliciesHash != "" {
			s.policiesHash = payload.PoliciesHash
		}
		if payload.NextCursor >= s.cursor || payload.Reset {
			s.cursor = payload.NextCursor
		}

		if !payload.HasMore {
			return nil
		}
	}
	return nil
}

func nextBackoff(current, base time.Duration) time.Duration {
	if current < base {
		current = base
	}
	next := current * 2
	if next > maxBackoff {
		next = maxBackoff
	}
	return next
}
