package guard_bouncer

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"sync/atomic"
	"time"
)

type telemetryWorker struct {
	backendURL    string
	apiKey        string
	agentID       string
	flushInterval time.Duration
	client        *http.Client
	ch            chan RawEvent
	dropped       uint64 // accessed atomically
	agg           *WindowAggregator
}

func newTelemetryWorker(backendURL, apiKey, agentID string, flushInterval time.Duration, client *http.Client) *telemetryWorker {
	return &telemetryWorker{
		backendURL:    strings.TrimRight(backendURL, "/"),
		apiKey:        apiKey,
		agentID:       agentID,
		flushInterval: flushInterval,
		client:        client,
		ch:            make(chan RawEvent, 4096),
		agg:           NewWindowAggregator(5000),
	}
}

// Enqueue submits an event without blocking ServeHTTP.
func (w *telemetryWorker) Enqueue(ev RawEvent) {
	select {
	case w.ch <- ev:
	default:
		atomic.AddUint64(&w.dropped, 1)
	}
}

func (w *telemetryWorker) Run(ctx context.Context) {
	ticker := time.NewTicker(w.flushInterval)
	defer ticker.Stop()

	windowStart := time.Now().Unix()

	for {
		select {
		case <-ctx.Done():
			w.flush(context.Background(), windowStart)
			return
		case ev := <-w.ch:
			w.agg.Add(ev)
		case <-ticker.C:
			// Drain any immediately queued events before flushing.
			for draining := true; draining; {
				select {
				case ev := <-w.ch:
					w.agg.Add(ev)
				default:
					draining = false
				}
			}
			w.flush(ctx, windowStart)
			windowStart = time.Now().Unix()
		}
	}
}

func (w *telemetryWorker) flush(ctx context.Context, windowStart int64) {
	events, aggDropped := w.agg.Flush()
	chanDropped := atomic.SwapUint64(&w.dropped, 0)
	totalDropped := aggDropped + chanDropped

	if len(events) == 0 && totalDropped == 0 {
		return
	}

	batch := EventBatch{
		AgentID:      w.agentID,
		AgentType:    "traefik",
		WindowStart:  windowStart,
		WindowSec:    int(w.flushInterval.Seconds()),
		DroppedLocal: totalDropped,
		Events:       events,
	}

	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	if err := json.NewEncoder(gz).Encode(batch); err != nil {
		_ = gz.Close()
		return
	}
	if err := gz.Close(); err != nil {
		return
	}

	reqCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()

	req, err := http.NewRequestWithContext(reqCtx, http.MethodPost, w.backendURL+"/v1/events", &buf)
	if err != nil {
		return
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Content-Encoding", "gzip")
	req.Header.Set("Authorization", "Bearer "+w.apiKey)
	req.Header.Set("User-Agent", "synapside-guard-traefik/0.1.0")
	req.Header.Set("X-Agent-ID", w.agentID)

	resp, err := w.client.Do(req)
	if err != nil {
		return // Best-effort fail-open: drop batch on backend error
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	_ = resp.Body.Close()
}
