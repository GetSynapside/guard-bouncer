package guard_bouncer

import (
	"net/netip"
	"sync"
)

const (
	defaultMaxBurstKeys = 10000
	burstShardCount     = 32
)

type burstKey struct {
	ip      netip.Addr
	scopeID uint32
}

type burstEntry struct {
	count     int
	expiresAt int64
}

type burstShard struct {
	mu      sync.Mutex
	maxKeys int
	counts  map[burstKey]burstEntry
}

// localCircuitBreaker provides sub-second in-RAM rate limiting per (IP, scopeID) within
// short fixed windows. Counters are sharded across mutexes to avoid global
// hot-path contention in Yaegi, and each shard enforces a strict cardinality cap
// to prevent OOM under distributed botnet floods.
type localCircuitBreaker struct {
	limit     int
	windowSec int64
	shards    []burstShard
}

func newLocalCircuitBreaker(limit int, windowSec int64, maxKeys int) *localCircuitBreaker {
	if limit < 0 {
		return nil
	}
	if windowSec <= 0 {
		windowSec = 5
	}
	if maxKeys <= 0 {
		maxKeys = defaultMaxBurstKeys
	}

	numShards := burstShardCount
	if maxKeys < numShards {
		numShards = 1
	}

	baseCap := maxKeys / numShards
	rem := maxKeys % numShards
	shards := make([]burstShard, numShards)
	for i := 0; i < numShards; i++ {
		shardMax := baseCap
		if i < rem {
			shardMax++
		}
		initCap := 64
		if shardMax < initCap {
			initCap = shardMax
		}
		shards[i] = burstShard{
			maxKeys: shardMax,
			counts:  make(map[burstKey]burstEntry, initCap),
		}
	}

	return &localCircuitBreaker{
		limit:     limit,
		windowSec: windowSec,
		shards:    shards,
	}
}

// WindowSec returns the configured fixed window length in seconds.
func (cb *localCircuitBreaker) WindowSec() int64 {
	if cb == nil {
		return 0
	}
	return cb.windowSec
}

// Len returns the current number of tracked (IP, scope) keys across all shards.
func (cb *localCircuitBreaker) Len() int {
	if cb == nil {
		return 0
	}
	total := 0
	for i := range cb.shards {
		s := &cb.shards[i]
		s.mu.Lock()
		total += len(s.counts)
		s.mu.Unlock()
	}
	return total
}

// Trip records a request for ip using the global default scope and limit.
func (cb *localCircuitBreaker) Trip(ip netip.Addr, nowUnix int64) bool {
	if cb == nil {
		return false
	}
	return cb.TripScoped(ip, 0, cb.limit, cb.windowSec, nowUnix)
}

// TripScoped records a request for (ip, scopeID) with an explicit limit and windowSec.
// If the shard's cardinality cap is reached, expired keys are reclaimed first; if still full,
// new untracked keys fail-open safely without allocating.
func (cb *localCircuitBreaker) TripScoped(ip netip.Addr, scopeID uint32, limit int, windowSec int64, nowUnix int64) bool {
	if cb == nil || !ip.IsValid() || limit <= 0 {
		return false
	}
	if windowSec <= 0 {
		windowSec = cb.windowSec
	}
	ip = ip.Unmap()

	s := &cb.shards[shardIndexForIP(ip, len(cb.shards))]
	s.mu.Lock()
	defer s.mu.Unlock()

	k := burstKey{ip: ip, scopeID: scopeID}
	entry, exists := s.counts[k]
	if exists {
		if nowUnix >= entry.expiresAt {
			entry = burstEntry{count: 0, expiresAt: nowUnix + windowSec}
		}
	} else {
		if len(s.counts) >= s.maxKeys {
			for ek, ev := range s.counts {
				if nowUnix >= ev.expiresAt {
					delete(s.counts, ek)
				}
			}
			if len(s.counts) >= s.maxKeys {
				// Fail-open under distributed botnet cardinality flood to prevent OOM.
				return false
			}
		}
		entry = burstEntry{count: 0, expiresAt: nowUnix + windowSec}
	}

	entry.count++
	s.counts[k] = entry
	return entry.count > limit
}

func shardIndexForIP(ip netip.Addr, numShards int) int {
	if numShards <= 1 {
		return 0
	}
	var h uint32 = 2166136261
	if ip.Is4() {
		b := ip.As4()
		for i := 0; i < 4; i++ {
			h ^= uint32(b[i])
			h *= 16777619
		}
	} else {
		b := ip.As16()
		for i := 0; i < 16; i++ {
			h ^= uint32(b[i])
			h *= 16777619
		}
	}
	return int(h % uint32(numShards))
}
