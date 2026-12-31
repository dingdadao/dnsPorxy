// Package metrics exposes lightweight, dependency-free Prometheus text metrics
// for dnsPorxy using atomic counters and fixed-bucket latency histograms.
package metrics

import (
	"fmt"
	"io"
	"runtime"
	"sort"
	"sync"
	"sync/atomic"
	"time"
)

var durationBuckets = []float64{0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.0, 5.0}

// Registry stores process-wide metrics.
type Registry struct {
	startTime time.Time

	cacheHitsWire  atomic.Int64
	cacheHitsMsg   atomic.Int64
	cacheHitsStale atomic.Int64
	cacheHitsCloud atomic.Int64
	cacheMisses    atomic.Int64

	guardACL       atomic.Int64
	guardRateLimit atomic.Int64
	guardANY       atomic.Int64

	queryLogDropped atomic.Int64

	mu        sync.RWMutex
	queries   map[string]*atomic.Int64
	upErrors  map[string]*atomic.Int64
	pollution map[string]*atomic.Int64
	buckets   []atomic.Int64
	durCount  atomic.Int64
	durSumNS  atomic.Int64
}

// Default is the process-wide metrics registry.
var Default = NewRegistry()

// NewRegistry creates an empty metrics registry.
func NewRegistry() *Registry {
	return &Registry{
		startTime: time.Now(),
		queries:   make(map[string]*atomic.Int64),
		upErrors:  make(map[string]*atomic.Int64),
		pollution: make(map[string]*atomic.Int64),
		buckets:   make([]atomic.Int64, len(durationBuckets)),
	}
}

func (r *Registry) getCounter(m map[string]*atomic.Int64, key string) *atomic.Int64 {
	r.mu.RLock()
	c, ok := m[key]
	r.mu.RUnlock()
	if ok {
		return c
	}
	r.mu.Lock()
	if c, ok = m[key]; !ok {
		c = &atomic.Int64{}
		m[key] = c
	}
	r.mu.Unlock()
	return c
}

// IncQuery increments total queries for (protocol, action, rcode).
func (r *Registry) IncQuery(protocol, action, rcode string) {
	if protocol == "" {
		protocol = "unknown"
	}
	if action == "" {
		action = "unknown"
	}
	if rcode == "" {
		rcode = "UNKNOWN"
	}
	key := fmt.Sprintf(`protocol=%q,action=%q,rcode=%q`, protocol, action, rcode)
	r.getCounter(r.queries, key).Add(1)
}

// ObserveQueryDuration records a query duration in seconds.
func (r *Registry) ObserveQueryDuration(d time.Duration) {
	secs := d.Seconds()
	for i, bound := range durationBuckets {
		if secs <= bound {
			r.buckets[i].Add(1)
		}
	}
	r.durCount.Add(1)
	r.durSumNS.Add(d.Nanoseconds())
}

// IncCacheHit increments cache hit counter for tier: wire|msg|stale|cloud.
func (r *Registry) IncCacheHit(tier string) {
	switch tier {
	case "wire":
		r.cacheHitsWire.Add(1)
	case "msg":
		r.cacheHitsMsg.Add(1)
	case "stale":
		r.cacheHitsStale.Add(1)
	case "cloud":
		r.cacheHitsCloud.Add(1)
	}
}

// IncCacheMiss increments cache miss counter.
func (r *Registry) IncCacheMiss() { r.cacheMisses.Add(1) }

// IncUpstreamError increments upstream error counter.
func (r *Registry) IncUpstreamError(protocol, reason string) {
	if protocol == "" {
		protocol = "unknown"
	}
	if reason == "" {
		reason = "io"
	}
	key := fmt.Sprintf(`protocol=%q,reason=%q`, protocol, reason)
	r.getCounter(r.upErrors, key).Add(1)
}

// IncPollution increments anti-pollution event counter by (reason, action).
func (r *Registry) IncPollution(reason, action string) {
	if reason == "" {
		reason = "unknown"
	}
	if action == "" {
		action = "fallback"
	}
	key := fmt.Sprintf(`reason=%q,action=%q`, reason, action)
	r.getCounter(r.pollution, key).Add(1)
}

// IncGuardDrop increments inbound guard drop counter for reason: acl|ratelimit|any.
func (r *Registry) IncGuardDrop(reason string) {
	switch reason {
	case "acl":
		r.guardACL.Add(1)
	case "ratelimit":
		r.guardRateLimit.Add(1)
	case "any":
		r.guardANY.Add(1)
	}
}

// SetQueryLogDropped updates the latest dropped query log count.
func (r *Registry) SetQueryLogDropped(n int64) { r.queryLogDropped.Store(n) }

// CacheSnapshot holds point-in-time cache metrics passed at scrape time.
type CacheSnapshot struct {
	Entries     int
	MemoryBytes int64
}

// WritePrometheus writes all metrics in Prometheus exposition text format.
func (r *Registry) WritePrometheus(w io.Writer, cache CacheSnapshot, queryLogDropped int64) {
	fmt.Fprintln(w, "# HELP dnsproxy_uptime_seconds Process uptime in seconds.")
	fmt.Fprintln(w, "# TYPE dnsproxy_uptime_seconds gauge")
	fmt.Fprintf(w, "dnsproxy_uptime_seconds %.3f\n", time.Since(r.startTime).Seconds())

	fmt.Fprintln(w, "# HELP dnsproxy_goroutines Current number of goroutines.")
	fmt.Fprintln(w, "# TYPE dnsproxy_goroutines gauge")
	fmt.Fprintf(w, "dnsproxy_goroutines %d\n", runtime.NumGoroutine())

	fmt.Fprintln(w, "# HELP dnsproxy_cache_hits_total Cache hit count by tier.")
	fmt.Fprintln(w, "# TYPE dnsproxy_cache_hits_total counter")
	fmt.Fprintf(w, "dnsproxy_cache_hits_total{tier=\"wire\"} %d\n", r.cacheHitsWire.Load())
	fmt.Fprintf(w, "dnsproxy_cache_hits_total{tier=\"msg\"} %d\n", r.cacheHitsMsg.Load())
	fmt.Fprintf(w, "dnsproxy_cache_hits_total{tier=\"stale\"} %d\n", r.cacheHitsStale.Load())
	fmt.Fprintf(w, "dnsproxy_cache_hits_total{tier=\"cloud\"} %d\n", r.cacheHitsCloud.Load())

	fmt.Fprintln(w, "# HELP dnsproxy_cache_misses_total Cache miss count.")
	fmt.Fprintln(w, "# TYPE dnsproxy_cache_misses_total counter")
	fmt.Fprintf(w, "dnsproxy_cache_misses_total %d\n", r.cacheMisses.Load())

	fmt.Fprintln(w, "# HELP dnsproxy_cache_entries Current number of cached entries.")
	fmt.Fprintln(w, "# TYPE dnsproxy_cache_entries gauge")
	fmt.Fprintf(w, "dnsproxy_cache_entries %d\n", cache.Entries)

	fmt.Fprintln(w, "# HELP dnsproxy_cache_memory_bytes Estimated cache memory usage in bytes.")
	fmt.Fprintln(w, "# TYPE dnsproxy_cache_memory_bytes gauge")
	fmt.Fprintf(w, "dnsproxy_cache_memory_bytes %d\n", cache.MemoryBytes)

	fmt.Fprintln(w, "# HELP dnsproxy_guard_dropped_total Queries rejected/dropped by inbound guard.")
	fmt.Fprintln(w, "# TYPE dnsproxy_guard_dropped_total counter")
	fmt.Fprintf(w, "dnsproxy_guard_dropped_total{reason=\"acl\"} %d\n", r.guardACL.Load())
	fmt.Fprintf(w, "dnsproxy_guard_dropped_total{reason=\"ratelimit\"} %d\n", r.guardRateLimit.Load())
	fmt.Fprintf(w, "dnsproxy_guard_dropped_total{reason=\"any\"} %d\n", r.guardANY.Load())

	fmt.Fprintln(w, "# HELP dnsproxy_querylog_dropped_total Query log entries dropped due to queue full or write errors.")
	fmt.Fprintln(w, "# TYPE dnsproxy_querylog_dropped_total counter")
	if queryLogDropped > 0 {
		fmt.Fprintf(w, "dnsproxy_querylog_dropped_total %d\n", queryLogDropped)
	} else {
		fmt.Fprintf(w, "dnsproxy_querylog_dropped_total %d\n", r.queryLogDropped.Load())
	}

	r.mu.RLock()
	qKeys := make([]string, 0, len(r.queries))
	for k := range r.queries {
		qKeys = append(qKeys, k)
	}
	sort.Strings(qKeys)
	eKeys := make([]string, 0, len(r.upErrors))
	for k := range r.upErrors {
		eKeys = append(eKeys, k)
	}
	sort.Strings(eKeys)
	pKeys := make([]string, 0, len(r.pollution))
	for k := range r.pollution {
		pKeys = append(pKeys, k)
	}
	sort.Strings(pKeys)
	r.mu.RUnlock()

	fmt.Fprintln(w, "# HELP dnsproxy_queries_total Total handled DNS queries.")
	fmt.Fprintln(w, "# TYPE dnsproxy_queries_total counter")
	for _, k := range qKeys {
		r.mu.RLock()
		c := r.queries[k]
		r.mu.RUnlock()
		if c != nil {
			fmt.Fprintf(w, "dnsproxy_queries_total{%s} %d\n", k, c.Load())
		}
	}

	fmt.Fprintln(w, "# HELP dnsproxy_upstream_errors_total Upstream query errors by protocol and reason.")
	fmt.Fprintln(w, "# TYPE dnsproxy_upstream_errors_total counter")
	for _, k := range eKeys {
		r.mu.RLock()
		c := r.upErrors[k]
		r.mu.RUnlock()
		if c != nil {
			fmt.Fprintf(w, "dnsproxy_upstream_errors_total{%s} %d\n", k, c.Load())
		}
	}

	fmt.Fprintln(w, "# HELP dnsproxy_pollution_events_total Anti-pollution detections by reason and action.")
	fmt.Fprintln(w, "# TYPE dnsproxy_pollution_events_total counter")
	for _, k := range pKeys {
		r.mu.RLock()
		c := r.pollution[k]
		r.mu.RUnlock()
		if c != nil {
			fmt.Fprintf(w, "dnsproxy_pollution_events_total{%s} %d\n", k, c.Load())
		}
	}

	fmt.Fprintln(w, "# HELP dnsproxy_query_duration_seconds DNS query latency histogram.")
	fmt.Fprintln(w, "# TYPE dnsproxy_query_duration_seconds histogram")
	for i, bound := range durationBuckets {
		fmt.Fprintf(w, "dnsproxy_query_duration_seconds_bucket{le=\"%.3f\"} %d\n", bound, r.buckets[i].Load())
	}
	count := r.durCount.Load()
	fmt.Fprintf(w, "dnsproxy_query_duration_seconds_bucket{le=\"+Inf\"} %d\n", count)
	fmt.Fprintf(w, "dnsproxy_query_duration_seconds_sum %.6f\n", float64(r.durSumNS.Load())/1e9)
	fmt.Fprintf(w, "dnsproxy_query_duration_seconds_count %d\n", count)
}
