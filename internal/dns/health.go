package dns

import (
	"sort"
	"sync"
	"time"
)

const (
	defaultBreakerFailThreshold = 3
	defaultBreakerBaseCooldown  = 15 * time.Second
	defaultBreakerMaxCooldown   = 60 * time.Second
)

// HealthSnapshot 单台上游或代理节点的健康度快照（供诊断与可观测）
type HealthSnapshot struct {
	Target           string `json:"target"`
	State            string `json:"state"` // closed / open / half_open
	ConsecutiveFails int    `json:"consecutive_fails"`
	EWMAMS           int64  `json:"ewma_ms"`
	TotalSuccess     int64  `json:"total_success"`
	TotalFail        int64  `json:"total_fail"`
	OpenRemainingMS  int64  `json:"open_remaining_ms,omitempty"`
}

type healthEntry struct {
	consecutiveFails int
	openUntil        time.Time
	halfOpenInFlight bool
	ewmaNS           int64
	totalSuccess     int64
	totalFail        int64
}

// UpstreamHealth 轻量级熔断器 + EWMA 延迟追踪器（同时供上游 DNS 与代理池节点复用）。
//   - 连续失败 >= failThreshold 次进入熔断（指数退避 15s → 30s → 60s），避免反复撞死在断网节点上浪费 1~1.5s 超时；
//   - 冷却到期后仅放行 1 个半开探测请求，成功即立即恢复 closed，失败继续退避；
//   - 平滑记录 EWMA 延迟（α=0.25），用于权重随机/代理池选优时向低延迟节点倾斜。
type UpstreamHealth struct {
	mu            sync.Mutex
	entries       map[string]*healthEntry
	failThreshold int
	baseCooldown  time.Duration
	maxCooldown   time.Duration
}

// NewUpstreamHealth 创建默认参数的上游健康追踪器
func NewUpstreamHealth() *UpstreamHealth {
	return &UpstreamHealth{
		entries:       make(map[string]*healthEntry),
		failThreshold: defaultBreakerFailThreshold,
		baseCooldown:  defaultBreakerBaseCooldown,
		maxCooldown:   defaultBreakerMaxCooldown,
	}
}

func (h *UpstreamHealth) entryLocked(key string) *healthEntry {
	e, ok := h.entries[key]
	if !ok {
		e = &healthEntry{}
		h.entries[key] = e
	}
	return e
}

// Allow 判断当前是否应放行该节点：
//   - closed → (true, false)
//   - open 且未到冷却期 → (false, false)
//   - open 且冷却期已过 → 仅放行单个半开探测请求 (true, true)，其余并发请求继续跳过防惊群
func (h *UpstreamHealth) Allow(key string) (allowed bool, isProbe bool) {
	if h == nil || key == "" {
		return true, false
	}
	now := time.Now()
	h.mu.Lock()
	defer h.mu.Unlock()
	e, ok := h.entries[key]
	if !ok || e.openUntil.IsZero() {
		return true, false
	}
	if now.Before(e.openUntil) {
		return false, false
	}
	if e.halfOpenInFlight {
		return false, false
	}
	e.halfOpenInFlight = true
	return true, true
}

// IsOpen 判断节点当前是否处于熔断冷却中（不抢占半开名额，供快速过滤使用）
func (h *UpstreamHealth) IsOpen(key string) bool {
	if h == nil || key == "" {
		return false
	}
	now := time.Now()
	h.mu.Lock()
	defer h.mu.Unlock()
	e, ok := h.entries[key]
	if !ok || e.openUntil.IsZero() {
		return false
	}
	return now.Before(e.openUntil) || e.halfOpenInFlight
}

// RecordSuccess 记录一次成功应答：清除熔断状态并更新 EWMA 延迟
func (h *UpstreamHealth) RecordSuccess(key string, latency time.Duration) {
	if h == nil || key == "" {
		return
	}
	lat := latency.Nanoseconds()
	if lat < 0 {
		lat = 0
	}
	h.mu.Lock()
	e := h.entryLocked(key)
	e.consecutiveFails = 0
	e.openUntil = time.Time{}
	e.halfOpenInFlight = false
	e.totalSuccess++
	if e.ewmaNS == 0 {
		e.ewmaNS = lat
	} else {
		e.ewmaNS = (e.ewmaNS*3 + lat) / 4
	}
	h.mu.Unlock()
}

// RecordFailure 记录一次失败：累计连续失败并在达到阈值后触发指数退避熔断
func (h *UpstreamHealth) RecordFailure(key string) {
	if h == nil || key == "" {
		return
	}
	now := time.Now()
	h.mu.Lock()
	e := h.entryLocked(key)
	e.halfOpenInFlight = false
	e.consecutiveFails++
	e.totalFail++
	if e.consecutiveFails >= h.failThreshold {
		shift := e.consecutiveFails - h.failThreshold
		if shift > 4 {
			shift = 4
		}
		cooldown := h.baseCooldown << uint(shift)
		if cooldown > h.maxCooldown {
			cooldown = h.maxCooldown
		}
		e.openUntil = now.Add(cooldown)
	}
	h.mu.Unlock()
}

// EWMA 返回平滑延迟（未采样时返回 0）
func (h *UpstreamHealth) EWMA(key string) time.Duration {
	if h == nil || key == "" {
		return 0
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if e, ok := h.entries[key]; ok {
		return time.Duration(e.ewmaNS)
	}
	return 0
}

// Snapshot 返回全部已追踪节点的健康状态快照（按目标名排序）
func (h *UpstreamHealth) Snapshot() []HealthSnapshot {
	if h == nil {
		return nil
	}
	now := time.Now()
	h.mu.Lock()
	out := make([]HealthSnapshot, 0, len(h.entries))
	for k, e := range h.entries {
		state := "closed"
		var remMS int64
		if !e.openUntil.IsZero() {
			if now.Before(e.openUntil) {
				state = "open"
				remMS = time.Until(e.openUntil).Milliseconds()
				if remMS < 0 {
					remMS = 0
				}
			} else {
				state = "half_open"
			}
		}
		out = append(out, HealthSnapshot{
			Target:           k,
			State:            state,
			ConsecutiveFails: e.consecutiveFails,
			EWMAMS:           e.ewmaNS / int64(time.Millisecond),
			TotalSuccess:     e.totalSuccess,
			TotalFail:        e.totalFail,
			OpenRemainingMS:  remMS,
		})
	}
	h.mu.Unlock()
	sort.Slice(out, func(i, j int) bool { return out[i].Target < out[j].Target })
	return out
}
