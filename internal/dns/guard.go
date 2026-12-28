package dns

import (
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"dnsPorxy/internal/config"
	"dnsPorxy/internal/metrics"

	"github.com/miekg/dns"
)

// GuardAction describes the inbound guard decision for a DNS request.
type GuardAction int

const (
	GuardAllow GuardAction = iota
	GuardRefuse
	GuardDrop
	GuardSlipTC
	GuardNotImp
)

type guardSnapshot struct {
	aclPrefixes []netip.Prefix
	aclAddrs    map[netip.Addr]struct{}
	hasACL      bool
	rlEnabled   bool
	qps         float64
	burst       float64
	slip        int
	blockANY    bool
	maxUDPSize  int
}

type ipBucket struct {
	tokens   float64
	lastTime time.Time
	drops    uint64
}

// InboundGuard enforces allow_acls, per-IP token-bucket rate limiting (with RRL slip),
// ANY query blocking, and UDP response size clamping.
type InboundGuard struct {
	snap atomic.Pointer[guardSnapshot]

	mu      sync.Mutex
	buckets map[netip.Addr]*ipBucket
	lastGC  time.Time
}

const (
	defaultMaxUDPRespSize = 1232
	maxTrackedIPBuckets   = 65536
)

// NewInboundGuard builds a guard from cfg.
func NewInboundGuard(cfg *config.Config) *InboundGuard {
	g := &InboundGuard{
		buckets: make(map[netip.Addr]*ipBucket),
		lastGC:  time.Now(),
	}
	g.UpdateConfig(cfg)
	return g
}

// UpdateConfig atomically swaps ACL and rate-limit settings on hot reload.
func (g *InboundGuard) UpdateConfig(cfg *config.Config) {
	s := &guardSnapshot{
		aclAddrs:   make(map[netip.Addr]struct{}),
		maxUDPSize: defaultMaxUDPRespSize,
	}
	if cfg != nil {
		for _, item := range cfg.AllowACLs {
			item = strings.TrimSpace(item)
			if item == "" {
				continue
			}
			if strings.Contains(item, "/") {
				if p, err := netip.ParsePrefix(item); err == nil {
					s.aclPrefixes = append(s.aclPrefixes, p.Masked())
					s.hasACL = true
				}
				continue
			}
			if ip, err := netip.ParseAddr(item); err == nil {
				s.aclAddrs[normalizeAddr(ip)] = struct{}{}
				s.hasACL = true
			}
		}
		rl := cfg.RateLimit
		s.rlEnabled = rl.Enabled
		s.qps = float64(rl.QPSPerIP)
		if s.qps <= 0 {
			s.qps = 100
		}
		s.burst = float64(rl.BurstPerIP)
		if s.burst <= 0 {
			s.burst = 200
		}
		s.slip = rl.Slip
		s.blockANY = rl.BlockANY
		if rl.MaxUDPRespSize > 0 {
			s.maxUDPSize = rl.MaxUDPRespSize
		}
	}
	g.snap.Store(s)
}

// MaxUDPRespSize returns the effective UDP response size cap.
func (g *InboundGuard) MaxUDPRespSize() int {
	if g == nil {
		return defaultMaxUDPRespSize
	}
	if s := g.snap.Load(); s != nil && s.maxUDPSize > 0 {
		return s.maxUDPSize
	}
	return defaultMaxUDPRespSize
}

// Check evaluates allow_acls, ANY blocking, and per-IP rate limiting.
func (g *InboundGuard) Check(clientIP netip.Addr, qtype uint16) GuardAction {
	if g == nil {
		return GuardAllow
	}
	s := g.snap.Load()
	if s == nil {
		return GuardAllow
	}

	ip := normalizeAddr(clientIP)
	if s.hasACL && !s.allows(ip) {
		metrics.Default.IncGuardDrop("acl")
		return GuardRefuse
	}

	if s.blockANY && qtype == dns.TypeANY {
		metrics.Default.IncGuardDrop("any")
		return GuardNotImp
	}

	if s.rlEnabled && ip.IsValid() {
		if !g.allowRate(ip, s) {
			metrics.Default.IncGuardDrop("ratelimit")
			if s.slip > 0 {
				g.mu.Lock()
				b := g.buckets[ip]
				var drops uint64
				if b != nil {
					b.drops++
					drops = b.drops
				}
				g.mu.Unlock()
				if drops%uint64(s.slip) == 0 {
					return GuardSlipTC
				}
			}
			return GuardDrop
		}
	}

	return GuardAllow
}

func (s *guardSnapshot) allows(ip netip.Addr) bool {
	if !ip.IsValid() {
		return false
	}
	if _, ok := s.aclAddrs[ip]; ok {
		return true
	}
	for _, p := range s.aclPrefixes {
		if p.Contains(ip) {
			return true
		}
	}
	return false
}

func (g *InboundGuard) allowRate(ip netip.Addr, s *guardSnapshot) bool {
	now := time.Now()
	g.mu.Lock()
	defer g.mu.Unlock()

	if now.Sub(g.lastGC) > time.Minute || len(g.buckets) > maxTrackedIPBuckets {
		cutoff := now.Add(-2 * time.Minute)
		for k, b := range g.buckets {
			if b.lastTime.Before(cutoff) {
				delete(g.buckets, k)
			}
		}
		g.lastGC = now
		// Hard bound against spoofed-IP memory exhaustion
		if len(g.buckets) > maxTrackedIPBuckets {
			for k := range g.buckets {
				delete(g.buckets, k)
				if len(g.buckets) <= maxTrackedIPBuckets/2 {
					break
				}
			}
		}
	}

	b, ok := g.buckets[ip]
	if !ok {
		g.buckets[ip] = &ipBucket{tokens: s.burst - 1, lastTime: now}
		return true
	}
	elapsed := now.Sub(b.lastTime).Seconds()
	b.lastTime = now
	b.tokens += elapsed * s.qps
	if b.tokens > s.burst {
		b.tokens = s.burst
	}
	if b.tokens >= 1 {
		b.tokens -= 1
		return true
	}
	return false
}
