package dns

import (
	"net/netip"
	"testing"

	"dnsPorxy/internal/config"

	mdns "github.com/miekg/dns"
)

func TestInboundGuardACLRateLimitAndANY(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.AllowACLs = []string{"10.0.0.0/24", "2001:db8::1"}
	cfg.RateLimit = config.RateLimitConfig{
		Enabled:        true,
		QPSPerIP:       1,
		BurstPerIP:     2,
		Slip:           2,
		BlockANY:       true,
		MaxUDPRespSize: 1232,
	}
	g := NewInboundGuard(cfg)

	// ACL checks
	if got := g.Check(netip.MustParseAddr("1.2.3.4"), mdns.TypeA); got != GuardRefuse {
		t.Fatalf("expected non-ACL IP to be refused, got %v", got)
	}
	if got := g.Check(netip.MustParseAddr("::ffff:10.0.0.5"), mdns.TypeA); got != GuardAllow {
		t.Fatalf("expected IPv4-mapped ACL IP to be allowed, got %v", got)
	}

	// ANY blocking
	if got := g.Check(netip.MustParseAddr("10.0.0.5"), mdns.TypeANY); got != GuardNotImp {
		t.Fatalf("expected ANY query to return NOTIMP, got %v", got)
	}

	// Rate limit (burst=2, already consumed 1 above)
	if got := g.Check(netip.MustParseAddr("10.0.0.5"), mdns.TypeA); got != GuardAllow {
		t.Fatalf("expected 2nd token to be allowed, got %v", got)
	}
	if got := g.Check(netip.MustParseAddr("10.0.0.5"), mdns.TypeA); got != GuardDrop {
		t.Fatalf("expected 1st over-limit query to drop, got %v", got)
	}
	if got := g.Check(netip.MustParseAddr("10.0.0.5"), mdns.TypeA); got != GuardSlipTC {
		t.Fatalf("expected 2nd over-limit query to slip TC=1, got %v", got)
	}
	if g.MaxUDPRespSize() != 1232 {
		t.Fatalf("expected max UDP size 1232, got %d", g.MaxUDPRespSize())
	}
}
