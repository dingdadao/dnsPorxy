package dns

import (
	"net/netip"
	"sync"
	"testing"

	"dnsPorxy/internal/config"
	"dnsPorxy/internal/utils"

	mdns "github.com/miekg/dns"
)

func TestValidateCertNameRejectsTraversal(t *testing.T) {
	for _, bad := range []string{"", ".", "..", "../evil", "a/b", `a\b`, ".hidden", "foo..bar"} {
		if err := ValidateCertName(bad); err == nil {
			t.Errorf("expected ValidateCertName(%q) to fail", bad)
		}
	}
	for _, ok := range []string{"example.com", "my-cert_1.0", "wildcard.example.com"} {
		if err := ValidateCertName(ok); err != nil {
			t.Errorf("expected ValidateCertName(%q) to pass, got %v", ok, err)
		}
	}
}

func TestClientGroupMatcherConcurrentReload(t *testing.T) {
	m := NewClientGroupMatcher(nil, nil)
	var wg sync.WaitGroup
	stop := make(chan struct{})
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			ip := netip.MustParseAddr("203.0.113.1")
			for {
				select {
				case <-stop:
					return
				default:
					_ = m.Match(ip)
				}
			}
		}()
	}
	for i := 0; i < 50; i++ {
		m.UpdateGroups([]config.ISPGroup{{ISP: config.ISPGroupTelecom, Enabled: true, FallbackDNS: []string{"udp://223.5.5.5:53"}}}, nil)
		m.SetISPLookup(nil)
	}
	close(stop)
	wg.Wait()
}

func TestDoHMinTTLLargeAndSOA(t *testing.T) {
	m := new(mdns.Msg)
	m.Answer = []mdns.RR{&mdns.A{
		Hdr: mdns.RR_Header{Name: "a.test.", Rrtype: mdns.TypeA, Class: mdns.ClassINET, Ttl: 90000},
		A:   []byte{1, 2, 3, 4},
	}}
	if got := minTTL(m); got != 86400 {
		t.Fatalf("expected TTL >= 86400 clamped to 86400, got %d", got)
	}

	neg := new(mdns.Msg)
	neg.Ns = []mdns.RR{&mdns.SOA{
		Hdr:    mdns.RR_Header{Name: "test.", Rrtype: mdns.TypeSOA, Class: mdns.ClassINET, Ttl: 120},
		Minttl: 60,
	}}
	if got := minTTL(neg); got != 60 {
		t.Fatalf("expected SOA negative TTL 60, got %d", got)
	}
}

func TestYAMLMatcherRegexCommaNotSplit(t *testing.T) {
	m := NewYAMLMatcher(utils.NewEnhancedLogger("error", "test", false))
	m.regexRules = map[string]string{"^[a-z]{1,3}\\.example\\.com$": ""}
	// Without compiling, RuleCount must not count invalid/uncompiled regex entries
	if got := m.RuleCount(); got != 0 {
		t.Fatalf("expected uncompiled regex excluded from RuleCount, got %d", got)
	}
}
