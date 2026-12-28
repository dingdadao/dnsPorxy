package source

import (
	"net/netip"
	"testing"
)

func TestInsertPrefixIPv4MappedNoPanic(t *testing.T) {
	s := &snapshot{v4: newTrie(), v6: newTrie()}
	// Valid IPv4-mapped IPv6 prefix (/120 -> /24)
	insertPrefix(s, netip.MustParsePrefix("::ffff:192.0.2.0/120"), ISPTelecom)
	if isp, ok := s.v4.matchLongest(netip.MustParseAddr("192.0.2.42").AsSlice()); !ok || isp != ISPTelecom {
		t.Fatalf("expected mapped prefix to match 192.0.2.42 as telecom, got (%q, %v)", isp, ok)
	}
	// Invalid prefix length <96 must be ignored without panicking
	insertPrefix(s, netip.MustParsePrefix("::ffff:0.0.0.0/80"), ISPCMCC)
}
