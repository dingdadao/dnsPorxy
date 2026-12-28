package safehttp

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestValidateURLAndBlockedIPs(t *testing.T) {
	if _, err := ValidateURL("ftp://example.com/a", false); err == nil {
		t.Fatal("expected ftp scheme to be rejected")
	}
	if _, err := ValidateURL("http://example.com/a", false); err == nil {
		t.Fatal("expected http scheme to be rejected when AllowHTTP=false")
	}
	if _, err := ValidateURL("https:///nohost", false); err == nil {
		t.Fatal("expected missing host to be rejected")
	}
	if _, err := ValidateURL("http://example.com/a", true); err != nil {
		t.Fatalf("expected http allowed when AllowHTTP=true, got %v", err)
	}

	for _, ip := range []string{"127.0.0.1", "10.0.0.1", "172.16.0.1", "192.168.1.1", "169.254.169.254", "100.64.0.1", "::1", "::ffff:127.0.0.1"} {
		if !isBlockedIP(netip.MustParseAddr(ip)) {
			t.Errorf("expected %s to be blocked", ip)
		}
	}
	for _, ip := range []string{"1.1.1.1", "223.5.5.5", "2400:3200::1"} {
		if isBlockedIP(netip.MustParseAddr(ip)) {
			t.Errorf("expected %s to be allowed", ip)
		}
	}
}

func TestDownloadBlocksLoopbackSSRF(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("1.0.0.0/8\n"))
	}))
	defer ts.Close()

	_, err := FetchBytes(context.Background(), ts.URL, Options{AllowHTTP: true})
	if err == nil {
		t.Fatal("expected loopback SSRF fetch to be blocked")
	}
}

func TestDownloadSizeCapAndContentValidation(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/big":
			_, _ = w.Write([]byte(strings.Repeat("a", 2048)))
		case "/html":
			_, _ = w.Write([]byte("<!DOCTYPE html><html>error</html>"))
		case "/cidr":
			_, _ = w.Write([]byte("# comment\n1.2.3.0/24\n"))
		}
	}))
	defer ts.Close()

	if _, err := FetchBytes(context.Background(), ts.URL+"/big", Options{AllowHTTP: true, AllowPrivateIPs: true, MaxBytes: 100}); err == nil {
		t.Fatal("expected oversized response error")
	}
	if _, err := FetchBytes(context.Background(), ts.URL+"/html", Options{AllowHTTP: true, AllowPrivateIPs: true, Validator: ValidateCIDRList}); err == nil {
		t.Fatal("expected HTML response to be rejected")
	}

	target := filepath.Join(t.TempDir(), "list.txt")
	if err := DownloadToFile(context.Background(), ts.URL+"/cidr", target, Options{AllowHTTP: true, AllowPrivateIPs: true, Validator: ValidateCIDRList}); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	got, err := os.ReadFile(target)
	if err != nil || !strings.Contains(string(got), "1.2.3.0/24") {
		t.Fatalf("unexpected downloaded file content: %q (err=%v)", got, err)
	}
}
