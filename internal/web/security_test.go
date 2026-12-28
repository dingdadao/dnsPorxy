package web

import (
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"dnsPorxy/internal/config"
	"dnsPorxy/internal/dns"
	"dnsPorxy/internal/utils"
)

func TestWebSecurityMiddlewareAndProbes(t *testing.T) {
	dir := t.TempDir()
	store, err := config.OpenStore(filepath.Join(dir, "config.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer store.Close()

	cfg := config.DefaultConfig()
	cfg.WebAuthToken = "top-secret-token"
	cfg.WebhookToken = "hook-secret"
	if err := store.SaveConfig(cfg); err != nil {
		t.Fatalf("save config: %v", err)
	}

	logger := utils.NewEnhancedLogger("error", "test-web", false)
	srv := NewServer(store, logger, func() *dns.RefactoredHandler { return nil }, func() *dns.CertStore { return nil }, nil, nil)

	// /healthz is unauthenticated 200
	req := httptest.NewRequest(http.MethodGet, "/healthz", nil)
	rec := httptest.NewRecorder()
	srv.srv.Handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected /healthz 200, got %d", rec.Code)
	}

	// /readyz returns 503 when DNS handler is nil
	req = httptest.NewRequest(http.MethodGet, "/readyz", nil)
	rec = httptest.NewRecorder()
	srv.srv.Handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("expected /readyz 503, got %d", rec.Code)
	}

	// /api/config without token -> 401
	req = httptest.NewRequest(http.MethodGet, "/api/config", nil)
	rec = httptest.NewRecorder()
	srv.srv.Handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected /api/config 401 without token, got %d", rec.Code)
	}

	// /api/config with token -> 200 and secrets redacted
	req = httptest.NewRequest(http.MethodGet, "/api/config", nil)
	req.Header.Set("Authorization", "Bearer top-secret-token")
	rec = httptest.NewRecorder()
	srv.srv.Handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected /api/config 200 with token, got %d", rec.Code)
	}
	if strings.Contains(rec.Body.String(), "top-secret-token") || strings.Contains(rec.Body.String(), "hook-secret") {
		t.Fatalf("secrets leaked in /api/config response: %s", rec.Body.String())
	}

	// /metrics with token -> 200 Prometheus text
	req = httptest.NewRequest(http.MethodGet, "/metrics", nil)
	req.Header.Set("Authorization", "Bearer top-secret-token")
	rec = httptest.NewRecorder()
	srv.srv.Handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "dnsproxy_uptime_seconds") {
		t.Fatalf("unexpected /metrics response: code=%d body=%s", rec.Code, rec.Body.String())
	}

	// Cross-site POST rejected by CSRF guard -> 403
	req = httptest.NewRequest(http.MethodPost, "/api/restart", nil)
	req.Header.Set("Authorization", "Bearer top-secret-token")
	req.Header.Set("Sec-Fetch-Site", "cross-site")
	rec = httptest.NewRecorder()
	srv.srv.Handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected cross-site POST 403, got %d", rec.Code)
	}

	// Path traversal rejected on cert delete -> 400
	req = httptest.NewRequest(http.MethodDelete, "/api/certs/..evil", nil)
	req.Header.Set("Authorization", "Bearer top-secret-token")
	rec = httptest.NewRecorder()
	srv.srv.Handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest && rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("expected cert traversal rejected, got %d", rec.Code)
	}
}
