package web

import (
	"context"
	"crypto/subtle"
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"dnsPorxy/internal/config"
	"dnsPorxy/internal/dns"
	"dnsPorxy/internal/metrics"
	"dnsPorxy/internal/querylog"
	"dnsPorxy/internal/utils"
)

const (
	maxJSONBodyBytes = 1 << 20 // 1 MiB
	secretSentinel   = "********"
)

//go:embed admin.html
var adminFS embed.FS

// RestartOutcome 管理端「重启服务」的处理结果
type RestartOutcome struct {
	ProcessRestart bool   // 已下发进程级重启：当前连接会断开，页面需等待服务恢复
	WebAddrChanged bool   // Web 监听地址已变更
	WebAddr        string // 变更后的 Web 监听地址（WebAddrChanged 为 true 时有效）
}

// Server Web 管理端服务器
type Server struct {
	store        *config.Store
	logger       *utils.EnhancedLogger
	getHandler   func() *dns.RefactoredHandler  // 获取当前DNS处理器（重启后自动指向新实例）
	getCertStore func() *dns.CertStore          // 获取当前证书存储（nil=证书功能不可用）
	restart      func() (RestartOutcome, error) // 按库中配置重启服务（nil=不支持重启）
	queryLog     *querylog.Store                // 解析日志库（可为 nil 表示不可用）

	webTLS bool // 是否以 HTTPS 服务 Web 管理端（需证书可用，否则回退明文）

	mu     sync.RWMutex
	srv    *http.Server // HTTP 监听（web_addr）
	ln     net.Listener
	tlsSrv *http.Server // HTTPS 监听（web_tls_addr，webTLS 且证书可用时启动）
	tlsLn  net.Listener
}

// NewServer 创建 Web 管理端服务器（qlog 为进程级解析日志库，可为 nil）
func NewServer(store *config.Store, logger *utils.EnhancedLogger, getHandler func() *dns.RefactoredHandler, getCertStore func() *dns.CertStore, restart func() (RestartOutcome, error), qlog *querylog.Store) *Server {
	s := &Server{
		store:        store,
		logger:       logger,
		getHandler:   getHandler,
		getCertStore: getCertStore,
		restart:      restart,
		queryLog:     qlog,
	}

	mux := http.NewServeMux()
	// 探针端点（免鉴权）
	mux.HandleFunc("GET /healthz", s.handleHealthz)
	mux.HandleFunc("GET /readyz", s.handleReadyz)
	mux.HandleFunc("GET /metrics", s.withAdminAuth(s.handleMetrics))

	mux.HandleFunc("GET /{$}", s.handleIndex)
	mux.HandleFunc("GET /api/config", s.withAdminAuth(s.handleGetConfig))
	mux.HandleFunc("PUT /api/config", s.withAdminAuth(s.withCSRF(s.withJSONContentType(s.handlePutConfig))))
	mux.HandleFunc("POST /api/restart", s.withAdminAuth(s.withCSRF(s.handleRestart)))
	mux.HandleFunc("POST /api/lists/{index}/refresh", s.withAdminAuth(s.withCSRF(s.handleRefreshSplitList)))
	mux.HandleFunc("GET /api/logs", s.withAdminAuth(s.handleQueryLogs))
	mux.HandleFunc("GET /api/logs/stats", s.withAdminAuth(s.handleQueryLogStats))
	mux.HandleFunc("GET /api/overrides", s.withAdminAuth(s.handleListOverrides))
	mux.HandleFunc("POST /api/overrides", s.withAdminAuth(s.withCSRF(s.withJSONContentType(s.handleAddOverride))))
	mux.HandleFunc("PUT /api/overrides/{id}", s.withAdminAuth(s.withCSRF(s.withJSONContentType(s.handleUpdateOverride))))
	mux.HandleFunc("DELETE /api/overrides/{id}", s.withAdminAuth(s.withCSRF(s.handleDeleteOverride)))

	// 证书管理 API（webhook 部署自带 token 鉴权，不走管理端 CSRF）
	mux.HandleFunc("GET /api/certs", s.withAdminAuth(s.handleListCerts))
	mux.HandleFunc("POST /api/certs", s.withAdminAuth(s.withCSRF(s.handleUploadCert)))
	mux.HandleFunc("DELETE /api/certs/{name}", s.withAdminAuth(s.withCSRF(s.handleDeleteCert)))
	mux.HandleFunc("POST /api/certs/reload", s.withAdminAuth(s.withCSRF(s.handleReloadCerts)))
	mux.HandleFunc("GET /api/certs/deploy-config", s.withAdminAuth(s.handleCertDeployConfig))
	mux.HandleFunc("POST /api/certs/deploy", s.handleCertDeploy)

	s.srv = newHardenedHTTPServer(mux)
	s.tlsSrv = newHardenedHTTPServer(mux)
	return s
}

func newHardenedHTTPServer(handler http.Handler) *http.Server {
	return &http.Server{
		Handler:           handler,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       120 * time.Second,
		MaxHeaderBytes:    1 << 20,
	}
}

func (s *Server) activeAuthToken() string {
	if env := strings.TrimSpace(os.Getenv("DNSPROXY_WEB_TOKEN")); env != "" {
		return env
	}
	if s.store == nil {
		return ""
	}
	cfg, err := s.store.LoadConfig()
	if err != nil || cfg == nil {
		return ""
	}
	return strings.TrimSpace(cfg.WebAuthToken)
}

func (s *Server) withAdminAuth(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		expected := s.activeAuthToken()
		if expected == "" {
			next(w, r)
			return
		}
		got := ""
		if auth := r.Header.Get("Authorization"); strings.HasPrefix(auth, "Bearer ") {
			got = strings.TrimSpace(strings.TrimPrefix(auth, "Bearer "))
		} else if hdr := strings.TrimSpace(r.Header.Get("X-Auth-Token")); hdr != "" {
			got = hdr
		} else if c, err := r.Cookie("dnsproxy_auth"); err == nil {
			got = strings.TrimSpace(c.Value)
		}
		if subtle.ConstantTimeCompare([]byte(got), []byte(expected)) != 1 {
			w.Header().Set("WWW-Authenticate", `Bearer realm="dnsproxy-admin"`)
			writeError(w, http.StatusUnauthorized, fmt.Errorf("未授权：请提供有效的管理端访问令牌"))
			return
		}
		next(w, r)
	}
}

func (s *Server) withCSRF(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if secFetch := strings.ToLower(strings.TrimSpace(r.Header.Get("Sec-Fetch-Site"))); secFetch == "cross-site" {
			writeError(w, http.StatusForbidden, fmt.Errorf("拒绝跨站请求"))
			return
		}
		if origin := strings.TrimSpace(r.Header.Get("Origin")); origin != "" {
			u, err := url.Parse(origin)
			if err != nil || u.Host == "" || !strings.EqualFold(u.Host, r.Host) {
				writeError(w, http.StatusForbidden, fmt.Errorf("拒绝非同源请求"))
				return
			}
		}
		next(w, r)
	}
}

func (s *Server) withJSONContentType(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		ct := strings.ToLower(strings.TrimSpace(r.Header.Get("Content-Type")))
		if ct != "" && !strings.HasPrefix(ct, "application/json") {
			writeError(w, http.StatusUnsupportedMediaType, fmt.Errorf("Content-Type 必须为 application/json"))
			return
		}
		next(w, r)
	}
}

func (s *Server) handleHealthz(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]interface{}{"status": "ok"})
}

func (s *Server) handleReadyz(w http.ResponseWriter, r *http.Request) {
	if s.getHandler == nil || s.getHandler() == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]interface{}{"status": "not_ready", "reason": "dns_handler_nil"})
		return
	}
	if s.store != nil {
		if _, err := s.store.LoadConfig(); err != nil {
			writeJSON(w, http.StatusServiceUnavailable, map[string]interface{}{"status": "not_ready", "reason": "config_store_error"})
			return
		}
	}
	writeJSON(w, http.StatusOK, map[string]interface{}{"status": "ready"})
}

func (s *Server) handleMetrics(w http.ResponseWriter, r *http.Request) {
	var cacheSnap metrics.CacheSnapshot
	if s.getHandler != nil {
		if h := s.getHandler(); h != nil && h.GetCacheManager() != nil {
			if st := h.GetCacheManager().GetStats(false); st != nil {
				cacheSnap.Entries = st.Size
				cacheSnap.MemoryBytes = int64(st.Size) * 376
			}
		}
	}
	var qlogDropped int64
	if s.queryLog != nil {
		if d, ok := s.queryLog.Stats()["dropped"].(int64); ok {
			qlogDropped = d
		}
	}
	w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
	metrics.Default.WritePrometheus(w, cacheSnap, qlogDropped)
}

// SetWebTLS 设置是否以 HTTPS 服务 Web 管理端。启用后若证书存储不可用或无证书，
// Start 时自动回退明文 HTTP，避免管理端整体不可用。
func (s *Server) SetWebTLS(enabled bool) { s.webTLS = enabled }

// Start 监听 HTTP 地址并在后台运行。若启用了 WebTLS 且证书可用，则额外监听
// tlsAddr 提供 HTTPS；HTTPS 未启动（证书缺失/端口冲突）仅告警，不影响 HTTP。
func (s *Server) Start(httpAddr, tlsAddr string) error {
	ln, err := net.Listen("tcp", httpAddr)
	if err != nil {
		return fmt.Errorf("Web管理端HTTP监听失败: %w", err)
	}
	s.mu.Lock()
	s.ln = ln
	s.mu.Unlock()

	go func() {
		serveErr := s.srv.Serve(ln)
		if serveErr != nil && serveErr != http.ErrServerClosed {
			s.logger.Error("❌ [Web管理端HTTP运行失败] ", map[string]interface{}{
				"rule":  "WEB_SERVER_FAILED",
				"error": serveErr.Error(),
			})
		}
	}()

	s.logger.Info("🌐 [Web管理端已启动] ", map[string]interface{}{
		"rule": "WEB_SERVER_START",
		"addr": ln.Addr().String(),
	})

	// HTTPS 监听（可选）：WebTLS 已开启但证书不可用时跳过，绝不令 HTTP 受影响
	if s.webTLS {
		var certStore *dns.CertStore
		if s.getCertStore != nil {
			certStore = s.getCertStore()
		}
		switch {
		case certStore == nil:
			s.logger.Warn("⚠️ [Web管理端HTTPS未开启] 已开启WebTLS但证书存储不可用，跳过HTTPS", map[string]interface{}{
				"rule": "WEB_TLS_FALLBACK",
			})
		case len(certStore.Records()) == 0:
			s.logger.Warn("⚠️ [Web管理端HTTPS未开启] 已开启WebTLS但证书存储中无可用证书，跳过HTTPS", map[string]interface{}{
				"rule": "WEB_TLS_FALLBACK",
			})
		default:
			tlsLn, err := net.Listen("tcp", tlsAddr)
			if err != nil {
				s.logger.Warn("⚠️ [Web管理端HTTPS未开启] HTTPS监听失败，仅提供HTTP", map[string]interface{}{
					"rule":     "WEB_TLS_BIND_FAIL",
					"tls_addr": tlsAddr,
					"error":    err.Error(),
				})
				break
			}
			s.mu.Lock()
			s.tlsLn = tlsLn
			s.mu.Unlock()
			// 复用证书存储的 SNI 选择与热加载（与 DoH 一致），证书交给 GetCertificate 处理
			s.tlsSrv.TLSConfig = certStore.TLSConfig()
			go func() {
				serveErr := s.tlsSrv.ServeTLS(tlsLn, "", "")
				if serveErr != nil && serveErr != http.ErrServerClosed {
					s.logger.Error("❌ [Web管理端HTTPS运行失败] ", map[string]interface{}{
						"rule":     "WEB_TLS_FAILED",
						"tls_addr": tlsAddr,
						"error":    serveErr.Error(),
					})
				}
			}()
			s.logger.Info("🔒 [Web管理端HTTPS已启动] ", map[string]interface{}{
				"rule":     "WEB_TLS_START",
				"tls_addr": tlsLn.Addr().String(),
			})
		}
	}

	return nil
}

// Addr 返回实际监听地址
func (s *Server) Addr() string {
	s.mu.RLock()
	ln := s.ln
	s.mu.RUnlock()
	if ln == nil {
		return ""
	}
	return ln.Addr().String()
}

// Shutdown 优雅关闭 Web 管理端（HTTP 与 HTTPS）
func (s *Server) Shutdown(ctx context.Context) error {
	var tlsErr error
	if s.tlsSrv != nil {
		tlsErr = s.tlsSrv.Shutdown(ctx)
	}
	httpErr := s.srv.Shutdown(ctx)
	s.mu.Lock()
	if s.tlsLn != nil && tlsErr != nil {
		_ = s.tlsLn.Close()
	}
	if s.ln != nil && httpErr != nil {
		_ = s.ln.Close()
	}
	s.mu.Unlock()
	if httpErr != nil {
		return httpErr
	}
	return tlsErr
}

// handleIndex 管理页面
func (s *Server) handleIndex(w http.ResponseWriter, r *http.Request) {
	data, err := adminFS.ReadFile("admin.html")
	if err != nil {
		http.Error(w, "页面加载失败", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("X-Frame-Options", "DENY")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Write(data)
}

// handleGetConfig 获取当前配置（敏感令牌脱敏）
func (s *Server) handleGetConfig(w http.ResponseWriter, r *http.Request) {
	cfg, err := s.store.LoadConfig()
	if err != nil {
		writeError(w, http.StatusInternalServerError, err)
		return
	}
	out := cfg.ToJSON()
	if out.WebhookToken != "" {
		out.WebhookToken = secretSentinel
	}
	if out.WebAuthToken != "" {
		out.WebAuthToken = secretSentinel
	}
	writeJSON(w, http.StatusOK, map[string]interface{}{"config": out})
}

// handlePutConfig 保存配置并热更新
func (s *Server) handlePutConfig(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, maxJSONBodyBytes)
	var j config.ConfigJSON
	if err := json.NewDecoder(r.Body).Decode(&j); err != nil {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			writeError(w, http.StatusRequestEntityTooLarge, fmt.Errorf("请求体超出 1MB 上限"))
			return
		}
		writeError(w, http.StatusBadRequest, fmt.Errorf("请求体解析失败: %w", err))
		return
	}

	// 若前端回传的是脱敏占位符，保留库中原有令牌，避免误清空
	if existing, err := s.store.LoadConfig(); err == nil && existing != nil {
		if j.WebhookToken == secretSentinel {
			j.WebhookToken = existing.WebhookToken
		}
		if j.WebAuthToken == secretSentinel {
			j.WebAuthToken = existing.WebAuthToken
		}
	}

	cfg, err := j.ToConfig()
	if err != nil {
		writeError(w, http.StatusBadRequest, err)
		return
	}
	if err := config.ValidateConfig(cfg); err != nil {
		writeError(w, http.StatusBadRequest, err)
		return
	}
	if err := s.store.SaveConfig(cfg); err != nil {
		writeError(w, http.StatusInternalServerError, err)
		return
	}

	// 热更新到运行中的DNS处理器
	restartRequired := false
	h := s.getHandler()
	if h == nil {
		s.logger.Warn("⚠️ DNS处理器不存在，配置已保存，将在下次重启后生效")
		restartRequired = true
	} else {
		restartRequired = h.ApplyConfig(cfg)
	}

	writeJSON(w, http.StatusOK, map[string]interface{}{
		"ok":               true,
		"restart_required": restartRequired,
	})
}

// handleRestart 按配置库中的最新配置重启服务（Web 管理端按钮触发）
func (s *Server) handleRestart(w http.ResponseWriter, r *http.Request) {
	if s.restart == nil {
		writeError(w, http.StatusInternalServerError, fmt.Errorf("当前运行模式不支持重启"))
		return
	}

	out, err := s.restart()
	if err != nil {
		writeError(w, http.StatusInternalServerError, err)
		return
	}

	s.logger.Warn("🔄 [Web管理端已下发重启] ", map[string]interface{}{
		"rule":             "WEB_RESTART_ACCEPTED",
		"process_restart":  out.ProcessRestart,
		"web_addr_changed": out.WebAddrChanged,
	})
	writeJSON(w, http.StatusOK, map[string]interface{}{
		"ok":               true,
		"process_restart":  out.ProcessRestart,
		"web_addr_changed": out.WebAddrChanged,
		"web_addr":         out.WebAddr,
	})
}

// handleRefreshSplitList 手动更新单条分流列表：按已保存的 domain_url 重新下载并热加载规则
// 路径参数 index 为分流列表序号（与 Web 端数组顺序一致）
func (s *Server) handleRefreshSplitList(w http.ResponseWriter, r *http.Request) {
	idx, err := strconv.Atoi(r.PathValue("index"))
	if err != nil || idx < 0 {
		writeError(w, http.StatusBadRequest, fmt.Errorf("分流列表序号无效"))
		return
	}

	cfg, err := s.store.LoadConfig()
	if err != nil {
		writeError(w, http.StatusInternalServerError, err)
		return
	}
	if idx >= len(cfg.SplitLists) {
		writeError(w, http.StatusBadRequest, fmt.Errorf("分流列表不存在: index=%d", idx))
		return
	}
	list := cfg.SplitLists[idx]
	if list.DomainURL == "" {
		writeError(w, http.StatusBadRequest, fmt.Errorf("列表 %q 未配置域名列表 URL，无法手动更新", list.Name))
		return
	}

	h := s.getHandler()
	if h == nil {
		writeError(w, http.StatusInternalServerError, fmt.Errorf("DNS 处理器不可用"))
		return
	}

	count, err := h.RefreshSplitList(idx)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err)
		return
	}

	s.logger.Info("🔄 [Web管理端手动更新分流列表] ", map[string]interface{}{
		"rule":  "WEB_SPLIT_LIST_REFRESHED",
		"list":  list.Name,
		"url":   list.DomainURL,
		"rules": count,
	})
	writeJSON(w, http.StatusOK, map[string]interface{}{
		"ok":    true,
		"list":  list.Name,
		"url":   list.DomainURL,
		"rules": count,
	})
}

// handleQueryLogs 按条件分页查询解析日志
// 参数：q（关键字）、action（来源路径）、qtype、client（精确 IP/CIDR）、protocol（接入协议）、
// source_kind（来源类型）、via（接入方式）、start/end（Unix 秒或本地时间）、limit、offset
func (s *Server) handleQueryLogs(w http.ResponseWriter, r *http.Request) {
	if s.queryLog == nil {
		writeError(w, http.StatusInternalServerError, fmt.Errorf("解析日志库不可用"))
		return
	}

	q := r.URL.Query()
	f, err := parseLogFilter(q)
	if err != nil {
		writeError(w, http.StatusBadRequest, err)
		return
	}
	f.Limit = parsePositiveInt(q.Get("limit"), 100)
	f.Offset = parsePositiveInt(q.Get("offset"), 0)

	logs, total, err := s.queryLog.Query(f)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]interface{}{
		"logs":   logs,
		"total":  total,
		"limit":  f.Limit,
		"offset": f.Offset,
		"stats":  s.queryLog.Stats(),
	})
}

// handleQueryLogStats 解析日志聚合统计（窗口默认保留期内全部记录，不设条数上限）
// 参数：与日志页同口径的来源筛选条件（q/action/qtype/client/protocol/source_kind/via/start/end），
// top（Top 域名与 Top 客户端来源条数，默认 20，上限 100）
func (s *Server) handleQueryLogStats(w http.ResponseWriter, r *http.Request) {
	if s.queryLog == nil {
		writeError(w, http.StatusInternalServerError, fmt.Errorf("解析日志库不可用"))
		return
	}

	q := r.URL.Query()
	f, err := parseLogFilter(q)
	if err != nil {
		writeError(w, http.StatusBadRequest, err)
		return
	}

	summary, err := s.queryLog.Summary(f, parsePositiveInt(q.Get("top"), 0), s.resolveTimeoutMS())
	if err != nil {
		writeError(w, http.StatusInternalServerError, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]interface{}{
		"summary": summary,
		"stats":   s.queryLog.Stats(),
	})
}

// parseLogFilter 解析日志页与统计页共用的筛选条件（两页口径一致）
func parseLogFilter(v url.Values) (querylog.Filter, error) {
	f := querylog.Filter{
		Keyword:    strings.TrimSpace(v.Get("q")),
		Action:     strings.TrimSpace(v.Get("action")),
		QType:      strings.ToUpper(strings.TrimSpace(v.Get("qtype"))),
		Client:     strings.TrimSpace(v.Get("client")),
		Protocol:   normalizeProtocol(v.Get("protocol")),
		SourceKind: strings.ToLower(strings.TrimSpace(v.Get("source_kind"))),
		Via:        strings.ToLower(strings.TrimSpace(v.Get("via"))),
		ClientISP:  strings.ToLower(strings.TrimSpace(v.Get("client_isp"))),
		Anomaly:    strings.ToLower(strings.TrimSpace(v.Get("anomaly"))),
	}
	if err := validateClientFilter(f.Client); err != nil {
		return f, err
	}
	var err error
	if f.Start, err = parseTimeParam(v.Get("start")); err != nil {
		return f, fmt.Errorf("start 参数无效: %w", err)
	}
	if f.End, err = parseTimeParam(v.Get("end")); err != nil {
		return f, fmt.Errorf("end 参数无效: %w", err)
	}
	return f, nil
}

// normalizeProtocol 归一化接入协议取值（大小写不敏感），无法识别时原样返回
func normalizeProtocol(s string) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return ""
	}
	for _, p := range []string{querylog.ProtoUDP, querylog.ProtoTCP, querylog.ProtoDoT, querylog.ProtoDoH, querylog.ProtoDoH3} {
		if strings.EqualFold(s, p) {
			return p
		}
	}
	return s
}

// validateClientFilter 校验客户端筛选：空串不限；否则必须是合法 IP 或 CIDR 网段
func validateClientFilter(c string) error {
	if c == "" {
		return nil
	}
	if strings.Contains(c, "/") {
		if _, err := netip.ParsePrefix(c); err != nil {
			return fmt.Errorf("客户端 CIDR 网段无效: %s", c)
		}
		return nil
	}
	if _, err := netip.ParseAddr(c); err != nil {
		return fmt.Errorf("客户端 IP 无效: %s", c)
	}
	return nil
}

// resolveTimeoutMS 统计页「超时」判定阈值（毫秒）：取配置中较宽松的查询超时
// （含现代协议），读不到或未配置时返回 0 表示不判定
func (s *Server) resolveTimeoutMS() int64 {
	cfg, err := s.store.LoadConfig()
	if err != nil {
		return 0
	}
	d := cfg.Timeout
	if cfg.ModernTimeout > d {
		d = cfg.ModernTimeout
	}
	if d <= 0 {
		return 0
	}
	return d.Milliseconds()
}

// parseTimeParam 解析时间参数：空串为 0（不限）；支持 Unix 秒与常见时间写法
func parseTimeParam(s string) (int64, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return 0, nil
	}
	if n, err := strconv.ParseInt(s, 10, 64); err == nil {
		return n, nil
	}
	for _, layout := range []string{time.RFC3339, "2006-01-02T15:04:05", "2006-01-02T15:04", "2006-01-02"} {
		if t, err := time.ParseInLocation(layout, s, time.Local); err == nil {
			return t.Unix(), nil
		}
	}
	return 0, fmt.Errorf("无法识别的时间格式 %q", s)
}

// parsePositiveInt 解析非负整数，空串或非法值返回 fallback
func parsePositiveInt(s string, fallback int) int {
	s = strings.TrimSpace(s)
	if s == "" {
		return fallback
	}
	n, err := strconv.Atoi(s)
	if err != nil || n < 0 {
		return fallback
	}
	return n
}

// handleListOverrides 查询域名篡改记录
func (s *Server) handleListOverrides(w http.ResponseWriter, r *http.Request) {
	list, err := s.store.ListOverrides()
	if err != nil {
		writeError(w, http.StatusInternalServerError, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]interface{}{"overrides": list})
}

// handleAddOverride 新增域名篡改记录
func (s *Server) handleAddOverride(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, maxJSONBodyBytes)
	var o config.Override
	if err := json.NewDecoder(r.Body).Decode(&o); err != nil {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			writeError(w, http.StatusRequestEntityTooLarge, fmt.Errorf("请求体超出 1MB 上限"))
			return
		}
		writeError(w, http.StatusBadRequest, fmt.Errorf("请求体解析失败: %w", err))
		return
	}
	if err := validateOverride(&o); err != nil {
		writeError(w, http.StatusBadRequest, err)
		return
	}
	id, err := s.store.AddOverride(&o)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err)
		return
	}
	o.ID = id

	if err := s.reloadOverrides(); err != nil {
		writeError(w, http.StatusInternalServerError, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]interface{}{"ok": true, "override": o})
}

// handleUpdateOverride 更新域名篡改记录
func (s *Server) handleUpdateOverride(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, maxJSONBodyBytes)
	var o config.Override
	if err := json.NewDecoder(r.Body).Decode(&o); err != nil {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			writeError(w, http.StatusRequestEntityTooLarge, fmt.Errorf("请求体超出 1MB 上限"))
			return
		}
		writeError(w, http.StatusBadRequest, fmt.Errorf("请求体解析失败: %w", err))
		return
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeError(w, http.StatusBadRequest, fmt.Errorf("无效的ID"))
		return
	}
	o.ID = id

	if err := validateOverride(&o); err != nil {
		writeError(w, http.StatusBadRequest, err)
		return
	}
	if err := s.store.UpdateOverride(&o); err != nil {
		writeError(w, http.StatusInternalServerError, err)
		return
	}

	if err := s.reloadOverrides(); err != nil {
		writeError(w, http.StatusInternalServerError, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]interface{}{"ok": true, "override": o})
}

// handleDeleteOverride 删除域名篡改记录
func (s *Server) handleDeleteOverride(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeError(w, http.StatusBadRequest, fmt.Errorf("无效的ID"))
		return
	}
	if err := s.store.DeleteOverride(id); err != nil {
		writeError(w, http.StatusInternalServerError, err)
		return
	}

	if err := s.reloadOverrides(); err != nil {
		writeError(w, http.StatusInternalServerError, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]interface{}{"ok": true})
}

// reloadOverrides 从数据库重新加载篡改规则到DNS处理器
func (s *Server) reloadOverrides() error {
	list, err := s.store.ListOverrides()
	if err != nil {
		return err
	}
	h := s.getHandler()
	if h == nil {
		return fmt.Errorf("DNS处理器不存在，规则已保存，将在下次重启后生效")
	}
	h.LoadOverrides(list)
	return nil
}

// validateOverride 校验篡改记录
func validateOverride(o *config.Override) error {
	o.Domain = strings.TrimSpace(o.Domain)
	o.QType = strings.ToUpper(strings.TrimSpace(o.QType))
	o.Value = strings.TrimSpace(o.Value)

	if o.Domain == "" {
		return fmt.Errorf("域名不能为空")
	}

	switch o.QType {
	case "A":
		if net.ParseIP(o.Value).To4() == nil {
			return fmt.Errorf("A记录值必须是合法IPv4地址: %s", o.Value)
		}
	case "AAAA":
		ip := net.ParseIP(o.Value)
		if ip == nil || ip.To4() != nil {
			return fmt.Errorf("AAAA记录值必须是合法IPv6地址: %s", o.Value)
		}
	case "CNAME":
		if o.Value == "" || strings.ContainsAny(o.Value, " \t") {
			return fmt.Errorf("CNAME记录值必须是合法域名: %s", o.Value)
		}
	default:
		return fmt.Errorf("不支持的记录类型: %s（仅支持 A/AAAA/CNAME）", o.QType)
	}
	return nil
}

func writeJSON(w http.ResponseWriter, status int, v interface{}) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(v)
}

func writeError(w http.ResponseWriter, status int, err error) {
	writeJSON(w, status, map[string]interface{}{"error": err.Error()})
}
