package dns

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"sync"
	"time"

	"dnsPorxy/internal/querylog"
	"dnsPorxy/internal/utils"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
)

// DoH3Server DNS over HTTPS/3 入站服务器（QUIC/HTTP3）
type DoH3Server struct {
	addr      string
	path      string
	certStore *CertStore
	handler   *RefactoredHandler
	logger    *utils.EnhancedLogger

	quicMaxIdle   time.Duration
	quicKeepAlive time.Duration
	allow0RTT     bool

	server  *http3.Server
	conn    net.PacketConn
	mu      sync.RWMutex
	running bool
	ctx     context.Context
	cancel  context.CancelFunc
}

// NewDoH3Server 创建 DoH3 服务器
func NewDoH3Server(addr, path string, certStore *CertStore, handler *RefactoredHandler, logger *utils.EnhancedLogger) *DoH3Server {
	if path == "" {
		path = "/dns-query"
	}
	ctx, cancel := context.WithCancel(context.Background())
	return &DoH3Server{
		addr:          addr,
		path:          path,
		certStore:     certStore,
		handler:       handler,
		logger:        logger,
		quicMaxIdle:   3 * time.Minute,
		quicKeepAlive: 30 * time.Second,
		ctx:           ctx,
		cancel:        cancel,
	}
}

// SetQUICOptions 应用配置文件中的 QUIC 调优参数（Start 前调用）
func (s *DoH3Server) SetQUICOptions(maxIdle, keepAlive time.Duration, allow0RTT bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if maxIdle > 0 {
		s.quicMaxIdle = maxIdle
	}
	if keepAlive > 0 {
		s.quicKeepAlive = keepAlive
	}
	s.allow0RTT = allow0RTT
}

// Start 启动 DoH3 服务（QUIC/HTTP3）
func (s *DoH3Server) Start() error {
	s.mu.Lock()
	if s.running {
		s.mu.Unlock()
		return fmt.Errorf("DoH3 server already running")
	}

	conf := s.certStore.TLSConfig()
	if conf == nil {
		s.mu.Unlock()
		return fmt.Errorf("TLS 配置未就绪")
	}

	// 监听 UDP 端口；QUIC 目前仅支持 UDP
	conn, err := net.ListenPacket("udp", s.addr)
	if err != nil {
		s.cancel()
		s.mu.Unlock()
		return fmt.Errorf("监听 DoH3 端口失败: %w", err)
	}
	s.conn = conn

	// 使用 ServeMux 严格限定 doh_path，避免在任意路径上响应 DNS 查询
	mux := http.NewServeMux()
	handler := newDoHHandler(s.path, "", querylog.ProtoDoH3, s.handler)
	mux.Handle("GET "+s.path, handler)
	mux.Handle("POST "+s.path, handler)

	srv := &http3.Server{
		Addr:      s.addr,
		Handler:   mux,
		TLSConfig: conf,
		QUICConfig: &quic.Config{
			MaxIdleTimeout:  s.quicMaxIdle,
			KeepAlivePeriod: s.quicKeepAlive,
			Allow0RTT:       s.allow0RTT,
		},
		IdleTimeout: s.quicMaxIdle,
	}
	s.server = srv
	s.running = true
	s.mu.Unlock()

	s.logger.Info("🚀 [DoH3 服务器启动] ", map[string]interface{}{
		"rule":           "DOH3_SERVER_START",
		"addr":           s.addr,
		"path":           s.path,
		"quic_max_idle":  s.quicMaxIdle.String(),
		"quic_keepalive": s.quicKeepAlive.String(),
		"allow_0rtt":     s.allow0RTT,
	})

	go func() {
		// Serve 在 srv.Close/Shutdown 时返回，不会关闭外部传入的 PacketConn
		err := srv.Serve(conn)
		s.mu.Lock()
		wasStopping := !s.running
		s.running = false
		s.mu.Unlock()
		if err != nil && err != http.ErrServerClosed && !wasStopping {
			s.logger.Error("❌ [DoH3 服务器运行失败] ", map[string]interface{}{
				"rule":  "DOH3_SERVER_FAILED",
				"error": err.Error(),
			})
		}
	}()

	return nil
}

// Stop 停止 DoH3 服务
func (s *DoH3Server) Stop() {
	s.mu.Lock()
	if !s.running {
		s.mu.Unlock()
		return
	}
	s.running = false
	srv := s.server
	conn := s.conn
	s.mu.Unlock()

	s.logger.Info("🔄 [停止 DoH3 服务器] ", map[string]interface{}{
		"rule": "DOH3_SERVER_STOP",
	})

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if srv != nil {
		_ = srv.Shutdown(ctx)
	}
	if conn != nil {
		_ = conn.Close()
	}

	s.cancel()
	s.logger.Info("✅ [DoH3 服务器已停止] ", map[string]interface{}{
		"rule": "DOH3_SERVER_STOPPED",
	})
}

// IsRunning 返回运行状态
func (s *DoH3Server) IsRunning() bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.running
}

// Addr 返回实际监听的 UDP 地址（未启动时为空）
func (s *DoH3Server) Addr() string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.conn == nil {
		return ""
	}
	return s.conn.LocalAddr().String()
}
