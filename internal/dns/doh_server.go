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
)

// DoHServer DNS over HTTPS 入站服务器（HTTP/1.1 + HTTP/2）
type DoHServer struct {
	addr      string
	path      string
	altSvc    string
	certStore *CertStore
	handler   *RefactoredHandler
	logger    *utils.EnhancedLogger

	server  *http.Server
	ln      net.Listener
	mu      sync.RWMutex
	running bool
	ctx     context.Context
	cancel  context.CancelFunc
}

// NewDoHServer 创建 DoH 服务器
func NewDoHServer(addr, path, altSvc string, certStore *CertStore, handler *RefactoredHandler, logger *utils.EnhancedLogger) *DoHServer {
	if path == "" {
		path = "/dns-query"
	}
	ctx, cancel := context.WithCancel(context.Background())
	return &DoHServer{
		addr:      addr,
		path:      path,
		altSvc:    altSvc,
		certStore: certStore,
		handler:   handler,
		logger:    logger,
		ctx:       ctx,
		cancel:    cancel,
	}
}

// Start 启动 DoH 服务（HTTP/1.1 + HTTP/2）
func (s *DoHServer) Start() error {
	s.mu.Lock()
	if s.running {
		s.mu.Unlock()
		return fmt.Errorf("DoH server already running")
	}

	mux := http.NewServeMux()
	handler := newDoHHandler(s.path, s.altSvc, querylog.ProtoDoH, s.handler)
	mux.Handle("GET "+s.path, handler)
	mux.Handle("POST "+s.path, handler)

	srv := &http.Server{
		Handler:           mux,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       120 * time.Second,
		MaxHeaderBytes:    1 << 20,
	}
	useTLS := false
	if s.certStore != nil {
		conf := s.certStore.TLSConfig()
		if conf == nil {
			s.cancel()
			s.mu.Unlock()
			return fmt.Errorf("TLS 配置未就绪")
		}
		srv.TLSConfig = conf
		useTLS = true
	}

	ln, err := net.Listen("tcp", s.addr)
	if err != nil {
		s.cancel()
		s.mu.Unlock()
		return fmt.Errorf("监听 DoH 端口失败: %w", err)
	}
	s.server = srv
	s.ln = ln
	s.running = true
	s.mu.Unlock()

	s.logger.Info("🚀 [DoH 服务器启动] ", map[string]interface{}{
		"rule": "DOH_SERVER_START",
		"addr": s.addr,
		"path": s.path,
	})

	go func() {
		var err error
		if useTLS {
			err = srv.ServeTLS(ln, "", "")
		} else {
			err = srv.Serve(ln)
		}
		s.mu.Lock()
		wasStopping := !s.running
		s.running = false
		s.mu.Unlock()
		if err != nil && err != http.ErrServerClosed && !wasStopping {
			s.logger.Error("❌ [DoH 服务器运行失败] ", map[string]interface{}{
				"rule":  "DOH_SERVER_FAILED",
				"error": err.Error(),
			})
		}
	}()

	return nil
}

// Stop 停止 DoH 服务
func (s *DoHServer) Stop() {
	s.mu.Lock()
	if !s.running {
		s.mu.Unlock()
		return
	}
	s.running = false
	srv := s.server
	ln := s.ln
	s.mu.Unlock()

	s.logger.Info("🔄 [停止 DoH 服务器] ", map[string]interface{}{
		"rule": "DOH_SERVER_STOP",
	})

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if srv != nil {
		_ = srv.Shutdown(ctx)
	}
	if ln != nil {
		_ = ln.Close()
	}

	s.cancel()
	s.logger.Info("✅ [DoH 服务器已停止] ", map[string]interface{}{
		"rule": "DOH_SERVER_STOPPED",
	})
}

// IsRunning 返回运行状态
func (s *DoHServer) IsRunning() bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.running
}

// Addr 返回实际监听的 TCP 地址（未启动时为空）
func (s *DoHServer) Addr() string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.ln == nil {
		return ""
	}
	return s.ln.Addr().String()
}
