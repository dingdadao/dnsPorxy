package dns

import (
	"context"
	"crypto/tls"
	"net"
	"net/http"
	"sync"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
)

// DoH3ConnPool DoH3 连接池：HTTP/3 原生多路复用，每个上游复用单个 *http.Client/*http3.Transport，
// 避免并发淘汰误关正在使用的 QUIC 连接与无谓断开空闲连接。
type DoH3ConnPool struct {
	mu        sync.RWMutex
	clients   map[string]*http.Client
	timeout   time.Duration
	bootstrap *BootstrapResolver

	metrics struct {
		TotalClientsCreated int64
		TotalClientsClosed  int64
		TotalClientsUsed    int64
	}
}

// NewDoH3ConnPool 创建新的 DoH3 连接池
func NewDoH3ConnPool() *DoH3ConnPool {
	return &DoH3ConnPool{
		clients: make(map[string]*http.Client),
		timeout: 90 * time.Second,
	}
}

// SetBootstrap 注入独立 BootstrapResolver（变更时关闭旧 QUIC Transport 以便按新 IP 建连）
func (p *DoH3ConnPool) SetBootstrap(b *BootstrapResolver) {
	p.mu.Lock()
	p.bootstrap = b
	old := p.clients
	p.clients = make(map[string]*http.Client)
	p.mu.Unlock()
	for _, client := range old {
		if tr, ok := client.Transport.(*http3.Transport); ok {
			_ = tr.Close()
		}
	}
}

// GetClient 获取指定上游的共享 DoH3 客户端
func (p *DoH3ConnPool) GetClient(server string) *http.Client {
	p.mu.RLock()
	client, ok := p.clients[server]
	p.mu.RUnlock()
	if ok {
		p.mu.Lock()
		p.metrics.TotalClientsUsed++
		p.mu.Unlock()
		return client
	}

	p.mu.Lock()
	defer p.mu.Unlock()
	if client, ok := p.clients[server]; ok {
		p.metrics.TotalClientsUsed++
		return client
	}

	tr := &http3.Transport{
		TLSClientConfig: &tls.Config{
			MinVersion: tls.VersionTLS13,
		},
		QUICConfig: &quic.Config{
			MaxIdleTimeout:  3 * time.Minute,
			KeepAlivePeriod: 30 * time.Second,
		},
		DisableCompression: true,
	}
	if b := p.bootstrap; b != nil {
		tr.Dial = func(ctx context.Context, addr string, tlsCfg *tls.Config, cfg *quic.Config) (*quic.Conn, error) {
			host, port, err := net.SplitHostPort(addr)
			if err != nil || net.ParseIP(host) != nil {
				return quic.DialAddrEarly(ctx, addr, tlsCfg, cfg)
			}
			ips, lerr := b.LookupHost(ctx, host)
			if lerr != nil || len(ips) == 0 {
				return quic.DialAddrEarly(ctx, addr, tlsCfg, cfg)
			}
			if tlsCfg != nil && tlsCfg.ServerName == "" {
				tlsCfg = tlsCfg.Clone()
				tlsCfg.ServerName = host
			}
			var firstErr error
			for _, ip := range ips {
				conn, derr := quic.DialAddrEarly(ctx, net.JoinHostPort(ip, port), tlsCfg, cfg)
				if derr == nil {
					return conn, nil
				}
				if firstErr == nil {
					firstErr = derr
				}
			}
			return nil, firstErr
		}
	}
	client = &http.Client{
		Timeout:   p.timeout,
		Transport: tr,
	}
	p.clients[server] = client
	p.metrics.TotalClientsCreated++
	p.metrics.TotalClientsUsed++
	return client
}

// Close 关闭连接池中的所有 Transport（幂等）
func (p *DoH3ConnPool) Close() {
	p.mu.Lock()
	clients := p.clients
	p.clients = make(map[string]*http.Client)
	p.metrics.TotalClientsClosed += int64(len(clients))
	p.mu.Unlock()

	for _, client := range clients {
		if tr, ok := client.Transport.(*http3.Transport); ok {
			_ = tr.Close()
		}
	}
}

// GetMetrics 获取指标
func (p *DoH3ConnPool) GetMetrics() map[string]interface{} {
	p.mu.RLock()
	defer p.mu.RUnlock()
	return map[string]interface{}{
		"total_clients":  len(p.clients),
		"total_created":  p.metrics.TotalClientsCreated,
		"total_closed":   p.metrics.TotalClientsClosed,
		"total_used":     p.metrics.TotalClientsUsed,
		"client_timeout": p.timeout.String(),
		"servers_count":  len(p.clients),
	}
}
