package dns

import (
	"crypto/tls"
	"net/http"
	"sync"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
)

// DoH3ConnPool DoH3 连接池：HTTP/3 原生多路复用，每个上游复用单个 *http.Client/*http3.Transport，
// 避免并发淘汰误关正在使用的 QUIC 连接与无谓断开空闲连接。
type DoH3ConnPool struct {
	mu      sync.RWMutex
	clients map[string]*http.Client
	timeout time.Duration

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

	client = &http.Client{
		Timeout: p.timeout,
		Transport: &http3.Transport{
			TLSClientConfig: &tls.Config{
				MinVersion: tls.VersionTLS13,
			},
			QUICConfig: &quic.Config{
				MaxIdleTimeout:  3 * time.Minute,
				KeepAlivePeriod: 30 * time.Second,
			},
			DisableCompression: true,
		},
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
