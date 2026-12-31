package dns

import (
	"context"
	"net"
	"net/netip"
	"strings"
	"sync"
	"time"

	"dnsPorxy/internal/config"
)

// BootstrapResolver 专用于解析 DoT/DoH/DoH3 上游主机名的独立解析器，
// 支持静态 host=ip 映射与纯 IP bootstrap DNS 轮询，彻底避免依赖易受污染或自指死锁的宿主机 /etc/resolv.conf。
type BootstrapResolver struct {
	mu      sync.RWMutex
	hosts   map[string][]string // hostname(lower) -> []ip
	servers []string            // host:port list (pure IPs)
}

// NewBootstrapResolver 创建空的 BootstrapResolver
func NewBootstrapResolver() *BootstrapResolver {
	return &BootstrapResolver{
		hosts: make(map[string][]string),
	}
}

// Update 按配置热更新 bootstrap_dns（回退从 upstreams 提取纯 IP 兜底）
func (b *BootstrapResolver) Update(bootstrap []string, fallbackUpstreams []string) {
	hosts := make(map[string][]string)
	var servers []string
	seenSrv := make(map[string]struct{})

	addServer := func(raw string) {
		addr := config.UpstreamDialAddr(raw)
		host, _, err := net.SplitHostPort(addr)
		if err != nil || net.ParseIP(host) == nil {
			return
		}
		if _, dup := seenSrv[addr]; !dup {
			seenSrv[addr] = struct{}{}
			servers = append(servers, addr)
		}
	}

	for _, item := range bootstrap {
		item = strings.TrimSpace(item)
		if item == "" {
			continue
		}
		if h, ipStr, ok := strings.Cut(item, "="); ok {
			h = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(h), "."))
			ip, err := netip.ParseAddr(strings.TrimSpace(ipStr))
			if h != "" && err == nil {
				hosts[h] = append(hosts[h], ip.Unmap().String())
			}
			continue
		}
		addServer(item)
	}

	// 未显式配置 bootstrap 服务器时，从全局上游提取纯 IP 地址作为兜底
	if len(servers) == 0 {
		for _, u := range fallbackUpstreams {
			addServer(u)
		}
	}

	b.mu.Lock()
	b.hosts = hosts
	b.servers = servers
	b.mu.Unlock()
}

// LookupHost 解析上游主机名：优先静态映射，其次用纯 IP bootstrap DNS，最后回退系统解析
func (b *BootstrapResolver) LookupHost(ctx context.Context, host string) ([]string, error) {
	if net.ParseIP(host) != nil {
		return []string{host}, nil
	}
	low := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))

	b.mu.RLock()
	staticIPs := b.hosts[low]
	servers := b.servers
	b.mu.RUnlock()

	if len(staticIPs) > 0 {
		return append([]string(nil), staticIPs...), nil
	}

	var lastErr error
	for _, srv := range servers {
		r := &net.Resolver{
			PreferGo: true,
			Dial: func(dctx context.Context, network, address string) (net.Conn, error) {
				d := net.Dialer{Timeout: 3 * time.Second}
				return d.DialContext(dctx, "udp", srv)
			},
		}
		ips, err := r.LookupHost(ctx, low)
		if err == nil && len(ips) > 0 {
			return ips, nil
		}
		lastErr = err
	}

	ips, err := net.DefaultResolver.LookupHost(ctx, low)
	if err == nil && len(ips) > 0 {
		return ips, nil
	}
	if lastErr != nil {
		return nil, lastErr
	}
	return nil, err
}

// DialContext 提供给 http.Transport / DoT 拨号的 DialContext，优先走 bootstrap 解析出的 IP
func (b *BootstrapResolver) DialContext(timeout time.Duration) func(ctx context.Context, network, addr string) (net.Conn, error) {
	dialer := &net.Dialer{
		Timeout:   timeout,
		KeepAlive: 30 * time.Second,
	}
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		host, port, err := net.SplitHostPort(addr)
		if err != nil || net.ParseIP(host) != nil {
			return dialer.DialContext(ctx, network, addr)
		}
		ips, lerr := b.LookupHost(ctx, host)
		if lerr != nil || len(ips) == 0 {
			return dialer.DialContext(ctx, network, addr)
		}
		var firstErr error
		for _, ip := range ips {
			conn, derr := dialer.DialContext(ctx, network, net.JoinHostPort(ip, port))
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
