package dns

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"sort"
	"strings"
	"sync"
	"time"

	"dnsPorxy/internal/config"
	"dnsPorxy/internal/utils"

	"golang.org/x/net/proxy"
)

const proxyDialTimeout = 3 * time.Second

// proxyNode 代理池中的单个代理节点
type proxyNode struct {
	id       string // 脱敏标识（不含账号密码），用于日志与熔断键
	scheme   string // socks5 / socks5h / http / https
	addr     string // host:port
	host     string
	hostIP   netip.Addr // 若主机为 IP 字面量则预解析，用于 O(1) 自动防回环判定
	username string
	password string
	weight   int
}

// ProxyPool 上游出站代理池：
//   - 支持多台 SOCKS5 / HTTP / HTTPS CONNECT 代理（含混合复用端口如 7890）；
//   - 内置每节点熔断器 + EWMA 延迟选优，故障节点自动摘除并在冷却后半开探测恢复；
//   - 自动提取全部代理主机 IP，供查询流水线识别代理机自身请求以彻底防回环。
type ProxyPool struct {
	mu             sync.RWMutex
	nodes          []proxyNode
	proxyHostIPs   map[netip.Addr]struct{}
	fallbackDirect bool
	health         *UpstreamHealth
	logger         *utils.EnhancedLogger
}

// NewProxyPool 创建代理池
func NewProxyPool(logger *utils.EnhancedLogger) *ProxyPool {
	return &ProxyPool{
		proxyHostIPs:   make(map[netip.Addr]struct{}),
		fallbackDirect: true,
		health:         NewUpstreamHealth(),
		logger:         logger,
	}
}

// Update 热更新代理池配置（解析 SOCKS5/HTTP URL、权重与代理主机 IP 集合）
func (p *ProxyPool) Update(rawProxies []string, fallbackDirect bool) {
	if p == nil {
		return
	}
	nodes := make([]proxyNode, 0, len(rawProxies))
	hostIPs := make(map[netip.Addr]struct{}, len(rawProxies))

	for _, raw := range rawProxies {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			continue
		}
		addrPart, weight, hasWeight := config.SplitUpstreamWeight(raw)
		if !hasWeight || weight <= 0 {
			weight = 100
		}
		u, err := url.Parse(addrPart)
		if err != nil || u.Hostname() == "" || u.Port() == "" {
			continue
		}
		scheme := strings.ToLower(u.Scheme)
		switch scheme {
		case "socks5", "socks5h", "http", "https":
		default:
			continue
		}
		var user, pass string
		if u.User != nil {
			user = u.User.Username()
			pass, _ = u.User.Password()
		}
		host := u.Hostname()
		addr := net.JoinHostPort(host, u.Port())
		id := fmt.Sprintf("%s://%s", scheme, addr) // 脱敏：永不在日志/指标泄露账号密码

		var hip netip.Addr
		if parsed, perr := netip.ParseAddr(host); perr == nil {
			hip = parsed.Unmap()
			hostIPs[hip] = struct{}{}
		}

		nodes = append(nodes, proxyNode{
			id:       id,
			scheme:   scheme,
			addr:     addr,
			host:     host,
			hostIP:   hip,
			username: user,
			password: pass,
			weight:   weight,
		})
	}

	p.mu.Lock()
	p.nodes = nodes
	p.proxyHostIPs = hostIPs
	p.fallbackDirect = fallbackDirect
	p.mu.Unlock()
}

// Enabled 代理池是否至少配置了一台有效代理
func (p *ProxyPool) Enabled() bool {
	if p == nil {
		return false
	}
	p.mu.RLock()
	n := len(p.nodes)
	p.mu.RUnlock()
	return n > 0
}

// FallbackDirect 代理池全故障时是否允许降级直连
func (p *ProxyPool) FallbackDirect() bool {
	if p == nil {
		return true
	}
	p.mu.RLock()
	v := p.fallbackDirect
	p.mu.RUnlock()
	return v
}

// IsProxyHost 判断客户端 IP 是否为代理池中的某台代理机（用于自动防回环）
func (p *ProxyPool) IsProxyHost(ip netip.Addr) bool {
	if p == nil || !ip.IsValid() {
		return false
	}
	ip = ip.Unmap()
	p.mu.RLock()
	_, ok := p.proxyHostIPs[ip]
	p.mu.RUnlock()
	return ok
}

// Snapshot 返回代理池各节点的健康度快照
func (p *ProxyPool) Snapshot() []HealthSnapshot {
	if p == nil {
		return nil
	}
	return p.health.Snapshot()
}

// DialContext 通过代理池中最健康的代理建立到 targetAddr 的 TCP 隧道（目标域名交由代理端解析，零本地 DNS 泄漏）。
// 自动跳过已熔断的代理并在池内按健康度与延迟顺序故障转移；全部失败返回 error。
func (p *ProxyPool) DialContext(ctx context.Context, network, targetAddr string) (net.Conn, error) {
	if p == nil {
		return nil, errors.New("proxy pool is nil")
	}
	p.mu.RLock()
	nodes := append([]proxyNode(nil), p.nodes...)
	p.mu.RUnlock()
	if len(nodes) == 0 {
		return nil, errors.New("proxy pool is empty")
	}

	// 挑选当前允许访问的候选节点（优先健康 + 高权重/低延迟），若全部熔断则回退尝试全部节点
	type cand struct {
		node  proxyNode
		score float64
	}
	var allowed []cand
	for _, n := range nodes {
		if ok, _ := p.health.Allow(n.id); ok {
			ewma := p.health.EWMA(n.id)
			ms := float64(ewma.Milliseconds())
			if ms < 10 {
				ms = 10
			}
			allowed = append(allowed, cand{node: n, score: float64(n.weight) / ms})
		}
	}
	if len(allowed) == 0 {
		// 全部处于冷却中：直接返回失败，避免每条查询白白撞死在已知离线代理上（由上层按需降级直连）
		return nil, errors.New("all upstream proxies are circuit-open")
	}
	sort.SliceStable(allowed, func(i, j int) bool {
		return allowed[i].score > allowed[j].score
	})

	maxTry := len(allowed)
	if maxTry > 3 {
		maxTry = 3
	}
	var lastErr error
	for i := 0; i < maxTry; i++ {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		node := allowed[i].node
		start := time.Now()
		conn, err := dialViaProxyNode(ctx, node, targetAddr)
		if err == nil {
			p.health.RecordSuccess(node.id, time.Since(start))
			return conn, nil
		}
		p.health.RecordFailure(node.id)
		lastErr = fmt.Errorf("proxy %s: %w", node.id, err)
		if p.logger != nil {
			p.logger.Debug("⚠️ [代理池节点拨号失败，尝试切换下一节点] ", map[string]interface{}{
				"proxy":  node.id,
				"target": targetAddr,
				"error":  err.Error(),
			})
		}
	}
	if lastErr == nil {
		lastErr = errors.New("all proxy attempts failed")
	}
	return nil, lastErr
}

// ctxProxyDialer 把 net.Dialer 适配为 proxy.ContextDialer，确保 SOCKS5 拨号受 ctx 超时与取消约束
type ctxProxyDialer struct {
	d *net.Dialer
}

func (c ctxProxyDialer) Dial(network, addr string) (net.Conn, error) {
	return c.d.Dial(network, addr)
}

func (c ctxProxyDialer) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	return c.d.DialContext(ctx, network, addr)
}

func dialViaProxyNode(ctx context.Context, node proxyNode, targetAddr string) (net.Conn, error) {
	dialCtx, cancel := context.WithTimeout(ctx, proxyDialTimeout)
	defer cancel()

	switch node.scheme {
	case "socks5", "socks5h":
		var auth *proxy.Auth
		if node.username != "" || node.password != "" {
			auth = &proxy.Auth{User: node.username, Password: node.password}
		}
		base := ctxProxyDialer{d: &net.Dialer{Timeout: proxyDialTimeout, KeepAlive: 30 * time.Second}}
		d, err := proxy.SOCKS5("tcp", node.addr, auth, base)
		if err != nil {
			return nil, err
		}
		if cd, ok := d.(proxy.ContextDialer); ok {
			return cd.DialContext(dialCtx, "tcp", targetAddr)
		}
		return d.Dial("tcp", targetAddr)

	case "http", "https":
		return dialHTTPConnect(dialCtx, node, targetAddr)

	default:
		return nil, fmt.Errorf("unsupported proxy scheme %q", node.scheme)
	}
}

// dialHTTPConnect 通过 HTTP/HTTPS CONNECT 隧道连接目标（支持 Basic 认证与读缓冲保留）
func dialHTTPConnect(ctx context.Context, node proxyNode, targetAddr string) (net.Conn, error) {
	baseDialer := &net.Dialer{Timeout: proxyDialTimeout, KeepAlive: 30 * time.Second}
	rawConn, err := baseDialer.DialContext(ctx, "tcp", node.addr)
	if err != nil {
		return nil, err
	}
	var conn net.Conn = rawConn
	if node.scheme == "https" {
		tlsConn := tls.Client(rawConn, &tls.Config{
			ServerName: node.host,
			MinVersion: tls.VersionTLS12,
		})
		if err := tlsConn.HandshakeContext(ctx); err != nil {
			rawConn.Close()
			return nil, err
		}
		conn = tlsConn
	}

	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	} else {
		_ = conn.SetDeadline(time.Now().Add(proxyDialTimeout))
	}

	req := &http.Request{
		Method: http.MethodConnect,
		URL:    &url.URL{Opaque: targetAddr},
		Host:   targetAddr,
		Header: make(http.Header),
	}
	if node.username != "" || node.password != "" {
		cred := base64.StdEncoding.EncodeToString([]byte(node.username + ":" + node.password))
		req.Header.Set("Proxy-Authorization", "Basic "+cred)
	}
	if err := req.Write(conn); err != nil {
		conn.Close()
		return nil, err
	}

	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, req)
	if err != nil {
		conn.Close()
		return nil, err
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		conn.Close()
		return nil, fmt.Errorf("HTTP CONNECT rejected with status %d", resp.StatusCode)
	}
	_ = conn.SetDeadline(time.Time{})

	if br.Buffered() > 0 {
		return &bufferedConn{Conn: conn, r: br}, nil
	}
	return conn, nil
}

// bufferedConn 保留 HTTP CONNECT 响应解析后已预读进 bufio.Reader 的 TLS/应用层字节
type bufferedConn struct {
	net.Conn
	r io.Reader
}

func (c *bufferedConn) Read(p []byte) (int, error) {
	return c.r.Read(p)
}
