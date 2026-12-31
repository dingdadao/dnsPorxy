package dns

import (
	"bufio"
	"context"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"dnsPorxy/internal/config"
	"dnsPorxy/internal/utils"

	"github.com/miekg/dns"
)

// startMockHTTPConnectProxy 启动一个本地 HTTP CONNECT 隧道代理用于测试代理池拨号、故障转移与防回环
func startMockHTTPConnectProxy(t *testing.T, reject bool, hits *atomic.Int32) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen proxy: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })

	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(client net.Conn) {
				defer client.Close()
				if hits != nil {
					hits.Add(1)
				}
				br := bufio.NewReader(client)
				req, err := http.ReadRequest(br)
				if err != nil || req.Method != http.MethodConnect {
					return
				}
				if reject {
					_, _ = client.Write([]byte("HTTP/1.1 502 Bad Gateway\r\n\r\n"))
					return
				}
				target, err := net.DialTimeout("tcp", req.Host, 2*time.Second)
				if err != nil {
					_, _ = client.Write([]byte("HTTP/1.1 502 Bad Gateway\r\n\r\n"))
					return
				}
				defer target.Close()
				_, _ = client.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n"))
				done := make(chan struct{}, 2)
				go func() { _, _ = io.Copy(target, br); done <- struct{}{} }()
				go func() { _, _ = io.Copy(client, target); done <- struct{}{} }()
				<-done
			}(c)
		}
	}()
	return ln.Addr().String()
}

func startMockTCPDNSServer(t *testing.T, ip string, hits *atomic.Int32) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen tcp dns: %v", err)
	}
	srv := &dns.Server{Listener: ln, Handler: dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
		if hits != nil {
			hits.Add(1)
		}
		resp := new(dns.Msg)
		resp.SetReply(r)
		resp.Answer = []dns.RR{&dns.A{
			Hdr: dns.RR_Header{Name: r.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 120},
			A:   net.ParseIP(ip),
		}}
		_ = w.WriteMsg(resp)
	})}
	go func() { _ = srv.ActivateAndServe() }()
	t.Cleanup(func() { _ = srv.Shutdown() })
	return ln.Addr().String()
}

// TestProxyPoolFailoverAndCircuitBreaker 验证多节点代理池故障自动切换、熔断摘除与代理机 IP 提取
func TestProxyPoolFailoverAndCircuitBreaker(t *testing.T) {
	var badHits, goodHits, dnsHits atomic.Int32
	badProxy := startMockHTTPConnectProxy(t, true, &badHits)
	goodProxy := startMockHTTPConnectProxy(t, false, &goodHits)
	targetDNS := startMockTCPDNSServer(t, "1.1.1.1", &dnsHits)

	pp := NewProxyPool(utils.NewEnhancedLogger("error", "test", false))
	pp.health.baseCooldown = 100 * time.Millisecond
	// 坏代理权重更高，初始会先被选中，失败后应立即切到健康代理；连续失败 3 次后熔断跳过
	pp.Update([]string{
		"http://" + badProxy + "#200",
		"http://" + goodProxy + "#100",
	}, true)

	if !pp.IsProxyHost(netip.MustParseAddr("127.0.0.1")) {
		t.Fatalf("代理池应提取 127.0.0.1 用于自动防回环")
	}
	if pp.IsProxyHost(netip.MustParseAddr("10.0.0.9")) {
		t.Fatalf("未配置的 10.0.0.9 不应被判定为代理主机")
	}

	// 连续拨号 5 次：前 3 次坏代理被尝试后熔断，第 4、5 次应直接跳过坏代理命中好代理
	for i := 0; i < 5; i++ {
		conn, err := pp.DialContext(context.Background(), "tcp", targetDNS)
		if err != nil {
			t.Fatalf("第 %d 次代理拨号应故障转移成功，实际失败: %v", i+1, err)
		}
		dc := &dns.Conn{Conn: conn}
		req := new(dns.Msg)
		req.SetQuestion("proxy.test.", dns.TypeA)
		if err := dc.WriteMsg(req); err != nil {
			conn.Close()
			t.Fatalf("write dns: %v", err)
		}
		resp, err := dc.ReadMsg()
		conn.Close()
		if err != nil || firstIPv4(resp) != "1.1.1.1" {
			t.Fatalf("经代理隧道解析失败: err=%v resp=%+v", err, resp)
		}
	}

	if got := badHits.Load(); got != 3 {
		t.Fatalf("坏代理连续失败 3 次后应进入熔断，仅被尝试 3 次，实际 %d 次", got)
	}
	if got := goodHits.Load(); got != 5 {
		t.Fatalf("健康代理应接管全部 5 次请求，实际 %d 次", got)
	}
}

// TestUpstreamCircuitBreakerSkipsDeadNodeAndRecovers 验证上游熔断器自动跳过坏节点并在冷却后半开恢复
func TestUpstreamCircuitBreakerSkipsDeadNodeAndRecovers(t *testing.T) {
	logger := utils.NewEnhancedLogger("error", "test", false)
	opt := NewSimpleModernOptimizer(logger, time.Second, time.Second)
	t.Cleanup(opt.Close)
	opt.health.failThreshold = 2
	opt.health.baseCooldown = 60 * time.Millisecond

	var badCalls, goodCalls atomic.Int32
	var badRecovered atomic.Bool
	opt.doHQueryFunc = func(req *dns.Msg, server string) (*dns.Msg, error) {
		if strings.Contains(server, "bad.test") {
			badCalls.Add(1)
			if !badRecovered.Load() {
				return nil, context.DeadlineExceeded
			}
		} else {
			goodCalls.Add(1)
		}
		resp := new(dns.Msg)
		resp.SetReply(req)
		resp.Answer = []dns.RR{&dns.A{
			Hdr: dns.RR_Header{Name: req.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60},
			A:   net.ParseIP("8.8.4.4"),
		}}
		return resp, nil
	}

	req := new(dns.Msg)
	req.SetQuestion("breaker.test.", dns.TypeA)
	ups := []string{"https://bad.test/dns-query", "https://good.test/dns-query"}

	// 前 2 次 failover 撞坏节点触发熔断；第 3、4 次应 0ms 跳过坏节点直接打好节点
	for i := 0; i < 4; i++ {
		res := opt.QueryFailoverCtx(context.Background(), req, ups, time.Second)
		if !res.HasSuccess || firstIPv4(res.SuccessResult.Response) != "8.8.4.4" {
			t.Fatalf("第 %d 次应由 good 节点成功，实际 %+v", i+1, res)
		}
	}
	if got := badCalls.Load(); got != 2 {
		t.Fatalf("坏节点连续失败 2 次后应熔断跳过，实际调用 %d 次", got)
	}

	// 冷却后坏节点恢复：半开探测成功即恢复为 closed
	badRecovered.Store(true)
	time.Sleep(80 * time.Millisecond)
	res := opt.QueryFailoverCtx(context.Background(), req, ups, time.Second)
	if !res.HasSuccess || !strings.Contains(res.SuccessResult.Server, "bad.test") {
		t.Fatalf("冷却后半开探测应自动恢复 bad.test，实际命中 %+v", res.SuccessResult)
	}
}

// TestProxyAntiLoopAndFallbackDirect 验证：
//  1. 普通客户端走 @proxy 上游确实经代理池隧道出站；
//  2. 来自代理机自身 IP 的查询自动防回环跳过代理，直接直连目标上游；
//  3. 代理池全挂且 proxy_fallback_direct=true 时自动降级直连不断网。
func TestProxyAntiLoopAndFallbackDirect(t *testing.T) {
	chdirTestDir(t)

	var proxyHits, dnsHits atomic.Int32
	proxyAddr := startMockHTTPConnectProxy(t, false, &proxyHits)
	tcpDNSAddr := startMockTCPDNSServer(t, "9.9.9.9", &dnsHits)

	cfg := config.DefaultConfig()
	cfg.Upstream = []string{"tcp://" + tcpDNSAddr + "@proxy"}
	cfg.BackupDNS = ""
	cfg.SplitLists = nil
	cfg.SourceEnabled = false
	cfg.EnableCloudflareCheck = false
	cfg.EnableAWSCheck = false
	cfg.UpstreamProxies = []string{"http://" + proxyAddr}
	cfg.ProxyFallbackDirect = true
	cfg.AntiPollution.Enabled = false

	h, err := NewRefactoredHandler(cfg, utils.NewEnhancedLogger("error", "test", false), nil)
	if err != nil {
		t.Fatalf("NewRefactoredHandler: %v", err)
	}
	t.Cleanup(h.Close)

	// 1. 普通客户端（10.0.0.5）：经代理隧道出站
	req1 := new(dns.Msg)
	req1.SetQuestion("via-proxy.test.", dns.TypeA)
	req1.RecursionDesired = true
	w1 := &addrCaptureWriter{addr: &net.UDPAddr{IP: net.ParseIP("10.0.0.5"), Port: 50001}}
	h.ServeDNS(w1, req1)
	if got := firstIPv4(w1.msg); got != "9.9.9.9" {
		t.Fatalf("经代理隧道应解析 9.9.9.9，实际 %q", got)
	}
	if proxyHits.Load() != 1 {
		t.Fatalf("普通客户端应经过代理池 1 次，实际 %d 次", proxyHits.Load())
	}

	// 2. 来自代理机自身 IP（127.0.0.1）：自动防回环跳过代理直接连上游
	req2 := new(dns.Msg)
	req2.SetQuestion("from-proxy-host.test.", dns.TypeA)
	req2.RecursionDesired = true
	w2 := &addrCaptureWriter{addr: &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 50002}}
	h.ServeDNS(w2, req2)
	if got := firstIPv4(w2.msg); got != "9.9.9.9" {
		t.Fatalf("代理机自身查询应直连解析 9.9.9.9，实际 %q", got)
	}
	if proxyHits.Load() != 1 {
		t.Fatalf("代理机自身查询必须自动防回环跳过代理池，proxyHits 应仍为 1，实际 %d", proxyHits.Load())
	}

	// 3. 切换为离线坏代理且允许降级直连：普通客户端应无感降级直连解析成功
	var deadHits atomic.Int32
	deadProxy := startMockHTTPConnectProxy(t, true, &deadHits)
	h.proxyPool.Update([]string{"http://" + deadProxy}, true)
	req3 := new(dns.Msg)
	req3.SetQuestion("fallback-direct.test.", dns.TypeA)
	req3.RecursionDesired = true
	w3 := &addrCaptureWriter{addr: &net.UDPAddr{IP: net.ParseIP("10.0.0.6"), Port: 50003}}
	h.ServeDNS(w3, req3)
	if got := firstIPv4(w3.msg); got != "9.9.9.9" {
		t.Fatalf("代理全故障时应自动降级直连拿到 9.9.9.9，实际 %q", got)
	}
}

// TestConfigNormalizeProxyAndMarker 验证 @proxy 标记与代理池配置校验
func TestConfigNormalizeProxyAndMarker(t *testing.T) {
	got, err := config.NormalizeUpstream("https://1.1.1.1/dns-query@proxy#70")
	if err != nil || got != "https://1.1.1.1/dns-query@proxy#70" {
		t.Fatalf("NormalizeUpstream(@proxy#70) = %q, %v", got, err)
	}
	got, err = config.NormalizeUpstream("tls://8.8.8.8@proxy")
	if err != nil || got != "tls://8.8.8.8:853@proxy" {
		t.Fatalf("NormalizeUpstream(tls@proxy) = %q, %v", got, err)
	}
	if _, err := config.NormalizeUpstream("udp://1.1.1.1:53@proxy"); err == nil {
		t.Fatalf("udp://@proxy 应被明确拒绝")
	}
	if p, err := config.NormalizeProxyURL("socks5://10.0.0.254:7890#80"); err != nil || p != "socks5://10.0.0.254:7890#80" {
		t.Fatalf("NormalizeProxyURL 失败: %q, %v", p, err)
	}
}
