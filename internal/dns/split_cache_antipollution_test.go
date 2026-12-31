package dns

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"dnsPorxy/internal/config"
	"dnsPorxy/internal/source"
	"dnsPorxy/internal/utils"

	"github.com/miekg/dns"
)

// addrCaptureWriter 捕获写出的响应（支持 WriteMsg 与 Wire 直写），并允许自定义客户端 IP
type addrCaptureWriter struct {
	captureWriter
	addr *net.UDPAddr
}

func (a *addrCaptureWriter) RemoteAddr() net.Addr {
	if a.addr != nil {
		return a.addr
	}
	return a.captureWriter.RemoteAddr()
}

func chdirTestDir(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	orig, err := os.Getwd()
	if err != nil {
		t.Fatalf("getwd: %v", err)
	}
	if err := os.Chdir(dir); err != nil {
		t.Fatalf("chdir: %v", err)
	}
	t.Cleanup(func() { _ = os.Chdir(orig) })
	return dir
}

func startMockUDPServer(t *testing.T, fn func(w dns.ResponseWriter, r *dns.Msg)) string {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen udp: %v", err)
	}
	srv := &dns.Server{PacketConn: pc, Handler: dns.HandlerFunc(fn)}
	go func() { _ = srv.ActivateAndServe() }()
	t.Cleanup(func() { _ = srv.Shutdown() })
	return pc.LocalAddr().String()
}

func firstIPv4(m *dns.Msg) string {
	if m == nil {
		return ""
	}
	for _, rr := range m.Answer {
		if a, ok := rr.(*dns.A); ok {
			return a.A.String()
		}
	}
	return ""
}

func newTestISPDB(t *testing.T, files map[string]string) *source.DB {
	t.Helper()
	dir := t.TempDir()
	for name, body := range files {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o644); err != nil {
			t.Fatalf("write ispdb %s: %v", name, err)
		}
	}
	db := source.New()
	if err := source.ReloadFromDir(db, dir); err != nil {
		t.Fatalf("reload ispdb: %v", err)
	}
	return db
}

// TestPreferADoesNotBypassCloudReplace 验证 prefer_a 补查 A 记录走统一流水线，不再绕过云检测与云替换
func TestPreferADoesNotBypassCloudReplace(t *testing.T) {
	dir := chdirTestDir(t)
	cfFile := filepath.Join(dir, "cf4.txt")
	if err := os.WriteFile(cfFile, []byte("172.64.0.0/13\n"), 0o644); err != nil {
		t.Fatalf("write cf file: %v", err)
	}

	upAddr := startMockUDPServer(t, func(w dns.ResponseWriter, r *dns.Msg) {
		resp := new(dns.Msg)
		resp.SetReply(r)
		q := r.Question[0]
		switch {
		case q.Name == "site.test." && q.Qtype == dns.TypeA:
			resp.Answer = []dns.RR{&dns.A{
				Hdr: dns.RR_Header{Name: q.Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 120},
				A:   net.ParseIP("172.64.5.5"),
			}}
		case q.Name == "site.test." && q.Qtype == dns.TypeAAAA:
			resp.Answer = []dns.RR{&dns.AAAA{
				Hdr:  dns.RR_Header{Name: q.Name, Rrtype: dns.TypeAAAA, Class: dns.ClassINET, Ttl: 120},
				AAAA: net.ParseIP("2606:4700::1"),
			}}
		case q.Name == "cf.rep.test." && q.Qtype == dns.TypeA:
			resp.Answer = []dns.RR{&dns.A{
				Hdr: dns.RR_Header{Name: q.Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 120},
				A:   net.ParseIP("104.16.8.8"),
			}}
		}
		_ = w.WriteMsg(resp)
	})

	cfg := config.DefaultConfig()
	cfg.Upstream = []string{"udp://" + upAddr}
	cfg.BackupDNS = ""
	cfg.SplitLists = nil
	cfg.SourceEnabled = false
	cfg.IPPrefer = config.IPPreferA
	cfg.EnableCloudflareCheck = true
	cfg.EnableAWSCheck = false
	cfg.ReplaceCFDomain = "cf.rep.test"
	cfg.ReplaceCacheTime = 5 * time.Minute
	cfg.CloudflareNetFile = cfFile
	cfg.CloudflareNetFile6 = ""
	cfg.AWSNetFile = ""

	h, err := NewRefactoredHandler(cfg, utils.NewEnhancedLogger("error", "test", false), nil)
	if err != nil {
		t.Fatalf("NewRefactoredHandler: %v", err)
	}
	t.Cleanup(h.Close)
	if err := h.cloudDetector.LoadNetworkRanges(cfFile, "", ""); err != nil {
		t.Fatalf("LoadNetworkRanges: %v", err)
	}

	// 1. 先查 AAAA：prefer_a 触发补查 A，应置空 AAAA 并将云替换后的 A 写入缓存
	reqAAAA := new(dns.Msg)
	reqAAAA.SetQuestion("site.test.", dns.TypeAAAA)
	reqAAAA.RecursionDesired = true
	w1 := &captureWriter{}
	h.ServeDNS(w1, reqAAAA)
	if w1.msg == nil || w1.msg.Rcode != dns.RcodeSuccess || len(w1.msg.Answer) != 0 {
		t.Fatalf("prefer_a 查 AAAA 应返回空 NODATA，实际: %+v", w1.msg)
	}

	// 2. 紧接着查 A：必须命中云替换后的 104.16.8.8，绝不能返回未替换的原始 CF IP 172.64.5.5
	reqA := new(dns.Msg)
	reqA.SetQuestion("site.test.", dns.TypeA)
	reqA.RecursionDesired = true
	w2 := &captureWriter{}
	h.ServeDNS(w2, reqA)
	if got := firstIPv4(w2.msg); got != "104.16.8.8" {
		t.Fatalf("prefer_a 补查后 A 应返回云替换 IP 104.16.8.8，实际 %q（疑似绕过云替换）", got)
	}
}

// TestCloudAAAANodataCached 验证云域名 AAAA 无 IPv6 替换返回的空 NODATA 已被缓存，二次查询不会泄露真实云 AAAA
func TestCloudAAAANodataCached(t *testing.T) {
	dir := chdirTestDir(t)
	cf6File := filepath.Join(dir, "cf6.txt")
	if err := os.WriteFile(cf6File, []byte("2606:4700::/32\n"), 0o644); err != nil {
		t.Fatalf("write cf6: %v", err)
	}

	var aaaaHits atomic.Int32
	upAddr := startMockUDPServer(t, func(w dns.ResponseWriter, r *dns.Msg) {
		resp := new(dns.Msg)
		resp.SetReply(r)
		q := r.Question[0]
		if q.Name == "site.test." && q.Qtype == dns.TypeAAAA {
			aaaaHits.Add(1)
			resp.Answer = []dns.RR{&dns.AAAA{
				Hdr:  dns.RR_Header{Name: q.Name, Rrtype: dns.TypeAAAA, Class: dns.ClassINET, Ttl: 120},
				AAAA: net.ParseIP("2606:4700::1"),
			}}
		}
		// cf.rep.test. 无 AAAA 记录（返回空 NOERROR）
		_ = w.WriteMsg(resp)
	})

	cfg := config.DefaultConfig()
	cfg.Upstream = []string{"udp://" + upAddr}
	cfg.BackupDNS = ""
	cfg.SplitLists = nil
	cfg.SourceEnabled = false
	cfg.IPPrefer = ""
	cfg.EnableCloudflareCheck = true
	cfg.EnableAWSCheck = false
	cfg.ReplaceCFDomain = "cf.rep.test"
	cfg.ReplaceCacheTime = 5 * time.Minute
	cfg.CloudflareNetFile = ""
	cfg.CloudflareNetFile6 = cf6File
	cfg.AWSNetFile = ""
	cfg.AntiPollution.Enabled = false // 允许模拟上游返回无 SOA 空包

	h, err := NewRefactoredHandler(cfg, utils.NewEnhancedLogger("error", "test", false), nil)
	if err != nil {
		t.Fatalf("NewRefactoredHandler: %v", err)
	}
	t.Cleanup(h.Close)
	if err := h.cloudDetector.LoadNetworkRanges("", cf6File, ""); err != nil {
		t.Fatalf("LoadNetworkRanges: %v", err)
	}

	for i := 1; i <= 2; i++ {
		req := new(dns.Msg)
		req.SetQuestion("site.test.", dns.TypeAAAA)
		req.RecursionDesired = true
		w := &captureWriter{}
		h.ServeDNS(w, req)
		if w.msg == nil || w.msg.Rcode != dns.RcodeSuccess || len(w.msg.Answer) != 0 {
			t.Fatalf("第 %d 次查云 AAAA 应返回空 NODATA，实际: %+v", i, w.msg)
		}
	}
	if got := aaaaHits.Load(); got != 1 {
		t.Fatalf("云 AAAA 空响应应命中缓存，上游仅回源 1 次，实际 %d 次", got)
	}
}

// TestLANGroupIsolatedFromOtherAndCloudDisable 验证内网 lan 分组与公网 other 彻底隔离，且支持云替换 disable/override 并存
func TestLANGroupIsolatedFromOtherAndCloudDisable(t *testing.T) {
	dir := chdirTestDir(t)
	cfFile := filepath.Join(dir, "cf4.txt")
	if err := os.WriteFile(cfFile, []byte("172.64.0.0/13\n"), 0o644); err != nil {
		t.Fatalf("write cf4: %v", err)
	}

	upAddr := startMockUDPServer(t, func(w dns.ResponseWriter, r *dns.Msg) {
		resp := new(dns.Msg)
		resp.SetReply(r)
		q := r.Question[0]
		switch q.Name {
		case "cloud.test.":
			resp.Answer = []dns.RR{&dns.A{
				Hdr: dns.RR_Header{Name: q.Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 120},
				A:   net.ParseIP("172.64.5.5"),
			}}
		case "tel.rep.test.":
			resp.Answer = []dns.RR{&dns.A{
				Hdr: dns.RR_Header{Name: q.Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 120},
				A:   net.ParseIP("104.16.1.1"),
			}}
		case "other.rep.test.":
			resp.Answer = []dns.RR{&dns.A{
				Hdr: dns.RR_Header{Name: q.Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 120},
				A:   net.ParseIP("104.16.2.2"),
			}}
		}
		_ = w.WriteMsg(resp)
	})

	cfg := config.DefaultConfig()
	cfg.Upstream = []string{"udp://" + upAddr}
	cfg.BackupDNS = ""
	cfg.SplitLists = nil
	cfg.SourceEnabled = false
	cfg.EnableCloudflareCheck = true
	cfg.EnableAWSCheck = false
	cfg.ReplaceCFDomain = "global.rep.test"
	cfg.CloudflareNetFile = cfFile
	cfg.CloudflareNetFile6 = ""
	cfg.AWSNetFile = ""
	cfg.ISPGroups = []config.ISPGroup{
		{
			ISP:          config.ISPGroupLAN,
			Enabled:      true,
			FallbackDNS:  []string{"udp://" + upAddr},
			CloudReplace: config.CloudReplacePolicy{Mode: config.CloudReplaceDisable},
		},
		{
			ISP:          config.ISPGroupTelecom,
			Enabled:      true,
			FallbackDNS:  []string{"udp://" + upAddr},
			CloudReplace: config.CloudReplacePolicy{Mode: config.CloudReplaceOverride, Override: true, CFDomain: "tel.rep.test"},
		},
		{
			ISP:          config.ISPGroupOther,
			Enabled:      true,
			FallbackDNS:  []string{"udp://" + upAddr},
			CloudReplace: config.CloudReplacePolicy{Mode: config.CloudReplaceOverride, Override: true, CFDomain: "other.rep.test"},
		},
	}

	h, err := NewRefactoredHandler(cfg, utils.NewEnhancedLogger("error", "test", false), nil)
	if err != nil {
		t.Fatalf("NewRefactoredHandler: %v", err)
	}
	t.Cleanup(h.Close)
	if err := h.cloudDetector.LoadNetworkRanges(cfFile, "", ""); err != nil {
		t.Fatalf("LoadNetworkRanges: %v", err)
	}
	db := newTestISPDB(t, map[string]string{"chinatelecom.txt": "1.2.3.0/24\n"})
	h.ispDB.Store(db)
	h.clientGroupMatcher.SetISPLookup(db)

	ask := func(clientIP string) string {
		req := new(dns.Msg)
		req.SetQuestion("cloud.test.", dns.TypeA)
		req.RecursionDesired = true
		w := &addrCaptureWriter{addr: &net.UDPAddr{IP: net.ParseIP(clientIP), Port: 55555}}
		h.ServeDNS(w, req)
		return firstIPv4(w.msg)
	}

	// 内网 10.0.0.5 命中 lan（disable 云替换）→ 返回原始 CF IP
	if got := ask("10.0.0.5"); got != "172.64.5.5" {
		t.Fatalf("内网客户端禁用云替换应得到原始 CF IP 172.64.5.5，实际 %q", got)
	}
	// 公网电信 1.2.3.9 → 替换成 104.16.1.1
	if got := ask("1.2.3.9"); got != "104.16.1.1" {
		t.Fatalf("电信客户端应得到 104.16.1.1，实际 %q", got)
	}
	// 公网境外/其他 8.8.4.4 → 命中 other 替换成 104.16.2.2
	if got := ask("8.8.4.4"); got != "104.16.2.2" {
		t.Fatalf("其他公网客户端应得到 104.16.2.2，实际 %q", got)
	}
	// 内网再次查询 → 仍命中自己的原始 IP，无缓存串味
	if got := ask("10.0.0.5"); got != "172.64.5.5" {
		t.Fatalf("内网重复查询不应被外网覆盖，实际 %q", got)
	}
}

// TestCloudReplaceAPIVersionInvalidatesCache 验证替换接口刷新换 IP 后，云缓存随版本号联动立即失效切换
func TestCloudReplaceAPIVersionInvalidatesCache(t *testing.T) {
	dir := chdirTestDir(t)
	cfFile := filepath.Join(dir, "cf4.txt")
	if err := os.WriteFile(cfFile, []byte("172.64.0.0/13\n"), 0o644); err != nil {
		t.Fatalf("write cf4: %v", err)
	}

	oldOpts := replaceAPIClientOpts
	replaceAPIClientOpts.AllowPrivateIPs = true
	t.Cleanup(func() { replaceAPIClientOpts = oldOpts })

	var phase atomic.Int32
	phase.Store(1)
	apiSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if phase.Load() == 1 {
			_, _ = w.Write([]byte("104.16.10.1:443#A\n"))
		} else {
			_, _ = w.Write([]byte("104.16.20.2:443#B\n"))
		}
	}))
	t.Cleanup(apiSrv.Close)

	upAddr := startMockUDPServer(t, func(w dns.ResponseWriter, r *dns.Msg) {
		resp := new(dns.Msg)
		resp.SetReply(r)
		resp.Answer = []dns.RR{&dns.A{
			Hdr: dns.RR_Header{Name: r.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60},
			A:   net.ParseIP("172.64.5.5"),
		}}
		_ = w.WriteMsg(resp)
	})

	cfg := config.DefaultConfig()
	cfg.Upstream = []string{"udp://" + upAddr}
	cfg.BackupDNS = ""
	cfg.SplitLists = nil
	cfg.SourceEnabled = false
	cfg.EnableCloudflareCheck = true
	cfg.EnableAWSCheck = false
	cfg.ReplaceCFAPI = apiSrv.URL
	cfg.ReplaceAPICount = 1
	cfg.ReplaceCacheTime = 30 * time.Minute
	cfg.CloudflareNetFile = cfFile
	cfg.CloudflareNetFile6 = ""
	cfg.AWSNetFile = ""

	h, err := NewRefactoredHandler(cfg, utils.NewEnhancedLogger("error", "test", false), nil)
	if err != nil {
		t.Fatalf("NewRefactoredHandler: %v", err)
	}
	t.Cleanup(h.Close)
	if err := h.cloudDetector.LoadNetworkRanges(cfFile, "", ""); err != nil {
		t.Fatalf("LoadNetworkRanges: %v", err)
	}

	ask := func() *dns.Msg {
		req := new(dns.Msg)
		req.SetQuestion("cf-api.test.", dns.TypeA)
		req.RecursionDesired = true
		w := &captureWriter{}
		h.ServeDNS(w, req)
		return w.msg
	}

	first := ask()
	if got := firstIPv4(first); got != "104.16.10.1" {
		t.Fatalf("首次应返回接口 IP 104.16.10.1，实际 %q", got)
	}
	// 同时验证云替换响应 TTL 已与 ReplaceCacheTime 对齐，避免长期返回 TTL=0
	if len(first.Answer) == 0 || first.Answer[0].Header().Ttl < 1700 {
		t.Fatalf("云替换响应 TTL 应对齐 ReplaceCacheTime(1800s)，实际 %d", first.Answer[0].Header().Ttl)
	}

	// 接口切换优选 IP 并刷新版本号
	phase.Store(2)
	client := h.cloudHandler.apiClientFor(apiSrv.URL, 1)
	if _, err := client.fetch(); err != nil {
		t.Fatalf("api fetch: %v", err)
	}

	second := ask()
	if got := firstIPv4(second); got != "104.16.20.2" {
		t.Fatalf("接口刷新后云缓存应立即联动失效并切换到 104.16.20.2，实际 %q", got)
	}
}

// TestSharedSplitCacheAcrossGroupsAndStripUnmatchedECS 验证多分组命中同一无覆写分流列表共享缓存，且未命中列表剥离客户端 ECS
func TestSharedSplitCacheAcrossGroupsAndStripUnmatchedECS(t *testing.T) {
	dir := chdirTestDir(t)
	ruleFile := filepath.Join(dir, "shared.yaml")
	if err := os.WriteFile(ruleFile, []byte("payload:\n  - DOMAIN-SUFFIX,shared.test\n"), 0o644); err != nil {
		t.Fatalf("write rule: %v", err)
	}

	var hits atomic.Int32
	upAddr := startMockUDPServer(t, func(w dns.ResponseWriter, r *dns.Msg) {
		hits.Add(1)
		resp := new(dns.Msg)
		resp.SetReply(r)
		resp.Answer = []dns.RR{&dns.A{
			Hdr: dns.RR_Header{Name: r.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 120},
			A:   net.ParseIP("93.184.216.34"),
		}}
		_ = w.WriteMsg(resp)
	})

	cfg := config.DefaultConfig()
	cfg.Upstream = []string{"udp://" + upAddr}
	cfg.BackupDNS = ""
	cfg.SourceEnabled = false
	cfg.EnableCloudflareCheck = false
	cfg.EnableAWSCheck = false
	cfg.SplitLists = []config.SplitList{{
		Name:       "shared",
		Enabled:    true,
		DNS:        []string{"udp://" + upAddr},
		DomainFile: ruleFile,
	}}
	cfg.ISPGroups = []config.ISPGroup{
		{ISP: config.ISPGroupLAN, Enabled: true, SplitRefs: []string{"shared"}, FallbackDNS: []string{"udp://" + upAddr}},
		{ISP: config.ISPGroupTelecom, Enabled: true, SplitRefs: []string{"shared"}, FallbackDNS: []string{"udp://" + upAddr}},
	}

	h, err := NewRefactoredHandler(cfg, utils.NewEnhancedLogger("error", "test", false), nil)
	if err != nil {
		t.Fatalf("NewRefactoredHandler: %v", err)
	}
	t.Cleanup(h.Close)
	db := newTestISPDB(t, map[string]string{"chinatelecom.txt": "1.2.3.0/24\n"})
	h.ispDB.Store(db)
	h.clientGroupMatcher.SetISPLookup(db)

	for _, ip := range []string{"10.0.0.5", "1.2.3.9"} {
		req := new(dns.Msg)
		req.SetQuestion("www.shared.test.", dns.TypeA)
		req.RecursionDesired = true
		w := &addrCaptureWriter{addr: &net.UDPAddr{IP: net.ParseIP(ip), Port: 54321}}
		h.ServeDNS(w, req)
		if got := firstIPv4(w.msg); got != "93.184.216.34" {
			t.Fatalf("client %s 应解析 93.184.216.34，实际 %q", ip, got)
		}
	}
	if got := hits.Load(); got != 1 {
		t.Fatalf("lan 与 telecom 命中同一共享分流列表应只回源 1 次，实际 %d 次", got)
	}

	// 验证未命中分流列表时默认剥离客户端自带 ECS，防缓存串味
	reqWithECS := new(dns.Msg)
	reqWithECS.SetQuestion("unmatched.test.", dns.TypeA)
	reqWithECS.SetEdns0(1232, false)
	applyECS(reqWithECS, ptrPrefix(netip.MustParsePrefix("203.0.113.0/24")))
	stripped := applyQueryECS(reqWithECS, SplitDecision{Matched: false}, netip.MustParseAddr("10.0.0.5"), true)
	if findSubnet(stripped) != nil {
		t.Fatalf("未命中列表且开启 stripUnmatchedECS 时应剥离客户端 ECS")
	}

	// 回归：ECS Auto 模式下，LAN（无 ECS，落盘于 list:<name>）不得与公网客户端的
	// sharedBaseScope（list:<name>|ecs:0）碰撞，防止内网出口 CDN 结果串味给三网用户。
	dAuto := SplitDecision{
		Matched:       true,
		FromSplitList: true,
		ListName:      "china",
		ECS:           config.ECSPolicy{Enabled: true, Auto: true},
	}
	lanPrimary, lanShared := effectiveCacheScope("lan", ClientDecision{Matched: true, Scope: "lan"}, dAuto, netip.MustParseAddr("10.0.0.20"))
	telPrimary, telShared := effectiveCacheScope("telecom", ClientDecision{Matched: true, Scope: "telecom", ECS: dAuto.ECS}, dAuto, netip.MustParseAddr("59.51.78.10"))
	if lanPrimary != "list:china" || lanShared != "" {
		t.Fatalf("LAN 作用域异常: primary=%q shared=%q", lanPrimary, lanShared)
	}
	if telPrimary != "list:china|ecs:59.51.78.0/24" || telShared != "list:china|ecs:0" {
		t.Fatalf("Telecom 作用域异常: primary=%q shared=%q", telPrimary, telShared)
	}
	if lanPrimary == telShared {
		t.Fatalf("LAN 作用域 %q 不得与公网 sharedBaseScope %q 碰撞", lanPrimary, telShared)
	}
}

func ptrPrefix(p netip.Prefix) *netip.Prefix { return &p }

// TestServeStaleTriggersAsyncRefresh 验证宽限内命中立即返回旧值（TTL=5s）并后台异步刷新，下次即拿到新值
func TestServeStaleTriggersAsyncRefresh(t *testing.T) {
	chdirTestDir(t)

	var calls atomic.Int32
	upAddr := startMockUDPServer(t, func(w dns.ResponseWriter, r *dns.Msg) {
		n := calls.Add(1)
		ip := "1.1.1.1"
		if n >= 2 {
			ip = "2.2.2.2"
		}
		resp := new(dns.Msg)
		resp.SetReply(r)
		resp.Answer = []dns.RR{&dns.A{
			Hdr: dns.RR_Header{Name: r.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 1},
			A:   net.ParseIP(ip),
		}}
		_ = w.WriteMsg(resp)
	})

	cfg := config.DefaultConfig()
	cfg.Upstream = []string{"udp://" + upAddr}
	cfg.BackupDNS = ""
	cfg.SplitLists = nil
	cfg.SourceEnabled = false
	cfg.EnableCloudflareCheck = false
	cfg.EnableAWSCheck = false
	cfg.Cache.TTL = 100 * time.Millisecond
	cfg.Cache.MinTTL = 0
	cfg.Cache.StaleTTL = 5 * time.Second
	cfg.Cache.Optimistic = false

	h, err := NewRefactoredHandler(cfg, utils.NewEnhancedLogger("error", "test", false), nil)
	if err != nil {
		t.Fatalf("NewRefactoredHandler: %v", err)
	}
	t.Cleanup(h.Close)

	ask := func() *dns.Msg {
		req := new(dns.Msg)
		req.SetQuestion("stale.test.", dns.TypeA)
		req.RecursionDesired = true
		w := &captureWriter{}
		h.ServeDNS(w, req)
		return w.msg
	}

	if got := firstIPv4(ask()); got != "1.1.1.1" {
		t.Fatalf("首次应返回 1.1.1.1，实际 %q", got)
	}

	// 手动把条目置为已过期但在 StaleTTL 宽限内，避免测试空等 1s
	key := h.cacheManager.cache.key("-", "stale.test", dns.TypeA)
	shard := h.cacheManager.cache.getShard(key)
	shard.mu.Lock()
	shard.store[key].ExpireAt = time.Now().Add(-50 * time.Millisecond)
	shard.mu.Unlock()

	// 宽限内命中：立即返回旧值 1.1.1.1（TTL=5s）并触发后台异步刷新
	staleResp := ask()
	if got := firstIPv4(staleResp); got != "1.1.1.1" {
		t.Fatalf("宽限内应立即返回旧值 1.1.1.1，实际 %q", got)
	}
	if staleResp.Answer[0].Header().Ttl != 5 {
		t.Fatalf("宽限旧值 TTL 应压为 5s，实际 %d", staleResp.Answer[0].Header().Ttl)
	}

	// 等待后台异步刷新落入新值 2.2.2.2
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if got := firstIPv4(ask()); got == "2.2.2.2" {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("Serve-Stale 后台异步刷新未将缓存更新为 2.2.2.2（上游调用次数=%d）", calls.Load())
}

// TestAntiPollutionBogonGFWAndNonCNFallback 验证 Bogon / GFW 投毒 IP / 国内优先非 CN IP 自动回退 clean_dns，私有域免检
func TestAntiPollutionBogonGFWAndNonCNFallback(t *testing.T) {
	chdirTestDir(t)

	var cleanHits atomic.Int32
	domesticAddr := startMockUDPServer(t, func(w dns.ResponseWriter, r *dns.Msg) {
		resp := new(dns.Msg)
		resp.SetReply(r)
		q := r.Question[0]
		ip := "114.114.114.114"
		switch q.Name {
		case "cn.test.":
			ip = "114.114.114.114"
		case "overseas.test.":
			ip = "93.184.216.34" // 非 CN
		case "poison.test.":
			ip = "59.24.3.173" // 已知 GFW 投毒 IP
		case "bogon.test.":
			ip = "127.0.0.1" // Bogon
		case "nas.lan.":
			ip = "192.168.1.10" // 私有域免检
		}
		resp.Answer = []dns.RR{&dns.A{
			Hdr: dns.RR_Header{Name: q.Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 120},
			A:   net.ParseIP(ip),
		}}
		_ = w.WriteMsg(resp)
	})
	cleanAddr := startMockUDPServer(t, func(w dns.ResponseWriter, r *dns.Msg) {
		cleanHits.Add(1)
		resp := new(dns.Msg)
		resp.SetReply(r)
		q := r.Question[0]
		ip := "8.8.8.8"
		switch q.Name {
		case "poison.test.":
			ip = "1.1.1.2"
		case "bogon.test.":
			ip = "9.9.9.9"
		}
		resp.Answer = []dns.RR{&dns.A{
			Hdr: dns.RR_Header{Name: q.Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 120},
			A:   net.ParseIP(ip),
		}}
		_ = w.WriteMsg(resp)
	})

	cfg := config.DefaultConfig()
	cfg.Upstream = []string{"udp://" + domesticAddr}
	cfg.CleanDNS = []string{"udp://" + cleanAddr}
	cfg.BackupDNS = ""
	cfg.SplitLists = nil
	cfg.SourceEnabled = false
	cfg.EnableCloudflareCheck = false
	cfg.EnableAWSCheck = false
	cfg.AntiPollution = config.AntiPollutionConfig{
		Enabled:               true,
		Action:                config.PollutionActionFallback,
		CheckBogon:            true,
		CheckGFWIPs:           true,
		FallbackNonCN:         true,
		StripUnmatchedECS:     true,
		PrivateDomainSuffixes: []string{"lan", "local"},
	}

	h, err := NewRefactoredHandler(cfg, utils.NewEnhancedLogger("error", "test", false), nil)
	if err != nil {
		t.Fatalf("NewRefactoredHandler: %v", err)
	}
	t.Cleanup(h.Close)
	db := newTestISPDB(t, map[string]string{"chinatelecom.txt": "114.114.0.0/16\n"})
	h.ispDB.Store(db)

	ask := func(domain string) string {
		req := new(dns.Msg)
		req.SetQuestion(domain, dns.TypeA)
		req.RecursionDesired = true
		w := &captureWriter{}
		h.ServeDNS(w, req)
		return firstIPv4(w.msg)
	}

	if got := ask("cn.test."); got != "114.114.114.114" {
		t.Fatalf("国内域名应直接采用国内上游 114.114.114.114，实际 %q", got)
	}
	if cleanHits.Load() != 0 {
		t.Fatalf("国内域名不应触发 clean_dns 回退，实际触发 %d 次", cleanHits.Load())
	}
	if got := ask("nas.lan."); got != "192.168.1.10" {
		t.Fatalf("私有后缀 .lan 应免检 Bogon/非CN，实际 %q", got)
	}
	if got := ask("overseas.test."); got != "8.8.8.8" {
		t.Fatalf("非 CN IP 应自动回退 clean_dns(8.8.8.8)，实际 %q", got)
	}
	if got := ask("poison.test."); got != "1.1.1.2" {
		t.Fatalf("GFW 投毒 IP 应自动回退 clean_dns(1.1.1.2)，实际 %q", got)
	}
	if got := ask("bogon.test."); got != "9.9.9.9" {
		t.Fatalf("Bogon IP 应自动回退 clean_dns(9.9.9.9)，实际 %q", got)
	}
}

// TestAntiPollutionRaceIgnoresPollutedPlaintext 验证混配明文 UDP 与加密 DoH 竞速时，明文投毒抢答不会取消加密上游
func TestAntiPollutionRaceIgnoresPollutedPlaintext(t *testing.T) {
	logger := utils.NewEnhancedLogger("error", "test", false)
	detector := NewPollutionDetector(config.AntiPollutionConfig{
		Enabled:     true,
		CheckBogon:  true,
		CheckGFWIPs: true,
	}, logger)

	opt := NewSimpleModernOptimizer(logger, time.Second, time.Second)
	t.Cleanup(opt.Close)
	opt.pollutionSuspect = func(domain string, resp *dns.Msg, fromEnc bool) bool {
		return detector.CheckResponse(domain, resp, fromEnc, false, nil).Polluted
	}
	opt.udpQueryFunc = func(req *dns.Msg, server string) (*dns.Msg, error) {
		// 1ms 抢答已知 GFW 投毒 IP
		resp := new(dns.Msg)
		resp.SetReply(req)
		resp.Answer = []dns.RR{&dns.A{
			Hdr: dns.RR_Header{Name: req.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60},
			A:   net.ParseIP("59.24.3.173"),
		}}
		return resp, nil
	}
	opt.doHQueryFunc = func(req *dns.Msg, server string) (*dns.Msg, error) {
		time.Sleep(40 * time.Millisecond)
		resp := new(dns.Msg)
		resp.SetReply(req)
		resp.Answer = []dns.RR{&dns.A{
			Hdr: dns.RR_Header{Name: req.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60},
			A:   net.ParseIP("1.2.3.4"),
		}}
		return resp, nil
	}

	req := new(dns.Msg)
	req.SetQuestion("blocked.test.", dns.TypeA)
	res := opt.QueryCtx(context.Background(), req, []string{"udp://114.114.114.114:53", "https://1.1.1.1/dns-query"})
	if !res.HasSuccess || res.SuccessResult == nil || res.SuccessResult.Response == nil {
		t.Fatalf("竞速应返回加密上游干净结果，实际 %+v", res)
	}
	if got := firstIPv4(res.SuccessResult.Response); got != "1.2.3.4" {
		t.Fatalf("竞速应忽略明文投毒抢答并采用加密上游 1.2.3.4，实际 %q", got)
	}
}

// TestBootstrapAWSFilterAndResponseValidation 验证独立 Bootstrap、AWS 服务过滤与 RFC 5452 越权记录剥离
func TestBootstrapAWSFilterAndResponseValidation(t *testing.T) {
	// 1. Bootstrap 静态映射
	b := NewBootstrapResolver()
	b.Update([]string{"dns.custom.test=1.2.3.4"}, nil)
	ips, err := b.LookupHost(context.Background(), "dns.custom.test")
	if err != nil || len(ips) != 1 || ips[0] != "1.2.3.4" {
		t.Fatalf("Bootstrap 静态映射失败: ips=%v err=%v", ips, err)
	}

	// 2. AWS 服务过滤（默认仅 CLOUDFRONT，* 包含全部）
	cd := NewCloudDetector(utils.NewEnhancedLogger("error", "test", false), nil)
	sample := []byte(`{
		"prefixes": [
			{"ip_prefix": "13.32.0.0/15", "service": "CLOUDFRONT"},
			{"ip_prefix": "52.95.0.0/16", "service": "EC2"}
		]
	}`)
	v4, _, err := cd.parseAWSJSON(sample)
	if err != nil {
		t.Fatalf("parseAWSJSON: %v", err)
	}
	if len(v4) != 1 || v4[0].String() != "13.32.0.0/15" {
		t.Fatalf("默认应仅匹配 CLOUDFRONT，实际 %v", v4)
	}
	cd.SetAWSServices([]string{"*"})
	v4All, _, err := cd.parseAWSJSON(sample)
	if err != nil || len(v4All) != 2 {
		t.Fatalf("aws_services=['*'] 应匹配全部服务，实际 %v err=%v", v4All, err)
	}

	// 3. ValidateUpstreamResponse 剥离越权 Extra 非 OPT 记录
	req := new(dns.Msg)
	req.SetQuestion("example.com.", dns.TypeA)
	req.Id = 0x1234
	resp := new(dns.Msg)
	resp.SetReply(req)
	resp.SetEdns0(1232, false)
	resp.Extra = append(resp.Extra, &dns.A{
		Hdr: dns.RR_Header{Name: "evil.com.", Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 300},
		A:   net.ParseIP("6.6.6.6"),
	})
	if err := ValidateUpstreamResponse(req, resp, true); err != nil {
		t.Fatalf("ValidateUpstreamResponse: %v", err)
	}
	if len(resp.Extra) != 1 {
		t.Fatalf("应剥离越权 Extra A 记录仅保留 OPT，实际 Extra=%v", resp.Extra)
	}
	if _, ok := resp.Extra[0].(*dns.OPT); !ok {
		t.Fatalf("保留的 Extra 应为 OPT，实际 %T", resp.Extra[0])
	}
}
