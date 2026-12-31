package dns

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"strings"
	"sync/atomic"
	"time"

	"dnsPorxy/internal/config"
	"dnsPorxy/internal/safehttp"
	"dnsPorxy/internal/source"
	"dnsPorxy/internal/utils"

	"github.com/miekg/dns"
)

// 解析异常 / 污染标记（写入 query_logs.anomaly 与指标）
const (
	AnomalyNone             = ""
	AnomalyPollutedFallback = "polluted_fallback"
	AnomalyPollutedMarked   = "polluted_marked"
	AnomalyBogon            = "bogon"
	AnomalyNonCNFallback    = "non_cn_fallback"
	AnomalyEmptySuspect     = "empty_suspect"
)

const blacklistFetchTimeout = 15 * time.Second

// trieNode 二进制前缀树节点
type trieNode struct {
	children [2]*trieNode
	terminal bool
}

// trieSnapshot 不可变前缀树快照（v4/v6 分离，读路径零锁）
type trieSnapshot struct {
	v4    *trieNode
	v6    *trieNode
	count int
}

// PrefixTrie 基于不可变二进制 Trie 的高性能 IP 前缀匹配器。
// 读路径完全无锁，复杂度固定 O(32)/O(128)，供污染检测与云网段检测复用。
type PrefixTrie struct {
	root atomic.Pointer[trieSnapshot]
}

// NewPrefixTrie 创建空的 PrefixTrie
func NewPrefixTrie() *PrefixTrie {
	return &PrefixTrie{}
}

// Load 构建新前缀树并原子替换当前快照（正确处理 IPv4-mapped IPv6 前缀）
func (t *PrefixTrie) Load(prefixes []netip.Prefix) {
	if t == nil {
		return
	}
	var v4, v6 *trieNode
	count := 0
	for _, p := range prefixes {
		if !p.IsValid() {
			continue
		}
		addr := p.Addr()
		bits := p.Bits()
		if addr.Is4In6() {
			if bits < 96 {
				continue
			}
			addr = addr.Unmap()
			bits -= 96
		}
		switch {
		case addr.Is4():
			if bits < 0 || bits > 32 {
				continue
			}
			raw := netip.PrefixFrom(addr, bits).Masked().Addr().As4()
			var added bool
			v4, added = insertBits(v4, raw[:], bits, 0)
			if added {
				count++
			}
		case addr.Is6():
			if bits < 0 || bits > 128 {
				continue
			}
			raw := netip.PrefixFrom(addr, bits).Masked().Addr().As16()
			var added bool
			v6, added = insertBits(v6, raw[:], bits, 0)
			if added {
				count++
			}
		}
	}
	t.root.Store(&trieSnapshot{v4: v4, v6: v6, count: count})
}

// Contains 判断地址是否命中任一前缀，读路径完全无锁
func (t *PrefixTrie) Contains(addr netip.Addr) bool {
	if t == nil || !addr.IsValid() {
		return false
	}
	addr = addr.Unmap()
	snap := t.root.Load()
	if snap == nil {
		return false
	}
	if addr.Is4() {
		raw := addr.As4()
		return matchBits(snap.v4, raw[:], 32)
	}
	raw := addr.As16()
	return matchBits(snap.v6, raw[:], 128)
}

// Count 返回当前快照中去重后的前缀数量
func (t *PrefixTrie) Count() int {
	if t == nil {
		return 0
	}
	snap := t.root.Load()
	if snap == nil {
		return 0
	}
	return snap.count
}

func matchBits(node *trieNode, raw []byte, total int) bool {
	for depth := 0; depth <= total; depth++ {
		if node == nil {
			return false
		}
		if node.terminal {
			return true
		}
		if depth == total {
			return false
		}
		bit := (raw[depth>>3] >> (7 - uint(depth&7))) & 1
		node = node.children[bit]
	}
	return false
}

func insertBits(node *trieNode, raw []byte, bits, depth int) (*trieNode, bool) {
	if node == nil {
		node = &trieNode{}
	}
	if depth == bits {
		if node.terminal {
			return node, false
		}
		node.terminal = true
		return node, true
	}
	bit := (raw[depth>>3] >> (7 - uint(depth&7))) & 1
	child, added := insertBits(node.children[bit], raw, bits, depth+1)
	node.children[bit] = child
	return node, added
}

// ValidateUpstreamResponse 校验上游响应是否符合 RFC 5452（QR/ID/Question 一致性），
// 并剥离 Extra 段中非 OPT 的越权粘合记录以防缓存投毒。
func ValidateUpstreamResponse(req, resp *dns.Msg, checkID bool) error {
	if resp == nil {
		return errors.New("dns: nil upstream response")
	}
	if !resp.Response {
		return errors.New("dns: upstream message is not a response")
	}
	if checkID && req != nil && resp.Id != req.Id {
		return fmt.Errorf("dns: response id mismatch: got %d, want %d", resp.Id, req.Id)
	}
	if req != nil && len(req.Question) > 0 {
		if len(resp.Question) != 1 {
			return fmt.Errorf("dns: unexpected question count: %d", len(resp.Question))
		}
		q := req.Question[0]
		rq := resp.Question[0]
		if !strings.EqualFold(rq.Name, q.Name) {
			return fmt.Errorf("dns: question name mismatch: got %q, want %q", rq.Name, q.Name)
		}
		if rq.Qtype != q.Qtype || rq.Qclass != q.Qclass {
			return fmt.Errorf("dns: question type/class mismatch: got %d/%d, want %d/%d",
				rq.Qtype, rq.Qclass, q.Qtype, q.Qclass)
		}
	}
	stripUnsolicitedExtra(resp)
	return nil
}

// stripUnsolicitedExtra 原地清理 resp.Extra，仅保留 *dns.OPT
func stripUnsolicitedExtra(resp *dns.Msg) {
	if len(resp.Extra) == 0 {
		return
	}
	kept := resp.Extra[:0]
	for _, rr := range resp.Extra {
		if _, ok := rr.(*dns.OPT); ok {
			kept = append(kept, rr)
		}
	}
	if len(kept) == 0 {
		resp.Extra = nil
		return
	}
	resp.Extra = kept
}

// IsEncryptedUpstream 判断上游是否为加密传输（DoH/DoT/DoH3）
func IsEncryptedUpstream(server string) bool {
	trimmed := strings.TrimSpace(server)
	if trimmed == "" {
		return false
	}
	if host, _, _ := config.SplitUpstreamWeight(trimmed); strings.TrimSpace(host) != "" {
		trimmed = strings.TrimSpace(host)
	}
	lower := strings.ToLower(trimmed)
	return strings.HasPrefix(lower, "https://") ||
		strings.HasPrefix(lower, "tls://") ||
		strings.HasPrefix(lower, "h3://")
}

// AllEncryptedUpstreams 判断所有上游是否均为加密传输，空列表返回 false
func AllEncryptedUpstreams(upstreams []string) bool {
	if len(upstreams) == 0 {
		return false
	}
	for _, s := range upstreams {
		if !IsEncryptedUpstream(s) {
			return false
		}
	}
	return true
}

// HasMixedEncryption 判断上游集合是否同时包含加密上游与明文上游
func HasMixedEncryption(upstreams []string) bool {
	var hasEnc, hasPlain bool
	for _, s := range upstreams {
		if IsEncryptedUpstream(s) {
			hasEnc = true
		} else {
			hasPlain = true
		}
		if hasEnc && hasPlain {
			return true
		}
	}
	return false
}

// HasSOA 判断消息 Authority 段中是否包含 SOA 记录
func HasSOA(msg *dns.Msg) bool {
	if msg == nil {
		return false
	}
	for _, rr := range msg.Ns {
		if _, ok := rr.(*dns.SOA); ok {
			return true
		}
	}
	return false
}

// PollutionResult 描述一次污染检测的结果
type PollutionResult struct {
	Polluted bool
	Reason   string // "bogon" / "gfw_ip" / "non_cn" / "empty_no_soa"
	Detail   string
}

// PollutionDetector DNS 抗污染检测器（无锁 Trie + 原子配置，读路径零竞争）
type PollutionDetector struct {
	cfg        atomic.Pointer[config.AntiPollutionConfig]
	bogonTrie  *PrefixTrie
	gfwTrie    *PrefixTrie
	customTrie *PrefixTrie
	logger     *utils.EnhancedLogger
}

// 标准 Bogon / 保留 / Fake-IP 地址段
var defaultBogonPrefixStrings = []string{
	"0.0.0.0/8",
	"10.0.0.0/8",
	"100.64.0.0/10",
	"127.0.0.0/8",
	"169.254.0.0/16",
	"172.16.0.0/12",
	"192.0.0.0/24",
	"192.0.2.0/24",
	"192.168.0.0/16",
	"198.18.0.0/15",
	"198.51.100.0/24",
	"203.0.113.0/24",
	"224.0.0.0/4",
	"240.0.0.0/4",
	"::/128",
	"::1/128",
	"100::/64",
	"2001:db8::/32",
	"fc00::/7",
	"fe80::/10",
	"ff00::/8",
}

// 高置信度已知 GFW DNS 投毒 IPv4 地址（仅单 /32，不含任何合法 CDN 网段）
var defaultGFWIPv4Strings = []string{
	"4.36.66.178",
	"8.7.198.45",
	"37.61.54.158",
	"46.82.174.68",
	"59.24.3.173",
	"64.33.88.161",
	"64.33.99.47",
	"64.66.163.251",
	"65.104.202.252",
	"65.160.219.113",
	"66.45.252.237",
	"72.14.205.99",
	"72.14.205.104",
	"78.16.49.15",
	"93.46.8.89",
	"128.121.126.139",
	"159.106.121.75",
	"169.132.13.103",
	"192.67.198.6",
	"202.106.1.2",
	"202.181.7.85",
	"203.161.230.171",
	"203.98.7.65",
	"207.12.88.98",
	"208.56.31.43",
	"209.36.73.33",
	"209.145.54.50",
	"209.220.30.174",
	"211.94.66.147",
	"213.169.251.35",
	"216.221.188.182",
	"216.234.179.13",
	"243.185.187.39",
}

// NewPollutionDetector 创建抗污染检测器并预加载 Bogon 段与已知 GFW 投毒 IP
func NewPollutionDetector(cfg config.AntiPollutionConfig, logger *utils.EnhancedLogger) *PollutionDetector {
	d := &PollutionDetector{
		bogonTrie:  NewPrefixTrie(),
		gfwTrie:    NewPrefixTrie(),
		customTrie: NewPrefixTrie(),
		logger:     logger,
	}
	d.bogonTrie.Load(parsePrefixes(defaultBogonPrefixStrings))
	d.gfwTrie.Load(gfwIPPrefixes(defaultGFWIPv4Strings))
	cfgCopy := cfg
	d.cfg.Store(&cfgCopy)
	return d
}

// UpdateConfig 原子替换配置
func (d *PollutionDetector) UpdateConfig(cfg config.AntiPollutionConfig) {
	if d == nil {
		return
	}
	cfgCopy := cfg
	d.cfg.Store(&cfgCopy)
}

// Config 读取当前配置快照
func (d *PollutionDetector) Config() config.AntiPollutionConfig {
	if d == nil {
		return config.AntiPollutionConfig{}
	}
	if c := d.cfg.Load(); c != nil {
		return *c
	}
	return config.AntiPollutionConfig{}
}

// ReloadBlacklist 从本地文件与/或远程 URL 重新加载自定义污染 IP/CIDR 黑名单
func (d *PollutionDetector) ReloadBlacklist(filePath, url string) error {
	if d == nil {
		return errors.New("dns: nil pollution detector")
	}
	filePath = strings.TrimSpace(filePath)
	url = strings.TrimSpace(url)
	if filePath == "" && url == "" {
		d.customTrie.Load(nil)
		return nil
	}
	var lines []string
	if filePath != "" {
		data, err := os.ReadFile(filePath)
		if err != nil {
			return fmt.Errorf("dns: read blacklist file %q: %w", filePath, err)
		}
		lines = append(lines, strings.Split(string(data), "\n")...)
	}
	if url != "" {
		ctx, cancel := context.WithTimeout(context.Background(), blacklistFetchTimeout)
		defer cancel()
		data, err := safehttp.FetchBytes(ctx, url, safehttp.Options{
			Timeout:   blacklistFetchTimeout,
			MaxBytes:  safehttp.DefaultMaxFileBytes,
			AllowHTTP: true,
			Validator: safehttp.ValidateTextNotHTML,
		})
		if err != nil {
			return fmt.Errorf("dns: fetch blacklist url %q: %w", url, err)
		}
		lines = append(lines, strings.Split(string(data), "\n")...)
	}
	prefixes := parseBlacklistLines(lines)
	d.customTrie.Load(prefixes)
	if d.logger != nil {
		d.logger.Info("🛡️ [防污染自定义黑名单已重载] ", map[string]interface{}{
			"rule":     "POLLUTION_BLACKLIST_RELOADED",
			"prefixes": d.customTrie.Count(),
		})
	}
	return nil
}

// IsPrivateDomain 判断域名是否命中配置的私有域名后缀（大小写不敏感，按点边界匹配）
func (d *PollutionDetector) IsPrivateDomain(domain string) bool {
	if d == nil {
		return false
	}
	name := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(domain)), ".")
	if name == "" {
		return false
	}
	cfg := d.cfg.Load()
	if cfg == nil || len(cfg.PrivateDomainSuffixes) == 0 {
		return false
	}
	for _, suffix := range cfg.PrivateDomainSuffixes {
		s := strings.TrimPrefix(strings.TrimSuffix(strings.ToLower(strings.TrimSpace(suffix)), "."), ".")
		if s == "" {
			continue
		}
		if name == s || strings.HasSuffix(name, "."+s) {
			return true
		}
	}
	return false
}

// CheckResponse 对上游响应执行污染判定，返回首个命中的原因。
// 当 checkNonCN=true 且 ispDB 已加载中国运营商段数据时，若应答含非中国 IP 将判定为 non_cn。
func (d *PollutionDetector) CheckResponse(domain string, resp *dns.Msg, fromEncrypted bool, checkNonCN bool, ispDB *source.DB) PollutionResult {
	if d == nil || resp == nil {
		return PollutionResult{}
	}
	cfg := d.cfg.Load()
	if cfg == nil || !cfg.Enabled {
		return PollutionResult{}
	}
	if resp.Rcode != dns.RcodeSuccess {
		return PollutionResult{}
	}
	if len(resp.Answer) == 0 {
		if !fromEncrypted && !HasSOA(resp) {
			return PollutionResult{
				Polluted: true,
				Reason:   "empty_no_soa",
				Detail:   "plaintext NODATA without SOA",
			}
		}
		return PollutionResult{}
	}
	ips := extractAnswerIPs(resp)
	if len(ips) == 0 {
		return PollutionResult{}
	}
	private := d.IsPrivateDomain(domain)
	if cfg.CheckBogon && !private {
		for _, ip := range ips {
			if d.bogonTrie.Contains(ip) {
				return PollutionResult{Polluted: true, Reason: "bogon", Detail: ip.String()}
			}
		}
	}
	if cfg.CheckGFWIPs {
		for _, ip := range ips {
			if d.gfwTrie.Contains(ip) || d.customTrie.Contains(ip) {
				return PollutionResult{Polluted: true, Reason: "gfw_ip", Detail: ip.String()}
			}
		}
	}
	// 仅在运营商段库确实已加载数据时启用非 CN 判定，避免空库把全部域名误判为非 CN
	if checkNonCN && ispDB != nil && ispDB.HasData() && !private {
		for _, ip := range ips {
			if !ispDB.IsChinaIP(ip) {
				return PollutionResult{Polluted: true, Reason: "non_cn", Detail: ip.String()}
			}
		}
	}
	return PollutionResult{}
}

func extractAnswerIPs(resp *dns.Msg) []netip.Addr {
	ips := make([]netip.Addr, 0, len(resp.Answer))
	for _, rr := range resp.Answer {
		switch v := rr.(type) {
		case *dns.A:
			if v == nil || v.A == nil {
				continue
			}
			if ip, ok := netip.AddrFromSlice(v.A); ok {
				ips = append(ips, ip.Unmap())
			}
		case *dns.AAAA:
			if v == nil || v.AAAA == nil {
				continue
			}
			if ip, ok := netip.AddrFromSlice(v.AAAA); ok {
				ips = append(ips, ip.Unmap())
			}
		}
	}
	return ips
}

func parsePrefixes(raw []string) []netip.Prefix {
	out := make([]netip.Prefix, 0, len(raw))
	for _, s := range raw {
		if p, err := netip.ParsePrefix(s); err == nil {
			out = append(out, p)
		}
	}
	return out
}

func gfwIPPrefixes(raw []string) []netip.Prefix {
	out := make([]netip.Prefix, 0, len(raw))
	for _, s := range raw {
		addr, err := netip.ParseAddr(s)
		if err != nil {
			continue
		}
		addr = addr.Unmap()
		if !addr.Is4() {
			continue
		}
		out = append(out, netip.PrefixFrom(addr, 32))
	}
	return out
}

func parseBlacklistLines(lines []string) []netip.Prefix {
	prefixes := make([]netip.Prefix, 0, len(lines))
	for _, line := range lines {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if i := strings.IndexByte(line, '#'); i >= 0 {
			line = strings.TrimSpace(line[:i])
			if line == "" {
				continue
			}
		}
		if strings.Contains(line, "/") {
			if p, err := netip.ParsePrefix(line); err == nil {
				prefixes = append(prefixes, p)
			}
			continue
		}
		if addr, err := netip.ParseAddr(line); err == nil {
			addr = addr.Unmap()
			switch {
			case addr.Is4():
				prefixes = append(prefixes, netip.PrefixFrom(addr, 32))
			case addr.Is6():
				prefixes = append(prefixes, netip.PrefixFrom(addr, 128))
			}
		}
	}
	return prefixes
}
