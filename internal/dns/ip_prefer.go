package dns

import (
	"net/netip"
	"time"

	"dnsPorxy/internal/config"
	"dnsPorxy/internal/querylog"

	"github.com/miekg/dns"
)

// effectiveIPPrefer 生效档位：列表级优先，列表未配置（空值）时回退全局默认
func effectiveIPPrefer(global string, d SplitDecision) string {
	if d.IPPrefer != "" {
		return d.IPPrefer
	}
	return global
}

// filterAAAA 按 A/AAAA 偏好档位决定是否抑制本次查询。
// 语义前提：客户端 QTYPE 永远被尊重（查A回A、查AAAA回AAAA），"优先A"只能靠抑制被查类型（返回空 NODATA）实现。
//   - only_a：查询AAAA一律置空
//   - prefer_a：仅当域名确有 A 记录时置空（纯 v6 域名照常返回 AAAA，避免整体不可达）
//   - prefer_aaaa / 不干预：不抑制（查A与查AAAA都照常解析）
//
// 返回 true 表示已写出空 NODATA 响应，调用方应立即返回。
//
// filterAAAA 为兼容调用（测试与旧路径）：自行解析路由后交给 filterAAAAWithRoute。
func (h *RefactoredHandler) filterAAAA(w dns.ResponseWriter, req *dns.Msg, domain string, qtype uint16, scope string) bool {
	return h.filterAAAAWithRoute(w, req, domain, qtype, h.buildRoute(w, domain, scope))
}

// filterAAAAWithRoute 用已解析好的路由做偏好判定：decision 与 cacheScope 与主查询完全一致
// （分组 ECS 覆写、ECS 自动分区都包含在内），避免 A 记录判定读到别的线路/网段的缓存。
func (h *RefactoredHandler) filterAAAAWithRoute(w dns.ResponseWriter, req *dns.Msg, domain string, qtype uint16, route queryRoute) bool {
	if qtype != dns.TypeAAAA {
		return false // 查A的请求永不被本策略影响，也不会因此触发任何额外查询
	}
	d := route.decision
	prefer := effectiveIPPrefer(h.getConfig().IPPrefer, d)
	if prefer != config.IPPreferOnlyA && prefer != config.IPPreferA {
		return false
	}

	// prefer_a 需要确认域名存在 A 记录，这是该档位唯一的上游额外开销（缓存优先；
	// 未命中时走统一流水线 resolveIPPipeline，保证补查的 A 同样经过防污染与云替换，
	// 绝不再将未替换的原始云 IP 写入普通缓存导致后续 A 查询绕过云替换）
	lookupDNS := ""
	reason := "只能A：AAAA 一律置空"
	if prefer == config.IPPreferA {
		hasA, server := h.hasARecordWithRoute(domain, route)
		if !hasA {
			return false // 无 A 记录（纯 v6 域名）：放行，照常返回上游 AAAA
		}
		lookupDNS = server
		reason = "优先A：域名存在 A 记录，置空 AAAA"
	}

	start := time.Now()
	resp := &dns.Msg{}
	resp.SetReply(req)
	resp.RecursionAvailable = true
	resp.Authoritative = false
	h.writeResponse(w, req, resp)

	// 这是每次 AAAA 查询都会走的正常分支，按 Info 记录会占到日志总量的 90%+，降为 Debug
	h.Logger.Debug("🚫 [A/AAAA 偏好策略置空] ", map[string]interface{}{
		"rule":        "IP_PREFER_FILTERED",
		"domain":      domain,
		"qtype":       dns.TypeToString[dns.TypeAAAA],
		"client_addr": clientAddr(w),
		"ip_prefer":   prefer,
		"list":        d.ListName,
	})

	e := querylog.Entry{
		Domain: domain, QType: dns.TypeToString[dns.TypeAAAA],
		Action: querylog.ActionFiltered, ListName: d.ListName,
		Rcode: dns.RcodeToString[dns.RcodeSuccess], Answers: reason,
		ElapsedMS: time.Since(start).Milliseconds(),
	}
	// prefer_a 为判定确实发过 A 查询时才记录上游与解析模式
	if lookupDNS != "" {
		e.DNS = lookupDNS
		e.DNSMode = d.DNSMode
	}
	h.recordQuery(w, e)
	return true
}

// hasARecord 兼容旧调用，委托 hasARecordWithRoute
func (h *RefactoredHandler) hasARecord(domain string, d SplitDecision, cacheScope string, clientIP netip.Addr) (bool, string) {
	return h.hasARecordWithRoute(domain, queryRoute{
		scope:      cacheScope,
		decision:   d,
		clientIP:   clientIP,
		cacheScope: cacheScope,
	})
}

// hasARecordWithRoute 判断域名是否存在 A 记录：先读缓存（含共享基础作用域），
// 未命中时走统一单飞流水线 resolveIPPipeline（包含防污染回退 + 云检测与云替换），
// 彻底解决「先查 AAAA 触发补查 A 时把原始云 IP 写入普通缓存、后续 A 查询绕过云替换」的缺陷。
func (h *RefactoredHandler) hasARecordWithRoute(domain string, route queryRoute) (bool, string) {
	if s, ok := h.lookupCacheServe(route, domain, dns.TypeA); ok {
		if m := new(dns.Msg); m.Unpack(s.Wire) == nil {
			return hasIPv4Answer(m), ""
		}
	}
	if m := h.lookupCacheMeta(route, domain, dns.TypeA); m.Hit && m.Response != nil {
		return hasIPv4Answer(m.Response), ""
	}

	req := &dns.Msg{}
	req.SetQuestion(dns.Fqdn(domain), dns.TypeA)
	req.RecursionDesired = true
	res := h.resolveIPPipeline(req, domain, dns.TypeA, route)
	if res.err != nil || res.resp == nil {
		h.Logger.Debug("⚠️ [A/AAAA 偏好判定补查 A 失败，放行 AAAA] ", map[string]interface{}{
			"rule":   "IP_PREFER_LOOKUP_A_FAILED",
			"domain": domain,
			"error":  fmtErr(res.err),
		})
		return false, ""
	}
	return hasIPv4Answer(res.resp), res.server
}

func fmtErr(err error) string {
	if err == nil {
		return "empty response"
	}
	return err.Error()
}

// hasIPv4Answer 响应中是否存在 A 记录（仅成功响应才算有）
func hasIPv4Answer(resp *dns.Msg) bool {
	if resp == nil || resp.Rcode != dns.RcodeSuccess {
		return false
	}
	for _, rr := range resp.Answer {
		if _, ok := rr.(*dns.A); ok {
			return true
		}
	}
	return false
}
