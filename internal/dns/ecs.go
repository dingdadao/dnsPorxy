package dns

import (
	"fmt"
	"net"
	"net/netip"

	"github.com/miekg/dns"
)

// ecsDefaultUDPSize 客户端未带 OPT 而又需注入 ECS 时，新建 OPT 使用的 UDP payload size
// （RFC 6891 推荐的 1232，避免响应在常见 MTU 下发生分片）
const ecsDefaultUDPSize = 1232

// applySplitECS 准备发往上游的请求：命中分流列表时按该列表的 ECS 策略处理，
// 未命中列表时不干预（沿用既有转发行为）。
// 需要改动时在 req 的副本上操作——req 会被 single-flight 与缓存复用，原地修改会并发污染。
// clientIP 为本次查询还原出的真实客户端地址：Auto 模式下用它推导 ECS 前缀，
// 手动模式下被忽略（保持原有行为）。
func applySplitECS(req *dns.Msg, d SplitDecision, clientIP netip.Addr) *dns.Msg {
	if !d.Matched {
		return req
	}
	var inject *netip.Prefix
	var p netip.Prefix
	var ok bool
	if d.ECS.Auto {
		// 自动模式：按真实客户端 IP 推导（内网/无效地址会返回 ok=false，此时只剥离不注入）
		p, ok = d.ECS.ResolveFrom(clientIP)
	} else {
		p, ok = d.ECS.Resolve()
	}
	if ok {
		inject = &p
	}
	out := req.Copy()
	applyECS(out, inject)
	return out
}

// applyECS 装卸请求中的 EDNS Client Subnet：
// inject == nil 时只剥离客户端自带的 ECS（开关未打开＝不传，且避免上游按客户端网段返回而污染共享缓存）；
// inject != nil 时先剥离客户端的、再注入本地的。
// 只增删 EDNS0_SUBNET 这一个 option，保留 OPT 本身：客户端通告的 UDP payload size 与 DO 位
// 直接影响上游的响应截断与 DNSSEC 处理，不能丢。
func applyECS(msg *dns.Msg, inject *netip.Prefix) {
	if msg == nil {
		return
	}

	opt := msg.IsEdns0()
	if opt == nil {
		if inject == nil {
			return // 客户端本就没带 OPT，也无需注入
		}
		msg.SetEdns0(ecsDefaultUDPSize, false)
		if opt = msg.IsEdns0(); opt == nil {
			return
		}
	}

	// 剥离已有 ECS，其余 option 原样保留
	kept := opt.Option[:0]
	for _, o := range opt.Option {
		if _, isSubnet := o.(*dns.EDNS0_SUBNET); !isSubnet {
			kept = append(kept, o)
		}
	}
	opt.Option = kept

	if inject == nil {
		return
	}

	family := uint16(1) // RFC 7871：1=IPv4，2=IPv6
	if inject.Addr().Is6() {
		family = 2
	}
	opt.Option = append(opt.Option, &dns.EDNS0_SUBNET{
		Code:          dns.EDNS0SUBNET,
		Family:        family,
		SourceNetmask: uint8(inject.Bits()),
		Address:       inject.Addr().AsSlice(),
	})
}

// findSubnet 取出报文 OPT 中的 ECS option（无 OPT 或无 ECS 时返回 nil）
func findSubnet(msg *dns.Msg) *dns.EDNS0_SUBNET {
	if msg == nil {
		return nil
	}
	opt := msg.IsEdns0()
	if opt == nil {
		return nil
	}
	for _, o := range opt.Option {
		if s, ok := o.(*dns.EDNS0_SUBNET); ok {
			return s
		}
	}
	return nil
}

// cloneSubnet 深拷贝 ECS option：Address 是切片，直接共享会随原报文被改写而串味
func cloneSubnet(s *dns.EDNS0_SUBNET) *dns.EDNS0_SUBNET {
	if s == nil {
		return nil
	}
	cp := *s
	cp.Address = append(net.IP(nil), s.Address...)
	return &cp
}

// ecsDesc 描述报文实际携带的 ECS（供日志排查线路问题），未携带时返回 "none"
func ecsDesc(msg *dns.Msg) string {
	s := findSubnet(msg)
	if s == nil {
		return "none"
	}
	return fmt.Sprintf("%s/%d", s.Address.String(), s.SourceNetmask)
}

// applyQueryECS 准备发往上游的请求：
//   - 命中分流列表/分组兜底（d.Matched）→ 按该策略注入或剥离 ECS；
//   - 未命中任何列表（!d.Matched）→ 若 stripUnmatched=true，则剥离客户端自带 ECS，
//     防止外部客户端携带异地 ECS 污染全局共享缓存（防串味与缓存放大）。
func applyQueryECS(req *dns.Msg, d SplitDecision, clientIP netip.Addr, stripUnmatched bool) *dns.Msg {
	if d.Matched {
		return applySplitECS(req, d, clientIP)
	}
	if !stripUnmatched || findSubnet(req) == nil {
		return req
	}
	out := req.Copy()
	applyECS(out, nil)
	return out
}

// responseECSScope 读取上游响应 OPT 中 EDNS0_SUBNET 的 ScopeNetmask（RFC 7871 §6）。
// 返回 (scopeBits, true) 表示上游显式声明了结果适用掩码（0 表示全球/全网统一结果）。
func responseECSScope(resp *dns.Msg) (int, bool) {
	s := findSubnet(resp)
	if s == nil {
		return 0, false
	}
	return int(s.SourceScope), true
}

// effectiveCacheScope 计算一次查询的有效缓存作用域与可选的共享基础作用域：
//  1. 命中域名分流列表（d.FromSplitList）：
//     当客户端分组未覆写该列表的 ECS / 云替换目标时，对内（lan）与对外（三网/其他）
//     自动共享同一份 "list:<ListName>" 缓存，避免多组重复回源与内存翻倍；
//     若分组覆写了 ECS 或在开启云检测的列表上覆写/禁用了云替换，则叠加最小隔离后缀。
//  2. 未命中域名分流列表（走分组兜底或全局上游）：
//     按客户端分组 scope 隔离（lan / telecom / unicom / cmcc / other / c:<name> / "-"）。
//  3. 开启 ECS Auto 模式且成功推导前缀时，叠加 "|ecs:<prefix>"，同时返回专用全局共享作用域
//     "<base>|ecs:0"，供上游返回 RFC 7871 ScopeNetmask=0 时写入全网共享缓存；
//     刻意与裸 <base> 隔离，防止内网（LAN）无 ECS 的出口解析结果串味到公网三网 ECS 查询。
func effectiveCacheScope(clientScope string, cd ClientDecision, d SplitDecision, clientIP netip.Addr) (primaryScope, sharedBaseScope string) {
	base := clientScope
	if base == "" {
		base = "-"
	}
	if d.FromSplitList && d.ListName != "" {
		base = "list:" + d.ListName
		// 若分组对分流列表覆写了手动 ECS，需隔离（Auto 模式本身会在下方叠加 |ecs:<prefix>）
		if cd.Matched && cd.ECS.Enabled && !cd.ECS.Auto {
			if p, ok := cd.ECS.Resolve(); ok {
				base += "|gecs:" + p.String()
			}
		}
		// 仅当该列表开启云检测且分组改变了云替换模式时，隔离云替换结果
		if d.EnableCloudCheck && cd.Matched {
			switch cd.CloudReplace.EffectiveMode() {
			case "disable":
				base += "|cr:off"
			case "override":
				base += "|cr:" + cd.Scope
			}
		}
	}

	if d.Matched && d.ECS.Enabled && d.ECS.Auto {
		if p, ok := d.ECS.ResolveFrom(clientIP); ok {
			return base + "|ecs:" + p.String(), base + "|ecs:0"
		}
	}
	return base, ""
}
// cacheScopeFor 在客户端线路 scope 的基础上，为 ECS 自动模式再叠加一层「推导前缀」分区。
//
// 背景：ecs.auto 按真实客户端 IP 推导待注入的 ECS 前缀，同一个域名在 203.0.113.0/24 与
// 198.51.100.0/24 可能解析出完全不同的就近结果。缓存键只有 (scope, domain, qtype)，
// 若不把前缀计入 scope，先解析的网段会把结果串给后续所有网段，ECS 就失去意义。
// 手动 ECS（固定 subnet）不需要分区：所有客户端拿到的本来就是同一份结果。
func cacheScopeFor(scope string, d SplitDecision, clientIP netip.Addr) string {
	if !d.Matched || !d.ECS.Enabled || !d.ECS.Auto {
		return scope
	}
	p, ok := d.ECS.ResolveFrom(clientIP)
	if !ok {
		return scope // 内网/无效地址不注入 ECS，也就不需要分区
	}
	if scope == "" {
		scope = "-"
	}
	return scope + "|ecs:" + p.String()
}

// buildReplaceQuery 构造云替换的第二跳回源请求（替换域名 / 其 CNAME 目标）。
//
// 该请求必须与主查询用同一套 ECS 语义，否则替换域名会按代理出口位置解析，
// 拿到与客户端线路不匹配的 IP——这正是「替换后线路不对」的根因。
// 做法：先继承客户端 OPT（UDP payload size / DO）与自带 ECS，再交给 applySplitECS 统一裁决：
//   - 命中分流列表且开启 ECS → 剥离客户端 ECS，注入列表预设线路
//   - 命中分流列表但未开 ECS → 剥离客户端 ECS（不打开不传）
//   - 未命中分流列表 → 原样透传客户端自带 ECS
func buildReplaceQuery(reqID uint16, name string, qtype uint16, clientReq *dns.Msg, d SplitDecision, clientIP netip.Addr) *dns.Msg {
	out := new(dns.Msg)
	out.SetQuestion(dns.Fqdn(name), qtype)
	out.Id = reqID

	if clientReq != nil {
		if opt := clientReq.IsEdns0(); opt != nil {
			out.SetEdns0(opt.UDPSize(), opt.Do())
			if subnet := findSubnet(clientReq); subnet != nil {
				if outOpt := out.IsEdns0(); outOpt != nil {
					outOpt.Option = append(outOpt.Option, cloneSubnet(subnet))
				}
			}
		}
	}

	return applySplitECS(out, d, clientIP)
}
