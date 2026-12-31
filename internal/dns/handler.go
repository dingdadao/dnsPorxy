package dns

import (
	"context"
	"encoding/binary"
	"fmt"
	"net/netip"
	"runtime/debug"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"dnsPorxy/internal/config"
	"dnsPorxy/internal/metrics"
	"dnsPorxy/internal/querylog"
	"dnsPorxy/internal/source"
	"dnsPorxy/internal/utils"

	"github.com/miekg/dns"
	"golang.org/x/sync/singleflight"
)

// hasModernProtocols 检查是否包含现代协议或新格式（统一URL scheme）
func hasModernProtocols(upstreams []string) bool {
	for _, upstream := range upstreams {
		if strings.HasPrefix(upstream, "udp://") ||
			strings.HasPrefix(upstream, "tcp://") ||
			strings.HasPrefix(upstream, "https://") ||
			strings.HasPrefix(upstream, "tls://") ||
			strings.HasPrefix(upstream, "h3://") {
			return true
		}
	}
	return false
}

// getProtocolTypes 获取协议类型列表
func getProtocolTypes(upstreams []string) []string {
	protocolSet := make(map[string]bool)
	for _, upstream := range upstreams {
		if strings.HasPrefix(upstream, "udp://") {
			protocolSet["UDP"] = true
		} else if strings.HasPrefix(upstream, "tcp://") {
			protocolSet["TCP"] = true
		} else if strings.HasPrefix(upstream, "https://") {
			protocolSet["DoH"] = true
		} else if strings.HasPrefix(upstream, "tls://") {
			protocolSet["DoT"] = true
		} else if strings.HasPrefix(upstream, "h3://") {
			protocolSet["DoH3"] = true
		} else {
			protocolSet["UDP/TCP"] = true
		}
	}

	var protocols []string
	for protocol := range protocolSet {
		protocols = append(protocols, protocol)
	}
	return protocols
}

// RefactoredHandler 重构后的DNS处理器
type RefactoredHandler struct {
	cfgMu  sync.RWMutex
	config *config.Config
	Logger *utils.EnhancedLogger // 改为公共字段

	// 核心组件
	cacheManager   *CacheManager
	cloudDetector  *CloudDetector
	queryOptimizer interface{} // 可以是 *FastQueryOptimizer 或 *SimpleModernOptimizer
	matcherHandler *MatcherHandler
	cloudHandler   *CloudHandler
	refreshHandler *RefreshHandler
	fileLoader     *FileLoader
	taskScheduler  *TaskScheduler

	// 新增处理器
	cnameProcessor  *CNAMEProcessor
	cloudProcessor  *CloudProcessor
	overrideMatcher *OverrideMatcher // 本地域名篡改匹配器（最高优先级）

	// 入站加密与客户端维度分流
	certStore          *CertStore
	clientGroupMatcher *ClientGroupMatcher
	guard              *InboundGuard
	pollutionDetector  *PollutionDetector
	bootstrapResolver  *BootstrapResolver
	proxyPool          *ProxyPool

	// 并发 miss 合并：同一 scope+域名+qtype+模式+上游集合的回源只发一次
	upstreamFlight singleflight.Group

	// 路由感知的后台异步刷新队列（用于 RFC 8767 Serve-Stale 与热点临期预取）
	routeRefreshCh   chan routeRefreshTask
	routeRefreshSet  map[string]struct{}
	routeRefreshMu   sync.Mutex
	routeRefreshStop chan struct{}
	routeRefreshOnce sync.Once
	routeRefreshWG   sync.WaitGroup

	// 运营商段库（按运营商自动分组的数据来源）
	sourceMu       sync.Mutex
	ispDB          atomic.Pointer[source.DB] // nil 表示当前未启用运营商识别
	ispDBDir       string                    // 已加载的段库目录，用于识别目录变更
	sourceAutoStop func()                    // 段库定时更新停止函数；nil 表示未启用
	sourceAutoKey  string                    // 已生效的自动更新参数（baseURL|hours），用于识别参数变更

	// 解析日志（进程级，独立于处理器生命周期，可为 nil 表示不记录）
	queryLog *querylog.Store

	// 连接池
	dotConnPool  *DoTConnPool
	dohConnPool  *DoHConnPool
	doh3ConnPool *DoH3ConnPool
	udpConnPool  *UDPConnPool
	tcpConnPool  *TCPConnPool

	ctx    context.Context
	cancel context.CancelFunc
}

// NewRefactoredHandler 创建新的重构后处理器（qlog 为进程级解析日志库，可为 nil）
func NewRefactoredHandler(cfg *config.Config, logger *utils.EnhancedLogger, qlog *querylog.Store) (*RefactoredHandler, error) {
	ctx, cancel := context.WithCancel(context.Background())

	// 创建核心组件（移除指标系统）
	cloudDetector := NewCloudDetector(logger, nil)

	// 设置替换域名与 AWS 服务过滤配置
	cloudDetector.SetReplaceDomains(cfg.ReplaceCFDomain, cfg.ReplaceAWSDomain)
	cloudDetector.SetReplaceDomainsAll(allReplaceDomains(cfg))
	cloudDetector.SetAWSServices(cfg.AWSServices)

	// 独立 Bootstrap 解析器与上游出站代理池
	bootstrapResolver := NewBootstrapResolver()
	bootstrapResolver.Update(cfg.BootstrapDNS, cfg.Upstream)
	proxyPool := NewProxyPool(logger)
	proxyPool.Update(cfg.UpstreamProxies, cfg.ProxyFallbackDirect)

	// 创建连接池并统一注入 BootstrapResolver 与 ProxyPool
	dotConnPool := NewDoTConnPool()
	dotConnPool.SetBootstrap(bootstrapResolver)
	dotConnPool.SetBootstrapResolver(cfg.Upstream)
	dotConnPool.SetProxyPool(proxyPool)
	dohConnPool := NewDoHConnPool()
	dohConnPool.SetBootstrap(bootstrapResolver)
	dohConnPool.SetProxyPool(proxyPool)
	doh3ConnPool := NewDoH3ConnPool()
	doh3ConnPool.SetBootstrap(bootstrapResolver)
	udpConnPool := NewUDPConnPool()
	tcpConnPool := NewTCPConnPool()

	// 防污染检测器
	pollutionDetector := NewPollutionDetector(cfg.AntiPollution, logger)
	if cfg.AntiPollution.BlacklistFile != "" || cfg.AntiPollution.BlacklistURL != "" {
		go func(filePath, url string) {
			if err := pollutionDetector.ReloadBlacklist(filePath, url); err != nil {
				logger.Warn("⚠️ [防污染自定义黑名单加载失败] ", map[string]interface{}{
					"error": err.Error(),
				})
			}
		}(cfg.AntiPollution.BlacklistFile, cfg.AntiPollution.BlacklistURL)
	}

	// 创建缓存管理器（云检测统一在查询流程中执行，缓存层不做云检测）
	cacheManager := NewCacheManager(cfg, logger)

	// 初始化处理器结构体
	handler := &RefactoredHandler{
		config:            cfg,
		Logger:            logger, // 使用公共字段
		cacheManager:      cacheManager,
		cloudDetector:     cloudDetector,
		pollutionDetector: pollutionDetector,
		bootstrapResolver: bootstrapResolver,
		proxyPool:         proxyPool,
		dotConnPool:       dotConnPool,
		dohConnPool:       dohConnPool,
		doh3ConnPool:      doh3ConnPool,
		udpConnPool:       udpConnPool,
		tcpConnPool:       tcpConnPool,
		queryLog:          qlog,
		routeRefreshCh:    make(chan routeRefreshTask, 1024),
		routeRefreshSet:   make(map[string]struct{}),
		routeRefreshStop:  make(chan struct{}),
		ctx:               ctx,
		cancel:            cancel,
	}

	// 根据上游配置选择查询优化器
	var queryOptimizer interface{}
	if hasModernProtocols(cfg.Upstream) {
		// 使用简化的现代查询优化器，传入现代协议超时
		modernOptimizer := NewSimpleModernOptimizer(logger, cfg.Timeout, cfg.ModernTimeout)
		// 设置各种协议的查询函数，使用连接池
		modernOptimizer.udpQueryFunc = handler.getUDPQueryFunc()
		modernOptimizer.tcpQueryFunc = handler.getTCPQueryFunc()
		modernOptimizer.doHQueryFunc = handler.getDoHQueryFunc()
		modernOptimizer.doTQueryFunc = handler.getDoTQueryFunc()
		modernOptimizer.doH3QueryFunc = handler.getDoH3QueryFunc()
		// 混配明文+加密上游竞速时，阻断明文污染包/无SOA空包抢答取消加密查询
		modernOptimizer.pollutionSuspect = func(domain string, resp *dns.Msg, fromEnc bool) bool {
			return pollutionDetector.CheckResponse(domain, resp, fromEnc, false, nil).Polluted
		}
		queryOptimizer = modernOptimizer
		logger.Info("🚀 [使用现代DNS查询优化器] ", map[string]interface{}{
			"rule":           "MODERN_OPTIMIZER_SELECTED",
			"protocols":      getProtocolTypes(cfg.Upstream),
			"timeout":        cfg.Timeout.String(),
			"modern_timeout": cfg.ModernTimeout.String(),
		})
	} else {
		// 使用传统查询优化器
		queryOptimizer = NewFastQueryOptimizer(logger, nil, cfg.Timeout)
		logger.Info("🚀 [使用传统 DNS查询优化器] ", map[string]interface{}{
			"rule": "TRADITIONAL_OPTIMIZER_SELECTED",
		})
	}

	// 将查询优化器设置到handler
	handler.queryOptimizer = queryOptimizer

	// 初始化匹配处理器 - 传递完整的handler实例（各列表DNS由buildMatchers按配置注入）
	matcherHandler := NewMatcherHandler(cfg, logger, handler)
	handler.matcherHandler = matcherHandler

	// 初始化云服务处理器（统一响应出口回调，保证EDNS/TC处理一致）
	cloudHandler := NewCloudHandler(cfg, logger, cacheManager, cloudDetector, handler.proxyQuery, handler.writeResponse)
	// 替换域名回源沿用主查询的解析模式（race/failover/wrandom）
	cloudHandler.queryWithMode = func(req *dns.Msg, upstreams []string, mode string, budget time.Duration) (*dns.Msg, error) {
		resp, _, err := handler.queryWithFallback(req, upstreams, mode, budget)
		return resp, err
	}
	handler.cloudHandler = cloudHandler

	// 初始化文件加载处理器
	fileLoader := NewFileLoader(cfg, logger, cloudDetector, matcherHandler)
	handler.fileLoader = fileLoader

	// 初始化任务调度器
	taskScheduler := NewTaskScheduler(cfg, logger, fileLoader, cloudDetector)
	handler.taskScheduler = taskScheduler

	// 初始化刷新处理器（云域名刷新时通过该回调重建替换响应，保证与查询路径一致）
	refreshHandler := NewRefreshHandler(cfg, logger, cacheManager, cloudDetector, queryOptimizer, matcherHandler, handler.proxyQuery,
		func(originalResp *dns.Msg, domain string, qtype uint16, cloudType int) *dns.Msg {
			// 异步刷新无法得知客户端线路，统一按全局替换目标重建（不带 ECS、走全局替换缓存）
			v4, v6, err := cloudHandler.ResolveReplaceIPs(0, domain, qtype, cloudType, handler.effectiveReplaceConfig(ClientDecision{}), nil, ReplaceContext{})
			if err != nil {
				return nil
			}
			if qtype == dns.TypeA && len(v4) == 0 {
				return nil
			}
			if qtype == dns.TypeAAAA && len(v6) == 0 {
				return nil
			}
			return buildCloudResponse(originalResp, qtype, v4, v6)
		})
	handler.refreshHandler = refreshHandler

	// 初始化CNAME处理器
	cnameProcessor := NewCNAMEProcessor(cfg, logger, handler.proxyQuery, cacheManager)
	handler.cnameProcessor = cnameProcessor

	// 初始化云服务处理器
	cloudProcessor := NewCloudProcessor(cfg, logger, handler.proxyQuery)
	handler.cloudProcessor = cloudProcessor

	// 初始化本地域名篡改匹配器（最高优先级）
	handler.overrideMatcher = NewOverrideMatcher(logger)

	// 初始化客户端分组匹配器与入站防护（allow_acls / RRL / UDP 反放大）
	handler.clientGroupMatcher = NewClientGroupMatcher(cfg.ISPGroups, cfg.CustomGroups)
	handler.guard = NewInboundGuard(cfg)

	// 可选：加载运营商段库，为"按运营商自动分组"提供支持。
	// 即使目录为空/首次部署也注入空库（全部落 other），并在配置了更新间隔时触发首次下载。
	// 该逻辑同时被 ApplyConfig 复用，因此"是否启用识别/段库目录/更新间隔"均可热切换。
	handler.syncSourceDB(cfg)

	// 设置缓存回调
	handler.cacheManager.SetRefreshCallback(handler.refreshDNSRecord)

	// 根据开关决定是否加载数据
	if err := handler.fileLoader.LoadSelectiveData(
		cfg.EnableCloudflareCheck || cfg.EnableAWSCheck,
	); err != nil {
		logger.Error("选择性加载数据失败，但继续启动", map[string]interface{}{
			"error": err.Error(),
		})
		// 即使加载失败也继续启动，确保服务可用
	}

	// 启动后台任务与路由感知的异步缓存刷新工作池
	handler.startRouteRefreshWorkers(cfg.Cache.MaxAsyncWorkers)
	handler.taskScheduler.StartBackgroundTasks()

	logger.Info("🚀 重构后DNS处理器初始化完成")

	return handler, nil
}

// getConfig 获取当前配置（web保存后热切换）
func (h *RefactoredHandler) getConfig() *config.Config {
	h.cfgMu.RLock()
	defer h.cfgMu.RUnlock()
	return h.config
}

// LoadOverrides 加载本地域名篡改规则（web变更后全量重建索引）
func (h *RefactoredHandler) LoadOverrides(list []*config.Override) {
	h.overrideMatcher.Reload(list)
}

// overrideMatcherGetter 供web层获取篡改匹配器
func (h *RefactoredHandler) GetOverrideMatcher() *OverrideMatcher {
	return h.overrideMatcher
}

// RefreshSplitList 按索引强制下载并重新加载该分流列表的域名文件，返回加载后的规则条数
// （供 Web 管理端「立即更新」按钮调用；下载或加载失败时保留原有规则）
func (h *RefactoredHandler) RefreshSplitList(i int) (int, error) {
	if h.fileLoader == nil {
		return 0, fmt.Errorf("文件加载器不可用")
	}
	if err := h.fileLoader.ForceDownloadAndReloadSplitList(i); err != nil {
		return 0, err
	}
	if m := h.matcherHandler.MatcherFor(i); m != nil {
		return m.RuleCount(), nil
	}
	return 0, nil
}

// ApplyConfig 热更新配置：立即生效可热切换部分，返回是否需要重启生效
func (h *RefactoredHandler) ApplyConfig(cfg *config.Config) bool {
	old := h.getConfig()

	// 热切换查询路径与各组件持有的配置指针
	h.cfgMu.Lock()
	h.config = cfg
	h.cfgMu.Unlock()

	h.cacheManager.UpdateConfig(cfg)
	h.cloudHandler.UpdateConfig(cfg)
	h.refreshHandler.UpdateConfig(cfg)
	h.cloudProcessor.UpdateConfig(cfg)
	h.cnameProcessor.UpdateConfig(cfg)
	h.cloudDetector.SetReplaceDomains(cfg.ReplaceCFDomain, cfg.ReplaceAWSDomain)
	h.cloudDetector.SetReplaceDomainsAll(allReplaceDomains(cfg))
	h.cloudDetector.SetAWSServices(cfg.AWSServices)
	if h.bootstrapResolver != nil && (!slices.Equal(old.BootstrapDNS, cfg.BootstrapDNS) || !slices.Equal(old.Upstream, cfg.Upstream)) {
		h.bootstrapResolver.Update(cfg.BootstrapDNS, cfg.Upstream)
		if !slices.Equal(old.BootstrapDNS, cfg.BootstrapDNS) {
			if h.dohConnPool != nil {
				h.dohConnPool.SetBootstrap(h.bootstrapResolver)
			}
			if h.doh3ConnPool != nil {
				h.doh3ConnPool.SetBootstrap(h.bootstrapResolver)
			}
		}
	}
	if h.proxyPool != nil && (!slices.Equal(old.UpstreamProxies, cfg.UpstreamProxies) || old.ProxyFallbackDirect != cfg.ProxyFallbackDirect) {
		h.proxyPool.Update(cfg.UpstreamProxies, cfg.ProxyFallbackDirect)
		if h.dohConnPool != nil {
			h.dohConnPool.SetProxyPool(h.proxyPool)
		}
		if h.dotConnPool != nil {
			h.dotConnPool.SetProxyPool(h.proxyPool)
		}
	}
	if h.pollutionDetector != nil {
		h.pollutionDetector.UpdateConfig(cfg.AntiPollution)
		if old.AntiPollution.BlacklistFile != cfg.AntiPollution.BlacklistFile ||
			old.AntiPollution.BlacklistURL != cfg.AntiPollution.BlacklistURL {
			go func(filePath, url string) {
				if err := h.pollutionDetector.ReloadBlacklist(filePath, url); err != nil {
					h.Logger.Warn("⚠️ [热更新防污染黑名单失败] ", map[string]interface{}{
						"error": err.Error(),
					})
				}
			}(cfg.AntiPollution.BlacklistFile, cfg.AntiPollution.BlacklistURL)
		}
	}
	if !slices.Equal(old.AWSServices, cfg.AWSServices) && cfg.EnableAWSCheck && cfg.AWSNetFile != "" {
		go func(f string) {
			if err := h.cloudDetector.loadAWSRanges(f); err != nil {
				h.Logger.Warn("⚠️ [热更新 AWS 服务过滤重载网段失败] ", map[string]interface{}{
					"error": err.Error(),
				})
			}
		}(cfg.AWSNetFile)
	}
	h.matcherHandler.UpdateConfig(cfg)
	h.fileLoader.UpdateConfig(cfg)
	h.clientGroupMatcher.UpdateGroups(cfg.ISPGroups, cfg.CustomGroups)
	if h.guard != nil {
		h.guard.UpdateConfig(cfg)
	}
	sourceChanged := h.syncSourceDB(cfg) // 运营商识别开关/段库目录可热切换
	h.Logger.SetLevel(cfg.LogLevel)
	if h.queryLog != nil {
		h.queryLog.UpdateOptions(querylog.Options{
			Enabled:   cfg.QueryLog.Enabled,
			Retention: cfg.QueryLog.Retention,
			MaxRows:   cfg.QueryLog.MaxRows,
		})
	}
	if modern, ok := h.queryOptimizer.(*SimpleModernOptimizer); ok {
		modern.UpdateTimeouts(cfg.Timeout, cfg.ModernTimeout)
	} else if traditional, ok := h.queryOptimizer.(*FastQueryOptimizer); ok {
		traditional.UpdateTimeouts(cfg.Timeout)
	}

	// 分流路由（顺序/取反/DNS/ECS/A-AAAA偏好）变更后，缓存里仍是按旧路由取回的结果，必须清空避免串味
	// 替换接口地址/条数变更后同理：缓存里还是旧接口给出的替换 IP
	// 客户端分组变更同理：不同分组可能得到不同上游，旧缓存会串味
	if splitListsRoutingChanged(old.SplitLists, cfg.SplitLists) || old.IPPrefer != cfg.IPPrefer ||
		old.DNSMode != cfg.DNSMode || old.BackupDNS != cfg.BackupDNS ||
		!slices.Equal(old.Upstream, cfg.Upstream) ||
		!slices.Equal(old.CleanDNS, cfg.CleanDNS) ||
		!slices.Equal(old.UpstreamProxies, cfg.UpstreamProxies) ||
		old.CleanDNSUseProxy != cfg.CleanDNSUseProxy ||
		!slices.Equal(old.AWSServices, cfg.AWSServices) ||
		antiPollutionRoutingChanged(old.AntiPollution, cfg.AntiPollution) ||
		old.EnableCloudflareCheck != cfg.EnableCloudflareCheck ||
		old.EnableAWSCheck != cfg.EnableAWSCheck ||
		old.ReplaceCFDomain != cfg.ReplaceCFDomain ||
		old.ReplaceAWSDomain != cfg.ReplaceAWSDomain ||
		old.ReplaceCFAPI != cfg.ReplaceCFAPI || old.ReplaceAPICount != cfg.ReplaceAPICount ||
		clientGroupsRoutingChanged(old, cfg) || sourceChanged {
		h.cacheManager.Clear()
		h.Logger.Info("🧹 [分流路由变更，已清空缓存] ", map[string]interface{}{
			"rule":           "SPLIT_ROUTING_CHANGED_CACHE_CLEARED",
			"ip_prefer":      cfg.IPPrefer,
			"replace_cf_api": cfg.ReplaceCFAPI,
		})
	}

	h.Logger.Info("🔥 [配置已热更新] ", map[string]interface{}{
		"rule": "CONFIG_HOT_APPLIED",
	})

	// 以下字段仅启动时生效，变更后需重启
	return old.ListenPort != cfg.ListenPort ||
		old.WebAddr != cfg.WebAddr ||
		old.LogFormat != cfg.LogFormat ||
		hasModernProtocols(old.Upstream) != hasModernProtocols(cfg.Upstream) ||
		old.Cache.MaxItems != cfg.Cache.MaxItems ||
		old.Cache.MaxAsyncWorkers != cfg.Cache.MaxAsyncWorkers ||
		splitListsNeedRestart(old.SplitLists, cfg.SplitLists) ||
		old.CloudflareNetFile != cfg.CloudflareNetFile ||
		old.CloudflareNetFile6 != cfg.CloudflareNetFile6 ||
		old.AWSNetFile != cfg.AWSNetFile ||
		old.NetworkRefreshInterval != cfg.NetworkRefreshInterval ||
		old.EnableDoT != cfg.EnableDoT ||
		old.EnableDoH != cfg.EnableDoH ||
		old.EnableDoH3 != cfg.EnableDoH3 ||
		old.DoTAddr != cfg.DoTAddr ||
		old.DoHAddr != cfg.DoHAddr ||
		old.DoH3Addr != cfg.DoH3Addr ||
		old.DoHPath != cfg.DoHPath ||
		old.DoHAltSvc != cfg.DoHAltSvc ||
		old.CertStoreDir != cfg.CertStoreDir ||
		old.CertDefault != cfg.CertDefault ||
		old.WebTLS != cfg.WebTLS ||
		old.WebTLSAddr != cfg.WebTLSAddr
}

// antiPollutionRoutingChanged 判断防污染策略变化是否会影响已缓存结果
func antiPollutionRoutingChanged(a, b config.AntiPollutionConfig) bool {
	return a.Enabled != b.Enabled || a.Action != b.Action ||
		a.CheckBogon != b.CheckBogon || a.CheckGFWIPs != b.CheckGFWIPs ||
		a.FallbackNonCN != b.FallbackNonCN || a.StripUnmatchedECS != b.StripUnmatchedECS ||
		a.BlacklistFile != b.BlacklistFile || a.BlacklistURL != b.BlacklistURL ||
		!slices.Equal(a.PrivateDomainSuffixes, b.PrivateDomainSuffixes)
}

// allReplaceDomains 汇总全部替换域名（全局 + 各分组覆写），供云检测跳过替换域名自检
func allReplaceDomains(cfg *config.Config) []string {
	out := make([]string, 0, 2+len(cfg.ISPGroups)+len(cfg.CustomGroups))
	out = append(out, cfg.ReplaceCFDomain, cfg.ReplaceAWSDomain)
	for _, g := range cfg.ISPGroups {
		if g.CloudReplace.IsOverride() {
			out = append(out, g.CloudReplace.CFDomain, g.CloudReplace.AWSDomain)
		}
	}
	for _, g := range cfg.CustomGroups {
		if g.CloudReplace.IsOverride() {
			out = append(out, g.CloudReplace.CFDomain, g.CloudReplace.AWSDomain)
		}
	}
	return out
}

// clientGroupsRoutingChanged 判断客户端分组路由是否变化（影响缓存命中率与正确性）。
// 判定原则：任何会改变"某个 scope 该用哪条上游"的字段变化都必须返回 true，否则旧缓存会串味。
// 注意 custom_groups 的顺序参与匹配（Priority 相同时按原顺序），因此按索引比对即可发现顺序变化。
func clientGroupsRoutingChanged(old, cur *config.Config) bool {
	if len(old.ISPGroups) != len(cur.ISPGroups) || len(old.CustomGroups) != len(cur.CustomGroups) {
		return true
	}
	for i := range old.ISPGroups {
		a, b := old.ISPGroups[i], cur.ISPGroups[i]
		if a.ISP != b.ISP || a.Enabled != b.Enabled || a.DNSMode != b.DNSMode ||
			a.IPPrefer != b.IPPrefer ||
			a.DisableBackupDNS != b.DisableBackupDNS ||
			a.FallbackNonCN != b.FallbackNonCN ||
			a.SkipPollutionCheck != b.SkipPollutionCheck ||
			!slices.Equal(a.SplitRefs, b.SplitRefs) ||
			!slices.Equal(a.FallbackDNS, b.FallbackDNS) ||
			a.ECS != b.ECS ||
			a.CloudReplace != b.CloudReplace {
			return true
		}
	}
	for i := range old.CustomGroups {
		a, b := old.CustomGroups[i], cur.CustomGroups[i]
		if a.Name != b.Name || a.Enabled != b.Enabled || a.Priority != b.Priority ||
			a.DNSMode != b.DNSMode || a.IPPrefer != b.IPPrefer ||
			a.DisableBackupDNS != b.DisableBackupDNS ||
			a.FallbackNonCN != b.FallbackNonCN ||
			a.SkipPollutionCheck != b.SkipPollutionCheck ||
			!slices.Equal(a.Match, b.Match) ||
			!slices.Equal(a.SplitRefs, b.SplitRefs) ||
			!slices.Equal(a.FallbackDNS, b.FallbackDNS) ||
			a.ECS != b.ECS ||
			a.CloudReplace != b.CloudReplace {
			return true
		}
	}
	return false
}

// syncSourceDB 按配置同步运营商段库：热切换「是否启用运营商识别 / 段库目录 / 自动更新参数」。
// 返回是否发生了影响匹配结果的变化（调用方据此清空缓存，避免旧 scope 的缓存串味）。
// 该函数同时用于启动与 ApplyConfig，保证两条路径行为一致。
func (h *RefactoredHandler) syncSourceDB(cfg *config.Config) bool {
	h.sourceMu.Lock()
	defer h.sourceMu.Unlock()

	enabled := cfg.SourceEnabled && cfg.SourceDBDir != ""
	changed := false

	// 1. 需要卸载段库：识别被关闭，或段库目录变更（旧库对应的 IP 段已失效）
	curDB := h.ispDB.Load()
	if curDB != nil && (!enabled || h.ispDBDir != cfg.SourceDBDir) {
		h.stopSourceAutoUpdateLocked()
		h.ispDB.Store(nil)
		curDB = nil
		h.ispDBDir = ""
		h.clientGroupMatcher.SetISPLookup(nil)
		changed = true
	}

	// 2. 识别关闭：运营商分组一律不命中，等价于"没有客户端分组"
	if !enabled {
		if changed {
			h.Logger.Info("⏸️ [运营商识别已关闭，客户端分组不再按运营商命中] ", map[string]interface{}{
				"rule": "SOURCE_DISABLED",
			})
		}
		return changed
	}

	// 3. 首次启用，或目录变更后重建段库
	if curDB == nil {
		db := source.New()
		if err := source.ReloadFromDir(db, cfg.SourceDBDir); err != nil {
			h.Logger.Warn("⚠️ [运营商段库目录不可用，将全部归入「其他」] ", map[string]interface{}{
				"rule":  "SOURCE_DB_LOAD_FAILED",
				"dir":   cfg.SourceDBDir,
				"error": err.Error(),
			})
		}
		h.ispDB.Store(db)
		curDB = db
		h.ispDBDir = cfg.SourceDBDir
		h.clientGroupMatcher.SetISPLookup(db)
		changed = true
	}

	// 4. 自动更新：间隔/下载源变化时重建定时任务（首次启用会立即下载一次并热加载）
	key := ""
	if cfg.SourceUpdateHours > 0 {
		key = fmt.Sprintf("%s|%d", cfg.SourceBaseURL, cfg.SourceUpdateHours)
	}
	if h.sourceAutoKey != key {
		h.stopSourceAutoUpdateLocked()
		if key != "" {
			h.sourceAutoStop = source.AutoUpdate(
				curDB, cfg.SourceBaseURL, cfg.SourceDBDir,
				time.Duration(cfg.SourceUpdateHours)*time.Hour,
				func(err error) {
					h.Logger.Warn("⚠️ [运营商来源库自动更新失败] ", map[string]interface{}{
						"rule":  "SOURCE_DB_UPDATE_FAILED",
						"error": err.Error(),
					})
				},
			)
			h.sourceAutoKey = key
			h.Logger.Info("🔄 [运营商来源库自动更新已启用] ", map[string]interface{}{
				"rule":  "SOURCE_DB_AUTO_UPDATE",
				"base":  cfg.SourceBaseURL,
				"dir":   cfg.SourceDBDir,
				"hours": cfg.SourceUpdateHours,
			})
		}
	}

	if changed {
		h.Logger.Info("🔄 [运营商识别已启用，客户端分组按运营商自动命中] ", map[string]interface{}{
			"rule": "SOURCE_ENABLED",
			"dir":  cfg.SourceDBDir,
		})
	}
	return changed
}

// stopSourceAutoUpdate 停止段库定时更新任务（幂等）
func (h *RefactoredHandler) stopSourceAutoUpdate() {
	h.sourceMu.Lock()
	defer h.sourceMu.Unlock()
	h.stopSourceAutoUpdateLocked()
}

func (h *RefactoredHandler) stopSourceAutoUpdateLocked() {
	if h.sourceAutoStop != nil {
		h.sourceAutoStop()
		h.sourceAutoStop = nil
	}
	h.sourceAutoKey = ""
}

// splitListsNeedRestart 判断分流列表是否发生需重启才生效的结构性变更
// （列表增删/启用状态/域名文件/URL/刷新间隔；顺序、DNS、取反、ECS 变更均可热更新）
func splitListsNeedRestart(old, cur []config.SplitList) bool {
	if len(old) != len(cur) {
		return true
	}
	// 与顺序无关：按身份（名称/文件/URL）排序后逐条比对，避免仅调换顺序被误判为需重启
	a := sortedSplitLists(old)
	b := sortedSplitLists(cur)
	for i := range a {
		if a[i].Name != b[i].Name || a[i].DomainFile != b[i].DomainFile ||
			a[i].DomainURL != b[i].DomainURL || a[i].Enabled != b[i].Enabled ||
			a[i].Refresh != b[i].Refresh {
			return true
		}
	}
	return false
}

// sortedSplitLists 返回按身份（名称/文件/URL）排序的副本，供与顺序无关的比对使用
func sortedSplitLists(lists []config.SplitList) []config.SplitList {
	out := append([]config.SplitList(nil), lists...)
	sort.Slice(out, func(i, j int) bool {
		if out[i].Name != out[j].Name {
			return out[i].Name < out[j].Name
		}
		if out[i].DomainFile != out[j].DomainFile {
			return out[i].DomainFile < out[j].DomainFile
		}
		return out[i].DomainURL < out[j].DomainURL
	})
	return out
}

// splitListsRoutingChanged 判断「域名→上游」的路由是否变化
// （顺序、取反、DNS、解析模式、ECS、A/AAAA 偏好、启用状态、域名文件；任一变化后缓存里的旧结果都不再适用）
func splitListsRoutingChanged(old, cur []config.SplitList) bool {
	if len(old) != len(cur) {
		return true
	}
	for i := range old {
		a, b := old[i], cur[i]
		if a.Invert != b.Invert || a.Enabled != b.Enabled || a.ECS != b.ECS ||
			a.DomainFile != b.DomainFile || a.DomainURL != b.DomainURL ||
			a.DNSMode != b.DNSMode || a.IPPrefer != b.IPPrefer ||
			a.EnableCloudCheck != b.EnableCloudCheck || a.QueryTimeout != b.QueryTimeout ||
			a.DisableBackupDNS != b.DisableBackupDNS || a.FallbackNonCN != b.FallbackNonCN ||
			a.SkipPollutionCheck != b.SkipPollutionCheck ||
			!slices.Equal(a.DNS, b.DNS) {
			return true
		}
	}
	return false
}

// ServeDNS 实现dns.Handler接口（带panic恢复与协议守卫）
// queryRoute 一次查询的分流结果与缓存作用域。
// 由 ServeDNS 统一解析后传给各处理分支，避免「缓存作用域」与「实际回源路由」两处
// 各自 resolveRoute 出现分叉（共享分流缓存与 ECS 自动分区依赖两者完全一致）。
type queryRoute struct {
	scope           string         // 客户端线路 scope（日志/统计用）
	decision        SplitDecision  // 分流决策（含列表级 ECS/预算/偏好/防污染策略）
	clientDecision  ClientDecision // 客户端分组决策（云替换覆写/禁用等需要）
	clientIP        netip.Addr     // 还原出的真实客户端地址
	cacheScope      string         // 有效缓存作用域（同路由分流共享 list:<name>，分组覆写或 ECS Auto 自动隔离）
	sharedBaseScope string         // ECS Auto 模式下不含 |ecs:<prefix> 的基础共享作用域（RFC 7871 ScopeNetmask=0 复用）
	qclass          uint16         // 查询类别（非 IN 时单独隔离）
}

// buildRoute 解析一次查询的分流结果与缓存作用域（默认 IN 类，兼容旧调用）
func (h *RefactoredHandler) buildRoute(w dns.ResponseWriter, domain, scope string) queryRoute {
	return h.buildRouteWithClass(w, domain, scope, dns.ClassINET)
}

func (h *RefactoredHandler) buildRouteWithClass(w dns.ResponseWriter, domain, scope string, qclass uint16) queryRoute {
	clientDecision := h.clientDecisionFromScope(scope)
	// verbose=false：缓存命中路径也要走这里算缓存作用域，不能每条命中都打一次路由日志
	decision, _ := h.resolveRoute(domain, clientDecision, false)
	clientIP, _ := h.ResolveClientIP(w)
	primary, shared := effectiveCacheScope(scope, clientDecision, decision, clientIP)
	if qclass != 0 && qclass != dns.ClassINET {
		primary = "qc:" + strconv.Itoa(int(qclass)) + "|" + primary
		shared = ""
	}
	return queryRoute{
		scope:           scope,
		decision:        decision,
		clientDecision:  clientDecision,
		clientIP:        clientIP,
		cacheScope:      primary,
		sharedBaseScope: shared,
		qclass:          qclass,
	}
}

func remoteNetwork(w dns.ResponseWriter) string {
	if w == nil || w.RemoteAddr() == nil {
		return ""
	}
	return w.RemoteAddr().Network()
}

func remoteAddrStr(w dns.ResponseWriter) string {
	if w == nil || w.RemoteAddr() == nil {
		return ""
	}
	return w.RemoteAddr().String()
}

func (h *RefactoredHandler) ServeDNS(w dns.ResponseWriter, req *dns.Msg) {
	serveStart := time.Now()
	defer func() {
		metrics.Default.ObserveQueryDuration(time.Since(serveStart))
	}()
	// panic恢复机制
	defer func() {
		if r := recover(); r != nil {
			h.Logger.Error("💥 [DNS处理panic] ", map[string]interface{}{
				"rule":        "DNS_HANDLER_PANIC",
				"panic_msg":   fmt.Sprintf("%v", r),
				"client_addr": remoteAddrStr(w),
				"stack_trace": string(debug.Stack()),
			})
			// 发送错误响应
			h.sendErrorResponse(w, req, dns.RcodeServerFailure)
		}
	}()

	if req == nil {
		return
	}

	// 协议守卫：QR=1的是响应而非查询，忽略以防请求回环（RFC 1035 §4.1.1）
	if req.Response {
		h.Logger.Debug("⏭️ 忽略QR=1的DNS消息", map[string]interface{}{
			"client_addr": w.RemoteAddr().String(),
		})
		return
	}

	// 协议守卫：仅支持标准查询Opcode，其他回NOTIMP
	if req.Opcode != dns.OpcodeQuery {
		h.Logger.Debug("⏭️ 非QUERY Opcode，回NOTIMP", map[string]interface{}{
			"opcode": req.Opcode,
		})
		h.sendErrorResponse(w, req, dns.RcodeNotImplemented)
		return
	}

	// 协议守卫：问题段为空回FORMERR
	if len(req.Question) == 0 {
		h.Logger.Warn("⚠️ 收到空DNS请求")
		h.sendErrorResponse(w, req, dns.RcodeFormatError)
		return
	}

	// 协议守卫：QDCOUNT>1回FORMERR（RFC 1035 §4.1.2，本服务仅支持单问题）
	if len(req.Question) > 1 {
		h.Logger.Debug("⏭️ QDCOUNT>1，回FORMERR", map[string]interface{}{
			"qdcount": len(req.Question),
		})
		h.sendErrorResponse(w, req, dns.RcodeFormatError)
		return
	}

	// EDNS 版本协商：仅支持 EDNS version 0，高版本回 BADVERS（RFC 6891 §6.1.3）
	if opt := req.IsEdns0(); opt != nil && opt.Version() > 0 {
		resp := &dns.Msg{}
		resp.SetRcode(req, dns.RcodeBadVers)
		resp.SetEdns0(1232, false)
		_ = w.WriteMsg(resp)
		return
	}

	q := req.Question[0]

	// 域名合法性检查：根域 "." 合法，其余非法域名回 FORMERR，绝不静默丢弃让客户端空等
	domain := strings.ToLower(strings.TrimSuffix(q.Name, "."))
	if q.Name != "." {
		if _, ok := dns.IsDomainName(domain); !ok {
			h.Logger.Warn("⚠️ 非法域名请求", map[string]interface{}{
				"domain": domain,
			})
			h.sendErrorResponse(w, req, dns.RcodeFormatError)
			return
		}
	}

	// 解析客户端 IP 并确定缓存 scope
	clientIP, scope := h.resolveClientAndScope(w)

	// 入站防护：allow_acls / ANY 拦截 / 单 IP 速率限制（RRL）
	if h.guard != nil {
		switch h.guard.Check(clientIP, q.Qtype) {
		case GuardRefuse:
			h.sendErrorResponse(w, req, dns.RcodeRefused)
			metrics.Default.IncQuery(protocolOf(w), "acl_refused", "REFUSED")
			return
		case GuardNotImp:
			h.sendErrorResponse(w, req, dns.RcodeNotImplemented)
			metrics.Default.IncQuery(protocolOf(w), "any_blocked", "NOTIMP")
			return
		case GuardSlipTC:
			slip := &dns.Msg{}
			slip.SetRcode(req, dns.RcodeSuccess)
			slip.Truncated = true
			_ = w.WriteMsg(slip)
			metrics.Default.IncQuery(protocolOf(w), "ratelimit_slip", "NOERROR")
			return
		case GuardDrop:
			metrics.Default.IncQuery(protocolOf(w), "ratelimit_drop", "DROP")
			return
		}
	}

	// 本地域名篡改检查（最高优先级，仅已成功解析的内网客户端，fail-closed）：
	// 无效客户端 IP 或公网客户端一律走正常解析，避免内网地址泄露到公网。
	if clientIP.IsValid() && !isPublicIP(clientIP) {
		if records, matched := h.overrideMatcher.LookupWithMatch(domain, q.Qtype); matched {
			if len(records) > 0 {
				overrideResp := buildOverrideResponse(req, q.Qtype, records)
				if overrideResp == nil {
					h.Logger.Warn("⚠️ 域名篡改记录全部无效", map[string]interface{}{
						"domain": domain,
						"qtype":  dns.TypeToString[q.Qtype],
					})
					h.sendErrorResponse(w, req, dns.RcodeServerFailure)
					h.recordQuery(w, querylog.Entry{
						Domain: domain, QType: dns.TypeToString[q.Qtype],
						Action: querylog.ActionError, Rcode: "SERVFAIL", Answers: "篡改记录全部无效",
					})
					return
				}
				h.writeResponse(w, req, overrideResp)
				h.Logger.Info("🔀 [域名篡改命中] ", map[string]interface{}{
					"rule":        "OVERRIDE_HIT",
					"domain":      domain,
					"qtype":       dns.TypeToString[q.Qtype],
					"client_addr": remoteAddrStr(w),
					"records":     len(overrideResp.Answer),
				})
				h.recordQuery(w, querylog.Entry{
					Domain: domain, QType: dns.TypeToString[q.Qtype],
					Action: querylog.ActionOverride, Rcode: dns.RcodeToString[overrideResp.Rcode],
					Answers: answersSummary(overrideResp),
				})
				return
			}

			// 已篡改域名但未配置该记录类型（如只配了A却查AAAA/HTTPS）：回NODATA，
			// 避免上游真CNAME等数据外泄导致客户端绕过篡改
			h.writeResponse(w, req, buildNODATAResponse(req))
			h.Logger.Info("🔀 [域名篡改NODATA] ", map[string]interface{}{
				"rule":        "OVERRIDE_NODATA",
				"domain":      domain,
				"qtype":       dns.TypeToString[q.Qtype],
				"client_addr": remoteAddrStr(w),
			})
			h.recordQuery(w, querylog.Entry{
				Domain: domain, QType: dns.TypeToString[q.Qtype],
				Action: querylog.ActionOverride, Rcode: dns.RcodeToString[dns.RcodeSuccess],
				Answers: "NODATA（域名已篡改，无该类型记录）",
			})
			return
		}
	}

	// 分流决策与缓存作用域统一解析：共享分流列表缓存 + ECS 自动模式按客户端网段分区 + 非 IN 类隔离
	route := h.buildRouteWithClass(w, domain, scope, q.Qclass)

	// 协议守卫：RD=0的非递归请求仅用缓存回答（支持普通与云替换缓存），缓存未命中回REFUSED
	if !req.RecursionDesired {
		if s, ok := h.lookupCacheServe(route, domain, q.Qtype); ok {
			h.serveCacheHit(w, req, s)
			tier := "wire"
			if s.IsCloud {
				tier = "cloud"
			}
			h.recordQueryWithTier(w, querylog.Entry{
				Domain: domain, QType: dns.TypeToString[q.Qtype],
				Action: querylog.ActionCache, Rcode: dns.RcodeToString[s.Rcode],
				Answers: s.Answers,
			}, tier)
			return
		}
		if m := h.lookupCacheMeta(route, domain, q.Qtype); m.Hit && m.Response != nil {
			h.writeCachedResponse(w, req, m.Response)
			tier := "msg"
			if m.IsStale {
				tier = "stale"
			} else if m.IsCloud {
				tier = "cloud"
			}
			h.recordQueryWithTier(w, querylog.Entry{
				Domain: domain, QType: dns.TypeToString[q.Qtype],
				Action: querylog.ActionCache, Rcode: dns.RcodeToString[m.Response.Rcode],
				Answers: answersSummary(m.Response),
			}, tier)
			return
		}
		h.sendErrorResponse(w, req, dns.RcodeRefused)
		h.recordQuery(w, querylog.Entry{
			Domain: domain, QType: dns.TypeToString[q.Qtype],
			Action: querylog.ActionRefused, Rcode: dns.RcodeToString[dns.RcodeRefused],
			Answers: "RD=0 且缓存未命中",
		})
		return
	}

	// A/AAAA 偏好档位：本地篡改优先级最高（已在上面处理），此处先于缓存判定，
	// 使「只A/优先A」能压过缓存里的 AAAA；RD=0 的「缓存或REFUSED」约束保持在前，不被本策略改写
	// 复用上面已解析的 route：偏好判定与补查 A 记录的缓存作用域必须和主查询一致
	if h.filterAAAAWithRoute(w, req, domain, q.Qtype, route) {
		return
	}

	// 目前重点处理A和AAAA记录（IP地址记录）
	// 其他记录类型（如NS、MX等）也会被处理，但不经过云服务检测优化
	if q.Qtype != dns.TypeA && q.Qtype != dns.TypeAAAA {
		// 对于非A/AAAA记录，仍然进行查询，但跳过云服务检测和替换逻辑
		h.processNonIPQueryWithRoute(w, req, domain, q.Qtype, route)
		return
	}

	h.processQueryWithRoute(w, req, domain, q.Qtype, route)
}

// processNonIPQuery 处理非IP记录类型的DNS查询（兼容旧调用：自行解析路由）
func (h *RefactoredHandler) processNonIPQuery(w dns.ResponseWriter, req *dns.Msg, domain string, qtype uint16, scope string) {
	h.processNonIPQueryWithRoute(w, req, domain, qtype, h.buildRoute(w, domain, scope))
}

// routeRefreshTask 路由感知的后台异步刷新任务（用于 Serve-Stale 与热点临期预取）
type routeRefreshTask struct {
	key    string
	domain string
	qtype  uint16
	route  queryRoute
	isIP   bool
}

func (h *RefactoredHandler) startRouteRefreshWorkers(n int) {
	if n <= 0 {
		n = 2
	}
	for i := 0; i < n; i++ {
		h.routeRefreshWG.Add(1)
		go func() {
			defer h.routeRefreshWG.Done()
			for {
				select {
				case <-h.routeRefreshStop:
					return
				case task := <-h.routeRefreshCh:
					h.runRouteRefresh(task)
				}
			}
		}()
	}
}

func (h *RefactoredHandler) stopRouteRefreshWorkers() {
	if h.routeRefreshStop == nil {
		return
	}
	h.routeRefreshOnce.Do(func() {
		close(h.routeRefreshStop)
	})
	h.routeRefreshWG.Wait()
}

func (h *RefactoredHandler) submitRouteRefresh(domain string, qtype uint16, route queryRoute, isIP bool) {
	if h.routeRefreshCh == nil || h.routeRefreshStop == nil {
		return
	}
	key := fmt.Sprintf("%s|%s|%d", route.cacheScope, domain, qtype)
	h.routeRefreshMu.Lock()
	if _, exists := h.routeRefreshSet[key]; exists {
		h.routeRefreshMu.Unlock()
		return
	}
	h.routeRefreshSet[key] = struct{}{}
	h.routeRefreshMu.Unlock()

	task := routeRefreshTask{key: key, domain: domain, qtype: qtype, route: route, isIP: isIP}
	select {
	case h.routeRefreshCh <- task:
	default:
		h.routeRefreshMu.Lock()
		delete(h.routeRefreshSet, key)
		h.routeRefreshMu.Unlock()
	}
}

func (h *RefactoredHandler) runRouteRefresh(task routeRefreshTask) {
	defer func() {
		if r := recover(); r != nil {
			h.Logger.Error("💥 [路由感知异步刷新 panic] ", map[string]interface{}{
				"domain": task.domain,
				"qtype":  dns.TypeToString[task.qtype],
				"panic":  fmt.Sprintf("%v", r),
			})
		}
		h.routeRefreshMu.Lock()
		delete(h.routeRefreshSet, task.key)
		h.routeRefreshMu.Unlock()
	}()

	req := new(dns.Msg)
	req.SetQuestion(dns.Fqdn(task.domain), task.qtype)
	req.RecursionDesired = true
	if task.route.qclass != 0 {
		req.Question[0].Qclass = task.route.qclass
	}

	if task.isIP {
		_ = h.resolveIPPipeline(req, task.domain, task.qtype, task.route)
	} else {
		_, _, _ = h.resolveNonIPPipeline(req, task.domain, task.qtype, task.route)
	}
}

// lookupCacheServe 按主缓存作用域与 RFC 7871 共享基础作用域查找预打包 Wire 缓存，
// 并校验云替换接口版本（若接口已换新 IP 则立即删除失效条目并返回未命中）。
func (h *RefactoredHandler) lookupCacheServe(route queryRoute, domain string, qtype uint16) (Serve, bool) {
	check := func(scope string) (Serve, bool) {
		if scope == "" {
			return Serve{}, false
		}
		s, ok := h.cacheManager.GetServeScoped(scope, domain, qtype)
		if !ok {
			return Serve{}, false
		}
		if s.IsCloud && h.cloudHandler != nil && !h.cloudHandler.IsAPIVersionCurrent(s.APIKey, s.APIVersion) {
			h.cacheManager.DeleteScoped(scope, domain, qtype)
			return Serve{}, false
		}
		return s, true
	}
	if s, ok := check(route.cacheScope); ok {
		return s, true
	}
	if route.sharedBaseScope != "" && route.sharedBaseScope != route.cacheScope {
		return check(route.sharedBaseScope)
	}
	return Serve{}, false
}

// lookupCacheMeta 按主缓存作用域与共享基础作用域查找完整缓存元数据（含 stale / 临期预取 / 云接口版本）
func (h *RefactoredHandler) lookupCacheMeta(route queryRoute, domain string, qtype uint16) CacheHitMeta {
	check := func(scope string) CacheHitMeta {
		if scope == "" {
			return CacheHitMeta{}
		}
		m := h.cacheManager.GetWithMetaScoped(scope, domain, qtype)
		if !m.Hit {
			return CacheHitMeta{}
		}
		if m.IsCloud && h.cloudHandler != nil && !h.cloudHandler.IsAPIVersionCurrent(m.APIKey, m.APIVersion) {
			h.cacheManager.DeleteScoped(scope, domain, qtype)
			return CacheHitMeta{}
		}
		return m
	}
	if m := check(route.cacheScope); m.Hit {
		return m
	}
	if route.sharedBaseScope != "" && route.sharedBaseScope != route.cacheScope {
		return check(route.sharedBaseScope)
	}
	return CacheHitMeta{}
}

// degradeCacheTTL 代理故障/非CN回退失败时的降级结果短缓存时长：
// 既保证代理抖动期间不断网，又确保代理恢复后 30s 内自动切回干净结果。
const degradeCacheTTL = 30 * time.Second

// stripProxyTags 剥离上游地址中的 @proxy 标记（用于代理机自身查询，防止 10.0.0.30 ↔ 10.0.0.254 死循环）
func stripProxyTags(upstreams []string) []string {
	out := make([]string, len(upstreams))
	for i, raw := range upstreams {
		addr, weight, hasW := config.SplitUpstreamWeight(raw)
		addr, _ = config.SplitUpstreamProxy(addr)
		if hasW {
			out[i] = fmt.Sprintf("%s#%d", addr, weight)
		} else {
			out[i] = addr
		}
	}
	return out
}

// applyCleanProxyTags 为支持隧道的 clean_dns（https/tls/tcp）自动附加 @proxy 标记
func applyCleanProxyTags(cleanDNS []string, useProxy bool) []string {
	if !useProxy {
		return cleanDNS
	}
	out := make([]string, len(cleanDNS))
	for i, raw := range cleanDNS {
		addr, weight, hasW := config.SplitUpstreamWeight(raw)
		base, already := config.SplitUpstreamProxy(addr)
		scheme, _ := config.SplitUpstreamScheme(base)
		low := strings.ToLower(scheme)
		if !already && (low == "https" || low == "tls" || low == "tcp") {
			base += config.UpstreamProxySuffix
		} else if already {
			base = addr
		}
		if hasW {
			out[i] = fmt.Sprintf("%s#%d", base, weight)
		} else {
			out[i] = base
		}
	}
	return out
}

// resolveNonIPPipeline 非 IP 记录的单飞回源与缓存写入（防止浏览器高频 HTTPS Type 65 并发放大）
func (h *RefactoredHandler) resolveNonIPPipeline(req *dns.Msg, domain string, qtype uint16, route queryRoute) (*dns.Msg, string, error) {
	decision := route.decision
	isProxyClient := h.proxyPool != nil && h.proxyPool.IsProxyHost(route.clientIP)
	upstreams := h.upstreamsFor(domain, decision)
	if isProxyClient {
		upstreams = stripProxyTags(upstreams)
	}
	flightKey := fmt.Sprintf("nonip|%s|%s|%d|%s|%s|%t", route.cacheScope, domain, qtype, decision.DNSMode, strings.Join(upstreams, ","), isProxyClient)

	v, _, shared := h.upstreamFlight.Do(flightKey, func() (interface{}, error) {
		cfg := h.getConfig()
		upstreamReq := applyQueryECS(req, decision, route.clientIP, cfg.AntiPollution.StripUnmatchedECS)
		allowBackup := !decision.DisableBackupDNS
		resp, server, err := h.queryWithFallbackOpt(upstreamReq, upstreams, decision.DNSMode, decision.QueryTimeout, allowBackup)
		if err != nil || resp == nil {
			if stale, ok := h.peekStaleAny(route, domain, qtype); ok {
				return flightOutcome{resp: stale, server: "stale-fallback"}, nil
			}
			return flightOutcome{err: err}, nil
		}
		if resp.Rcode == dns.RcodeServerFailure {
			if stale, ok := h.peekStaleAny(route, domain, qtype); ok {
				return flightOutcome{resp: stale, server: "stale-fallback"}, nil
			}
		}
		if resp.Rcode == dns.RcodeSuccess || resp.Rcode == dns.RcodeNameError {
			h.cacheManager.SetScoped(route.cacheScope, domain, qtype, resp, false)
			if route.sharedBaseScope != "" && resp.Rcode == dns.RcodeSuccess {
				if scopeBits, ok := responseECSScope(resp); ok && scopeBits == 0 {
					h.cacheManager.SetScoped(route.sharedBaseScope, domain, qtype, resp, false)
				}
			}
		}
		return flightOutcome{resp: resp, server: server}, nil
	})
	out := v.(flightOutcome)
	resp := out.resp
	if shared && resp != nil {
		resp = resp.Copy()
	}
	return resp, out.server, out.err
}

func (h *RefactoredHandler) peekStaleAny(route queryRoute, domain string, qtype uint16) (*dns.Msg, bool) {
	if h.cacheManager == nil {
		return nil, false
	}
	if resp, ok := h.cacheManager.PeekStaleScoped(route.cacheScope, domain, qtype); ok {
		return resp, true
	}
	if route.sharedBaseScope != "" && route.sharedBaseScope != route.cacheScope {
		return h.cacheManager.PeekStaleScoped(route.sharedBaseScope, domain, qtype)
	}
	return nil, false
}

// ipPipelineOutcome 统一 A/AAAA 单飞解析流水线的输出载体
type ipPipelineOutcome struct {
	resp    *dns.Msg
	server  string
	isCloud bool
	isStale bool
	anomaly string
	err     error
}

// replaceUpstreamsFor 选择云替换域名（如 cf.xxx / cc.cloudfront.xxx）的解析上游：
// 当主查询走的是海外/代理上游（含 @proxy 或取反海外列表）时，替换域名本身通常是托管在国内智能 DNS
// 上的分运营商优选域名，必须优先用该分组支持 ECS 的国内 FallbackDNS（或全局非代理上游）来解析，
// 否则把替换域名发给不支持 ECS 的海外 1.1.1.1/代理出口会拿到海外 IP 而非三网优选 IP。
func (h *RefactoredHandler) replaceUpstreamsFor(cd ClientDecision, primaryUpstreams []string, d SplitDecision) []string {
	hasProxy := false
	for _, u := range primaryUpstreams {
		if _, p := config.SplitUpstreamProxy(u); p {
			hasProxy = true
			break
		}
	}
	if !hasProxy && !d.FromSplitList {
		return primaryUpstreams
	}
	// 主查询走了海外/代理列表：优先使用分组自身的国内非代理 FallbackDNS
	if cd.Matched && len(cd.FallbackDNS) > 0 {
		nonProxy := make([]string, 0, len(cd.FallbackDNS))
		for _, u := range cd.FallbackDNS {
			if _, p := config.SplitUpstreamProxy(u); !p {
				nonProxy = append(nonProxy, u)
			}
		}
		if len(nonProxy) > 0 {
			return nonProxy
		}
	}
	if hasProxy {
		// 未命中分组但主上游带 @proxy：回退全局非代理上游
		if cfg := h.getConfig(); cfg != nil && len(cfg.Upstream) > 0 {
			nonProxy := make([]string, 0, len(cfg.Upstream))
			for _, u := range cfg.Upstream {
				if _, p := config.SplitUpstreamProxy(u); !p {
					nonProxy = append(nonProxy, u)
				}
			}
			if len(nonProxy) > 0 {
				return nonProxy
			}
		}
	}
	return primaryUpstreams
}
// 上游查询 → SERVFAIL 陈旧兜底 → 防污染检测/非CN自动回退 clean_dns → 云检测与云替换 → 原子单次写缓存。
// 整个流水线包裹在 upstreamFlight 中，彻底消除：
//   - 并发窗口泄露未替换云 IP；
//   - prefer_a 补查 A 绕过云替换；
//   - 污染响应提前写入缓存；
//   - AAAA 云降级空响应未缓存导致二次查询穿透。
func (h *RefactoredHandler) resolveIPPipeline(req *dns.Msg, domain string, qtype uint16, route queryRoute) ipPipelineOutcome {
	decision := route.decision
	clientDecision := route.clientDecision
	// 自动防回环：若客户端 IP 就是代理池里的某台代理机（如 10.0.0.254），强制剥离 @proxy 且跳过非 CN 代理回退
	isProxyClient := h.proxyPool != nil && h.proxyPool.IsProxyHost(route.clientIP)
	upstreams := h.upstreamsFor(domain, decision)
	if isProxyClient {
		upstreams = stripProxyTags(upstreams)
	}

	flightKey := fmt.Sprintf("ip|%s|%s|%d|%s|%s|%s|%t",
		route.cacheScope, domain, qtype, decision.DNSMode,
		strings.Join(upstreams, ","), clientDecision.CloudReplace.EffectiveMode(), isProxyClient)

	v, _, shared := h.upstreamFlight.Do(flightKey, func() (interface{}, error) {
		cfg := h.getConfig()
		var budgetDeadline time.Time
		if decision.QueryTimeout > 0 {
			budgetDeadline = time.Now().Add(decision.QueryTimeout)
		}

		upstreamReq := applyQueryECS(req, decision, route.clientIP, cfg.AntiPollution.StripUnmatchedECS)
		allowBackup := !decision.DisableBackupDNS
		resp, server, err := h.queryWithFallbackOpt(upstreamReq, upstreams, decision.DNSMode, decision.QueryTimeout, allowBackup)
		if err != nil || resp == nil {
			if stale, ok := h.peekStaleAny(route, domain, qtype); ok {
				return ipPipelineOutcome{resp: stale, server: "stale-fallback", isStale: true}, nil
			}
			return ipPipelineOutcome{err: err}, nil
		}
		if resp.Rcode == dns.RcodeServerFailure {
			if stale, ok := h.peekStaleAny(route, domain, qtype); ok {
				return ipPipelineOutcome{resp: stale, server: "stale-fallback", isStale: true}, nil
			}
		}

		// 防污染检测与回退（Bogon / 已知 GFW IP 池 / 明文无 SOA 空包 / 国内优先非 CN 自动回退 clean_dns）
		anomaly := AnomalyNone
		doNotCache := false
		shortDegradeCache := false
		if h.pollutionDetector != nil && !decision.SkipPollutionCheck {
			antiCfg := cfg.AntiPollution
			fromEnc := IsEncryptedUpstream(server)
			checkNonCN := !isProxyClient && len(cfg.CleanDNS) > 0 &&
				(decision.FallbackNonCN || (!decision.FromSplitList && antiCfg.FallbackNonCN))
			pollRes := h.pollutionDetector.CheckResponse(domain, resp, fromEnc, checkNonCN, h.ispDB.Load())
			if pollRes.Polluted {
				action := antiCfg.Action
				if action == "" {
					action = config.PollutionActionFallback
				}
				metrics.Default.IncPollution(pollRes.Reason, action)
				h.Logger.Warn("🛡️ [检测到疑似 DNS 污染] ", map[string]interface{}{
					"rule":   "ANTI_POLLUTION_HIT",
					"domain": domain,
					"qtype":  dns.TypeToString[qtype],
					"server": server,
					"reason": pollRes.Reason,
					"detail": pollRes.Detail,
					"action": action,
				})

				if action == config.PollutionActionFallback && len(cfg.CleanDNS) > 0 && !slices.Equal(upstreams, cfg.CleanDNS) {
					var rem time.Duration
					if !budgetDeadline.IsZero() {
						rem = time.Until(budgetDeadline)
						if rem <= 0 {
							rem = time.Nanosecond
						}
					}
					useProxyForClean := cfg.CleanDNSUseProxy && !isProxyClient && h.proxyPool != nil && h.proxyPool.Enabled()
					cleanTargets := applyCleanProxyTags(cfg.CleanDNS, useProxyForClean)
					cleanResp, cleanServer, cleanErr := h.queryWithFallbackOpt(upstreamReq, cleanTargets, config.DNSModeRace, rem, false)
					if cleanErr == nil && cleanResp != nil &&
						(cleanResp.Rcode == dns.RcodeSuccess || cleanResp.Rcode == dns.RcodeNameError) {
						resp = cleanResp
						server = cleanServer
						if pollRes.Reason == "non_cn" {
							anomaly = AnomalyNonCNFallback
						} else {
							anomaly = AnomalyPollutedFallback
						}
					} else if pollRes.Reason == "non_cn" {
						// 代理与 clean_dns 暂时均不可用：非 CN 降级保留国内应答并短缓存 30s，代理恢复后秒级切回 L1
						shortDegradeCache = true
						anomaly = AnomalyPollutedMarked
					} else {
						// Bogon / GFW 投毒且 clean_dns 不可用：绝不把投毒响应写入缓存
						doNotCache = true
						anomaly = AnomalyPollutedMarked
					}
				} else {
					switch pollRes.Reason {
					case "bogon":
						anomaly = AnomalyBogon
						if action != config.PollutionActionMark {
							doNotCache = true
						}
					case "empty_no_soa":
						anomaly = AnomalyEmptySuspect
						doNotCache = true
					default:
						anomaly = AnomalyPollutedMarked
						if action != config.PollutionActionMark && pollRes.Reason == "gfw_ip" {
							doNotCache = true
						}
					}
				}
			}
		}

		// 云服务检测与替换（显式禁用云替换的分组直接跳过）
		skipCloud := (decision.Matched && !decision.EnableCloudCheck) ||
			clientDecision.CloudReplace.IsDisabled() ||
			resp.Rcode != dns.RcodeSuccess ||
			h.cloudDetector.IsReplaceDomain(domain)

		if !skipCloud {
			var detection *CloudDetectionResult
			chainIPs := h.cnameProcessor.CollectChainIPs(resp, domain, qtype, route.cacheScope)
			if len(chainIPs) > 0 {
				probe := &dns.Msg{Answer: chainIPs}
				if cfg.EnableCloudflareCheck {
					if d := h.cloudDetector.DetectCloudflareService(probe); d.Type != CloudTypeNone {
						detection = d
					}
				}
				if detection == nil && cfg.EnableAWSCheck {
					if d := h.cloudDetector.DetectAWSService(probe); d.Type != CloudTypeNone {
						detection = d
					}
				}
			}

			if detection != nil {
				rc := h.effectiveReplaceConfig(clientDecision)
				replaceUpstreams := h.replaceUpstreamsFor(clientDecision, upstreams, decision)
				replaceRoute := decision
				if clientDecision.Matched && clientDecision.ECS.Enabled {
					replaceRoute.Matched = true
					replaceRoute.ECS = clientDecision.ECS
				}
				cRes, cErr := h.cloudHandler.BuildCloudReplacement(
					req, domain, qtype, int(detection.Type), resp,
					effectiveIPPrefer(cfg.IPPrefer, decision), rc,
					ReplaceContext{
						Scope:     route.cacheScope,
						Route:     replaceRoute,
						Upstreams: replaceUpstreams,
						DNSMode:   decision.DNSMode,
						Deadline:  budgetDeadline,
						ClientIP:  route.clientIP,
					},
				)
				if cErr == nil && cRes.Response != nil {
					if cRes.CacheCloud && !doNotCache {
						ttl := cRes.CacheTTL
						if shortDegradeCache && ttl > degradeCacheTTL {
							ttl = degradeCacheTTL
						}
						h.cacheManager.SetCloudResponseWithMetaScoped(
							route.cacheScope, domain, qtype, cRes.Response,
							int(detection.Type), ttl, cRes.APIKey, cRes.APIVersion,
						)
					} else if !doNotCache {
						h.cacheManager.SetScoped(route.cacheScope, domain, qtype, cRes.Response, false)
					}
					return ipPipelineOutcome{
						resp:    cRes.Response,
						server:  server,
						isCloud: !cRes.IsFallback,
						anomaly: anomaly,
					}, nil
				}
			}
		}

		// 非云域名（或云替换降级）：统一在此原子单次写缓存
		if !doNotCache {
			if shortDegradeCache {
				h.cacheManager.SetWithTTLScoped(route.cacheScope, domain, qtype, resp, false, degradeCacheTTL)
			} else {
				h.cacheManager.SetScoped(route.cacheScope, domain, qtype, resp, false)
				// RFC 7871 ScopeNetmask=0 感知：上游确认结果与客户端网段无关时，同步写入基础共享作用域
				if route.sharedBaseScope != "" && resp.Rcode == dns.RcodeSuccess {
					if scopeBits, ok := responseECSScope(resp); ok && scopeBits == 0 {
						h.cacheManager.SetScoped(route.sharedBaseScope, domain, qtype, resp, false)
					}
				}
			}
		}

		return ipPipelineOutcome{
			resp:    resp,
			server:  server,
			anomaly: anomaly,
		}, nil
	})

	out := v.(ipPipelineOutcome)
	if shared && out.resp != nil {
		out.resp = out.resp.Copy()
	}
	return out
}

// processNonIPQueryWithRoute 处理非IP记录类型（如NS、MX、TXT、HTTPS等）。
// 接入有效路由缓存共享、单飞回源合并、真 Serve-Stale 与热点临期刷新。
func (h *RefactoredHandler) processNonIPQueryWithRoute(w dns.ResponseWriter, req *dns.Msg, domain string, qtype uint16, route queryRoute) {
	start := time.Now()
	decision := route.decision

	// 1. 检查缓存（支持共享基础作用域、Wire 零拷贝直写、真 Serve-Stale 与临期预取）
	if s, ok := h.lookupCacheServe(route, domain, qtype); ok {
		h.serveCacheHit(w, req, s)
		if s.NeedRefresh {
			h.submitRouteRefresh(domain, qtype, route, false)
		}
		h.recordQueryWithTier(w, querylog.Entry{
			Domain: domain, QType: dns.TypeToString[qtype],
			Action: querylog.ActionCache, Rcode: dns.RcodeToString[s.Rcode],
			Answers: s.Answers, ElapsedMS: time.Since(start).Milliseconds(),
		}, "wire")
		return
	}
	if m := h.lookupCacheMeta(route, domain, qtype); m.Hit && m.Response != nil {
		h.writeCachedResponse(w, req, m.Response)
		if m.NeedRefresh {
			h.submitRouteRefresh(domain, qtype, route, false)
		}
		tier := "msg"
		if m.IsStale {
			tier = "stale"
		}
		h.recordQueryWithTier(w, querylog.Entry{
			Domain: domain, QType: dns.TypeToString[qtype],
			Action: querylog.ActionCache, Rcode: dns.RcodeToString[m.Response.Rcode],
			Answers: answersSummary(m.Response), ElapsedMS: time.Since(start).Milliseconds(),
		}, tier)
		return
	}

	// 2. 单飞回源并缓存
	resp, server, err := h.resolveNonIPPipeline(req, domain, qtype, route)
	if err != nil || resp == nil {
		h.Logger.Error("❌ [非IP记录查询失败] ", map[string]interface{}{
			"domain":      domain,
			"qtype":       dns.TypeToString[qtype],
			"client_addr": remoteAddrStr(w),
			"error":       err,
		})
		h.sendErrorResponse(w, req, dns.RcodeServerFailure)
		h.recordQuery(w, querylog.Entry{
			Domain: domain, QType: dns.TypeToString[qtype],
			Action: querylog.ActionError, Rcode: "SERVFAIL",
			Answers: "上游查询失败", ElapsedMS: time.Since(start).Milliseconds(),
			BudgetMS: decision.QueryTimeout.Milliseconds(),
		})
		return
	}

	if resp.Rcode != dns.RcodeSuccess && resp.Rcode != dns.RcodeNameError {
		h.Logger.Error("❌ [非IP记录响应无效] ", map[string]interface{}{
			"domain":      domain,
			"qtype":       dns.TypeToString[qtype],
			"client_addr": remoteAddrStr(w),
			"rcode":       dns.RcodeToString[resp.Rcode],
		})
		h.sendErrorResponse(w, req, dns.RcodeServerFailure)
		h.recordQuery(w, querylog.Entry{
			Domain: domain, QType: dns.TypeToString[qtype],
			Action: querylog.ActionError, Rcode: "SERVFAIL",
			Answers: "上游响应无效: " + dns.RcodeToString[resp.Rcode], ElapsedMS: time.Since(start).Milliseconds(),
			BudgetMS: decision.QueryTimeout.Milliseconds(),
		})
		return
	}

	h.writeResponse(w, req, resp)

	action, listName, mode := splitLogFields(decision)
	h.recordQuery(w, querylog.Entry{
		Domain: domain, QType: dns.TypeToString[qtype],
		Action: action, ListName: listName, DNS: server, DNSMode: mode,
		Rcode: dns.RcodeToString[resp.Rcode], Answers: answersSummary(resp),
		ElapsedMS: time.Since(start).Milliseconds(),
		BudgetMS:  decision.QueryTimeout.Milliseconds(),
	})
}

// processQuery 处理单个DNS查询（兼容旧调用：自行解析路由后交给 processQueryWithRoute）
func (h *RefactoredHandler) processQuery(w dns.ResponseWriter, req *dns.Msg, domain string, qtype uint16, scope string) {
	h.processQueryWithRoute(w, req, domain, qtype, h.buildRoute(w, domain, scope))
}

// processQueryWithRoute 用已解析好的路由与有效缓存作用域处理 A/AAAA 查询。
func (h *RefactoredHandler) processQueryWithRoute(w dns.ResponseWriter, req *dns.Msg, domain string, qtype uint16, route queryRoute) {
	decision := route.decision
	clientIP := route.clientIP

	totalTimer := h.Logger.StartTimer("total_dns_request")
	defer totalTimer.End()

	// 1. 缓存命中快路径（统一支持普通响应与云替换响应的 Wire 零拷贝直写，彻底消除 5 次 IsDomainCloud 锁查）
	if s, ok := h.lookupCacheServe(route, domain, qtype); ok {
		h.serveCacheHit(w, req, s)
		if s.NeedRefresh {
			h.submitRouteRefresh(domain, qtype, route, true)
		}
		totalTime := totalTimer.End()
		tier := "wire"
		if s.IsCloud {
			tier = "cloud"
		}
		h.recordQueryWithTier(w, querylog.Entry{
			Domain: domain, QType: dns.TypeToString[qtype],
			Action: querylog.ActionCache, Rcode: dns.RcodeToString[s.Rcode],
			Answers: s.Answers, ElapsedMS: totalTime.Milliseconds(),
		}, tier)
		return
	}

	// 2. 缓存慢路径（含 RFC 8767 宽限旧值 Serve-Stale 与不可预打包兜底对象）
	if m := h.lookupCacheMeta(route, domain, qtype); m.Hit && m.Response != nil {
		h.writeCachedResponse(w, req, m.Response)
		if m.NeedRefresh {
			h.submitRouteRefresh(domain, qtype, route, true)
		}
		totalTime := totalTimer.End()
		tier := "msg"
		if m.IsStale {
			tier = "stale"
		} else if m.IsCloud {
			tier = "cloud"
		}
		h.recordQueryWithTier(w, querylog.Entry{
			Domain: domain, QType: dns.TypeToString[qtype],
			Action: querylog.ActionCache, Rcode: dns.RcodeToString[m.Response.Rcode],
			Answers: answersSummary(m.Response), ElapsedMS: totalTime.Milliseconds(),
		}, tier)
		return
	}

	// 3. 缓存未命中：进入统一单飞流水线（上游查询 → 防污染/非CN回退 → 云检测与替换 → 原子单次写缓存）
	ecs := ecsSummaryFor(req, decision, clientIP)
	out := h.resolveIPPipeline(req, domain, qtype, route)
	totalTime := totalTimer.End()

	if out.err != nil || out.resp == nil {
		h.Logger.Error("❌ [上游域名查询失败，请检查上游] ", map[string]interface{}{
			"domain":      domain,
			"qtype":       dns.TypeToString[qtype],
			"client_addr": remoteAddrStr(w),
			"error":       out.err,
			"total_time":  totalTime,
		})
		h.sendErrorResponse(w, req, dns.RcodeServerFailure)
		h.recordQuery(w, querylog.Entry{
			Domain: domain, QType: dns.TypeToString[qtype],
			Action: querylog.ActionError, ListName: decision.ListName, DNSMode: decision.DNSMode,
			ECS: ecs, Rcode: "SERVFAIL", Answers: "上游查询失败", ElapsedMS: totalTime.Milliseconds(),
			BudgetMS: decision.QueryTimeout.Milliseconds(),
		})
		return
	}

	if out.isStale {
		h.writeCachedResponse(w, req, out.resp)
		h.recordQueryWithTier(w, querylog.Entry{
			Domain: domain, QType: dns.TypeToString[qtype],
			Action: querylog.ActionCache, ListName: decision.ListName, DNS: out.server,
			Rcode: rcodeName(out.resp), Answers: answersSummary(out.resp),
			ElapsedMS: totalTime.Milliseconds(),
		}, "stale")
		return
	}

	h.writeResponse(w, req, out.resp)

	if out.isCloud {
		h.recordQuery(w, querylog.Entry{
			Domain: domain, QType: dns.TypeToString[qtype],
			Action: querylog.ActionCloud, ListName: decision.ListName, DNS: out.server, DNSMode: decision.DNSMode,
			ECS: ecs, Rcode: rcodeName(out.resp), Answers: answersSummary(out.resp), Anomaly: out.anomaly,
			ElapsedMS: totalTime.Milliseconds(),
			BudgetMS:  decision.QueryTimeout.Milliseconds(),
		})
		return
	}

	action, listName, mode := splitLogFields(decision)
	h.recordQuery(w, querylog.Entry{
		Domain: domain, QType: dns.TypeToString[qtype],
		Action: action, ListName: listName, DNS: out.server, DNSMode: mode,
		ECS: ecs, Rcode: rcodeName(out.resp), Answers: answersSummary(out.resp), Anomaly: out.anomaly,
		ElapsedMS: totalTime.Milliseconds(),
		BudgetMS:  decision.QueryTimeout.Milliseconds(),
	})
}

// writeResponse 统一响应出口：所有路径（缓存命中/上游/云替换/错误）唯一WriteMsg的地方
// 统一处理：回写原始Question（保留客户端QNAME大小写）、清除AD位、回带EDNS OPT、UDP截断（TC位）
//
// TTL 钳制在这里施加完整规则（min+max）：未命中的响应直接来自上游对象，缓存副本已被钳制，
// 出口再施加一次才能保证「首次未命中」与「后续命中」返回一致的 TTL。
func (h *RefactoredHandler) writeResponse(w dns.ResponseWriter, req *dns.Msg, resp *dns.Msg) {
	h.writeResponseTTL(w, req, resp, true)
}

// writeCachedResponse 缓存命中专用的响应出口：TTL 已按缓存时长递减，出口只压上限（max_ttl），
// 不再把 min_ttl 施加回去——否则客户端会把记录缓存得比服务端条目更久，与 wire 快路径也不一致。
func (h *RefactoredHandler) writeCachedResponse(w dns.ResponseWriter, req *dns.Msg, resp *dns.Msg) {
	h.writeResponseTTL(w, req, resp, false)
}

// writeResponseTTL writeResponse/writeCachedResponse 的公共实现；applyMin=false 时只压上限。
func (h *RefactoredHandler) writeResponseTTL(w dns.ResponseWriter, req *dns.Msg, resp *dns.Msg, applyMin bool) {
	if resp == nil {
		return
	}

	resp.Id = req.Id
	resp.Question = req.Question   // 保留客户端原始QNAME（含大小写，0x20随机化客户端可正常校验）
	resp.AuthenticatedData = false // 未做DNSSEC校验且可能改写响应，AD断言不成立，清零（RFC 4035）

	// 去掉上游可能携带的OPT记录，避免与下方回带的OPT重复
	extra := resp.Extra[:0]
	for _, rr := range resp.Extra {
		if _, isOPT := rr.(*dns.OPT); !isOPT {
			extra = append(extra, rr)
		}
	}
	resp.Extra = extra

	// 按请求回带EDNS OPT（RFC 6891）
	opt := req.IsEdns0()
	if opt != nil {
		resp.SetEdns0(opt.UDPSize(), opt.Do())
	}

	resp.Compress = true

	// TTL 钳制：缓存命中走 wire 快路径时 TTL 已在写入缓存时钳制，
	// 但首次未命中的响应直接来自上游对象，必须在这里再施加一次，
	// 否则同一域名首次查询与后续查询会返回不同 TTL。
	// 缓存命中路径（writeCachedResponse）只压上限：命中的 TTL 已经按缓存时长递减过。
	if h.cacheManager != nil {
		if applyMin {
			h.cacheManager.ApplyTTLBounds(resp)
		} else {
			h.cacheManager.ApplyTTLUpperBound(resp)
		}
	}

	// UDP截断：超过客户端通告payload size（无EDNS时为512）且不超过反放大上限（默认1232）时置TC=1
	if remoteNetwork(w) == "udp" {
		size := 512
		if opt != nil && opt.UDPSize() > 512 {
			size = int(opt.UDPSize())
		}
		if maxUDP := h.guard.MaxUDPRespSize(); maxUDP > 0 && size > maxUDP {
			size = maxUDP
		}
		resp.Truncate(size)
	}

	_ = w.WriteMsg(resp)
}

// wireBufPool 复用直写响应的字节缓冲
var wireBufPool = sync.Pool{
	New: func() interface{} { return make([]byte, 0, 4096) },
}

// serveCacheHit 缓存命中统一出口：优先直写预打包字节，不适用时按需从字节重建响应走深拷贝路径
func (h *RefactoredHandler) serveCacheHit(w dns.ResponseWriter, req *dns.Msg, s Serve) {
	if h.writeResponseWire(w, req, s) {
		return
	}
	// 回退：UDP 需截断、QNAME 编码不符等罕见场景。字节是权威内容，按需 Unpack 重建一份可写响应。
	// 重建出的 TTL 是写入缓存时的原始值，需按缓存时长递减，与直写路径保持一致。
	msg := new(dns.Msg)
	if err := msg.Unpack(s.Wire); err != nil {
		h.sendErrorResponse(w, req, dns.RcodeServerFailure)
		return
	}
	decrementTTLs(msg, time.Since(s.StoredAt))
	// 命中出口：TTL 已按缓存时长递减，不能再被 min_ttl 抬回去
	h.writeCachedResponse(w, req, msg)
}

// writeResponseWire 用缓存里的预打包字节直写响应：只改写 ID、AD位、Question 大小写与各 RR 的 TTL，
// 需要时按请求追加 EDNS OPT。语义与 writeResponse 对齐，但省掉每次命中的整包深拷贝。
// 返回 false 表示当前请求不适合直写（如 UDP 需要截断、Question 长度对不上），调用方应回退。
func (h *RefactoredHandler) writeResponseWire(w dns.ResponseWriter, req *dns.Msg, s Serve) bool {
	wire := s.Wire
	if !s.Meta.ok || len(wire) < 12 || len(req.Question) != 1 {
		return false
	}

	opt := req.IsEdns0()
	need := len(wire)
	if opt != nil {
		need += 11 // OPT: NAME(1) + TYPE(2) + CLASS(2) + TTL(4) + RDLEN(2)
	}

	// UDP 截断交由 miekg 的 Msg.Truncate 处理（按需删记录并置 TC），这里直接回退
	if remoteNetwork(w) == "udp" {
		size := 512
		if opt != nil && opt.UDPSize() > 512 {
			size = int(opt.UDPSize())
		}
		if maxUDP := h.guard.MaxUDPRespSize(); maxUDP > 0 && size > maxUDP {
			size = maxUDP
		}
		if need > size {
			return false
		}
	}

	buf := wireBufPool.Get().([]byte)
	if cap(buf) < need {
		buf = make([]byte, need)
	}
	buf = buf[:need]
	copy(buf, wire)

	// 报文 ID 与请求一致
	buf[0] = byte(req.Id >> 8)
	buf[1] = byte(req.Id)
	// 清 AD 位（未做 DNSSEC 校验且可能改写响应，RFC 4035）
	buf[3] &^= 0x20

	// Question 段回写客户端原始问题（与 writeResponse 的 resp.Question = req.Question 一致）
	// QNAME 必须按 wire 编码重写且保留大小写（0x20 随机化的客户端会校验）；
	// 编码长度与缓存中不一致（理论上不会发生，域名相同则结构相同）时回退
	q := req.Question[0]
	qlen := s.Meta.qnameLen
	if s.Meta.qnameOff+qlen+4 > len(wire) {
		wireBufPool.Put(buf[:0])
		return false
	}
	end, err := dns.PackDomainName(q.Name, buf, s.Meta.qnameOff, nil, false)
	if err != nil || end != s.Meta.qnameOff+qlen {
		wireBufPool.Put(buf[:0])
		return false
	}
	binary.BigEndian.PutUint16(buf[end:end+2], q.Qtype)
	binary.BigEndian.PutUint16(buf[end+2:end+4], q.Qclass)

	// TTL 按缓存时长递减（下限 0），规则与 decrementTTLs 一致
	if elapsed := uint32(time.Since(s.StoredAt).Seconds()); elapsed > 0 {
		for _, f := range s.Meta.ttls {
			ttl := f.ttl
			if ttl <= elapsed {
				ttl = 0
			} else {
				ttl -= elapsed
			}
			binary.BigEndian.PutUint32(buf[f.off:f.off+4], ttl)
		}
	}

	// 按请求回带 EDNS OPT（RFC 6891）
	if opt != nil {
		o := len(wire)
		buf[o] = 0    // NAME: 根
		buf[o+1] = 0  // TYPE 高字节
		buf[o+2] = 41 // TYPE = OPT(41)
		binary.BigEndian.PutUint16(buf[o+3:o+5], opt.UDPSize())
		buf[o+5] = 0 // 扩展 rcode
		buf[o+6] = 0 // version
		var flags uint16
		if opt.Do() {
			flags = 0x8000
		}
		binary.BigEndian.PutUint16(buf[o+7:o+9], flags)
		buf[o+9] = 0  // RDLEN 高字节
		buf[o+10] = 0 // RDLEN 低字节
		// ARCOUNT + 1
		binary.BigEndian.PutUint16(buf[10:12], binary.BigEndian.Uint16(buf[10:12])+1)
	}

	_, _ = w.Write(buf)
	if cap(buf) <= 8192 {
		wireBufPool.Put(buf[:0])
	}
	return true
}

// sendErrorResponse 发送错误响应（走统一响应出口）
func (h *RefactoredHandler) sendErrorResponse(w dns.ResponseWriter, req *dns.Msg, rcode int) {
	resp := &dns.Msg{}
	resp.SetRcode(req, rcode)
	h.writeResponse(w, req, resp)
}

// GetStats 获取统计信息（含缓存与上游/代理池健康度快照）
func (h *RefactoredHandler) GetStats() map[string]interface{} {
	cacheStats := h.cacheManager.GetStats(false)
	out := map[string]interface{}{
		"cache": cacheStats,
	}
	if h.proxyPool != nil {
		out["proxies"] = h.proxyPool.Snapshot()
	}
	if opt, ok := h.queryOptimizer.(*SimpleModernOptimizer); ok {
		out["upstreams"] = opt.HealthSnapshot()
	}
	return out
}

// GetCacheManager 获取缓存管理器
func (h *RefactoredHandler) GetCacheManager() *CacheManager {
	return h.cacheManager
}

// resolveClientAndScope 解析客户端 IP、匹配客户端分组，返回缓存 scope
// scope 用于缓存隔离：未命中分组为 "-"，命中内置运营商分组为该 ISP key，命中自定义组为 "c:<name>"
func (h *RefactoredHandler) resolveClientAndScope(w dns.ResponseWriter) (clientIP netip.Addr, scope string) {
	ip, source := h.ResolveClientIP(w)
	if !ip.IsValid() {
		return ip, "-"
	}

	decision := h.clientGroupMatcher.Match(ip)
	if !decision.Matched || decision.Scope == "" {
		return ip, "-"
	}

	h.Logger.Debug("🎯 [客户端分组命中] ", map[string]interface{}{
		"rule":      "CLIENT_GROUP_HIT",
		"group":     decision.Label,
		"scope":     decision.Scope,
		"client_ip": ip.String(),
		"ip_source": source,
	})
	return ip, decision.Scope
}

// clientDecisionFromScope 根据缓存 scope 反查客户端分组决策。
// 未命中分组（scope 为 "-"）或分组已被删除/禁用时返回零值决策，调用方按"无客户端分组"处理。
func (h *RefactoredHandler) clientDecisionFromScope(scope string) ClientDecision {
	return h.clientGroupMatcher.DecisionForScope(scope)
}

// Close 关闭处理器
func (h *RefactoredHandler) Close() {
	h.cancel()

	h.stopSourceAutoUpdate()
	h.stopRouteRefreshWorkers()
	h.sourceMu.Lock()
	h.ispDB.Store(nil)
	h.ispDBDir = ""
	h.sourceMu.Unlock()

	if h.taskScheduler != nil {
		h.taskScheduler.Stop()
	}

	if h.cacheManager != nil {
		h.cacheManager.Close()
	}

	if h.queryOptimizer != nil {
		// 使用类型断言关闭不同类型的查询优化器
		if modernOptimizer, ok := h.queryOptimizer.(*SimpleModernOptimizer); ok {
			modernOptimizer.Close()
		} else if traditionalOptimizer, ok := h.queryOptimizer.(*FastQueryOptimizer); ok {
			traditionalOptimizer.Close()
		}
	}

	// 关闭连接池
	if h.dotConnPool != nil {
		h.dotConnPool.Close()
	}
	if h.dohConnPool != nil {
		h.dohConnPool.Close()
	}
	if h.doh3ConnPool != nil {
		h.doh3ConnPool.Close()
	}
	if h.udpConnPool != nil {
		h.udpConnPool.Close()
	}
	if h.tcpConnPool != nil {
		h.tcpConnPool.Close()
	}

	h.Logger.Info("📪 重构后DNS处理器已关闭")
}

// refreshDNSRecord 刷新DNS记录（缓存回调）
func (h *RefactoredHandler) refreshDNSRecord(domain string, qtype uint16) error {
	return h.refreshHandler.RefreshDNSRecord(domain, qtype)
}

// upstreamsFor 由分流决策得出上游DNS服务器（未命中分流列表时回退全局上游）
// upstreamsFor 返回该决策实际使用的上游集合（纯计算，不做日志：
// 缓存命中路径也会解析路由，逐条命中打日志会把日志量翻倍）。
func (h *RefactoredHandler) upstreamsFor(domain string, d SplitDecision) []string {
	if d.Matched {
		return d.DNS
	}
	return h.getConfig().Upstream
}

// effectiveReplaceConfig 计算本次生效的云替换目标：命中分组且开启覆写时用分组自带值，否则用全局
func (h *RefactoredHandler) effectiveReplaceConfig(cd ClientDecision) ReplaceConfig {
	if cd.CloudReplace.IsOverride() {
		return ReplaceConfig{
			CFDomain:  cd.CloudReplace.CFDomain,
			AWSDomain: cd.CloudReplace.AWSDomain,
			CFAPI:     cd.CloudReplace.CFAPI,
			APICount:  cd.CloudReplace.APICount,
		}
	}
	cfg := h.getConfig()
	return ReplaceConfig{
		CFDomain:  cfg.ReplaceCFDomain,
		AWSDomain: cfg.ReplaceAWSDomain,
		CFAPI:     cfg.ReplaceCFAPI,
		APICount:  cfg.ReplaceAPICount,
	}
}

// resolveRoute 计算本次查询最终使用的「分流决策 + 上游列表」。
//
//  1. 客户端未命中分组 → 走全局域名分流（原有行为）
//  2. 客户端命中分组：
//     a. 先按分组的 SplitRefs 引用顺序匹配域名分流列表（命中哪条复用哪条的策略）
//     b. 全部未命中 → 用分组 FallbackDNS 兜底（覆盖全局上游）；FallbackDNS 为空则回退全局 upstream
//
// firstPositive 返回第一个正数时长（0 表示"未配置/跟随上一层"）
func firstPositive(vals ...time.Duration) time.Duration {
	for _, v := range vals {
		if v > 0 {
			return v
		}
	}
	return 0
}

// effectiveQueryTimeout 解析生效的总查询超时：作用域自身配置优先，未配置(0)回退全局 QueryTimeout。
// 全局也为 0 时返回 0＝不设总量限制，保持旧版逐台累加的行为。
func (h *RefactoredHandler) effectiveQueryTimeout(scoped time.Duration) time.Duration {
	if scoped > 0 {
		return scoped
	}
	return h.getConfig().QueryTimeout
}

func (h *RefactoredHandler) resolveRoute(domain string, cd ClientDecision, verbose bool) (SplitDecision, []string) {
	if !cd.Matched {
		d := h.matcherHandler.MatchDomain(domain)
		// 域名分流全部未命中（d.DNSMode 为空）：套用全局默认解析模式（race/failover/wrandom）。
		// 命中分流列表时其 DNSMode 已由 normDNSMode 归一化为非空，不会被覆盖。
		if d.DNSMode == "" {
			d.DNSMode = normDNSMode(h.getConfig().DNSMode)
		}
		d.QueryTimeout = h.effectiveQueryTimeout(d.QueryTimeout)
		return d, h.upstreamsFor(domain, d)
	}

	// a. 按分组引用顺序匹配域名分流：命中即复用该分流列表的 DNS/模式/ECS/偏好/云检测
	if len(cd.SplitRefs) > 0 {
		if d := h.matcherHandler.MatchDomainWithin(domain, cd.SplitRefs); d.Matched {
			// 命中引用分流：分组配了 ECS 即统一用分组 ECS 覆写列表自带 ECS，
			// 保证按分组的线路解析（不区分明文/加密上游）；分组未开 ECS 则保留列表自身策略。
			if cd.ECS.Enabled {
				d.ECS = cd.ECS
			}
			// 列表自身没配总超时，则沿用引用它的分组配置，再退到全局
			d.QueryTimeout = h.effectiveQueryTimeout(firstPositive(d.QueryTimeout, cd.QueryTimeout))
			if verbose {
				h.Logger.Debug("🎯 [客户端分组命中，复用引用分流] ", map[string]interface{}{
					"rule":   "CLIENT_GROUP_SUBDIVERT",
					"group":  cd.Label,
					"scope":  cd.Scope,
					"domain": domain,
					"list":   d.ListName,
				})
			}
			return d, d.DNS
		}
	}

	// b. 引用分流未命中：使用分组兜底 DNS
	upstreams := cd.FallbackDNS
	if len(upstreams) == 0 {
		upstreams = h.getConfig().Upstream
	}
	// 兜底查询按分组配置的解析模式 / A-AAAA 偏好 / ECS / 防污染策略处理
	// EnableCloudCheck 置 true：分组兜底路径默认执行云检测（若分组 CloudReplace 设为 disable 则由流水线跳过）
	d := SplitDecision{
		Matched:            true,
		DNS:                upstreams,
		DNSMode:            normDNSMode(cd.DNSMode),
		QueryTimeout:       h.effectiveQueryTimeout(cd.QueryTimeout),
		ListName:           cd.Label,
		EnableCloudCheck:   true,
		IPPrefer:           cd.IPPrefer,
		ECS:                cd.ECS,
		DisableBackupDNS:   cd.DisableBackupDNS,
		FallbackNonCN:      cd.FallbackNonCN,
		SkipPollutionCheck: cd.SkipPollutionCheck,
	}
	if verbose {
		h.Logger.Debug("🎯 [客户端分组命中，分流未命中走兜底 DNS] ", map[string]interface{}{
			"rule":   "CLIENT_GROUP_FALLBACK",
			"group":  cd.Label,
			"scope":  cd.Scope,
			"domain": domain,
			"dns":    upstreams,
		})
	}
	return d, upstreams
}

// formatAnswerRecords 格式化回答记录用于日志
func formatAnswerRecords(records []dns.RR) []map[string]interface{} {
	formatted := make([]map[string]interface{}, 0, len(records))
	for _, record := range records {
		recordInfo := map[string]interface{}{
			"type": dns.TypeToString[record.Header().Rrtype],
			"name": record.Header().Name,
		}
		switch rr := record.(type) {
		case *dns.A:
			recordInfo["ip"] = rr.A.String()
		case *dns.AAAA:
			recordInfo["ip"] = rr.AAAA.String()
		case *dns.CNAME:
			recordInfo["target"] = rr.Target
		}
		formatted = append(formatted, recordInfo)
	}
	return formatted
}

// getUDPQueryFunc 返回UDP查询函数
func (h *RefactoredHandler) getUDPQueryFunc() func(*dns.Msg, string) (*dns.Msg, error) {
	return h.queryUDP
}

// getTCPQueryFunc 返回TCP查询函数
func (h *RefactoredHandler) getTCPQueryFunc() func(*dns.Msg, string) (*dns.Msg, error) {
	return h.queryTCP
}

// getDoHQueryFunc 返回DoH查询函数
func (h *RefactoredHandler) getDoHQueryFunc() func(*dns.Msg, string) (*dns.Msg, error) {
	return h.queryDoH
}

// getDoTQueryFunc 返回DoT查询函数
func (h *RefactoredHandler) getDoTQueryFunc() func(*dns.Msg, string) (*dns.Msg, error) {
	return h.queryDoT
}

// getDoH3QueryFunc 返回DoH3查询函数
func (h *RefactoredHandler) getDoH3QueryFunc() func(*dns.Msg, string) (*dns.Msg, error) {
	return h.queryDoH3
}
