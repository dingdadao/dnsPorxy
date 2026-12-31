package config

import (
	"encoding/json"
	"fmt"
	"strings"
	"time"
)

// durOrEmpty 可选时长转字符串：0 输出空串。
// 「总查询超时」用 0 表示跟随上一层（列表→全局→不限制），空串比 "0s" 更直观，
// 也让管理端把该输入框留空即等于"不单独配置"。
func durOrEmpty(d time.Duration) string {
	if d == 0 {
		return ""
	}
	return d.String()
}

// ConfigJSON 配置的 JSON 表示（web API 与 SQLite 存储共用）
// 时长字段统一使用 "1.5s"、"5m"、"24h" 格式的字符串，便于阅读与编辑
type ConfigJSON struct {
	ListenPort            int             `json:"listen_port"`
	WebAddr               string          `json:"web_addr"`
	WebTLSAddr            string          `json:"web_tls_addr"`
	Upstream              []string        `json:"upstream"`
	Timeout               string          `json:"timeout"`
	ModernTimeout         string          `json:"modern_timeout"`
	QueryTimeout          string          `json:"query_timeout"`
	ReplaceCacheTime      string          `json:"replace_cache_time"`
	MaxIPRecords          int             `json:"max_ip_records"`
	CNAMERecursionDepth   int             `json:"cname_recursion_depth"`
	ReplaceCFDomain       string          `json:"replace_cf_domain"`
	ReplaceAWSDomain      string          `json:"replace_aws_domain"`
	ReplaceCFAPI          string          `json:"replace_cf_api"`
	ReplaceAPICount       int             `json:"replace_api_count"`
	BackupDNS             string          `json:"backup_dns"`
	DNSMode               string          `json:"dns_mode"`
	IPPrefer              string          `json:"ip_prefer"`
	SplitLists            []SplitListJSON `json:"split_lists"`
	CloudflareNetFile     string          `json:"cloudflare_net_file"`
	CloudflareNetFile6    string          `json:"cloudflare_net_file6"`
	AWSNetFile            string          `json:"aws_net_file"`
	NetworkRefresh        string          `json:"network_refresh"`
	LogLevel              string          `json:"log_level"`
	LogFormat             string          `json:"log_format"`
	Cache                 CacheJSON       `json:"cache"`
	QueryLog              QueryLogJSON    `json:"query_log"`
	EnableCloudflareCheck bool              `json:"enable_cloudflare_check"`
	EnableAWSCheck        bool              `json:"enable_aws_check"`
	AWSServices           stringOrList      `json:"aws_services,omitempty"`
	BootstrapDNS          stringOrList      `json:"bootstrap_dns,omitempty"`
	CleanDNS              stringOrList      `json:"clean_dns,omitempty"`
	UpstreamProxies       stringOrList      `json:"upstream_proxies,omitempty"`
	CleanDNSUseProxy      bool              `json:"clean_dns_use_proxy"`
	ProxyFallbackDirect   bool              `json:"proxy_fallback_direct"`
	AntiPollution         AntiPollutionJSON `json:"anti_pollution"`

	EnableDot         bool              `json:"enable_dot"`
	DotAddr           string            `json:"dot_addr"`
	EnableDoh         bool              `json:"enable_doh"`
	DohAddr           string            `json:"doh_addr"`
	DohPath           string            `json:"doh_path"`
	EnableDoh3        bool              `json:"enable_doh3"`
	Doh3Addr          string            `json:"doh3_addr"`
	DohAltSvc         string            `json:"doh_alt_svc"`
	Doh3QuicMaxIdle   string            `json:"doh3_quic_max_idle"`
	Doh3QuicKeepalive string            `json:"doh3_quic_keepalive"`
	Doh3Allow0Rtt     bool              `json:"doh3_allow_0rtt"`
	CertStoreDir      string            `json:"cert_store_dir"`
	CertDefault       string            `json:"cert_default"`
	WebTLS            bool              `json:"web_tls"`
	WebhookToken      string            `json:"webhook_token"`
	WebAuthToken      string            `json:"web_auth_token,omitempty"`
	TrustedProxies    stringOrList      `json:"trusted_proxies"`
	ClientIPSources   stringOrList      `json:"client_ip_sources"`
	ClientIPHeaders   stringOrList      `json:"client_ip_headers"`
	ClientIPStatic    map[string]string `json:"client_ip_static,omitempty"`
	ISPGroups         []ISPGroupJSON    `json:"isp_groups"`
	CustomGroups      []CustomGroupJSON `json:"custom_groups"`
	AllowACLs         stringOrList      `json:"allow_acls"`
	RateLimit         RateLimitJSON     `json:"rate_limit"`
	SourceEnabled     bool              `json:"source_enabled"`
	SourceDBDir       string            `json:"source_db_dir"`
	SourceBaseURL     string            `json:"source_base_url"`
	SourceUpdateHours int               `json:"source_update_hours"`

	// 记录 JSON 键是否存在，区分“老配置缺字段”与“用户显式传 false/0”
	hasQueryLogEnabled bool
	hasSourceEnabled   bool
	hasMemoryBudgetMB  bool
	hasCacheOptimistic bool
	hasAntiPollution       bool
	hasAWSServices         bool
	hasCleanDNSUseProxy    bool
	hasProxyFallbackDirect bool

	// 以下为旧版（两组硬编码分流列表）字段，仅用于导入兼容。
	// 读取时若 split_lists 为空则据此合成迁移；写入时不再输出。
	LegacyDefaultDNS             string `json:"default_dns,omitempty"`
	LegacyChinaDNS               string `json:"china_dns,omitempty"`
	LegacyDesignatedDomain       string `json:"designated_domain,omitempty"`
	LegacyDesignatedDomainURL    string `json:"designated_domain_url,omitempty"`
	LegacyDesignatedRefresh      string `json:"designated_refresh,omitempty"`
	LegacyChinaDomainFile        string `json:"china_domain_file,omitempty"`
	LegacyChinaDomainFileURL     string `json:"china_domain_file_url,omitempty"`
	LegacyChinaDomainRefresh     string `json:"china_domain_refresh,omitempty"`
	LegacyEnableChinaDomainCheck bool   `json:"enable_china_domain_check,omitempty"`

	// 旧版客户端分组（自由命名 + IP/CIDR + 取反），仅用于导入迁移，写入时不再输出
	LegacyClientGroups []legacyClientGroupJSON `json:"client_groups,omitempty"`
}

// stringOrList 兼容 dns 字段的历史写法（单个字符串）与列表写法（字符串数组）
type stringOrList []string

func (s *stringOrList) UnmarshalJSON(data []byte) error {
	var one string
	if err := json.Unmarshal(data, &one); err == nil {
		*s = oneOrNil(one)
		return nil
	}
	var many []string
	if err := json.Unmarshal(data, &many); err != nil {
		return err
	}
	*s = many
	return nil
}

// oneOrNil 单值转单元素数组，空串返回 nil
func oneOrNil(s string) []string {
	if s == "" {
		return nil
	}
	return []string{s}
}

// SplitListJSON 域名分流列表的 JSON 表示
type SplitListJSON struct {
	Name               string        `json:"name"`
	Enabled            bool          `json:"enabled"`
	Invert             bool          `json:"invert"`
	DNS                stringOrList  `json:"dns"`
	DNSMode            string        `json:"dns_mode"`
	QueryTimeout       string        `json:"query_timeout"`
	DomainFile         string        `json:"domain_file"`
	DomainURL          string        `json:"domain_url"`
	Refresh            string        `json:"refresh"`
	EnableCloudCheck   bool          `json:"enable_cloud_check"`
	ECS                ECSPolicyJSON `json:"ecs"`
	IPPrefer           string        `json:"ip_prefer"`
	DisableBackupDNS   bool          `json:"disable_backup_dns,omitempty"`
	FallbackNonCN      bool          `json:"fallback_non_cn,omitempty"`
	SkipPollutionCheck bool          `json:"skip_pollution_check,omitempty"`
}

// CloudReplacePolicyJSON 分组云替换线路策略的 JSON 表示
// override 为 false 且 mode 为空时本组完全跟随全局；mode=="disable" 时本组禁用云替换
type CloudReplacePolicyJSON struct {
	Override  bool   `json:"override"`
	Mode      string `json:"mode,omitempty"`
	CFDomain  string `json:"cf_domain"`
	AWSDomain string `json:"aws_domain"`
	CFAPI     string `json:"cf_api"`
	APICount  int    `json:"api_count"`
}

// ISPGroupJSON 运营商/来源固定分组的 JSON 表示
type ISPGroupJSON struct {
	ISP                string                 `json:"isp"`
	Enabled            bool                   `json:"enabled"`
	SplitRefs          stringOrList           `json:"split_refs"`
	FallbackDNS        stringOrList           `json:"fallback_dns"`
	DNSMode            string                 `json:"dns_mode"`
	QueryTimeout       string                 `json:"query_timeout"`
	IPPrefer           string                 `json:"ip_prefer"`
	ECS                ECSPolicyJSON          `json:"ecs"`
	CloudReplace       CloudReplacePolicyJSON `json:"cloud_replace"`
	DisableBackupDNS   bool                   `json:"disable_backup_dns,omitempty"`
	FallbackNonCN      bool                   `json:"fallback_non_cn,omitempty"`
	SkipPollutionCheck bool                   `json:"skip_pollution_check,omitempty"`

	// 以下为旧版字段，仅用于导入迁移（旧 dns → fallback_dns；旧 split_refs 直接沿用）。
	// 写回时不再输出。
	LegacyDNS stringOrList `json:"dns,omitempty"`
}

// CustomGroupJSON 自定义分组的 JSON 表示
type CustomGroupJSON struct {
	Name               string                 `json:"name"`
	Enabled            bool                   `json:"enabled"`
	Priority           int                    `json:"priority"`
	Match              stringOrList           `json:"match"`
	SplitRefs          stringOrList           `json:"split_refs"`
	FallbackDNS        stringOrList           `json:"fallback_dns"`
	DNSMode            string                 `json:"dns_mode"`
	QueryTimeout       string                 `json:"query_timeout"`
	IPPrefer           string                 `json:"ip_prefer"`
	ECS                ECSPolicyJSON          `json:"ecs"`
	CloudReplace       CloudReplacePolicyJSON `json:"cloud_replace"`
	DisableBackupDNS   bool                   `json:"disable_backup_dns,omitempty"`
	FallbackNonCN      bool                   `json:"fallback_non_cn,omitempty"`
	SkipPollutionCheck bool                   `json:"skip_pollution_check,omitempty"`

	LegacyDNS stringOrList `json:"dns,omitempty"`
}

// cloudReplacePolicyToJSON 内存策略转 JSON 表示
func cloudReplacePolicyToJSON(p CloudReplacePolicy) CloudReplacePolicyJSON {
	return CloudReplacePolicyJSON{
		Override:  p.Override,
		Mode:      p.Mode,
		CFDomain:  p.CFDomain,
		AWSDomain: p.AWSDomain,
		CFAPI:     p.CFAPI,
		APICount:  p.APICount,
	}
}

// cloudReplacePolicyFromJSON JSON 表示转内存策略（归一化交由 ValidateConfig 统一处理）
func cloudReplacePolicyFromJSON(p CloudReplacePolicyJSON) CloudReplacePolicy {
	return CloudReplacePolicy{
		Override:  p.Override,
		Mode:      p.Mode,
		CFDomain:  p.CFDomain,
		AWSDomain: p.AWSDomain,
		CFAPI:     p.CFAPI,
		APICount:  p.APICount,
	}
}

// legacyClientGroupJSON 旧版客户端分组的 JSON 表示，仅用于导入迁移，写入时不再输出
type legacyClientGroupJSON struct {
	Name             string        `json:"name"`
	Enabled          bool          `json:"enabled"`
	Priority         int           `json:"priority"`
	Match            stringOrList  `json:"match"`
	Invert           bool          `json:"invert"`
	DNS              stringOrList  `json:"dns"`
	DNSMode          string        `json:"dns_mode"`
	ECS              ECSPolicyJSON `json:"ecs"`
	EnableCloudCheck bool          `json:"enable_cloud_check"`
	IPPrefer         string        `json:"ip_prefer"`
	AllowDomainSplit bool          `json:"allow_domain_split"`
}

// ECSPolicyJSON ECS 策略的 JSON 表示（缺字段时为零值＝关闭，老配置不受影响）
type ECSPolicyJSON struct {
	Enabled    bool   `json:"enabled"`
	ISPType    string `json:"isp_type"`
	Subnet     string `json:"subnet"`
	Auto       bool   `json:"auto,omitempty"` // 自动模式：按真实客户端 IP 推导，忽略 subnet
	AutoV4Bits int    `json:"auto_v4_bits,omitempty"`
	AutoV6Bits int    `json:"auto_v6_bits,omitempty"`
}

// CacheJSON 缓存配置的 JSON 表示
type CacheJSON struct {
	MaxItems        int    `json:"max_items"`
	TTL             string `json:"ttl"`
	StaleTTL        string `json:"stale_ttl"`
	MaxAsyncWorkers int    `json:"max_async_workers"`
	MinTTL          string `json:"min_ttl,omitempty"`          // TTL 下限，空/0 表示不启用
	MaxTTL          string `json:"max_ttl,omitempty"`          // TTL 上限，空/0 表示不启用
	MemoryBudgetMB  int64  `json:"memory_budget_mb,omitempty"` // 缓存内存预算（MB），0 表示不启用自适应
	Optimistic      bool   `json:"optimistic"`                 // 热点临期预取
}

// AntiPollutionJSON 防污染配置的 JSON 表示
type AntiPollutionJSON struct {
	Enabled               bool         `json:"enabled"`
	Action                string       `json:"action"`
	CheckBogon            bool         `json:"check_bogon"`
	CheckGFWIPs           bool         `json:"check_gfw_ips"`
	FallbackNonCN         bool         `json:"fallback_non_cn"`
	StripUnmatchedECS     bool         `json:"strip_unmatched_ecs"`
	PrivateDomainSuffixes stringOrList `json:"private_domain_suffixes,omitempty"`
	BlacklistFile         string       `json:"blacklist_file,omitempty"`
	BlacklistURL          string       `json:"blacklist_url,omitempty"`
}

// RateLimitJSON 入站限流与反放大配置的 JSON 表示
type RateLimitJSON struct {
	Enabled        bool `json:"enabled"`
	QPSPerIP       int  `json:"qps_per_ip"`
	BurstPerIP     int  `json:"burst_per_ip"`
	Slip           int  `json:"slip"`
	BlockANY       bool `json:"block_any"`
	MaxUDPRespSize int  `json:"max_udp_resp_size"`
}

// QueryLogJSON 解析日志配置的 JSON 表示（缺字段时按默认策略启用，老配置不受影响）
type QueryLogJSON struct {
	Enabled   bool   `json:"enabled"`
	Retention string `json:"retention"`
	MaxRows   int    `json:"max_rows"`
}

// UnmarshalJSON 自定义反序列化以区分老配置缺字段与显式传入 false/0
func (j *ConfigJSON) UnmarshalJSON(data []byte) error {
	type alias ConfigJSON
	var a alias
	if err := json.Unmarshal(data, &a); err != nil {
		return err
	}
	*j = ConfigJSON(a)

	var raw map[string]json.RawMessage
	if err := json.Unmarshal(data, &raw); err == nil {
		if _, ok := raw["source_enabled"]; ok {
			j.hasSourceEnabled = true
		}
		if qraw, ok := raw["query_log"]; ok {
			var qmap map[string]json.RawMessage
			if err := json.Unmarshal(qraw, &qmap); err == nil {
				if _, ok := qmap["enabled"]; ok {
					j.hasQueryLogEnabled = true
				}
			}
		}
		if craw, ok := raw["cache"]; ok {
			var cmap map[string]json.RawMessage
			if err := json.Unmarshal(craw, &cmap); err == nil {
				if _, ok := cmap["memory_budget_mb"]; ok {
					j.hasMemoryBudgetMB = true
				}
				if _, ok := cmap["optimistic"]; ok {
					j.hasCacheOptimistic = true
				}
			}
		}
		if _, ok := raw["anti_pollution"]; ok {
			j.hasAntiPollution = true
		}
		if _, ok := raw["aws_services"]; ok {
			j.hasAWSServices = true
		}
		if _, ok := raw["clean_dns_use_proxy"]; ok {
			j.hasCleanDNSUseProxy = true
		}
		if _, ok := raw["proxy_fallback_direct"]; ok {
			j.hasProxyFallbackDirect = true
		}
	}
	return nil
}

// ToJSON 将内存配置转换为 JSON 表示
func (c *Config) ToJSON() *ConfigJSON {
	lists := make([]SplitListJSON, 0, len(c.SplitLists))
	for _, l := range c.SplitLists {
		lists = append(lists, SplitListJSON{
			Name:             l.Name,
			Enabled:          l.Enabled,
			Invert:           l.Invert,
			DNS:              stringOrList(l.DNS),
			DNSMode:          l.DNSMode,
			QueryTimeout:     durOrEmpty(l.QueryTimeout),
			DomainFile:       l.DomainFile,
			DomainURL:        l.DomainURL,
			Refresh:          l.Refresh.String(),
			EnableCloudCheck: l.EnableCloudCheck,
			ECS: ECSPolicyJSON{
				Enabled:    l.ECS.Enabled,
				ISPType:    l.ECS.ISPType,
				Subnet:     l.ECS.Subnet,
				Auto:       l.ECS.Auto,
				AutoV4Bits: l.ECS.AutoV4Bits,
				AutoV6Bits: l.ECS.AutoV6Bits,
			},
			IPPrefer:           l.IPPrefer,
			DisableBackupDNS:   l.DisableBackupDNS,
			FallbackNonCN:      l.FallbackNonCN,
			SkipPollutionCheck: l.SkipPollutionCheck,
		})
	}

	ispGroups := make([]ISPGroupJSON, 0, len(c.ISPGroups))
	for _, g := range c.ISPGroups {
		ispGroups = append(ispGroups, ISPGroupJSON{
			ISP:          string(g.ISP),
			Enabled:      g.Enabled,
			SplitRefs:    stringOrList(g.SplitRefs),
			FallbackDNS:  stringOrList(g.FallbackDNS),
			DNSMode:      g.DNSMode,
			QueryTimeout: durOrEmpty(g.QueryTimeout),
			IPPrefer:     g.IPPrefer,
			ECS: ECSPolicyJSON{
				Enabled:    g.ECS.Enabled,
				ISPType:    g.ECS.ISPType,
				Subnet:     g.ECS.Subnet,
				Auto:       g.ECS.Auto,
				AutoV4Bits: g.ECS.AutoV4Bits,
				AutoV6Bits: g.ECS.AutoV6Bits,
			},
			CloudReplace:       cloudReplacePolicyToJSON(g.CloudReplace),
			DisableBackupDNS:   g.DisableBackupDNS,
			FallbackNonCN:      g.FallbackNonCN,
			SkipPollutionCheck: g.SkipPollutionCheck,
		})
	}

	customGroups := make([]CustomGroupJSON, 0, len(c.CustomGroups))
	for _, g := range c.CustomGroups {
		customGroups = append(customGroups, CustomGroupJSON{
			Name:         g.Name,
			Enabled:      g.Enabled,
			Priority:     g.Priority,
			Match:        stringOrList(g.Match),
			SplitRefs:    stringOrList(g.SplitRefs),
			FallbackDNS:  stringOrList(g.FallbackDNS),
			DNSMode:      g.DNSMode,
			QueryTimeout: durOrEmpty(g.QueryTimeout),
			IPPrefer:     g.IPPrefer,
			ECS: ECSPolicyJSON{
				Enabled:    g.ECS.Enabled,
				ISPType:    g.ECS.ISPType,
				Subnet:     g.ECS.Subnet,
				Auto:       g.ECS.Auto,
				AutoV4Bits: g.ECS.AutoV4Bits,
				AutoV6Bits: g.ECS.AutoV6Bits,
			},
			CloudReplace:       cloudReplacePolicyToJSON(g.CloudReplace),
			DisableBackupDNS:   g.DisableBackupDNS,
			FallbackNonCN:      g.FallbackNonCN,
			SkipPollutionCheck: g.SkipPollutionCheck,
		})
	}

	return &ConfigJSON{
		ListenPort:          c.ListenPort,
		WebAddr:             c.WebAddr,
		WebTLSAddr:          c.WebTLSAddr,
		Upstream:            c.Upstream,
		Timeout:             c.Timeout.String(),
		ModernTimeout:       c.ModernTimeout.String(),
		QueryTimeout:        durOrEmpty(c.QueryTimeout),
		ReplaceCacheTime:    c.ReplaceCacheTime.String(),
		MaxIPRecords:        c.MaxIPRecords,
		CNAMERecursionDepth: c.CNAMERecursionDepth,
		ReplaceCFDomain:     c.ReplaceCFDomain,
		ReplaceAWSDomain:    c.ReplaceAWSDomain,
		ReplaceCFAPI:        c.ReplaceCFAPI,
		ReplaceAPICount:     c.ReplaceAPICount,
		BackupDNS:           c.BackupDNS,
		DNSMode:             c.DNSMode,
		IPPrefer:            c.IPPrefer,
		SplitLists:          lists,
		CloudflareNetFile:   c.CloudflareNetFile,
		CloudflareNetFile6:  c.CloudflareNetFile6,
		AWSNetFile:          c.AWSNetFile,
		NetworkRefresh:      c.NetworkRefreshInterval.String(),
		LogLevel:            c.LogLevel,
		LogFormat:           c.LogFormat,
		Cache: CacheJSON{
			MaxItems:        c.Cache.MaxItems,
			TTL:             c.Cache.TTL.String(),
			StaleTTL:        c.Cache.StaleTTL.String(),
			MaxAsyncWorkers: c.Cache.MaxAsyncWorkers,
			MinTTL:          durString(c.Cache.MinTTL),
			MaxTTL:          durString(c.Cache.MaxTTL),
			MemoryBudgetMB:  c.Cache.MemoryBudget / (1 << 20),
			Optimistic:      c.Cache.Optimistic,
		},
		QueryLog: QueryLogJSON{
			Enabled:   c.QueryLog.Enabled,
			Retention: c.QueryLog.Retention.String(),
			MaxRows:   c.QueryLog.MaxRows,
		},
		EnableCloudflareCheck: c.EnableCloudflareCheck,
		EnableAWSCheck:        c.EnableAWSCheck,
		AWSServices:           stringOrList(c.AWSServices),
		BootstrapDNS:          stringOrList(c.BootstrapDNS),
		CleanDNS:              stringOrList(c.CleanDNS),
		UpstreamProxies:       stringOrList(c.UpstreamProxies),
		CleanDNSUseProxy:      c.CleanDNSUseProxy,
		ProxyFallbackDirect:   c.ProxyFallbackDirect,
		AntiPollution: AntiPollutionJSON{
			Enabled:               c.AntiPollution.Enabled,
			Action:                c.AntiPollution.Action,
			CheckBogon:            c.AntiPollution.CheckBogon,
			CheckGFWIPs:           c.AntiPollution.CheckGFWIPs,
			FallbackNonCN:         c.AntiPollution.FallbackNonCN,
			StripUnmatchedECS:     c.AntiPollution.StripUnmatchedECS,
			PrivateDomainSuffixes: stringOrList(c.AntiPollution.PrivateDomainSuffixes),
			BlacklistFile:         c.AntiPollution.BlacklistFile,
			BlacklistURL:          c.AntiPollution.BlacklistURL,
		},

		EnableDot:         c.EnableDoT,
		DotAddr:           c.DoTAddr,
		EnableDoh:         c.EnableDoH,
		DohAddr:           c.DoHAddr,
		DohPath:           c.DoHPath,
		EnableDoh3:        c.EnableDoH3,
		Doh3Addr:          c.DoH3Addr,
		DohAltSvc:         c.DoHAltSvc,
		Doh3QuicMaxIdle:   c.DoH3QUICMaxIdle.String(),
		Doh3QuicKeepalive: c.DoH3QUICKeepAlive.String(),
		Doh3Allow0Rtt:     c.DoH3Allow0RTT,
		CertStoreDir:      c.CertStoreDir,
		CertDefault:       c.CertDefault,
		WebTLS:            c.WebTLS,
		WebhookToken:      c.WebhookToken,
		WebAuthToken:      c.WebAuthToken,
		TrustedProxies:    stringOrList(c.TrustedProxies),
		ClientIPSources:   stringOrList(c.ClientIPSources),
		ClientIPHeaders:   stringOrList(c.ClientIPHeaders),
		ClientIPStatic:    c.ClientIPStatic,
		ISPGroups:         ispGroups,
		CustomGroups:      customGroups,
		AllowACLs:         stringOrList(c.AllowACLs),
		RateLimit: RateLimitJSON{
			Enabled:        c.RateLimit.Enabled,
			QPSPerIP:       c.RateLimit.QPSPerIP,
			BurstPerIP:     c.RateLimit.BurstPerIP,
			Slip:           c.RateLimit.Slip,
			BlockANY:       c.RateLimit.BlockANY,
			MaxUDPRespSize: c.RateLimit.MaxUDPRespSize,
		},
		SourceEnabled:     c.SourceEnabled,
		SourceDBDir:       c.SourceDBDir,
		SourceBaseURL:     c.SourceBaseURL,
		SourceUpdateHours: c.SourceUpdateHours,
	}
}

// durString 时长转字符串：0 输出空串，避免未启用时写出 "0s"
func durString(d time.Duration) string {
	if d <= 0 {
		return ""
	}
	return d.String()
}

// parseDuration 解析时长字符串，空值返回 fallback
func parseDuration(s string, fallback time.Duration) (time.Duration, error) {
	if s == "" {
		return fallback, nil
	}
	d, err := time.ParseDuration(s)
	if err != nil {
		return 0, fmt.Errorf("invalid duration %q: %w", s, err)
	}
	return d, nil
}

// legacySplitLists 将旧版两组硬编码字段合成为分流列表（用于旧配置迁移）
func (j *ConfigJSON) legacySplitLists() []SplitList {
	refreshOr := func(s string, fallback time.Duration) time.Duration {
		d, err := parseDuration(s, fallback)
		if err != nil {
			return fallback
		}
		return d
	}

	lists := make([]SplitList, 0, 2)
	if j.LegacyDefaultDNS != "" || j.LegacyDesignatedDomain != "" || j.LegacyDesignatedDomainURL != "" {
		lists = append(lists, SplitList{
			Name:       "定向域名",
			Enabled:    true,
			DNS:        oneOrNil(j.LegacyDefaultDNS),
			DomainFile: j.LegacyDesignatedDomain,
			DomainURL:  j.LegacyDesignatedDomainURL,
			Refresh:    refreshOr(j.LegacyDesignatedRefresh, 30*time.Minute),
		})
	}
	if j.LegacyChinaDNS != "" || j.LegacyChinaDomainFile != "" || j.LegacyChinaDomainFileURL != "" {
		lists = append(lists, SplitList{
			Name:       "中国域名",
			Enabled:    j.LegacyEnableChinaDomainCheck,
			DNS:        oneOrNil(j.LegacyChinaDNS),
			DomainFile: j.LegacyChinaDomainFile,
			DomainURL:  j.LegacyChinaDomainFileURL,
			Refresh:    refreshOr(j.LegacyChinaDomainRefresh, 24*time.Hour),
		})
	}
	return lists
}

// ToConfig 将 JSON 表示转换为内存配置（解析时长字符串并校验）
func (j *ConfigJSON) ToConfig() (*Config, error) {
	def := DefaultConfig()

	splitLists := make([]SplitList, 0, len(j.SplitLists))
	for i, l := range j.SplitLists {
		refresh, err := parseDuration(l.Refresh, 0)
		if err != nil {
			return nil, fmt.Errorf("split_lists[%d].refresh: %w", i, err)
		}
		listQueryTimeout, err := parseDuration(l.QueryTimeout, 0)
		if err != nil {
			return nil, fmt.Errorf("split_lists[%d].query_timeout: %w", i, err)
		}
		if !ValidIPPrefer(l.IPPrefer) {
			return nil, fmt.Errorf("split_lists[%d].ip_prefer: 非法取值 %q", i, l.IPPrefer)
		}
		splitLists = append(splitLists, SplitList{
			Name:             l.Name,
			Enabled:          l.Enabled,
			Invert:           l.Invert,
			DNS:              []string(l.DNS),
			DNSMode:          l.DNSMode,
			QueryTimeout:     listQueryTimeout,
			DomainFile:       l.DomainFile,
			DomainURL:        l.DomainURL,
			Refresh:          refresh,
			EnableCloudCheck: l.EnableCloudCheck,
			ECS: ECSPolicy{
				Enabled:    l.ECS.Enabled,
				ISPType:    l.ECS.ISPType,
				Subnet:     l.ECS.Subnet,
				Auto:       l.ECS.Auto,
				AutoV4Bits: l.ECS.AutoV4Bits,
				AutoV6Bits: l.ECS.AutoV6Bits,
			},
			IPPrefer:           l.IPPrefer,
			DisableBackupDNS:   l.DisableBackupDNS,
			FallbackNonCN:      l.FallbackNonCN,
			SkipPollutionCheck: l.SkipPollutionCheck,
		})
	}
	if len(splitLists) == 0 {
		splitLists = j.legacySplitLists()
	}

	// A/AAAA 偏好档位：空值=不干预，非法值直接拒绝（避免静默失效）
	if !ValidIPPrefer(j.IPPrefer) {
		return nil, fmt.Errorf("ip_prefer: 非法取值 %q", j.IPPrefer)
	}

	// 全局默认解析模式：非法值直接拒绝（旧配置缺 dns_mode 字段时为空串＝跟随默认 race）
	if !ValidDNSMode(j.DNSMode) {
		return nil, fmt.Errorf("dns_mode: 非法取值 %q（可选 race/failover/wrandom）", j.DNSMode)
	}
	dnsMode := j.DNSMode
	if dnsMode == "" {
		dnsMode = def.DNSMode
	}

	// 老配置里没有 query_log 字段时整体按默认策略启用；显式传入 enabled=false 则原样保留
	queryLog := QueryLogConfig{Enabled: j.QueryLog.Enabled, MaxRows: j.QueryLog.MaxRows}
	if !j.hasQueryLogEnabled && j.QueryLog.Retention == "" && j.QueryLog.MaxRows == 0 {
		queryLog = def.QueryLog
	} else if j.QueryLog.MaxRows <= 0 {
		queryLog.MaxRows = def.QueryLog.MaxRows
	}
	if !j.hasQueryLogEnabled && queryLog.Retention == 0 && j.QueryLog.Retention == "" {
		queryLog.Retention = def.QueryLog.Retention
	}

	cfg := &Config{
		ListenPort:          j.ListenPort,
		WebAddr:             j.WebAddr,
		WebTLSAddr:          j.WebTLSAddr,
		Upstream:            j.Upstream,
		MaxIPRecords:        j.MaxIPRecords,
		CNAMERecursionDepth: j.CNAMERecursionDepth,
		ReplaceCFDomain:     j.ReplaceCFDomain,
		ReplaceAWSDomain:    j.ReplaceAWSDomain,
		ReplaceCFAPI:        j.ReplaceCFAPI,
		ReplaceAPICount:     j.ReplaceAPICount,
		BackupDNS:           j.BackupDNS,
		DNSMode:             dnsMode,
		IPPrefer:            j.IPPrefer,
		SplitLists:          splitLists,
		CloudflareNetFile:   j.CloudflareNetFile,
		CloudflareNetFile6:  j.CloudflareNetFile6,
		AWSNetFile:          j.AWSNetFile,
		LogLevel:            j.LogLevel,
		LogFormat:           j.LogFormat,
		Cache: CacheConfig{
			MaxItems:        j.Cache.MaxItems,
			MaxAsyncWorkers: j.Cache.MaxAsyncWorkers,
			Optimistic:      j.Cache.Optimistic || !j.hasCacheOptimistic,
		},
		QueryLog:              queryLog,
		EnableCloudflareCheck: j.EnableCloudflareCheck,
		EnableAWSCheck:        j.EnableAWSCheck,
		AWSServices:           []string(j.AWSServices),
		BootstrapDNS:          []string(j.BootstrapDNS),
		CleanDNS:              []string(j.CleanDNS),
		UpstreamProxies:       []string(j.UpstreamProxies),
		CleanDNSUseProxy:      j.CleanDNSUseProxy || !j.hasCleanDNSUseProxy,
		ProxyFallbackDirect:   j.ProxyFallbackDirect || !j.hasProxyFallbackDirect,
	}
	if !j.hasAWSServices && len(cfg.AWSServices) == 0 {
		cfg.AWSServices = append([]string(nil), def.AWSServices...)
	}
	if !j.hasAntiPollution {
		cfg.AntiPollution = def.AntiPollution
	} else {
		cfg.AntiPollution = AntiPollutionConfig{
			Enabled:               j.AntiPollution.Enabled,
			Action:                j.AntiPollution.Action,
			CheckBogon:            j.AntiPollution.CheckBogon,
			CheckGFWIPs:           j.AntiPollution.CheckGFWIPs,
			FallbackNonCN:         j.AntiPollution.FallbackNonCN,
			StripUnmatchedECS:     j.AntiPollution.StripUnmatchedECS,
			PrivateDomainSuffixes: []string(j.AntiPollution.PrivateDomainSuffixes),
			BlacklistFile:         j.AntiPollution.BlacklistFile,
			BlacklistURL:          j.AntiPollution.BlacklistURL,
		}
		if cfg.AntiPollution.Action == "" {
			cfg.AntiPollution.Action = def.AntiPollution.Action
		}
	}

	ispGroups := make([]ISPGroup, 0, len(j.ISPGroups))
	for i, g := range j.ISPGroups {
		key, ok := ParseISPKey(g.ISP)
		if !ok {
			return nil, fmt.Errorf("isp_groups[%d].isp: 非法分组标识 %q", i, g.ISP)
		}
		// 新字段 fallback_dns 为空时回退到旧字段 dns（兼容旧版 DNS-only 模型）
		fallback := []string(g.FallbackDNS)
		if len(fallback) == 0 && len(g.LegacyDNS) > 0 {
			fallback = []string(g.LegacyDNS)
		}
		groupQueryTimeout, err := parseDuration(g.QueryTimeout, 0)
		if err != nil {
			return nil, fmt.Errorf("isp_groups[%d].query_timeout: %w", i, err)
		}
		ispGroups = append(ispGroups, ISPGroup{
			ISP:          key,
			Enabled:      g.Enabled,
			SplitRefs:    []string(g.SplitRefs),
			FallbackDNS:  fallback,
			DNSMode:      g.DNSMode,
			QueryTimeout: groupQueryTimeout,
			IPPrefer:     g.IPPrefer,
			ECS: ECSPolicy{
				Enabled:    g.ECS.Enabled,
				ISPType:    g.ECS.ISPType,
				Subnet:     g.ECS.Subnet,
				Auto:       g.ECS.Auto,
				AutoV4Bits: g.ECS.AutoV4Bits,
				AutoV6Bits: g.ECS.AutoV6Bits,
			},
			CloudReplace:       cloudReplacePolicyFromJSON(g.CloudReplace),
			DisableBackupDNS:   g.DisableBackupDNS,
			FallbackNonCN:      g.FallbackNonCN,
			SkipPollutionCheck: g.SkipPollutionCheck,
		})
	}

	customGroups := make([]CustomGroup, 0, len(j.CustomGroups))
	for _, g := range j.CustomGroups {
		fallback := []string(g.FallbackDNS)
		if len(fallback) == 0 && len(g.LegacyDNS) > 0 {
			fallback = []string(g.LegacyDNS)
		}
		groupQueryTimeout, err := parseDuration(g.QueryTimeout, 0)
		if err != nil {
			return nil, fmt.Errorf("custom_groups[%q].query_timeout: %w", g.Name, err)
		}
		customGroups = append(customGroups, CustomGroup{
			Name:         g.Name,
			Enabled:      g.Enabled,
			Priority:     g.Priority,
			Match:        []string(g.Match),
			SplitRefs:    []string(g.SplitRefs),
			FallbackDNS:  fallback,
			DNSMode:      g.DNSMode,
			QueryTimeout: groupQueryTimeout,
			IPPrefer:     g.IPPrefer,
			ECS: ECSPolicy{
				Enabled:    g.ECS.Enabled,
				ISPType:    g.ECS.ISPType,
				Subnet:     g.ECS.Subnet,
				Auto:       g.ECS.Auto,
				AutoV4Bits: g.ECS.AutoV4Bits,
				AutoV6Bits: g.ECS.AutoV6Bits,
			},
			CloudReplace:       cloudReplacePolicyFromJSON(g.CloudReplace),
			DisableBackupDNS:   g.DisableBackupDNS,
			FallbackNonCN:      g.FallbackNonCN,
			SkipPollutionCheck: g.SkipPollutionCheck,
		})
	}

	// 旧版 client_groups 迁移：仅当新版字段全空时才启用，避免与新版并存时互相覆盖
	if len(ispGroups) == 0 && len(customGroups) == 0 && len(j.LegacyClientGroups) > 0 {
		ispGroups, customGroups = migrateLegacyClientGroups(j.LegacyClientGroups)
	}

	cfg.ISPGroups = ispGroups
	cfg.CustomGroups = customGroups

	// 运营商识别：老配置里没有 source_* 字段（且未显式传递 source_enabled）时按默认策略启用。
	if !j.hasSourceEnabled && j.SourceDBDir == "" && j.SourceBaseURL == "" && !j.SourceEnabled && j.SourceUpdateHours == 0 {
		cfg.SourceEnabled = def.SourceEnabled
		cfg.SourceDBDir = def.SourceDBDir
		cfg.SourceBaseURL = def.SourceBaseURL
		cfg.SourceUpdateHours = def.SourceUpdateHours
	} else {
		cfg.SourceEnabled = j.SourceEnabled
		cfg.SourceDBDir = j.SourceDBDir
		cfg.SourceBaseURL = j.SourceBaseURL
		cfg.SourceUpdateHours = j.SourceUpdateHours
	}
	if cfg.SourceBaseURL == "" {
		cfg.SourceBaseURL = def.SourceBaseURL
	}
	if cfg.SourceDBDir == "" {
		cfg.SourceDBDir = def.SourceDBDir
	}
	cfg.TrustedProxies = []string(j.TrustedProxies)
	cfg.ClientIPSources = []string(j.ClientIPSources)
	cfg.ClientIPHeaders = []string(j.ClientIPHeaders)
	cfg.ClientIPStatic = j.ClientIPStatic
	cfg.AllowACLs = []string(j.AllowACLs)
	cfg.RateLimit = RateLimitConfig{
		Enabled:        j.RateLimit.Enabled,
		QPSPerIP:       j.RateLimit.QPSPerIP,
		BurstPerIP:     j.RateLimit.BurstPerIP,
		Slip:           j.RateLimit.Slip,
		BlockANY:       j.RateLimit.BlockANY,
		MaxUDPRespSize: j.RateLimit.MaxUDPRespSize,
	}

	cfg.EnableDoT = j.EnableDot
	cfg.DoTAddr = j.DotAddr
	cfg.EnableDoH = j.EnableDoh
	cfg.DoHAddr = j.DohAddr
	cfg.DoHPath = j.DohPath
	cfg.EnableDoH3 = j.EnableDoh3
	cfg.DoH3Addr = j.Doh3Addr
	cfg.DoHAltSvc = j.DohAltSvc
	cfg.DoH3Allow0RTT = j.Doh3Allow0Rtt
	cfg.CertStoreDir = j.CertStoreDir
	cfg.CertDefault = j.CertDefault
	cfg.WebTLS = j.WebTLS
	cfg.WebhookToken = j.WebhookToken
	cfg.WebAuthToken = j.WebAuthToken

	var err error
	if cfg.Timeout, err = parseDuration(j.Timeout, def.Timeout); err != nil {
		return nil, fmt.Errorf("timeout: %w", err)
	}
	if cfg.ModernTimeout, err = parseDuration(j.ModernTimeout, def.ModernTimeout); err != nil {
		return nil, fmt.Errorf("modern_timeout: %w", err)
	}
	// 总查询超时：缺省/空串＝0＝不限制（保持旧版逐台累加行为）
	if cfg.QueryTimeout, err = parseDuration(j.QueryTimeout, 0); err != nil {
		return nil, fmt.Errorf("query_timeout: %w", err)
	}
	if cfg.ReplaceCacheTime, err = parseDuration(j.ReplaceCacheTime, def.ReplaceCacheTime); err != nil {
		return nil, fmt.Errorf("replace_cache_time: %w", err)
	}
	if cfg.NetworkRefreshInterval, err = parseDuration(j.NetworkRefresh, def.NetworkRefreshInterval); err != nil {
		return nil, fmt.Errorf("network_refresh: %w", err)
	}
	if cfg.Cache.TTL, err = parseDuration(j.Cache.TTL, def.Cache.TTL); err != nil {
		return nil, fmt.Errorf("cache.ttl: %w", err)
	}
	if cfg.Cache.StaleTTL, err = parseDuration(j.Cache.StaleTTL, def.Cache.StaleTTL); err != nil {
		return nil, fmt.Errorf("cache.stale_ttl: %w", err)
	}
	if cfg.Cache.MinTTL, err = parseDuration(j.Cache.MinTTL, def.Cache.MinTTL); err != nil {
		return nil, fmt.Errorf("cache.min_ttl: %w", err)
	}
	if cfg.Cache.MaxTTL, err = parseDuration(j.Cache.MaxTTL, def.Cache.MaxTTL); err != nil {
		return nil, fmt.Errorf("cache.max_ttl: %w", err)
	}
	if j.Cache.MemoryBudgetMB > 0 {
		if j.Cache.MemoryBudgetMB > (1 << 42) {
			return nil, fmt.Errorf("cache.memory_budget_mb: 数值溢出 (%d)", j.Cache.MemoryBudgetMB)
		}
		cfg.Cache.MemoryBudget = j.Cache.MemoryBudgetMB << 20
	} else if j.hasMemoryBudgetMB && j.Cache.MemoryBudgetMB == 0 {
		cfg.Cache.MemoryBudget = 0
	} else {
		cfg.Cache.MemoryBudget = def.Cache.MemoryBudget
	}
	if cfg.QueryLog.Retention, err = parseDuration(j.QueryLog.Retention, queryLog.Retention); err != nil {
		return nil, fmt.Errorf("query_log.retention: %w", err)
	}
	if cfg.DoH3QUICMaxIdle, err = parseDuration(j.Doh3QuicMaxIdle, def.DoH3QUICMaxIdle); err != nil {
		return nil, fmt.Errorf("doh3_quic_max_idle: %w", err)
	}
	if cfg.DoH3QUICKeepAlive, err = parseDuration(j.Doh3QuicKeepalive, def.DoH3QUICKeepAlive); err != nil {
		return nil, fmt.Errorf("doh3_quic_keepalive: %w", err)
	}

	return cfg, nil
}

// migrateLegacyClientGroups 把旧版「自由命名 + IP/CIDR/isp: + 取反」的客户端分组迁移为新模型。
//
// 规则：
//   - `isp:<name>`  → 对应运营商固定分组（启用；兜底 DNS = 旧组 DNS，不再引用分流列表）
//   - 纯 IP/CIDR    → 自定义分组（保留 IP 匹配能力；兜底 DNS = 旧组 DNS）
//   - invert        → 丢弃（旧取反语义与新模型冲突）
//   - 旧组 DNS  → fallback_dns（分流未命中时兜底，与旧「命中即用组 DNS」行为最接近）
//
// 仅当旧组非空且至少有一条 DNS 时才迁移；否则跳过，避免生成"启用即不合法"的配置。
func migrateLegacyClientGroups(legacy []legacyClientGroupJSON) ([]ISPGroup, []CustomGroup) {
	var isps []ISPGroup
	var customs []CustomGroup
	seenISP := map[ISPKey]bool{}

	for _, g := range legacy {
		if !g.Enabled {
			continue
		}
		fallback := []string(g.DNS)
		if len(fallback) == 0 {
			// 没有 DNS 即视为未配置，不迁移
			continue
		}
		var ips []string
		for _, m := range g.Match {
			m = strings.TrimSpace(m)
			if m == "" {
				continue
			}
			if strings.HasPrefix(m, "isp:") {
				key, ok := ParseISPKey(strings.TrimPrefix(m, "isp:"))
				if !ok || seenISP[key] {
					continue
				}
				seenISP[key] = true
				isps = append(isps, ISPGroup{
					ISP:         key,
					Enabled:     true,
					FallbackDNS: fallback,
					DNSMode:     g.DNSMode,
				})
				continue
			}
			ips = append(ips, m)
		}
		if len(ips) > 0 {
			customs = append(customs, CustomGroup{
				Name:        g.Name,
				Enabled:     true,
				Priority:    g.Priority,
				Match:       ips,
				FallbackDNS: fallback,
				DNSMode:     g.DNSMode,
			})
		}
	}
	return isps, customs
}
