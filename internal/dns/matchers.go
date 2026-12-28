package dns

import (
	"fmt"
	"os"
	"regexp"
	"strings"
	"sync"

	"dnsPorxy/internal/utils"

	"gopkg.in/yaml.v3"
)

// YAMLMatcher YAML格式域名匹配器（支持mihomo风格规则）
// 每个域名分流列表对应一个实例，defaultDNS 即该列表配置的 DNS
type YAMLMatcher struct {
	logger *utils.EnhancedLogger
	mu     sync.RWMutex

	// 索引结构
	exactDomains map[string]string // 精确匹配：DOMAIN,example.com,dns
	suffixes     map[string]string // 后缀匹配：DOMAIN-SUFFIX,google.com,dns
	keywords     map[string]string // 关键字匹配：DOMAIN-KEYWORD,baidu,dns
	domains      map[string]string // 域名匹配：DOMAIN,example.com,dns
	regexRules   map[string]string // 正则匹配：DOMAIN-REGEX,pattern,dns
	// regexCompiled 加载时预编译的正则：匹配阶段不再 Compile（每次 Compile 是毫秒级开销）
	regexCompiled map[string]*regexp.Regexp
	defaultDNS    []string // 本列表命中后使用的DNS服务器列表
}

// NewYAMLMatcher 创建YAML格式匹配器
func NewYAMLMatcher(logger *utils.EnhancedLogger) *YAMLMatcher {
	return &YAMLMatcher{
		logger:        logger,
		exactDomains:  make(map[string]string),
		suffixes:      make(map[string]string),
		keywords:      make(map[string]string),
		domains:       make(map[string]string),
		regexRules:    make(map[string]string),
		regexCompiled: make(map[string]*regexp.Regexp),
	}
}

// SetDefaultDNS 设置本列表命中后使用的DNS服务器列表
func (ym *YAMLMatcher) SetDefaultDNS(defaultDNS []string) {
	ym.mu.Lock()
	ym.defaultDNS = defaultDNS
	ym.mu.Unlock()
}

// RuleCount 返回本列表已加载的有效规则条数（编译失败的正则不计入，保证取反列表的空清单保护可靠）
func (ym *YAMLMatcher) RuleCount() int {
	ym.mu.RLock()
	defer ym.mu.RUnlock()
	return len(ym.exactDomains) + len(ym.domains) + len(ym.suffixes) +
		len(ym.keywords) + len(ym.regexCompiled)
}

// LoadYAMLConfig 从YAML配置加载域名规则
func (ym *YAMLMatcher) LoadYAMLConfig(configPath string) error {
	timer := ym.logger.StartTimer("load_yaml_config")
	defer timer.End()

	if configPath == "" {
		ym.logger.Warn("YAML配置文件路径为空")
		return nil
	}

	// 读取YAML文件
	data, err := os.ReadFile(configPath)
	if err != nil {
		return fmt.Errorf("读取YAML配置文件失败: %w", err)
	}

	// 解析YAML
	var yamlConfig struct {
		Payload []string `yaml:"payload"`
	}

	err = yaml.Unmarshal(data, &yamlConfig)
	if err != nil {
		return fmt.Errorf("解析YAML配置失败: %w", err)
	}

	// 创建新的索引结构
	newExactDomains := make(map[string]string)
	newSuffixes := make(map[string]string)
	newKeywords := make(map[string]string)
	newDomains := make(map[string]string)
	newRegexRules := make(map[string]string) // 正则表达式规则
	// 规则 key 在加载时统一转小写：匹配阶段不再对每条规则做 ToLower（183 条后缀规则时
	// 每次查询要做 183 次 ToLower+HasSuffix，实测 >100µs）
	lowerRule := func(s string) string {
		return strings.ToLower(strings.TrimSuffix(strings.TrimSpace(s), "."))
	}

	var exactCount, suffixCount, keywordCount, domainCount, regexCount int

	// 批量解析和分类
	for _, rule := range yamlConfig.Payload {
		rule = strings.TrimSpace(rule)
		if rule == "" || strings.HasPrefix(rule, "#") {
			continue
		}

		// 先按规则类型前缀识别，避免 DOMAIN-REGEX 中的量词逗号（如 {1,5}）被误切分
		dnsServer := ""
		upper := strings.ToUpper(rule)
		splitTypeAndPattern := func(raw, prefix string) (pattern, dns string) {
			rest := strings.TrimSpace(raw[len(prefix):])
			if prefix == "DOMAIN-REGEX," {
				return rest, ""
			}
			if strings.Contains(rest, ",") {
				parts := strings.SplitN(rest, ",", 2)
				pattern = strings.TrimSpace(parts[0])
				dns = strings.TrimSpace(parts[1])
				if dns == "default_dns" {
					dns = ""
				}
				return pattern, dns
			}
			return rest, ""
		}

		switch {
		case strings.HasPrefix(upper, "DOMAIN-SUFFIX,"):
			pattern, d := splitTypeAndPattern(rule, "DOMAIN-SUFFIX,")
			dnsServer = d
			newSuffixes[lowerRule(pattern)] = dnsServer
			suffixCount++
		case strings.HasPrefix(upper, "DOMAIN-KEYWORD,"):
			pattern, d := splitTypeAndPattern(rule, "DOMAIN-KEYWORD,")
			dnsServer = d
			newKeywords[lowerRule(pattern)] = dnsServer
			keywordCount++
		case strings.HasPrefix(upper, "DOMAIN-REGEX,"):
			pattern, d := splitTypeAndPattern(rule, "DOMAIN-REGEX,")
			dnsServer = d
			newRegexRules[pattern] = dnsServer
			regexCount++
		case strings.HasPrefix(upper, "DOMAIN,"):
			pattern, d := splitTypeAndPattern(rule, "DOMAIN,")
			dnsServer = d
			newDomains[lowerRule(pattern)] = dnsServer
			domainCount++
		case strings.HasPrefix(rule, "+."):
			// 通配符格式：+.example.com 等同于 DOMAIN-SUFFIX,example.com
			rest := strings.TrimPrefix(rule, "+.")
			if strings.Contains(rest, ",") {
				parts := strings.SplitN(rest, ",", 2)
				rest = parts[0]
				dnsServer = strings.TrimSpace(parts[1])
				if dnsServer == "default_dns" {
					dnsServer = ""
				}
			}
			newSuffixes[lowerRule(rest)] = dnsServer
			suffixCount++
		default:
			// 默认为精确匹配
			rest := rule
			if strings.Contains(rest, ",") {
				parts := strings.SplitN(rest, ",", 2)
				rest = parts[0]
				dnsServer = strings.TrimSpace(parts[1])
				if dnsServer == "default_dns" {
					dnsServer = ""
				}
			}
			newExactDomains[lowerRule(rest)] = dnsServer
			exactCount++
		}
	}

	// 预编译正则：编译失败只记一次告警，匹配阶段不再反复失败
	newRegexCompiled := make(map[string]*regexp.Regexp, len(newRegexRules))
	for pattern := range newRegexRules {
		re, err := regexp.Compile(pattern)
		if err != nil {
			ym.logger.Warn("正则表达式编译失败，该规则已跳过", map[string]interface{}{
				"pattern": pattern,
				"error":   err.Error(),
			})
			continue
		}
		newRegexCompiled[pattern] = re
	}

	// 原子性更新索引结构
	ym.mu.Lock()
	ym.exactDomains = newExactDomains
	ym.suffixes = newSuffixes
	ym.keywords = newKeywords
	ym.domains = newDomains
	ym.regexRules = newRegexRules // 添加正则表达式规则
	ym.regexCompiled = newRegexCompiled
	ym.mu.Unlock()

	ym.logger.Info("🎯 YAML格式域名配置加载完成", map[string]interface{}{
		"file":          configPath,
		"total_count":   len(yamlConfig.Payload),
		"exact_count":   exactCount,
		"suffix_count":  suffixCount,
		"keyword_count": keywordCount,
		"domain_count":  domainCount,
		"regex_count":   regexCount,
	})

	return nil
}

// MatchDomain 判断域名是否命中本列表；命中则返回本条列表使用的DNS服务器列表
func (ym *YAMLMatcher) MatchDomain(domain string) ([]string, bool) {
	ym.mu.RLock()
	defer ym.mu.RUnlock()

	if len(ym.defaultDNS) == 0 {
		return nil, false
	}

	domainLower := strings.ToLower(domain)

	// 规则未显式指定 DNS 时沿用本列表的 DNS（延迟解析，便于热更新）
	resolve := func(dns string) []string {
		if dns == "" {
			return ym.defaultDNS
		}
		return []string{dns}
	}

	// 1. 精确匹配检查
	if dns, exists := ym.exactDomains[domainLower]; exists {
		return resolve(dns), true
	}

	// 2. DOMAIN 匹配检查
	if dns, exists := ym.domains[domainLower]; exists {
		return resolve(dns), true
	}

	// 3. 后缀匹配检查：按域名标签逐级向上查（a.b.example.com → b.example.com → example.com → com），
	// 只做「标签数」次 map 查找。旧实现对每条后缀规则做 ToLower+HasSuffix，
	// 定向域名列表 183 条后缀时一次未命中查询就要 >100µs。
	start := 0
	for {
		candidate := domainLower[start:]
		if dns, exists := ym.suffixes[candidate]; exists {
			return resolve(dns), true
		}
		next := strings.IndexByte(candidate, '.')
		if next < 0 || next+1 >= len(candidate) {
			break
		}
		start += next + 1
	}

	// 4. 关键字匹配检查（key 已小写）
	for keyword, dns := range ym.keywords {
		if strings.Contains(domainLower, keyword) {
			return resolve(dns), true
		}
	}

	// 5. 正则表达式匹配检查（加载时已预编译）
	for pattern, regex := range ym.regexCompiled {
		if regex.MatchString(domainLower) {
			return resolve(ym.regexRules[pattern]), true
		}
	}

	return nil, false
}

// GetStats 获取YAML匹配器的性能统计
func (ym *YAMLMatcher) GetStats() map[string]interface{} {
	ym.mu.RLock()
	defer ym.mu.RUnlock()

	return map[string]interface{}{
		"exact_count":   len(ym.exactDomains),
		"suffix_count":  len(ym.suffixes),
		"keyword_count": len(ym.keywords),
		"domain_count":  len(ym.domains),
		"regex_count":   len(ym.regexRules),
		"matcher_type":  "yaml",
		"total_count":   len(ym.exactDomains) + len(ym.suffixes) + len(ym.keywords) + len(ym.domains) + len(ym.regexRules),
	}
}
