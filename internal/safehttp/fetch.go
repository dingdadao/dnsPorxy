// Package safehttp provides SSRF-hardened, size-bounded, atomic HTTP downloads
// shared by split-list, cloud-range, ISP database, and cloud-replace API fetchers.
package safehttp

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const (
	DefaultMaxFileBytes = 16 << 20 // 16 MiB
	DefaultMaxAPIBytes  = 1 << 20  // 1 MiB
	DefaultMaxRedirects = 3
	DefaultTimeout      = 30 * time.Second
)

var cgnatPrefix = netip.MustParsePrefix("100.64.0.0/10")

// Options controls URL validation and transfer limits.
type Options struct {
	Timeout         time.Duration
	MaxBytes        int64
	AllowHTTP       bool // By default only https:// is allowed unless explicitly enabled
	AllowPrivateIPs bool // For tests hitting httptest.NewServer on 127.0.0.1
	MaxRedirects    int
	Validator       func([]byte) error // Optional content sanity check before atomic write
}

func (o Options) withDefaults() Options {
	if o.Timeout <= 0 {
		o.Timeout = DefaultTimeout
	}
	if o.MaxBytes <= 0 {
		o.MaxBytes = DefaultMaxFileBytes
	}
	if o.MaxRedirects <= 0 {
		o.MaxRedirects = DefaultMaxRedirects
	}
	return o
}

// ValidateURL checks scheme and host syntax (does not perform DNS resolution).
func ValidateURL(rawURL string, allowHTTP bool) (*url.URL, error) {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil {
		return nil, fmt.Errorf("无效 URL: %w", err)
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "https" && !(allowHTTP && scheme == "http") {
		return nil, fmt.Errorf("不支持的 URL 协议 %q", u.Scheme)
	}
	if u.Hostname() == "" {
		return nil, errors.New("URL 缺少主机名")
	}
	return u, nil
}

// isBlockedIP reports whether ip is non-public (loopback, RFC1918, link-local,
// metadata, CGNAT, multicast, unspecified) and must be rejected for SSRF safety.
func isBlockedIP(ip netip.Addr) bool {
	if !ip.IsValid() {
		return true
	}
	ip = ip.Unmap()
	return ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() ||
		ip.IsLinkLocalMulticast() || ip.IsMulticast() || ip.IsUnspecified() ||
		cgnatPrefix.Contains(ip)
}

// NewClient constructs an *http.Client that blocks non-public IPs during dialing
// and across redirects.
func NewClient(opts Options) *http.Client {
	opts = opts.withDefaults()
	dialer := &net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}

	tr := &http.Transport{
		Proxy:               http.ProxyFromEnvironment,
		MaxIdleConns:        16,
		IdleConnTimeout:     60 * time.Second,
		TLSHandshakeTimeout: 10 * time.Second,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			if opts.AllowPrivateIPs {
				return dialer.DialContext(ctx, network, addr)
			}
			host, port, err := net.SplitHostPort(addr)
			if err != nil {
				return nil, err
			}
			// Literal IP check first
			if lit, parseErr := netip.ParseAddr(host); parseErr == nil {
				if isBlockedIP(lit) {
					return nil, fmt.Errorf("拒绝访问内网/保留地址: %s", lit)
				}
				return dialer.DialContext(ctx, network, net.JoinHostPort(lit.String(), port))
			}
			addrs, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
			if err != nil {
				return nil, err
			}
			var lastErr error
			for _, ip := range addrs {
				if isBlockedIP(ip) {
					return nil, fmt.Errorf("域名 %s 解析到被禁止的内网/保留地址: %s", host, ip)
				}
			}
			for _, ip := range addrs {
				conn, derr := dialer.DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
				if derr == nil {
					return conn, nil
				}
				lastErr = derr
			}
			if lastErr != nil {
				return nil, lastErr
			}
			return nil, fmt.Errorf("域名 %s 无可用 IP", host)
		},
	}

	return &http.Client{
		Transport: tr,
		Timeout:   opts.Timeout,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= opts.MaxRedirects {
				return fmt.Errorf("重定向次数超过上限 (%d)", opts.MaxRedirects)
			}
			if _, err := ValidateURL(req.URL.String(), opts.AllowHTTP); err != nil {
				return fmt.Errorf("重定向目标被拒绝: %w", err)
			}
			return nil
		},
	}
}

// FetchBytes downloads rawURL into memory with size cap and optional content validation.
func FetchBytes(ctx context.Context, rawURL string, opts Options) ([]byte, error) {
	opts = opts.withDefaults()
	u, err := ValidateURL(rawURL, opts.AllowHTTP)
	if err != nil {
		return nil, err
	}
	client := NewClient(opts)
	defer client.CloseIdleConnections()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return nil, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("HTTP 状态码异常: %d", resp.StatusCode)
	}

	limited := io.LimitReader(resp.Body, opts.MaxBytes+1)
	data, err := io.ReadAll(limited)
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > opts.MaxBytes {
		return nil, fmt.Errorf("响应体超过上限 (%d 字节)", opts.MaxBytes)
	}
	if opts.Validator != nil {
		if err := opts.Validator(data); err != nil {
			return nil, err
		}
	}
	return data, nil
}

// DownloadToFile fetches rawURL, validates content, and atomically writes targetPath.
func DownloadToFile(ctx context.Context, rawURL, targetPath string, opts Options) error {
	data, err := FetchBytes(ctx, rawURL, opts)
	if err != nil {
		return err
	}
	dir := filepath.Dir(targetPath)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".tmp-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()

	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Chmod(tmpName, 0o644); err != nil {
		return err
	}
	if err := os.Rename(tmpName, targetPath); err != nil {
		return err
	}
	cleanup = false
	return nil
}

// ValidateTextNotHTML rejects empty bodies or obvious HTML error/captive-portal pages.
func ValidateTextNotHTML(data []byte) error {
	trimmed := strings.TrimSpace(string(data))
	if trimmed == "" {
		return errors.New("文件内容为空")
	}
	sample := strings.ToLower(trimmed)
	if len(sample) > 512 {
		sample = sample[:512]
	}
	if strings.HasPrefix(sample, "<!doctype html") || strings.HasPrefix(sample, "<html") {
		return errors.New("响应内容为 HTML 页面，拒绝覆盖本地数据")
	}
	return nil
}

// ValidateCIDRList ensures at least one valid CIDR line exists and body is not HTML.
func ValidateCIDRList(data []byte) error {
	if err := ValidateTextNotHTML(data); err != nil {
		return err
	}
	valid := 0
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if _, err := netip.ParsePrefix(line); err == nil {
			valid++
			if valid >= 1 {
				return nil
			}
		}
	}
	return errors.New("文件不包含任何有效 CIDR 网段")
}
