package source

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"dnsPorxy/internal/safehttp"
)

// defaultBaseURL 默认上游目录（每日更新，随 APNIC 刷新）
const (
	defaultBaseURL = "https://ispip.clang.cn"
	defaultTimeout = 30 * time.Second
)

// fileNameFor 返回运营商对应的上游文件名（ispip.clang.cn 命名约定）
func fileNameFor(isp ISP) string {
	switch isp {
	case ISPTelecom:
		return "chinatelecom_ipv46"
	case ISPUnicom:
		return "unicom_cnc_ipv46"
	case ISPCMCC:
		return "cmcc_ipv46"
	case ISPCernet:
		return "cernet_ipv46"
	case ISPChinabtn:
		return "chinabtn_ipv46"
	case ISPGWBN:
		return "gwbn_ipv46"
	}
	return ""
}

// HTTPRepository 以「目录内按运营商命名文件」的方式维护运营商段库
type HTTPRepository struct {
	BaseURL string
	Dir     string
	Client  *http.Client
	Timeout time.Duration
}

func (r *HTTPRepository) client() *http.Client {
	if r.Client != nil {
		return r.Client
	}
	t := r.Timeout
	if t <= 0 {
		t = defaultTimeout
	}
	return &http.Client{Timeout: t}
}

// Refresh 下载全部运营商段文件到 Dir，成功后重建 DB 快照。
func (r *HTTPRepository) Refresh(db *DB) (int, error) {
	return r.RefreshContext(context.Background(), db)
}

// RefreshContext 带上下文取消地下载全部运营商段文件（SSRF 防护 + 大小上限 + CIDR 校验 + 原子落盘）。
func (r *HTTPRepository) RefreshContext(ctx context.Context, db *DB) (int, error) {
	if strings.TrimSpace(r.BaseURL) == "" {
		r.BaseURL = defaultBaseURL
	}
	if strings.TrimSpace(r.Dir) == "" {
		return 0, fmt.Errorf("source db dir 为空")
	}
	if err := os.MkdirAll(r.Dir, 0o755); err != nil {
		return 0, err
	}

	t := r.Timeout
	if t <= 0 {
		t = defaultTimeout
	}

	updated := 0
	var firstErr error
	for _, isp := range KnownISPs() {
		if ctx.Err() != nil {
			if firstErr == nil {
				firstErr = ctx.Err()
			}
			break
		}
		name := fileNameFor(isp)
		if name == "" {
			continue
		}
		url := strings.TrimRight(r.BaseURL, "/") + "/" + name + ".txt"
		target := filepath.Join(r.Dir, name+".txt")
		var err error
		if r.Client != nil {
			// 测试注入自定义 Client 时走限流 + 内容校验 + 原子临时文件落盘
			err = downloadFileWithClient(ctx, r.Client, url, target)
		} else {
			err = safehttp.DownloadToFile(ctx, url, target, safehttp.Options{
				Timeout:   t,
				MaxBytes:  safehttp.DefaultMaxFileBytes,
				AllowHTTP: false,
				Validator: safehttp.ValidateCIDRList,
			})
		}
		if err != nil {
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		updated++
	}

	if updated == 0 {
		if firstErr == nil {
			firstErr = fmt.Errorf("未下载到任何运营商段")
		}
		return 0, firstErr
	}
	if err := ReloadFromDir(db, r.Dir); err != nil {
		return updated, err
	}
	return updated, nil
}

// downloadFileWithClient 使用调用方注入的 Client 下载，带大小上限、CIDR 校验与原子落盘
func downloadFileWithClient(ctx context.Context, client *http.Client, rawURL, target string) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return err
	}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("GET %s: HTTP %d", rawURL, resp.StatusCode)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, safehttp.DefaultMaxFileBytes+1))
	if err != nil {
		return err
	}
	if int64(len(data)) > safehttp.DefaultMaxFileBytes {
		return fmt.Errorf("响应体超过上限 (%d 字节)", safehttp.DefaultMaxFileBytes)
	}
	if err := safehttp.ValidateCIDRList(data); err != nil {
		return err
	}
	dir := filepath.Dir(target)
	tmp, err := os.CreateTemp(dir, ".isp-*.tmp")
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
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, target); err != nil {
		return err
	}
	cleanup = false
	return nil
}

// AutoUpdate 后台定时刷新：立即跑一次，之后按 interval 周期性刷新。
// 返回 stop 函数用于停止并等待后台协程退出，避免重载时新旧协程竞态。
func AutoUpdate(db *DB, baseURL, dir string, interval time.Duration, onError func(error)) (stop func()) {
	if interval <= 0 {
		interval = 24 * time.Hour
	}
	ctx, cancel := context.WithCancel(context.Background())
	var once sync.Once
	done := make(chan struct{})
	r := &HTTPRepository{BaseURL: baseURL, Dir: dir}

	go func() {
		defer close(done)
		run := func() {
			if _, err := r.RefreshContext(ctx, db); err != nil && onError != nil && ctx.Err() == nil {
				onError(err)
			}
		}
		run()
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				run()
			}
		}
	}()

	return func() {
		once.Do(cancel)
		<-done
	}
}
