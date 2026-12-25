// Package agent implements the lightweight --agent heartbeat forwarder for remote farm hosts.
package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"strings"
	"time"
)

// Config configures an Agent heartbeat runner.
type Config struct {
	ProxyURL     string
	WorkerPrefix string
	AdminToken   string
	Interval     time.Duration
	StatsFunc    func(ctx context.Context) (workers int, hashrateHS float64)
	HTTPClient   *http.Client
}

// Agent periodically posts heartbeats to <ProxyURL>/api/agent/heartbeat.
type Agent struct {
	cfg      Config
	hostname string
	client   *http.Client
}

// New constructs an Agent.
func New(cfg Config) *Agent {
	cfg.ProxyURL = strings.TrimRight(strings.TrimSpace(cfg.ProxyURL), "/")
	if cfg.Interval <= 0 {
		cfg.Interval = 30 * time.Second
	}
	hn, _ := os.Hostname()
	if hn == "" {
		hn = "asic-host"
	}
	client := cfg.HTTPClient
	if client == nil {
		client = &http.Client{Timeout: 10 * time.Second}
	}
	return &Agent{cfg: cfg, hostname: hn, client: client}
}

// SendOnce transmits one heartbeat immediately.
func (a *Agent) SendOnce(ctx context.Context) error {
	workers := 0
	hs := 0.0
	if a.cfg.StatsFunc != nil {
		workers, hs = a.cfg.StatsFunc(ctx)
	}
	body, err := json.Marshal(map[string]any{
		"worker_prefix": a.cfg.WorkerPrefix,
		"hostname":      a.hostname,
		"workers":       workers,
		"hashrate_hs":   hs,
	})
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, a.cfg.ProxyURL+"/api/agent/heartbeat", bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	if a.cfg.AdminToken != "" {
		req.Header.Set("X-Admin-Token", a.cfg.AdminToken)
	}
	resp, err := a.client.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("agent heartbeat returned HTTP %d", resp.StatusCode)
	}
	return nil
}

// Run sends heartbeats on Interval until ctx is cancelled.
func (a *Agent) Run(ctx context.Context) error {
	_ = a.SendOnce(ctx)
	t := time.NewTicker(a.cfg.Interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-t.C:
			_ = a.SendOnce(ctx)
		}
	}
}
