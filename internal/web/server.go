// Package web serves the LAN-accessible NRG Monster dark dashboard, Browser Setup Wizard,
// and JSON HTTP API on :3355. Zero third-party CDNs, zero donations, read-only telemetry status.
package web

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/NRGdigital/nrg-asic-proxy/internal/audit"
	"github.com/NRGdigital/nrg-asic-proxy/internal/config"
	"github.com/NRGdigital/nrg-asic-proxy/internal/telemetry"
)

// AgentHeartbeat carries lightweight remote site telemetry posted by --agent hosts.
type AgentHeartbeat struct {
	WorkerPrefix string  `json:"worker_prefix"`
	Hostname     string  `json:"hostname"`
	Workers      int     `json:"workers"`
	HashrateHS   float64 `json:"hashrate_hs"`
	UpdatedAt    int64   `json:"updated_at"`
}

// ConfigPayload is submitted by POST /api/config from the Browser Setup Wizard.
type ConfigPayload struct {
	Routes   []config.RouteConfig `json:"routes"`
	ASICAPIs map[string]string    `json:"asic_apis,omitempty"`
}

// ConfigState is returned by GET /api/config.
type ConfigState struct {
	SetupRequired   bool                 `json:"setup_required"`
	Routes          []config.RouteConfig `json:"routes"`
	ASICAPIs        map[string]string    `json:"asic_apis"`
	Presets         []config.PoolPreset  `json:"presets"`
	LANIPs          []string             `json:"lan_ips"`
	StratumURLs     []string             `json:"stratum_urls"`
	TelemetryActive bool                 `json:"telemetry_active"`
	TelemetryReason string               `json:"telemetry_reason,omitempty"`
	ReportURL       string               `json:"report_url"`
	Version         string               `json:"version"`
}

// RouteController lets the Web UI view configured routes.
type RouteController interface {
	ListRoutes() []config.RouteConfig
}

// ConfigController is optionally implemented by RouteController to support live Setup Wizard hot-reloads.
type ConfigController interface {
	SetupRequired() bool
	ListASICAPIs() map[string]string
	ApplyConfig(routes []config.RouteConfig, asicAPIs map[string]string) error
}

// ServerConfig wires live state providers into the LAN HTTP server.
type ServerConfig struct {
	Version         string
	AdminToken      string
	ReportURL       string
	TelemetryStatus func() (active bool, reason string)
	Snapshots       func() []audit.LiveSnapshot
	Matrix          func(ctx context.Context) telemetry.MatrixSnapshot
	Routes          RouteController
	MCPHandler      http.Handler
}

// Server handles dashboard, Setup Wizard, REST API, agent heartbeat, and optional /mcp routes.
type Server struct {
	cfg    ServerConfig
	mux    *http.ServeMux
	mu     sync.Mutex
	agents map[string]AgentHeartbeat
}

// NewServer constructs a configured HTTP Handler server.
func NewServer(cfg ServerConfig) *Server {
	s := &Server{
		cfg:    cfg,
		mux:    http.NewServeMux(),
		agents: make(map[string]AgentHeartbeat),
	}
	s.mux.HandleFunc("/", s.handleDashboard)
	s.mux.HandleFunc("/health", s.handleHealth)
	s.mux.HandleFunc("/api/live", s.handleLive)
	s.mux.HandleFunc("/api/routes", s.handleRoutes)
	s.mux.HandleFunc("/api/matrix", s.handleMatrix)
	s.mux.HandleFunc("/api/config", s.handleConfig)
	s.mux.HandleFunc("/api/agent/heartbeat", s.handleAgentHeartbeat)
	if cfg.MCPHandler != nil {
		s.mux.Handle("/mcp", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if !s.authorized(r) {
				writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "admin token required"})
				return
			}
			cfg.MCPHandler.ServeHTTP(w, r)
		}))
	}
	return s
}

// Handler returns the root http.Handler.
func (s *Server) Handler() http.Handler {
	return s.mux
}

// Agents returns a snapshot of recent remote agent heartbeats.
func (s *Server) Agents() []AgentHeartbeat {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]AgentHeartbeat, 0, len(s.agents))
	for _, a := range s.agents {
		out = append(out, a)
	}
	return out
}

func (s *Server) authorized(r *http.Request) bool {
	if s.cfg.AdminToken == "" {
		return true
	}
	got := strings.TrimSpace(r.Header.Get("X-Admin-Token"))
	if got == "" {
		auth := strings.TrimSpace(r.Header.Get("Authorization"))
		if strings.HasPrefix(strings.ToLower(auth), "bearer ") {
			got = strings.TrimSpace(auth[7:])
		}
	}
	return subtle.ConstantTimeCompare([]byte(got), []byte(s.cfg.AdminToken)) == 1
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func detectLANIPs() []string {
	var ips []string
	ifaces, err := net.Interfaces()
	if err == nil {
		for _, iface := range ifaces {
			if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
				continue
			}
			addrs, aErr := iface.Addrs()
			if aErr != nil {
				continue
			}
			for _, a := range addrs {
				ipNet, ok := a.(*net.IPNet)
				if !ok || ipNet.IP == nil || ipNet.IP.IsLoopback() {
					continue
				}
				v4 := ipNet.IP.To4()
				if v4 == nil {
					continue
				}
				ips = append(ips, v4.String())
			}
		}
	}
	if len(ips) == 0 {
		ips = append(ips, "127.0.0.1")
	}
	return ips
}

func buildStratumURLs(routes []config.RouteConfig, ips []string) []string {
	host := "127.0.0.1"
	if len(ips) > 0 {
		host = ips[0]
	}
	out := make([]string, 0, len(routes))
	for _, rt := range routes {
		port := rt.ListenPort
		if port <= 0 {
			if _, pStr, err := net.SplitHostPort(rt.ListenAddr); err == nil {
				_, _ = fmt.Sscanf(pStr, "%d", &port)
			}
		}
		if port <= 0 {
			if rt.Coin == "ZEC" {
				port = 3351
			} else {
				port = 3350
			}
		}
		out = append(out, fmt.Sprintf("stratum+tcp://%s:%d", host, port))
	}
	return out
}

func (s *Server) setupRequired() bool {
	if cc, ok := s.cfg.Routes.(ConfigController); ok {
		return cc.SetupRequired()
	}
	if s.cfg.Routes == nil {
		return true
	}
	return len(s.cfg.Routes.ListRoutes()) == 0
}

func (s *Server) telemetryStatus() (bool, string) {
	if s.cfg.TelemetryStatus != nil {
		return s.cfg.TelemetryStatus()
	}
	return true, ""
}

func (s *Server) handleHealth(w http.ResponseWriter, _ *http.Request) {
	snaps := []audit.LiveSnapshot{}
	if s.cfg.Snapshots != nil {
		snaps = s.cfg.Snapshots()
	}
	workers := 0
	for _, sn := range snaps {
		workers += len(sn.Workers)
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"status":         "ok",
		"service":        "nrg-asic-proxy",
		"version":        s.cfg.Version,
		"setup_required": s.setupRequired(),
		"active_routes":  len(snaps),
		"active_workers": workers,
	})
}

func (s *Server) handleLive(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
		return
	}
	snaps := []audit.LiveSnapshot{}
	if s.cfg.Snapshots != nil {
		snaps = s.cfg.Snapshots()
	}
	active, reason := s.telemetryStatus()
	writeJSON(w, http.StatusOK, map[string]any{
		"version":          s.cfg.Version,
		"setup_required":   s.setupRequired(),
		"telemetry_active": active,
		"telemetry_reason": reason,
		"routes":           snaps,
		"agents":           s.Agents(),
	})
}

func (s *Server) sameOriginOK(r *http.Request) bool {
	origin := strings.TrimSpace(r.Header.Get("Origin"))
	if origin == "" {
		return true
	}
	return strings.HasSuffix(origin, "://"+r.Host)
}

func isJSONRequest(r *http.Request) bool {
	if r.ContentLength == 0 {
		return true
	}
	ct := strings.ToLower(strings.TrimSpace(r.Header.Get("Content-Type")))
	return strings.HasPrefix(ct, "application/json")
}

func (s *Server) handleConfig(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		routes := []config.RouteConfig{}
		if s.cfg.Routes != nil {
			routes = s.cfg.Routes.ListRoutes()
		}
		apis := map[string]string{}
		if cc, ok := s.cfg.Routes.(ConfigController); ok {
			apis = cc.ListASICAPIs()
		}
		active, reason := s.telemetryStatus()
		ips := detectLANIPs()
		writeJSON(w, http.StatusOK, ConfigState{
			SetupRequired:   s.setupRequired(),
			Routes:          routes,
			ASICAPIs:        apis,
			Presets:         config.DefaultPresets(),
			LANIPs:          ips,
			StratumURLs:     buildStratumURLs(routes, ips),
			TelemetryActive: active,
			TelemetryReason: reason,
			ReportURL:       s.cfg.ReportURL,
			Version:         s.cfg.Version,
		})
	case http.MethodPost, http.MethodPut:
		if !s.authorized(r) {
			writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "admin token required"})
			return
		}
		if !s.sameOriginOK(r) || !isJSONRequest(r) {
			writeJSON(w, http.StatusForbidden, map[string]string{"error": "cross-origin or non-JSON mutation rejected"})
			return
		}
		var payload ConfigPayload
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 128*1024)).Decode(&payload); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid json"})
			return
		}
		if len(payload.Routes) == 0 {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "at least one route is required"})
			return
		}
		normRoutes := make([]config.RouteConfig, 0, len(payload.Routes))
		usedPorts := map[int]string{}
		for i, rc := range payload.Routes {
			norm, err := config.NormalizeRouteConfig(rc, false)
			if err != nil {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": fmt.Sprintf("route[%d]: %v", i, err)})
				return
			}
			if prev, dup := usedPorts[norm.ListenPort]; dup {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": fmt.Sprintf("listen port %d conflicts between %s and %s", norm.ListenPort, prev, norm.ID)})
				return
			}
			usedPorts[norm.ListenPort] = norm.ID
			normRoutes = append(normRoutes, norm)
		}
		normAPIs, err := config.NormalizeASICAPIs(payload.ASICAPIs)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}

		cc, ok := s.cfg.Routes.(ConfigController)
		if !ok {
			writeJSON(w, http.StatusNotImplemented, map[string]string{"error": "live config reload unavailable"})
			return
		}
		if err := cc.ApplyConfig(normRoutes, normAPIs); err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}
		ips := detectLANIPs()
		writeJSON(w, http.StatusOK, map[string]any{
			"ok":           true,
			"routes":       normRoutes,
			"asic_apis":    normAPIs,
			"lan_ips":      ips,
			"stratum_urls": buildStratumURLs(normRoutes, ips),
		})
	default:
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
	}
}

func (s *Server) handleRoutes(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
		return
	}
	if s.cfg.Routes == nil {
		writeJSON(w, http.StatusOK, map[string]any{"routes": []any{}})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"routes": s.cfg.Routes.ListRoutes()})
}

func (s *Server) handleMatrix(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
		return
	}
	if s.cfg.Matrix == nil {
		writeJSON(w, http.StatusOK, telemetry.MatrixSnapshot{
			Available:     false,
			SourceURL:     telemetry.DefaultMatrixBaseURL,
			BenchmarksURL: telemetry.DefaultBenchmarksURL,
			Models:        []telemetry.MatrixASICRow{},
		})
		return
	}
	writeJSON(w, http.StatusOK, s.cfg.Matrix(r.Context()))
}

func (s *Server) handleAgentHeartbeat(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
		return
	}
	if !s.authorized(r) {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "admin token required"})
		return
	}
	var hb AgentHeartbeat
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 32*1024)).Decode(&hb); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid json"})
		return
	}
	if strings.TrimSpace(hb.WorkerPrefix) == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "worker_prefix required"})
		return
	}
	now := time.Now().UTC().Unix()
	hb.UpdatedAt = now
	s.mu.Lock()
	for k, v := range s.agents {
		if now-v.UpdatedAt > 600 {
			delete(s.agents, k)
		}
	}
	if _, exists := s.agents[hb.WorkerPrefix]; !exists && len(s.agents) >= 256 {
		s.mu.Unlock()
		writeJSON(w, http.StatusTooManyRequests, map[string]string{"error": "agent limit reached"})
		return
	}
	s.agents[hb.WorkerPrefix] = hb
	s.mu.Unlock()
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleDashboard(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/" {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	_, _ = w.Write([]byte(dashboardHTML))
}

const dashboardHTML = `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>NRG ASIC Proxy — Setup &amp; Telemetry</title>
<style>
  :root {
    --bg: #070a0f;
    --panel: #0d131f;
    --panel2: #090e17;
    --border: #1e293b;
    --accent: #f7931a;
    --accent-hover: #fb923c;
    --accent-fg: #090d14;
    --fg: #f1f5f9;
    --sec: #94a3b8;
    --muted: #64748b;
    --good: #10b981;
    --good-bg: rgba(16,185,129,0.14);
    --good-bd: rgba(16,185,129,0.35);
    --cyan: #38bdf8;
    --cyan-bg: rgba(56,189,248,0.14);
    --cyan-bd: rgba(56,189,248,0.35);
    --warn: #f59e0b;
    --warn-bg: rgba(245,158,11,0.14);
    --warn-bd: rgba(245,158,11,0.35);
    --bad: #ef4444;
    --bad-bg: rgba(239,68,68,0.14);
    --bad-bd: rgba(239,68,68,0.35);
    --sans: Inter, system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif;
    --mono: 'JetBrains Mono', ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
  }
  * { box-sizing: border-box; }
  body { margin: 0; font-family: var(--sans); background: var(--bg); color: var(--fg); }
  .shell { width: 100%; max-width: 1600px; margin: 0 auto; padding: 20px 24px; }
  header { display: flex; justify-content: space-between; align-items: center; flex-wrap: wrap; gap: 12px; margin-bottom: 18px; border-bottom: 1px solid var(--border); padding-bottom: 14px; }
  .brand { display: flex; align-items: center; gap: 10px; }
  .dot { width: 10px; height: 10px; border-radius: 50%; background: var(--accent); box-shadow: 0 0 12px rgba(247,147,26,0.55); flex-shrink: 0; }
  h1 { margin: 0; font-size: 20px; font-weight: 700; letter-spacing: 0.03em; }
  .sub { color: var(--sec); font-size: 12px; font-weight: 500; margin-left: 8px; }
  .pill { display: inline-flex; align-items: center; gap: 6px; font-size: 11px; font-weight: 700; letter-spacing: 0.04em; padding: 4px 11px; border-radius: 999px; border: 1px solid var(--good-bd); background: var(--good-bg); color: var(--good); white-space: nowrap; }
  .pill.cyan { color: var(--cyan); background: var(--cyan-bg); border-color: var(--cyan-bd); }
  .pill.warn { color: var(--warn); background: var(--warn-bg); border-color: var(--warn-bd); }
  .pill.bad { color: var(--bad); background: var(--bad-bg); border-color: var(--bad-bd); }
  .tabs { display: flex; gap: 8px; margin-bottom: 18px; flex-wrap: wrap; }
  .tab { background: var(--panel); color: var(--sec); border: 1px solid var(--border); border-radius: 8px; padding: 9px 18px; cursor: pointer; font-family: var(--sans); font-size: 13px; font-weight: 600; transition: border-color 0.15s, color 0.15s; }
  .tab:hover { border-color: var(--accent); color: var(--fg); }
  .tab.active { color: var(--accent-fg); background: var(--accent); border-color: var(--accent); font-weight: 700; }
  .grid { display: grid; grid-template-columns: repeat(6, minmax(0, 1fr)); gap: 12px; margin-bottom: 16px; }
  @media (max-width: 1199px) { .grid { grid-template-columns: repeat(3, minmax(0, 1fr)); } }
  @media (max-width: 680px) { .grid { grid-template-columns: repeat(2, minmax(0, 1fr)); } }
  .strip-three { display: grid; grid-template-columns: minmax(0, 45fr) minmax(0, 25fr) minmax(0, 30fr); gap: 14px; margin-bottom: 14px; align-items: stretch; }
  .strip-three > .card { margin-bottom: 0; min-width: 0; display: flex; flex-direction: column; }
  @media (max-width: 1100px) { .strip-three { grid-template-columns: 1fr; } }
  .flt-grid { display: grid; grid-template-columns: 1fr 1fr; gap: 8px; margin-top: 8px; }
  .flt-grid label { display: block; margin: 0; }
  .flt-grid label > span { display: block; color: var(--muted); font-size: 10px; font-weight: 600; text-transform: uppercase; letter-spacing: 0.05em; margin-bottom: 3px; }
  .flt-grid select { padding: 5px 8px; font-size: 12px; }
  .override-link { font-size: 11px; color: var(--cyan); border-bottom: 1px dotted var(--cyan); cursor: help; margin-left: 6px; font-weight: 500; }
  .info-callout { background: var(--panel2); border: 1px solid var(--border); border-left: 3px solid var(--accent); border-radius: 7px; padding: 9px 12px; font-size: 12px; color: var(--sec); line-height: 1.45; margin: 10px 0 6px 0; }
  .sos-line { margin-top: 8px; padding-top: 8px; border-top: 1px solid var(--border); font-size: 12px; color: var(--sec); display: flex; flex-wrap: wrap; gap: 6px 12px; align-items: center; }
  .sos-tag { display: inline-flex; align-items: center; gap: 4px; font-family: var(--mono); font-size: 10px; font-weight: 700; letter-spacing: 0.04em; padding: 2px 7px; border-radius: 999px; border: 1px solid var(--good-bd); background: var(--good-bg); color: var(--good); }
  .matrix-bar { margin-top: 8px; padding-top: 8px; border-top: 1px solid var(--border); font-size: 11px; color: var(--muted); display: flex; justify-content: space-between; align-items: center; gap: 8px; flex-wrap: wrap; }
  .pool-id-row { display: grid; grid-template-columns: minmax(0, 165px) minmax(0, 1fr); gap: 8px; align-items: end; grid-column: 1 / -1; margin-top: 2px; }
  @media (max-width: 620px) { .pool-id-row { grid-template-columns: 1fr; } }
  .pr-preview { grid-column: 1 / -1; font-size: 11px; color: var(--muted); margin-top: -4px; }
  .wiz-grid { display: grid; grid-template-columns: 1fr 1fr; gap: 16px; align-items: stretch; }
  .wiz-grid > .card { margin-bottom: 0; min-width: 0; }
  .mcp-card { grid-column: 1 / -1; }
  .mcp-grid { display: grid; grid-template-columns: 1fr 1fr; gap: 20px; align-items: start; margin-top: 10px; }
  @media (max-width: 980px) { .wiz-grid, .mcp-grid { grid-template-columns: 1fr; } }
  .card { background: var(--panel); border: 1px solid var(--border); border-radius: 10px; padding: 16px 18px; margin-bottom: 14px; }
  .card-title { display: flex; align-items: center; gap: 8px; color: var(--sec); font-size: 11px; font-weight: 700; text-transform: uppercase; letter-spacing: 0.08em; }
  .card-title::before { content: ""; width: 6px; height: 6px; border-radius: 50%; background: var(--accent); flex-shrink: 0; }
  .kpi-label { color: var(--sec); font-size: 11px; font-weight: 600; text-transform: uppercase; letter-spacing: 0.07em; display: flex; align-items: center; gap: 6px; }
  .kpi-sub { font-family: var(--mono); font-size: 11px; color: var(--muted); margin-top: 4px; white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }
  .filter-bar { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; }
  .filter-group { display: inline-flex; align-items: center; gap: 4px; background: var(--panel2); border: 1px solid var(--border); border-radius: 8px; padding: 3px; }
  .filter-btn { background: transparent; color: var(--sec); border: none; border-radius: 6px; padding: 4px 10px; font-size: 11px; font-weight: 600; cursor: pointer; font-family: var(--sans); }
  .filter-btn:hover { color: var(--fg); background: rgba(255,255,255,0.04); }
  .filter-btn.active { background: var(--accent); color: var(--accent-fg); font-weight: 700; }
  .val { font-family: var(--mono); font-size: 21px; margin-top: 8px; color: var(--fg); font-weight: 700; white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }
  .val.amber { color: var(--accent); }
  .mono { font-family: var(--mono); }
  .nowrap { white-space: nowrap; }
  .table-note { margin-top: 10px; padding: 0 4px; color: var(--muted); font-size: 12px; line-height: 1.5; }
  .route-banner { border: 1px solid var(--border); border-radius: 8px; padding: 11px 14px; margin-top: 8px; background: var(--panel2); font-size: 13px; }
  .route-banner.warn { border-color: var(--warn-bd); }
  .route-banner.bad { border-color: var(--bad-bd); }
  .divergence-dot { display: inline-block; width: 9px; height: 9px; border-radius: 50%; vertical-align: middle; margin-left: 6px; cursor: help; }
  .divergence-dot.good { background: var(--good); }
  .divergence-dot.warn { background: var(--warn); }
  .divergence-dot.tuning { background: var(--cyan); }
  .table-wrap { overflow-x: auto; }
  table { width: 100%; border-collapse: collapse; font-size: 13px; }
  th, td { text-align: left; padding: 10px 8px; border-bottom: 1px solid var(--border); vertical-align: middle; }
  th { color: var(--sec); font-size: 11px; font-weight: 700; text-transform: uppercase; letter-spacing: 0.05em; user-select: none; white-space: nowrap; }
  th.sortable { cursor: pointer; }
  th.sortable:hover { color: var(--accent); }
  .sort-ind { color: var(--accent); font-size: 10px; margin-left: 4px; }
  button { background: var(--accent); color: var(--accent-fg); border: 1px solid var(--accent); border-radius: 7px; padding: 9px 15px; font-weight: 700; cursor: pointer; font-family: var(--sans); font-size: 13px; transition: background 0.15s, border-color 0.15s; }
  button:hover { background: var(--accent-hover); border-color: var(--accent-hover); }
  button.secondary { background: var(--panel2); color: var(--fg); border: 1px solid var(--border); font-weight: 600; }
  button.secondary:hover { border-color: var(--accent); color: var(--accent); background: var(--panel2); }
  button.danger { background: transparent; color: var(--bad); border: 1px solid var(--bad-bd); padding: 7px 10px; font-size: 12px; font-weight: 600; }
  button.danger:hover { background: var(--bad-bg); }
  button.small { padding: 6px 11px; font-size: 12px; }
  label.field { display: block; margin-bottom: 12px; }
  label.field > span { display: block; color: var(--sec); font-size: 11px; font-weight: 600; text-transform: uppercase; margin-bottom: 5px; letter-spacing: 0.05em; }
  input, select, textarea { width: 100%; background: var(--panel2); color: var(--fg); border: 1px solid var(--border); border-radius: 7px; padding: 8px 10px; font-family: var(--sans); font-size: 13px; outline: none; transition: border-color 0.15s; }
  input:focus, select:focus, textarea:focus { border-color: var(--accent); }
  textarea, input.mono-in { font-family: var(--mono); }
  .pool-row { display: grid; gap: 10px; align-items: end; background: var(--panel2); border: 1px solid var(--border); border-radius: 8px; padding: 12px; margin-top: 10px; grid-template-columns: minmax(0, 1fr); }
  .pool-row .pool-account { display: flex; align-items: center; flex-wrap: wrap; gap: 6px 10px; grid-column: 1/-1; font-size: 12px; color: var(--sec); }
  .pool-account input { flex: 1 1 160px; min-width: 0; padding: 6px 8px; }
  .row { display: flex; gap: 10px; align-items: center; flex-wrap: wrap; margin-top: 8px; }
  .between { display: flex; justify-content: space-between; align-items: center; gap: 8px; flex-wrap: wrap; }
  .muted { color: var(--muted); font-size: 12px; }
  .sec-text { color: var(--sec); font-size: 12px; }
  .ok-box { border: 1px solid var(--good-bd); background: var(--good-bg); padding: 12px 14px; border-radius: 8px; margin-top: 12px; font-size: 13px; }
  .hidden { display: none !important; }
  code { font-family: var(--mono); background: var(--panel2); border: 1px solid var(--border); padding: 2px 6px; border-radius: 5px; color: var(--accent); font-size: 12px; }
  pre.code-box { font-family: var(--mono); background: var(--panel2); border: 1px solid var(--border); border-radius: 8px; padding: 10px 12px; color: var(--fg); font-size: 12px; overflow-x: auto; margin: 8px 0 0 0; line-height: 1.45; }
  a.link { color: var(--accent); text-decoration: none; font-family: var(--mono); font-size: 12px; }
  a.link:hover { text-decoration: underline; }
  .tip-trigger { display: inline-flex; align-items: center; gap: 5px; cursor: help; }
  .tip-q { width: 15px; height: 15px; border-radius: 50%; border: 1px solid var(--border); color: var(--sec); font-size: 10px; font-weight: 700; line-height: 1; display: inline-flex; align-items: center; justify-content: center; background: var(--panel2); }
  .tip-trigger:hover .tip-q { border-color: var(--accent); color: var(--accent); }
  .cell-tip { display: inline-flex; align-items: center; border-bottom: 1px dotted var(--muted); cursor: help; }
  #floating-tip { position: fixed; z-index: 9999; pointer-events: none; max-width: 300px; background: #05080f; border: 1px solid var(--accent); border-radius: 8px; padding: 10px 12px; color: var(--fg); font-family: var(--sans); font-size: 12px; line-height: 1.45; box-shadow: 0 10px 28px rgba(0,0,0,0.8); white-space: pre-line; display: none; }
  .telemetry-bar { display: flex; flex-direction: column; align-items: flex-start; gap: 6px; background: var(--panel); border: 1px solid var(--border); border-radius: 10px; padding: 13px 16px; font-size: 12px; color: var(--sec); }
  .telemetry-note { width: 100%; padding-top: 8px; border-top: 1px solid var(--border); color: var(--muted); font-size: 12px; line-height: 1.5; }
  footer.site-footer { margin-top: 24px; padding-top: 14px; border-top: 1px solid var(--border); text-align: center; color: var(--muted); font-size: 12px; display: flex; justify-content: center; align-items: center; gap: 10px; flex-wrap: wrap; }
  footer.site-footer a { color: var(--accent); text-decoration: none; font-weight: 600; }
  footer.site-footer a:hover { text-decoration: underline; }
  .copy-btn { padding: 4px 10px; font-size: 11px; }
</style>
</head>
<body>
<div class="shell">
  <header>
    <div class="brand">
      <span class="dot"></span>
      <h1>NRG ASIC PROXY <span class="sub">SV1 → SV2 · ZIP-301 · NRG Monster GridPool</span></h1>
    </div>
    <span class="pill warn" id="status">CONNECTING…</span>
  </header>

  <div class="tabs">
    <button class="tab active" id="tab-live" type="button">Live Telemetry</button>
    <button class="tab" id="tab-config" type="button">Configure (Setup Wizard)</button>
  </div>

  <div id="view-live">
    <div class="grid" id="summary"></div>

    <div class="strip-three">
      <section class="card">
        <div class="card-title">Upstream Route &amp; SOS Status</div>
        <div id="route-status" class="muted" style="margin-top:8px">Loading routes…</div>
        <div class="matrix-bar" id="matrix-bar">
          <span id="matrix-summary">Hardware Matrix: loading community benchmarks…</span>
          <a class="link" href="https://nrg.monster/benchmarks" target="_blank" rel="noopener noreferrer">Live Benchmarks ↗</a>
        </div>
      </section>

      <section class="card" id="total-hashrate-card">
        <div class="card-title">
          <span class="tip-trigger" tabindex="0" data-tip="Live combined hashrate for workers matching the Hashrate Filter card, with % of total unfiltered fleet.">Total Hashrate <span class="tip-q">?</span></span>
        </div>
        <div class="val amber" id="total-hr-main" style="margin-top:12px">—</div>
        <div class="kpi-sub" id="total-hr-sub">ASIC API: —</div>
        <div class="sec-text mono" id="total-hr-share" style="margin-top:auto;padding-top:10px">0.0% of total fleet · 0/0 workers</div>
      </section>

      <section class="card" id="filter-card">
        <div class="between">
          <div class="card-title">Hashrate Filter</div>
          <div class="filter-group" role="group" aria-label="Hashrate metric filter">
            <button type="button" class="filter-btn active" data-metric-filter="all">All</button>
            <button type="button" class="filter-btn" data-metric-filter="proxy">Proxy Rate</button>
            <button type="button" class="filter-btn" data-metric-filter="asic">ASIC API</button>
          </div>
        </div>
        <div class="flt-grid">
          <label><span>Wallet / Account</span><select id="flt-wallet"><option value="ALL">All Wallets</option></select></label>
          <label><span>Model</span><select id="flt-model"><option value="ALL">All Models</option></select></label>
          <label><span>FW</span><select id="flt-fw"><option value="ALL">All FW</option></select></label>
          <label><span>Coin</span><select id="flt-coin"><option value="ALL">All Coins</option></select></label>
        </div>
      </section>
    </div>

    <section class="card">
      <div class="between" style="margin-bottom:10px">
        <div class="card-title">Connected Workers <span class="muted" id="worker-count" style="margin-left:6px"></span></div>
        <span class="muted">Click any column header to sort · Hover for details</span>
      </div>
      <div class="table-wrap">
        <table>
          <thead>
            <tr id="worker-head">
              <th class="sortable" data-key="worker">Worker<span class="sort-ind"></span></th>
              <th class="sortable" data-key="asic_model">Model<span class="sort-ind"></span></th>
              <th class="sortable" data-key="firmware">FW<span class="sort-ind"></span></th>
              <th class="sortable" data-key="coin">Coin<span class="sort-ind"></span></th>
              <th class="sortable nowrap" data-key="proxy_hashrate_hs" data-col="proxy_rate">
                <span class="tip-trigger" tabindex="0" data-tip="Rolling 5-minute effective hashrate calculated from accepted shares sent through this proxy. Stabilizes after 5–15 minutes of continuous mining.">Proxy Rate <span class="tip-q">?</span></span><span class="sort-ind"></span>
              </th>
              <th class="sortable nowrap" data-key="asic_reported_hs" data-col="asic_api">
                <span class="tip-trigger" tabindex="0" data-tip="Live hashrate read directly from each miner's local port 4028 hardware API (actual live board reading, not nameplate/ideal).">ASIC API <span class="tip-q">?</span></span><span class="sort-ind"></span>
              </th>
              <th class="sortable nowrap" data-key="accepted">
                <span class="tip-trigger" tabindex="0" data-tip="Upstream accepted vs. rejected share counts. Hover each row for reject %, stale/duplicate local drops, last share age, and last reject reason.">Acc/Rej <span class="tip-q">?</span></span><span class="sort-ind"></span>
              </th>
              <th class="sortable nowrap" data-key="saved">
                <span class="tip-trigger" tabindex="0" data-tip="Shares dropped locally as stale or duplicate before wasting WAN round-trips, plus outage-buffered shares.">Saved <span class="tip-q">?</span></span><span class="sort-ind"></span>
              </th>
            </tr>
          </thead>
          <tbody id="workers"></tbody>
        </table>
      </div>
    </section>

    <div class="telemetry-bar" id="telemetry-bar">
      <span id="telemetry-text">BENCHMARK TELEMETRY · ACTIVE — Anonymous telemetry builds the public Hardware Matrix and unlocks live Matrix comparisons (zero raw wallets or LAN IPs). Opt out via CLI --no-report.</span>
      <span class="telemetry-note">Telemetry note: Proxy Rate is calculated from accepted shares and needs 5–15 minutes to stabilize—the longer the proxy runs, the more accurate telemetry becomes. ASIC API reads live hashrate directly from each miner's local port 4028.</span>
    </div>
  </div>

  <div id="view-config" class="hidden">
    <div class="wiz-grid">
      <section class="card">
        <div class="card-title" style="margin-bottom:12px">1. Coin &amp; Upstream Pool</div>
        <label class="field"><span>Coin</span>
          <select id="wiz-coin">
            <option value="BTC">BTC — SHA-256d (Port 3350)</option>
            <option value="ZEC">ZEC — Equihash 200,9 (Port 3351)</option>
          </select>
        </label>

        <div id="wiz-pool-rows"></div>

        <label class="field" id="wiz-sv2ch-wrap" style="margin-top:14px"><span>Channel Mode</span>
          <select id="wiz-sv2ch">
            <option value="per-asic">per-asic (Recommended — separate channel per ASIC)</option>
            <option value="aggregate">aggregate (Single shared upstream channel)</option>
          </select>
        </label>
        <div class="info-callout"><strong>SOS (Save Our Shares) · Open Core:</strong> Outage share buffering/replay, local stale/duplicate filtering, and SV1→SV2 translation are built in for all ASIC models (including Unknown). Multi-pool hashrate splitting and Tor privacy routing are coming soon in <strong>NRG ASIC Proxy Pro</strong>.</div>
      </section>

      <section class="card">
        <div class="card-title" style="margin-bottom:12px">2. Miner :4028 Discovery &amp; Apply</div>
        <p class="muted" style="margin:0 0 12px 0">Worker identity is configured directly on your upstream pool in card 1. <strong>Adopt from ASIC</strong> passes each miner's raw wallet.worker untouched; <strong>Override Account</strong> replaces only the prefix before <code>.worker</code> in <code>per-asic</code> mode.</p>

        <label class="field"><span>Miner :4028 Auto-Discovery &amp; Manual Overrides</span>
          <textarea id="wiz-apis" rows="3" placeholder="Connected miners are auto-probed on TCP :4028 every 30s (1.5s timeout).&#10;Optional manual overrides: Q1=192.168.1.50"></textarea>
        </label>

        <div class="row" style="margin-top:14px">
          <button id="wiz-save" type="button">Save &amp; Apply Configuration</button>
          <span class="muted">Closes old upstream channels and hot-reloads with zero restart.</span>
        </div>
        <div id="wiz-result"></div>
        <div id="wiz-connect-box" class="ok-box hidden"></div>
      </section>

      <section class="card mcp-card">
        <div class="card-title">Connect AI Agents (MCP &amp; NRG Marketplace)</div>
        <div class="mcp-grid">
          <div>
            <p class="sec-text" style="margin:0 0 12px 0">Pull live fleet hashrate, SV2 latency, rejects, and benchmark reports directly from Claude, Codex, Cursor, Hermes, or OpenClaw.</p>
            <div class="between" style="margin-bottom:6px">
              <span class="muted">Local MCP Endpoint <span class="muted">(use SSH tunnel or <code>--lan-ui</code> for remote agents)</span></span>
              <button type="button" class="secondary copy-btn" id="copy-mcp-url">Copy URL</button>
            </div>
            <div style="margin-bottom:14px"><code id="mcp-url-code">http://127.0.0.1:3355/mcp</code></div>

            <div class="between">
              <div>
                <div class="muted" style="margin-bottom:4px">NRG Marketplace Companion Plugin &amp; Agent Tools</div>
                <a class="link" href="https://github.com/NRGdigital/nrg-plugins" target="_blank" rel="noopener noreferrer">https://github.com/NRGdigital/nrg-plugins</a>
              </div>
              <button type="button" class="secondary copy-btn" id="copy-nrg-plugins">Copy Link</button>
            </div>
          </div>

          <div>
            <div class="between">
              <span class="muted">MCP Client JSON Snippet</span>
              <button type="button" class="secondary copy-btn" id="copy-mcp-json">Copy JSON</button>
            </div>
            <pre class="code-box" id="mcp-json-code"></pre>
          </div>
        </div>
      </section>
    </div>
  </div>

  <footer class="site-footer">
    <span>Built by <a href="https://nrg.monster" target="_blank" rel="noopener noreferrer">NRG Digital</a></span>
    <span>·</span>
    <a href="https://nrg.monster/benchmarks" target="_blank" rel="noopener noreferrer">Live Benchmarks</a>
    <span>·</span>
    <span>Open Core v0.3</span>
  </footer>
</div>

<script>
const esc = (v) => String(v ?? '').replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
const fmtRate = (hs, unit) => {
  if (!hs) return '0 ' + (unit || 'H/s');
  if (unit === 'kSol/s') return (hs / 1e3).toFixed(2) + ' kSol/s';
  return (hs / 1e12).toFixed(2) + ' TH/s';
};
const fmtAge = (sec) => {
  if (sec == null) return '—';
  if (sec < 60) return sec + 's ago';
  if (sec < 3600) return Math.floor(sec/60) + 'm ' + (sec%60) + 's ago';
  return Math.floor(sec/3600) + 'h ago';
};
const KPI_TIPS = {
  'Routes': 'Active coin listener routes configured on this proxy (BTC on :3350, ZEC on :3351).',
  'Accepted Shares': 'Total shares accepted by upstream pools since the current routes started.',
  'SOS Saved Shares': 'SOS (Save Our Shares): Shares dropped locally as stale/duplicate before hitting WAN, plus outage-buffered shares.',
  'WAN BW Saved': 'Estimated WAN byte reduction combining SV1 JSON to SV2 binary framing and local stale/duplicate share filtering (clamped at 0.0% floor).',
  'SV2 Handshake': 'Round-trip latency of the encrypted Stratum V2 Noise_NX + authority key handshake.',
  'WAN p50 RTT': 'Median (50th percentile) upstream pool share acknowledgement round-trip latency.'
};

// Shared body-portal floating tooltip (prevents clipping under table headers, cards, or viewport edges).
const floatingTip = document.createElement('div');
floatingTip.id = 'floating-tip';
document.body.appendChild(floatingTip);

function showFloatingTip(target) {
  const text = target?.getAttribute('data-tip');
  if (!text) return;
  floatingTip.textContent = text;
  floatingTip.style.display = 'block';
  const rect = target.getBoundingClientRect();
  const tw = floatingTip.offsetWidth || 260;
  const th = floatingTip.offsetHeight || 60;
  let left = rect.left;
  if (left + tw > window.innerWidth - 12) left = window.innerWidth - tw - 12;
  if (left < 12) left = 12;
  let top = rect.top >= 140 ? (rect.top - th - 8) : (rect.bottom + 8);
  if (top < 12) top = rect.bottom + 8;
  floatingTip.style.left = Math.round(left) + 'px';
  floatingTip.style.top = Math.round(top) + 'px';
}
function hideFloatingTip() { floatingTip.style.display = 'none'; }
document.addEventListener('mouseover', (e) => {
  const t = e.target.closest?.('[data-tip]');
  if (t) showFloatingTip(t);
  else hideFloatingTip();
});
document.addEventListener('mouseout', (e) => {
  if (e.target.closest?.('[data-tip]') && !e.relatedTarget?.closest?.('[data-tip]')) hideFloatingTip();
});
document.addEventListener('focusin', (e) => {
  const t = e.target.closest?.('[data-tip]');
  if (t) showFloatingTip(t);
});
document.addEventListener('focusout', () => hideFloatingTip());
window.addEventListener('scroll', hideFloatingTip, true);

// Populate MCP & NRG Marketplace copy buttons.
(function initAgentCard() {
  const mcpURL = window.location.origin + '/mcp';
  const mcpJSON = JSON.stringify({ mcpServers: { 'nrg-asic-proxy': { url: mcpURL } } }, null, 2);
  document.getElementById('mcp-url-code').textContent = mcpURL;
  document.getElementById('mcp-json-code').textContent = mcpJSON;
  const wireCopy = (id, text) => {
    const btn = document.getElementById(id);
    if (!btn) return;
    const orig = btn.textContent;
    btn.onclick = () => {
      navigator.clipboard?.writeText(text);
      btn.textContent = 'Copied!';
      setTimeout(() => { btn.textContent = orig; }, 1500);
    };
  };
  wireCopy('copy-mcp-url', mcpURL);
  wireCopy('copy-mcp-json', mcpJSON);
  wireCopy('copy-nrg-plugins', 'https://github.com/NRGdigital/nrg-plugins');
})();

let cfgData = null;
let lastRoutes = [];
let wizardInitialized = false;
let poolRows = [];
let sortState = { key: 'worker', dir: 1 };
let metricFilter = 'all';
let filterState = { wallet: 'ALL', model: 'ALL', fw: 'ALL', coin: 'ALL' };

const walletPrefix = (w) => String(w || '').split('.')[0].trim();

function flattenWorkers(rs) {
  const out = [];
  for (const rt of rs) {
    for (const w of (rt.workers || [])) {
      out.push({
        ...w,
        route_id: rt.route_id || '',
        route_split_active: Boolean(rt.split_active),
        coin: w.coin || rt.coin || 'BTC',
        hashrate_unit: rt.hashrate_unit || 'TH/s',
        saved: (w.dropped_stale || 0) + (w.dropped_dup || 0),
        wallet_prefix: walletPrefix(w.worker),
      });
    }
  }
  return out;
}

function matchesFilters(w) {
  if (filterState.wallet !== 'ALL' && w.wallet_prefix !== filterState.wallet) return false;
  if (filterState.model !== 'ALL' && (w.asic_model || 'unknown') !== filterState.model) return false;
  if (filterState.fw !== 'ALL' && (w.firmware || 'unknown') !== filterState.fw) return false;
  if (filterState.coin !== 'ALL' && (w.coin || 'BTC') !== filterState.coin) return false;
  return true;
}

function setSelectOptions(id, key, allLabel, values) {
  const el = document.getElementById(id);
  if (!el) return;
  const sorted = Array.from(new Set(values.filter(Boolean))).sort();
  if (filterState[key] !== 'ALL' && !sorted.includes(filterState[key])) filterState[key] = 'ALL';
  const cur = filterState[key];
  el.innerHTML = '<option value="ALL">' + esc(allLabel) + '</option>' +
    sorted.map(v => '<option value="' + esc(v) + '"' + (cur === v ? ' selected' : '') + '>' + esc(v) + '</option>').join('');
}

function syncFilterOptions(rs) {
  const all = flattenWorkers(rs);
  setSelectOptions('flt-wallet', 'wallet', 'All Wallets', all.map(w => w.wallet_prefix));
  setSelectOptions('flt-model', 'model', 'All Models', all.map(w => w.asic_model || 'unknown'));
  setSelectOptions('flt-fw', 'fw', 'All FW', all.map(w => w.firmware || 'unknown'));
  setSelectOptions('flt-coin', 'coin', 'All Coins', all.map(w => w.coin || 'BTC'));
}

['wallet', 'model', 'fw', 'coin'].forEach(key => {
  const el = document.getElementById('flt-' + key);
  if (el) el.onchange = () => {
    filterState[key] = el.value;
    renderTotalHashrate(lastRoutes);
    renderWorkers(lastRoutes);
  };
});

document.querySelectorAll('[data-metric-filter]').forEach(btn => {
  btn.onclick = () => {
    metricFilter = btn.dataset.metricFilter;
    document.querySelectorAll('[data-metric-filter]').forEach(b => b.classList.toggle('active', b === btn));
    renderTotalHashrate(lastRoutes);
    renderWorkers(lastRoutes);
  };
});

function renderSummary(rs) {
  const totalSubShares = rs.reduce((a, r) => a + (r.submitted_lan || 0), 0);
  const totalAcc = rs.reduce((a, r) => a + (r.accepted || 0), 0);
  const totalSaved = rs.reduce((a, r) => a + (r.saved_shares || 0), 0);
  let avgBw = '—';
  if (totalSubShares > 0 && rs.length) {
    const rawAvg = rs.reduce((a, r) => a + (r.bandwidth_reduction_pct || 0), 0) / rs.length;
    avgBw = Math.max(0, rawAvg).toFixed(1) + '%';
  }
  const rttSrc = rs.find(r => r.wan_rtt_ms?.samples > 0);
  const rtt = rttSrc ? rttSrc.wan_rtt_ms.p50.toFixed(1) + ' ms' : '—';
  const hsSrc = rs.find(r => r.sv2_handshake_ms != null);
  const hs = hsSrc ? hsSrc.sv2_handshake_ms.toFixed(1) + ' ms' : '—';
  document.getElementById('summary').innerHTML = [
    ['Routes', rs.length],
    ['Accepted Shares', totalAcc],
    ['SOS Saved Shares', totalSaved],
    ['WAN BW Saved', avgBw],
    ['SV2 Handshake', hs],
    ['WAN p50 RTT', rtt],
  ].map(([k, v], i) => {
    return '<div class="card" style="margin:0"><div class="kpi-label"><span class="tip-trigger" tabindex="0" data-tip="'+esc(KPI_TIPS[k] || '')+'">'+esc(k)+' <span class="tip-q">?</span></span></div><div class="val'+(i===1?' amber':'')+'">'+esc(v)+'</div></div>';
  }).join('');
}

function renderTotalHashrate(rs) {
  const all = flattenWorkers(rs);
  const matched = all.filter(matchesFilters);
  const byCoin = new Map();
  let fleetProxy = 0, fleetASIC = 0, fltProxy = 0, fltASIC = 0;
  for (const w of all) {
    fleetProxy += Number(w.proxy_hashrate_hs) || 0;
    fleetASIC += Number(w.asic_reported_hs) || 0;
  }
  for (const w of matched) {
    const coin = w.coin || 'BTC';
    if (!byCoin.has(coin)) byCoin.set(coin, { unit: w.hashrate_unit || 'TH/s', proxy: 0, asic: 0 });
    const e = byCoin.get(coin);
    const p = Number(w.proxy_hashrate_hs) || 0;
    const a = Number(w.asic_reported_hs) || 0;
    e.proxy += p; e.asic += a;
    fltProxy += p; fltASIC += a;
  }
  const entries = Array.from(byCoin.entries());
  let mainTxt = '—', subTxt = 'ASIC API: —';
  if (entries.length === 1) {
    const [, e] = entries[0];
    if (metricFilter === 'proxy') {
      mainTxt = fmtRate(e.proxy, e.unit);
      subTxt = 'Proxy Rate (filtered)';
    } else if (metricFilter === 'asic') {
      mainTxt = fmtRate(e.asic, e.unit);
      subTxt = 'ASIC API (filtered)';
    } else {
      mainTxt = fmtRate(e.proxy, e.unit);
      subTxt = 'ASIC API: ' + fmtRate(e.asic, e.unit);
    }
  } else if (entries.length > 1) {
    if (metricFilter === 'proxy') {
      mainTxt = entries.map(([c, e]) => c + ' ' + fmtRate(e.proxy, e.unit)).join(' · ');
      subTxt = 'Proxy Rate (filtered)';
    } else if (metricFilter === 'asic') {
      mainTxt = entries.map(([c, e]) => c + ' ' + fmtRate(e.asic, e.unit)).join(' · ');
      subTxt = 'ASIC API (filtered)';
    } else {
      mainTxt = entries.map(([c, e]) => c + ' ' + fmtRate(e.proxy, e.unit)).join(' · ');
      subTxt = 'ASIC: ' + entries.map(([c, e]) => c + ' ' + fmtRate(e.asic, e.unit)).join(' · ');
    }
  }
  let pct = 0;
  if (metricFilter === 'asic') {
    pct = fleetASIC > 0 ? (fltASIC * 100 / fleetASIC) : (all.length > 0 && matched.length === all.length ? 100 : 0);
  } else {
    const denom = fleetProxy > 0 ? fleetProxy : fleetASIC;
    const num = fleetProxy > 0 ? fltProxy : fltASIC;
    pct = denom > 0 ? (num * 100 / denom) : (all.length > 0 && matched.length === all.length ? 100 : 0);
  }
  document.getElementById('total-hr-main').textContent = mainTxt;
  document.getElementById('total-hr-sub').textContent = subTxt;
  document.getElementById('total-hr-share').textContent = pct.toFixed(1) + '% of total fleet · ' + matched.length + '/' + all.length + ' workers';
}

function showTab(name) {
  document.getElementById('view-live').classList.toggle('hidden', name !== 'live');
  document.getElementById('view-config').classList.toggle('hidden', name !== 'config');
  document.getElementById('tab-live').classList.toggle('active', name === 'live');
  document.getElementById('tab-config').classList.toggle('active', name === 'config');
  hideFloatingTip();
}
document.getElementById('tab-live').onclick = () => showTab('live');
document.getElementById('tab-config').onclick = () => showTab('config');

function presetList(coin) { return (cfgData?.presets || []).filter(p => p.coin === coin); }
function presetById(id) { return (cfgData?.presets || []).find(p => p.id === id); }

let matrixData = null;

function findMatrixModel(modelName) {
  const target = String(modelName || '').toLowerCase().trim();
  if (!target || target === 'unknown' || !matrixData?.models?.length) return null;
  return matrixData.models.find(m => String(m.model || '').toLowerCase() === target) || null;
}

async function refreshMatrix() {
  const el = document.getElementById('matrix-summary');
  try {
    const data = await fetch('/api/matrix').then(r => r.json());
    matrixData = data;
    if (!data?.available) {
      el.textContent = 'Hardware Matrix: offline (using local telemetry only)';
      return;
    }
    const s = data.summary || {};
    const bw = s.median_bandwidth_reduction_pct != null ? (Number(s.median_bandwidth_reduction_pct).toFixed(1) + '% median BW saved') : '';
    const parts = ['Hardware Matrix: ' + (s.distinct_rigs || 0) + ' rigs', (Number(s.audited_hours || 0).toFixed(1)) + 'h audited'];
    if (bw) parts.push(bw);
    el.textContent = parts.join(' · ');
    renderWorkers(lastRoutes);
  } catch (e) {
    el.textContent = 'Hardware Matrix: offline (using local telemetry only)';
  }
}

function overridePreviewText(acct) {
  const clean = (String(acct || '').split('.')[0] || '').trim() || '<account>';
  return document.getElementById('wiz-sv2ch').value === 'aggregate'
    ? '→ ' + clean + ' (all ASICs under 1 worker)'
    : '→ ' + clean + '.<worker> (preserves per-ASIC suffix)';
}

function renderPoolRows() {
  const coin = document.getElementById('wiz-coin').value;
  const presets = presetList(coin);
  document.getElementById('wiz-sv2ch-wrap').classList.toggle('hidden', coin !== 'BTC');
  const row = poolRows[0] || { id: presets[0]?.id || 'pool-1', preset: presets[0]?.id || 'custom', identity_mode: 'adopt', account_override: '', url: '', key: '' };
  poolRows = [row];
  const opts = presets.map(p => '<option value="'+esc(p.id)+'"'+(row.preset===p.id?' selected':'')+'>'+esc(p.label)+(p.recommended?' [Recommended]':'')+'</option>').join('') +
    '<option value="custom"'+(row.preset==='custom'?' selected':'')+'>Custom URL…</option>';
  const pObj = presetById(row.preset);
  const isCustom = row.preset === 'custom';
  const customURL = (row.url || '').trim();
  const customNeedsKey = isCustom && customURL.toLowerCase().startsWith('stratum2+tcp://') && !customURL.replace(/^stratum2\+tcp:\/\//i,'').includes('/');
  const showKey = (pObj && pObj.requires_authority_key) || customNeedsKey;
  const idMode = row.identity_mode === 'override' ? 'override' : 'adopt';
  const note = pObj ? (pObj.notes || pObj.url) : 'Enter full stratum+tcp:// or stratum2+tcp:// URL.';
  const wrap = document.getElementById('wiz-pool-rows');
  wrap.innerHTML = '<div class="pool-row" data-idx="0">' +
    '<label class="field" style="margin:0"><span>Upstream Pool Preset</span><select class="pr-preset">'+opts+'</select></label>' +
    '<div class="muted" style="margin-top:-2px">'+esc(note)+'</div>' +
    '<div class="pool-id-row">' +
      '<label class="field" style="margin:0"><span>Identity</span><select class="pr-idmode">' +
        '<option value="adopt"'+(idMode==='adopt'?' selected':'')+'>Adopt from ASIC</option>' +
        '<option value="override"'+(idMode==='override'?' selected':'')+'>Override Account</option>' +
      '</select></label>' +
      '<label class="field '+(idMode==='override'?'':'hidden')+'" style="margin:0"><span>Account Override</span><input class="pr-account mono-in" value="'+esc(row.account_override||'')+'" placeholder="e.g. nrgdigital"></label>' +
    '</div>' +
    '<div class="pr-preview mono '+(idMode==='override'?'':'hidden')+'">'+esc(overridePreviewText(row.account_override))+'</div>' +
    '<label class="field '+(isCustom?'':'hidden')+'" style="margin:0"><span>Custom Upstream URL</span><input class="pr-url mono-in" value="'+esc(row.url||'')+'" placeholder="stratum2+tcp://host:port/<AUTHORITY_PUBKEY> or stratum+tcp://host:port"></label>' +
    '<label class="field '+(showKey?'':'hidden')+'" style="margin:0"><span>Authority Public Key (Base58Check)</span><input class="pr-key mono-in" value="'+esc(row.key||'')+'" placeholder="9cDaR9d6..."></label>' +
    '</div>';
  const el = wrap.querySelector('.pool-row');
  el.querySelector('.pr-preset').onchange = (e) => {
    row.preset = e.target.value;
    row.id = e.target.value === 'custom' ? 'pool-1' : e.target.value;
    row.label = '';
    row.key = '';
    renderPoolRows();
  };
  el.querySelector('.pr-idmode').onchange = (e) => {
    row.identity_mode = e.target.value;
    if (e.target.value === 'adopt') row.account_override = '';
    renderPoolRows();
  };
  const account = el.querySelector('.pr-account');
  const preview = el.querySelector('.pr-preview');
  if (account) account.oninput = (e) => {
    row.account_override = e.target.value.trim();
    if (preview) preview.textContent = overridePreviewText(row.account_override);
  };
  el.querySelector('.pr-url').oninput = (e) => {
    row.url = e.target.value;
    const u = e.target.value.trim();
    const needKey = u.toLowerCase().startsWith('stratum2+tcp://') && !u.replace(/^stratum2\+tcp:\/\//i,'').includes('/');
    el.querySelector('.pr-key').closest('label').classList.toggle('hidden', !needKey);
  };
  el.querySelector('.pr-key').oninput = (e) => { row.key = e.target.value.trim(); };
}

document.getElementById('wiz-coin').onchange = () => {
  const presets = presetList(document.getElementById('wiz-coin').value);
  poolRows = [{ id: presets[0]?.id || 'pool-1', preset: presets[0]?.id || 'custom', identity_mode: 'adopt', account_override: '', url: '', key: '' }];
  renderPoolRows();
};

document.getElementById('wiz-sv2ch').onchange = () => {
  const preview = document.querySelector('.pr-preview');
  if (preview && poolRows[0]) preview.textContent = overridePreviewText(poolRows[0].account_override);
};

async function loadConfig(autoSwitch) {
  cfgData = await fetch('/api/config').then(r => r.json());
  if (!wizardInitialized) {
    wizardInitialized = true;
    const routes = cfgData.routes || [];
    if (routes.length > 0) {
      const r0 = routes[0];
      document.getElementById('wiz-coin').value = r0.coin || 'BTC';
      document.getElementById('wiz-sv2ch').value = r0.sv2_channel || 'per-asic';
      const u = (r0.upstreams || [])[0];
      if (u) {
        const url = u.url || '';
        const m = presetList(r0.coin).find(p => p.url === url || (p.requires_authority_key && url.startsWith(p.url + '/')));
        const mode = u.identity_mode || (u.account_override ? 'override' : (r0.identity_mode === 'override' ? 'override' : 'adopt'));
        const acct = u.account_override || (mode === 'override' ? (u.auth_user || u.wallet || '') : '');
        poolRows = [{ ...u, id: u.id || 'pool-1', preset: m ? m.id : 'custom',
          identity_mode: mode, account_override: acct, url: m ? '' : url,
          key: m?.requires_authority_key ? url.slice(m.url.length + 1) : '' }];
      }
    }
    if (poolRows.length === 0) {
      const presets = presetList(document.getElementById('wiz-coin').value);
      poolRows = [{ id: presets[0]?.id || 'pool-1', preset: presets[0]?.id || 'custom', identity_mode: 'adopt', account_override: '', url: '', key: '' }];
    }
    renderPoolRows();
    const apis = Object.entries(cfgData.asic_apis || {}).map(([k,v]) => k+'='+v.replace(/^tcp:\/\//,'')).join('\n');
    document.getElementById('wiz-apis').value = apis;
    if ((cfgData.stratum_urls || []).length > 0) showConnectBox(cfgData.stratum_urls);
    if (autoSwitch && cfgData.setup_required) showTab('config');
  }
}

function showConnectBox(urls) {
  const box = document.getElementById('wiz-connect-box');
  box.classList.remove('hidden');
  box.innerHTML = '<strong>Point Stock ASICs To:</strong><div style="margin-top:6px">' +
    urls.map(u => '<div class="row" style="margin-top:4px"><code>'+esc(u)+'</code><button type="button" class="secondary copy-btn" data-url="'+esc(u)+'">Copy</button></div>').join('') +
    '</div>';
  box.querySelectorAll('.copy-btn').forEach(btn => {
    btn.onclick = () => {
      navigator.clipboard?.writeText(btn.dataset.url);
      btn.textContent = 'Copied!';
      setTimeout(() => { btn.textContent = 'Copy'; }, 1500);
    };
  });
}

document.getElementById('wiz-save').onclick = async () => {
  const coin = document.getElementById('wiz-coin').value;
  const [first, ...others] = cfgData.routes || [];
  const current = first?.coin === coin ? first : {};
  const r = poolRows[0];
  const pObj = presetById(r.preset);
  let url = pObj ? pObj.url : (r.url || '').trim();
  if (!url) {
    document.getElementById('wiz-result').innerHTML = '<div class="route-banner bad">Upstream pool requires a valid Stratum URL.</div>';
    return;
  }
  if (pObj && pObj.requires_authority_key) {
    if (!r.key) { document.getElementById('wiz-result').innerHTML = '<div class="route-banner bad">Authority Public Key is required for this SV2 pool.</div>'; return; }
    url = url.replace(/\/+$/, '') + '/' + r.key;
  } else if (!pObj && url.toLowerCase().startsWith('stratum2+tcp://') && !url.replace(/^stratum2\+tcp:\/\//i,'').includes('/') && r.key) {
    url = url.replace(/\/+$/, '') + '/' + r.key;
  }
  const idMode = r.identity_mode === 'override' ? 'override' : 'adopt';
  const acctOverride = idMode === 'override' ? (r.account_override || '').trim() : '';
  if (idMode === 'override' && !acctOverride) {
    document.getElementById('wiz-result').innerHTML = '<div class="route-banner bad">Override Account is selected — enter an account name or switch to Adopt from ASIC.</div>';
    return;
  }
  const poolId = r.id || (r.preset === 'custom' ? 'pool-1' : r.preset);
  const poolLabel = r.label || (pObj ? pObj.label : 'Custom Pool');
  const previous = (current.upstreams || [])[0];
  const upstreams = [{
    id: poolId,
    label: poolLabel,
    url,
    weight_pct: 100,
    enabled: true,
    tls_insecure: previous?.url === url ? previous.tls_insecure : undefined,
    identity_mode: idMode,
    wallet: idMode === 'override' ? acctOverride : '',
    auth_user: idMode === 'override' ? acctOverride : '',
    account_override: acctOverride
  }];

  const asic_apis = {};
  for (const line of document.getElementById('wiz-apis').value.split('\n')) {
    const t = line.trim();
    if (!t) continue;
    if (t.includes('=')) {
      const idx = t.indexOf('=');
      asic_apis[t.slice(0,idx).trim()] = t.slice(idx+1).trim();
    } else {
      asic_apis['miner-' + (Object.keys(asic_apis).length+1)] = t;
    }
  }
  const body = {
    routes: [{
      id: current.id || (coin === 'ZEC' ? 'zec-equihash' : 'btc-sha256d'),
      coin,
      listen: current.listen || (coin === 'ZEC' ? '0.0.0.0:3351' : '0.0.0.0:3350'),
      upstream_mode: current.upstream_mode || 'auto',
      sv2_channel: coin === 'BTC' ? document.getElementById('wiz-sv2ch').value : 'per-asic',
      identity_mode: 'adopt',
      upstreams
    }, ...others],
    asic_apis
  };
  const resp = await fetch('/api/config', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(body)
  });
  const data = await resp.json();
  if (!resp.ok) {
    document.getElementById('wiz-result').innerHTML = '<div class="route-banner bad">Error: '+esc(data.error || resp.status)+'</div>';
    return;
  }
  cfgData.routes = data.routes;
  document.getElementById('wiz-result').innerHTML = '<div class="ok-box"><strong>Saved &amp; Live!</strong> Old upstream channels closed and new routes hot-reloaded.</div>';
  if (data.stratum_urls) showConnectBox(data.stratum_urls);
  await refresh();
};

document.querySelectorAll('#worker-head th.sortable').forEach(th => {
  th.onclick = () => {
    const k = th.dataset.key;
    if (sortState.key === k) sortState.dir = -sortState.dir;
    else sortState = { key: k, dir: (k.includes('rate') || k === 'accepted' || k === 'saved') ? -1 : 1 };
    renderWorkers(lastRoutes);
  };
});

function renderWorkers(rs) {
  const showProxy = metricFilter === 'all' || metricFilter === 'proxy';
  const showASIC = metricFilter === 'all' || metricFilter === 'asic';
  document.querySelectorAll('#worker-head th[data-col="proxy_rate"]').forEach(el => el.classList.toggle('hidden', !showProxy));
  document.querySelectorAll('#worker-head th[data-col="asic_api"]').forEach(el => el.classList.toggle('hidden', !showASIC));

  const flat = flattenWorkers(rs).filter(matchesFilters);
  document.getElementById('worker-count').textContent = flat.length ? '(' + flat.length + ' active)' : '';
  const k = sortState.key, d = sortState.dir;
  flat.sort((a, b) => {
    const av = a[k] ?? '', bv = b[k] ?? '';
    if (typeof av === 'number' || typeof bv === 'number') return ((Number(av)||0) - (Number(bv)||0)) * d;
    return String(av).localeCompare(String(bv)) * d;
  });
  document.querySelectorAll('#worker-head th.sortable').forEach(th => {
    const ind = th.querySelector('.sort-ind');
    if (ind) ind.textContent = th.dataset.key === k ? (d > 0 ? '▲' : '▼') : '';
  });
  const rows = flat.map(w => {
    const mRow = findMatrixModel(w.asic_model);
    let matrixNote = '';
    if (mRow) {
      const sv2St = mRow.sv1_to_sv2_compat?.status || 'untested';
      const medRate = mRow.live?.median_hs ? fmtRate(mRow.live.median_hs, mRow.hashrate_unit) : (mRow.baseline?.hashrate_hs ? fmtRate(mRow.baseline.hashrate_hs, mRow.hashrate_unit) + ' est.' : '—');
      const bw = mRow.median_bandwidth_reduction_pct != null ? (Number(mRow.median_bandwidth_reduction_pct).toFixed(1) + '%') : '—';
      matrixNote = '\n— Hardware Matrix —\nStatus: ' + (mRow.verification_status || 'estimated') + ' · SV2: ' + sv2St + '\nMedian: ' + medRate + ' · BW Saved: ' + bw;
    } else if (!w.asic_model || w.asic_model === 'unknown') {
      matrixNote = '\n— Hardware Matrix —\nUnknown model supported! Anonymous telemetry helps add this miner to the matrix.';
    }
    let vnishNote = '';
    if (w.miner_state) vnishNote += '\nState: ' + w.miner_state;
    if (w.preset_watts > 0) vnishNote += '\nPreset: ' + w.preset_watts + ' W';
    if (w.efficiency_j_th > 0) vnishNote += '\nEfficiency: ' + Number(w.efficiency_j_th).toFixed(2) + ' J/TH';
    if (w.voltage_mv > 0 || w.freq_mhz > 0) vnishNote += '\nBoard: ' + (w.voltage_mv > 0 ? w.voltage_mv + ' mV' : '—') + ' · ' + (w.freq_mhz > 0 ? Math.round(w.freq_mhz) + ' MHz' : '—');
    if (w.fan_duty_pct > 0) vnishNote += '\nFan Duty: ' + w.fan_duty_pct + '%';
    let devFeeLines = '';
    if (w.reported_devfee_pct != null) devFeeLines += '\nDevFee (Reported): ' + Number(w.reported_devfee_pct).toFixed(2) + '%';
    if (w.observed_devfee_pct != null) {
      devFeeLines += '\nDevFee (Observed): ' + Number(w.observed_devfee_pct).toFixed(2) + '% (' + Math.floor((w.observed_devfee_sec||0)/60) + 'm steady)';
    } else if (w.miner_state === 'auto-tuning' || w.miner_state === 'initializing') {
      devFeeLines += '\nDevFee (Observed): Pending (' + w.miner_state + ')';
    } else if (w.reported_devfee_pct != null || (w.observed_devfee_sec > 0 && w.asic_reported_hs > 0)) {
      devFeeLines += '\nDevFee (Observed): Warming up (' + Math.min(15, Math.floor((w.observed_devfee_sec||0)/60)) + 'm/15m)';
    }
    const modelTip = 'Miner IP: ' + (w.remote_ip || '—') + '\nUser-Agent: ' + (w.user_agent || '—') + '\n:4028 Probe: ' + (w.probe_status || 'pending') + '\nFW Build: ' + (w.firmware_string || '—') + '\nSource: ' + (w.detect_source || 'unknown') + vnishNote + devFeeLines + matrixNote;
    const rejPct = (w.reject_pct || 0).toFixed(2) + '%';
    const deltaStr = w.rate_delta_pct != null ? ((w.rate_delta_pct >= 0 ? '+' : '') + w.rate_delta_pct.toFixed(1) + '%') : '—';
    const accTip = 'Accepted: ' + (w.accepted||0) + '\nRejected: ' + (w.rejected||0) + ' (' + rejPct + ')' + (w.last_reject_reason ? '\nLast Reject: ' + w.last_reject_reason : '') + '\nStale Drops: ' + (w.dropped_stale||0) + '\nDup Drops: ' + (w.dropped_dup||0) + '\nLast Share: ' + fmtAge(w.last_share_age_sec) + (w.asic_reported_hs > 0 ? '\nRate Delta: ' + deltaStr : '') + devFeeLines;

    const upWorker = w.upstream_worker || w.upstream_identity || '';
    const poolMap = w.pool_identities || {};
    const poolEntries = Object.entries(poolMap).sort(([a], [b]) => a.localeCompare(b));
    const hasOverride = Boolean(w.wallet_override || (upWorker && upWorker !== w.worker) || poolEntries.some(([, v]) => v && v !== w.worker));
    let workerCell = '<span class="mono">' + esc(w.worker) + '</span>';
    if (hasOverride) {
      const ovTip = poolEntries.length
        ? poolEntries.map(([label, target]) => label + ': ' + target).join('\n')
        : ('Miner Login -> Upstream Payout\n' + w.worker + ' -> ' + (upWorker || '—'));
      workerCell += '<span class="override-link" tabindex="0" data-tip="'+esc(ovTip)+'">override</span>';
    }
    if (upWorker && upWorker !== w.worker) {
      workerCell += '<div class="muted mono" style="font-size:11px;margin-top:2px">→ ' + esc(upWorker) + '</div>';
    }
    const modelCell = '<span class="cell-tip" data-tip="'+esc(modelTip)+'">'+esc(w.asic_model)+'</span>';
    const fwCell = '<span class="cell-tip" data-tip="'+esc(modelTip)+'">'+esc(w.firmware)+'</span>';
    const accCell = '<span class="cell-tip mono nowrap" data-tip="'+esc(accTip)+'">'+esc(w.accepted||0)+'/'+esc(w.rejected||0)+'</span>';
    const isColdStart = (w.accepted || 0) < 5 || (w.uptime_sec || 0) < 60;
    const tip = esc(w.rate_indicator_tip);
    const statusDot = w.rate_indicator === 'good' || w.rate_indicator === 'warn' || w.rate_indicator === 'tuning'
      ? '<span class="divergence-dot '+w.rate_indicator+'" tabindex="0" role="img" aria-label="'+tip+'" data-tip="'+tip+'"></span>'
      : '';
    const rateCell = isColdStart
      ? '<span class="muted nowrap">Warming up…</span>'
      : '<span class="mono nowrap">'+esc(fmtRate(w.proxy_hashrate_hs, w.hashrate_unit))+'</span>'+statusDot;
    const apiCell = '<span class="mono nowrap">'+esc(w.asic_reported_hs > 0 ? fmtRate(w.asic_reported_hs, w.hashrate_unit) : '—')+'</span>';
    return '<tr><td>'+workerCell+'</td><td>'+modelCell+'</td><td>'+fwCell+'</td><td class="mono">'+esc(w.coin)+'</td><td class="nowrap'+(showProxy?'':' hidden')+'" data-col="proxy_rate">'+rateCell+'</td><td class="nowrap'+(showASIC?'':' hidden')+'" data-col="asic_api">'+apiCell+'</td><td class="nowrap">'+accCell+'</td><td class="mono nowrap">'+esc(w.saved)+'</td></tr>';
  });
  const colSpan = 6 + (showProxy ? 1 : 0) + (showASIC ? 1 : 0);
  document.getElementById('workers').innerHTML = rows.join('') || '<tr><td colspan="'+colSpan+'" class="muted">No active miners connected yet.</td></tr>';
}

async function refresh() {
  try {
    const live = await fetch('/api/live').then(r => r.json());
    const rs = live.routes || [];
    lastRoutes = rs;
    const pill = document.getElementById('status');
    pill.className = 'pill';
    const activeWithMiners = rs.filter(r => (r.connected_sessions || 0) > 0);
    const isRouteHealthy = (r) => r.upstream_status === 'CONNECTED' && (r.protocol_mode !== 'sv1->sv2' || r.sv2_handshake_ms !== null);
    if (live.setup_required || rs.length === 0) {
      pill.textContent = 'SETUP REQUIRED · ' + (live.version || '');
      pill.classList.add('warn');
    } else if (rs.some(r => r.upstream_status === 'ERROR')) {
      pill.textContent = 'UPSTREAM ERROR · ' + (live.version || '');
      pill.classList.add('bad');
    } else if ((activeWithMiners.length > 0 && activeWithMiners.every(isRouteHealthy)) || rs.every(isRouteHealthy)) {
      pill.textContent = 'CONNECTED · ' + (live.version || '');
    } else {
      pill.textContent = 'WAITING FOR WORK · ' + (live.version || '');
      pill.classList.add('warn');
    }

    syncFilterOptions(rs);
    renderSummary(rs);
    renderTotalHashrate(rs);

    document.getElementById('route-status').innerHTML = rs.length ? rs.map(rt => {
      const st = rt.upstream_status || 'WAITING FOR WORK';
      const cls = st === 'ERROR' ? 'bad' : (st === 'CONNECTED' ? '' : 'warn');
      const jobInfo = rt.active_job_id ? ('Job #' + esc(rt.active_job_id) + (rt.active_job_age_sec != null ? ' ('+esc(rt.active_job_age_sec)+'s ago)' : '')) : 'no job yet';
      const errInfo = rt.upstream_error ? ' — ' + esc(rt.upstream_error) : '';
      const sosLine = '<div class="sos-line"><span class="sos-tag">SOS · SAVE OUR SHARES</span><span>Stale/Dup: <span class="mono">' + esc((rt.dropped_stale||0)+(rt.dropped_dup||0)) + '</span></span><span>Outages: <span class="mono">' + esc(rt.outage_events||0) + '</span></span><span>Keepalives: <span class="mono">' + esc(rt.keepalive_jobs||0) + '</span></span><span>Resumed: <span class="mono">' + esc(rt.resumed_sessions||0) + '</span></span></div>';
      return '<div class="route-banner '+cls+'"><strong>'+esc(rt.route_id)+'</strong> (<span class="mono">'+esc(rt.coin)+' · '+esc(rt.protocol_mode)+' · '+esc(rt.pool_slug)+'</span>) — <strong>'+esc(st)+'</strong>'+errInfo+'<br><span class="sec-text">Sessions: <span class="mono">'+esc(rt.connected_sessions||0)+'</span> · '+jobInfo+' · Shares LAN/WAN: <span class="mono">'+esc(rt.submitted_lan||0)+'/'+esc(rt.forwarded_wan||0)+'</span></span>'+sosLine+'</div>';
    }).join('') : 'No routes configured yet. Open the Configure (Setup Wizard) tab.';

    renderWorkers(rs);

    const tbar = document.getElementById('telemetry-text');
    if (live.telemetry_active !== false) {
      tbar.textContent = 'BENCHMARK TELEMETRY · ACTIVE — Anonymous telemetry builds the public Hardware Matrix and unlocks live Matrix comparisons (zero raw wallets or LAN IPs). Opt out via CLI --no-report.';
    } else {
      tbar.textContent = 'BENCHMARK TELEMETRY · DISABLED — Disabled via CLI (--no-report).';
    }
  } catch (e) {
    const pill = document.getElementById('status');
    pill.textContent = 'DISCONNECTED';
    pill.className = 'pill bad';
  }
}
loadConfig(true).then(refresh);
refreshMatrix();
setInterval(refresh, 4000);
setInterval(refreshMatrix, 60000);
</script>
</body>
</html>`
