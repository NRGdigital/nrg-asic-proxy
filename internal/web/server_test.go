package web_test

import (
	"bytes"
	"context"
	"encoding/json"
	"math/big"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/NRGdigital/nrg-asic-proxy/internal/asicapi"
	"github.com/NRGdigital/nrg-asic-proxy/internal/audit"
	"github.com/NRGdigital/nrg-asic-proxy/internal/config"
	"github.com/NRGdigital/nrg-asic-proxy/internal/telemetry"
	"github.com/NRGdigital/nrg-asic-proxy/internal/transport"
	"github.com/NRGdigital/nrg-asic-proxy/internal/web"
)

type stubRoutes struct {
	routes   []config.RouteConfig
	asicAPIs map[string]string
}

func (s *stubRoutes) ListRoutes() []config.RouteConfig { return s.routes }
func (s *stubRoutes) SetupRequired() bool              { return len(s.routes) == 0 }
func (s *stubRoutes) ListASICAPIs() map[string]string {
	if s.asicAPIs == nil {
		return map[string]string{}
	}
	return s.asicAPIs
}
func (s *stubRoutes) ApplyConfig(routes []config.RouteConfig, asicAPIs map[string]string) error {
	s.routes = routes
	s.asicAPIs = asicAPIs
	return nil
}

func TestOpenCoreDashboardMatrixAndWalletOverride(t *testing.T) {
	agg := audit.NewAggregator("btc-sha256d", transport.CoinBTC, "sv1->sv2", "nrg-monster-btc-sv2")
	agg.SetListenPort(3350)
	now := time.Now().UTC()
	agg.RegisterWorkerAlias("bc1qminer.NanoBlue", "bc1qoverride.NanoBlue", "192.168.1.51", true)
	agg.SyncSessions([]transport.DownstreamSession{{
		ID:        1,
		Worker:    "bc1qminer.NanoBlue",
		UserAgent: "cgminer/4.11.1",
		RemoteIP:  "192.168.1.51",
	}})
	repFee := 1.77
	agg.RecordASICSnapshot(asicapi.Snapshot{
		Worker:            "bc1qminer.NanoBlue",
		Endpoint:          "tcp://192.168.1.51:4028",
		Vendor:            "canaan",
		Model:             "Canaan Avalon Nano 3",
		FirmwareFamily:    "avalon_stock",
		FirmwareString:    "nano3-24081201",
		HashrateHS:        4.1e12,
		MinerState:        "auto-tuning",
		EfficiencyJTH:     21.03,
		VoltageMV:         13746,
		FreqMHz:           505,
		FanDutyPct:        99,
		PresetWatts:       3550,
		ReportedDevFeePct: &repFee,
		CapturedAt:        now,
	})
	agg.SetWorkerPoolIdentities("bc1qminer.NanoBlue", map[string]string{
		"NRG Monster BTC": "bc1qoverride.NanoBlue",
	})
	agg.Emit(telemetry.TelemetryEvent{At: now, Kind: telemetry.KindAuthorize, Worker: "bc1qoverride.NanoBlue", Accepted: true})
	agg.Emit(telemetry.TelemetryEvent{At: now, Kind: telemetry.KindShareAck, Worker: "bc1qoverride.NanoBlue", Accepted: true, Work: big.NewInt(1e12)})

	srv := web.NewServer(web.ServerConfig{
		Version:         "0.3.0",
		AdminToken:      "secret-token",
		ReportURL:       "https://asic-api.nrg.monster/v1/audits",
		TelemetryStatus: func() (bool, string) { return true, "" },
		Snapshots:       func() []audit.LiveSnapshot { return []audit.LiveSnapshot{agg.Snapshot()} },
		Matrix: func(_ context.Context) telemetry.MatrixSnapshot {
			bw := 62.5
			return telemetry.MatrixSnapshot{
				Available:     true,
				SourceURL:     telemetry.DefaultMatrixBaseURL,
				BenchmarksURL: telemetry.DefaultBenchmarksURL,
				FetchedAt:     now.Unix(),
				Summary:       &telemetry.MatrixSummary{Receipts: 100, DistinctRigs: 12, AuditedHours: 320, MedianBandwidthReductionPct: &bw},
				Models:        []telemetry.MatrixASICRow{{Model: "Canaan Avalon Nano 3", Coin: "BTC", HashrateUnit: "TH/s", VerificationStatus: "community"}},
			}
		},
		Routes: &stubRoutes{routes: []config.RouteConfig{{ID: "btc-sha256d", Coin: "BTC", ListenAddr: "0.0.0.0:3350"}}},
	})
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	// 1. Rendered HTML includes Open Core features: SOS, Matrix API, Total Hashrate, Filter Card, single-pool Identity.
	resp, err := http.Get(ts.URL + "/")
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /: %v %+v", err, resp)
	}
	if cc := resp.Header.Get("Cache-Control"); !strings.Contains(cc, "no-store") {
		t.Fatalf("expected Cache-Control: no-store, got %q", cc)
	}
	var buf bytes.Buffer
	_, _ = buf.ReadFrom(resp.Body)
	_ = resp.Body.Close()
	html := buf.String()
	lowerHTML := strings.ToLower(html)

	for _, required := range []string{
		"#f7931a",
		"max-width: 1600px",
		"--no-report",
		"SOS",
		"Save Our Shares",
		"Hardware Matrix",
		"/api/matrix",
		"NRG ASIC Proxy Pro",
		"pr-idmode",
		"pr-preview",
		"Adopt from ASIC",
		"Override Account",
		"Account Override",
		"strip-three",
		`id="total-hashrate-card"`,
		`id="filter-card"`,
		`id="flt-wallet"`,
		`id="flt-model"`,
		`id="flt-fw"`,
		`id="flt-coin"`,
		"of total fleet",
		"Math.max(0, rawAvg)",
		"'Routes'",
		"Total Hashrate",
		`data-metric-filter="all"`,
		`data-metric-filter="proxy"`,
		`data-metric-filter="asic"`,
		"override-link",
		">override</span>",
		"→ ' + esc(upWorker)",
		"WAN BW Saved",
		"ASIC API",
		"position: fixed; z-index: 9999;",
		"/mcp",
		"NRGdigital/nrg-plugins",
		"white-space: nowrap",
		"Warming up",
		"the longer the proxy runs, the more accurate telemetry becomes",
		"BENCHMARK TELEMETRY",
		"grid-column: 1 / -1",
		".divergence-dot.tuning",
		"DevFee (Reported)",
		"DevFee (Observed)",
		"Pending (",
		"Warming up (",
	} {
		if !strings.Contains(html, required) {
			t.Fatalf("dashboard HTML missing %q", required)
		}
	}
	// Must NOT contain multi-pool splitting controls or legacy consent/audit items.
	for _, forbidden := range []string{
		"wiz-add-pool", "add pool split", "wiz-split-strategy", "wiz-min-split-th", "wiz-split-window",
		"worker-rule-popover", "/api/worker-rule", "split-mini", "role-badge",
		"donat", "type=\"checkbox\"", "consent-btn", "wiz-consent", "wallet override", "wiz-idmode", "-100.0%",
	} {
		if strings.Contains(lowerHTML, forbidden) {
			t.Fatalf("Open Core dashboard HTML must not contain %q", forbidden)
		}
	}

	footer := regexp.MustCompile(`(?s)<footer\b.*?</footer>`).FindString(html)
	if !strings.Contains(footer, "NRG Digital") || !strings.Contains(footer, "https://nrg.monster/benchmarks") {
		t.Fatalf("unexpected footer: %s", footer)
	}

	// 2. GET /api/matrix returns cached community benchmark data.
	mResp, err := http.Get(ts.URL + "/api/matrix")
	if err != nil || mResp.StatusCode != http.StatusOK {
		t.Fatalf("GET /api/matrix: %v %+v", err, mResp)
	}
	var matrix telemetry.MatrixSnapshot
	if err := json.NewDecoder(mResp.Body).Decode(&matrix); err != nil {
		t.Fatalf("decode /api/matrix: %v", err)
	}
	_ = mResp.Body.Close()
	if !matrix.Available || matrix.Summary == nil || matrix.Summary.DistinctRigs != 12 || len(matrix.Models) != 1 {
		t.Fatalf("unexpected /api/matrix payload: %+v", matrix)
	}

	// 3. /api/live merges Wallet Override into one row with upstream_worker & pool_identities.
	resp, err = http.Get(ts.URL + "/api/live")
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /api/live: %v %+v", err, resp)
	}
	var live struct {
		TelemetryActive bool                 `json:"telemetry_active"`
		Routes          []audit.LiveSnapshot `json:"routes"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&live); err != nil {
		t.Fatalf("decode /api/live: %v", err)
	}
	_ = resp.Body.Close()
	if !live.TelemetryActive || len(live.Routes) != 1 || len(live.Routes[0].Workers) != 1 {
		t.Fatalf("unexpected /api/live: %+v", live)
	}
	w := live.Routes[0].Workers[0]
	if w.Worker != "bc1qminer.NanoBlue" || !w.WalletOverride || w.UpstreamWorker != "bc1qoverride.NanoBlue" {
		t.Fatalf("unexpected merged worker identity: %+v", w)
	}
	if w.MinerState != "auto-tuning" || w.RateIndicator != "tuning" || w.EfficiencyJTH != 21.03 || w.VoltageMV != 13746 || w.FreqMHz != 505 || w.FanDutyPct != 99 || w.PresetWatts != 3550 {
		t.Fatalf("unexpected Vnish fields in /api/live: %+v", w)
	}
	if w.ReportedDevFeePct == nil || *w.ReportedDevFeePct != 1.77 || w.ObservedDevFeePct != nil {
		t.Fatalf("unexpected DevFee fields in /api/live: rep=%v obs=%v", w.ReportedDevFeePct, w.ObservedDevFeePct)
	}
}

func TestSinglePoolConfigAndMatrixOfflineFallback(t *testing.T) {
	srv := web.NewServer(web.ServerConfig{Routes: &stubRoutes{}})
	// Offline matrix defaults to available=false without erroring.
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/matrix", nil))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"available":false`) {
		t.Fatalf("expected graceful offline /api/matrix response, got %d %s", rec.Code, rec.Body)
	}

	// Single-pool POST /api/config round-trips cleanly.
	req := httptest.NewRequest(http.MethodPost, "/api/config", strings.NewReader(`{
		"routes":[{"coin":"BTC","sv2_channel":"per-asic","upstreams":[
			{"url":"stratum+tcp://127.0.0.1:3333","weight_pct":100,"enabled":true,"identity_mode":"override","account_override":" nrgdigital "}
		]}]
	}`))
	req.Header.Set("Content-Type", "application/json")
	rec = httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("POST /api/config: %s", rec.Body)
	}

	// Multi-pool POST /api/config is rejected cleanly in Open Core.
	multiReq := httptest.NewRequest(http.MethodPost, "/api/config", strings.NewReader(`{
		"routes":[{"coin":"BTC","sv2_channel":"per-asic","upstreams":[
			{"url":"stratum+tcp://127.0.0.1:3333","weight_pct":70,"enabled":true},
			{"url":"stratum+tcp://127.0.0.1:3334","weight_pct":30,"enabled":true}
		]}]
	}`))
	multiReq.Header.Set("Content-Type", "application/json")
	rec = httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, multiReq)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected multi-pool POST /api/config rejected in Open Core, got %d %s", rec.Code, rec.Body)
	}

	// POST /api/worker-rule is absent in Open Core (404).
	ruleReq := httptest.NewRequest(http.MethodPost, "/api/worker-rule", strings.NewReader(`{}`))
	rec = httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, ruleReq)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("expected /api/worker-rule removed (404), got %d", rec.Code)
	}
}
