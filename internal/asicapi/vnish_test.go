package asicapi

import (
	"context"
	"encoding/json"
	"math"
	"net"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

func startMockCGMinerInternal(t *testing.T, responses map[string]string) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				buf := make([]byte, 4096)
				n, err := conn.Read(buf)
				if err != nil || n == 0 {
					return
				}
				var req struct {
					Command string `json:"command"`
				}
				_ = json.Unmarshal(buf[:n], &req)
				resp, ok := responses[req.Command]
				if !ok {
					resp = `{"STATUS":[{"STATUS":"E","Msg":"unknown"}],"id":1}`
				}
				_, _ = conn.Write(append([]byte(resp), 0))
			}(c)
		}
	}()
	return "tcp://" + ln.Addr().String()
}

func TestVnishDevFeePositiveZeroAndOmitted(t *testing.T) {
	for _, tc := range []struct {
		name, miner string
		want        float64
	}{
		{"positive", `{"devfee_percent":1.414}`, 1.41},
		{"zero", `{"devfee_percent":0}`, 0},
		{"omitted", `{}`, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/api/v1/status":
					_, _ = w.Write([]byte(`{"miner_state":"mining"}`))
				case "/api/v1/summary":
					_, _ = w.Write([]byte(`{"miner":` + tc.miner + `}`))
				default:
					http.NotFound(w, r)
				}
			}))
			defer ts.Close()
			p := NewPoller(time.Second)
			p.vnishBaseURL = func(string) string { return ts.URL }
			var snap Snapshot
			if !p.enrichVnish(context.Background(), "127.0.0.1", &snap) {
				t.Fatal("enrichment failed")
			}
			if tc.want == 0 {
				if snap.ReportedDevFeePct != nil {
					t.Fatalf("expected nil, got %v", *snap.ReportedDevFeePct)
				}
			} else if snap.ReportedDevFeePct == nil || *snap.ReportedDevFeePct != tc.want {
				t.Fatalf("expected %v, got %v", tc.want, snap.ReportedDevFeePct)
			}
		})
	}
}

func TestVnishEnrichmentFromLiveFixture(t *testing.T) {
	// Exact S2101 (Vnish 1.3.6) read-only payload shape captured from 10.10.50.143.
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v1/status":
			_, _ = w.Write([]byte(`{"miner_state":"auto-tuning","throttled":100,"miner_state_time":5516,"unlocked":false}`))
		case "/api/v1/summary":
			_, _ = w.Write([]byte(`{
				"miner": {
					"miner_status": {"miner_state": "auto-tuning", "throttled": 100, "miner_state_time": 5516},
					"miner_type": "Antminer S21 (Vnish 1.3.6)",
					"hr_realtime": 172263.6,
					"instant_hashrate": 172.2636,
					"power_consumption": 3515,
					"power_usage": 3515,
					"power_efficiency": 21.027437,
					"devfee_percent": 1.768,
					"chip_temp": {"min": 52, "max": 71},
					"cooling": {
						"fan_duty": 99,
						"fans": [{"id": 0, "rpm": 7000}, {"id": 1, "rpm": 7000}]
					},
					"chains": [
						{"id": 1, "frequency": 505.0, "voltage": 13746},
						{"id": 2, "frequency": 505.0, "voltage": 13746},
						{"id": 3, "frequency": 505.0, "voltage": 13746}
					]
				}
			}`))
		case "/api/v1/perf-summary":
			_, _ = w.Write([]byte(`{"current_preset":{"name":"3550","pretty":"3550 watt ~ 200 TH","status":"untuned"}}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer ts.Close()

	fixtures := map[string]string{
		"version": `{"STATUS":[{"STATUS":"S"}],"VERSION":[{"BMMiner":"2.0.0","API":"3.1","Type":"Antminer S21"}],"id":1}`,
		"summary": `{"STATUS":[{"STATUS":"S"}],"SUMMARY":[{"Elapsed":3600,"GHS 5s":170000.0,"Accepted":100,"Rejected":0}],"id":1}`,
	}
	ep := startMockCGMinerInternal(t, fixtures)
	p := NewPoller(2 * time.Second)
	p.vnishBaseURL = func(string) string { return ts.URL }

	snap, err := p.Poll(context.Background(), "S2101", ep)
	if err != nil {
		t.Fatalf("Poll: %v", err)
	}
	if snap.Vendor != "bitmain" || snap.FirmwareFamily != "vnish" || snap.Model != "Antminer S21" || snap.FirmwareString != "Vnish 1.3.6" {
		t.Fatalf("unexpected Vnish identity: %+v", snap)
	}
	if snap.MinerState != "auto-tuning" {
		t.Fatalf("expected miner_state auto-tuning, got %q", snap.MinerState)
	}
	if math.Abs(snap.EfficiencyJTH-21.027437) > 1e-4 {
		t.Fatalf("unexpected efficiency: %v", snap.EfficiencyJTH)
	}
	if snap.VoltageMV != 13746 || snap.FreqMHz != 505 || snap.FanDutyPct != 99 || snap.PresetWatts != 3550 {
		t.Fatalf("unexpected Vnish telemetry: %+v", snap)
	}
	if snap.PowerWatts != 3515 || snap.TempMaxC != 71 || snap.FanRPM != 7000 {
		t.Fatalf("unexpected power/thermal telemetry: %+v", snap)
	}
	if math.Abs(snap.HashrateHS-172263.6e9) > 1e6 {
		t.Fatalf("unexpected hashrate: %.0f", snap.HashrateHS)
	}
	if snap.ReportedDevFeePct == nil || *snap.ReportedDevFeePct != 1.77 {
		t.Fatalf("expected reported_devfee_pct 1.77 from devfee_percent=1.768, got %v", snap.ReportedDevFeePct)
	}
}

func TestVnishNegativeCacheFastSkip(t *testing.T) {
	var hits atomic.Int32
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		http.NotFound(w, r)
	}))
	defer ts.Close()

	fixtures := map[string]string{
		"version": `{"STATUS":[{"STATUS":"S"}],"VERSION":[{"BMMiner":"2.0.0","API":"3.1","Type":"Antminer S21"}],"id":1}`,
		"summary": `{"STATUS":[{"STATUS":"S"}],"SUMMARY":[{"Elapsed":3600,"GHS 5s":200000.0,"Accepted":100,"Rejected":0}],"id":1}`,
	}
	ep := startMockCGMinerInternal(t, fixtures)
	now := time.Unix(1766530000, 0)
	p := NewPoller(2 * time.Second)
	p.vnishBaseURL = func(string) string { return ts.URL }
	p.nowFn = func() time.Time { return now }

	if _, err := p.Poll(context.Background(), "stock-s21", ep); err != nil {
		t.Fatal(err)
	}
	if _, err := p.Poll(context.Background(), "stock-s21", ep); err != nil {
		t.Fatal(err)
	}
	if got := hits.Load(); got != 1 {
		t.Fatalf("expected negative cache fast-skip (1 HTTP hit), got %d", got)
	}
}

func TestVnishPerfSummaryOptional(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v1/status":
			_, _ = w.Write([]byte(`{"miner_state":"mining","miner_state_time":120}`))
		case "/api/v1/summary":
			_, _ = w.Write([]byte(`{"miner":{"miner_type":"Antminer S21 (Vnish 1.3.6)","hr_realtime":200000.0}}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer ts.Close()

	fixtures := map[string]string{
		"version": `{"STATUS":[{"STATUS":"S"}],"VERSION":[{"BMMiner":"2.0.0","API":"3.1","Type":"Antminer S21"}],"id":1}`,
		"summary": `{"STATUS":[{"STATUS":"S"}],"SUMMARY":[{"Elapsed":3600,"GHS 5s":200000.0,"Accepted":100,"Rejected":0}],"id":1}`,
	}
	ep := startMockCGMinerInternal(t, fixtures)
	p := NewPoller(2 * time.Second)
	p.vnishBaseURL = func(string) string { return ts.URL }

	snap, err := p.Poll(context.Background(), "S2101", ep)
	if err != nil {
		t.Fatal(err)
	}
	if snap.FirmwareFamily != "vnish" || snap.MinerState != "mining" || snap.PresetWatts != 0 {
		t.Fatalf("unexpected optional perf-summary snapshot: %+v", snap)
	}
}

func TestVnishSkippedForAvalon(t *testing.T) {
	var hits atomic.Int32
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		http.NotFound(w, r)
	}))
	defer ts.Close()

	fixtures := map[string]string{
		"version": `{"STATUS":[{"STATUS":"S"}],"VERSION":[{"CGMiner":"4.11.1","API":"3.7","Type":"Avalon Q"}],"id":1}`,
		"summary": `{"STATUS":[{"STATUS":"S"}],"SUMMARY":[{"Elapsed":1200,"GHS 5s":90120.0,"Accepted":42,"Rejected":1}],"id":1}`,
		"estats":  `{"STATUS":[{"STATUS":"S"}],"STATS":[{"STATS":0,"ID":"AVALON0","MM ID0":"VER[24101201_abc] | MODEL[Avalon Q] | GHSspd[90500.5]"}],"id":1}`,
	}
	ep := startMockCGMinerInternal(t, fixtures)
	p := NewPoller(2 * time.Second)
	p.vnishBaseURL = func(string) string { return ts.URL }

	snap, err := p.Poll(context.Background(), "avalon-q", ep)
	if err != nil {
		t.Fatal(err)
	}
	if snap.Vendor != "canaan" || hits.Load() != 0 {
		t.Fatalf("expected Avalon to trigger 0 HTTP requests, got vendor=%q hits=%d", snap.Vendor, hits.Load())
	}
}

func TestVnishCacheClearedOnReflashOrInvalidate(t *testing.T) {
	var isVnish atomic.Bool
	var verResp atomic.Value
	verResp.Store(`{"STATUS":[{"STATUS":"S"}],"VERSION":[{"BMMiner":"2.0.0","API":"3.1","Type":"Antminer S21"}],"id":1}`)

	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !isVnish.Load() {
			http.NotFound(w, r)
			return
		}
		switch r.URL.Path {
		case "/api/v1/status":
			_, _ = w.Write([]byte(`{"miner_state":"mining","miner_state_time":120}`))
		case "/api/v1/summary":
			_, _ = w.Write([]byte(`{"miner":{"miner_type":"Antminer S21 (Vnish 1.3.6)","hr_realtime":200000.0}}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer ts.Close()

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				buf := make([]byte, 4096)
				n, err := conn.Read(buf)
				if err != nil || n == 0 {
					return
				}
				var req struct {
					Command string `json:"command"`
				}
				_ = json.Unmarshal(buf[:n], &req)
				resp := `{"STATUS":[{"STATUS":"E","Msg":"unknown"}],"id":1}`
				switch req.Command {
				case "version":
					resp = verResp.Load().(string)
				case "summary":
					resp = `{"STATUS":[{"STATUS":"S"}],"SUMMARY":[{"Elapsed":3600,"GHS 5s":200000.0,"Accepted":100,"Rejected":0}],"id":1}`
				}
				_, _ = conn.Write(append([]byte(resp), 0))
			}(c)
		}
	}()
	ep := "tcp://" + ln.Addr().String()

	p := NewPoller(2 * time.Second)
	p.vnishBaseURL = func(string) string { return ts.URL }

	// 1. Initial stock poll caches negative Vnish result.
	snap1, err := p.Poll(context.Background(), "S2101", ep)
	if err != nil {
		t.Fatal(err)
	}
	if snap1.FirmwareFamily != "bitmain_stock" {
		t.Fatalf("expected bitmain_stock initially, got %+v", snap1)
	}

	// 2. Reflash to Vnish + explicit InvalidateHost clears negative cache immediately.
	isVnish.Store(true)
	p.InvalidateHost("127.0.0.1")
	snap2, err := p.Poll(context.Background(), "S2101", ep)
	if err != nil {
		t.Fatal(err)
	}
	if snap2.FirmwareFamily != "vnish" || snap2.FirmwareString != "Vnish 1.3.6" {
		t.Fatalf("expected immediate vnish detection after InvalidateHost, got %+v", snap2)
	}

	// 3. Reflash back to stock (404) immediately reports bitmain_stock with empty MinerState.
	isVnish.Store(false)
	snap3, err := p.Poll(context.Background(), "S2101", ep)
	if err != nil {
		t.Fatal(err)
	}
	if snap3.FirmwareFamily != "bitmain_stock" || snap3.MinerState != "" {
		t.Fatalf("expected immediate revert to bitmain_stock, got %+v", snap3)
	}

	// 4. Changing :4028 version string auto-invalidates the negative cache without InvalidateHost.
	isVnish.Store(true)
	verResp.Store(`{"STATUS":[{"STATUS":"S"}],"VERSION":[{"BMMiner":"2.1.0","API":"3.1","Type":"Antminer S21"}],"id":1}`)
	snap4, err := p.Poll(context.Background(), "S2101", ep)
	if err != nil {
		t.Fatal(err)
	}
	if snap4.FirmwareFamily != "vnish" || snap4.FirmwareString != "Vnish 1.3.6" {
		t.Fatalf("expected version change to auto-clear negative cache, got %+v", snap4)
	}
}
