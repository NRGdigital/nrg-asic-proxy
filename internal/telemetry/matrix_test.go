package telemetry

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

func TestMatrixClientLiveCacheAndFallback(t *testing.T) {
	var hits atomic.Int64
	var fail atomic.Bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		if fail.Load() {
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/v1/benchmarks/summary":
			_, _ = w.Write([]byte(`{"schema":"nrgasic.api.v1","data":{"receipts":42,"distinct_rigs":7,"audited_hours":128.5,"median_bandwidth_reduction_pct":64.2}}`))
		case "/v1/benchmarks/asics":
			_, _ = w.Write([]byte(`{"schema":"nrgasic.api.v1","data":{"rows":[{"model":"Canaan Avalon Nano 3","vendor":"canaan","coin":"BTC","algorithm":"sha256d","hashrate_unit":"TH/s","verification_status":"community","baseline":{"source":"nameplate","hashrate_hs":4e12},"live":{"samples":12,"distinct_rigs":3,"audited_hours":48,"median_hs":4.05e12},"median_bandwidth_reduction_pct":62.1,"sv1_to_sv2_compat":{"status":"community","receipts":12}}]}}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	now := time.Date(2026, 12, 24, 20, 0, 0, 0, time.UTC)
	c := NewMatrixClient(srv.URL)
	c.now = func() time.Time { return now }

	// First call fetches both endpoints.
	snap1 := c.Get(context.Background())
	if !snap1.Available || snap1.Summary == nil || snap1.Summary.DistinctRigs != 7 || len(snap1.Models) != 1 {
		t.Fatalf("unexpected live snapshot: %+v", snap1)
	}
	if hits.Load() != 2 {
		t.Fatalf("expected 2 upstream requests on cold cache, got %d", hits.Load())
	}

	// Second call within 15m TTL hits cache (no extra HTTP requests).
	now = now.Add(5 * time.Minute)
	snap2 := c.Get(context.Background())
	if !snap2.Available || hits.Load() != 2 {
		t.Fatalf("expected cache hit within TTL, hits=%d snap=%+v", hits.Load(), snap2)
	}

	// After TTL expires, upstream failure silently preserves last known cache.
	fail.Store(true)
	now = now.Add(20 * time.Minute)
	snap3 := c.Get(context.Background())
	if !snap3.Available || snap3.Summary == nil || snap3.Summary.Receipts != 42 {
		t.Fatalf("expected stale cache preserved on offline fallback, got %+v", snap3)
	}

	// Fresh client against offline endpoint returns Available=false silently.
	off := NewMatrixClient("http://127.0.0.1:1")
	off.timeout = 100 * time.Millisecond
	off.httpClient = &http.Client{Timeout: 100 * time.Millisecond}
	snap4 := off.Get(context.Background())
	if snap4.Available || len(snap4.Models) != 0 {
		t.Fatalf("expected unavailable empty snapshot when offline, got %+v", snap4)
	}
}

func TestMatrixBaseFromReportURL(t *testing.T) {
	if got := MatrixBaseFromReportURL("https://asic-api.nrg.monster/v1/audits"); got != "https://asic-api.nrg.monster" {
		t.Fatalf("got %q", got)
	}
	if got := MatrixBaseFromReportURL(""); got != DefaultMatrixBaseURL {
		t.Fatalf("got %q", got)
	}
}
