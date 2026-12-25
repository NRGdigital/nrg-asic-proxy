package main

import (
	"bytes"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/NRGdigital/nrg-asic-proxy/internal/audit"
	"github.com/NRGdigital/nrg-asic-proxy/internal/config"
	"github.com/NRGdigital/nrg-asic-proxy/internal/telemetry"
	"github.com/NRGdigital/nrg-asic-proxy/internal/web"
)

func TestOverrideWorkerIdentity(t *testing.T) {
	for _, tc := range []struct {
		mode, channel, account, poolOverride, login, want string
	}{
		{"override", "per-asic", "myaccount", "", "wallet.S2101", "myaccount.S2101"},
		{"override", "per-asic", "myaccount.default", "", "wallet.floor.S2101", "myaccount.floor.S2101"},
		{"override", "per-asic", "myaccount.default", "", "wallet", "myaccount.default"},
		{"override", "aggregate", "myaccount.default", "", "wallet.S2101", "myaccount.default"},
		{"override", "aggregate", "myaccount", "", "wallet.S2101", "myaccount"},
		{"override", "per-asic", "route", "pool", "wallet.S2101", "pool.S2101"},
		{"override", "aggregate", "route", "pool.all", "wallet.S2101", "pool.all"},
		{"adopt", "per-asic", "", "pool", "wallet.nano", "pool.nano"},
		{"adopt", "per-asic", "unused", "", "wallet.nano", "wallet.nano"},
	} {
		route := config.RouteConfig{IdentityMode: tc.mode, SV2Channel: tc.channel,
			Upstreams: []config.UpstreamPoolConfig{{Wallet: tc.account}}}
		pool := config.UpstreamPoolConfig{AccountOverride: tc.poolOverride}
		if got := resolveWorkerIdentity(route, pool, tc.login); got != tc.want {
			t.Errorf("%+v: got %q", tc, got)
		}
	}
}

func TestPostConfigStartsFreshRun(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()
	// Dedicated SV2 channel waits for a miner. No outside dials are needed.
	route := config.RouteConfig{Coin: "BTC", ListenAddr: addr, SV2Channel: "per-asic",
		Upstreams: []config.UpstreamPoolConfig{
			{ID: "a", URL: config.DefaultPresets()[0].URL, Enabled: true, WeightPct: 100},
		}}
	rm := newRouteManager(t.Context(), &config.Config{DataDir: t.TempDir()})
	defer rm.Stop()
	handler := web.NewServer(web.ServerConfig{Routes: rm, Snapshots: rm.Snapshots}).Handler()
	post := func() {
		t.Helper()
		body, err := json.Marshal(web.ConfigPayload{Routes: []config.RouteConfig{route}})
		if err != nil {
			t.Fatal(err)
		}
		r := httptest.NewRequest(http.MethodPost, "/api/config", bytes.NewReader(body))
		r.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		if w.Code != http.StatusOK {
			t.Fatalf("config POST failed: %d %s", w.Code, w.Body)
		}
	}
	post()
	old := rm.items[0].agg
	old.Emit(telemetry.TelemetryEvent{Kind: telemetry.KindShareAck, Accepted: true, Worker: "old.worker"})
	old.Emit(telemetry.TelemetryEvent{Kind: telemetry.KindShareAck, Worker: "old.worker"})
	old.Emit(telemetry.TelemetryEvent{Kind: telemetry.KindShareDroppedDup, Worker: "old.worker"})
	if sn := rm.Snapshots()[0]; sn.Accepted != 1 || sn.Rejected != 1 || sn.SavedShares != 1 || len(sn.Workers) != 1 {
		t.Fatalf("missing initial run stats: %+v", sn)
	}
	route.Upstreams[0].IdentityMode, route.Upstreams[0].AccountOverride = "override", "nrgdigital"
	post()
	old.Emit(telemetry.TelemetryEvent{Kind: telemetry.KindShareAck, Accepted: true, Worker: "late.ack"})
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/api/live", nil))
	var live struct{ Routes []audit.LiveSnapshot }
	if err := json.Unmarshal(w.Body.Bytes(), &live); err != nil || len(live.Routes) != 1 {
		t.Fatalf("unexpected live response: %s, %v", w.Body, err)
	}
	sn := live.Routes[0]
	if sn.Accepted != 0 || sn.Rejected != 0 || sn.SavedShares != 0 || len(sn.Workers) != 0 ||
		sn.SplitActive || sn.PoolSlug != "nrg-monster-btc-sv2" || sn.Upstreams[0].AccountOverride != "nrgdigital" {
		t.Fatalf("wrong live state after reload: %+v", sn)
	}
}

func TestComputeUpdateChannelRateStartupClamp(t *testing.T) {
	// Before 60s with no ASIC API rate: must NOT send unsmoothed short-window spike.
	if got := computeUpdateChannelRate(15*time.Second, 0, 1e15); got != 0 {
		t.Fatalf("expected 0 before 60s when ASIC API is 0, got %v", got)
	}
	// After 60s with no ASIC API rate: uses proxy rate.
	if got := computeUpdateChannelRate(65*time.Second, 0, 4.1e12); got != float32(4.1e12) {
		t.Fatalf("expected 4.1e12 after 60s, got %v", got)
	}
	// When ASIC API > 0: prefers ASIC API immediately and never exceeds 2.0 * ASIC API.
	if got := computeUpdateChannelRate(5*time.Second, 4.0e12, 1e15); got != float32(4.0e12) {
		t.Fatalf("expected ASIC API rate 4.0e12 (not 1 PH/s spike), got %v", got)
	}
}

func TestShouldSendUpdateChannelDriftThreshold(t *testing.T) {
	// Initial settle send always fires when rate > 0.
	if !shouldSendUpdateChannel(false, 1e12, 4.0e12) {
		t.Fatal("expected initial settle UpdateChannel to send")
	}
	// Redundant sends with <= 15% drift MUST be skipped (no 60s churn).
	if shouldSendUpdateChannel(true, 4.0e12, 4.0e12) {
		t.Fatal("must skip UpdateChannel when rate unchanged")
	}
	if shouldSendUpdateChannel(true, 4.0e12, 4.5e12) {
		t.Fatal("must skip UpdateChannel when drift is 12.5% (<= 15%)")
	}
	if shouldSendUpdateChannel(true, 4.0e12, 3.5e12) {
		t.Fatal("must skip UpdateChannel when drop is 12.5% (<= 15%)")
	}
	// Drift > 15% sends.
	if !shouldSendUpdateChannel(true, 4.0e12, 4.7e12) {
		t.Fatal("expected UpdateChannel to send when drift is 17.5% (> 15%)")
	}
	if !shouldSendUpdateChannel(true, 4.0e12, 3.3e12) {
		t.Fatal("expected UpdateChannel to send when drop is 17.5% (> 15%)")
	}
}
