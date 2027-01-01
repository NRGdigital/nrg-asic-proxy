package audit

import (
	"context"
	"math/big"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	"github.com/NRGdigital/nrg-asic-proxy/internal/asicapi"
	"github.com/NRGdigital/nrg-asic-proxy/internal/telemetry"
	"github.com/NRGdigital/nrg-asic-proxy/internal/transport"
)

func TestAggregatorAndReceiptBuild(t *testing.T) {
	base := time.Unix(1766530000, 0).UTC()
	now := base
	agg := NewAggregator("btc-sha256d", transport.CoinBTC, "sv1->sv2", "braiins-sv2")
	agg.SetClock(func() time.Time { return now })
	agg.SetBaseline(60, 2)

	agg.Emit(telemetry.TelemetryEvent{At: base, Kind: telemetry.KindBytes, Direction: telemetry.DirLANIn, Bytes: 1000})
	agg.Emit(telemetry.TelemetryEvent{At: base, Kind: telemetry.KindBytes, Direction: telemetry.DirWANOut, Bytes: 400})
	agg.Emit(telemetry.TelemetryEvent{At: base, Kind: telemetry.KindShareDroppedStale, Worker: "w1"})
	agg.Emit(telemetry.TelemetryEvent{At: base, Kind: telemetry.KindShareDroppedDup, Worker: "w1"})
	agg.Emit(telemetry.TelemetryEvent{At: base, Kind: telemetry.KindUpstreamConnect, Protocol: "sv2", RTT: 22 * time.Millisecond})

	work := new(big.Int).Mul(big.NewInt(1_000_000_000_000), big.NewInt(100)) // 100 TH
	agg.Emit(telemetry.TelemetryEvent{At: base.Add(30 * time.Second), Kind: telemetry.KindShareAck, Worker: "w1", Accepted: true, Work: work, RTT: 45 * time.Millisecond})
	agg.Emit(telemetry.TelemetryEvent{At: base.Add(60 * time.Second), Kind: telemetry.KindShareAck, Worker: "w1", Accepted: true, Work: work, RTT: 55 * time.Millisecond})
	agg.RecordASICSnapshot(asicapi.Snapshot{Worker: "w1", Vendor: "canaan", Model: "Avalon Q", FirmwareFamily: "avalon_stock", HashrateHS: 90e12, RTT: 3 * time.Millisecond, CapturedAt: base.Add(60 * time.Second)})

	now = base.Add(100 * time.Second)
	snap := agg.Snapshot()
	if !snap.BaselineReady {
		t.Fatalf("expected BaselineReady=true: %+v", snap)
	}
	if snap.SavedShares != 2 || snap.BandwidthSaved != 60 || snap.WANLatencyTier != "good" {
		t.Fatalf("unexpected live snapshot: %+v", snap)
	}

	r, err := agg.BuildReceipt(ReceiptParams{
		ProxyVersion:     "0.1.0-dev",
		SetupMode:        "rig",
		Coin:             transport.CoinBTC,
		ProtocolMode:     "sv1->sv2",
		UpstreamProtocol: "sv2",
		UpstreamMode:     "sv2-per-asic",
		PoolSlug:         "braiins-sv2",
		Wallet:           "bc1qexamplewallet",
	})
	if err != nil {
		t.Fatalf("BuildReceipt: %v", err)
	}
	raw, err := MarshalPretty(r)
	if err != nil {
		t.Fatalf("MarshalPretty: %v", err)
	}
	if claimed, computed, ok, err := VerifyReceiptSHA256(raw); err != nil || !ok {
		t.Fatalf("VerifyReceiptSHA256 failed: ok=%v claimed=%s computed=%s err=%v", ok, claimed, computed, err)
	}
	if r.ASIC.Model != "Canaan Avalon Q" || r.ASIC.Vendor != "canaan" || len(r.ASIC.WalletHashPrefix) != 12 {
		t.Fatalf("unexpected receipt ASIC: %+v", r.ASIC)
	}
	if r.Latency.SV2HandshakeMS == nil || *r.Latency.SV2HandshakeMS != 22 {
		t.Fatalf("expected SV2 handshake 22ms, got %+v", r.Latency.SV2HandshakeMS)
	}
}

func TestReporterDefaultOnAndCLIOptOut(t *testing.T) {
	hits := 0
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits++
		w.WriteHeader(http.StatusCreated)
	}))
	defer ts.Close()

	dir := t.TempDir()
	consentPath := filepath.Join(dir, "consent.json")
	rec := SampleBTCReceipt()
	if err := Finalize(rec); err != nil {
		t.Fatal(err)
	}

	// 1. Default-on with no consent.json uploads successfully.
	rDefault := NewReporter(ReporterConfig{NoReport: false, ReportURL: ts.URL, ConsentFile: consentPath, ReceiptDir: dir})
	_, uploaded, code, err := rDefault.Submit(context.Background(), rec, false)
	if err != nil || !uploaded || code != http.StatusCreated || hits != 1 {
		t.Fatalf("expected default-on upload to succeed, got uploaded=%v code=%d hits=%d err=%v", uploaded, code, hits, err)
	}

	// 2. --no-report blocks upload.
	rNoReport := NewReporter(ReporterConfig{NoReport: true, ReportURL: ts.URL, ConsentFile: consentPath, ReceiptDir: dir})
	if _, uploaded, _, err := rNoReport.Submit(context.Background(), rec, false); uploaded || err == nil {
		t.Fatalf("expected blocked upload when NoReport=true")
	}

	// 3. Legacy consent.json opt-out is ignored so upgrades resume default-on telemetry.
	if err := SaveOptOut(consentPath, ts.URL); err != nil {
		t.Fatal(err)
	}
	_, uploaded, code, err = rDefault.Submit(context.Background(), rec, false)
	if err != nil || !uploaded || code != http.StatusCreated || hits != 2 {
		t.Fatalf("expected legacy consent.json to be ignored, got uploaded=%v code=%d hits=%d err=%v", uploaded, code, hits, err)
	}
}

func TestRollingRateAndWorkerIndicator(t *testing.T) {
	base := time.Unix(1766530000, 0).UTC()
	now := base
	agg := NewAggregator("btc-sha256d", transport.CoinBTC, "sv1->sv2", "nrg-monster-btc-sv2")
	agg.SetClock(func() time.Time { return now })
	agg.SetListenPort(3350)

	// 1. Rolling rate enforces 30s minimum elapsed floor; indicator stays neutral during warm-up.
	agg.Emit(telemetry.TelemetryEvent{At: base, Kind: telemetry.KindShareAck, Worker: "nano301", Accepted: true, Work: big.NewInt(120e12)})
	agg.RecordASICSnapshot(asicapi.Snapshot{
		Worker:     "nano301",
		HashrateHS: 4.0e12,
		PoolURLs:   []string{"stratum+tcp://failover.pool.invalid:3333"},
		CapturedAt: base,
	})
	now = base.Add(2 * time.Second)
	snap := agg.Snapshot()
	if snap.Workers[0].ProxyHashrateHS > 4.01e12 || snap.Workers[0].ProxyHashrateHS < 3.99e12 {
		t.Fatalf("expected 30s floor rolling rate = 4.00 TH/s, got %.2f TH/s", snap.Workers[0].ProxyHashrateHS/1e12)
	}
	if snap.Workers[0].RateIndicator != "none" {
		t.Fatalf("expected neutral indicator during warm-up even with failover pool URL, got %q", snap.Workers[0].RateIndicator)
	}

	// Four shares are not enough, even when the worker has been up a minute.
	now = base.Add(60 * time.Second)
	for i := 0; i < 3; i++ {
		agg.Emit(telemetry.TelemetryEvent{Kind: telemetry.KindShareAck, Worker: "nano301", Accepted: true, Work: big.NewInt(30e12)})
	}
	if w := agg.Snapshot().Workers[0]; w.RateIndicator != "none" || w.UptimeSec != 60 {
		t.Fatalf("four accepted shares: %+v", w)
	}
	agg.Emit(telemetry.TelemetryEvent{Kind: telemetry.KindShareAck, Worker: "nano301", Accepted: true, Work: big.NewInt(30e12)})
	for _, tc := range []struct {
		asic float64
		want string
	}{
		{3e12, "good"}, // Proxy rate of 4 TH/s exceeds ASIC API.
		{4e12, "good"},
		{5e12, "good"}, // Exactly 20% below.
		{5e12 + 1, "warn"},
		{8e12, "warn"},
	} {
		agg.RecordASICSnapshot(asicapi.Snapshot{Worker: "nano301", HashrateHS: tc.asic, CapturedAt: now})
		w := agg.Snapshot().Workers[0]
		if w.ProxyHashrateHS != 4e12 || w.RateIndicator != tc.want || w.RateIndicatorTip == "" {
			t.Fatalf("ASIC rate %v, want %s: %+v", tc.asic, tc.want, w)
		}
		if tc.asic == 8e12 && w.RateIndicatorTip != "Proxy rate is 50.0% below :4028 ASIC API (check ramp-up, diff variance, or rejects)" {
			t.Fatalf("unexpected tooltip: %q", w.RateIndicatorTip)
		}
	}

	// The displayed 5-minute rate falls to zero even while the 30-minute
	// history retains work. The indicator must follow the displayed rate.
	agg.RecordASICSnapshot(asicapi.Snapshot{Worker: "nano301", HashrateHS: 0.5e12, CapturedAt: now})
	now = now.Add(301 * time.Second)
	if w := agg.Snapshot().Workers[0]; w.ProxyHashrateHS != 0 || w.ProxyHashrate30m <= w.ASICReportedHS || w.RateIndicator != "warn" {
		t.Fatalf("expected warning for current rate: %+v", w)
	}
}

func TestIndicatorRequiresWorkerUptimeAndASICRate(t *testing.T) {
	now := time.Unix(1766530000, 0).UTC()
	agg := NewAggregator("r", transport.CoinBTC, "sv1->sv1", "a")
	agg.SetClock(func() time.Time { return now })
	now = now.Add(time.Hour)
	for _, worker := range []string{"api", "no-api"} {
		for i := 0; i < 5; i++ {
			agg.Emit(telemetry.TelemetryEvent{Kind: telemetry.KindShareAck, Worker: worker, Accepted: true, Work: big.NewInt(12e12)})
		}
	}
	agg.RecordASICSnapshot(asicapi.Snapshot{Worker: "api", HashrateHS: 1e12, CapturedAt: now})
	now = now.Add(59 * time.Second)
	if w := agg.Snapshot().Workers[0]; w.UptimeSec != 59 || w.RateIndicator != "none" {
		t.Fatalf("worker warmed up too soon: %+v", w)
	}
	now = now.Add(time.Second)
	workers := agg.Snapshot().Workers
	if workers[0].RateIndicator != "good" || workers[1].RateIndicator != "none" {
		t.Fatalf("incorrect indicators at 60s: %+v", workers)
	}
	agg.RecordASICSnapshot(asicapi.Snapshot{Worker: "api", HashrateHS: 0, CapturedAt: now})
	if w := agg.Snapshot().Workers[0]; w.RateIndicator != "none" || w.RateIndicatorTip != "" {
		t.Fatalf("zero ASIC rate should clear the indicator: %+v", w)
	}
}

func TestAggregatePayoutKeepsDownstreamWorkerCounts(t *testing.T) {
	agg := NewAggregator("r", transport.CoinBTC, "sv1->sv2", "a")
	const first, second = "wallet.nano", "wallet.s21"
	agg.SetWorkerIdentity(first, first, "127.0.0.1", false)
	agg.Emit(telemetry.TelemetryEvent{Kind: telemetry.KindShareAck, Worker: first, Accepted: true})
	// Aggregate adopt uses the first ASIC's login for the entire channel.
	agg.SetWorkerIdentity(second, first, "127.0.0.2", true)
	agg.Emit(telemetry.TelemetryEvent{Kind: telemetry.KindShareAck, Worker: first, Accepted: true})
	agg.Emit(telemetry.TelemetryEvent{Kind: telemetry.KindShareAck, Worker: second, Accepted: false})
	snap := agg.Snapshot()
	if len(snap.Workers) != 2 || snap.Workers[0].Worker != first || snap.Workers[1].Worker != second ||
		snap.Workers[0].Accepted != 2 || snap.Workers[1].Accepted != 0 || snap.Workers[1].Rejected != 1 {
		t.Fatalf("aggregate adopt mixed worker counts: %+v", snap.Workers)
	}
	if snap.Workers[0].WalletOverride || !snap.Workers[1].WalletOverride || snap.Workers[1].UpstreamIdentity != first {
		t.Fatalf("incorrect payout metadata: %+v", snap.Workers)
	}

	// The next slice overrides both logins. A late ACK still belongs to its
	// original miner without spawning a third worker for the shared payout.
	agg.SetWorkerIdentity(first, "pool.shared", "", true)
	agg.SetWorkerIdentity(second, "pool.shared", "", true)
	agg.Emit(telemetry.TelemetryEvent{Kind: telemetry.KindShareAck, Worker: second, Accepted: true})
	snap = agg.Snapshot()
	if len(snap.Workers) != 2 || snap.Accepted != 3 || snap.Rejected != 1 ||
		snap.Workers[0].Accepted != 2 || snap.Workers[1].Accepted != 1 || snap.Workers[1].Rejected != 1 ||
		snap.Workers[0].RemoteIP != "127.0.0.1" || snap.Workers[1].RemoteIP != "127.0.0.2" {
		t.Fatalf("aggregate override lost worker attribution: %+v", snap)
	}
}

func TestActiveSplitJobAndSV1Bootstrap(t *testing.T) {
	now := time.Unix(1766530000, 0).UTC()
	agg := NewAggregator("r", transport.CoinBTC, "sv1->sv1", "a")
	agg.SetClock(func() time.Time { return now })
	agg.SetActivePool("one", "a", "sv1->sv1", true)
	agg.Emit(telemetry.TelemetryEvent{Kind: telemetry.KindAuthorize, Worker: "nrg.proxy", Accepted: true})
	agg.Emit(telemetry.TelemetryEvent{Kind: telemetry.KindShareAck, Worker: "nrg.proxy", Accepted: true})
	agg.Emit(telemetry.TelemetryEvent{Kind: telemetry.KindAuthorize, Worker: "real.S21", Accepted: true})
	agg.Emit(telemetry.TelemetryEvent{Kind: telemetry.KindJob, PoolSlug: "a", Reason: "42"})
	now = now.Add(3 * time.Second)
	agg.SetActivePool("one", "a", "sv1->sv1", true)
	snap := agg.Snapshot()
	if len(snap.Workers) != 1 || snap.Workers[0].Worker != "real.S21" || snap.Accepted != 1 {
		t.Fatalf("unexpected worker or lost share: %+v", snap)
	}
	if !snap.SplitActive || snap.ActiveSplitPool != "a" || snap.ActiveSplitPoolID != "one" || snap.ActiveJobID != "42" || snap.ActiveJobAgeSec == nil || *snap.ActiveJobAgeSec != 3 {
		t.Fatalf("incorrect active job on first slice: %+v", snap)
	}
	agg.SetActivePool("two", "b", "sv1->sv2", true)
	snap = agg.Snapshot()
	if snap.ActiveSplitPool != "b" || snap.ProtocolMode != "sv1->sv2" || snap.ActiveJobID != "" || snap.ActiveJobAgeSec != nil {
		t.Fatalf("stale state after switching pools: %+v", snap)
	}
}

func TestRateIndicatorSuppressedDuringAutoTuning(t *testing.T) {
	now := time.Unix(1766530000, 0).UTC()
	agg := NewAggregator("btc-sha256d", transport.CoinBTC, "sv1->sv2", "nrg-monster-btc-sv2")
	agg.SetClock(func() time.Time { return now })

	for i := 0; i < 5; i++ {
		agg.Emit(telemetry.TelemetryEvent{At: now, Kind: telemetry.KindShareAck, Worker: "S2101", Accepted: true, Work: big.NewInt(480e12)})
	}
	now = now.Add(65 * time.Second)
	// Proxy rate ~ 36.9 TH/s vs ASIC 200 TH/s -> would normally trigger "warn".
	agg.RecordASICSnapshot(asicapi.Snapshot{
		Worker:         "S2101",
		Vendor:         "bitmain",
		Model:          "Antminer S21",
		FirmwareFamily: "vnish",
		FirmwareString: "Vnish 1.3.6",
		HashrateHS:     200e12,
		MinerState:     "auto-tuning",
		EfficiencyJTH:  21.03,
		VoltageMV:      13746,
		FreqMHz:        505,
		FanDutyPct:     99,
		PresetWatts:    3550,
		CapturedAt:     now,
	})
	w := agg.Snapshot().Workers[0]
	if w.RateIndicator != "tuning" {
		t.Fatalf("expected tuning indicator during auto-tuning, got %q (%+v)", w.RateIndicator, w)
	}
	if w.EfficiencyJTH != 21.03 || w.VoltageMV != 13746 || w.FreqMHz != 505 || w.FanDutyPct != 99 || w.PresetWatts != 3550 {
		t.Fatalf("Vnish telemetry fields did not propagate: %+v", w)
	}

	agg.RecordASICSnapshot(asicapi.Snapshot{
		Worker:     "S2101",
		HashrateHS: 200e12,
		MinerState: "initializing",
		CapturedAt: now,
	})
	if w := agg.Snapshot().Workers[0]; w.RateIndicator != "tuning" {
		t.Fatalf("expected tuning indicator during initializing, got %q", w.RateIndicator)
	}

	agg.RecordASICSnapshot(asicapi.Snapshot{
		Worker:     "S2101",
		HashrateHS: 200e12,
		MinerState: "mining",
		CapturedAt: now,
	})
	if w := agg.Snapshot().Workers[0]; w.RateIndicator != "warn" {
		t.Fatalf("expected warn indicator once mining with large deficit, got %q", w.RateIndicator)
	}
}

func TestFirmwareChangeResetsWorkerStats(t *testing.T) {
	now := time.Unix(1766530000, 0).UTC()
	agg := NewAggregator("btc-sha256d", transport.CoinBTC, "sv1->sv2", "nrg-monster-btc-sv2")
	agg.SetClock(func() time.Time { return now })
	agg.SetBaseline(60, 5)

	var cbCalls int
	var cbWorker, cbIP, cbOld, cbNew string
	agg.SetOnFirmwareChange(func(worker, ip, oldFW, newFW string) {
		cbCalls++
		cbWorker, cbIP, cbOld, cbNew = worker, ip, oldFW, newFW
	})

	// 1. Establish bitmain_stock baseline with shares, rejects, stales, dups.
	agg.SyncSessions([]transport.DownstreamSession{{
		ID: 1, Worker: "S2101", RemoteIP: "10.10.50.143",
		ASICModel: "Antminer S21", Firmware: "bitmain_stock", UserAgent: "bmminer/2.0.0 Antminer S21",
	}})
	agg.RecordASICSnapshot(asicapi.Snapshot{
		Worker: "S2101", Endpoint: "tcp://10.10.50.143:4028",
		Vendor: "bitmain", Model: "Antminer S21", FirmwareFamily: "bitmain_stock", FirmwareString: "2.0.0",
		HashrateHS: 200e12, CapturedAt: now,
	})
	for i := 0; i < 10; i++ {
		agg.Emit(telemetry.TelemetryEvent{At: now.Add(time.Duration(i*10) * time.Second), Kind: telemetry.KindShareAck, Worker: "S2101", Accepted: true, Work: big.NewInt(200e12 * 10)})
	}
	for i := 0; i < 2; i++ {
		agg.Emit(telemetry.TelemetryEvent{At: now.Add(100 * time.Second), Kind: telemetry.KindShareAck, Worker: "S2101", Accepted: false, Reason: "stale-share"})
	}
	agg.Emit(telemetry.TelemetryEvent{At: now.Add(105 * time.Second), Kind: telemetry.KindShareDroppedStale, Worker: "S2101"})
	agg.Emit(telemetry.TelemetryEvent{At: now.Add(110 * time.Second), Kind: telemetry.KindShareDroppedDup, Worker: "S2101"})
	now = now.Add(120 * time.Second)
	pre := agg.Snapshot()
	if pre.Accepted != 10 || pre.Rejected != 2 || pre.DroppedStale != 1 || pre.DroppedDup != 1 || pre.ProxyHashrateHS <= 0 || !pre.BaselineReady {
		t.Fatalf("unexpected pre-reflash snapshot: %+v", pre)
	}
	if pre.Workers[0].Firmware != "bitmain_stock" || pre.Workers[0].FirmwareString != "2.0.0" {
		t.Fatalf("unexpected pre-reflash firmware: %+v", pre.Workers[0])
	}

	// 2. Reflash bitmain_stock -> vnish on the same worker/IP.
	now = now.Add(60 * time.Second)
	agg.RecordASICSnapshot(asicapi.Snapshot{
		Worker: "S2101", Endpoint: "tcp://10.10.50.143:4028",
		Vendor: "bitmain", Model: "Antminer S21", FirmwareFamily: "vnish", FirmwareString: "Vnish 1.3.6",
		HashrateHS: 185e12, MinerState: "auto-tuning", PresetWatts: 3550, EfficiencyJTH: 21.0,
		CapturedAt: now,
	})
	if cbCalls != 1 || cbWorker != "S2101" || cbIP != "10.10.50.143" || cbOld != "bitmain_stock" || cbNew != "vnish" {
		t.Fatalf("unexpected onFirmwareChange callback: calls=%d worker=%q ip=%q old=%q new=%q", cbCalls, cbWorker, cbIP, cbOld, cbNew)
	}
	snap := agg.Snapshot()
	if snap.Accepted != 0 || snap.Rejected != 0 || snap.DroppedStale != 0 || snap.DroppedDup != 0 || snap.ProxyHashrateHS != 0 || snap.BaselineReady {
		t.Fatalf("expected route stats reset on firmware change, got %+v", snap)
	}
	w := snap.Workers[0]
	if w.Firmware != "vnish" || w.FirmwareString != "Vnish 1.3.6" || w.MinerState != "auto-tuning" || w.PresetWatts != 3550 {
		t.Fatalf("expected immediate vnish override, got %+v", w)
	}
	if w.Accepted != 0 || w.Rejected != 0 || w.DroppedStale != 0 || w.DroppedDup != 0 || w.ProxyHashrateHS != 0 || w.UptimeSec != 0 || w.ASICReportedHS != 185e12 {
		t.Fatalf("expected clean reset with fresh ASIC rate preserved, got %+v", w)
	}

	// Stratum bmminer/2.0.0 user-agent must NOT flip vnish back to bitmain_stock.
	agg.SyncSessions([]transport.DownstreamSession{{
		ID: 2, Worker: "S2101", RemoteIP: "10.10.50.143",
		ASICModel: "Antminer S21", Firmware: "bitmain_stock", UserAgent: "bmminer/2.0.0 Antminer S21",
	}})
	agg.Emit(telemetry.TelemetryEvent{At: now.Add(5 * time.Second), Kind: telemetry.KindShareAck, Worker: "S2101", Accepted: true, Work: big.NewInt(1e12)})
	agg.Emit(telemetry.TelemetryEvent{At: now.Add(10 * time.Second), Kind: telemetry.KindShareAck, Worker: "S2101", Accepted: true, Work: big.NewInt(1e12)})
	if w := agg.Snapshot().Workers[0]; w.Firmware != "vnish" || w.Accepted != 2 {
		t.Fatalf("Stratum UA must not clobber asic_api-confirmed vnish: %+v", w)
	}

	// 3. Reflash vnish -> bitmain_stock resets again and clears Vnish-only fields.
	now = now.Add(120 * time.Second)
	agg.RecordASICSnapshot(asicapi.Snapshot{
		Worker: "S2101", Endpoint: "tcp://10.10.50.143:4028",
		Vendor: "bitmain", Model: "Antminer S21", FirmwareFamily: "bitmain_stock", FirmwareString: "2.0.0",
		HashrateHS: 200e12, CapturedAt: now,
	})
	w = agg.Snapshot().Workers[0]
	if w.Firmware != "bitmain_stock" || w.FirmwareString != "2.0.0" || w.MinerState != "" || w.PresetWatts != 0 || w.EfficiencyJTH != 0 {
		t.Fatalf("expected clean revert to bitmain_stock with Vnish fields cleared, got %+v", w)
	}
	if w.Accepted != 0 || w.ProxyHashrateHS != 0 || w.UptimeSec != 0 || w.ASICReportedHS != 200e12 {
		t.Fatalf("expected reset stats after vnish->bitmain_stock, got %+v", w)
	}

	// 4. unknown -> detected must NOT reset prior shares.
	agg.SyncSessions([]transport.DownstreamSession{{
		ID: 3, Worker: "nano3", RemoteIP: "10.10.50.144",
		ASICModel: "unknown", Firmware: "unknown", UserAgent: "cgminer/4.11.1",
	}})
	for i := 0; i < 5; i++ {
		agg.Emit(telemetry.TelemetryEvent{At: now.Add(time.Duration(i) * time.Second), Kind: telemetry.KindShareAck, Worker: "nano3", Accepted: true, Work: big.NewInt(4e12)})
	}
	agg.RecordASICSnapshot(asicapi.Snapshot{
		Worker: "nano3", Endpoint: "tcp://10.10.50.144:4028",
		Vendor: "canaan", Model: "Canaan Avalon Nano 3", FirmwareFamily: "avalon_stock", FirmwareString: "nano3-24081201",
		HashrateHS: 4.1e12, CapturedAt: now.Add(10 * time.Second),
	})
	for _, wk := range agg.Snapshot().Workers {
		if wk.Worker == "nano3" && (wk.Accepted != 5 || wk.Firmware != "avalon_stock") {
			t.Fatalf("unknown->detected must preserve prior shares, got %+v", wk)
		}
	}
}

func TestSteadyStateObservedDevFee(t *testing.T) {
	base := time.Unix(1766530000, 0).UTC()
	now := base
	agg := NewAggregator("btc-sha256d", transport.CoinBTC, "sv1->sv2", "nrg-monster-btc-sv2")
	agg.SetClock(func() time.Time { return now })

	rep := 1.77
	// 1. Auto-tuning window (20m, 60 shares) must NOT populate ObservedDevFeePct.
	agg.RecordASICSnapshot(asicapi.Snapshot{
		Worker: "S2101", Endpoint: "tcp://10.10.50.143:4028",
		Vendor: "bitmain", Model: "Antminer S21", FirmwareFamily: "vnish", FirmwareString: "Vnish 1.3.6",
		HashrateHS: 200e12, MinerState: "auto-tuning", ReportedDevFeePct: &rep, CapturedAt: now,
	})
	for i := 0; i < 60; i++ {
		at := base.Add(time.Duration(i*20) * time.Second)
		agg.Emit(telemetry.TelemetryEvent{At: at, Kind: telemetry.KindShareAck, Worker: "S2101", Accepted: true, Work: big.NewInt(1e12)})
	}
	now = base.Add(20 * time.Minute)
	w := agg.Snapshot().Workers[0]
	if w.ReportedDevFeePct == nil || *w.ReportedDevFeePct != 1.77 {
		t.Fatalf("expected reported_devfee_pct 1.77, got %v", w.ReportedDevFeePct)
	}
	if w.ObservedDevFeePct != nil || w.ObservedDevFeeSec != 0 {
		t.Fatalf("expected no observed devfee during auto-tuning, got pct=%v sec=%d", w.ObservedDevFeePct, w.ObservedDevFeeSec)
	}

	// 2. Switch to steady-state "mining": 49 shares over 15m -> still warming up.
	steadyBase := now
	agg.RecordASICSnapshot(asicapi.Snapshot{
		Worker: "S2101", Endpoint: "tcp://10.10.50.143:4028",
		Vendor: "bitmain", Model: "Antminer S21", FirmwareFamily: "vnish", FirmwareString: "Vnish 1.3.6",
		HashrateHS: 200e12, MinerState: "mining", ReportedDevFeePct: &rep, CapturedAt: steadyBase,
	})
	// Total target steady work over 900s at 200 TH/s * 0.982 (1.80% fee) = 176,760 TH.
	// Emit 49 shares of 3,535.2 TH each (= 173,224.8 TH), then 50th share of 3,535.2 TH.
	perShare := new(big.Int).SetInt64(3_535_200_000_000_000)
	for i := 0; i < 49; i++ {
		agg.Emit(telemetry.TelemetryEvent{At: steadyBase.Add(time.Duration(i*15) * time.Second), Kind: telemetry.KindShareAck, Worker: "S2101", Accepted: true, Work: perShare})
	}
	now = steadyBase.Add(900 * time.Second)
	if w = agg.Snapshot().Workers[0]; w.ObservedDevFeePct != nil || w.ObservedDevFeeSec != 900 {
		t.Fatalf("expected observed devfee nil at 49 shares / 900s, got pct=%v sec=%d", w.ObservedDevFeePct, w.ObservedDevFeeSec)
	}

	// 50th share completes >= 900s & >= 50 shares -> ObservedDevFeePct == 1.80.
	agg.Emit(telemetry.TelemetryEvent{At: now, Kind: telemetry.KindShareAck, Worker: "S2101", Accepted: true, Work: perShare})
	w = agg.Snapshot().Workers[0]
	if w.ObservedDevFeePct == nil || *w.ObservedDevFeePct != 1.8 {
		t.Fatalf("expected observed_devfee_pct 1.80, got %v", w.ObservedDevFeePct)
	}
	if w.ReportedDevFeePct == nil || *w.ReportedDevFeePct != 1.77 {
		t.Fatalf("expected reported_devfee_pct 1.77 alongside observed, got %v", w.ReportedDevFeePct)
	}

	// 3. Lucky shares (> 100% of board HR) stay signed (not clamped to 0%).
	// Add extra 4,140 TH so total steady work = 180,900 TH = 100.5% of 180,000 TH -> -0.50%.
	agg.Emit(telemetry.TelemetryEvent{At: now, Kind: telemetry.KindShareAck, Worker: "S2101", Accepted: true, Work: big.NewInt(4_140_000_000_000_000)})
	w = agg.Snapshot().Workers[0]
	if w.ObservedDevFeePct == nil || *w.ObservedDevFeePct != -0.5 {
		t.Fatalf("expected signed negative observed_devfee_pct -0.50, got %v", w.ObservedDevFeePct)
	}

	// 4. In-place firmware change resets ReportedDevFeePct, ObservedDevFeePct, and ObservedDevFeeSec.
	now = now.Add(60 * time.Second)
	agg.RecordASICSnapshot(asicapi.Snapshot{
		Worker: "S2101", Endpoint: "tcp://10.10.50.143:4028",
		Vendor: "bitmain", Model: "Antminer S21", FirmwareFamily: "bitmain_stock", FirmwareString: "2.0.0",
		HashrateHS: 200e12, CapturedAt: now,
	})
	w = agg.Snapshot().Workers[0]
	if w.ReportedDevFeePct != nil || w.ObservedDevFeePct != nil || w.ObservedDevFeeSec != 0 {
		t.Fatalf("expected DevFee fields reset on firmware change, got rep=%v obs=%v sec=%d", w.ReportedDevFeePct, w.ObservedDevFeePct, w.ObservedDevFeeSec)
	}
}
