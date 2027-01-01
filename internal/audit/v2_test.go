package audit

import (
	"bytes"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/NRGdigital/nrg-asic-proxy/internal/asicapi"
	"github.com/NRGdigital/nrg-asic-proxy/internal/telemetry"
	"github.com/NRGdigital/nrg-asic-proxy/internal/transport"
)

func TestProxyHashPrefixPersistenceAndAdoptWalletFallback(t *testing.T) {
	dir := t.TempDir()
	first, err := LoadOrCreateProxyHashPrefix(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(first) != 12 {
		t.Fatalf("expected 12-char hex prefix, got %q", first)
	}
	second, err := LoadOrCreateProxyHashPrefix(dir)
	if err != nil {
		t.Fatal(err)
	}
	if first != second {
		t.Fatalf("proxy_hash_prefix did not persist: %q vs %q", first, second)
	}
	rawUUID, err := os.ReadFile(filepath.Join(dir, proxyInstanceIDFilename))
	if err != nil {
		t.Fatal(err)
	}

	a := NewAggregator("btc-sha256d", transport.CoinBTC, "sv1->sv2", "nrg-monster-datum-sv2")
	a.SetProxyHashPrefix(first)
	const adoptWallet = "bc1qadoptedexamplewallet9876543210"
	a.SyncSessions([]transport.DownstreamSession{
		{Worker: adoptWallet + ".S2101", RemoteIP: "10.0.0.5", ASICModel: "Antminer S21", Firmware: "vnish"},
	})
	rec, err := a.BuildReceipt(ReceiptParams{
		ProxyVersion:     "0.4.2-pro",
		SetupMode:        "server",
		ProtocolMode:     "sv1->sv2",
		UpstreamProtocol: "sv2",
		UpstreamMode:     "sv2-per-asic",
		PoolSlug:         "nrg-monster-datum-sv2",
		Wallet:           "", // Adopt from ASIC
	})
	if err != nil {
		t.Fatal(err)
	}
	if rec.SchemaVersion != SchemaVersionV2 {
		t.Fatalf("schema=%q want %q", rec.SchemaVersion, SchemaVersionV2)
	}
	if rec.ProxyHashPrefix != first {
		t.Fatalf("proxy_hash_prefix=%q want %q", rec.ProxyHashPrefix, first)
	}
	wantWalletHash := HashPrefix12(adoptWallet)
	if rec.ASIC.WalletHashPrefix != wantWalletHash {
		t.Fatalf("wallet_hash_prefix=%q want %q", rec.ASIC.WalletHashPrefix, wantWalletHash)
	}
	raw, err := MarshalPretty(rec)
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{adoptWallet, "S2101", "10.0.0.5", string(bytes.TrimSpace(rawUUID))} {
		if bytes.Contains(raw, []byte(secret)) {
			t.Fatalf("receipt leaked sensitive identifier %q", secret)
		}
	}
	if _, _, ok, err := VerifyReceiptSHA256(raw); err != nil || !ok {
		t.Fatalf("v2 canonical SHA-256 verification failed: ok=%v err=%v", ok, err)
	}
}

func TestMixedFleetPerModelSplittingAndIntervalDeltas(t *testing.T) {
	now := time.Unix(1798800000, 0).UTC()
	a := NewAggregator("btc-sha256d", transport.CoinBTC, "sv1->sv2", "nrg-monster-datum-sv2")
	a.SetClock(func() time.Time { return now })
	a.SetProxyHashPrefix("112233445566")

	sessions := []transport.DownstreamSession{
		{Worker: "w.nano1", RemoteIP: "10.0.0.1", ASICModel: "Canaan Avalon Nano 3", Firmware: "avalon_stock"},
		{Worker: "w.nano2", RemoteIP: "10.0.0.2", ASICModel: "Canaan Avalon Nano 3", Firmware: "avalon_stock"},
		{Worker: "w.nano3", RemoteIP: "10.0.0.3", ASICModel: "Avalon Nano 3", Firmware: "avalon_stock"},
		{Worker: "w.q1", RemoteIP: "10.0.0.4", ASICModel: "Avalon Q", Firmware: "avalon_stock"},
		{Worker: "w.s21", RemoteIP: "10.0.0.5", ASICModel: "Antminer S21", Firmware: "vnish"},
	}
	a.SyncSessions(sessions)

	advFee := 1.8
	// Hour 1: S21 is auto-tuning (non-steady); Nano 3s run 4 TH/s each (12 TH/s total); Q runs 90 TH/s.
	for i, wk := range []string{"w.nano1", "w.nano2", "w.nano3"} {
		ip := []string{"10.0.0.1", "10.0.0.2", "10.0.0.3"}[i]
		a.RecordASICSnapshot(asicapi.Snapshot{Worker: wk, Endpoint: "tcp://" + ip + ":4028", Model: "Canaan Avalon Nano 3", Vendor: "canaan", FirmwareFamily: "avalon_stock", FirmwareString: "nano3-25103101", HashrateHS: 4e12, MinerState: "mining"})
		a.Emit(telemetry.TelemetryEvent{Kind: telemetry.KindShareSubmitted, Worker: wk})
		a.Emit(telemetry.TelemetryEvent{Kind: telemetry.KindShareAck, Worker: wk, Accepted: true, Work: big.NewInt(4e12 * 3600)})
		a.Emit(telemetry.TelemetryEvent{Kind: telemetry.KindBytes, Worker: wk, Direction: telemetry.DirLANIn, Bytes: 1000})
		a.Emit(telemetry.TelemetryEvent{Kind: telemetry.KindBytes, Worker: wk, Direction: telemetry.DirWANOut, Bytes: 500})
	}
	a.RecordASICSnapshot(asicapi.Snapshot{Worker: "w.q1", Endpoint: "tcp://10.0.0.4:4028", Model: "Avalon Q", Vendor: "canaan", FirmwareFamily: "avalon_stock", FirmwareString: "4.11.1", HashrateHS: 90e12, MinerState: "mining"})
	a.Emit(telemetry.TelemetryEvent{Kind: telemetry.KindShareSubmitted, Worker: "w.q1"})
	a.Emit(telemetry.TelemetryEvent{Kind: telemetry.KindShareAck, Worker: "w.q1", Accepted: true, Work: big.NewInt(90e12 * 3600)})

	a.RecordASICSnapshot(asicapi.Snapshot{Worker: "w.s21", Endpoint: "tcp://10.0.0.5:4028", Model: "Antminer S21", Vendor: "bitmain", FirmwareFamily: "vnish", FirmwareString: "Vnish 1.3.6", HashrateHS: 200e12, MinerState: "auto-tuning", ReportedDevFeePct: &advFee})
	a.Emit(telemetry.TelemetryEvent{Kind: telemetry.KindShareSubmitted, Worker: "w.s21"})
	a.Emit(telemetry.TelemetryEvent{Kind: telemetry.KindShareAck, Worker: "w.s21", Accepted: true, Work: big.NewInt(100e12 * 3600)})

	now = now.Add(time.Hour)
	r1, err := a.BuildReceipt(ReceiptParams{ProxyVersion: "0.4.2-pro", SetupMode: "server", ProtocolMode: "sv1->sv2", UpstreamProtocol: "sv2", UpstreamMode: "sv2-per-asic", PoolSlug: "nrg-monster-datum-sv2"})
	if err != nil {
		t.Fatal(err)
	}
	if len(r1.Models) != 3 {
		t.Fatalf("expected 3 per-model cohorts, got %d: %+v", len(r1.Models), r1.Models)
	}
	byModel := make(map[string]ReceiptModel)
	for _, m := range r1.Models {
		byModel[m.Model] = m
	}
	nano := byModel["Canaan Avalon Nano 3"]
	if nano.WorkerCount != 3 || nano.ProxyVerifiedHS != 12e12 {
		t.Fatalf("Nano 3 cohort contaminated: %+v", nano)
	}
	if r1.ASIC.Model != "Canaan Avalon Nano 3" || r1.Hashrate.ProxyVerifiedHS != 12e12 {
		t.Fatalf("top-level dominant model should not carry mixed-fleet rate: model=%s hs=%v", r1.ASIC.Model, r1.Hashrate.ProxyVerifiedHS)
	}
	s21 := byModel["Antminer S21"]
	if s21.SteadyState || s21.ObservedDevFeePct != nil || s21.HiddenFee != nil {
		t.Fatalf("auto-tuning S21 must be steady_state=false with nil observed devfee: %+v", s21)
	}
	if s21.AdvertisedDevFeePct == nil || *s21.AdvertisedDevFeePct != 1.8 {
		t.Fatalf("expected advertised_devfee_pct=1.8 preserved during tuning: %+v", s21)
	}

	// Transition S21 to mining, flush transition interval (hour 2), then measure clean steady hour 3.
	a.RecordASICSnapshot(asicapi.Snapshot{Worker: "w.s21", Endpoint: "tcp://10.0.0.5:4028", HashrateHS: 200e12, MinerState: "mining", ReportedDevFeePct: &advFee})
	now = now.Add(time.Hour)
	if _, err := a.BuildReceipt(ReceiptParams{ProxyVersion: "0.4.2-pro", SetupMode: "server", ProtocolMode: "sv1->sv2", UpstreamProtocol: "sv2", UpstreamMode: "sv2-per-asic", PoolSlug: "nrg-monster-datum-sv2"}); err != nil {
		t.Fatal(err)
	}

	// Hour 3: S21 hashes steadily at 196.4 TH/s vs 200 TH/s reported (1.8% observed devfee), only 1 share delta.
	a.RecordASICSnapshot(asicapi.Snapshot{Worker: "w.s21", Endpoint: "tcp://10.0.0.5:4028", HashrateHS: 200e12, MinerState: "mining", ReportedDevFeePct: &advFee})
	a.Emit(telemetry.TelemetryEvent{Kind: telemetry.KindShareSubmitted, Worker: "w.s21"})
	a.Emit(telemetry.TelemetryEvent{Kind: telemetry.KindShareAck, Worker: "w.s21", Accepted: true, Work: big.NewInt(196.4e12 * 3600)})
	now = now.Add(time.Hour)
	r3, err := a.BuildReceipt(ReceiptParams{ProxyVersion: "0.4.2-pro", SetupMode: "server", ProtocolMode: "sv1->sv2", UpstreamProtocol: "sv2", UpstreamMode: "sv2-per-asic", PoolSlug: "nrg-monster-datum-sv2"})
	if err != nil {
		t.Fatal(err)
	}
	if r3.Interval.DeltaSharesAccepted != 1 || r3.Interval.IntervalSec != 3600 {
		t.Fatalf("expected clean hour-3 interval deltas (accepted=1, sec=3600), got %+v", r3.Interval)
	}
	for _, m := range r3.Models {
		if m.Model == "Antminer S21" {
			if !m.SteadyState || m.ObservedDevFeePct == nil || *m.ObservedDevFeePct != 1.8 {
				t.Fatalf("expected steady S21 observed_devfee_pct=1.8, got %+v", m)
			}
			if m.DeltaSharesAccepted != 1 || m.ProxyVerifiedHS != 196.4e12 {
				t.Fatalf("interval delta skewed by earlier warm-up hours: %+v", m)
			}
		}
	}
}

func TestDevFeeLargeFleetMatchedSubset(t *testing.T) {
	now := time.Unix(1798800000, 0).UTC()
	a := NewAggregator("btc-sha256d", transport.CoinBTC, "sv1->sv1", "test")
	a.SetClock(func() time.Time { return now })
	var sessions []transport.DownstreamSession
	for i := 0; i < 57; i++ {
		sessions = append(sessions, transport.DownstreamSession{
			Worker: fmt.Sprintf("w.s%d", i), RemoteIP: fmt.Sprintf("10.0.0.%d", i+1),
			ASICModel: "Antminer S19 XP", Firmware: "vnish",
		})
	}
	a.SyncSessions(sessions)
	zero := 0.0
	for i, s := range sessions {
		hs := int64(137.2e12) // 2% below the 140 TH/s ASIC report.
		if i < 55 {
			a.RecordASICSnapshot(asicapi.Snapshot{
				Worker: s.Worker, Endpoint: "tcp://" + s.RemoteIP + ":4028",
				HashrateHS: 140e12, MinerState: "mining", ReportedDevFeePct: &zero,
			})
		} else {
			// Uncovered workers have no mining state and deliberately skew fleet work.
			hs = 1e15
		}
		a.Emit(telemetry.TelemetryEvent{Kind: telemetry.KindShareAck, Worker: s.Worker, Accepted: true, Work: big.NewInt(hs * 3600)})
	}
	now = now.Add(time.Hour)
	rec, err := a.BuildReceipt(ReceiptParams{ProxyVersion: "0.3.4", FirmwareFamily: "vnish"})
	if err != nil {
		t.Fatal(err)
	}
	if len(rec.Models) != 1 {
		t.Fatalf("expected one model cohort, got %+v", rec.Models)
	}
	m := rec.Models[0]
	if !m.SteadyState || m.WorkerCount != 57 || m.ASICAPICoveredWorkers != 55 {
		t.Fatalf("unexpected coverage/steady state: %+v", m)
	}
	if m.ObservedDevFeePct == nil || *m.ObservedDevFeePct != 2 || m.HiddenFeePct == nil || *m.HiddenFeePct != 2 {
		t.Fatalf("expected matched-subset fee of 2%%: %+v", m)
	}
	if m.ASICReportedHS == nil || *m.ASICReportedHS != 55*140e12 || m.HiddenFee == nil || m.HiddenFee.ProxyVerifiedHS != 55*137.2e12 || m.HiddenFee.Ratio != 0.98 {
		t.Fatalf("DevFee rates must use only the 55 covered miners: %+v", m)
	}
	low, high := poissonCI95(55*137.2e12, 55)
	if m.HiddenFee.CILow != round4(low/(55*140e12)) || m.HiddenFee.CIHigh != round4(high/(55*140e12)) {
		t.Fatalf("confidence interval includes uncovered shares: %+v", m.HiddenFee)
	}
	if m.ProxyVerifiedHS != 55*137.2e12+2*1e15 {
		t.Fatalf("fleet total must retain uncovered work: %v", m.ProxyVerifiedHS)
	}
	if m.AdvertisedDevFeePct != nil {
		t.Fatalf("zero advertised devfee must remain nil: %v", *m.AdvertisedDevFeePct)
	}
}

func TestDevFeeGatingPartialAPICoverage(t *testing.T) {
	now := time.Unix(1798800000, 0).UTC()
	a := NewAggregator("btc-sha256d", transport.CoinBTC, "sv1->sv2", "nrg-monster-datum-sv2")
	a.SetClock(func() time.Time { return now })
	a.SyncSessions([]transport.DownstreamSession{
		{Worker: "w.s1", RemoteIP: "10.0.0.1", ASICModel: "Antminer S21", Firmware: "vnish", UserAgent: "vnish/1.3.6"},
		{Worker: "w.s2", RemoteIP: "10.0.0.2", ASICModel: "Antminer S21", Firmware: "vnish", UserAgent: "vnish/1.3.6"},
	})
	// Only worker 1 has :4028 API coverage; worker 2 does not.
	a.RecordASICSnapshot(asicapi.Snapshot{Worker: "w.s1", Endpoint: "tcp://10.0.0.1:4028", Model: "Antminer S21", Vendor: "bitmain", FirmwareFamily: "vnish", FirmwareString: "1.3.6", HashrateHS: 200e12, MinerState: "mining"})
	a.Emit(telemetry.TelemetryEvent{Kind: telemetry.KindShareAck, Worker: "w.s1", Accepted: true, Work: big.NewInt(200e12 * 3600)})
	a.Emit(telemetry.TelemetryEvent{Kind: telemetry.KindShareAck, Worker: "w.s2", Accepted: true, Work: big.NewInt(200e12 * 3600)})
	now = now.Add(time.Hour)
	rec, err := a.BuildReceipt(ReceiptParams{ProxyVersion: "0.4.2-pro", SetupMode: "server", ProtocolMode: "sv1->sv2", UpstreamProtocol: "sv2", UpstreamMode: "sv2-per-asic", PoolSlug: "nrg-monster-datum-sv2"})
	if err != nil {
		t.Fatal(err)
	}
	if len(rec.Models) != 1 {
		t.Fatalf("expected 1 cohort, got %d", len(rec.Models))
	}
	m := rec.Models[0]
	if m.SteadyState || m.WorkerCount != 2 || m.ASICAPICoveredWorkers != 1 {
		t.Fatalf("unexpected coverage state: %+v", m)
	}
	if m.ASICReportedHS != nil || m.ObservedDevFeePct != nil || m.HiddenFeePct != nil || m.HiddenFee != nil {
		t.Fatalf("partial API coverage must suppress observed devfee / hidden_fee: %+v", m)
	}
}
