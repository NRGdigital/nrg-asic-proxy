package audit

import (
	"bytes"
	"fmt"
	"math/big"
	"strings"
	"testing"
	"time"

	"github.com/NRGdigital/nrg-asic-proxy/internal/asicapi"
	"github.com/NRGdigital/nrg-asic-proxy/internal/telemetry"
	"github.com/NRGdigital/nrg-asic-proxy/internal/transport"
)

func buildFleet(t *testing.T, a *Aggregator) *Receipt {
	t.Helper()
	r, err := a.BuildReceipt(ReceiptParams{
		ProxyVersion: "0.3.0", SetupMode: "server", ProtocolMode: "sv1->sv1",
		UpstreamProtocol: "sv1", UpstreamMode: "aggregate", PoolSlug: "nrg-monster-solo",
		Wallet: "private-wallet", Capabilities: ReceiptCapabilities{Aggregation: true},
	})
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func TestFleetReceipt(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second).Add(-time.Hour)
	a := NewAggregator("btc-sha256d", transport.CoinBTC, "sv1->sv1", "nrg-monster-solo")
	a.SetClock(func() time.Time { return now })
	const model = "Antminer S19 XP"
	const agent = model + "/Sat Feb  8 02:01:37 CST 2025"
	var sessions []transport.DownstreamSession
	for i := range 61 {
		sessions = append(sessions, transport.DownstreamSession{
			Worker: fmt.Sprintf("private-wallet.rig%02d", i), RemoteIP: fmt.Sprintf("10.0.0.%d", i+1),
			ASICModel: model, Firmware: "bitmain_stock", UserAgent: agent,
		})
	}
	a.SyncSessions(sessions)
	// Different device rates and unequal poll counts exclude mean * worker_count.
	var fleet int64
	for i, s := range sessions {
		hs := int64(50+i%11) * 1e12
		fleet += hs
		for j := range 100 {
			at := now.Add(time.Duration(j) * 36 * time.Second)
			a.Emit(telemetry.TelemetryEvent{At: at, Worker: s.Worker, Kind: telemetry.KindShareSubmitted})
			a.Emit(telemetry.TelemetryEvent{At: at, Worker: s.Worker, Kind: telemetry.KindShareForwarded})
			a.Emit(telemetry.TelemetryEvent{At: at, Worker: s.Worker, Kind: telemetry.KindShareAck, Accepted: true, Work: big.NewInt(hs * 36)})
		}
		n := 104
		if i < 37 {
			n++
		}
		for j := range n {
			v := hs
			if j == 0 {
				v -= 1e12
			}
			if j == 1 {
				v += 1e12
			}
			a.RecordASICSnapshot(asicapi.Snapshot{Worker: s.Worker, Endpoint: "tcp://" + s.RemoteIP + ":4028",
				Model: "unknown", Vendor: "unknown", FirmwareFamily: "unknown", HashrateHS: float64(v), CapturedAt: now.Add(time.Duration(j) * 30 * time.Second)})
		}
	}
	now = now.Add(time.Hour)
	r := buildFleet(t, a)
	if r.WorkerCount != 61 || !r.Capabilities.MultiWorker || !r.Capabilities.ASICAPI || r.Hashrate.ASICAPISamples != 6381 {
		t.Fatalf("workers=%d caps=%+v rates=%+v", r.WorkerCount, r.Capabilities, r.Hashrate)
	}
	h := r.ASIC
	if h.Model != model || h.ModelSource != "user_agent" || h.Vendor != "bitmain" || h.FirmwareFamily != "bitmain_stock" || h.UserAgent != agent || h.FirmwareString != "Sat Feb  8 02:01:37 CST 2025" || len(h.WalletHashPrefix) != 12 {
		t.Fatalf("hardware: %+v", h)
	}
	f := r.HiddenFee
	want := float64(fleet)
	if r.Hashrate.ASICReportedHS == nil || *r.Hashrate.ASICReportedHS != want || r.Hashrate.ProxyVerifiedHS != want || f == nil || f.ASICReportedHS != want || f.ProxyVerifiedHS != want || f.Ratio != 1 || f.CILow != round4(r.Hashrate.CILowHS/want) || f.CIHigh != round4(r.Hashrate.CIHighHS/want) || f.Verdict != "ok" {
		t.Fatalf("want %v H/s on both sides, got %+v %+v", want, r.Hashrate, f)
	}
	raw, err := MarshalPretty(r)
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{"private-wallet", "rig00", "10.0.0."} {
		if bytes.Contains(raw, []byte(secret)) {
			t.Fatal("leaked", secret)
		}
	}
	if _, _, ok, err := VerifyReceiptSHA256(raw); err != nil || !ok {
		t.Fatalf("digest mismatch: %v", err)
	}
	tampered := bytes.Replace(raw, []byte(model), []byte("Antminer S21"), 1)
	if _, _, ok, err := VerifyReceiptSHA256(tampered); err != nil || ok {
		t.Fatal("tampered metadata passed digest verification")
	}
	t.Logf("sample receipt:\n%s", raw)
}

func TestFleetMetadataSelectionAndPrivacy(t *testing.T) {
	a := NewAggregator("btc", transport.CoinBTC, "sv1->sv1", "solo")
	sessions := []transport.DownstreamSession{
		{Worker: "private-wallet.secret", ASICModel: "Antminer S19 XP", Firmware: "bitmain_stock", UserAgent: "Antminer S19 XP/private-wallet.secret@10.0.1.7"},
		{Worker: "second", UserAgent: "Antminer S19 XP/1.2.3"},
		{Worker: "third", ASICModel: "Whatsminer M60S", Firmware: "whatsminer_stock"},
	}
	a.SyncSessions(sessions)
	a.RecordASICSnapshot(asicapi.Snapshot{Worker: "private-wallet.secret", FirmwareString: "10.0.1.7"})
	for range 10 {
		a.RecordASICSnapshot(asicapi.Snapshot{Worker: "third", Model: "Whatsminer M60S", Vendor: "microbt", FirmwareFamily: "whatsminer_stock", FirmwareString: "20240901.15.Rel"})
	}
	r := buildFleet(t, a)
	if r.ASIC.Model != "Antminer S19 XP" || r.ASIC.ModelCounts["Antminer S19 XP"] != 2 || r.ASIC.ModelCounts["Whatsminer M60S"] != 1 || r.ASIC.Vendor != "bitmain" || r.ASIC.FirmwareString != "1.2.3" {
		t.Fatalf("wrong dominant model or firmware: %+v", r.ASIC)
	}
	raw, err := MarshalPretty(r)
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range []string{"private-wallet", "secret", "10.0.1.7"} {
		if strings.Contains(string(raw), s) {
			t.Fatal("unexpected field", s)
		}
	}
	if strings.Contains(r.ASIC.FirmwareString, "20240901.15.Rel") {
		t.Fatalf("non-dominant model firmware leaked into top-level ASIC: %+v", r.ASIC)
	}
	a.SyncSessions(sessions[2:])
	h := buildFleet(t, a).ASIC
	if h.Model != "Whatsminer M60S" || h.ModelSource != "asic_api" || h.FirmwareString != "20240901.15.Rel" {
		t.Fatalf("stale session vote: %+v", h)
	}
}

func TestFleetAPICoverage(t *testing.T) {
	now := time.Unix(1000, 0).UTC()
	a := NewAggregator("btc", transport.CoinBTC, "sv1->sv1", "solo")
	a.SetClock(func() time.Time { return now })
	if buildFleet(t, a).Capabilities.ASICAPI {
		t.Fatal("idle route reported API activity")
	}
	a.SyncSessions([]transport.DownstreamSession{{Worker: "a", RemoteIP: "10.0.0.1"}, {Worker: "b", RemoteIP: "10.0.0.2"}})
	a.SetProbeStatus("", "a", "pending")
	if !buildFleet(t, a).Capabilities.ASICAPI {
		t.Fatal("polling without samples was ignored")
	}
	for _, w := range []string{"a", "b"} {
		a.Emit(telemetry.TelemetryEvent{Worker: w, Kind: telemetry.KindShareAck, Accepted: true, Work: big.NewInt(10e12 * 600)})
	}
	a.RecordASICSnapshot(asicapi.Snapshot{Worker: "alias", Endpoint: "tcp://10.0.0.1:4028", HashrateHS: 9e12})
	a.RecordASICSnapshot(asicapi.Snapshot{Worker: "a", Endpoint: "10.0.0.1:4028", HashrateHS: 11e12})
	now = now.Add(10 * time.Minute)
	r := buildFleet(t, a)
	if r.WorkerCount != 2 || r.Hashrate.ASICReportedHS != nil || r.HiddenFee != nil {
		t.Fatalf("incomplete coverage: %+v", r)
	}
	// Fresh steady interval with full 2/2 API coverage emits gated HiddenFee & ObservedDevFeePct.
	for _, w := range []string{"a", "b"} {
		a.Emit(telemetry.TelemetryEvent{Worker: w, Kind: telemetry.KindShareAck, Accepted: true, Work: big.NewInt(10e12 * 600)})
	}
	a.RecordASICSnapshot(asicapi.Snapshot{Worker: "a", Endpoint: "10.0.0.1:4028", HashrateHS: 10e12})
	a.RecordASICSnapshot(asicapi.Snapshot{Worker: "b", Endpoint: "tcp://10.0.0.2:4028", HashrateHS: 15e12})
	now = now.Add(10 * time.Minute)
	r = buildFleet(t, a)
	if r.HiddenFee == nil || r.HiddenFee.Ratio != 0.8 || r.HiddenFee.ASICReportedHS != 25e12 {
		t.Fatalf("real mismatch masked: %+v", r.HiddenFee)
	}
	if len(r.Models) != 1 || r.Models[0].ObservedDevFeePct == nil || *r.Models[0].ObservedDevFeePct != 20 {
		t.Fatalf("expected observed_devfee_pct=20 on full coverage: %+v", r.Models)
	}
}

func TestAPISampleAloneEnablesCapability(t *testing.T) {
	a := NewAggregator("btc", transport.CoinBTC, "sv1->sv1", "solo")
	a.RecordASICSnapshot(asicapi.Snapshot{Worker: "single", Model: "Antminer S19 XP", Vendor: "bitmain", FirmwareFamily: "bitmain_stock", FirmwareString: "2.0.0", HashrateHS: 60e12})
	a.SyncSessions([]transport.DownstreamSession{{Worker: "single", ASICModel: "Antminer", UserAgent: "bmminer/2.0.0 private-wallet.secret"}})
	r := buildFleet(t, a)
	if !r.Capabilities.ASICAPI || r.Hashrate.ASICAPISamples != 1 || r.ASIC.ModelSource != "asic_api" || r.ASIC.Model != "Antminer S19 XP" || r.ASIC.UserAgent != "bmminer/2.0.0" || r.ASIC.FirmwareString != "2.0.0" {
		t.Fatalf("missing API metadata: %+v", r)
	}
}
