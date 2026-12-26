package e2e_test

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"math/big"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/NRGdigital/nrg-asic-proxy/internal/asicapi"
	"github.com/NRGdigital/nrg-asic-proxy/internal/audit"
	"github.com/NRGdigital/nrg-asic-proxy/internal/config"
	"github.com/NRGdigital/nrg-asic-proxy/internal/router"
	"github.com/NRGdigital/nrg-asic-proxy/internal/sv1"
	"github.com/NRGdigital/nrg-asic-proxy/internal/sv1/sv1test"
	"github.com/NRGdigital/nrg-asic-proxy/internal/sv2"
	"github.com/NRGdigital/nrg-asic-proxy/internal/sv2/sv2test"
	"github.com/NRGdigital/nrg-asic-proxy/internal/telemetry"
	"github.com/NRGdigital/nrg-asic-proxy/internal/transport"
	"github.com/NRGdigital/nrg-asic-proxy/internal/zec"
	"github.com/NRGdigital/nrg-asic-proxy/internal/zec/zectest"
)

func rpcCall(t *testing.T, conn net.Conn, r *bufio.Reader, id int, method string, params any) map[string]any {
	t.Helper()
	b, _ := json.Marshal(map[string]any{"id": id, "method": method, "params": params})
	if _, err := conn.Write(append(b, '\n')); err != nil {
		t.Fatalf("write %s: %v", method, err)
	}
	for {
		line, err := r.ReadBytes('\n')
		if err != nil {
			t.Fatalf("read %s: %v", method, err)
		}
		var msg map[string]any
		if json.Unmarshal(line, &msg) == nil && msg["id"] != nil {
			return msg
		}
	}
}

func TestE2E_BTC_SV1ToSV2Pipeline(t *testing.T) {
	pool, err := sv2test.New(sv2test.Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()

	agg := audit.NewAggregator("btc-sv2", transport.CoinBTC, "sv1->sv2", "mock-sv2")
	up, err := sv2.NewClient(pool.URL, sv2.WithPoolSlug("mock-sv2"), sv2.WithWorker("bc1q.e2e"), sv2.WithSink(agg), sv2.WithDialer(pool.DialContext))
	if err != nil {
		t.Fatal(err)
	}
	defer up.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	sess, err := up.Connect(ctx)
	if err != nil {
		t.Fatalf("SV2 connect: %v", err)
	}

	rt := router.New(config.RouteConfig{
		ID:   "btc-sv2",
		Coin: "BTC",
		Upstreams: []config.UpstreamPoolConfig{
			{ID: "p1", URL: pool.URL, WeightPct: 100, Enabled: true},
		},
	}, "", []router.PoolTarget{{Config: config.UpstreamPoolConfig{ID: "p1", WeightPct: 100, Enabled: true}, Transport: up}})

	srv := sv1.NewServer(sv1.ServerConfig{
		RouteID:      "btc-sv2",
		PoolSlug:     "mock-sv2",
		ProtocolMode: "sv1->sv2",
		Aggregate:    true,
		Telemetry:    agg,
		OnShare: func(sctx context.Context, _ transport.DownstreamSession, s transport.Share) error {
			_, err := rt.ForwardShare(sctx, s)
			return err
		},
	})
	srv.SetUpstreamSession(sess)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = srv.Serve(ctx, ln) }()
	go func() {
		for ev := range up.Events() {
			if ev.Kind == transport.EvJob && ev.Job != nil {
				srv.BroadcastJob(ev.Job)
			}
		}
	}()

	// Push future job + SetNewPrevHash -> activates Clean:true BTC job.
	_ = pool.Send(&sv2.NewExtendedMiningJob{ChannelID: sv2test.ChannelID, JobID: 55, Version: 0x20000000, VersionRollingAllowed: true, CoinbaseTxPrefix: []byte{1}, CoinbaseTxSuffix: []byte{2}})
	_ = pool.Send(&sv2.SetNewPrevHash{ChannelID: sv2test.ChannelID, JobID: 55, MinNTime: 1700000100, NBits: 0x1d00ffff})

	conn, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	r := bufio.NewReader(conn)
	rpcCall(t, conn, r, 1, "mining.configure", []any{[]string{"version-rolling"}, map[string]any{"version-rolling.mask": "1fffe000"}})
	rpcCall(t, conn, r, 2, "mining.subscribe", []any{"BOSminer Antminer S21 Pro"})
	rpcCall(t, conn, r, 3, "mining.authorize", []any{"bc1q.e2e", "x"})

	time.Sleep(100 * time.Millisecond)
	// In sv1->sv2 mode, downstream ASIC always gets en1 (4 bytes) + en2_size=4 (8 hex chars).
	res := rpcCall(t, conn, r, 4, "mining.submit", []any{"bc1q.e2e", "55", "00000001", "6553f164", "00000042", "00002000"})
	if res["result"] != true {
		t.Fatalf("expected share accepted by proxy, got %+v", res)
	}

	deadline := time.After(3 * time.Second)
	for {
		if agg.Snapshot().Accepted >= 1 {
			break
		}
		select {
		case <-deadline:
			t.Fatalf("timeout waiting for SV2 share ack: %+v", agg.Snapshot())
		default:
			time.Sleep(25 * time.Millisecond)
		}
	}
	if up.Stats().BytesIn == 0 || up.Stats().BytesOut == 0 {
		t.Fatalf("expected non-zero SV2 wire stats: %+v", up.Stats())
	}
}

func TestE2E_BTC_SV1ToSV1Pipeline(t *testing.T) {
	pool, err := sv1test.Start([]byte{0x11, 0x22, 0x33, 0x44}, 4, 0x1fffe000)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()

	agg := audit.NewAggregator("btc-sv1", transport.CoinBTC, "sv1->sv1", "mock-sv1")
	up := sv1.NewClient(pool.Addr(), sv1.WithClientRouteID("btc-sv1"), sv1.WithClientPoolSlug("mock-sv1"), sv1.WithClientCredentials("bc1q.w", "x"), sv1.WithClientTelemetry(agg))
	defer up.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	sess, err := up.Connect(ctx)
	if err != nil {
		t.Fatal(err)
	}
	srv := sv1.NewServer(sv1.ServerConfig{
		RouteID:      "btc-sv1",
		PoolSlug:     "mock-sv1",
		ProtocolMode: "sv1->sv1",
		Telemetry:    agg,
		OnShare: func(sctx context.Context, _ transport.DownstreamSession, s transport.Share) error {
			return up.Submit(sctx, s)
		},
	})
	srv.SetUpstreamSession(sess)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = srv.Serve(ctx, ln) }()
	go func() {
		for ev := range up.Events() {
			if ev.Kind == transport.EvJob && ev.Job != nil {
				srv.BroadcastJob(ev.Job)
			}
		}
	}()

	pool.BroadcastJob("j1", &transport.BTCJob{Version: 0x20000000, NBits: 0x1d00ffff, NTime: 1700000000, CoinbasePrefix: []byte{1}, CoinbaseSuffix: []byte{2}}, true)
	time.Sleep(100 * time.Millisecond)

	conn, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	r := bufio.NewReader(conn)
	rpcCall(t, conn, r, 1, "mining.subscribe", []any{"cgminer/4.11.1 Avalon Nano 3"})
	rpcCall(t, conn, r, 2, "mining.authorize", []any{"bc1q.w", "x"})
	if rpcCall(t, conn, r, 3, "mining.submit", []any{"bc1q.w", "j1", "00000001", "6553f100", "00000007"})["result"] != true {
		t.Fatal("share submit failed")
	}
	time.Sleep(150 * time.Millisecond)
	if agg.Snapshot().Accepted != 1 {
		t.Fatalf("expected 1 accepted share, got %+v", agg.Snapshot())
	}
}

func TestE2E_ZEC_ZIP301Pipeline(t *testing.T) {
	pool := zectest.NewPool(zectest.PoolOptions{Nonce1: []byte{1, 2}, Resume: true})
	defer pool.Close()

	srv, err := zec.NewZIP301Server("stratum+tcp://mock.test:3337", zec.WithDialContext(pool.DialContext))
	if err != nil {
		t.Fatal(err)
	}
	lan := zectest.NewListener()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	go func() { _ = srv.Serve(ctx, lan) }()

	m, err := lan.Dial(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	_, prefix, err := m.Subscribe("Antminer Z15 Pro", "")
	if err != nil {
		t.Fatalf("ZEC subscribe: %v", err)
	}
	if err := m.Authorize("t1test.z15"); err != nil {
		t.Fatalf("ZEC authorize: %v", err)
	}
	var target transport.Target
	for i := range target {
		target[i] = 0xff
	}
	_ = pool.SetTarget(target)
	_ = pool.Notify(transport.Job{ID: "zj1", Coin: transport.CoinZEC, Clean: true, ZEC: &transport.ZECJob{Version: 4, Time: 1700000000, Bits: 0x1c0ffff0}})
	_ = m.SetReadDeadline(time.Now().Add(3 * time.Second))
	_, _ = m.Read() // set_target
	_, _ = m.Read() // notify

	if err := m.Submit(transport.Share{
		Seq:         10,
		JobID:       "zj1",
		Worker:      "t1test.z15",
		NTime:       1700000000,
		Extranonce:  bytes.Repeat([]byte{0x0a}, 32-len(prefix)),
		ZECSolution: bytes.Repeat([]byte{0x5a}, 1344),
	}); err != nil {
		t.Fatal(err)
	}
	deadline := time.After(3 * time.Second)
	for len(pool.Submitted()) == 0 {
		select {
		case <-deadline:
			t.Fatal("timeout waiting for ZEC share at mock pool")
		default:
			time.Sleep(25 * time.Millisecond)
		}
	}
}

func TestE2E_GoReceiptAcceptedByWorker(t *testing.T) {
	agg := audit.NewAggregator("btc-e2e", transport.CoinBTC, "sv1->sv2", "braiins-sv2")
	rec, err := agg.BuildReceipt(audit.ReceiptParams{
		ProxyVersion:     "0.1.0-dev",
		SetupMode:        "rig",
		Coin:             transport.CoinBTC,
		ProtocolMode:     "sv1->sv2",
		UpstreamProtocol: "sv2",
		UpstreamMode:     "sv2-per-asic",
		PoolSlug:         "braiins-sv2",
		Wallet:           "bc1qexample",
		ModelOverride:    "Avalon Q",
		VendorOverride:   "canaan",
		FirmwareFamily:   "avalon_stock",
	})
	if err != nil {
		t.Fatal(err)
	}
	checkWorkerReceipt(t, rec)
}

func TestFleetReceiptPopulatesASICBenchmark(t *testing.T) {
	a := audit.NewAggregator("btc-sha256d", transport.CoinBTC, "sv1->sv1", "nrg-monster-solo")
	now := time.Now().UTC().Add(-time.Hour)
	a.SetClock(func() time.Time { return now })
	a.SyncSessions([]transport.DownstreamSession{
		{Worker: "a", UserAgent: "Antminer S19 XP/2.0.0"},
		{Worker: "b", UserAgent: "Antminer S19 XP/2.0.0"},
	})
	for _, w := range []string{"a", "b"} {
		a.RecordASICSnapshot(asicapi.Snapshot{Worker: w, HashrateHS: 60e12})
		a.Emit(telemetry.TelemetryEvent{Worker: w, Kind: telemetry.KindShareAck, Accepted: true, Work: big.NewInt(60e12 * 3600)})
	}
	now = now.Add(time.Hour)
	rec, err := a.BuildReceipt(audit.ReceiptParams{SetupMode: "server", ProtocolMode: "sv1->sv1", UpstreamProtocol: "sv1", UpstreamMode: "aggregate", PoolSlug: "nrg-monster-solo"})
	if err != nil {
		t.Fatal(err)
	}
	if rec.ASIC.Model != "Antminer S19 XP" || rec.HiddenFee == nil || rec.HiddenFee.Ratio != 1 {
		t.Fatalf("unexpected receipt: %+v", rec)
	}
	checkWorkerReceipt(t, rec)
}

func checkWorkerReceipt(t *testing.T, rec *audit.Receipt) {
	t.Helper()
	reporter := audit.NewReporter(audit.ReporterConfig{ReceiptDir: t.TempDir(), NoReport: true})
	path, uploaded, _, err := reporter.Submit(t.Context(), rec, true)
	if err != nil || uploaded {
		t.Fatalf("dry-run upload=%v err=%v", uploaded, err)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}

	workerPath := filepath.Join("..", "..", "backend", "worker", "src", "index.ts")
	fakePath := filepath.Join("..", "..", "backend", "worker", "src", "fake-d1.test-support.ts")
	script := `
import worker from "file:///` + strings.ReplaceAll(mustAbs(t, workerPath), "\\", "/") + `";
import { FakeD1 } from "file:///` + strings.ReplaceAll(mustAbs(t, fakePath), "\\", "/") + `";
const chunks = [];
for await (const c of process.stdin) chunks.push(c);
const body = Buffer.concat(chunks).toString("utf8");
const env = { DB: new FakeD1() };
const res = await worker.fetch(new Request("https://asic-api.nrg.monster/v1/audits", {
  method: "POST",
  headers: { "Content-Type": "application/json" },
  body,
}), env);
if (res.status !== 201) {
  console.error(res.status, await res.text());
  process.exit(1);
}
const receipt = JSON.parse(body);
if (receipt.setup_mode === "server") {
  const response = await worker.fetch(new Request("http://localhost/v1/benchmarks/asics"), env);
  const row = (await response.json()).data.rows.find(r => r.model === "Antminer S19 XP");
  if (row?.live?.samples !== 1 || row.top_firmware[0]?.firmware_family !== "bitmain_stock") {
    throw new Error("Fleet receipt missing from live ASIC benchmark");
  }
}
env.DB.close();
console.log("OK_201");
`
	cmd := exec.Command("node", "--input-type=module", "-e", script)
	cmd.Stdin = bytes.NewReader(raw)
	out, err := cmd.CombinedOutput()
	if err != nil || !strings.Contains(string(out), "OK_201") {
		t.Fatalf("Worker rejected Go receipt: err=%v out=%s", err, string(out))
	}
}

func mustAbs(t *testing.T, p string) string {
	t.Helper()
	abs, err := filepath.Abs(p)
	if err != nil {
		t.Fatal(err)
	}
	return abs
}

func TestE2E_CLITelemetryOptOut(t *testing.T) {
	dataDir := t.TempDir()

	// 1. Default config enables telemetry without requiring consent.json.
	cfg, err := config.Parse([]string{"--btc-upstream", "stratum+tcp://btc.nrg.monster:3337", "--data-dir", dataDir})
	if err != nil {
		t.Fatalf("Parse default: %v", err)
	}
	if !cfg.ReportingEnabled() {
		t.Fatal("expected ReportingEnabled()=true by default")
	}
	rep := audit.NewReporter(audit.ReporterConfig{
		NoReport:    cfg.NoReport,
		ReportURL:   cfg.ReportURL,
		ConsentFile: cfg.ConsentFile,
		ReceiptDir:  cfg.ReceiptDir,
	})
	if ok, reason := rep.CanUpload(); !ok {
		t.Fatalf("expected CanUpload()=true by default, got reason=%q", reason)
	}

	// 2. CLI --no-report disables reporting cleanly.
	noRepCfg, err := config.Parse([]string{"--btc-upstream", "stratum+tcp://btc.nrg.monster:3337", "--no-report", "--data-dir", dataDir})
	if err != nil {
		t.Fatalf("Parse --no-report: %v", err)
	}
	if noRepCfg.ReportingEnabled() {
		t.Fatal("expected ReportingEnabled()=false with --no-report")
	}
	noRep := audit.NewReporter(audit.ReporterConfig{
		NoReport:    noRepCfg.NoReport,
		ReportURL:   noRepCfg.ReportURL,
		ConsentFile: noRepCfg.ConsentFile,
		ReceiptDir:  noRepCfg.ReceiptDir,
	})
	if ok, _ := noRep.CanUpload(); ok {
		t.Fatal("expected CanUpload()=false with --no-report")
	}
}
