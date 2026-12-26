package sv1_test

import (
	"bufio"
	"context"
	"encoding/hex"
	"encoding/json"
	"io"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/NRGdigital/nrg-asic-proxy/internal/sv1"
	"github.com/NRGdigital/nrg-asic-proxy/internal/sv1/sv1test"
	"github.com/NRGdigital/nrg-asic-proxy/internal/telemetry"
	"github.com/NRGdigital/nrg-asic-proxy/internal/transport"
)

func sampleBTCJob(ntime uint32) *transport.BTCJob {
	var prev [32]byte
	prev[0] = 0x11
	prev[31] = 0x22
	return &transport.BTCJob{
		Version:               0x20000000,
		VersionRollingAllowed: true,
		PrevHash:              prev,
		CoinbasePrefix:        []byte{0x01, 0x02, 0x03},
		CoinbaseSuffix:        []byte{0x04, 0x05, 0x06},
		NBits:                 0x1d00ffff,
		NTime:                 ntime,
	}
}

func TestParseUserAgent(t *testing.T) {
	cases := []struct {
		ua     string
		vendor string
		model  string
		fw     string
	}{
		{"BOSminer/2026.1 Antminer S21 Pro", "bitmain", "Antminer S21 PRO", "braiins_os"},
		{"bmminer/2.0.0 Antminer S19k Pro vnish-1.2", "bitmain", "Antminer S19K PRO", "vnish"},
		{"cgminer/4.11.1", "unknown", "unknown", "unknown"},
		{"Whatsminer M60S btminer", "microbt", "Whatsminer M60S", "whatsminer_stock"},
		{"cgminer/4.11.1 Avalon Nano 3", "canaan", "Canaan Avalon Nano 3", "avalon_stock"},
		{"cgminer/4.11.1 Avalon Q", "canaan", "Canaan Avalon Q", "avalon_stock"},
		{"Bitaxe/Gamma AxeOS v2.14", "bitaxe", "Bitaxe Gamma", "bitaxe_axeos"},
	}
	for _, tc := range cases {
		fp := sv1.ParseUserAgent(tc.ua)
		if fp.Vendor != tc.vendor || fp.FirmwareFamily != tc.fw || fp.Model != tc.model {
			t.Errorf("ParseUserAgent(%q) = %+v, want vendor=%s model=%s fw=%s", tc.ua, fp, tc.vendor, tc.model, tc.fw)
		}
	}
}

func TestClientConnectJobSubmitAndDoubleClose(t *testing.T) {
	pool, err := sv1test.Start([]byte{0xaa, 0xbb, 0xcc, 0xdd}, 4, 0x1fffe000)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()

	rec := &telemetry.Recorder{}
	c := sv1.NewClient(pool.Addr(),
		sv1.WithClientPoolSlug("test-pool"),
		sv1.WithClientCredentials("bc1qtest.w1", "x"),
		sv1.WithClientTelemetry(rec),
	)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	sess, err := c.Connect(ctx)
	if err != nil {
		t.Fatalf("Connect: %v", err)
	}
	if sess.Protocol != transport.ProtoSV1 || sess.VersionRollingMask != 0x1fffe000 || sess.ExtranonceSize != 4 {
		t.Fatalf("unexpected session: %+v", sess)
	}

	pool.BroadcastDifficulty(512)
	pool.BroadcastJob("job1", sampleBTCJob(1700000000), true)

	var gotJob *transport.Job
	deadline := time.After(2 * time.Second)
	for gotJob == nil {
		select {
		case ev := <-c.Events():
			if ev.Kind == transport.EvJob {
				gotJob = ev.Job
			}
		case <-deadline:
			t.Fatal("timeout waiting for EvJob")
		}
	}
	if gotJob.ID != "job1" || !gotJob.Clean {
		t.Fatalf("unexpected job: %+v", gotJob)
	}

	if err := c.Submit(ctx, transport.Share{
		Seq:         7,
		JobID:       "job1",
		Worker:      "bc1qtest.w1",
		Extranonce:  []byte{0, 0, 0, 1},
		NTime:       1700000000,
		Nonce:       0x12345678,
		Version:     0x20002000,
		Difficulty:  512,
		SubmittedAt: time.Now(),
	}); err != nil {
		t.Fatalf("Submit: %v", err)
	}

	var gotRes *transport.ShareResult
	deadline = time.After(2 * time.Second)
	for gotRes == nil {
		select {
		case ev := <-c.Events():
			if ev.Kind == transport.EvResult {
				gotRes = ev.Result
			}
		case <-deadline:
			t.Fatal("timeout waiting for EvResult")
		}
	}
	if gotRes.Seq != 7 || !gotRes.Accepted {
		t.Fatalf("unexpected share result: %+v", gotRes)
	}

	stats := c.Stats()
	if stats.BytesIn == 0 || stats.BytesOut == 0 || stats.FramesIn == 0 || stats.FramesOut == 0 {
		t.Fatalf("expected non-zero wire stats: %+v", stats)
	}

	// Double-close safety.
	_ = c.Close()
	_ = c.Close()
	if _, ok := <-c.Events(); ok {
		// drain if buffered
		for range c.Events() {
		}
	}
}

func dialAndCall(t *testing.T, conn net.Conn, r *bufio.Reader, id int, method string, params any) map[string]any {
	t.Helper()
	b, _ := json.Marshal(map[string]any{"id": id, "method": method, "params": params})
	b = append(b, '\n')
	if _, err := conn.Write(b); err != nil {
		t.Fatalf("write %s: %v", method, err)
	}
	for {
		line, err := sv1.ReadLineBounded(r, sv1.MaxLineBytes)
		if err != nil {
			t.Fatalf("read %s: %v", method, err)
		}
		var msg map[string]any
		if json.Unmarshal(line, &msg) != nil {
			continue
		}
		if msg["id"] != nil {
			return msg
		}
	}
}

func TestServer_BIP320NormalizationAndDupStaleDrops(t *testing.T) {
	rec := &telemetry.Recorder{}
	var mu sync.Mutex
	var got []transport.Share
	srv := sv1.NewServer(sv1.ServerConfig{
		RouteID:           "btc",
		PoolSlug:          "nrg-monster-btc",
		ProtocolMode:      "sv1->sv1",
		Aggregate:         true,
		DefaultDifficulty: 256,
		Telemetry:         rec,
		OnShare: func(_ context.Context, _ transport.DownstreamSession, s transport.Share) error {
			mu.Lock()
			got = append(got, s)
			mu.Unlock()
			return nil
		},
	})
	srv.SetUpstreamSession(transport.SessionInfo{
		Protocol:           transport.ProtoSV1,
		ExtranoncePrefix:   []byte{0x01, 0x02},
		ExtranonceSize:     6,
		VersionRollingMask: 0x1fffe000,
	})
	srv.BroadcastJob(&transport.Job{
		ID:         "j1",
		Coin:       transport.CoinBTC,
		Clean:      true,
		ReceivedAt: time.Now(),
		BTC:        sampleBTCJob(1700000000),
	})

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = srv.Serve(ctx, ln) }()

	conn, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	r := bufio.NewReader(conn)

	cfgRes := dialAndCall(t, conn, r, 1, "mining.configure", []any{
		[]string{"version-rolling"},
		map[string]any{"version-rolling.mask": "1fffe000"},
	})
	resMap := cfgRes["result"].(map[string]any)
	if resMap["version-rolling"] != true {
		t.Fatalf("expected version-rolling true, got %+v", resMap)
	}

	subRes := dialAndCall(t, conn, r, 2, "mining.subscribe", []any{"cgminer/4.11.1 Avalon Q"})
	subArr := subRes["result"].([]any)
	// Aggregated: 2-byte prefix + 2-byte suffix = 4 bytes hex (8 chars), en2Size = 6-2 = 4.
	if len(subArr[1].(string)) != 8 || int(subArr[2].(float64)) != 4 {
		t.Fatalf("unexpected aggregate extranonce: %+v", subArr)
	}

	dialAndCall(t, conn, r, 3, "mining.authorize", []any{"bc1qminer.q1", "x"})

	// 1. Masked version_bits submission (0x00002000) -> 0x20002000
	r1 := dialAndCall(t, conn, r, 4, "mining.submit", []any{"bc1qminer.q1", "j1", "00000001", "6553f100", "00000001", "00002000"})
	if r1["result"] != true {
		t.Fatalf("masked submit failed: %+v", r1)
	}
	// 2. Full 32-bit version submission (0x20004000) -> 0x20004000
	r2 := dialAndCall(t, conn, r, 5, "mining.submit", []any{"bc1qminer.q1", "j1", "00000001", "6553f100", "00000002", "20004000"})
	if r2["result"] != true {
		t.Fatalf("full version submit failed: %+v", r2)
	}
	// 3. Out-of-mask version bits -> rejected
	r3 := dialAndCall(t, conn, r, 6, "mining.submit", []any{"bc1qminer.q1", "j1", "00000001", "6553f100", "00000003", "00000001"})
	if r3["result"] != false {
		t.Fatalf("expected out-of-mask rejection, got %+v", r3)
	}
	// 4. Duplicate share -> dropped locally
	r4 := dialAndCall(t, conn, r, 7, "mining.submit", []any{"bc1qminer.q1", "j1", "00000001", "6553f100", "00000001", "00002000"})
	if r4["result"] != false {
		t.Fatalf("expected dup rejection, got %+v", r4)
	}
	// 5. Stale unknown job -> dropped locally
	r5 := dialAndCall(t, conn, r, 8, "mining.submit", []any{"bc1qminer.q1", "missing", "00000001", "6553f100", "00000009"})
	if r5["result"] != false {
		t.Fatalf("expected stale rejection, got %+v", r5)
	}

	mu.Lock()
	defer mu.Unlock()
	if len(got) != 2 {
		t.Fatalf("expected 2 forwarded shares, got %d", len(got))
	}
	if got[0].Version != 0x20002000 || got[1].Version != 0x20004000 {
		t.Fatalf("bad normalized versions: %08x %08x", got[0].Version, got[1].Version)
	}
	if rec.Count(telemetry.KindShareDroppedDup) != 1 || rec.Count(telemetry.KindShareDroppedStale) != 1 {
		t.Fatalf("expected 1 dup & 1 stale drop, got dup=%d stale=%d",
			rec.Count(telemetry.KindShareDroppedDup), rec.Count(telemetry.KindShareDroppedStale))
	}
}

func TestKeepaliveJob_OnlyAfterSilenceThreshold(t *testing.T) {
	base := time.Unix(1700000000, 0)
	now := base
	rec := &telemetry.Recorder{}
	srv := sv1.NewServer(sv1.ServerConfig{
		OutageKeepalive: 45 * time.Second,
		MaxNTimeDrift:   300 * time.Second,
		Telemetry:       rec,
		Now:             func() time.Time { return now },
	})
	srv.BroadcastJob(&transport.Job{
		ID:         "j0",
		Coin:       transport.CoinBTC,
		Clean:      true,
		ReceivedAt: base,
		BTC:        sampleBTCJob(uint32(base.Unix())),
	})

	now = base.Add(44 * time.Second)
	if srv.MaybeSendKeepalive(now) {
		t.Fatal("keepalive must NOT fire before 45s silence")
	}
	if rec.Count(telemetry.KindKeepaliveJob) != 0 {
		t.Fatal("expected 0 keepalive events")
	}

	now = base.Add(46 * time.Second)
	if !srv.MaybeSendKeepalive(now) {
		t.Fatal("keepalive MUST fire once silence exceeds 45s")
	}
	if rec.Count(telemetry.KindKeepaliveJob) != 1 {
		t.Fatalf("expected 1 keepalive event, got %d", rec.Count(telemetry.KindKeepaliveJob))
	}
}

func TestKeepaliveJob_NTimeCappedByDrift(t *testing.T) {
	base := time.Unix(1700000000, 0)
	now := base
	rec := &telemetry.Recorder{}
	srv := sv1.NewServer(sv1.ServerConfig{
		OutageKeepalive: 45 * time.Second,
		MaxNTimeDrift:   300 * time.Second,
		Telemetry:       rec,
		Now:             func() time.Time { return now },
	})
	srv.BroadcastJob(&transport.Job{
		ID:         "j0",
		Coin:       transport.CoinBTC,
		Clean:      true,
		ReceivedAt: base,
		BTC:        sampleBTCJob(1700000000),
	})

	now = base.Add(900 * time.Second) // 15 minutes > 300s drift cap
	if !srv.MaybeSendKeepalive(now) {
		t.Fatal("expected keepalive")
	}
	evs := rec.Events()
	var reason string
	for _, ev := range evs {
		if ev.Kind == telemetry.KindKeepaliveJob {
			reason = ev.Reason
		}
	}
	// 1700000000 + 300 = 1700000300 = 0x6553f22c
	if reason == "" || reason[len(reason)-8:] != "6553f22c" {
		t.Fatalf("expected ntime capped to 6553f22c (base+300s), got reason=%q", reason)
	}
}

func TestServer_OutageBufferAndReplay(t *testing.T) {
	base := time.Unix(1700000000, 0)
	now := base
	var mu sync.Mutex
	var replayed []transport.Share
	srv := sv1.NewServer(sv1.ServerConfig{
		OutageGrace:        120 * time.Second,
		OutageBufferShares: 2,
		Now:                func() time.Time { return now },
		OnShare: func(_ context.Context, _ transport.DownstreamSession, s transport.Share) error {
			mu.Lock()
			replayed = append(replayed, s)
			mu.Unlock()
			return nil
		},
	})
	srv.SetUpstreamSession(transport.SessionInfo{Protocol: transport.ProtoSV1, ExtranoncePrefix: []byte{1, 2}, ExtranonceSize: 4})
	srv.BroadcastJob(&transport.Job{ID: "j1", Coin: transport.CoinBTC, Clean: true, BTC: sampleBTCJob(1700000000)})
	srv.MarkUpstreamDown(base)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = srv.Serve(ctx, ln) }()

	conn, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	r := bufio.NewReader(conn)
	dialAndCall(t, conn, r, 1, "mining.subscribe", []any{"test"})
	dialAndCall(t, conn, r, 2, "mining.authorize", []any{"w1", "x"})

	// First 2 buffered, 3rd rejected because buffer cap is 2.
	if dialAndCall(t, conn, r, 3, "mining.submit", []any{"w1", "j1", "00000001", "6553f100", "00000001"})["result"] != true {
		t.Fatal("share 1 should buffer")
	}
	if dialAndCall(t, conn, r, 4, "mining.submit", []any{"w1", "j1", "00000001", "6553f100", "00000002"})["result"] != true {
		t.Fatal("share 2 should buffer")
	}
	if dialAndCall(t, conn, r, 5, "mining.submit", []any{"w1", "j1", "00000001", "6553f100", "00000003"})["result"] != false {
		t.Fatal("share 3 should be rejected when buffer full")
	}
	if srv.OutageBufferLen() != 2 {
		t.Fatalf("expected 2 buffered shares, got %d", srv.OutageBufferLen())
	}

	srv.SetUpstreamSession(transport.SessionInfo{Protocol: transport.ProtoSV1, ExtranoncePrefix: []byte{1, 2}, ExtranonceSize: 4})
	mu.Lock()
	defer mu.Unlock()
	if len(replayed) != 2 {
		t.Fatalf("expected 2 replayed shares, got %d", len(replayed))
	}
}

func dialTestMiner(t *testing.T, srv *sv1.Server) (net.Conn, *bufio.Reader) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() { _ = srv.Serve(t.Context(), ln) }()
	conn, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	if err := conn.SetDeadline(time.Now().Add(3 * time.Second)); err != nil {
		t.Fatal(err)
	}
	return conn, bufio.NewReader(conn)
}

func TestServer_EarlySV1SubscribeAndSessionChange(t *testing.T) {
	for _, change := range []string{"prefix", "size", "mask"} {
		t.Run(change, func(t *testing.T) {
			srv := sv1.NewServer(sv1.ServerConfig{ProtocolMode: "sv1->sv1", Aggregate: false})
			conn, r := dialTestMiner(t, srv)
			ua := []string{"bmminer/2.0.0 Antminer S21"}
			early := map[string]any{"id": 1, "method": "mining.subscribe", "params": ua}
			if change == "mask" {
				early["method"] = "mining.configure"
				early["params"] = []any{[]string{"version-rolling"}, map[string]string{"version-rolling.mask": "1fffe000"}}
			}
			if err := json.NewEncoder(conn).Encode(early); err != nil {
				t.Fatal(err)
			}
			// Neither subscription nor mask negotiation can use placeholder values.
			if err := conn.SetReadDeadline(time.Now().Add(75 * time.Millisecond)); err != nil {
				t.Fatal(err)
			}
			_, err := r.Peek(1)
			if ne, ok := err.(net.Error); !ok || !ne.Timeout() {
				t.Fatalf("unexpected response before upstream session: %v", err)
			}
			if err := conn.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
				t.Fatal(err)
			}
			sess := transport.SessionInfo{
				Protocol:           transport.ProtoSV1,
				ExtranoncePrefix:   []byte{0xab, 0xcd, 0xef},
				ExtranonceSize:     6,
				VersionRollingMask: 0x00ffe000,
			}
			srv.SetUpstreamSession(sess)
			line, err := sv1.ReadLineBounded(r, sv1.MaxLineBytes)
			if err != nil {
				t.Fatal(err)
			}
			var reply map[string]any
			if err := json.Unmarshal(line, &reply); err != nil {
				t.Fatal(err)
			}
			if change == "mask" {
				cfg, ok := reply["result"].(map[string]any)
				if !ok || cfg["version-rolling.mask"] != "00ffe000" {
					t.Fatalf("wrong upstream version mask: %s", line)
				}
				reply = dialAndCall(t, conn, r, 2, "mining.subscribe", ua)
			}
			sub, ok := reply["result"].([]any)
			if !ok || len(sub) < 3 || sub[1] != "abcdef" || sub[2] != float64(6) {
				t.Fatalf("expected exact upstream en1 and en2 size: %+v", reply)
			}

			// The Connect result and its matching EvSession must not kick miners.
			srv.SetUpstreamSession(sess)
			if auth := dialAndCall(t, conn, r, 3, "mining.authorize", []string{"miner.S2101", "x"}); auth["result"] != true {
				t.Fatalf("authorize: %+v", auth)
			}
			switch change {
			case "prefix":
				sess.ExtranoncePrefix = []byte{0x01, 0x02, 0x03}
			case "size":
				sess.ExtranonceSize = 4
			case "mask":
				sess.VersionRollingMask = 0x1fffe000
			}
			srv.SetUpstreamSession(sess)
			if _, err := r.ReadByte(); err != io.EOF {
				t.Fatalf("expected reconnect when %s changed, got %v", change, err)
			}
		})
	}
}

func TestServer_SV2SliceSwitchKeepsSocketAndJobParameters(t *testing.T) {
	for _, mode := range []string{"aggregate", "per-asic"} {
		t.Run(mode, func(t *testing.T) {
			shares := make(chan transport.Share, 2)
			srv := sv1.NewServer(sv1.ServerConfig{
				ProtocolMode: "sv1->sv2", Split: true, PerASIC: mode == "per-asic", Aggregate: mode == "aggregate",
				OnShare: func(_ context.Context, _ transport.DownstreamSession, share transport.Share) error {
					shares <- share
					return nil
				},
			})
			conn, r := dialTestMiner(t, srv)
			sub := dialAndCall(t, conn, r, 1, "mining.subscribe", []string{"cgminer/4.11.1"})["result"].([]any)
			en1 := sub[1].(string)
			if len(en1) != 8 || sub[2] != float64(4) {
				t.Fatalf("expected 4+4 extranonce: %+v", sub)
			}
			dialAndCall(t, conn, r, 2, "mining.authorize", []string{"miner.nano", "x"})
			var cid uint64
			if mode == "per-asic" {
				cid = srv.Sessions()[0].ID
			}
			slices := []struct {
				id, coinbase, padding, bits string
				prefix                      byte
				mask                        uint32
				diff                        float64
			}{
				{"a", "010203aa0000", "0000", "00002000", 0xaa, 0x2000, 512},
				{"b", "010203bb", "", "00004000", 0xbb, 0x4000, 4096},
			}
			for idx, pool := range slices {
				sess := transport.SessionInfo{
					Protocol: transport.ProtoSV2, ExtranoncePrefix: []byte{pool.prefix},
					ExtranonceSize: 8 + len(pool.padding)/2, VersionRollingMask: pool.mask,
				}
				srv.ActivatePool(cid, transport.ProtoSV2, &sess)
				job := &transport.Job{ID: pool.id, Coin: transport.CoinBTC, Clean: true, BTC: sampleBTCJob(1700000000)}
				job.BTC.PrevHash[0] = pool.prefix
				if cid == 0 {
					srv.SetDifficulty(pool.diff)
					srv.BroadcastJob(job)
				} else {
					srv.SendClientDifficulty(cid, pool.diff)
					srv.SendClientJob(cid, job)
				}
				for _, method := range []string{"mining.set_difficulty", "mining.notify"} {
					line, err := sv1.ReadLineBounded(r, sv1.MaxLineBytes)
					if err != nil {
						t.Fatalf("pool %s: %v", pool.id, err)
					}
					var msg struct {
						Method string
						Params []any
					}
					if json.Unmarshal(line, &msg) != nil || msg.Method != method {
						t.Fatalf("expected %s for pool %s, got %s", method, pool.id, line)
					}
					if method == "mining.notify" && (len(msg.Params) != 9 || msg.Params[0] != pool.id || msg.Params[2] != pool.coinbase || msg.Params[8] != true) {
						t.Fatalf("wrong job or coinbase: %s", line)
					}
				}
				// Submit and verify each share while its own slice is active.
				params := []string{"miner.nano", pool.id, "00000001", "6553f100", "00000002", pool.bits}
				if resp := dialAndCall(t, conn, r, 3+idx, "mining.submit", params); resp["result"] != true {
					t.Fatalf("submit for %s: %+v", pool.id, resp)
				}
				select {
				case s := <-shares:
					if s.JobID != pool.id || s.Difficulty != pool.diff || s.Version != 0x20000000|pool.mask || hex.EncodeToString(s.Extranonce) != pool.padding+en1+"00000001" {
						t.Fatalf("wrong job parameters for %s: %+v", pool.id, s)
					}
				default:
					t.Fatalf("share for %s was not forwarded", pool.id)
				}
			}
			// An expired share from the first slice arriving after switching to the
			// second slice must be dropped locally (code 21 "Job not found").
			expired := slices[0]
			params := []string{"miner.nano", expired.id, "00000001", "6553f100", "00000003", expired.bits}
			resp := dialAndCall(t, conn, r, 10, "mining.submit", params)
			if resp["result"] != false {
				t.Fatalf("expected expired slice 1 share to be rejected locally, got %+v", resp)
			}
			errArr, ok := resp["error"].([]any)
			if !ok || len(errArr) < 2 || errArr[0] != float64(21) {
				t.Fatalf("expected error code 21 Job not found, got %+v", resp["error"])
			}
			select {
			case s := <-shares:
				t.Fatalf("expired slice 1 share leaked upstream: %+v", s)
			default:
			}
		})
	}
}

func TestServer_StockAntminerS21BMMinerSequence(t *testing.T) {
	var mu sync.Mutex
	var got []transport.Share
	srv := sv1.NewServer(sv1.ServerConfig{
		RouteID:           "btc",
		PoolSlug:          "nrg-monster-btc",
		ProtocolMode:      "sv1->sv2",
		DefaultDifficulty: 1024,
		OnShare: func(_ context.Context, _ transport.DownstreamSession, s transport.Share) error {
			mu.Lock()
			got = append(got, s)
			mu.Unlock()
			return nil
		},
	})
	srv.SetUpstreamSession(transport.SessionInfo{
		Protocol:           transport.ProtoSV2,
		ExtranoncePrefix:   []byte{0xaa, 0xbb},
		ExtranonceSize:     8,
		VersionRollingMask: 0x1fffe000,
	})
	srv.BroadcastJob(&transport.Job{
		ID:         "42",
		Coin:       transport.CoinBTC,
		Clean:      true,
		ReceivedAt: time.Now(),
		BTC:        sampleBTCJob(1700000100),
	})

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = srv.Serve(ctx, ln) }()

	conn, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	r := bufio.NewReader(conn)

	// 1. Stock Antminer S21 mining.configure with mask + min-bit-count.
	cfgRes := dialAndCall(t, conn, r, 1, "mining.configure", []any{
		[]string{"version-rolling"},
		map[string]any{"version-rolling.mask": "1fffe000", "version-rolling.min-bit-count": 2},
	})
	cfgMap := cfgRes["result"].(map[string]any)
	if cfgMap["version-rolling"] != true || cfgMap["version-rolling.mask"] != "1fffe000" {
		t.Fatalf("unexpected S21 mining.configure reply: %+v", cfgMap)
	}

	// 2. mining.subscribe as bmminer/2.0.0 Antminer S21.
	subRes := dialAndCall(t, conn, r, 2, "mining.subscribe", []any{"bmminer/2.0.0 Antminer S21"})
	subArr := subRes["result"].([]any)
	if int(subArr[2].(float64)) != 4 {
		t.Fatalf("expected en2_size=4 for sv1->sv2, got %+v", subArr)
	}

	// 3. mining.extranonce.subscribe must return true and keep socket alive.
	extRes := dialAndCall(t, conn, r, 3, "mining.extranonce.subscribe", []any{})
	if extRes["result"] != true || extRes["error"] != nil {
		t.Fatalf("unexpected mining.extranonce.subscribe reply: %+v", extRes)
	}

	// 4. mining.authorize & rolled-version submit.
	authRes := dialAndCall(t, conn, r, 4, "mining.authorize", []any{"bc1qminer.S2101", "x"})
	if authRes["result"] != true {
		t.Fatalf("authorize failed: %+v", authRes)
	}
	submRes := dialAndCall(t, conn, r, 5, "mining.submit", []any{"bc1qminer.S2101", "42", "00000001", "6553f164", "00000099", "00008000"})
	if submRes["result"] != true {
		t.Fatalf("S21 rolled-version submit failed: %+v", submRes)
	}

	mu.Lock()
	defer mu.Unlock()
	if len(got) != 1 || got[0].Version != 0x20008000 || len(got[0].Extranonce) != 8 {
		t.Fatalf("unexpected forwarded S21 share: %+v", got)
	}
}

func TestServer_PerJobDifficultyPreservedAcrossSetDifficulty(t *testing.T) {
	rec := &telemetry.Recorder{}
	var mu sync.Mutex
	var got []transport.Share
	srv := sv1.NewServer(sv1.ServerConfig{
		RouteID:           "btc",
		PoolSlug:          "nrg-monster-btc-sv2",
		ProtocolMode:      "sv1->sv2",
		DefaultDifficulty: 1024,
		Telemetry:         rec,
		OnShare: func(_ context.Context, _ transport.DownstreamSession, s transport.Share) error {
			mu.Lock()
			got = append(got, s)
			mu.Unlock()
			return nil
		},
	})

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = srv.Serve(ctx, ln) }()

	conn, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	r := bufio.NewReader(conn)

	dialAndCall(t, conn, r, 1, "mining.subscribe", []any{"cgminer/4.11.1"})
	dialAndCall(t, conn, r, 2, "mining.authorize", []any{"bc1q.nano3", "x"})

	sess := srv.Sessions()
	if len(sess) != 1 {
		t.Fatalf("expected 1 session, got %d", len(sess))
	}
	cid := sess[0].ID
	srv.SetClientUpstreamSession(cid, transport.SessionInfo{
		Protocol:           transport.ProtoSV2,
		ExtranoncePrefix:   []byte{0x01, 0x02},
		ExtranonceSize:     8,
		VersionRollingMask: 0x1fffe000,
	})
	// Dispatch real upstream Job #1 while difficulty is 1024.
	srv.SendClientJob(cid, &transport.Job{
		ID:         "1",
		Coin:       transport.CoinBTC,
		Clean:      true,
		ReceivedAt: time.Now(),
		BTC:        sampleBTCJob(1700000100),
	})

	// Drain until Job #1 notify arrives.
	_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	for {
		line, err := r.ReadBytes('\n')
		if err != nil {
			t.Fatalf("waiting for Job #1 notify: %v", err)
		}
		var msg map[string]any
		if json.Unmarshal(line, &msg) == nil && msg["method"] == "mining.notify" {
			break
		}
	}

	// Now upstream SV2 raises difficulty to 13000.
	// SendClientDifficulty MUST send mining.set_difficulty(13000) and emit ZERO synthetic mining.notify frames!
	srv.SendClientDifficulty(cid, 13000)
	gotSetDiff := false
	_ = conn.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
	for {
		line, err := r.ReadBytes('\n')
		if err != nil {
			break
		}
		var msg map[string]any
		if json.Unmarshal(line, &msg) != nil {
			continue
		}
		switch msg["method"] {
		case "mining.set_difficulty":
			gotSetDiff = true
		case "mining.notify":
			t.Fatalf("SendClientDifficulty must NOT emit synthetic mining.notify, got %s", string(line))
		}
	}
	_ = conn.SetReadDeadline(time.Time{})
	if !gotSetDiff {
		t.Fatal("expected mining.set_difficulty frame after SendClientDifficulty")
	}

	// 1. In-flight share submitted for Job #1 MUST be stamped with 1024 (not 13000).
	rOld := dialAndCall(t, conn, r, 3, "mining.submit", []any{"bc1q.nano3", "1", "00000001", "6553f164", "00000001"})
	if rOld["result"] != true {
		t.Fatalf("submit on old job 1 failed: %+v", rOld)
	}

	// 2. Duplicate share on Job #1 MUST be dropped locally (Dup Drops == 1) and never forwarded upstream.
	rDup := dialAndCall(t, conn, r, 4, "mining.submit", []any{"bc1q.nano3", "1", "00000001", "6553f164", "00000001"})
	if rDup["result"] != false {
		t.Fatalf("expected duplicate share to be dropped locally, got %+v", rDup)
	}
	if rec.Count(telemetry.KindShareDroppedDup) != 1 {
		t.Fatalf("expected Dup Drops == 1, got %d", rec.Count(telemetry.KindShareDroppedDup))
	}

	// 3. Next real upstream Job #2 picks up pendingDiff (13000).
	srv.SendClientJob(cid, &transport.Job{
		ID:         "2",
		Coin:       transport.CoinBTC,
		Clean:      false,
		ReceivedAt: time.Now(),
		BTC:        sampleBTCJob(1700000130),
	})
	_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	for {
		line, err := r.ReadBytes('\n')
		if err != nil {
			t.Fatalf("waiting for Job #2 notify: %v", err)
		}
		var msg map[string]any
		if json.Unmarshal(line, &msg) == nil && msg["method"] == "mining.notify" {
			break
		}
	}
	_ = conn.SetReadDeadline(time.Time{})

	rNew := dialAndCall(t, conn, r, 5, "mining.submit", []any{"bc1q.nano3", "2", "00000002", "6553f182", "00000002"})
	if rNew["result"] != true {
		t.Fatalf("submit on job 2 failed: %+v", rNew)
	}

	mu.Lock()
	defer mu.Unlock()
	if len(got) != 2 {
		t.Fatalf("expected exactly 2 forwarded shares (dup blocked locally), got %d", len(got))
	}
	if got[0].Difficulty != 1024 || got[0].JobID != "1" {
		t.Fatalf("job 1 share got diff=%.0f job=%q, want diff=1024 job=\"1\"", got[0].Difficulty, got[0].JobID)
	}
	if got[1].Difficulty != 13000 || got[1].JobID != "2" {
		t.Fatalf("job 2 share got diff=%.0f job=%q, want diff=13000 job=\"2\"", got[1].Difficulty, got[1].JobID)
	}
}

func TestServer_PerASICIsolationAndSamePrevHashRetention(t *testing.T) {
	rec := &telemetry.Recorder{}
	var mu sync.Mutex
	var got []transport.Share
	srv := sv1.NewServer(sv1.ServerConfig{
		RouteID:           "btc",
		PoolSlug:          "nrg-monster-btc-sv2",
		ProtocolMode:      "sv1->sv2",
		PerASIC:           true,
		DefaultDifficulty: 1024,
		Telemetry:         rec,
		OnShare: func(_ context.Context, _ transport.DownstreamSession, s transport.Share) error {
			mu.Lock()
			got = append(got, s)
			mu.Unlock()
			return nil
		},
	})
	// Prime global shared state to verify it NEVER leaks onto a PerASIC client.
	srv.SetUpstreamSession(transport.SessionInfo{Protocol: transport.ProtoSV2, ExtranoncePrefix: []byte{0x99}, ExtranonceSize: 8})
	srv.BroadcastJob(&transport.Job{ID: "shared-99", Coin: transport.CoinBTC, Clean: true, ReceivedAt: time.Now(), BTC: sampleBTCJob(1700000000)})

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = srv.Serve(ctx, ln) }()

	conn, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	r := bufio.NewReader(conn)

	// 1. Subscribe + Authorize in PerASIC mode MUST NOT push globalDiff=1024 or globalActive.
	dialAndCall(t, conn, r, 1, "mining.subscribe", []any{"cgminer/4.11.1"})
	dialAndCall(t, conn, r, 2, "mining.authorize", []any{"bc1q.q1", "x"})

	// Shared SetDifficulty / BroadcastJob MUST also be ignored by PerASIC clients.
	srv.SetDifficulty(1024)
	srv.BroadcastJob(&transport.Job{ID: "shared-100", Coin: transport.CoinBTC, Clean: true, ReceivedAt: time.Now(), BTC: sampleBTCJob(1700000010)})

	_ = conn.SetReadDeadline(time.Now().Add(150 * time.Millisecond))
	for {
		line, err := r.ReadBytes('\n')
		if err != nil {
			break
		}
		t.Fatalf("PerASIC client received leaked shared/startup frame: %s", string(line))
	}
	_ = conn.SetReadDeadline(time.Time{})

	// 2. Per-ASIC SV2 channel connects -> emits target diff (13000) before job=1.
	cid := srv.Sessions()[0].ID
	srv.SetClientUpstreamSession(cid, transport.SessionInfo{Protocol: transport.ProtoSV2, ExtranoncePrefix: []byte{0x01, 0x02}, ExtranonceSize: 8})
	srv.SendClientDifficulty(cid, 13000)
	srv.SendClientDifficulty(cid, 13000) // unchanged diff deduplicated

	btc1 := sampleBTCJob(1700000100)
	btc1.PrevHash[0] = 0xaa
	srv.SendClientJob(cid, &transport.Job{ID: "1", Coin: transport.CoinBTC, Clean: true, ReceivedAt: time.Now(), BTC: btc1})
	srv.SendClientJob(cid, &transport.Job{ID: "1", Coin: transport.CoinBTC, Clean: true, ReceivedAt: time.Now(), BTC: btc1}) // duplicate job=1 skipped

	var methods []string
	_ = conn.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
	for {
		line, err := r.ReadBytes('\n')
		if err != nil {
			break
		}
		var msg map[string]any
		if json.Unmarshal(line, &msg) == nil {
			if m, ok := msg["method"].(string); ok {
				methods = append(methods, m)
			}
		}
	}
	_ = conn.SetReadDeadline(time.Time{})
	if len(methods) != 2 || methods[0] != "mining.set_difficulty" || methods[1] != "mining.notify" {
		t.Fatalf("expected exactly [mining.set_difficulty, mining.notify], got %v", methods)
	}

	// 3. Same-PrevHash job=2 retains job=1 so an in-flight share for job=1 is NOT dropped as stale.
	btc2 := sampleBTCJob(1700000101)
	btc2.PrevHash[0] = 0xaa
	srv.SendClientJob(cid, &transport.Job{ID: "2", Coin: transport.CoinBTC, Clean: true, ReceivedAt: time.Now(), BTC: btc2})
	if res := dialAndCall(t, conn, r, 3, "mining.submit", []any{"bc1q.q1", "1", "00000001", "6553f164", "00000001"}); res["result"] != true {
		t.Fatalf("expected in-flight share on retained same-PrevHash job 1 to succeed, got %+v", res)
	}
	if rec.Count(telemetry.KindShareDroppedStale) != 0 {
		t.Fatalf("expected 0 stale drops on same-PrevHash update, got %d", rec.Count(telemetry.KindShareDroppedStale))
	}

	// 4. New PrevHash job=3 flushes prior jobs so old-block share on job=1 IS dropped as stale.
	btc3 := sampleBTCJob(1700000160)
	btc3.PrevHash[0] = 0xbb
	srv.SendClientJob(cid, &transport.Job{ID: "3", Coin: transport.CoinBTC, Clean: true, ReceivedAt: time.Now(), BTC: btc3})
	if res := dialAndCall(t, conn, r, 4, "mining.submit", []any{"bc1q.q1", "1", "00000002", "6553f164", "00000002"}); res["result"] != false {
		t.Fatalf("expected old-block share on job 1 to be dropped as stale after PrevHash change, got %+v", res)
	}
	if rec.Count(telemetry.KindShareDroppedStale) != 1 {
		t.Fatalf("expected 1 stale drop after PrevHash change, got %d", rec.Count(telemetry.KindShareDroppedStale))
	}
}

func TestIdleReadTimeoutClosesSilentClient(t *testing.T) {
	disconnected := make(chan struct{}, 1)
	srv := sv1.NewServer(sv1.ServerConfig{
		IdleReadTimeout: 150 * time.Millisecond,
		OnDisconnect: func(_ transport.DownstreamSession) {
			select {
			case disconnected <- struct{}{}:
			default:
			}
		},
	})
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = srv.Serve(ctx, ln) }()

	conn, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()

	select {
	case <-disconnected:
	case <-time.After(1 * time.Second):
		t.Fatal("expected silent client to disconnect after IdleReadTimeout")
	}
}

func TestOutboundNotifyRefreshesIdleReadDeadline(t *testing.T) {
	disconnected := make(chan struct{}, 1)
	srv := sv1.NewServer(sv1.ServerConfig{
		IdleReadTimeout: 200 * time.Millisecond,
		OnDisconnect: func(_ transport.DownstreamSession) {
			select {
			case disconnected <- struct{}{}:
			default:
			}
		},
	})
	srv.SetUpstreamSession(transport.SessionInfo{
		Protocol:         transport.ProtoSV1,
		ExtranoncePrefix: []byte{0x01, 0x02},
		ExtranonceSize:   4,
	})
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = srv.Serve(ctx, ln) }()

	conn, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	r := bufio.NewReader(conn)
	dialAndCall(t, conn, r, 1, "mining.subscribe", []any{"bmminer/2.0.0 Antminer S21"})
	dialAndCall(t, conn, r, 2, "mining.authorize", []any{"bc1q.s21", "x"})

	// Drain outbound mining.notify frames concurrently while pushing every 70ms for 490ms (> 2.4x IdleReadTimeout).
	doneRead := make(chan struct{})
	go func() {
		defer close(doneRead)
		_ = conn.SetReadDeadline(time.Now().Add(700 * time.Millisecond))
		for {
			if _, err := sv1.ReadLineBounded(r, sv1.MaxLineBytes); err != nil {
				return
			}
		}
	}()
	for i := 0; i < 7; i++ {
		btc := sampleBTCJob(uint32(1700000100 + i))
		srv.BroadcastJob(&transport.Job{
			ID:         string(rune('a' + i)),
			Coin:       transport.CoinBTC,
			Clean:      false,
			ReceivedAt: time.Now(),
			BTC:        btc,
		})
		time.Sleep(70 * time.Millisecond)
	}

	select {
	case <-disconnected:
		t.Fatal("client disconnected despite outbound mining.notify refreshing read deadline")
	default:
	}
	if got := len(srv.Sessions()); got != 1 {
		t.Fatalf("expected 1 active session, got %d", got)
	}
	_ = conn.Close()
	<-doneRead
}
