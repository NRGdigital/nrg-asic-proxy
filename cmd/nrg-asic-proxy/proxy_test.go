package main

import (
	"bytes"
	"context"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/NRGdigital/nrg-asic-proxy/internal/config"
	"github.com/NRGdigital/nrg-asic-proxy/internal/sv1"
	"github.com/NRGdigital/nrg-asic-proxy/internal/sv1/sv1test"
	"github.com/NRGdigital/nrg-asic-proxy/internal/sv2"
	"github.com/NRGdigital/nrg-asic-proxy/internal/sv2/sv2test"
	"github.com/NRGdigital/nrg-asic-proxy/internal/transport"
)

func sendTestSV1Job(pool *sv1test.MockPool, marker byte) {
	pool.BroadcastJob("42", &transport.BTCJob{
		Version: 0x20000000, NTime: 1700000100, NBits: 0x1d00ffff,
		CoinbasePrefix: []byte{marker}, CoinbaseSuffix: []byte{1},
	}, true)
}

func sendTestSV2Job(t *testing.T, ctx context.Context, pool *sv2test.Pool, marker byte) {
	t.Helper()
	done := make(chan error, 1)
	go func() {
		ntime := uint32(1700000100)
		job := sv2.NewExtendedMiningJob{
			ChannelID: sv2test.ChannelID, JobID: 42, Version: 0x20000000, VersionRollingAllowed: true,
			CoinbaseTxPrefix: []byte{marker}, CoinbaseTxSuffix: []byte{1},
		}
		msgs := []sv2.Message{
			&sv2.SetExtranoncePrefix{ChannelID: sv2test.ChannelID, ExtranoncePrefix: []byte{marker, 1, 2, 3}},
			&job,
			&sv2.SetNewPrevHash{ChannelID: sv2test.ChannelID, JobID: 42, PrevHash: [32]byte{marker}, MinNTime: ntime, NBits: 0x1d00ffff},
		}
		for _, m := range msgs {
			if err := pool.Send(m); err != nil {
				done <- err
				return
			}
		}
		done <- nil
	}()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-ctx.Done():
		t.Fatal("timed out sending SV2 job")
	}
}

func nextTestEvent(t *testing.T, ctx context.Context, miner *sv1.Client, want transport.EventKind) transport.Event {
	t.Helper()
	for {
		select {
		case ev, ok := <-miner.Events():
			if ev.Kind == want {
				return ev
			}
			if !ok || ev.Kind == transport.EvDown {
				t.Fatalf("expected %s, got %s (%v)", want, ev.Kind, ev.Err)
			}
		case <-ctx.Done():
			t.Fatalf("timed out waiting for %s", want)
		}
	}
}

func TestSinglePoolSV1ToSV2AndDialerHook(t *testing.T) {
	t.Parallel()
	sv2Pool, err := sv2test.New(sv2test.Options{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(sv2Pool.Close)

	var dialCalled bool
	dialer := transport.DialerFunc(func(ctx context.Context, network, addr string) (net.Conn, error) {
		dialCalled = true
		return sv2Pool.DialContext(ctx, network, addr)
	})

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })

	sv2URL := strings.Replace(sv2Pool.URL, "pool.invalid", "btc.invalid", 1)
	route, err := config.NormalizeRouteConfig(config.RouteConfig{
		Coin: "BTC", ListenAddr: ln.Addr().String(),
		SV2Channel: "per-asic", UpstreamMode: "passthrough",
		Upstreams: []config.UpstreamPoolConfig{
			{ID: "nrg-btc-sv2", URL: sv2URL, Enabled: true, WeightPct: 100, IdentityMode: "adopt"},
		},
	}, false)
	if err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	var wg sync.WaitGroup
	it := startBTCRoute(ctx, &config.Config{}, route, &wg, ln, dialer)
	t.Cleanup(func() { cancel(); wg.Wait() })

	miner := sv1.NewClient(ln.Addr().String(), sv1.WithClientCredentials("bc1qminer.S2101", "x"))
	t.Cleanup(func() { _ = miner.Close() })
	sess, err := miner.Connect(ctx)
	if err != nil {
		t.Fatal(err)
	}

	sendTestSV2Job(t, ctx, sv2Pool, 0xa0)
	job := nextTestEvent(t, ctx, miner, transport.EvJob).Job
	en2 := bytes.Repeat([]byte{0x11}, sess.ExtranonceSize)
	if err := miner.Submit(ctx, transport.Share{
		Worker: "bc1qminer.S2101", JobID: job.ID, Extranonce: en2, Nonce: 12,
		Version: job.BTC.Version, NTime: job.BTC.NTime, SubmittedAt: time.Now(),
	}); err != nil {
		t.Fatal(err)
	}

	select {
	case msg := <-sv2Pool.Submissions:
		if _, ok := msg.(*sv2.SubmitSharesExtended); !ok {
			t.Fatalf("expected SubmitSharesExtended, got %T", msg)
		}
	case <-ctx.Done():
		t.Fatal("timed out waiting for SV2 share submission")
	}

	snap := it.agg.Snapshot()
	for snap.Accepted < 1 && ctx.Err() == nil {
		time.Sleep(5 * time.Millisecond)
		snap = it.agg.Snapshot()
	}
	if !dialCalled {
		t.Fatal("expected UpstreamDialer hook to be invoked")
	}
	if snap.Accepted != 1 || snap.SplitActive || sv2Pool.LastOpenUserIdentity() != "bc1qminer.S2101" {
		t.Fatalf("unexpected single-pool SV2 state: snap=%+v user=%q", snap, sv2Pool.LastOpenUserIdentity())
	}
}

func TestSV1PerASICVsAggregateOverride(t *testing.T) {
	for _, channel := range []string{"per-asic", "aggregate"} {
		t.Run(channel, func(t *testing.T) {
			t.Parallel()
			pool, err := sv1test.Start([]byte{0xa1, 1, 2, 3}, 4, 0x1fffe000)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(pool.Close)

			ln, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = ln.Close() })

			route, err := config.NormalizeRouteConfig(config.RouteConfig{
				Coin: "BTC", ListenAddr: ln.Addr().String(),
				SV2Channel: channel, UpstreamMode: "passthrough",
				Upstreams: []config.UpstreamPoolConfig{
					{ID: "f2pool", Slug: "f2pool-btc", URL: "stratum+tcp://" + pool.Addr(), Enabled: true, WeightPct: 100, IdentityMode: "override", AccountOverride: "nrg"},
				},
			}, false)
			if err != nil {
				t.Fatal(err)
			}

			ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
			var wg sync.WaitGroup
			it := startBTCRoute(ctx, &config.Config{}, route, &wg, ln, nil)
			t.Cleanup(func() { cancel(); wg.Wait() })

			logins := []string{"wallet.S2101", "wallet.Q1"}
			miners := make([]*sv1.Client, 0, len(logins))
			sessions := make([]transport.SessionInfo, 0, len(logins))
			for _, login := range logins {
				m := sv1.NewClient(ln.Addr().String(), sv1.WithClientCredentials(login, "x"))
				t.Cleanup(func() { _ = m.Close() })
				s, err := m.Connect(ctx)
				if err != nil {
					t.Fatal(err)
				}
				miners = append(miners, m)
				sessions = append(sessions, s)
			}

			sendTestSV1Job(pool, 0xc0)
			for i, m := range miners {
				job := nextTestEvent(t, ctx, m, transport.EvJob).Job
				en2 := bytes.Repeat([]byte{byte(0x11 + i)}, sessions[i].ExtranonceSize)
				if err := m.Submit(ctx, transport.Share{
					Worker: logins[i], JobID: job.ID, Extranonce: en2, Nonce: uint32(100 + i),
					Version: job.BTC.Version, NTime: job.BTC.NTime, SubmittedAt: time.Now(),
				}); err != nil {
					t.Fatal(err)
				}
			}

			var shares []sv1test.SubmittedShare
			for len(shares) < 2 && ctx.Err() == nil {
				shares = pool.SnapshotSubmits()
				if len(shares) < 2 {
					time.Sleep(5 * time.Millisecond)
				}
			}
			gotWorkers := map[string]bool{}
			for _, sh := range shares {
				gotWorkers[sh.Worker] = true
			}
			if channel == "per-asic" {
				if !gotWorkers["nrg.S2101"] || !gotWorkers["nrg.Q1"] {
					t.Fatalf("per-asic override must submit as nrg.S2101 and nrg.Q1, got %+v", shares)
				}
			} else if len(gotWorkers) != 1 || !gotWorkers["nrg"] {
				t.Fatalf("aggregate override must submit under single worker nrg, got %+v", shares)
			}

			snap := it.agg.Snapshot()
			for snap.Accepted < 2 && ctx.Err() == nil {
				time.Sleep(5 * time.Millisecond)
				snap = it.agg.Snapshot()
			}
			if snap.Accepted != 2 {
				t.Fatalf("expected 2 accepted shares, got %+v", snap)
			}
		})
	}
}

func TestUnknownASICModelProxiesCleanly(t *testing.T) {
	t.Parallel()
	pool, err := sv1test.Start([]byte{0xb1, 1, 2, 3}, 4, 0x1fffe000)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })

	route, err := config.NormalizeRouteConfig(config.RouteConfig{
		Coin: "BTC", ListenAddr: ln.Addr().String(),
		SV2Channel: "per-asic", UpstreamMode: "passthrough",
		Upstreams: []config.UpstreamPoolConfig{
			{ID: "pool", URL: "stratum+tcp://" + pool.Addr(), Enabled: true, WeightPct: 100},
		},
	}, false)
	if err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	var wg sync.WaitGroup
	it := startBTCRoute(ctx, &config.Config{}, route, &wg, ln, nil)
	t.Cleanup(func() { cancel(); wg.Wait() })

	miner := sv1.NewClient(ln.Addr().String(), sv1.WithClientCredentials("bc1q.mysteryrig", "x"))
	t.Cleanup(func() { _ = miner.Close() })
	sess, err := miner.Connect(ctx)
	if err != nil {
		t.Fatal(err)
	}
	sendTestSV1Job(pool, 0xd0)
	job := nextTestEvent(t, ctx, miner, transport.EvJob).Job
	en2 := bytes.Repeat([]byte{0x33}, sess.ExtranonceSize)
	if err := miner.Submit(ctx, transport.Share{
		Worker: "bc1q.mysteryrig", JobID: job.ID, Extranonce: en2, Nonce: 42,
		Version: job.BTC.Version, NTime: job.BTC.NTime, SubmittedAt: time.Now(),
	}); err != nil {
		t.Fatal(err)
	}
	snap := it.agg.Snapshot()
	for snap.Accepted < 1 && ctx.Err() == nil {
		time.Sleep(5 * time.Millisecond)
		snap = it.agg.Snapshot()
	}
	if snap.Accepted != 1 || len(snap.Workers) != 1 || snap.Workers[0].ASICModel != "unknown" {
		t.Fatalf("expected unknown model to proxy cleanly and report telemetry, got %+v", snap)
	}
}

func TestPerASICRapidReconnectSupersedesOldSession(t *testing.T) {
	t.Parallel()
	pool, err := sv1test.Start([]byte{0xc1, 1, 2, 3}, 4, 0x1fffe000)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })

	route, err := config.NormalizeRouteConfig(config.RouteConfig{
		Coin: "BTC", ListenAddr: ln.Addr().String(),
		SV2Channel: "per-asic", UpstreamMode: "passthrough",
		Upstreams: []config.UpstreamPoolConfig{
			{ID: "pool", URL: "stratum+tcp://" + pool.Addr(), Enabled: true, WeightPct: 100},
		},
	}, false)
	if err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	var wg sync.WaitGroup
	it := startBTCRoute(ctx, &config.Config{}, route, &wg, ln, nil)
	t.Cleanup(func() { cancel(); wg.Wait() })

	// Client A connects and authorizes as bc1qtest.S2101.
	minerA := sv1.NewClient(ln.Addr().String(), sv1.WithClientCredentials("bc1qtest.S2101", "x"))
	t.Cleanup(func() { _ = minerA.Close() })
	if _, err := minerA.Connect(ctx); err != nil {
		t.Fatal(err)
	}
	sendTestSV1Job(pool, 0xe1)
	jobA := nextTestEvent(t, ctx, minerA, transport.EvJob).Job
	if jobA == nil {
		t.Fatal("expected Client A to receive initial job")
	}

	// Keep Client A open; connect Client B with identical IP + worker (simulating Vnish daemon restart).
	minerB := sv1.NewClient(ln.Addr().String(), sv1.WithClientCredentials("bc1qtest.S2101", "x"))
	t.Cleanup(func() { _ = minerB.Close() })
	sessB, err := minerB.Connect(ctx)
	if err != nil {
		t.Fatal(err)
	}

	// Client A must be disconnected promptly (EvDown).
	nextTestEvent(t, ctx, minerA, transport.EvDown)

	// Only 1 active downstream session should remain.
	deadline := time.Now().Add(1 * time.Second)
	for len(it.btcSrv.Sessions()) != 1 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if got := len(it.btcSrv.Sessions()); got != 1 {
		t.Fatalf("expected exactly 1 active session after supersede, got %d", got)
	}

	// Client B receives a clean job and submits an accepted share with 0 rejects.
	sendTestSV1Job(pool, 0xe2)
	jobB := nextTestEvent(t, ctx, minerB, transport.EvJob).Job
	en2 := bytes.Repeat([]byte{0x55}, sessB.ExtranonceSize)
	if err := minerB.Submit(ctx, transport.Share{
		Worker: "bc1qtest.S2101", JobID: jobB.ID, Extranonce: en2, Nonce: 77,
		Version: jobB.BTC.Version, NTime: jobB.BTC.NTime, SubmittedAt: time.Now(),
	}); err != nil {
		t.Fatal(err)
	}
	snap := it.agg.Snapshot()
	for snap.Accepted < 1 && ctx.Err() == nil {
		time.Sleep(5 * time.Millisecond)
		snap = it.agg.Snapshot()
	}
	if snap.Accepted != 1 || snap.Rejected != 0 {
		t.Fatalf("expected Client B share accepted with 0 rejects, got %+v", snap)
	}
}
