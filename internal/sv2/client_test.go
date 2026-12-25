package sv2_test

import (
	"context"
	"testing"
	"time"

	"github.com/NRGdigital/nrg-asic-proxy/internal/sv2"
	"github.com/NRGdigital/nrg-asic-proxy/internal/sv2/sv2test"
	"github.com/NRGdigital/nrg-asic-proxy/internal/telemetry"
	"github.com/NRGdigital/nrg-asic-proxy/internal/transport"
)

func waitEvent(t *testing.T, ch <-chan transport.Event, want transport.EventKind) transport.Event {
	t.Helper()
	deadline := time.After(3 * time.Second)
	for {
		select {
		case ev, ok := <-ch:
			if !ok {
				t.Fatalf("events channel closed while waiting for %s", want)
			}
			if ev.Kind == want {
				return ev
			}
		case <-deadline:
			t.Fatalf("timeout waiting for %s", want)
		}
	}
}

func TestClient_FutureJob_SetNewPrevHash_EmitsCleanTrue(t *testing.T) {
	pool, err := sv2test.New(sv2test.Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()

	rec := &telemetry.Recorder{}
	c, err := sv2.NewClient(pool.URL, sv2.WithPoolSlug("mock-sv2"), sv2.WithWorker("w1"), sv2.WithSink(rec), sv2.WithDialer(pool.DialContext))
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	sess, err := c.Connect(ctx)
	if err != nil {
		t.Fatalf("Connect: %v", err)
	}
	if sess.Protocol != transport.ProtoSV2 || !sess.Encrypted || sess.ExtranonceSize != 8 {
		t.Fatalf("unexpected session: %+v", sess)
	}

	// Send future job (MinNTime == nil) — must NOT emit EvJob yet.
	if err := pool.Send(&sv2.NewExtendedMiningJob{
		ChannelID:             sv2test.ChannelID,
		JobID:                 101,
		MinNTime:              nil,
		Version:               0x20000000,
		VersionRollingAllowed: true,
		CoinbaseTxPrefix:      []byte{1, 2},
		CoinbaseTxSuffix:      []byte{3, 4},
	}); err != nil {
		t.Fatal(err)
	}
	// Now activate it with SetNewPrevHash — MUST emit EvJob with Clean: true.
	var prev [32]byte
	prev[0] = 0xab
	if err := pool.Send(&sv2.SetNewPrevHash{
		ChannelID: sv2test.ChannelID,
		JobID:     101,
		PrevHash:  prev,
		MinNTime:  1700000100,
		NBits:     0x1d00ffff,
	}); err != nil {
		t.Fatal(err)
	}

	ev := waitEvent(t, c.Events(), transport.EvJob)
	if ev.Job == nil || ev.Job.ID != "101" || !ev.Job.Clean || ev.Job.BTC.NTime != 1700000100 || ev.Job.BTC.PrevHash != prev {
		t.Fatalf("unexpected future job activation: %+v", ev.Job)
	}

	// Submit accepted share & rejected share (nonce 0xffffffff triggers SubmitSharesError in sv2test).
	if err := c.Submit(ctx, transport.Share{Seq: 1, JobID: "101", Worker: "w1", Extranonce: make([]byte, 8), NTime: 1700000100, Nonce: 1, Version: 0x20000000, SubmittedAt: time.Now()}); err != nil {
		t.Fatal(err)
	}
	r1 := waitEvent(t, c.Events(), transport.EvResult)
	if r1.Result.Seq != 1 || !r1.Result.Accepted {
		t.Fatalf("expected accepted result, got %+v", r1.Result)
	}

	if err := c.Submit(ctx, transport.Share{Seq: 2, JobID: "101", Worker: "w1", Extranonce: make([]byte, 8), NTime: 1700000100, Nonce: 0xffffffff, Version: 0x20000000, SubmittedAt: time.Now()}); err != nil {
		t.Fatal(err)
	}
	r2 := waitEvent(t, c.Events(), transport.EvResult)
	if r2.Result.Seq != 2 || r2.Result.Accepted || r2.Result.Reason != "duplicate-share" {
		t.Fatalf("expected rejected result, got %+v", r2.Result)
	}

	st := c.Stats()
	if st.BytesIn == 0 || st.BytesOut == 0 || st.FramesIn == 0 || st.FramesOut == 0 {
		t.Fatalf("expected non-zero WireStats: %+v", st)
	}
	_ = c.Close()
	_ = c.Close()
}

func TestClient_ActiveJobAndPrevHash_EmitCleanTrue(t *testing.T) {
	pool, err := sv2test.New(sv2test.Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()

	c, err := sv2.NewClient(pool.URL, sv2.WithDialer(pool.DialContext))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if _, err := c.Connect(ctx); err != nil {
		t.Fatalf("Connect: %v", err)
	}

	// SetNewPrevHash without a cached future template must set pendingClean so next job emits Clean: true.
	var prev [32]byte
	prev[0] = 0xcd
	if err := pool.Send(&sv2.SetNewPrevHash{ChannelID: sv2test.ChannelID, JobID: 99, PrevHash: prev, MinNTime: 1700000000, NBits: 0x1d00ffff}); err != nil {
		t.Fatal(err)
	}
	ntime := uint32(1700000050)
	if err := pool.Send(&sv2.NewExtendedMiningJob{
		ChannelID:        sv2test.ChannelID,
		JobID:            102,
		MinNTime:         &ntime,
		Version:          0x20000000,
		CoinbaseTxPrefix: []byte{1},
		CoinbaseTxSuffix: []byte{2},
	}); err != nil {
		t.Fatal(err)
	}
	ev := waitEvent(t, c.Events(), transport.EvJob)
	if ev.Job == nil || ev.Job.ID != "102" || !ev.Job.Clean || ev.Job.BTC.NTime != 1700000050 || ev.Job.BTC.PrevHash != prev {
		t.Fatalf("expected Clean=true after SetNewPrevHash without future template, got %+v", ev.Job)
	}

	// Back-to-back (<2s) same-PrevHash burst job emits Clean: false so downstream does not wipe in-flight work.
	ntime2 := uint32(1700000110)
	if err := pool.Send(&sv2.NewExtendedMiningJob{
		ChannelID:        sv2test.ChannelID,
		JobID:            103,
		MinNTime:         &ntime2,
		Version:          0x20000000,
		CoinbaseTxPrefix: []byte{1, 9},
		CoinbaseTxSuffix: []byte{2},
	}); err != nil {
		t.Fatal(err)
	}
	ev2 := waitEvent(t, c.Events(), transport.EvJob)
	if ev2.Job == nil || ev2.Job.ID != "103" || ev2.Job.Clean || ev2.Job.BTC.NTime != 1700000110 {
		t.Fatalf("expected Clean=false on immediate <2s same-PrevHash burst job, got %+v", ev2.Job)
	}

	// New PrevHash forces Clean: true again on the next job.
	var prev2 [32]byte
	prev2[0] = 0xef
	if err := pool.Send(&sv2.SetNewPrevHash{ChannelID: sv2test.ChannelID, JobID: 104, PrevHash: prev2, MinNTime: 1700000170, NBits: 0x1d00ffff}); err != nil {
		t.Fatal(err)
	}
	ntime3 := uint32(1700000175)
	if err := pool.Send(&sv2.NewExtendedMiningJob{
		ChannelID:        sv2test.ChannelID,
		JobID:            105,
		MinNTime:         &ntime3,
		Version:          0x20000000,
		CoinbaseTxPrefix: []byte{2, 9},
		CoinbaseTxSuffix: []byte{3},
	}); err != nil {
		t.Fatal(err)
	}
	ev3 := waitEvent(t, c.Events(), transport.EvJob)
	if ev3.Job == nil || ev3.Job.ID != "105" || !ev3.Job.Clean {
		t.Fatalf("expected Clean=true after new SetNewPrevHash, got %+v", ev3.Job)
	}
}

func TestClient_OpenChannelEmitsTargetBeforeFirstJob(t *testing.T) {
	pool, err := sv2test.New(sv2test.Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()

	c, err := sv2.NewClient(pool.URL, sv2.WithDialer(pool.DialContext))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if _, err := c.Connect(ctx); err != nil {
		t.Fatalf("Connect: %v", err)
	}
	var prev [32]byte
	prev[0] = 0x11
	_ = pool.Send(&sv2.SetNewPrevHash{ChannelID: sv2test.ChannelID, JobID: 1, PrevHash: prev, MinNTime: 1700000000, NBits: 0x1d00ffff})
	nt := uint32(1700000001)
	_ = pool.Send(&sv2.NewExtendedMiningJob{ChannelID: sv2test.ChannelID, JobID: 1, MinNTime: &nt, Version: 0x20000000, CoinbaseTxPrefix: []byte{1}, CoinbaseTxSuffix: []byte{2}})

	// Confirm EvTarget arrives strictly before EvJob.
	sawTarget := false
	deadline := time.After(3 * time.Second)
	for {
		select {
		case ev := <-c.Events():
			if ev.Kind == transport.EvTarget {
				sawTarget = true
			}
			if ev.Kind == transport.EvJob {
				if !sawTarget {
					t.Fatal("EvJob arrived before initial EvTarget from OpenExtendedMiningChannelSuccess")
				}
				return
			}
		case <-deadline:
			t.Fatal("timeout waiting for EvTarget + EvJob")
		}
	}
}

func TestClient_AuthorityAndCertRejections(t *testing.T) {
	cases := []struct {
		name string
		opts sv2test.Options
	}{
		{"wrong_authority", sv2test.Options{WrongAuthority: true}},
		{"expired_cert", sv2test.Options{Expired: true}},
		{"bad_signature", sv2test.Options{BadSignature: true}},
		{"setup_error", sv2test.Options{SetupError: "unsupported-version"}},
		{"open_error", sv2test.Options{OpenError: "invalid-user"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			pool, err := sv2test.New(tc.opts)
			if err != nil {
				t.Fatal(err)
			}
			defer pool.Close()
			c, err := sv2.NewClient(pool.URL, sv2.WithDialer(pool.DialContext))
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close()
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			if _, err := c.Connect(ctx); err == nil {
				t.Fatalf("expected error for %s, got nil", tc.name)
			}
		})
	}
}

func TestClient_StandardChannelRoundTrip(t *testing.T) {
	pool, err := sv2test.New(sv2test.Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()

	c, err := sv2.NewClient(pool.URL, sv2.WithStandardChannel(), sv2.WithDialer(pool.DialContext))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if _, err := c.Connect(ctx); err != nil {
		t.Fatalf("Connect standard: %v", err)
	}
	if err := pool.Send(&sv2.NewMiningJob{ChannelID: sv2test.ChannelID, JobID: 7, MinNTime: nil, Version: 0x20000000}); err != nil {
		t.Fatal(err)
	}
	if err := pool.Send(&sv2.SetNewPrevHash{ChannelID: sv2test.ChannelID, JobID: 7, MinNTime: 1700000200, NBits: 0x1d00ffff}); err != nil {
		t.Fatal(err)
	}
	ev := waitEvent(t, c.Events(), transport.EvJob)
	if !ev.Job.Clean || ev.Job.ID != "7" {
		t.Fatalf("unexpected standard job: %+v", ev.Job)
	}
	if err := c.Submit(ctx, transport.Share{Seq: 9, JobID: "7", Nonce: 42, NTime: 1700000200, Version: 0x20000000, SubmittedAt: time.Now()}); err != nil {
		t.Fatal(err)
	}
	res := waitEvent(t, c.Events(), transport.EvResult)
	if res.Result.Seq != 9 || !res.Result.Accepted {
		t.Fatalf("unexpected standard submit result: %+v", res.Result)
	}
}

func TestClient_DefaultNominalHashRateAndUpdateChannel(t *testing.T) {
	pool, err := sv2test.New(sv2test.Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()

	// No WithNominalHashRate passed -> must default to 1e12 H/s (never 0).
	c, err := sv2.NewClient(pool.URL, sv2.WithPoolSlug("test-sv2"), sv2.WithWorker("bc1q.q1"), sv2.WithDialer(pool.DialContext))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if _, err := c.Connect(ctx); err != nil {
		t.Fatalf("Connect: %v", err)
	}
	if got := pool.LastOpenNominalHashRate(); got != sv2.DefaultNominalHashRate || got <= 0 {
		t.Fatalf("expected non-zero default NominalHashRate=%v, got %v", sv2.DefaultNominalHashRate, got)
	}

	const liveRate = float32(90.5e12)
	if err := c.UpdateChannel(liveRate); err != nil {
		t.Fatalf("UpdateChannel: %v", err)
	}
	select {
	case upd := <-pool.Updates:
		if upd.ChannelID != sv2test.ChannelID || upd.NominalHashRate != liveRate {
			t.Fatalf("unexpected UpdateChannel: %+v", upd)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timeout waiting for UpdateChannel frame at mock pool")
	}

	// UpdateChannelError must be logged without tearing down the mining channel.
	if err := pool.Send(&sv2.UpdateChannelError{ChannelID: sv2test.ChannelID, ErrorCode: "invalid-nominal-hashrate"}); err != nil {
		t.Fatal(err)
	}
	const nextRate = float32(92e12)
	if err := c.UpdateChannel(nextRate); err != nil {
		t.Fatalf("UpdateChannel after error failed (channel closed?): %v", err)
	}
	select {
	case upd := <-pool.Updates:
		if upd.NominalHashRate != nextRate {
			t.Fatalf("unexpected second UpdateChannel: %+v", upd)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("channel should remain open after UpdateChannelError")
	}
}
