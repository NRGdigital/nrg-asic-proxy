package zec

import (
	"bytes"
	"context"
	"encoding/hex"
	"math"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/NRGdigital/nrg-asic-proxy/internal/telemetry"
	"github.com/NRGdigital/nrg-asic-proxy/internal/transport"
	"github.com/NRGdigital/nrg-asic-proxy/internal/zec/zectest"
)

// All integration tests use net.Pipe and the virtual clock. Wait ensures both
// ends have processed queued messages before advancing past a timer boundary.
type rig struct {
	*Server
	pool *zectest.Pool
	lan  *zectest.Listener
	log  *telemetry.Recorder
}

func newRig(t *testing.T, prefix []byte, resume bool, opts ...Option) *rig {
	t.Helper()
	pool := zectest.NewPool(zectest.PoolOptions{Nonce1: prefix, Resume: resume})
	t.Cleanup(func() { pool.Close() })
	log := new(telemetry.Recorder)
	opts = append(opts, WithDialContext(pool.DialContext), WithTelemetry(log))
	srv, err := NewZIP301Server("stratum+tcp://mock.test:3337", opts...)
	check(t, err)
	lan := zectest.NewListener()
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- srv.Serve(ctx, lan) }()
	t.Cleanup(func() {
		cancel()
		check(t, <-done)
		if len(srv.Sessions()) != 0 {
			t.Error("miner leaked after Serve")
		}
	})
	synctest.Wait()
	return &rig{srv, pool, lan, log}
}

func check(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func (r *rig) dial(t *testing.T) *zectest.Miner {
	t.Helper()
	m, err := r.lan.Dial(t.Context())
	check(t, err)
	t.Cleanup(func() { m.Close() })
	return m
}

func (r *rig) start(t *testing.T, agent string) (*zectest.Miner, []byte) {
	t.Helper()
	m := r.dial(t)
	_, prefix, err := m.Subscribe(agent, "")
	check(t, err)
	check(t, m.Authorize("asic"))
	return m, prefix
}

const baseTime = 0x65112233

func testJob(id string, clean bool) transport.Job {
	return transport.Job{ID: id, Coin: transport.CoinZEC, Clean: clean, ZEC: &transport.ZECJob{
		Version: 4, Time: baseTime, Bits: 0x1c0ffff0, PrevHash: [32]byte{1, 2, 3}, MerkleRoot: [32]byte{4, 5, 6}, BlockCommitments: [32]byte{7, 8, 9},
	}}
}

func (r *rig) work(t *testing.T, miners ...*zectest.Miner) {
	t.Helper()
	var target transport.Target
	for i := range target {
		target[i] = 0xff
	}
	check(t, r.pool.SetTarget(target))
	check(t, r.pool.Notify(testJob("job", true)))
	for _, m := range miners {
		if msg := readMiner(t, m); msg.Method != "mining.set_target" || msg.Params[0] != strings.Repeat("ff", 32) {
			t.Fatalf("bad target %+v", msg)
		}
		msg := readMiner(t, m)
		if msg.Method != "mining.notify" || msg.Params[1] != "04000000" || msg.Params[5] != "33221165" || msg.Params[6] != "f0ff0f1c" || msg.Params[7] != true {
			t.Fatalf("bad notify %+v", msg)
		}
	}
}

func readMiner(t *testing.T, m *zectest.Miner) zectest.Message {
	t.Helper()
	check(t, m.SetReadDeadline(time.Now().Add(5*time.Second)))
	msg, err := m.Read()
	check(t, err)
	return msg
}

func testShare(prefix []byte, id uint64) transport.Share {
	return transport.Share{Seq: id, JobID: "job", Worker: "asic", NTime: baseTime,
		Extranonce:  bytes.Repeat([]byte{byte(id)}, 32-len(prefix)),
		ZECSolution: bytes.Repeat([]byte{0x5a}, 1344)}
}

func expectReply(t *testing.T, m *zectest.Miner, id uint64, code int) {
	t.Helper()
	var msg zectest.Message
	for {
		msg = readMiner(t, m)
		if msg.Method != "" {
			// Skip async mining.set_target / mining.notify pushed during reconnect.
			continue
		}
		break
	}
	if msg.ID != id || code == 0 && (msg.Result != true || msg.Error != nil) ||
		code != 0 && (msg.Result != nil || len(msg.Error) != 3 || msg.Error[0] != float64(code)) {
		t.Fatalf("expected reply id %d code %d, got %+v", id, code, msg)
	}
}

func TestAggregationAndLocalDrops(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		poolPrefix := []byte{0xde, 0xad, 0xbe, 0xef}
		r := newRig(t, poolPrefix, true, WithMaxNonce1Bytes(5))
		a, x := r.start(t, "bmminer-z15pro/1.0.0")
		b, y := r.start(t, "Antminer Z15K/2.1")
		if len(x) != 5 || len(y) != 5 || bytes.Equal(x, y) || !bytes.HasPrefix(x, poolPrefix) || !bytes.HasPrefix(y, poolPrefix) {
			t.Fatalf("nonce partitions %x %x", x, y)
		}
		sessions := r.Sessions()
		if len(sessions) != 2 || sessions[0].ID == sessions[1].ID || sessions[0].Extranonce2Size != 27 {
			t.Fatalf("sessions %+v", sessions)
		}
		for _, ss := range sessions {
			if (ss.ASICModel != "Antminer Z15K" || ss.Firmware != "2.1") && (ss.ASICModel != "Antminer Z15 Pro" || ss.Firmware != "1.0.0") {
				t.Fatalf("bad miner metadata %+v", ss)
			}
			ss.Extranonce1[0] = 0 // snapshots must not alias the active nonce
		}
		r.work(t, a, b)
		first, second := testShare(x, 3), testShare(y, 3)
		check(t, a.Submit(first))
		check(t, b.Submit(second))
		expectReply(t, a, 3, 0)
		expectReply(t, b, 3, 0)
		submitted := r.pool.Submitted()
		if len(submitted) != 2 || bytes.Equal(submitted[0].Extranonce, submitted[1].Extranonce) {
			t.Fatal("overlapping shares")
		}
		for _, s := range submitted {
			full := append(bytes.Clone(poolPrefix), s.Extranonce...)
			if len(full) != 32 || !bytes.HasPrefix(full, x) && !bytes.HasPrefix(full, y) || !bytes.Equal(full[5:], first.Extranonce) || s.NTime != baseTime || !bytes.Equal(s.ZECSolution, first.ZECSolution) {
				t.Fatalf("incorrectly reconstructed share %x", full)
			}
		}
		first.Seq = 4
		check(t, a.Submit(first))
		expectReply(t, a, 4, 22)
		check(t, r.pool.Notify(testJob("new", true)))
		readMiner(t, a)
		readMiner(t, b)
		check(t, b.Submit(second))
		expectReply(t, b, 3, 21)
		if len(r.pool.Submitted()) != 2 || r.log.Count(telemetry.KindShareDroppedDup) != 1 || r.log.Count(telemetry.KindShareDroppedStale) != 1 ||
			r.log.Bytes(telemetry.DirLANIn) == 0 || r.log.Bytes(telemetry.DirLANOut) == 0 {
			t.Fatal("local filtering or accounting failed")
		}
	})
}

func TestJobTargetsAndPoolRejection(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newRig(t, nil, true, WithCredentials("route", ""))
		m, n := r.start(t, "generic")
		r.work(t, m)
		check(t, r.pool.SetTarget(transport.Target{}))
		check(t, r.pool.Notify(testJob("hard", false)))
		readMiner(t, m)
		readMiner(t, m)
		a := testShare(n, 3)
		a.JobID = "hard"
		check(t, m.Submit(a))
		expectReply(t, m, 3, 23)
		a.JobID = "job"
		check(t, m.Submit(a))
		expectReply(t, m, 3, 0)
		r.pool.SetReject(true)
		check(t, m.Submit(testShare(n, 4)))
		expectReply(t, m, 4, 23)
		if got := r.pool.Submitted(); len(got) != 2 || got[0].Worker != "route" || r.log.Count(telemetry.KindShareFiltered) != 1 {
			t.Fatal("target or worker routing failed")
		}
	})
}

func TestKeepaliveJob_OnlyAfterSilenceThreshold(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newRig(t, nil, true)
		m, _ := r.start(t, "generic")
		r.work(t, m)
		time.Sleep(40 * time.Second)
		check(t, r.pool.Notify(testJob("fresh", false)))
		readMiner(t, m)
		r.pool.SetSilent(true)
		time.Sleep(45 * time.Second)
		synctest.Wait()
		if r.log.Count(telemetry.KindKeepaliveJob) != 0 {
			t.Fatal("keepalive at or before silence threshold")
		}
		time.Sleep(time.Second)
		synctest.Wait()
		msg := readMiner(t, m)
		if r.log.Count(telemetry.KindKeepaliveJob) != 1 || msg.Method != "mining.notify" || msg.Params[0] != "fresh" || msg.Params[5] != timeHex(baseTime+46) || msg.Params[7] != false {
			t.Fatalf("expected exactly one non-clean keepalive, got %+v", msg)
		}
		time.Sleep(44 * time.Second)
		synctest.Wait()
		if r.log.Count(telemetry.KindKeepaliveJob) != 1 {
			t.Fatal("keepalive repeated too early")
		}
	})
}

func TestKeepaliveJob_NTimeCappedByDrift(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newRig(t, nil, true)
		m, _ := r.start(t, "generic")
		r.work(t, m)
		for i := 0; i < 10; i++ {
			time.Sleep(45 * time.Second)
			if i == 0 {
				time.Sleep(time.Second)
			}
			msg := readMiner(t, m)
			if msg.Params[5] != timeHex(baseTime+uint32(min(46+i*45, 300))) {
				t.Fatalf("keepalive %d time = %v", i, msg.Params[5])
			}
		}
		j := testJob("wrap", true)
		j.ZEC.Time = math.MaxUint32 - 1
		check(t, r.pool.Notify(j))
		readMiner(t, m)
		time.Sleep(46 * time.Second)
		if got := readMiner(t, m).Params[5]; got != "ffffffff" {
			t.Fatalf("time wrapped to %v", got)
		}
	})
}

func TestOutageBufferCapAndReplay(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newRig(t, []byte{1, 2}, true, WithOutageBufferShares(2), WithOutageKeepalive(3*time.Second), WithMaxNTimeDrift(2*time.Second))
		m, n := r.start(t, "generic")
		r.work(t, m)
		r.pool.SetOutage(true)
		synctest.Wait()
		time.Sleep(4 * time.Second)
		if msg := readMiner(t, m); msg.Params[5] != timeHex(baseTime+2) {
			t.Fatalf("keepalive not capped %+v", msg)
		}
		for i := uint64(3); i <= 5; i++ {
			a := testShare(n, i)
			a.NTime += 2
			check(t, m.Submit(a))
		}
		expectReply(t, m, 5, 20)
		if len(r.pool.Submitted()) != 0 || len(r.Sessions()) != 1 || r.log.Count(telemetry.KindShareLostOutage) != 1 {
			t.Fatal("buffer cap failed")
		}
		r.pool.SetOutage(false)
		expectReply(t, m, 3, 0)
		expectReply(t, m, 4, 0)
		shares := r.pool.Submitted()
		if len(shares) != 2 || shares[0].NTime != baseTime+2 || shares[0].Extranonce[2] != 3 || shares[1].Extranonce[2] != 4 ||
			len(r.pool.Authorized()) != 2 || r.log.Count(telemetry.KindUpstreamResume) != 1 {
			t.Fatal("unexpected replay or reauthorization")
		}
	})
}

func TestOutageGraceExpiry(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newRig(t, nil, true, WithOutageGrace(2*time.Second))
		m, n := r.start(t, "generic")
		r.work(t, m)
		r.pool.SetOutage(true)
		synctest.Wait()
		check(t, m.Submit(testShare(n, 3)))
		time.Sleep(2 * time.Second)
		expectReply(t, m, 3, 20)
		check(t, m.Submit(testShare(n, 4)))
		expectReply(t, m, 4, 20)
		r.pool.SetOutage(false)
		time.Sleep(3 * time.Second)
		if r.log.Count(telemetry.KindShareLostOutage) != 2 || len(r.pool.Submitted()) != 0 {
			t.Fatal("expired shares replayed")
		}
	})
}

func TestOutageFreshSessionCannotReplay(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newRig(t, nil, false)
		m, n := r.start(t, "generic")
		r.work(t, m)
		r.pool.SetOutage(true)
		synctest.Wait()
		check(t, m.Submit(testShare(n, 3)))
		synctest.Wait()
		r.pool.SetOutage(false)
		expectReply(t, m, 3, 20)
		check(t, m.Submit(testShare(n, 4)))
		expectReply(t, m, 4, 21)
		if r.log.Count(telemetry.KindShareLostOutage) != 1 || len(r.pool.Submitted()) != 0 {
			t.Fatal("replayed into a different session")
		}
	})
}

func TestMalformedRequestsAndAuthorization(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newRig(t, nil, true)
		m := r.dial(t)
		if m.Authorize("asic") == nil {
			t.Fatal("authorized before subscription")
		}
		check(t, m.Send(1, "mining.subscribe", nil))
		expectReply(t, m, 1, 20)
		_, prefix, err := m.Subscribe("other", "")
		check(t, err)
		if m.Authorize("") == nil {
			t.Fatal("empty worker accepted")
		}
		check(t, m.Submit(testShare(prefix, 3)))
		expectReply(t, m, 3, 24)
		check(t, m.Authorize("asic"))
		check(t, m.Send(4, "mining.submit", "asic", "job", timeHex(baseTime), hex.EncodeToString(make([]byte, 32-len(prefix))), strings.Repeat("00", 1347)))
		expectReply(t, m, 4, 20)
		check(t, m.Send(5, "mining.submit", "asic"))
		expectReply(t, m, 5, 20)
		check(t, m.Send(6, "mining.unknown", strings.Repeat("x", 100000)))
		expectReply(t, m, 6, 20)
		_, _ = m.Write([]byte(strings.Repeat("x", maxLine) + "\n"))
		if _, err := m.Read(); err == nil {
			t.Fatal("oversize request did not disconnect")
		}
	})
}
