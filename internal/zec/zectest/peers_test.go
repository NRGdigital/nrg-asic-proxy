package zectest

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"net"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/NRGdigital/nrg-asic-proxy/internal/transport"
)

func check(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func dial(t *testing.T, pool *Pool) *Miner {
	t.Helper()
	conn, err := pool.DialContext(t.Context(), "", "")
	check(t, err)
	t.Cleanup(func() { conn.Close() })
	check(t, conn.SetDeadline(time.Now().Add(5*time.Second)))
	return NewMiner(conn)
}

func read(t *testing.T, miner *Miner) Message {
	t.Helper()
	msg, err := miner.Read()
	check(t, err)
	return msg
}

func TestPoolAndMiner(t *testing.T) {
	prefix := []byte{1, 2, 3, 4}
	p := NewPool(PoolOptions{Nonce1: prefix, Resume: true})
	defer p.Close()
	m := dial(t, p)
	id, n1, err := m.Subscribe("test/1", "")
	check(t, err)
	if id == "" || !bytes.Equal(n1, prefix) {
		t.Fatal("missing session or wrong nonce prefix")
	}
	job := transport.Job{ID: "job", ZEC: &transport.ZECJob{Version: 4, Time: 0x65112233}, Clean: true}
	p.SetSilent(true)
	check(t, p.Notify(job))
	p.SetSilent(false)
	check(t, p.SetTarget(transport.Target{0xaa}))
	check(t, m.Authorize("rig"))
	check(t, p.Notify(job))
	target, notify := read(t, m), read(t, m)
	if target.Method != "mining.set_target" || target.Params[0] != "aa"+strings.Repeat("00", 31) ||
		notify.Method != "mining.notify" || notify.Params[5] != "33221165" || notify.Params[7] != true {
		t.Fatalf("unexpected notifications: %+v, %+v", target, notify)
	}
	s := transport.Share{Seq: 3, Worker: "rig", JobID: "job", NTime: job.ZEC.Time,
		Extranonce: bytes.Repeat([]byte{0xff}, 28), ZECSolution: bytes.Repeat([]byte{0x44}, 1344)}
	check(t, m.Submit(s))
	if msg := read(t, m); msg.ID != s.Seq || msg.Result != true {
		t.Fatalf("expected acceptance, got %+v", msg)
	}
	p.SetReject(true)
	s2 := s
	s2.Seq++
	check(t, m.Submit(s2))
	if msg := read(t, m); msg.ID != s2.Seq || msg.Error[0] != float64(23) {
		t.Fatalf("expected rejection, got %+v", msg)
	}
	if !reflect.DeepEqual(p.Submitted(), []transport.Share{s, s2}) || !slices.Equal(p.Authorized(), []string{"rig"}) {
		t.Fatal("recorded shares or authorizations differ")
	}
	p.SetOutage(true)
	if _, err := m.Read(); err == nil {
		t.Fatal("connected during outage")
	}
	if _, err := p.DialContext(t.Context(), "", ""); !errors.Is(err, net.ErrClosed) || p.Notify(job) == nil {
		t.Fatal("dial or notification succeeded during outage")
	}
	p.SetOutage(false)
	m = dial(t, p)
	resumed, n1, err := m.Subscribe("test/1", id)
	check(t, err)
	if resumed != id || !bytes.Equal(n1, prefix) {
		t.Fatal("failed to resume")
	}
	check(t, m.Submit(s))
	if msg := read(t, m); msg.Error[0] != float64(24) {
		t.Fatal("resume must require reauthorization")
	}
}

func TestInvalidRPC(t *testing.T) {
	p := NewPool(PoolOptions{})
	defer p.Close()
	m := dial(t, p)
	if m.Authorize("early") == nil || p.Notify(transport.Job{}) == nil {
		t.Fatal("accepted early authorization or missing job")
	}
	id, n1, err := m.Subscribe("test", "unknown")
	check(t, err)
	if id != "" || len(n1) != 0 {
		t.Fatal("expected null session and empty prefix")
	}
	check(t, m.Authorize("rig"))
	if m.Submit(transport.Share{}) == nil {
		t.Fatal("empty solution accepted")
	}
	for _, args := range [][]any{{1}, {"rig"}, {"rig", "job", "00", "00", "00"}} {
		check(t, m.Send(3, "mining.submit", args...))
		if msg := read(t, m); msg.Error[0] != float64(20) {
			t.Fatalf("expected error, got %+v", msg)
		}
	}
}

func TestListener(t *testing.T) {
	l := NewListener()
	defer l.Close()
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := l.Dial(ctx); !errors.Is(err, context.Canceled) {
		t.Fatal("canceled dial did not fail")
	}
	go func() {
		conn, err := l.Accept()
		if err == nil {
			defer conn.Close()
			conn.Write([]byte(strings.Repeat(" ", 70000) + "{\"id\":42}\n"))
		}
	}()
	m, err := l.Dial(t.Context())
	check(t, err)
	defer m.Close()
	check(t, m.SetDeadline(time.Now().Add(5*time.Second)))
	if read(t, m).ID != 42 {
		t.Fatal("missing response on large frame")
	}
	check(t, l.Close())
	if _, err := l.Accept(); !errors.Is(err, net.ErrClosed) {
		t.Fatal("accept after close")
	}
	if _, err := l.Dial(t.Context()); !errors.Is(err, net.ErrClosed) {
		t.Fatal("dial after close")
	}
	if _, err := readMessage(bufio.NewReader(strings.NewReader(strings.Repeat(" ", 4<<20) + "{}\n"))); err == nil {
		t.Fatal("oversize message accepted")
	}
}
