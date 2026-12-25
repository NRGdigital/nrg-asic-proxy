package zec

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"math/big"
	"net"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/NRGdigital/nrg-asic-proxy/internal/telemetry"
	"github.com/NRGdigital/nrg-asic-proxy/internal/transport"
	"github.com/NRGdigital/nrg-asic-proxy/internal/zec/zectest"
)

func poolClient(t *testing.T, endpoint string, dial func(context.Context, string, string) (net.Conn, error), opts ...Option) *Client {
	t.Helper()
	c, err := NewClient(endpoint, append(opts, WithDialContext(dial))...)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	return c
}

func nextPoolEvent(t *testing.T, c *Client, kind transport.EventKind) transport.Event {
	t.Helper()
	select {
	case ev := <-c.Events():
		if ev.Kind != kind {
			t.Fatalf("expected %s, got %+v", kind, ev)
		}
		return ev
	case <-time.After(3 * time.Second):
		t.Fatalf("timeout waiting for %s", kind)
		return transport.Event{}
	}
}

func TestClientZIP301RoundTrip(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	prefix := []byte{0xab, 0x12, 0xcd}
	p := zectest.NewPool(zectest.PoolOptions{Nonce1: prefix, Resume: true})
	defer p.Close()
	rec := &telemetry.Recorder{}
	c := poolClient(t, "stratum+tcp://pool.test:4321", p.DialContext, WithCredentials("first", ""), WithPoolSlug("lab"), WithTelemetry(rec))
	setup, finish := context.WithCancel(ctx)
	info, err := c.Connect(setup)
	finish()
	if err != nil || info.SessionID == "" || info.Resumed || info.Encrypted || info.PoolSlug != "lab" ||
		info.Protocol != transport.ProtoZIP301 || !bytes.Equal(info.ExtranoncePrefix, prefix) || info.ExtranonceSize != 29 {
		t.Fatalf("session %+v, err %v", info, err)
	}
	info.ExtranoncePrefix[0] = 0
	if !bytes.Equal(nextPoolEvent(t, c, transport.EvSession).Session.ExtranoncePrefix, prefix) {
		t.Fatal("session event shared mutable prefix with caller")
	}
	if _, err := c.Connect(ctx); err == nil {
		t.Fatal("connected twice")
	}
	if err := c.Authorize(ctx, "second"); err != nil {
		t.Fatal(err)
	}
	target := transport.Target{0: 0x09, 31: 0x81}
	z := transport.ZECJob{Version: 4, Time: 0x65432110, Bits: 0x1c0ffff0}
	z.PrevHash[0], z.MerkleRoot[31], z.BlockCommitments[16] = 1, 2, 3
	if err := p.SetTarget(target); err != nil {
		t.Fatal(err)
	}
	if err := p.Notify(transport.Job{ID: "unknown", ZEC: &transport.ZECJob{Version: 5}}); err != nil {
		t.Fatal(err)
	}
	if err := p.Notify(transport.Job{ID: "work", Clean: true, ZEC: &z}); err != nil {
		t.Fatal(err)
	}
	if got := nextPoolEvent(t, c, transport.EvTarget).Target; *got != target {
		t.Fatalf("target %x", *got)
	}
	job := nextPoolEvent(t, c, transport.EvJob).Job
	if job.ID != "work" || !job.Clean || job.Target != target || job.Coin != transport.CoinZEC || *job.ZEC != z || job.ReceivedAt.IsZero() {
		t.Fatalf("job %+v", job)
	}
	share := transport.Share{Seq: 101, JobID: job.ID, NTime: z.Time, Extranonce: bytes.Repeat([]byte{0x41}, 29), ZECSolution: bytes.Repeat([]byte{0x63}, 1344)}
	if err := c.Submit(ctx, share); err != nil {
		t.Fatal(err)
	}
	share.Extranonce[0], share.ZECSolution[0] = 1, 2
	if r := nextPoolEvent(t, c, transport.EvResult).Result; !r.Accepted || r.Seq != 101 || r.RTT < 0 {
		t.Fatalf("ack %+v", r)
	}
	p.SetReject(true)
	share.Seq, share.Worker = 102, "second"
	if err := c.Submit(ctx, share); err != nil {
		t.Fatal(err)
	}
	if r := nextPoolEvent(t, c, transport.EvResult).Result; r.Accepted || r.Code != 23 || r.Reason != "low difficulty share" || r.Seq != 102 {
		t.Fatalf("rejection %+v", r)
	}
	got := p.Submitted()
	if len(got) != 2 || got[0].Worker != "first" || got[1].Worker != "second" || got[0].JobID != "work" ||
		got[0].NTime != z.Time || got[0].Extranonce[0] != 0x41 || got[0].ZECSolution[0] != 0x63 ||
		!bytes.Equal(got[1].Extranonce, share.Extranonce) || !bytes.Equal(got[1].ZECSolution, share.ZECSolution) {
		t.Fatal("wire submission differs from enqueued share")
	}
	share.ZECSolution = share.ZECSolution[1:]
	if err := c.Submit(ctx, share); err == nil {
		t.Fatal("accepted short solution")
	}
	share.Extranonce = nil
	if err := c.Submit(ctx, share); err == nil {
		t.Fatal("accepted short nonce")
	}

	p.SetOutage(true)
	if nextPoolEvent(t, c, transport.EvDown).Err == nil {
		t.Fatal("missing pool error")
	}
	if _, err := c.Connect(ctx); err == nil {
		t.Fatal("connected during outage")
	}
	p.SetOutage(false)
	reconnected, err := c.Connect(ctx)
	if err != nil || !reconnected.Resumed || reconnected.SessionID != info.SessionID ||
		!slices.Equal(p.Authorized(), []string{"first", "second", "first"}) {
		t.Fatalf("failed to resume and reauthorize %+v: %v", reconnected, err)
	}
	nextPoolEvent(t, c, transport.EvSession)
	st := c.Stats()
	if st.Reconnects != 1 || st.FramesIn != 10 || st.FramesOut != 7 ||
		int64(st.BytesIn) != rec.Bytes(telemetry.DirWANIn) || int64(st.BytesOut) != rec.Bytes(telemetry.DirWANOut) {
		t.Fatalf("wire stats %+v", st)
	}
	for kind, n := range map[string]int{
		telemetry.KindUpstreamConnect: 2, telemetry.KindUpstreamResume: 1, telemetry.KindUpstreamDown: 1,
		telemetry.KindJob: 1, telemetry.KindShareForwarded: 2, telemetry.KindShareAck: 2, telemetry.KindAuthorize: 3,
	} {
		if got := rec.Count(kind); got != n {
			t.Errorf("%s count %d, want %d", kind, got, n)
		}
	}
	if c.Close() != nil || c.Close() != nil {
		t.Fatal("close failed")
	}
	if _, ok := <-c.Events(); ok {
		t.Fatal("event stream still open")
	}
	if _, err := c.Connect(ctx); !errors.Is(err, net.ErrClosed) {
		t.Fatal(err)
	}
	if !errors.Is(c.Authorize(ctx, "first"), net.ErrClosed) || !errors.Is(c.Submit(ctx, share), net.ErrClosed) {
		t.Fatal("closed request")
	}
}

// pipePool uses a single in-memory connection with a bounded lifetime even
// when an assertion fails in a script.
func pipePool(t *testing.T, endpoint string, opts ...Option) (*Client, net.Conn) {
	t.Helper()
	local, peer := net.Pipe()
	t.Cleanup(func() { peer.Close(); local.Close() })
	deadline := time.Now().Add(5 * time.Second)
	local.SetDeadline(deadline)
	peer.SetDeadline(deadline)
	c := poolClient(t, endpoint, func(context.Context, string, string) (net.Conn, error) { return local, nil }, opts...)
	return c, peer
}

func TestClientTLSAndReorderedResults(t *testing.T) {
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	cert := &x509.Certificate{
		SerialNumber: big.NewInt(1), DNSNames: []string{"pool.test"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, cert, cert, pub, key)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	cfg := &tls.Config{RootCAs: x509.NewCertPool()}
	cfg.RootCAs.AddCert(leaf)
	c, peer := pipePool(t, "stratum+ssl://pool.test:4321", WithTLSConfig(cfg), WithSessionID("prior"), WithUserAgent("rig"))
	server := tls.Server(peer, &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}})
	hello := "{\"id\":1,\"method\":\"mining.subscribe\",\"params\":[\"rig\",\"prior\",\"pool.test\",4321]}\n"
	incoming := "{\"id\":null,\"method\":\"mining.set_target\",\"params\":[\"" + strings.Repeat("ff", 32) + "\"]}\n" +
		"{\"id\":1,\"result\":[null,\"\"],\"error\":null}\n"
	go func() {
		defer peer.Close()
		reader := bufio.NewReader(server)
		if line, err := readLine(reader); err != nil || string(line) != hello {
			return
		}
		// Cross the clock resolution even on coarse Windows timers.
		time.Sleep(2 * time.Millisecond)
		io.WriteString(server, incoming)
		for range 2 {
			if _, err := readLine(reader); err != nil {
				return
			}
		}
		time.Sleep(2 * time.Millisecond)
		io.WriteString(server, "{\"id\":4,\"result\":true}\n{\"id\":3,\"result\":false}\n")
	}()
	info, err := c.Connect(t.Context())
	if err != nil || info.Resumed || info.SessionID != "" || !info.Encrypted || cfg.ServerName != "" {
		t.Fatalf("TLS session %+v, err %v", info, err)
	}
	nextPoolEvent(t, c, transport.EvSession)
	nextPoolEvent(t, c, transport.EvTarget)
	if st := c.Stats(); st.HandshakeRTT <= 0 || st.BytesIn != uint64(len(incoming)) || st.BytesOut != uint64(len(hello)) {
		t.Fatalf("frame byte accounting %+v", st)
	}
	for _, seq := range []uint64{94, 27} {
		share := transport.Share{Seq: seq, Worker: "test", JobID: "a", Extranonce: make([]byte, 32), ZECSolution: make([]byte, 1344)}
		if err := c.Submit(t.Context(), share); err != nil {
			t.Fatal(err)
		}
	}
	if r := nextPoolEvent(t, c, transport.EvResult).Result; r.Seq != 27 || !r.Accepted || r.RTT <= 0 {
		t.Fatal(r)
	}
	if r := nextPoolEvent(t, c, transport.EvResult).Result; r.Seq != 94 || r.Accepted {
		t.Fatal(r)
	}
}

func TestClientRejectsMalformedHandshake(t *testing.T) {
	for _, endpoint := range []string{"https://pool.test:443", "pool.test", "pool.test:0", "pool.test:65536"} {
		if _, err := NewClient(endpoint); err == nil {
			t.Errorf("accepted %q", endpoint)
		}
	}
	for _, reply := range []string{
		"broken", "{\"id\":2,\"result\":[null,\"\"]}", "{\"id\":1,\"result\":[null,null]}",
		"{\"id\":1,\"result\":[null,\"ab1\"]}", "{\"id\":1,\"error\":[20,\"no\",null]}",
		"{\"id\":null,\"method\":\"mining.notify\",\"params\":[]}",
	} {
		c, peer := pipePool(t, "pool.test:1234")
		go func() {
			defer peer.Close()
			readLine(bufio.NewReader(peer))
			io.WriteString(peer, reply+"\n")
		}()
		if _, err := c.Connect(t.Context()); err == nil {
			t.Errorf("accepted %s", reply)
		}
	}
}

func TestClientAuthorizationRejected(t *testing.T) {
	for _, reply := range []string{
		"{\"id\":2,\"result\":null,\"error\":[24,\"denied\",null]}",
		"{\"id\":2,\"result\":[true],\"error\":null}",
	} {
		rec := &telemetry.Recorder{}
		c, peer := pipePool(t, "pool.test:1234", WithCredentials("worker", ""), WithTelemetry(rec))
		go func() {
			defer peer.Close()
			r := bufio.NewReader(peer)
			readLine(r)
			io.WriteString(peer, "{\"id\":1,\"result\":[null,\"\"]}\n")
			readLine(r)
			io.WriteString(peer, reply+"\n")
		}()
		_, err := c.Connect(t.Context())
		if err == nil || !strings.Contains(err.Error(), "mining.authorize") || rec.Count(telemetry.KindAuthorize) != 1 || rec.Count(telemetry.KindUpstreamConnect) != 0 {
			t.Fatalf("invalid authorization %s, got %v", reply, err)
		}
	}
}

func TestClientCancelAndBackpressure(t *testing.T) {
	c, peer := pipePool(t, "pool.test:1234")
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := c.Connect(ctx); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	if !errors.Is(c.Submit(ctx, transport.Share{}), context.Canceled) || !errors.Is(c.Authorize(ctx, "worker"), context.Canceled) {
		t.Fatal("context ignored")
	}
	go func() {
		readLine(bufio.NewReader(peer))
		io.WriteString(peer, "{\"id\":1,\"result\":[null,\"\"]}\n")
		// Stop reading. A second write cannot complete until the client closes.
	}()
	if _, err := c.Connect(t.Context()); err != nil {
		t.Fatal(err)
	}
	share := transport.Share{Worker: "test", JobID: "work", Extranonce: make([]byte, 32), ZECSolution: make([]byte, 1344)}
	var err error
	for range 1024 {
		if err = c.Submit(t.Context(), share); err != nil {
			break
		}
	}
	if !errors.Is(err, ErrQueueFull) {
		t.Fatalf("expected backpressure, got %v", err)
	}
	if err := c.Close(); err != nil {
		t.Fatal(err)
	}

	blocked, server := pipePool(t, "pool.test:1234")
	setup, stop := context.WithCancel(t.Context())
	go func() {
		readLine(bufio.NewReader(server))
		stop()
	}()
	if _, err := blocked.Connect(setup); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
}
