package sv2test

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"io"
	"math"
	"net"
	"testing"
	"time"

	"github.com/NRGdigital/nrg-asic-proxy/internal/sv2"
	"golang.org/x/crypto/chacha20poly1305"
)

func TestPoolLifecycle(t *testing.T) {
	p, err := New(Options{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(p.Close)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := p.DialContext(ctx, "tcp", ""); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled dial = %v", err)
	}
	c, err := p.DialContext(t.Context(), "tcp", "")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := p.DialContext(t.Context(), "tcp", ""); err == nil {
		t.Fatal("pool accepted a second connection")
	}
	c.Close() // EOF before the initiator sends the first handshake message
	select {
	case <-p.done:
	case <-time.After(3 * time.Second):
		t.Fatal("responder hung on EOF")
	}
	if err := p.Send(&sv2.SetTarget{}); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("send after EOF = %v", err)
	}
	p.Close()
	if _, err := p.DialContext(t.Context(), "tcp", ""); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("dial after Close = %v", err)
	}
}

func loopback(t *testing.T) (*wire, *bytes.Buffer) {
	t.Helper()
	key := make([]byte, chacha20poly1305.KeySize)
	if _, err := rand.Read(key); err != nil {
		t.Fatal(err)
	}
	aead, err := chacha20poly1305.New(key)
	if err != nil {
		t.Fatal(err)
	}
	buf := new(bytes.Buffer)
	return &wire{rw: buf, in: aead, out: aead}, buf
}

func TestWireChunking(t *testing.T) {
	// Two maximum-length B0_64K fields span three Noise payload records.
	job := &sv2.NewExtendedMiningJob{
		CoinbaseTxPrefix: bytes.Repeat([]byte{0x11}, 65535),
		CoinbaseTxSuffix: bytes.Repeat([]byte{0x22}, 65535),
	}
	for _, tc := range []struct {
		name            string
		acceptedRecords uint64
	}{
		{"intact", 4},
		{"header", 0},
		{"last tag", 3},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w, buf := loopback(t)
			if err := w.write(job); err != nil {
				t.Fatal(err)
			}
			if w.tx != 4 {
				t.Fatalf("wrote %d records, want 4", w.tx)
			}
			switch tc.name {
			case "header":
				buf.Bytes()[0] ^= 1
			case "last tag":
				buf.Bytes()[buf.Len()-1] ^= 1
			}
			message, err := w.read()
			if w.rx != tc.acceptedRecords {
				t.Fatalf("accepted %d records, want %d", w.rx, tc.acceptedRecords)
			}
			if tc.name != "intact" {
				if err == nil || message != nil {
					t.Fatal("tampered frame accepted")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			got, ok := message.(*sv2.NewExtendedMiningJob)
			if !ok || !bytes.Equal(got.CoinbaseTxPrefix, job.CoinbaseTxPrefix) ||
				!bytes.Equal(got.CoinbaseTxSuffix, job.CoinbaseTxSuffix) {
				t.Fatal("chunked job did not round-trip")
			}
		})
	}
}

func TestWireFailure(t *testing.T) {
	w, _ := loopback(t)
	if _, err := w.read(); !errors.Is(err, io.EOF) {
		t.Fatalf("read on empty input = %v, want EOF", err)
	}
	if err := w.write(&sv2.SubmitSharesExtended{Extranonce: make([]byte, 33)}); err == nil || w.tx != 0 {
		t.Fatal("invalid share consumed a nonce or was accepted")
	}
	w.tx, w.rx = math.MaxUint64, math.MaxUint64
	if err := w.write(&sv2.SetTarget{}); err == nil || w.tx != math.MaxUint64 {
		t.Fatal("write nonce wrapped")
	}
	if _, err := w.read(); err == nil || w.rx != math.MaxUint64 {
		t.Fatal("read nonce wrapped")
	}
}
