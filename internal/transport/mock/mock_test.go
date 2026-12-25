package mock

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/NRGdigital/nrg-asic-proxy/internal/transport"
)

func TestMockUpstreamSubmitResolveAndDoubleClose(t *testing.T) {
	m := New(transport.SessionInfo{
		Protocol:         transport.ProtoSV2,
		PoolSlug:         "braiins-sv2",
		ExtranoncePrefix: []byte{0x01, 0x02},
		ExtranonceSize:   6,
		Encrypted:        true,
	})
	info, err := m.Connect(context.Background())
	if err != nil {
		t.Fatalf("Connect: %v", err)
	}
	if !info.Encrypted || info.PoolSlug != "braiins-sv2" {
		t.Fatalf("unexpected info: %+v", info)
	}
	if err := m.Authorize(context.Background(), "rig01"); err != nil {
		t.Fatalf("Authorize: %v", err)
	}
	if err := m.Submit(context.Background(), transport.Share{Seq: 7, JobID: "j1", Worker: "rig01"}); err != nil {
		t.Fatalf("Submit: %v", err)
	}
	m.Resolve(7, true, 0, "ok", 42*time.Millisecond)
	m.Drop(errors.New("wan drop"))

	var sawSession, sawResult, sawDown bool
	for i := 0; i < 3; i++ {
		ev := <-m.Events()
		switch ev.Kind {
		case transport.EvSession:
			sawSession = true
		case transport.EvResult:
			sawResult = ev.Result != nil && ev.Result.Seq == 7 && ev.Result.Accepted
		case transport.EvDown:
			sawDown = ev.Err != nil
		}
	}
	if !sawSession || !sawResult || !sawDown {
		t.Fatalf("missing events: session=%v result=%v down=%v", sawSession, sawResult, sawDown)
	}
	if len(m.Submitted()) != 1 || len(m.Authorized()) != 1 {
		t.Fatalf("unexpected recorded counts: sub=%d auth=%d", len(m.Submitted()), len(m.Authorized()))
	}
	if err := m.Close(); err != nil {
		t.Fatalf("first Close: %v", err)
	}
	if err := m.Close(); err != nil {
		t.Fatalf("second Close: %v", err)
	}
	if _, ok := <-m.Events(); ok {
		t.Fatal("expected Events channel closed")
	}
}
