package router

import (
	"context"
	"testing"
	"time"

	"github.com/NRGdigital/nrg-asic-proxy/internal/config"
	"github.com/NRGdigital/nrg-asic-proxy/internal/transport"
	"github.com/NRGdigital/nrg-asic-proxy/internal/transport/mock"
)

func TestSinglePoolPlannerAndForwardShare(t *testing.T) {
	up := mock.New(transport.SessionInfo{Protocol: transport.ProtoSV2, PoolSlug: "nrg-monster-btc-sv2"})
	defer up.Close()

	rc := config.RouteConfig{
		ID:   "btc-sha256d",
		Coin: "BTC",
		Upstreams: []config.UpstreamPoolConfig{
			{ID: "nrg-btc-sv2", Slug: "nrg-monster-btc-sv2", URL: "stratum2+tcp://btc.nrg.monster:34265/key", WeightPct: 100, Enabled: true},
		},
	}
	var planner RoutePlanner = New(rc, "", []PoolTarget{{Config: rc.Upstreams[0], Transport: up}})
	target, next, split, err := planner.SelectPool("wallet.S2101", time.Now())
	if err != nil || split || !next.IsZero() || target.Config.ID != "nrg-btc-sv2" {
		t.Fatalf("unexpected single-pool plan: target=%+v next=%v split=%v err=%v", target, next, split, err)
	}

	rt := planner.(*Router)
	if _, err := rt.ForwardShare(context.Background(), transport.Share{JobID: "42", Nonce: 9}); err != nil {
		t.Fatalf("ForwardShare: %v", err)
	}
	if got := up.Submitted(); len(got) != 1 || got[0].Nonce != 9 {
		t.Fatalf("expected share forwarded to single pool, got %+v", got)
	}
}

func TestJobBookSessionLossAndRetention(t *testing.T) {
	var jobs, reconnected JobBook
	a := PoolTarget{Config: config.UpstreamPoolConfig{ID: "a", Slug: "same-host"}}
	b := PoolTarget{Config: config.UpstreamPoolConfig{ID: "b", Slug: "same-host"}}
	old := jobs.Bind(a, "1")
	current := jobs.Bind(b, "1")
	jobs.Invalidate("a")
	if _, _, ok := jobs.Resolve(old); ok {
		t.Fatal("lost session retained a stale binding")
	}
	if newID := reconnected.Bind(a, "1"); old == newID || current == newID {
		t.Fatal("a new connection reused an old job ID")
	}
	for range 63 {
		jobs.Bind(a, "1")
	}
	if pool, _, ok := jobs.Resolve(current); !ok || pool.Config.ID != "b" {
		t.Fatal("an in-flight job was invalidated by a different session")
	}
	jobs.Bind(a, "1")
	if _, _, ok := jobs.Resolve(current); ok {
		t.Fatal("oldest job was not evicted")
	}
}
