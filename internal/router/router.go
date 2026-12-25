// Package router manages single-pool routing in Open Core and exposes the
// RoutePlanner extension interface for NRG ASIC Proxy Pro.
package router

import (
	"context"
	"errors"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/NRGdigital/nrg-asic-proxy/internal/config"
	"github.com/NRGdigital/nrg-asic-proxy/internal/transport"
)

// PoolTarget binds an upstream pool configuration to its live UpstreamTransport.
type PoolTarget struct {
	Config    config.UpstreamPoolConfig
	Transport transport.UpstreamTransport
}

// RoutePlanner selects the upstream pool target for a worker at a given instant.
// Open Core provides SinglePoolPlanner; Pro editions can inject multi-pool planners
// without modifying Stratum V1/V2 transport code.
type RoutePlanner interface {
	SelectPool(worker string, now time.Time) (target PoolTarget, nextBoundary time.Time, split bool, err error)
}

// Router manages a single-pool Open Core route and implements RoutePlanner.
type Router struct {
	mu             sync.RWMutex
	route          config.RouteConfig
	routesFilePath string
	pools          []PoolTarget
	now            func() time.Time
}

// SinglePoolPlanner is an alias for Router emphasizing its Open Core single-pool role.
type SinglePoolPlanner = Router

// New constructs a single-pool Router for rc. Passing nil initializes the
// target metadata without sharing live transports across per-ASIC channels.
func New(rc config.RouteConfig, routesFilePath string, pools []PoolTarget) *Router {
	if pools == nil {
		pools = make([]PoolTarget, len(rc.Upstreams))
		for i, up := range rc.Upstreams {
			pools[i].Config = up
		}
	} else {
		pools = append([]PoolTarget(nil), pools...)
	}
	return &Router{
		route:          rc,
		routesFilePath: routesFilePath,
		pools:          pools,
		now:            time.Now,
	}
}

// Route returns a copy of the current RouteConfig.
func (r *Router) Route() config.RouteConfig {
	r.mu.RLock()
	defer r.mu.RUnlock()
	cp := r.route
	cp.Upstreams = append([]config.UpstreamPoolConfig(nil), r.route.Upstreams...)
	return cp
}

// Select returns the route's configured upstream pool.
func (r *Router) Select() (PoolTarget, error) {
	return r.SelectForWorker("")
}

// SelectForWorker returns the route's configured upstream pool for worker.
func (r *Router) SelectForWorker(worker string) (PoolTarget, error) {
	target, _, _, err := r.SelectPool(worker, r.now())
	return target, err
}

// SelectPool implements RoutePlanner for Open Core single-pool routing.
func (r *Router) SelectPool(_ string, _ time.Time) (target PoolTarget, next time.Time, split bool, err error) {
	r.mu.RLock()
	defer r.mu.RUnlock()

	for i := range r.pools {
		if r.pools[i].Config.Enabled {
			return r.pools[i], time.Time{}, false, nil
		}
	}
	if len(r.pools) > 0 {
		return r.pools[0], time.Time{}, false, nil
	}
	return PoolTarget{}, time.Time{}, false, errors.New("no enabled upstream pool")
}

// SliceAt delegates to SelectPool for compatibility with existing callers.
func (r *Router) SliceAt(worker string, now time.Time) (target PoolTarget, next time.Time, split bool, err error) {
	return r.SelectPool(worker, now)
}

// SetTransport replaces the live UpstreamTransport for poolID after a reconnect.
func (r *Router) SetTransport(poolID string, tr transport.UpstreamTransport) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for i := range r.pools {
		if r.pools[i].Config.ID == poolID {
			r.pools[i].Transport = tr
			return
		}
	}
}

// ForwardShare submits a share to the route's single enabled upstream pool.
func (r *Router) ForwardShare(ctx context.Context, s transport.Share) (PoolTarget, error) {
	r.mu.RLock()
	if len(r.pools) != 1 || !r.pools[0].Config.Enabled {
		r.mu.RUnlock()
		return PoolTarget{}, errors.New("share requires a single enabled upstream pool")
	}
	pt := r.pools[0]
	r.mu.RUnlock()
	if pt.Transport == nil {
		return pt, errors.New("selected pool transport unavailable")
	}
	return pt, pt.Transport.Submit(ctx, s)
}

// Downstream IDs are unique across connections so delayed shares never match
// an unrelated upstream session reusing the same wire job ID.
var nextNotifyID atomic.Uint64

type jobOrigin struct {
	pool  PoolTarget
	jobID string
}

// JobBook binds recent downstream jobs to the exact issuing transport.
// The zero value is ready for concurrent use.
type JobBook struct {
	mu    sync.RWMutex
	jobs  map[string]jobOrigin
	order [64]string
	next  int
}

// Bind returns the opaque ID to advertise in mining.notify.
func (b *JobBook) Bind(pool PoolTarget, jobID string) string {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.jobs == nil {
		b.jobs = make(map[string]jobOrigin)
	}
	localID := strconv.FormatUint(nextNotifyID.Add(1), 10)
	delete(b.jobs, b.order[b.next])
	b.order[b.next] = localID
	b.next = (b.next + 1) % len(b.order)
	b.jobs[localID] = jobOrigin{pool: pool, jobID: jobID}
	return localID
}

// Resolve returns the issuing pool and its original wire job ID.
func (b *JobBook) Resolve(localID string) (PoolTarget, string, bool) {
	b.mu.RLock()
	defer b.mu.RUnlock()
	origin, ok := b.jobs[localID]
	return origin.pool, origin.jobID, ok
}

// Invalidate retires jobs belonging to poolID after a disconnect/reconnect.
func (b *JobBook) Invalidate(poolID string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	for id, origin := range b.jobs {
		if origin.pool.Config.ID == poolID {
			delete(b.jobs, id)
		}
	}
}
