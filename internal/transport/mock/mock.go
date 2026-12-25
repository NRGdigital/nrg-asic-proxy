// Package mock provides an in-process scriptable UpstreamTransport for testing.
package mock

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"time"

	"github.com/NRGdigital/nrg-asic-proxy/internal/transport"
)

var _ transport.UpstreamTransport = (*MockUpstream)(nil)

// MockUpstream implements transport.UpstreamTransport for deterministic unit tests.
type MockUpstream struct {
	info   transport.SessionInfo
	events chan transport.Event

	mu         sync.Mutex
	closed     bool
	closeOnce  sync.Once
	authorized []string
	submitted  []transport.Share
	stats      transport.WireStats
	reconnects atomic.Uint64
}

// New constructs a MockUpstream that advertises info on Connect.
func New(info transport.SessionInfo) *MockUpstream {
	return &MockUpstream{
		info:   info,
		events: make(chan transport.Event, 256),
	}
}

func (m *MockUpstream) Name() string {
	if m.info.PoolSlug != "" {
		return m.info.PoolSlug
	}
	return "mock-upstream"
}

func (m *MockUpstream) Connect(_ context.Context) (transport.SessionInfo, error) {
	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return transport.SessionInfo{}, errors.New("mock upstream closed")
	}
	infoCopy := m.info
	if len(m.info.ExtranoncePrefix) > 0 {
		infoCopy.ExtranoncePrefix = append([]byte(nil), m.info.ExtranoncePrefix...)
	}
	m.stats.Reconnects = m.reconnects.Load()
	m.mu.Unlock()
	m.emit(transport.Event{Kind: transport.EvSession, Session: &infoCopy})
	return infoCopy, nil
}

func (m *MockUpstream) Authorize(_ context.Context, worker string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed {
		return errors.New("mock upstream closed")
	}
	m.authorized = append(m.authorized, worker)
	m.stats.FramesOut++
	return nil
}

func (m *MockUpstream) Submit(_ context.Context, s transport.Share) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed {
		return errors.New("mock upstream closed")
	}
	cp := s
	if len(s.Extranonce) > 0 {
		cp.Extranonce = append([]byte(nil), s.Extranonce...)
	}
	if len(s.ZECSolution) > 0 {
		cp.ZECSolution = append([]byte(nil), s.ZECSolution...)
	}
	m.submitted = append(m.submitted, cp)
	m.stats.FramesOut++
	return nil
}

func (m *MockUpstream) Events() <-chan transport.Event { return m.events }

func (m *MockUpstream) Stats() transport.WireStats {
	m.mu.Lock()
	defer m.mu.Unlock()
	st := m.stats
	st.Reconnects = m.reconnects.Load()
	return st
}

func (m *MockUpstream) Close() error {
	m.closeOnce.Do(func() {
		m.mu.Lock()
		m.closed = true
		m.mu.Unlock()
		close(m.events)
	})
	return nil
}

// PushJob emits an EvJob event.
func (m *MockUpstream) PushJob(j transport.Job) {
	m.mu.Lock()
	m.stats.FramesIn++
	m.mu.Unlock()
	cp := j
	m.emit(transport.Event{Kind: transport.EvJob, Job: &cp})
}

// PushTarget emits an EvTarget event.
func (m *MockUpstream) PushTarget(t transport.Target) {
	m.mu.Lock()
	m.stats.FramesIn++
	m.mu.Unlock()
	cp := t
	m.emit(transport.Event{Kind: transport.EvTarget, Target: &cp})
}

// Resolve emits an EvResult event for share seq.
func (m *MockUpstream) Resolve(seq uint64, accepted bool, code int, reason string, rtt time.Duration) {
	m.mu.Lock()
	m.stats.FramesIn++
	m.mu.Unlock()
	res := transport.ShareResult{Seq: seq, Accepted: accepted, Code: code, Reason: reason, RTT: rtt}
	m.emit(transport.Event{Kind: transport.EvResult, Result: &res})
}

// Drop emits an EvDown event simulating a WAN disconnect.
func (m *MockUpstream) Drop(err error) {
	m.reconnects.Add(1)
	m.emit(transport.Event{Kind: transport.EvDown, Err: err})
}

// Submitted returns a snapshot copy of all recorded shares.
func (m *MockUpstream) Submitted() []transport.Share {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]transport.Share, len(m.submitted))
	copy(out, m.submitted)
	return out
}

// Authorized returns a snapshot copy of all authorized worker names.
func (m *MockUpstream) Authorized() []string {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]string, len(m.authorized))
	copy(out, m.authorized)
	return out
}

func (m *MockUpstream) emit(ev transport.Event) {
	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return
	}
	m.events <- ev
	m.mu.Unlock()
}
