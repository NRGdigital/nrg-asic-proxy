// Package telemetry defines the decoupled event sink used by protocol engines
// so they never import internal/audit directly.
package telemetry

import (
	"math/big"
	"sync"
	"time"

	"github.com/NRGdigital/nrg-asic-proxy/internal/transport"
)

// Event kind constants emitted by downstream servers and upstream transports.
const (
	KindSessionOpen       = "session_open"
	KindSessionClose      = "session_close"
	KindAuthorize         = "authorize"
	KindJob               = "job"
	KindShareSubmitted    = "share_submitted"
	KindShareForwarded    = "share_forwarded"
	KindShareFiltered     = "share_filtered"
	KindShareDroppedStale = "share_dropped_stale"
	KindShareDroppedDup   = "share_dropped_dup"
	KindShareAck          = "share_ack"
	KindShareLostOutage   = "share_lost_outage"
	KindUpstreamConnect   = "upstream_connect"
	KindUpstreamDown      = "upstream_down"
	KindUpstreamResume    = "upstream_resume"
	KindKeepaliveJob      = "keepalive_job"
	KindBytes             = "bytes"
)

// Direction constants for byte accounting events.
const (
	DirLANIn  = "lan_in"
	DirLANOut = "lan_out"
	DirWANIn  = "wan_in"
	DirWANOut = "wan_out"
)

// TelemetryEvent carries one normalized observation from a protocol engine.
type TelemetryEvent struct {
	At         time.Time
	Kind       string
	RouteID    string
	Worker     string
	ASICModel  string
	Firmware   string
	Protocol   string
	PoolSlug   string
	Coin       transport.Coin
	Direction  string // lan_in | lan_out | wan_in | wan_out
	Bytes      int64
	RTT        time.Duration
	Difficulty float64
	Work       *big.Int
	Accepted   bool
	Reason     string
}

// Sink consumes TelemetryEvents emitted by protocol engines.
// Implementations must be safe for concurrent use.
type Sink interface {
	Emit(TelemetryEvent)
}

// Nop is a Sink that discards all events.
type Nop struct{}

// Emit discards ev.
func (Nop) Emit(TelemetryEvent) {}

// Recorder is a thread-safe in-memory Sink for unit and integration tests.
type Recorder struct {
	mu     sync.Mutex
	events []TelemetryEvent
}

// Emit appends a copy of ev.
func (r *Recorder) Emit(ev TelemetryEvent) {
	if ev.Work != nil {
		ev.Work = new(big.Int).Set(ev.Work)
	}
	r.mu.Lock()
	r.events = append(r.events, ev)
	r.mu.Unlock()
}

// Events returns a snapshot copy of all recorded events.
func (r *Recorder) Events() []TelemetryEvent {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]TelemetryEvent, len(r.events))
	copy(out, r.events)
	return out
}

// Count returns how many recorded events have the given kind.
func (r *Recorder) Count(kind string) int {
	r.mu.Lock()
	defer r.mu.Unlock()
	n := 0
	for _, ev := range r.events {
		if ev.Kind == kind {
			n++
		}
	}
	return n
}

// Bytes sums Bytes across all KindBytes events matching dir.
func (r *Recorder) Bytes(dir string) int64 {
	r.mu.Lock()
	defer r.mu.Unlock()
	var total int64
	for _, ev := range r.events {
		if ev.Kind == KindBytes && ev.Direction == dir {
			total += ev.Bytes
		}
	}
	return total
}
