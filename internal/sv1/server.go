package sv1

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/NRGdigital/nrg-asic-proxy/internal/telemetry"
	"github.com/NRGdigital/nrg-asic-proxy/internal/transport"
)

// ErrStaleJob is returned when a share references an expired job or inactive pool slice.
var ErrStaleJob = errors.New("upstream job expired")

const (
	DefaultOutageGrace     = 120 * time.Second
	DefaultOutageKeepalive = 45 * time.Second
	DefaultMaxNTimeDrift   = 300 * time.Second
	DefaultOutageBuffer    = 512
	DefaultKeepAlivePeriod = 30 * time.Second
	DefaultIdleReadTimeout = 180 * time.Second
	defaultVersionMask     = uint32(0x1fffe000)
	maxRetainedJobs        = 64
)

// ServerConfig configures the downstream BTC SV1 Server.
type ServerConfig struct {
	RouteID            string
	PoolSlug           string
	ProtocolMode       string // "sv1->sv1" | "sv1->sv2"
	Aggregate          bool
	PerASIC            bool
	Split              bool // retain in-flight jobs while switching pools
	OutageGrace        time.Duration
	OutageKeepalive    time.Duration
	MaxNTimeDrift      time.Duration
	OutageBufferShares int
	KeepAlivePeriod    time.Duration
	IdleReadTimeout    time.Duration
	DefaultDifficulty  float64
	Telemetry          telemetry.Sink
	Now                func() time.Time
	OnConnect          func(transport.DownstreamSession)
	OnShare            func(ctx context.Context, sess transport.DownstreamSession, s transport.Share) error
	OnAuthorize        func(ctx context.Context, worker, pass string) (bool, error)
	OnAuthorizeSession func(ctx context.Context, sess transport.DownstreamSession, worker, pass string) (bool, error)
	OnDisconnect       func(sess transport.DownstreamSession)
}

type bufferedShare struct {
	sess  transport.DownstreamSession
	share transport.Share
}

// dispatchedWork captures parameters which can change before a share comes back.
type dispatchedWork struct {
	diff    float64
	sv2Size int
	mask    uint32
}

type downstreamClient struct {
	id              uint64
	conn            net.Conn
	idleTimeout     time.Duration
	writeMu         sync.Mutex
	mu              sync.Mutex
	session         transport.DownstreamSession
	suffix          []byte // downstream extranonce slice (4 bytes in sv1->sv2; 2 bytes when aggregating sv1->sv1)
	perASIC         bool
	configured      bool
	requestedMask   uint32
	subscribed      bool
	authorized      bool
	hasUpSess       bool
	upSess          transport.SessionInfo
	pendingDiff     float64
	lastSentDiff    float64
	lastSentJobID   string
	lastSentJobDiff float64
	lastPrevHash    [32]byte
	hasPrevHash     bool
	work            map[string]dispatchedWork
	jobs            map[string]*transport.Job
	jobOrigin       map[string]string
	jobOrder        []string
	activeJob       *transport.Job
	pendingClean    bool
	seenShares      map[string]struct{}
	closed          bool
}

func (dc *downstreamClient) refreshReadDeadline() {
	if dc.idleTimeout <= 0 {
		return
	}
	_ = dc.conn.SetReadDeadline(time.Now().Add(dc.idleTimeout))
}

func (dc *downstreamClient) sendJSON(v any, sink telemetry.Sink, routeID, proto, poolSlug string) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	b = append(b, '\n')
	dc.writeMu.Lock()
	defer dc.writeMu.Unlock()
	_ = dc.conn.SetWriteDeadline(time.Now().Add(10 * time.Second))
	n, err := dc.conn.Write(b)
	dc.mu.Lock()
	worker, model, fw := dc.session.Worker, dc.session.ASICModel, dc.session.Firmware
	dc.mu.Unlock()
	if n > 0 && sink != nil {
		sink.Emit(telemetry.TelemetryEvent{
			At:        time.Now().UTC(),
			Kind:      telemetry.KindBytes,
			RouteID:   routeID,
			Worker:    worker,
			ASICModel: model,
			Firmware:  fw,
			Protocol:  proto,
			PoolSlug:  poolSlug,
			Coin:      transport.CoinBTC,
			Direction: telemetry.DirLANOut,
			Bytes:     int64(n),
		})
	}
	return err
}

func (dc *downstreamClient) sendNotify(job *transport.Job, clean bool, sink telemetry.Sink, routeID, proto, poolSlug string) error {
	if job == nil || job.BTC == nil {
		return nil
	}
	// Record the exact difficulty active when this job ID is dispatched to the miner
	// so in-flight shares are never retroactively re-stamped by a later set_difficulty.
	dc.mu.Lock()
	effDiff := dc.pendingDiff
	if effDiff <= 0 {
		effDiff = dc.session.Difficulty
	}
	up := dc.upSess
	work := dispatchedWork{diff: effDiff, mask: dc.session.VersionMask}
	sufLen := len(dc.suffix)
	en2Len := dc.session.Extranonce2Size
	if up.Protocol == transport.ProtoSV2 {
		if !dc.hasUpSess || up.ExtranonceSize < sufLen+en2Len {
			hasUp := dc.hasUpSess
			upSize := up.ExtranonceSize
			dc.mu.Unlock()
			err := fmt.Errorf("sv2 session not ready for job %s (hasUpSess=%v upExtranonceSize=%d need=%d)", job.ID, hasUp, upSize, sufLen+en2Len)
			log.Printf("sv1[%s]: dropped mining.notify: %v", routeID, err)
			return err
		}
		work.sv2Size = up.ExtranonceSize
	}
	dc.work[job.ID] = work
	dc.lastSentJobID = job.ID
	dc.lastSentJobDiff = effDiff
	dc.mu.Unlock()

	// In sv1->sv2 mode, fold upstream extranonce_prefix + zero padding into coinbase1
	// so every downstream ASIC receives extranonce2_size=4 and hashes the exact SV2 coinbase.
	if work.sv2Size > 0 {
		padLen := up.ExtranonceSize - (sufLen + en2Len)
		folded := cloneJob(job)
		cb1 := make([]byte, 0, len(job.BTC.CoinbasePrefix)+len(up.ExtranoncePrefix)+padLen)
		cb1 = append(cb1, job.BTC.CoinbasePrefix...)
		cb1 = append(cb1, up.ExtranoncePrefix...)
		if padLen > 0 {
			cb1 = append(cb1, make([]byte, padLen)...)
		}
		folded.BTC.CoinbasePrefix = cb1
		job = folded
	}
	err := dc.sendJSON(map[string]any{
		"id":     nil,
		"method": "mining.notify",
		"params": transport.SV1Notify(job.ID, job.BTC, clean),
	}, sink, routeID, proto, poolSlug)
	if err == nil {
		dc.refreshReadDeadline()
	}
	return err
}

func (dc *downstreamClient) sendDifficulty(diff float64, sink telemetry.Sink, routeID, proto, poolSlug string) error {
	if diff <= 0 {
		return nil
	}
	return dc.sendJSON(map[string]any{
		"id":     nil,
		"method": "mining.set_difficulty",
		"params": []any{diff},
	}, sink, routeID, proto, poolSlug)
}

// Server implements transport.DownstreamServer for stock Bitcoin SHA-256d SV1 ASICs.
type Server struct {
	cfg ServerConfig

	dispatchMu     sync.Mutex // orders slice changes, replays and keepalives
	mu             sync.Mutex
	sessionChanged chan struct{}
	clients        map[uint64]*downstreamClient
	nextClientID   atomic.Uint64
	nextSuffix     uint16
	nextShareSeq   atomic.Uint64
	upstreamSess   transport.SessionInfo
	hasUpstream    bool
	upstreamDown   bool
	outageSince    time.Time
	lastUpstreamAt time.Time
	jobs           map[string]*transport.Job
	jobOrigin      map[string]string // maps local notify ID (incl. keepalive ID) -> upstream jobID
	jobOrder       []string
	activeJob      *transport.Job
	baseNTime      uint32
	currentDiff    float64
	outageBuf      []bufferedShare
	lastKeepalive  time.Time
	keepaliveSeq   uint64
}

// NewServer constructs a downstream BTC SV1 server with safe defaults.
func NewServer(cfg ServerConfig) *Server {
	if cfg.OutageGrace <= 0 {
		cfg.OutageGrace = DefaultOutageGrace
	}
	if cfg.OutageKeepalive <= 0 {
		cfg.OutageKeepalive = DefaultOutageKeepalive
	}
	if cfg.MaxNTimeDrift <= 0 {
		cfg.MaxNTimeDrift = DefaultMaxNTimeDrift
	}
	if cfg.OutageBufferShares <= 0 {
		cfg.OutageBufferShares = DefaultOutageBuffer
	}
	if cfg.KeepAlivePeriod <= 0 {
		cfg.KeepAlivePeriod = DefaultKeepAlivePeriod
	}
	if cfg.IdleReadTimeout <= 0 {
		cfg.IdleReadTimeout = DefaultIdleReadTimeout
	}
	if cfg.DefaultDifficulty <= 0 {
		cfg.DefaultDifficulty = 1024
	}
	if cfg.ProtocolMode == "" {
		cfg.ProtocolMode = "sv1->sv1"
	}
	if cfg.PoolSlug == "" {
		cfg.PoolSlug = "custom"
	}
	if cfg.Telemetry == nil {
		cfg.Telemetry = telemetry.Nop{}
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	return &Server{
		cfg:            cfg,
		upstreamSess:   transport.SessionInfo{Protocol: transport.Protocol(strings.TrimPrefix(cfg.ProtocolMode, "sv1->"))},
		sessionChanged: make(chan struct{}),
		clients:        make(map[uint64]*downstreamClient),
		jobs:           make(map[string]*transport.Job),
		jobOrigin:      make(map[string]string),
		currentDiff:    cfg.DefaultDifficulty,
	}
}

// SetUpstreamSession installs the negotiated session for the shared listener.
func (s *Server) SetUpstreamSession(sess transport.SessionInfo) {
	s.ActivatePool(0, sess.Protocol, &sess)
}

// SetClientUpstreamSession attaches a dedicated upstream session.
func (s *Server) SetClientUpstreamSession(clientID uint64, sess transport.SessionInfo) {
	s.ActivatePool(clientID, sess.Protocol, &sess)
}

func compatible(previous, next transport.SessionInfo) bool {
	if previous.Protocol != next.Protocol {
		return false
	}
	// SV2 prefixes are folded into coinbase1, leaving a fixed 4+4 LAN layout.
	return next.Protocol == transport.ProtoSV2 ||
		(previous.ExtranonceSize == next.ExtranonceSize &&
			bytes.Equal(previous.ExtranoncePrefix, next.ExtranoncePrefix) &&
			previous.VersionRollingMask == next.VersionRollingMask)
}

func samePoolSession(previous, next transport.SessionInfo) bool {
	return previous.Protocol == next.Protocol &&
		previous.ChannelID == next.ChannelID &&
		previous.ExtranonceSize == next.ExtranonceSize &&
		bytes.Equal(previous.ExtranoncePrefix, next.ExtranoncePrefix) &&
		previous.VersionRollingMask == next.VersionRollingMask
}

// ActivatePool switches either the shared listener (clientID zero) or one
// dedicated ASIC. A nil session reserves the protocol while a pool connects.
// Cached work must never be replayed with the next pool's coinbase prefix.
// The result reports whether an incompatible subscription had to reconnect.
func (s *Server) ActivatePool(clientID uint64, protocol transport.Protocol, sess *transport.SessionInfo) bool {
	s.dispatchMu.Lock()
	defer s.dispatchMu.Unlock()
	if protocol == "" {
		protocol = transport.Protocol(strings.TrimPrefix(s.cfg.ProtocolMode, "sv1->"))
	}
	next := transport.SessionInfo{Protocol: protocol}
	if sess != nil {
		next = *sess
		next.Protocol = protocol
		next.ExtranoncePrefix = bytes.Clone(sess.ExtranoncePrefix)
	}
	s.mu.Lock()
	var replay []bufferedShare
	sharedPoolSwitched := false
	if clientID == 0 {
		sharedPoolSwitched = sess == nil || !s.hasUpstream || !samePoolSession(s.upstreamSess, next)
		s.upstreamSess = next
		s.hasUpstream = sess != nil
		s.activeJob = nil
		s.lastUpstreamAt = time.Time{}
		s.lastKeepalive = time.Time{}
		s.currentDiff = s.cfg.DefaultDifficulty
		if sharedPoolSwitched {
			s.jobs = make(map[string]*transport.Job)
			s.jobOrigin = make(map[string]string)
			s.jobOrder = nil
		}
		if sess != nil {
			s.upstreamDown = false
			s.outageSince = time.Time{}
			replay, s.outageBuf = s.outageBuf, nil
		}
	}
	closed := false
	var maskUpdates []*downstreamClient
	for id, dc := range s.clients {
		if clientID != 0 && id != clientID {
			continue
		}
		dc.mu.Lock()
		if clientID == 0 && dc.perASIC {
			dc.mu.Unlock()
			continue
		}
		reconnect := (dc.subscribed || dc.configured) && !compatible(dc.upSess, next)
		poolSwitched := sess == nil || !dc.hasUpSess || !samePoolSession(dc.upSess, next) || (clientID == 0 && sharedPoolSwitched)
		dc.perASIC = clientID != 0
		dc.hasUpSess = sess != nil
		dc.upSess = next
		dc.activeJob = nil
		if poolSwitched {
			dc.jobs = make(map[string]*transport.Job)
			dc.jobOrigin = make(map[string]string)
			clear(dc.work)
			dc.jobOrder = nil
			dc.seenShares = make(map[string]struct{})
			dc.hasPrevHash = false
			dc.lastSentJobID = ""
			dc.lastSentJobDiff = 0
		}
		if sess != nil {
			mask := next.VersionRollingMask
			if dc.configured {
				mask &= dc.requestedMask
				if !reconnect && mask != dc.session.VersionMask {
					maskUpdates = append(maskUpdates, dc)
				}
			}
			dc.session.VersionMask = mask
		}
		dc.mu.Unlock()
		if reconnect {
			_ = dc.conn.Close()
			closed = true
		}
	}
	close(s.sessionChanged)
	s.sessionChanged = make(chan struct{})
	s.mu.Unlock()
	for _, dc := range maskUpdates {
		dc.mu.Lock()
		mask := dc.session.VersionMask
		dc.mu.Unlock()
		_ = dc.sendJSON(map[string]any{
			"id": nil, "method": "mining.set_version_mask", "params": []string{fmt.Sprintf("%08x", mask)},
		}, s.cfg.Telemetry, s.cfg.RouteID, s.cfg.ProtocolMode, s.cfg.PoolSlug)
	}
	if s.cfg.OnShare != nil {
		for _, bs := range replay {
			if err := s.cfg.OnShare(context.Background(), bs.sess, bs.share); err != nil {
				s.cfg.Telemetry.Emit(telemetry.TelemetryEvent{
					At: s.cfg.Now().UTC(), Kind: telemetry.KindShareLostOutage,
					RouteID: s.cfg.RouteID, Worker: bs.share.Worker,
					Protocol: s.cfg.ProtocolMode, PoolSlug: s.cfg.PoolSlug,
					Coin: transport.CoinBTC, Difficulty: bs.share.Difficulty,
					Reason: "replay_failed: " + err.Error(),
				})
			}
		}
	}
	return closed
}

// waitForSession prevents a pre-authorize subscribe from locking bmminer
// into a placeholder extranonce. SV2 can subscribe before channel open.
func (s *Server) waitForSession(ctx context.Context, dc *downstreamClient) bool {
	deadline := time.NewTimer(3 * time.Second)
	defer deadline.Stop()
	for {
		s.mu.Lock()
		dc.mu.Lock()
		ready := dc.hasUpSess || dc.upSess.Protocol == transport.ProtoSV2
		dc.mu.Unlock()
		changed := s.sessionChanged
		s.mu.Unlock()
		if ready {
			return true
		}
		select {
		case <-ctx.Done():
			return false
		case <-deadline.C:
			_ = dc.conn.Close()
			return false
		case <-changed:
		}
	}
}

// SendClientDifficulty sets and transmits mining.set_difficulty to one downstream ASIC.
// Per Stratum V1 semantics, set_difficulty only applies to subsequent real mining.notify
// jobs (already-dispatched jobs retain their recorded per-job difficulty).
func (s *Server) SendClientDifficulty(clientID uint64, diff float64) {
	s.dispatchMu.Lock()
	defer s.dispatchMu.Unlock()
	if diff <= 0 {
		return
	}
	s.mu.Lock()
	dc, ok := s.clients[clientID]
	s.mu.Unlock()
	if !ok {
		return
	}
	dc.mu.Lock()
	dc.perASIC = true
	dc.pendingDiff = diff
	dc.session.Difficulty = diff
	unchanged := dc.lastSentDiff > 0 && dc.lastSentDiff == diff
	if dc.subscribed && !unchanged {
		dc.lastSentDiff = diff
	}
	sub := dc.subscribed
	dc.mu.Unlock()
	if sub && !unchanged {
		_ = dc.sendDifficulty(diff, s.cfg.Telemetry, s.cfg.RouteID, s.cfg.ProtocolMode, s.cfg.PoolSlug)
	}
}

// SendClientJob stores and delivers a job to one downstream ASIC (used in SV2 per-asic mode).
// Only flushes retained jobs when PrevHash changes (new block); on same-PrevHash updates,
// keeps the previous 2 jobs so valid in-flight LAN shares are not dropped locally as stale.
func (s *Server) SendClientJob(clientID uint64, job *transport.Job) {
	s.dispatchMu.Lock()
	defer s.dispatchMu.Unlock()
	if job == nil || job.BTC == nil {
		return
	}
	cp := cloneJob(job)
	s.mu.Lock()
	dc, ok := s.clients[clientID]
	s.mu.Unlock()
	if !ok {
		return
	}
	dc.mu.Lock()
	dc.perASIC = true
	if dc.jobs == nil {
		dc.jobs = make(map[string]*transport.Job)
		dc.jobOrigin = make(map[string]string)
	}
	// Skip re-sending the exact same job ID at unchanged target difficulty.
	if dc.lastSentJobID == cp.ID && dc.lastSentJobDiff == dc.pendingDiff {
		dc.mu.Unlock()
		return
	}
	prevChanged := !dc.hasPrevHash || cp.BTC.PrevHash != dc.lastPrevHash
	if prevChanged {
		dc.jobs = make(map[string]*transport.Job)
		dc.jobOrigin = make(map[string]string)
		clear(dc.work)
		dc.jobOrder = nil
		dc.seenShares = make(map[string]struct{})
		dc.lastPrevHash = cp.BTC.PrevHash
		dc.hasPrevHash = true
	}
	if _, exists := dc.jobs[cp.ID]; !exists {
		dc.jobOrder = append(dc.jobOrder, cp.ID)
	}
	dc.jobs[cp.ID] = cp
	dc.jobOrigin[cp.ID] = cp.ID
	// Retain current job plus previous 2 same-block jobs (max 3) for in-flight LAN shares.
	const maxSameBlockJobs = 3
	for len(dc.jobOrder) > maxSameBlockJobs {
		evict := dc.jobOrder[0]
		dc.jobOrder = dc.jobOrder[1:]
		if evict != cp.ID {
			delete(dc.jobs, evict)
			delete(dc.jobOrigin, evict)
			delete(dc.work, evict)
		}
	}
	dc.activeJob = cp
	sub := dc.subscribed
	auth := dc.authorized
	hasUp := dc.hasUpSess
	worker := dc.session.Worker
	dc.mu.Unlock()
	if sub && auth && hasUp {
		if err := dc.sendNotify(cp, cp.Clean, s.cfg.Telemetry, s.cfg.RouteID, s.cfg.ProtocolMode, s.cfg.PoolSlug); err == nil {
			log.Printf("sv1[%s]: delivered mining.notify job=%s clean=%v worker=%q", s.cfg.RouteID, cp.ID, cp.Clean, worker)
		}
	}
}

// CloseClient terminates one downstream ASIC connection.
func (s *Server) CloseClient(clientID uint64) {
	s.mu.Lock()
	dc, ok := s.clients[clientID]
	s.mu.Unlock()
	if ok {
		_ = dc.conn.Close()
	}
}

// MarkUpstreamDown records an upstream outage while keeping downstream ASIC sockets alive.
func (s *Server) MarkUpstreamDown(now time.Time) {
	if now.IsZero() {
		now = s.cfg.Now()
	}
	s.mu.Lock()
	if !s.upstreamDown {
		s.upstreamDown = true
		s.outageSince = now
	}
	s.mu.Unlock()
}

// SetDifficulty updates the target difficulty and pushes mining.set_difficulty to all miners.
func (s *Server) SetDifficulty(diff float64) {
	s.dispatchMu.Lock()
	defer s.dispatchMu.Unlock()
	if diff <= 0 {
		return
	}
	s.mu.Lock()
	s.currentDiff = diff
	clients := s.snapshotClientsLocked()
	s.mu.Unlock()
	for _, dc := range clients {
		dc.mu.Lock()
		if s.cfg.PerASIC || dc.perASIC {
			dc.mu.Unlock()
			continue
		}
		dc.pendingDiff = diff
		dc.session.Difficulty = diff
		unchanged := dc.lastSentDiff > 0 && dc.lastSentDiff == diff
		if !unchanged {
			dc.lastSentDiff = diff
		}
		sub := dc.subscribed
		dc.mu.Unlock()
		if sub && !unchanged {
			_ = dc.sendDifficulty(diff, s.cfg.Telemetry, s.cfg.RouteID, s.cfg.ProtocolMode, s.cfg.PoolSlug)
		}
	}
}

// BroadcastJob records job as active (clearing older jobs on Clean=true) and broadcasts mining.notify.
func (s *Server) BroadcastJob(job *transport.Job) {
	s.dispatchMu.Lock()
	defer s.dispatchMu.Unlock()
	if job == nil || job.BTC == nil {
		return
	}
	cp := cloneJob(job)
	now := s.cfg.Now()
	s.mu.Lock()
	s.lastUpstreamAt = now
	s.lastKeepalive = time.Time{}
	if cp.Clean {
		s.jobs = make(map[string]*transport.Job)
		s.jobOrigin = make(map[string]string)
		s.jobOrder = nil
		for _, dc := range s.clients {
			dc.mu.Lock()
			if !s.cfg.PerASIC && !dc.perASIC {
				dc.seenShares = make(map[string]struct{})
				clear(dc.work)
			}
			dc.mu.Unlock()
		}
	}
	s.rememberJobLocked(cp, cp.ID)
	s.activeJob = cp
	s.baseNTime = cp.BTC.NTime
	clients := s.snapshotClientsLocked()
	s.mu.Unlock()

	for _, dc := range clients {
		dc.mu.Lock()
		if s.cfg.PerASIC || dc.perASIC {
			dc.mu.Unlock()
			continue
		}
		sub := dc.subscribed
		dc.mu.Unlock()
		if sub {
			_ = dc.sendNotify(cp, cp.Clean, s.cfg.Telemetry, s.cfg.RouteID, s.cfg.ProtocolMode, s.cfg.PoolSlug)
		}
	}
}

func (s *Server) rememberJobLocked(job *transport.Job, origin string) {
	if _, ok := s.jobs[job.ID]; !ok {
		s.jobOrder = append(s.jobOrder, job.ID)
	}
	s.jobs[job.ID] = job
	s.jobOrigin[job.ID] = origin
	if len(s.jobOrder) <= maxRetainedJobs {
		return
	}
	evict := s.jobOrder[0]
	s.jobOrder = s.jobOrder[1:]
	delete(s.jobs, evict)
	delete(s.jobOrigin, evict)
	for _, dc := range s.clients {
		dc.mu.Lock()
		delete(dc.work, evict)
		dc.mu.Unlock()
	}
}

// MaybeSendKeepalive checks whether upstream silence exceeds OutageKeepalive (~45s) and,
// if so, re-issues a keepalive job with ntime capped by baseNTime + MaxNTimeDrift (300s).
// Returns true if a keepalive job was issued.
func (s *Server) MaybeSendKeepalive(now time.Time) bool {
	s.dispatchMu.Lock()
	defer s.dispatchMu.Unlock()
	if now.IsZero() {
		now = s.cfg.Now()
	}
	s.mu.Lock()
	if s.activeJob == nil || s.activeJob.BTC == nil || s.lastUpstreamAt.IsZero() {
		s.mu.Unlock()
		return false
	}
	silence := now.Sub(s.lastUpstreamAt)
	if silence < s.cfg.OutageKeepalive {
		s.mu.Unlock()
		return false
	}
	if !s.lastKeepalive.IsZero() && now.Sub(s.lastKeepalive) < s.cfg.OutageKeepalive {
		s.mu.Unlock()
		return false
	}
	maxDriftSec := uint32(s.cfg.MaxNTimeDrift / time.Second)
	driftSec := uint32(silence / time.Second)
	if driftSec > maxDriftSec {
		driftSec = maxDriftSec
	}
	cappedNTime := s.baseNTime + driftSec

	s.keepaliveSeq++
	ka := cloneJob(s.activeJob)
	ka.ID = fmt.Sprintf("%s-ka%d", s.activeJob.ID, s.keepaliveSeq)
	ka.Clean = false
	ka.ReceivedAt = now
	ka.BTC.NTime = cappedNTime

	s.rememberJobLocked(ka, s.activeJob.ID)
	s.lastKeepalive = now
	clients := s.snapshotClientsLocked()
	s.mu.Unlock()

	s.cfg.Telemetry.Emit(telemetry.TelemetryEvent{
		At:       now.UTC(),
		Kind:     telemetry.KindKeepaliveJob,
		RouteID:  s.cfg.RouteID,
		Protocol: s.cfg.ProtocolMode,
		PoolSlug: s.cfg.PoolSlug,
		Coin:     transport.CoinBTC,
		Reason:   fmt.Sprintf("silence=%ds ntime=%08x", int(silence.Seconds()), cappedNTime),
	})
	for _, dc := range clients {
		dc.mu.Lock()
		sub := dc.subscribed && !dc.perASIC
		dc.mu.Unlock()
		if sub {
			_ = dc.sendNotify(ka, false, s.cfg.Telemetry, s.cfg.RouteID, s.cfg.ProtocolMode, s.cfg.PoolSlug)
		}
	}
	return true
}

// OutageBufferLen returns the count of shares currently buffered during an upstream outage.
func (s *Server) OutageBufferLen() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.outageBuf)
}

// Serve accepts downstream ASIC connections until ctx is cancelled or ln closes.
func (s *Server) Serve(ctx context.Context, ln net.Listener) error {
	go func() {
		<-ctx.Done()
		_ = ln.Close()
		s.mu.Lock()
		for _, dc := range s.clients {
			_ = dc.conn.Close()
		}
		s.mu.Unlock()
	}()

	go s.keepaliveLoop(ctx)

	var wg sync.WaitGroup
	for {
		conn, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				wg.Wait()
				return nil
			}
			wg.Wait()
			return err
		}
		wg.Add(1)
		go func(c net.Conn) {
			defer wg.Done()
			s.handleConn(ctx, c)
		}(conn)
	}
}

func (s *Server) keepaliveLoop(ctx context.Context) {
	interval := s.cfg.OutageKeepalive / 4
	if interval < 25*time.Millisecond {
		interval = 25 * time.Millisecond
	}
	if interval > 5*time.Second {
		interval = 5 * time.Second
	}
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			s.MaybeSendKeepalive(s.cfg.Now())
		}
	}
}

// Sessions returns a snapshot of all connected downstream ASIC sessions.
func (s *Server) Sessions() []transport.DownstreamSession {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]transport.DownstreamSession, 0, len(s.clients))
	for _, dc := range s.clients {
		dc.mu.Lock()
		cp := dc.session
		cp.Extranonce1 = append([]byte(nil), cp.Extranonce1...)
		dc.mu.Unlock()
		out = append(out, cp)
	}
	return out
}

func (s *Server) snapshotClientsLocked() []*downstreamClient {
	out := make([]*downstreamClient, 0, len(s.clients))
	for _, dc := range s.clients {
		out = append(out, dc)
	}
	return out
}

func (s *Server) allocateExtranonceLocked(up transport.SessionInfo) (en1 []byte, suffix []byte, en2Size int) {
	// In sv1->sv2 mode, always give downstream ASICs a compact 4-byte en1 + 4-byte en2
	// (compatible with Canaan Avalon cgminer 4.11.1 and Bitmain bmminer) and fold the
	// upstream SV2 extranonce_prefix + zero padding into coinbase1 during sendNotify.
	if up.Protocol == transport.ProtoSV2 {
		s.nextSuffix++
		suf := []byte{0x4e, 0x52, byte(s.nextSuffix >> 8), byte(s.nextSuffix)}
		return append([]byte(nil), suf...), suf, 4
	}
	prefix := bytes.Clone(up.ExtranoncePrefix)
	if !s.cfg.Aggregate || up.ExtranonceSize < 3 {
		return prefix, nil, up.ExtranonceSize
	}
	// Reserve a unique suffix on a shared SV1 session. Every byte added to
	// en1 after the pool prefix must be restored on the upstream submit.
	s.nextSuffix++
	suffix = make([]byte, max(2, up.ExtranonceSize-8))
	binary.BigEndian.PutUint16(suffix, s.nextSuffix)
	return append(prefix, suffix...), suffix, up.ExtranonceSize - len(suffix)
}

func (s *Server) handleConn(ctx context.Context, conn net.Conn) {
	if tc, ok := conn.(*net.TCPConn); ok && s.cfg.KeepAlivePeriod > 0 {
		_ = tc.SetKeepAlive(true)
		_ = tc.SetKeepAlivePeriod(s.cfg.KeepAlivePeriod)
	}
	id := s.nextClientID.Add(1)
	host, _, _ := net.SplitHostPort(conn.RemoteAddr().String())
	if host == "" {
		host = conn.RemoteAddr().String()
	}
	s.mu.Lock()
	if ctx.Err() != nil {
		s.mu.Unlock()
		_ = conn.Close()
		return
	}
	initDiff := s.currentDiff
	if s.cfg.PerASIC {
		initDiff = 0
	}
	dc := &downstreamClient{
		id:          id,
		conn:        conn,
		idleTimeout: s.cfg.IdleReadTimeout,
		perASIC:     s.cfg.PerASIC,
		pendingDiff: initDiff,
		work:        make(map[string]dispatchedWork),
		upSess:      s.upstreamSess,
		hasUpSess:   s.hasUpstream && !s.cfg.PerASIC,
		session: transport.DownstreamSession{
			ID:         id,
			RemoteIP:   host,
			Difficulty: initDiff,
			ASICModel:  "unknown",
			Firmware:   "unknown",
		},
		seenShares: make(map[string]struct{}),
	}
	s.clients[id] = dc
	initial := dc.session
	s.mu.Unlock()
	if s.cfg.OnConnect != nil {
		s.cfg.OnConnect(initial)
	}

	s.cfg.Telemetry.Emit(telemetry.TelemetryEvent{
		At:       s.cfg.Now().UTC(),
		Kind:     telemetry.KindSessionOpen,
		RouteID:  s.cfg.RouteID,
		Protocol: s.cfg.ProtocolMode,
		PoolSlug: s.cfg.PoolSlug,
		Coin:     transport.CoinBTC,
	})

	defer func() {
		s.mu.Lock()
		delete(s.clients, id)
		s.mu.Unlock()
		dc.mu.Lock()
		dc.closed = true
		sess := dc.session
		dc.mu.Unlock()
		_ = conn.Close()
		log.Printf("sv1[%s]: miner disconnected (id=%d worker=%q ip=%s)", s.cfg.RouteID, sess.ID, sess.Worker, sess.RemoteIP)
		if s.cfg.OnDisconnect != nil {
			s.cfg.OnDisconnect(sess)
		}
		s.cfg.Telemetry.Emit(telemetry.TelemetryEvent{
			At:        s.cfg.Now().UTC(),
			Kind:      telemetry.KindSessionClose,
			RouteID:   s.cfg.RouteID,
			Worker:    sess.Worker,
			ASICModel: sess.ASICModel,
			Firmware:  sess.Firmware,
			Protocol:  s.cfg.ProtocolMode,
			PoolSlug:  s.cfg.PoolSlug,
			Coin:      transport.CoinBTC,
		})
	}()

	br := bufio.NewReaderSize(conn, 64*1024)
	for {
		dc.refreshReadDeadline()
		line, err := ReadLineBounded(br, MaxLineBytes)
		if err != nil {
			return
		}
		dc.mu.Lock()
		workerSnap := dc.session.Worker
		dc.mu.Unlock()
		s.cfg.Telemetry.Emit(telemetry.TelemetryEvent{
			At:        s.cfg.Now().UTC(),
			Kind:      telemetry.KindBytes,
			RouteID:   s.cfg.RouteID,
			Worker:    workerSnap,
			Protocol:  s.cfg.ProtocolMode,
			PoolSlug:  s.cfg.PoolSlug,
			Coin:      transport.CoinBTC,
			Direction: telemetry.DirLANIn,
			Bytes:     int64(len(line) + 1),
		})
		if len(line) == 0 {
			continue
		}
		s.handleMessage(ctx, dc, line)
	}
}

func (s *Server) handleMessage(ctx context.Context, dc *downstreamClient, line []byte) {
	var req struct {
		ID     any             `json:"id"`
		Method string          `json:"method"`
		Params json.RawMessage `json:"params"`
	}
	if err := json.Unmarshal(line, &req); err != nil {
		return
	}

	reply := func(result any, errArr any) {
		_ = dc.sendJSON(map[string]any{
			"id":     req.ID,
			"result": result,
			"error":  errArr,
		}, s.cfg.Telemetry, s.cfg.RouteID, s.cfg.ProtocolMode, s.cfg.PoolSlug)
	}

	switch req.Method {
	case "mining.configure":
		var params []json.RawMessage
		if json.Unmarshal(req.Params, &params) != nil || len(params) < 2 {
			reply(map[string]any{}, nil)
			return
		}
		var exts []string
		_ = json.Unmarshal(params[0], &exts)
		var extParams map[string]any
		_ = json.Unmarshal(params[1], &extParams)

		if !s.waitForSession(ctx, dc) {
			return
		}
		s.dispatchMu.Lock()
		defer s.dispatchMu.Unlock()
		dc.mu.Lock()
		upMask := defaultVersionMask
		if dc.hasUpSess {
			upMask = dc.upSess.VersionRollingMask
		}
		dc.mu.Unlock()

		resp := map[string]any{}
		for _, ext := range exts {
			if ext == "version-rolling" {
				reqMask := upMask
				if rawMask, ok := extParams["version-rolling.mask"].(string); ok {
					if m, err := strconv.ParseUint(strings.TrimPrefix(rawMask, "0x"), 16, 32); err == nil {
						reqMask = uint32(m)
					}
				}
				effMask := reqMask & upMask
				dc.mu.Lock()
				dc.configured = true
				dc.requestedMask = reqMask
				dc.session.VersionMask = effMask
				dc.mu.Unlock()
				resp["version-rolling"] = effMask != 0
				resp["version-rolling.mask"] = fmt.Sprintf("%08x", effMask)
				if minBitsRaw, ok := extParams["version-rolling.min-bit-count"]; ok {
					if minBits, ok := minBitsRaw.(float64); ok && minBits > 0 {
						resp["version-rolling.min-bit-count"] = int(minBits)
					}
				}
			}
		}
		reply(resp, nil)

	case "mining.extranonce.subscribe":
		reply(true, nil)

	case "mining.subscribe":
		var params []string
		_ = json.Unmarshal(req.Params, &params)
		ua := ""
		if len(params) > 0 {
			ua = params[0]
		}
		fp := ParseUserAgent(ua)

		if !s.waitForSession(ctx, dc) {
			return
		}
		s.dispatchMu.Lock()
		defer s.dispatchMu.Unlock()
		subID := fmt.Sprintf("nrg-%d", dc.id)
		s.mu.Lock()
		dc.mu.Lock()
		if dc.upSess.Protocol == transport.ProtoSV1 && (!dc.hasUpSess || dc.upSess.ExtranonceSize <= 0) {
			dc.mu.Unlock()
			s.mu.Unlock()
			_ = dc.conn.Close()
			return
		}
		en1, suffix, en2Size := s.allocateExtranonceLocked(dc.upSess)
		diff := s.currentDiff
		active := s.activeJob
		s.mu.Unlock()
		dc.suffix = suffix
		dc.subscribed = true
		dc.session.UserAgent = ua
		dc.session.ASICModel = fp.Model
		dc.session.Firmware = fp.FirmwareFamily
		dc.session.Extranonce1 = en1
		dc.session.Extranonce2Size = en2Size
		if !s.cfg.PerASIC && !dc.perASIC {
			dc.pendingDiff = diff
			dc.session.Difficulty = diff
		}
		isPerASIC := s.cfg.PerASIC || dc.perASIC
		dc.mu.Unlock()

		log.Printf("sv1[%s]: miner subscribed (id=%d ip=%s ua=%q model=%s fw=%s en1=%x en2_size=%d)",
			s.cfg.RouteID, dc.id, dc.session.RemoteIP, ua, fp.Model, fp.FirmwareFamily, en1, en2Size)
		reply([]any{
			[][]string{{"mining.set_difficulty", subID}, {"mining.notify", subID}},
			hex.EncodeToString(en1),
			en2Size,
		}, nil)
		// In per-asic mode, do NOT send globalDiff (1024) or globalActive; wait for the
		// miner's own SV2 channel to emit its real target and initial job after authorize.
		if !isPerASIC {
			dc.mu.Lock()
			dc.lastSentDiff = diff
			dc.mu.Unlock()
			_ = dc.sendDifficulty(diff, s.cfg.Telemetry, s.cfg.RouteID, s.cfg.ProtocolMode, s.cfg.PoolSlug)
			if active != nil {
				_ = dc.sendNotify(active, true, s.cfg.Telemetry, s.cfg.RouteID, s.cfg.ProtocolMode, s.cfg.PoolSlug)
			}
		}

	case "mining.authorize":
		var params []string
		_ = json.Unmarshal(req.Params, &params)
		worker := ""
		pass := ""
		if len(params) > 0 {
			worker = strings.TrimSpace(params[0])
		}
		if len(params) > 1 {
			pass = params[1]
		}
		if worker == "" {
			reply(false, []any{20, "missing worker", nil})
			return
		}
		dc.mu.Lock()
		sessSnap := dc.session
		sessSnap.Extranonce1 = append([]byte(nil), dc.session.Extranonce1...)
		dc.mu.Unlock()
		if s.cfg.OnAuthorizeSession != nil {
			ok, err := s.cfg.OnAuthorizeSession(ctx, sessSnap, worker, pass)
			if err != nil || !ok {
				reason := "unauthorized"
				if err != nil {
					reason = err.Error()
				}
				reply(false, []any{24, reason, nil})
				return
			}
		} else if s.cfg.OnAuthorize != nil {
			ok, err := s.cfg.OnAuthorize(ctx, worker, pass)
			if err != nil || !ok {
				reason := "unauthorized"
				if err != nil {
					reason = err.Error()
				}
				reply(false, []any{24, reason, nil})
				return
			}
		}
		s.dispatchMu.Lock()
		defer s.dispatchMu.Unlock()
		dc.mu.Lock()
		dc.session.Worker = worker
		dc.authorized = true
		modelSnap, fwSnap := dc.session.ASICModel, dc.session.Firmware
		clientActive := dc.activeJob
		clientDiff := dc.pendingDiff
		hasClientUp := dc.hasUpSess
		isPerASIC := s.cfg.PerASIC || dc.perASIC
		needClientDiff := clientDiff > 0 && clientDiff != dc.lastSentDiff
		if needClientDiff {
			dc.lastSentDiff = clientDiff
		}
		needClientJob := clientActive != nil && hasClientUp && dc.lastSentJobID != clientActive.ID
		dc.mu.Unlock()
		log.Printf("sv1[%s]: miner authorized (id=%d worker=%q model=%s fw=%s)", s.cfg.RouteID, dc.id, worker, modelSnap, fwSnap)
		s.cfg.Telemetry.Emit(telemetry.TelemetryEvent{
			At:        s.cfg.Now().UTC(),
			Kind:      telemetry.KindAuthorize,
			RouteID:   s.cfg.RouteID,
			Worker:    worker,
			ASICModel: modelSnap,
			Firmware:  fwSnap,
			Protocol:  s.cfg.ProtocolMode,
			PoolSlug:  s.cfg.PoolSlug,
			Coin:      transport.CoinBTC,
			Accepted:  true,
		})
		reply(true, nil)
		// In per-asic mode, never fall through to globalDiff (1024) or globalActive.
		if isPerASIC {
			if needClientDiff {
				_ = dc.sendDifficulty(clientDiff, s.cfg.Telemetry, s.cfg.RouteID, s.cfg.ProtocolMode, s.cfg.PoolSlug)
			}
			if needClientJob {
				_ = dc.sendNotify(clientActive, true, s.cfg.Telemetry, s.cfg.RouteID, s.cfg.ProtocolMode, s.cfg.PoolSlug)
			}
			return
		}
		// Shared mode: immediately replay the latest cached job (clean_jobs: true) after authorize.
		s.mu.Lock()
		globalActive := s.activeJob
		globalDiff := s.currentDiff
		s.mu.Unlock()
		if clientActive != nil && hasClientUp {
			if needClientDiff {
				_ = dc.sendDifficulty(clientDiff, s.cfg.Telemetry, s.cfg.RouteID, s.cfg.ProtocolMode, s.cfg.PoolSlug)
			}
			if needClientJob {
				_ = dc.sendNotify(clientActive, true, s.cfg.Telemetry, s.cfg.RouteID, s.cfg.ProtocolMode, s.cfg.PoolSlug)
			}
		} else if globalActive != nil {
			dc.mu.Lock()
			sendGDiff := globalDiff > 0 && globalDiff != dc.lastSentDiff
			if sendGDiff {
				dc.lastSentDiff = globalDiff
			}
			dc.mu.Unlock()
			if sendGDiff {
				_ = dc.sendDifficulty(globalDiff, s.cfg.Telemetry, s.cfg.RouteID, s.cfg.ProtocolMode, s.cfg.PoolSlug)
			}
			_ = dc.sendNotify(globalActive, true, s.cfg.Telemetry, s.cfg.RouteID, s.cfg.ProtocolMode, s.cfg.PoolSlug)
		}

	case "mining.suggest_difficulty":
		// Acknowledge suggestion without letting untrusted miners overwrite work accounting difficulty.
		reply(true, nil)

	case "mining.submit":
		s.handleSubmit(ctx, dc, req.Params, reply)

	default:
		reply(nil, []any{20, "unsupported method", nil})
	}
}

func (s *Server) handleSubmit(ctx context.Context, dc *downstreamClient, rawParams json.RawMessage, reply func(any, any)) {
	var params []string
	if err := json.Unmarshal(rawParams, &params); err != nil || len(params) < 5 {
		reply(false, []any{20, "invalid submit params", nil})
		return
	}
	jobID := strings.TrimSpace(params[1])
	en2Hex := strings.TrimSpace(params[2])
	ntimeHex := strings.TrimSpace(params[3])
	nonceHex := strings.TrimSpace(params[4])

	en2, err := hex.DecodeString(en2Hex)
	if err != nil {
		reply(false, []any{20, "invalid extranonce2", nil})
		return
	}
	ntime64, err := strconv.ParseUint(strings.TrimPrefix(ntimeHex, "0x"), 16, 32)
	if err != nil {
		reply(false, []any{20, "invalid ntime", nil})
		return
	}
	nonce64, err := strconv.ParseUint(strings.TrimPrefix(nonceHex, "0x"), 16, 32)
	if err != nil {
		reply(false, []any{20, "invalid nonce", nil})
		return
	}

	now := s.cfg.Now()
	s.mu.Lock()
	job, jobOK := s.jobs[jobID]
	upstreamJobID := s.jobOrigin[jobID]
	if upstreamJobID == "" {
		upstreamJobID = jobID
	}
	isDown := s.upstreamDown
	outageExpired := isDown && !s.outageSince.IsZero() && now.Sub(s.outageSince) > s.cfg.OutageGrace
	s.mu.Unlock()

	dc.mu.Lock()
	authorized := dc.authorized
	sessCopy := dc.session
	worker := sessCopy.Worker
	sessCopy.Extranonce1 = append([]byte(nil), dc.session.Extranonce1...)
	suffix := append([]byte(nil), dc.suffix...)
	clientJob, clientJobOK := dc.jobs[jobID]
	clientOrigin := dc.jobOrigin[jobID]
	work, dispatched := dc.work[jobID]
	perASIC := dc.perASIC
	dc.mu.Unlock()
	shareDiff := work.diff
	if shareDiff <= 0 {
		shareDiff = sessCopy.Difficulty
	}

	if perASIC {
		job = clientJob
		jobOK = clientJobOK
		if clientOrigin != "" {
			upstreamJobID = clientOrigin
		}
	}

	if !authorized {
		reply(false, []any{24, "unauthorized worker", nil})
		return
	}
	if sessCopy.Extranonce2Size > 0 {
		if len(en2) > sessCopy.Extranonce2Size {
			reply(false, []any{20, "invalid extranonce2 length", nil})
			return
		}
		if len(en2) < sessCopy.Extranonce2Size {
			padded := make([]byte, sessCopy.Extranonce2Size)
			copy(padded[sessCopy.Extranonce2Size-len(en2):], en2)
			en2 = padded
		}
	}

	s.cfg.Telemetry.Emit(telemetry.TelemetryEvent{
		At:         now.UTC(),
		Kind:       telemetry.KindShareSubmitted,
		RouteID:    s.cfg.RouteID,
		Worker:     worker,
		ASICModel:  sessCopy.ASICModel,
		Firmware:   sessCopy.Firmware,
		Protocol:   s.cfg.ProtocolMode,
		PoolSlug:   s.cfg.PoolSlug,
		Coin:       transport.CoinBTC,
		Difficulty: shareDiff,
	})

	if !dispatched || !jobOK || job.BTC == nil {
		s.cfg.Telemetry.Emit(telemetry.TelemetryEvent{
			At:         now.UTC(),
			Kind:       telemetry.KindShareDroppedStale,
			RouteID:    s.cfg.RouteID,
			Worker:     worker,
			ASICModel:  sessCopy.ASICModel,
			Firmware:   sessCopy.Firmware,
			Protocol:   s.cfg.ProtocolMode,
			PoolSlug:   s.cfg.PoolSlug,
			Coin:       transport.CoinBTC,
			Difficulty: shareDiff,
			Reason:     "job_not_found",
		})
		reply(false, []any{21, "Job not found", nil})
		return
	}

	// BIP-320 version normalization: accept both masked version_bits and full 32-bit version.
	canonicalVersion := job.BTC.Version
	if len(params) >= 6 && strings.TrimSpace(params[5]) != "" {
		v64, vErr := strconv.ParseUint(strings.TrimPrefix(strings.TrimSpace(params[5]), "0x"), 16, 32)
		if vErr != nil {
			reply(false, []any{20, "invalid version bits", nil})
			return
		}
		norm, normErr := transport.ApplyVersionRolling(job.BTC.Version, uint32(v64), work.mask)
		if normErr != nil {
			reply(false, []any{20, normErr.Error(), nil})
			return
		}
		canonicalVersion = norm
	}

	var combinedEN []byte
	if upSize := work.sv2Size; upSize > 0 {
		padLen := upSize - (len(suffix) + len(en2))
		if padLen < 0 {
			reply(false, []any{20, "extranonce exceeds upstream SV2 slot", nil})
			return
		}
		combinedEN = make([]byte, 0, upSize)
		if padLen > 0 {
			combinedEN = append(combinedEN, make([]byte, padLen)...)
		}
		combinedEN = append(combinedEN, suffix...)
		combinedEN = append(combinedEN, en2...)
	} else {
		combinedEN = make([]byte, 0, len(suffix)+len(en2))
		combinedEN = append(combinedEN, suffix...)
		combinedEN = append(combinedEN, en2...)
	}

	// Deduplicate on the canonical UPSTREAM job ID + normalized lowercase combined extranonce
	// + ntime + nonce + rolled version so true duplicate shares are caught locally.
	dupKey := fmt.Sprintf("%s|%s|%08x|%08x|%08x", upstreamJobID, strings.ToLower(hex.EncodeToString(combinedEN)), uint32(ntime64), uint32(nonce64), canonicalVersion)
	dc.mu.Lock()
	if _, dup := dc.seenShares[dupKey]; dup {
		dc.mu.Unlock()
		s.cfg.Telemetry.Emit(telemetry.TelemetryEvent{
			At:         now.UTC(),
			Kind:       telemetry.KindShareDroppedDup,
			RouteID:    s.cfg.RouteID,
			Worker:     worker,
			ASICModel:  sessCopy.ASICModel,
			Firmware:   sessCopy.Firmware,
			Protocol:   s.cfg.ProtocolMode,
			PoolSlug:   s.cfg.PoolSlug,
			Coin:       transport.CoinBTC,
			Difficulty: shareDiff,
			Reason:     "duplicate",
		})
		reply(false, []any{22, "Duplicate share", nil})
		return
	}
	if len(dc.seenShares) >= 4096 {
		dc.seenShares = make(map[string]struct{})
	}
	dc.seenShares[dupKey] = struct{}{}
	dc.mu.Unlock()

	share := transport.Share{
		Seq:         s.nextShareSeq.Add(1),
		JobID:       upstreamJobID,
		Worker:      worker,
		Extranonce:  combinedEN,
		Nonce:       uint32(nonce64),
		NTime:       uint32(ntime64),
		Version:     canonicalVersion,
		Difficulty:  shareDiff,
		SubmittedAt: now.UTC(),
	}

	if isDown {
		s.mu.Lock()
		if outageExpired || len(s.outageBuf) >= s.cfg.OutageBufferShares {
			s.mu.Unlock()
			s.cfg.Telemetry.Emit(telemetry.TelemetryEvent{
				At:         now.UTC(),
				Kind:       telemetry.KindShareLostOutage,
				RouteID:    s.cfg.RouteID,
				Worker:     worker,
				Protocol:   s.cfg.ProtocolMode,
				PoolSlug:   s.cfg.PoolSlug,
				Coin:       transport.CoinBTC,
				Difficulty: shareDiff,
				Reason:     "outage_buffer_full_or_expired",
			})
			reply(false, []any{20, "upstream unavailable", nil})
			return
		}
		s.outageBuf = append(s.outageBuf, bufferedShare{sess: sessCopy, share: share})
		s.mu.Unlock()
		reply(true, nil)
		return
	}

	if s.cfg.OnShare != nil {
		if err := s.cfg.OnShare(ctx, sessCopy, share); err != nil {
			if errors.Is(err, ErrStaleJob) {
				s.cfg.Telemetry.Emit(telemetry.TelemetryEvent{
					At:         now.UTC(),
					Kind:       telemetry.KindShareDroppedStale,
					RouteID:    s.cfg.RouteID,
					Worker:     worker,
					ASICModel:  sessCopy.ASICModel,
					Firmware:   sessCopy.Firmware,
					Protocol:   s.cfg.ProtocolMode,
					PoolSlug:   s.cfg.PoolSlug,
					Coin:       transport.CoinBTC,
					Difficulty: shareDiff,
					Reason:     "slice_expired",
				})
				reply(false, []any{21, "Job not found", nil})
				return
			}
			reply(false, []any{20, err.Error(), nil})
			return
		}
	}
	reply(true, nil)
}

func cloneJob(j *transport.Job) *transport.Job {
	cp := *j
	if j.BTC != nil {
		b := *j.BTC
		b.CoinbasePrefix = append([]byte(nil), j.BTC.CoinbasePrefix...)
		b.CoinbaseSuffix = append([]byte(nil), j.BTC.CoinbaseSuffix...)
		b.MerklePath = append([][32]byte(nil), j.BTC.MerklePath...)
		cp.BTC = &b
	}
	return &cp
}
