package zec

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net"
	"sync"
	"time"

	"github.com/NRGdigital/nrg-asic-proxy/internal/telemetry"
	"github.com/NRGdigital/nrg-asic-proxy/internal/transport"
)

var _ transport.DownstreamServer = (*Server)(nil)

// Server multiplexes miners onto one upstream session. mu serializes changes
// to jobs, nonce leases, and outstanding shares. Each ASIC has its own bounded
// write queue so a stalled miner cannot stall the rest of the pool.
type Server struct {
	cfg     settings
	factory UpstreamFactory
	mu      sync.Mutex
	ctx     context.Context
	up      transport.UpstreamTransport
	info    transport.SessionInfo
	failed  chan struct{}

	peers                             map[*miner]bool
	idle                              map[string]lease
	nextID, seq                       uint64
	jobs                              map[string]*transport.Job
	latest                            *transport.Job
	target                            transport.Target
	haveTarget                        bool
	seen                              map[[32]byte]bool
	history                           [][32]byte
	pending                           map[uint64]*submission
	buffer                            []*submission
	down, lastUpstream, lastKeepalive time.Time
}

type lease struct {
	prefix  []byte
	expires time.Time
}

type miner struct {
	conn       net.Conn
	out        chan []byte
	session    transport.DownstreamSession
	token      string
	profile    Profile
	workers    map[string]bool
	target     transport.Target
	haveTarget bool
}

func NewServer(factory UpstreamFactory, opts ...Option) (*Server, error) {
	cfg, err := options(opts)
	if err != nil {
		return nil, err
	}
	if factory == nil {
		return nil, errors.New("missing ZEC upstream factory")
	}
	return &Server{
		cfg: cfg, factory: factory, info: transport.SessionInfo{SessionID: cfg.SessionID},
		peers: make(map[*miner]bool), idle: make(map[string]lease),
		jobs: make(map[string]*transport.Job), seen: make(map[[32]byte]bool),
		pending: make(map[uint64]*submission),
	}, nil
}

func (s *Server) Sessions() []transport.DownstreamSession {
	s.mu.Lock()
	defer s.mu.Unlock()
	var sessions []transport.DownstreamSession
	for p := range s.peers {
		session := p.session
		if session.ID != 0 {
			session.Extranonce1 = bytes.Clone(session.Extranonce1)
			sessions = append(sessions, session)
		}
	}
	return sessions
}

// Serve owns ln and all connections until cancellation or an accept error.
// Initial setup errors are returned to the caller. Later outages are retried.
func (s *Server) Serve(ctx context.Context, ln net.Listener) error {
	s.mu.Lock()
	if s.ctx != nil {
		s.mu.Unlock()
		return errors.New("ZIP-301 server already started")
	}
	ctx, cancel := context.WithCancel(ctx)
	s.ctx = ctx
	s.mu.Unlock()
	var group sync.WaitGroup
	stop := context.AfterFunc(ctx, func() { ln.Close() })
	defer func() {
		cancel()
		if stop() {
			ln.Close()
		}
		group.Wait()
	}()
	if err := s.connect(ctx); err != nil {
		return err
	}
	group.Go(func() { s.follow(ctx) })
	group.Go(func() {
		period := min(time.Second, s.cfg.OutageKeepalive/4, s.cfg.OutageGrace/4)
		ticks := time.NewTicker(max(time.Millisecond, period))
		defer ticks.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticks.C:
				s.mu.Lock()
				s.maintain(time.Now())
				s.mu.Unlock()
			}
		}
	})
	for {
		conn, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return nil
			}
			return err
		}
		group.Go(func() { s.handle(ctx, conn) })
	}
}

func (s *Server) emit(p *miner, kind, reason string) {
	e := telemetry.TelemetryEvent{
		At: time.Now(), Kind: kind, Reason: reason, PoolSlug: s.info.PoolSlug,
		Coin: transport.CoinZEC, Protocol: string(transport.ProtoZIP301),
		Worker: p.session.Worker, ASICModel: p.session.ASICModel, Firmware: p.session.Firmware,
	}
	s.cfg.Telemetry.Emit(e)
}

func (s *Server) count(direction string, n int) {
	s.cfg.Telemetry.Emit(telemetry.TelemetryEvent{
		At: time.Now(), Kind: telemetry.KindBytes, Direction: direction, Bytes: int64(n),
		Coin: transport.CoinZEC, Protocol: string(transport.ProtoZIP301), PoolSlug: s.cfg.PoolSlug,
	})
}

func (s *Server) handle(ctx context.Context, c net.Conn) {
	p := &miner{conn: c, out: make(chan []byte, 64), workers: make(map[string]bool)}
	p.session.RemoteIP, _, _ = net.SplitHostPort(c.RemoteAddr().String())
	s.mu.Lock()
	s.peers[p] = true
	s.mu.Unlock()
	stop := context.AfterFunc(ctx, func() { c.Close() })
	done := make(chan struct{})
	go func() {
		defer close(done)
		for line := range p.out {
			c.SetWriteDeadline(time.Now().Add(15 * time.Second))
			n, err := c.Write(line)
			s.count(telemetry.DirLANOut, n)
			if err != nil {
				c.Close()
				return
			}
		}
	}()
	defer func() {
		stop()
		c.Close()
		s.mu.Lock()
		if s.peers[p] {
			if p.token != "" && len(s.idle) < 4096 {
				s.idle[p.token] = lease{p.session.Extranonce1, time.Now().Add(s.cfg.OutageGrace)}
			}
			delete(s.peers, p)
		}
		if p.session.ID != 0 {
			s.emit(p, telemetry.KindSessionClose, "")
		}
		close(p.out)
		s.mu.Unlock()
		<-done
	}()
	reader := bufio.NewReader(c)
	for {
		line, err := readLine(reader)
		if err != nil {
			return
		}
		s.count(telemetry.DirLANIn, len(line))
		var req minerRequest
		if json.Unmarshal(line, &req) != nil || !req.valid() {
			return
		}
		s.mu.Lock()
		if !s.peers[p] {
			s.mu.Unlock()
			return
		}
		s.handleRequest(p, req)
		s.mu.Unlock()
	}
}

type minerRequest struct {
	ID     json.RawMessage
	Method string
	Params []json.RawMessage
}

func (r minerRequest) valid() bool {
	if len(r.ID) == 0 || len(r.ID) > 256 || r.Method == "" || r.Params == nil {
		return false
	}
	b := r.ID[0]
	return b == '"' || b == '-' || b >= '0' && b <= '9'
}

func (s *Server) send(p *miner, line []byte) bool {
	if !s.peers[p] {
		return false
	}
	select {
	case p.out <- line:
		return true
	default:
		p.conn.Close()
		return false
	}
}

func (s *Server) reply(p *miner, id json.RawMessage, result any, code int, reason string) {
	var failure any
	if code != 0 {
		failure = []any{code, reason, nil}
	}
	b, _ := json.Marshal(struct {
		ID     json.RawMessage `json:"id"`
		Result any             `json:"result"`
		Error  any             `json:"error"`
	}{id, result, failure})
	s.send(p, append(b, '\n'))
}

func (s *Server) handleRequest(p *miner, r minerRequest) {
	switch {
	case r.Method == "mining.subscribe" && p.session.ID == 0:
		s.subscribe(p, r)
	case p.session.ID == 0:
		s.reply(p, r.ID, nil, 25, "not subscribed")
	case r.Method == "mining.authorize":
		s.authorize(p, r)
	case r.Method == "mining.submit":
		s.submit(p, r, time.Now())
	default:
		s.reply(p, r.ID, nil, 20, "unsupported request")
	}
}

func (s *Server) subscribe(p *miner, r minerRequest) {
	var agent, prior, host string
	var port uint16
	a := r.Params
	if len(a) < 1 || !decode(a[0], &agent) || len(agent) > 1024 ||
		len(a) > 1 && string(a[1]) != "null" && !decode(a[1], &prior) ||
		len(a) > 2 && (len(a) != 4 || !decode(a[2], &host) || !decode(a[3], &port)) {
		s.reply(p, r.ID, nil, 20, "invalid subscription")
		return
	}
	model, firmware, profile := detectMiner(agent)
	if s.cfg.Profile != nil {
		profile = *s.cfg.Profile
	}
	size, err := s.cfg.nonceSize(profile, len(s.info.ExtranoncePrefix))
	if err != nil {
		s.reply(p, r.ID, nil, 20, err.Error())
		return
	}
	var prefix []byte
	var token any
	if l, ok := s.idle[prior]; ok && profile.Resume && len(l.prefix) == size && time.Now().Before(l.expires) {
		prefix, p.token = l.prefix, prior
		delete(s.idle, prior)
	} else {
		prefix = s.allocate(size)
		if prefix == nil {
			s.reply(p, r.ID, nil, 20, "nonce space exhausted")
			return
		}
		if profile.Resume {
			p.token = rand.Text()
		}
	}
	if p.token != "" {
		token = p.token
	}
	s.nextID++
	p.profile = profile
	p.session = transport.DownstreamSession{
		ID: s.nextID, UserAgent: agent, ASICModel: model, Firmware: firmware,
		RemoteIP: p.session.RemoteIP, Extranonce1: prefix, Extranonce2Size: transport.Nonce2Size(prefix),
	}
	s.emit(p, telemetry.KindSessionOpen, "")
	s.reply(p, r.ID, []any{token, hex.EncodeToString(prefix)}, 0, "")
}

// A shorter lease must never contain another miner's space, including leases
// cached for resume. Padding also belongs to the proxy and travels in NONCE_2.
func (s *Server) allocate(size int) []byte {
	candidate := make([]byte, size)
	n := copy(candidate, s.info.ExtranoncePrefix)
	overlaps := func(prefix []byte) bool {
		return bytes.HasPrefix(prefix, candidate) || bytes.HasPrefix(candidate, prefix)
	}
retry:
	for range 128 {
		rand.Read(candidate[n:])
		for p := range s.peers {
			if p.session.ID != 0 && overlaps(p.session.Extranonce1) {
				continue retry
			}
		}
		for _, l := range s.idle {
			if overlaps(l.prefix) {
				continue retry
			}
		}
		return candidate
	}
	return nil
}

func (s *Server) authorize(p *miner, r minerRequest) {
	var worker, password string
	if len(r.Params) != 2 || !decode(r.Params[0], &worker) || worker == "" || len(worker) > 512 || !decode(r.Params[1], &password) {
		s.reply(p, r.ID, nil, 24, "invalid authorization")
		return
	}
	if !p.workers[worker] && s.cfg.Worker == "" {
		up, epoch := s.up, s.failed
		if up == nil {
			s.reply(p, r.ID, nil, 24, "upstream offline")
			return
		}
		ctx, cancel := context.WithTimeout(s.ctx, 15*time.Second)
		s.mu.Unlock()
		err := up.Authorize(ctx, worker)
		cancel()
		s.mu.Lock()
		if err != nil || s.failed != epoch || s.up == nil {
			s.reply(p, r.ID, nil, 24, "unauthorized worker")
			return
		}
	}
	first := len(p.workers) == 0
	p.workers[worker] = true
	p.session.Worker = worker
	s.reply(p, r.ID, true, 0, "")
	if first {
		if j := s.latest; j != nil {
			s.notify(p, j, j.ZEC.Time, j.Clean)
		} else if s.haveTarget {
			s.setTarget(p, s.target)
		}
	}
}

func (s *Server) setTarget(p *miner, t transport.Target) {
	if !p.haveTarget || p.target != t {
		s.send(p, request(nil, "mining.set_target", p.profile.formatTarget(t)))
		p.target, p.haveTarget = t, true
	}
}

func (s *Server) notify(p *miner, j *transport.Job, ntime uint32, clean bool) bool {
	s.setTarget(p, j.Target)
	z := *j.ZEC
	z.Time = ntime
	return s.send(p, request(nil, "mining.notify", transport.ZIP301Notify(j.ID, &z, clean)...))
}
