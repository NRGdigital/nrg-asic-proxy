package zec

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/NRGdigital/nrg-asic-proxy/internal/telemetry"
	"github.com/NRGdigital/nrg-asic-proxy/internal/transport"
)

var _ transport.UpstreamTransport = (*Client)(nil)

// Client owns one pool connection at a time. After EvDown the router may call
// Connect again to request the previous session. Close is permanent.
type Client struct {
	cfg    settings
	host   string
	port   int
	secure bool
	ctx    context.Context
	cancel context.CancelFunc
	events chan transport.Event
	once   sync.Once
	wg     sync.WaitGroup

	mu        sync.Mutex
	active    *poolSession
	resume    string
	connected bool
	stats     transport.WireStats
}

// NewClient accepts host:port, stratum+tcp://host:port or stratum+ssl://host:port.
// Use WithCredentials to authorize a worker during Connect.
func NewClient(endpoint string, opts ...Option) (*Client, error) {
	cfg, err := options(opts)
	if err != nil {
		return nil, err
	}
	if !strings.Contains(endpoint, "://") {
		endpoint = "stratum+tcp://" + endpoint
	}
	u, err := url.Parse(endpoint)
	if err != nil || (u.Scheme != "stratum+tcp" && u.Scheme != "stratum+ssl") ||
		u.Hostname() == "" || u.User != nil || (u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.Fragment != "" {
		return nil, errors.New("invalid ZIP-301 pool URL")
	}
	port, err := strconv.ParseUint(u.Port(), 10, 16)
	if err != nil || port == 0 {
		return nil, errors.New("invalid ZIP-301 pool port")
	}
	if cfg.PoolSlug == "" {
		cfg.PoolSlug = u.Host
	}
	ctx, cancel := context.WithCancel(context.Background())
	return &Client{
		cfg: cfg, host: u.Hostname(), port: int(port), secure: u.Scheme == "stratum+ssl",
		ctx: ctx, cancel: cancel, resume: cfg.SessionID, events: make(chan transport.Event, 256),
	}, nil
}

func (c *Client) Name() string                   { return c.cfg.PoolSlug }
func (c *Client) Events() <-chan transport.Event { return c.events }

func (c *Client) Stats() transport.WireStats {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.stats
}

func (c *Client) Close() error {
	c.once.Do(func() {
		c.mu.Lock()
		c.cancel()
		c.mu.Unlock()
		c.wg.Wait()
		close(c.events)
	})
	return nil
}

func (c *Client) emit(e telemetry.TelemetryEvent) {
	e.At, e.Protocol, e.Coin, e.PoolSlug = time.Now(), string(transport.ProtoZIP301), transport.CoinZEC, c.Name()
	c.cfg.Telemetry.Emit(e)
}

func (c *Client) publish(e transport.Event) {
	select {
	case c.events <- e:
	case <-c.ctx.Done():
	}
}

type poolMessage struct {
	ID     uint64
	Method string
	Params []json.RawMessage
	Result json.RawMessage
	Error  json.RawMessage
}

type poolCall struct {
	worker string
	seq    uint64
	params []any
	sent   time.Time
	auth   chan error // nil for a submit
}

// The handshake and then the dispatch loop exclusively own this session's
// target, request IDs and pending calls. One reader handles full duplex I/O.
type poolSession struct {
	*Client
	ctx       context.Context
	cancel    context.CancelFunc
	conn      net.Conn
	closed    chan struct{}
	in        chan poolMessage
	readErr   error // published by closing in
	out       chan poolCall
	nonceSize int // set under Client.mu when the handshake completes
	target    transport.Target
}

// Connect blocks through subscription and any configured initial authorization.
// Its context only controls setup. A live session ends on pool failure or Close.
func (c *Client) Connect(ctx context.Context) (transport.SessionInfo, error) {
	var info transport.SessionInfo
	if err := ctx.Err(); err != nil {
		return info, err
	}
	c.mu.Lock()
	if c.ctx.Err() != nil {
		c.mu.Unlock()
		return info, net.ErrClosed
	}
	if c.active != nil {
		c.mu.Unlock()
		return info, errors.New("ZIP-301 client already connected or connecting")
	}
	life, cancel := context.WithCancel(c.ctx)
	s := &poolSession{Client: c, ctx: life, cancel: cancel, in: make(chan poolMessage, 16), out: make(chan poolCall, 512)}
	c.active = s
	resume := c.resume
	c.wg.Add(1)
	c.mu.Unlock()

	stop := context.AfterFunc(ctx, cancel)
	start := time.Now()
	info, early, err := s.handshake(resume)
	stop()
	if ctx.Err() != nil {
		err = ctx.Err()
	} else if c.ctx.Err() != nil {
		err = net.ErrClosed
	}
	if err != nil {
		s.release()
		c.wg.Done()
		return transport.SessionInfo{}, err
	}
	rtt := time.Since(start)
	c.mu.Lock()
	if c.connected || resume != "" {
		c.stats.Reconnects++
	}
	c.connected = true
	c.stats.HandshakeRTT = rtt
	c.resume = info.SessionID
	s.nonceSize = info.ExtranonceSize
	c.mu.Unlock()

	c.emit(telemetry.TelemetryEvent{Kind: telemetry.KindUpstreamConnect, RTT: rtt})
	if info.Resumed {
		c.emit(telemetry.TelemetryEvent{Kind: telemetry.KindUpstreamResume})
	}
	eventInfo := info
	eventInfo.ExtranoncePrefix = bytes.Clone(info.ExtranoncePrefix)
	go func() {
		defer c.wg.Done()
		c.publish(transport.Event{Kind: transport.EvSession, Session: &eventInfo})
		for _, event := range early {
			c.publish(event)
		}
		err := s.dispatch()
		s.release()
		if c.ctx.Err() == nil {
			c.emit(telemetry.TelemetryEvent{Kind: telemetry.KindUpstreamDown, Reason: err.Error()})
			c.publish(transport.Event{Kind: transport.EvDown, Err: err})
		}
	}()
	return info, nil
}

func (s *poolSession) release() {
	s.cancel()
	if s.closed != nil {
		<-s.closed
	}
	s.mu.Lock()
	s.active = nil
	s.mu.Unlock()
}

func (s *poolSession) handshake(resume string) (transport.SessionInfo, []transport.Event, error) {
	var info transport.SessionInfo
	addr := net.JoinHostPort(s.host, strconv.Itoa(s.port))
	conn, err := s.cfg.DialContext(s.ctx, "tcp", addr)
	if err != nil {
		return info, nil, err
	}
	s.closed = make(chan struct{})
	context.AfterFunc(s.ctx, func() {
		conn.Close()
		close(s.closed)
	})
	s.conn = conn
	if s.secure {
		cfg := &tls.Config{}
		if s.cfg.TLSConfig != nil {
			cfg = s.cfg.TLSConfig.Clone()
		}
		if cfg.ServerName == "" {
			cfg.ServerName = s.host
		}
		secure := tls.Client(conn, cfg)
		if err := secure.HandshakeContext(s.ctx); err != nil {
			return info, nil, err
		}
		s.conn = secure
	}
	s.wg.Add(1)
	go s.readPool()

	var prior any
	if resume != "" {
		prior = resume
	}
	var early []transport.Event
	reply, err := s.exchange(1, &early, "mining.subscribe", s.cfg.UserAgent, prior, s.host, s.port)
	if err != nil {
		return info, nil, err
	}
	var result []*string
	if json.Unmarshal(reply, &result) != nil || len(result) != 2 || result[1] == nil || strings.TrimSpace(*result[1]) != *result[1] {
		return info, nil, errors.New("invalid ZIP-301 subscription result")
	}
	nonce1, err := transport.ValidateNonce1Hex(*result[1])
	if err != nil {
		return info, nil, err
	}
	if result[0] != nil {
		info.SessionID = *result[0]
	}
	info.Resumed = resume != "" && info.SessionID == resume
	info.Protocol, info.PoolSlug, info.Encrypted = transport.ProtoZIP301, s.Name(), s.secure
	info.ExtranoncePrefix, info.ExtranonceSize = nonce1, transport.Nonce2Size(nonce1)
	if s.cfg.Worker != "" {
		_, err := s.exchange(2, &early, "mining.authorize", s.cfg.Worker, s.cfg.Password)
		s.emit(telemetry.TelemetryEvent{Kind: telemetry.KindAuthorize, Worker: s.cfg.Worker, Accepted: err == nil})
		if err != nil {
			return info, nil, err
		}
	}
	return info, early, nil
}

func (s *poolSession) exchange(id uint64, early *[]transport.Event, method string, params ...any) (json.RawMessage, error) {
	if err := s.writePool(request(id, method, params...)); err != nil {
		return nil, err
	}
	for m := range s.in {
		if m.Method != "" {
			ev, err := s.notification(m)
			if err != nil {
				return nil, err
			}
			if ev.Kind != "" {
				if len(*early) == 64 {
					return nil, errors.New("too many notifications during ZIP-301 handshake")
				}
				*early = append(*early, ev)
			}
			continue
		}
		if m.ID != id {
			return nil, errors.New("unexpected ZIP-301 handshake response ID")
		}
		if code, err := m.failure(method == "mining.subscribe"); err != nil {
			return nil, fmt.Errorf("%s (%d): %w", method, code, err)
		}
		return m.Result, nil
	}
	return nil, s.readErr
}

// Read counts plaintext Stratum bytes, including line terminators, even on
// a partial or oversized final frame. TLS record overhead is excluded.
func (s *poolSession) Read(p []byte) (int, error) {
	n, err := s.conn.Read(p)
	if n > 0 {
		s.mu.Lock()
		s.stats.BytesIn += uint64(n)
		s.mu.Unlock()
		s.emit(telemetry.TelemetryEvent{Kind: telemetry.KindBytes, Direction: telemetry.DirWANIn, Bytes: int64(n)})
	}
	return n, err
}

func (s *poolSession) readPool() {
	defer s.wg.Done()
	defer close(s.in)
	reader := bufio.NewReader(s)
	for {
		line, err := readLine(reader)
		if err != nil {
			s.readErr = err
			return
		}
		s.mu.Lock()
		s.stats.FramesIn++
		s.mu.Unlock()
		var m poolMessage
		if err := json.Unmarshal(line, &m); err != nil {
			s.readErr = err
			return
		}
		select {
		case s.in <- m:
		case <-s.ctx.Done():
			s.readErr = net.ErrClosed
			return
		}
	}
}

func (s *poolSession) writePool(line []byte) error {
	s.conn.SetWriteDeadline(time.Now().Add(15 * time.Second))
	n, err := s.conn.Write(line)
	s.mu.Lock()
	s.stats.BytesOut += uint64(n)
	if n == len(line) {
		s.stats.FramesOut++
	} else if err == nil {
		err = io.ErrShortWrite
	}
	s.mu.Unlock()
	s.emit(telemetry.TelemetryEvent{Kind: telemetry.KindBytes, Direction: telemetry.DirWANOut, Bytes: int64(n)})
	return err
}

func (m poolMessage) failure(subscribe bool) (int, error) {
	if len(m.Error) != 0 && string(m.Error) != "null" {
		var fields []json.RawMessage
		var code int
		var reason string
		if json.Unmarshal(m.Error, &fields) == nil && len(fields) >= 2 &&
			decode(fields[0], &code) && decode(fields[1], &reason) {
			return code, errors.New(reason)
		}
		return 20, errors.New("pool returned an invalid error")
	}
	if !subscribe && string(m.Result) != "true" {
		return 20, errors.New("pool rejected request")
	}
	return 0, nil
}

func (s *poolSession) notification(m poolMessage) (transport.Event, error) {
	switch m.Method {
	case "mining.set_target":
		t, err := parseTarget(m.Params)
		s.target = t
		return transport.Event{Kind: transport.EvTarget, Target: &t}, err
	case "mining.notify":
		j, err := parseNotify(m.Params)
		if errors.Is(err, errUnsupportedVersion) {
			return transport.Event{}, nil // skip the job, keep the pool connection
		}
		if err != nil {
			return transport.Event{}, err
		}
		j.Target = s.target
		s.emit(telemetry.TelemetryEvent{Kind: telemetry.KindJob})
		return transport.Event{Kind: transport.EvJob, Job: &j}, nil
	}
	return transport.Event{}, nil
}

func (c *Client) current() *poolSession {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.active == nil || c.active.nonceSize == 0 || c.active.ctx.Err() != nil {
		return nil
	}
	return c.active
}

func (c *Client) Authorize(ctx context.Context, worker string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	s := c.current()
	if s == nil {
		return net.ErrClosed
	}
	reply := make(chan error, 1)
	select {
	case s.out <- poolCall{worker: worker, auth: reply, params: []any{worker, c.cfg.Password}}:
	case <-ctx.Done():
		return ctx.Err()
	case <-s.ctx.Done():
		return net.ErrClosed
	}
	select {
	case err := <-reply:
		return err
	case <-ctx.Done():
		return ctx.Err()
	case <-s.ctx.Done():
		return net.ErrClosed
	}
}

// Submit snapshots the share into its wire representation and never waits
// on the network. The caller's Seq is independent of JSON-RPC request IDs.
func (c *Client) Submit(ctx context.Context, share transport.Share) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	s := c.current()
	if s == nil {
		return net.ErrClosed
	}
	if len(share.Extranonce) != s.nonceSize {
		return errors.New("invalid ZIP-301 NONCE_2 size")
	}
	sol, err := transport.EncodeEquihashSolution(share.ZECSolution)
	if err != nil {
		return err
	}
	worker := share.Worker
	if worker == "" {
		worker = c.cfg.Worker
	}
	params := []any{worker, share.JobID, timeHex(share.NTime), hex.EncodeToString(share.Extranonce), hex.EncodeToString(sol)}
	select {
	case s.out <- poolCall{worker: worker, seq: share.Seq, params: params}:
		return nil
	default:
		return ErrQueueFull
	}
}

func (s *poolSession) dispatch() error {
	id := uint64(2)
	pending := make(map[uint64]poolCall)
	for {
		out := s.out
		if len(pending) >= 1024 {
			out = nil // apply backpressure while continuing to consume replies
		}
		select {
		case <-s.ctx.Done():
			return net.ErrClosed
		case call := <-out:
			id++
			method := "mining.submit"
			if call.auth != nil {
				method = "mining.authorize"
			}
			line := request(id, method, call.params...)
			call.params = nil
			call.sent = time.Now()
			if err := s.writePool(line); err != nil {
				return err
			}
			pending[id] = call
			if call.auth == nil {
				s.emit(telemetry.TelemetryEvent{Kind: telemetry.KindShareForwarded, Worker: call.worker})
			}
		case m, ok := <-s.in:
			if !ok {
				return s.readErr
			}
			if m.Method != "" {
				ev, err := s.notification(m)
				if err != nil {
					return err
				}
				if ev.Kind != "" {
					s.publish(ev)
				}
				continue
			}
			if call, ok := pending[m.ID]; ok {
				delete(pending, m.ID)
				s.respond(call, m)
			}
		}
	}
}

func (s *poolSession) respond(call poolCall, m poolMessage) {
	code, err := m.failure(false)
	ev := telemetry.TelemetryEvent{Worker: call.worker, RTT: time.Since(call.sent), Accepted: err == nil}
	if err != nil {
		ev.Reason = err.Error()
	}
	if call.auth != nil {
		ev.Kind = telemetry.KindAuthorize
		s.emit(ev)
		call.auth <- err
		return
	}
	ev.Kind = telemetry.KindShareAck
	s.emit(ev)
	s.publish(transport.Event{Kind: transport.EvResult, Result: &transport.ShareResult{
		Seq: call.seq, Accepted: ev.Accepted, Code: code, Reason: ev.Reason, RTT: ev.RTT,
	}})
}
