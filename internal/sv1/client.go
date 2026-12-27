package sv1

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/NRGdigital/nrg-asic-proxy/internal/telemetry"
	"github.com/NRGdigital/nrg-asic-proxy/internal/transport"
)

// ErrAuthRejected indicates the upstream pool explicitly rejected mining.authorize.
var ErrAuthRejected = errors.New("mining.authorize rejected")

// ClientOption configures a BTC Stratum V1 upstream Client.
type ClientOption func(*Client)

// WithClientTLS enables TLS when dialing the upstream pool.
func WithClientTLS(cfg *tls.Config) ClientOption {
	return func(c *Client) { c.tlsCfg = cfg }
}

// WithClientTelemetry sets the telemetry sink (defaults to telemetry.Nop{}).
func WithClientTelemetry(s telemetry.Sink) ClientOption {
	return func(c *Client) {
		if s != nil {
			c.sink = s
		}
	}
}

// WithClientRouteID attaches a route identifier to telemetry events.
func WithClientRouteID(routeID string) ClientOption {
	return func(c *Client) { c.routeID = routeID }
}

// WithClientPoolSlug overrides the telemetry pool slug.
func WithClientPoolSlug(slug string) ClientOption {
	return func(c *Client) { c.poolSlug = slug }
}

// WithClientUserAgent sets the mining.subscribe user agent sent upstream.
func WithClientUserAgent(ua string) ClientOption {
	return func(c *Client) {
		if strings.TrimSpace(ua) != "" {
			c.userAgent = ua
		}
	}
}

// WithClientCredentials sets the default authorization worker and password.
func WithClientCredentials(worker, pass string) ClientOption {
	return func(c *Client) {
		c.defaultWorker = worker
		c.defaultPass = pass
	}
}

// WithClientVersionMask sets the requested BIP-320 version-rolling mask.
func WithClientVersionMask(mask uint32) ClientOption {
	return func(c *Client) { c.reqVersionMask = mask }
}

// WithClientDialTimeout sets the TCP/TLS dial timeout.
func WithClientDialTimeout(d time.Duration) ClientOption {
	return func(c *Client) {
		if d > 0 {
			c.dialTimeout = d
		}
	}
}

// WithClientResumeSession sets a prior SV1 session ID for subscribe resume attempts.
func WithClientResumeSession(id string) ClientOption {
	return func(c *Client) { c.resumeSessionID = id }
}

type pendingSubmit struct {
	seq         uint64
	worker      string
	difficulty  float64
	submittedAt time.Time
}

type rpcReply struct {
	Result json.RawMessage `json:"result"`
	Error  json.RawMessage `json:"error"`
}

// Client implements transport.UpstreamTransport for Bitcoin SHA-256d Stratum V1.
type Client struct {
	addr            string
	tlsCfg          *tls.Config
	sink            telemetry.Sink
	routeID         string
	poolSlug        string
	userAgent       string
	defaultWorker   string
	defaultPass     string
	reqVersionMask  uint32
	dialTimeout     time.Duration
	resumeSessionID string

	events   chan transport.Event
	submitCh chan transport.Share
	done     chan struct{}

	mu         sync.Mutex
	conn       net.Conn
	br         *bufio.Reader
	session    transport.SessionInfo
	target     transport.Target
	nextID     int64
	pendingRPC map[int64]chan rpcReply
	pendingSub map[int64]pendingSubmit
	connected  bool
	closed     bool
	wg         sync.WaitGroup

	bytesIn      atomic.Uint64
	bytesOut     atomic.Uint64
	framesIn     atomic.Uint64
	framesOut    atomic.Uint64
	reconnects   atomic.Uint64
	handshakeNS  atomic.Int64
	writeMu      sync.Mutex
	closeOnce    sync.Once
	eventsClosed atomic.Bool
	everConn     atomic.Bool
}

// NewClient constructs a new BTC Stratum V1 upstream client targeting addr (host:port).
func NewClient(addr string, opts ...ClientOption) *Client {
	c := &Client{
		addr:           addr,
		sink:           telemetry.Nop{},
		poolSlug:       "custom",
		userAgent:      "nrg-asic-proxy/0.1.0",
		defaultPass:    "x",
		reqVersionMask: 0x1fffe000,
		dialTimeout:    15 * time.Second,
		events:         make(chan transport.Event, 256),
		submitCh:       make(chan transport.Share, 256),
		done:           make(chan struct{}),
		pendingRPC:     make(map[int64]chan rpcReply),
		pendingSub:     make(map[int64]pendingSubmit),
		target:         transport.DifficultyToTarget(1),
	}
	for _, opt := range opts {
		if opt != nil {
			opt(c)
		}
	}
	return c
}

// Name returns a human-readable identifier for this upstream transport.
func (c *Client) Name() string {
	return fmt.Sprintf("sv1(%s)", c.poolSlug)
}

// Connect dials the pool, negotiates BIP-320 version rolling, subscribes, and authorizes.
func (c *Client) Connect(ctx context.Context) (transport.SessionInfo, error) {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return transport.SessionInfo{}, errors.New("sv1 client closed")
	}
	if c.connected {
		s := c.session
		c.mu.Unlock()
		return s, nil
	}
	c.mu.Unlock()

	start := time.Now()
	dialer := &net.Dialer{Timeout: c.dialTimeout, KeepAlive: 30 * time.Second}
	var conn net.Conn
	var err error
	if c.tlsCfg != nil {
		conn, err = (&tls.Dialer{NetDialer: dialer, Config: c.tlsCfg}).DialContext(ctx, "tcp", c.addr)
	} else {
		conn, err = dialer.DialContext(ctx, "tcp", c.addr)
	}
	if err != nil {
		return transport.SessionInfo{}, fmt.Errorf("sv1 dial %s: %w", c.addr, err)
	}

	br := bufio.NewReaderSize(conn, 64*1024)
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		_ = conn.Close()
		return transport.SessionInfo{}, errors.New("sv1 client closed")
	}
	c.conn = conn
	c.br = br
	c.connected = true
	c.mu.Unlock()

	c.wg.Add(2)
	go c.readLoop(conn, br)
	go c.writeLoop()

	// 1. Optional BIP-320 mining.configure (best-effort; some pools do not support it).
	var verMask uint32
	if c.reqVersionMask != 0 {
		cfgParams := []any{
			[]string{"version-rolling"},
			map[string]any{
				"version-rolling.mask":          fmt.Sprintf("%08x", c.reqVersionMask),
				"version-rolling.min-bit-count": 2,
			},
		}
		if rep, rErr := c.callRPC(ctx, "mining.configure", cfgParams); rErr == nil && len(rep.Result) > 0 {
			var res map[string]any
			if json.Unmarshal(rep.Result, &res) == nil {
				if okBool, _ := res["version-rolling"].(bool); okBool {
					if mHex, _ := res["version-rolling.mask"].(string); mHex != "" {
						if parsed, pErr := strconv.ParseUint(strings.TrimPrefix(mHex, "0x"), 16, 32); pErr == nil {
							verMask = uint32(parsed)
						}
					}
				}
			}
		}
	}

	// 2. mining.subscribe
	subParams := []any{c.userAgent}
	if c.resumeSessionID != "" {
		subParams = append(subParams, c.resumeSessionID)
	}
	subRep, err := c.callRPC(ctx, "mining.subscribe", subParams)
	if err != nil {
		_ = c.Close()
		return transport.SessionInfo{}, fmt.Errorf("mining.subscribe: %w", err)
	}
	if hasRPCError(subRep.Error) {
		_ = c.Close()
		return transport.SessionInfo{}, fmt.Errorf("mining.subscribe error: %s", string(subRep.Error))
	}
	sess, err := parseSubscribeResult(subRep.Result)
	if err != nil {
		_ = c.Close()
		return transport.SessionInfo{}, fmt.Errorf("parse subscribe result: %w", err)
	}
	sess.Protocol = transport.ProtoSV1
	sess.PoolSlug = c.poolSlug
	sess.VersionRollingMask = verMask
	sess.Encrypted = c.tlsCfg != nil
	if c.resumeSessionID != "" && sess.SessionID == c.resumeSessionID {
		sess.Resumed = true
	}

	c.mu.Lock()
	c.session = sess
	c.mu.Unlock()

	// 3. Optional initial authorize.
	if c.defaultWorker != "" {
		if err := c.Authorize(ctx, c.defaultWorker); err != nil {
			_ = c.Close()
			return transport.SessionInfo{}, err
		}
	}

	rtt := time.Since(start)
	c.handshakeNS.Store(rtt.Nanoseconds())
	if c.everConn.Swap(true) {
		c.reconnects.Add(1)
	}
	kind := telemetry.KindUpstreamConnect
	if sess.Resumed {
		kind = telemetry.KindUpstreamResume
	}
	c.sink.Emit(telemetry.TelemetryEvent{
		At:       time.Now().UTC(),
		Kind:     kind,
		RouteID:  c.routeID,
		Protocol: string(transport.ProtoSV1),
		PoolSlug: c.poolSlug,
		Coin:     transport.CoinBTC,
		RTT:      rtt,
	})
	sessCopy := sess
	sessCopy.ExtranoncePrefix = append([]byte(nil), sess.ExtranoncePrefix...)
	c.emitEvent(transport.Event{Kind: transport.EvSession, Session: &sessCopy})
	return sessCopy, nil
}

// Authorize sends mining.authorize for worker.
func (c *Client) Authorize(ctx context.Context, worker string) error {
	pass := c.defaultPass
	if pass == "" {
		pass = "x"
	}
	rep, err := c.callRPC(ctx, "mining.authorize", []any{worker, pass})
	if err != nil {
		return fmt.Errorf("mining.authorize %s: %w", worker, err)
	}
	if hasRPCError(rep.Error) {
		return fmt.Errorf("%w: %s", ErrAuthRejected, string(rep.Error))
	}
	var ok bool
	if err := json.Unmarshal(rep.Result, &ok); err != nil || !ok {
		return fmt.Errorf("%w: returned false or non-bool for %s", ErrAuthRejected, worker)
	}
	c.sink.Emit(telemetry.TelemetryEvent{
		At:       time.Now().UTC(),
		Kind:     telemetry.KindAuthorize,
		RouteID:  c.routeID,
		Worker:   worker,
		Protocol: string(transport.ProtoSV1),
		PoolSlug: c.poolSlug,
		Coin:     transport.CoinBTC,
		Accepted: true,
	})
	return nil
}

// Submit enqueues a share for non-blocking upstream transmission.
func (c *Client) Submit(_ context.Context, s transport.Share) error {
	c.mu.Lock()
	closed := c.closed || !c.connected
	c.mu.Unlock()
	if closed {
		return errors.New("sv1 client not connected")
	}
	s.Extranonce = append([]byte(nil), s.Extranonce...)
	select {
	case c.submitCh <- s:
		return nil
	default:
		return errors.New("sv1 submit queue full")
	}
}

// Events returns the transport event channel (closed after Close completes).
func (c *Client) Events() <-chan transport.Event {
	return c.events
}

// Stats returns wire-level counters for this client.
func (c *Client) Stats() transport.WireStats {
	return transport.WireStats{
		BytesIn:      c.bytesIn.Load(),
		BytesOut:     c.bytesOut.Load(),
		FramesIn:     c.framesIn.Load(),
		FramesOut:    c.framesOut.Load(),
		Reconnects:   c.reconnects.Load(),
		HandshakeRTT: time.Duration(c.handshakeNS.Load()),
	}
}

// Close closes the upstream connection and waits for background loops to exit.
func (c *Client) Close() error {
	var err error
	c.closeOnce.Do(func() {
		c.mu.Lock()
		c.closed = true
		c.connected = false
		conn := c.conn
		c.conn = nil
		for id, ch := range c.pendingRPC {
			delete(c.pendingRPC, id)
			close(ch)
		}
		c.mu.Unlock()
		close(c.done)
		if conn != nil {
			err = conn.Close()
		}
		c.wg.Wait()
		if !c.eventsClosed.Swap(true) {
			close(c.events)
		}
	})
	return err
}

func (c *Client) emitEvent(ev transport.Event) {
	select {
	case <-c.done:
	case c.events <- ev:
	default:
		// Never block reader goroutine on a slow consumer for non-critical drops.
	}
}

func (c *Client) writeLoop() {
	defer c.wg.Done()
	for {
		select {
		case <-c.done:
			return
		case s := <-c.submitCh:
			if err := c.sendSubmit(s); err != nil {
				c.emitEvent(transport.Event{
					Kind: transport.EvResult,
					Result: &transport.ShareResult{
						Seq:      s.Seq,
						Accepted: false,
						Reason:   err.Error(),
						RTT:      time.Since(s.SubmittedAt),
					},
				})
			}
		}
	}
}

func (c *Client) sendSubmit(s transport.Share) error {
	c.mu.Lock()
	c.nextID++
	id := c.nextID
	mask := c.session.VersionRollingMask
	c.pendingSub[id] = pendingSubmit{
		seq:         s.Seq,
		worker:      s.Worker,
		difficulty:  s.Difficulty,
		submittedAt: s.SubmittedAt,
	}
	c.mu.Unlock()

	params := []any{
		s.Worker,
		s.JobID,
		hex.EncodeToString(s.Extranonce),
		fmt.Sprintf("%08x", s.NTime),
		fmt.Sprintf("%08x", s.Nonce),
	}
	if mask != 0 {
		params = append(params, fmt.Sprintf("%08x", s.Version&mask))
	}
	if err := c.writeJSON(map[string]any{
		"id":     id,
		"method": "mining.submit",
		"params": params,
	}); err != nil {
		c.mu.Lock()
		delete(c.pendingSub, id)
		c.mu.Unlock()
		return err
	}
	c.sink.Emit(telemetry.TelemetryEvent{
		At:         time.Now().UTC(),
		Kind:       telemetry.KindShareForwarded,
		RouteID:    c.routeID,
		Worker:     s.Worker,
		Protocol:   string(transport.ProtoSV1),
		PoolSlug:   c.poolSlug,
		Coin:       transport.CoinBTC,
		Difficulty: s.Difficulty,
	})
	return nil
}

func (c *Client) callRPC(ctx context.Context, method string, params any) (rpcReply, error) {
	c.mu.Lock()
	if c.closed || !c.connected {
		c.mu.Unlock()
		return rpcReply{}, errors.New("sv1 client disconnected")
	}
	c.nextID++
	id := c.nextID
	ch := make(chan rpcReply, 1)
	c.pendingRPC[id] = ch
	c.mu.Unlock()

	if err := c.writeJSON(map[string]any{
		"id":     id,
		"method": method,
		"params": params,
	}); err != nil {
		c.mu.Lock()
		delete(c.pendingRPC, id)
		c.mu.Unlock()
		return rpcReply{}, err
	}

	select {
	case <-ctx.Done():
		c.mu.Lock()
		delete(c.pendingRPC, id)
		c.mu.Unlock()
		return rpcReply{}, ctx.Err()
	case <-c.done:
		return rpcReply{}, errors.New("sv1 client closed")
	case rep, ok := <-ch:
		if !ok {
			return rpcReply{}, errors.New("sv1 connection dropped")
		}
		return rep, nil
	}
}

func (c *Client) writeJSON(v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	b = append(b, '\n')
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	c.mu.Lock()
	conn := c.conn
	c.mu.Unlock()
	if conn == nil {
		return errors.New("sv1 connection closed")
	}
	_ = conn.SetWriteDeadline(time.Now().Add(10 * time.Second))
	n, err := conn.Write(b)
	if n > 0 {
		c.bytesOut.Add(uint64(n))
		c.framesOut.Add(1)
		c.sink.Emit(telemetry.TelemetryEvent{
			At:        time.Now().UTC(),
			Kind:      telemetry.KindBytes,
			RouteID:   c.routeID,
			Protocol:  string(transport.ProtoSV1),
			PoolSlug:  c.poolSlug,
			Coin:      transport.CoinBTC,
			Direction: telemetry.DirWANOut,
			Bytes:     int64(n),
		})
	}
	return err
}

func (c *Client) readLoop(conn net.Conn, br *bufio.Reader) {
	defer c.wg.Done()
	for {
		line, err := ReadLineBounded(br, MaxLineBytes)
		if err != nil {
			c.mu.Lock()
			wasConnected := c.connected && c.conn == conn
			if wasConnected {
				c.connected = false
				for id, ch := range c.pendingRPC {
					delete(c.pendingRPC, id)
					close(ch)
				}
				clear(c.pendingSub)
			}
			c.mu.Unlock()
			if wasConnected {
				c.sink.Emit(telemetry.TelemetryEvent{
					At:       time.Now().UTC(),
					Kind:     telemetry.KindUpstreamDown,
					RouteID:  c.routeID,
					Protocol: string(transport.ProtoSV1),
					PoolSlug: c.poolSlug,
					Coin:     transport.CoinBTC,
					Reason:   err.Error(),
				})
				c.emitEvent(transport.Event{Kind: transport.EvDown, Err: err})
			}
			return
		}
		n := uint64(len(line) + 1)
		c.bytesIn.Add(n)
		c.framesIn.Add(1)
		c.sink.Emit(telemetry.TelemetryEvent{
			At:        time.Now().UTC(),
			Kind:      telemetry.KindBytes,
			RouteID:   c.routeID,
			Protocol:  string(transport.ProtoSV1),
			PoolSlug:  c.poolSlug,
			Coin:      transport.CoinBTC,
			Direction: telemetry.DirWANIn,
			Bytes:     int64(n),
		})
		if len(line) == 0 {
			continue
		}
		c.handleLine(line)
	}
}

func (c *Client) handleLine(line []byte) {
	var msg struct {
		ID     json.RawMessage `json:"id"`
		Method string          `json:"method"`
		Params json.RawMessage `json:"params"`
		Result json.RawMessage `json:"result"`
		Error  json.RawMessage `json:"error"`
	}
	if err := json.Unmarshal(line, &msg); err != nil {
		return
	}

	if msg.Method != "" {
		c.handleNotification(msg.Method, msg.Params)
		return
	}

	id, ok := parseID(msg.ID)
	if !ok {
		return
	}

	c.mu.Lock()
	if ch, exists := c.pendingRPC[id]; exists {
		delete(c.pendingRPC, id)
		c.mu.Unlock()
		ch <- rpcReply{Result: msg.Result, Error: msg.Error}
		close(ch)
		return
	}
	if sub, exists := c.pendingSub[id]; exists {
		delete(c.pendingSub, id)
		c.mu.Unlock()
		accepted := false
		code := 0
		reason := ""
		if hasRPCError(msg.Error) {
			code, reason = parseRPCError(msg.Error)
		} else {
			_ = json.Unmarshal(msg.Result, &accepted)
			if !accepted && reason == "" {
				reason = "rejected"
			}
		}
		rtt := time.Since(sub.submittedAt)
		c.sink.Emit(telemetry.TelemetryEvent{
			At:         time.Now().UTC(),
			Kind:       telemetry.KindShareAck,
			RouteID:    c.routeID,
			Worker:     sub.worker,
			Protocol:   string(transport.ProtoSV1),
			PoolSlug:   c.poolSlug,
			Coin:       transport.CoinBTC,
			RTT:        rtt,
			Difficulty: sub.difficulty,
			Accepted:   accepted,
			Reason:     reason,
		})
		c.emitEvent(transport.Event{
			Kind: transport.EvResult,
			Result: &transport.ShareResult{
				Seq:      sub.seq,
				Accepted: accepted,
				Code:     code,
				Reason:   reason,
				RTT:      rtt,
			},
		})
		return
	}
	c.mu.Unlock()
}

func (c *Client) handleNotification(method string, rawParams json.RawMessage) {
	switch method {
	case "mining.set_difficulty":
		var params []float64
		if json.Unmarshal(rawParams, &params) == nil && len(params) >= 1 && params[0] > 0 {
			tgt := transport.DifficultyToTarget(params[0])
			c.mu.Lock()
			c.target = tgt
			c.mu.Unlock()
			tgtCopy := tgt
			c.emitEvent(transport.Event{Kind: transport.EvTarget, Target: &tgtCopy})
		}
	case "mining.set_extranonce":
		var params []any
		if json.Unmarshal(rawParams, &params) == nil && len(params) >= 2 {
			en1Hex, _ := params[0].(string)
			en1, err := hex.DecodeString(strings.TrimSpace(en1Hex))
			if err != nil {
				return
			}
			en2Size := int(toFloat(params[1]))
			if en2Size <= 0 || en2Size > 32 {
				return
			}
			c.mu.Lock()
			c.session.ExtranoncePrefix = en1
			c.session.ExtranonceSize = en2Size
			sessCopy := c.session
			sessCopy.ExtranoncePrefix = append([]byte(nil), en1...)
			c.mu.Unlock()
			c.emitEvent(transport.Event{Kind: transport.EvSession, Session: &sessCopy})
		}
	case "mining.set_version_mask":
		var params []string
		if json.Unmarshal(rawParams, &params) == nil && len(params) >= 1 {
			if m, err := strconv.ParseUint(strings.TrimPrefix(params[0], "0x"), 16, 32); err == nil {
				c.mu.Lock()
				c.session.VersionRollingMask = uint32(m)
				sessCopy := c.session
				sessCopy.ExtranoncePrefix = append([]byte(nil), c.session.ExtranoncePrefix...)
				c.mu.Unlock()
				c.emitEvent(transport.Event{Kind: transport.EvSession, Session: &sessCopy})
			}
		}
	case "mining.notify":
		job, err := parseNotify(rawParams)
		if err != nil {
			return
		}
		c.mu.Lock()
		job.Target = c.target
		job.BTC.VersionRollingAllowed = c.session.VersionRollingMask != 0
		c.mu.Unlock()
		c.sink.Emit(telemetry.TelemetryEvent{
			At:       job.ReceivedAt,
			Kind:     telemetry.KindJob,
			RouteID:  c.routeID,
			Protocol: string(transport.ProtoSV1),
			PoolSlug: c.poolSlug,
			Coin:     transport.CoinBTC,
		})
		c.emitEvent(transport.Event{Kind: transport.EvJob, Job: job})
	}
}

func parseSubscribeResult(raw json.RawMessage) (transport.SessionInfo, error) {
	var arr []json.RawMessage
	if err := json.Unmarshal(raw, &arr); err != nil || len(arr) < 3 {
		return transport.SessionInfo{}, errors.New("expected 3-element subscribe result array")
	}
	var sessionID string
	var subs [][]string
	if err := json.Unmarshal(arr[0], &subs); err == nil {
		for _, pair := range subs {
			if len(pair) >= 2 && strings.EqualFold(pair[0], "mining.notify") {
				sessionID = pair[1]
				break
			}
		}
	}
	var en1Hex string
	if err := json.Unmarshal(arr[1], &en1Hex); err != nil {
		return transport.SessionInfo{}, errors.New("invalid extranonce1")
	}
	en1, err := hex.DecodeString(strings.TrimSpace(en1Hex))
	if err != nil {
		return transport.SessionInfo{}, fmt.Errorf("decode extranonce1: %w", err)
	}
	var en2Size int
	if err := json.Unmarshal(arr[2], &en2Size); err != nil || en2Size <= 0 || en2Size > 32 {
		return transport.SessionInfo{}, errors.New("invalid extranonce2_size")
	}
	return transport.SessionInfo{
		SessionID:        sessionID,
		ExtranoncePrefix: en1,
		ExtranonceSize:   en2Size,
	}, nil
}

func parseNotify(raw json.RawMessage) (*transport.Job, error) {
	var arr []json.RawMessage
	if err := json.Unmarshal(raw, &arr); err != nil || len(arr) < 9 {
		return nil, errors.New("expected 9-element mining.notify array")
	}
	var jobID, prevHex, cb1Hex, cb2Hex, verHex, nbitsHex, ntimeHex string
	var branchHex []string
	var clean bool
	if err := json.Unmarshal(arr[0], &jobID); err != nil {
		return nil, err
	}
	if err := json.Unmarshal(arr[1], &prevHex); err != nil {
		return nil, err
	}
	if err := json.Unmarshal(arr[2], &cb1Hex); err != nil {
		return nil, err
	}
	if err := json.Unmarshal(arr[3], &cb2Hex); err != nil {
		return nil, err
	}
	if err := json.Unmarshal(arr[4], &branchHex); err != nil {
		return nil, err
	}
	if err := json.Unmarshal(arr[5], &verHex); err != nil {
		return nil, err
	}
	if err := json.Unmarshal(arr[6], &nbitsHex); err != nil {
		return nil, err
	}
	if err := json.Unmarshal(arr[7], &ntimeHex); err != nil {
		return nil, err
	}
	if err := json.Unmarshal(arr[8], &clean); err != nil {
		return nil, err
	}

	prev, err := transport.PrevHashFromStratum(prevHex)
	if err != nil {
		return nil, err
	}
	cb1, err := hex.DecodeString(cb1Hex)
	if err != nil {
		return nil, err
	}
	cb2, err := hex.DecodeString(cb2Hex)
	if err != nil {
		return nil, err
	}
	branch := make([][32]byte, len(branchHex))
	for i, bh := range branchHex {
		b, err := hex.DecodeString(bh)
		if err != nil || len(b) != 32 {
			return nil, errors.New("invalid merkle branch entry")
		}
		copy(branch[i][:], b)
	}
	ver, err := strconv.ParseUint(strings.TrimPrefix(verHex, "0x"), 16, 32)
	if err != nil {
		return nil, err
	}
	nbits, err := strconv.ParseUint(strings.TrimPrefix(nbitsHex, "0x"), 16, 32)
	if err != nil {
		return nil, err
	}
	ntime, err := strconv.ParseUint(strings.TrimPrefix(ntimeHex, "0x"), 16, 32)
	if err != nil {
		return nil, err
	}
	return &transport.Job{
		ID:         jobID,
		Coin:       transport.CoinBTC,
		Clean:      clean,
		ReceivedAt: time.Now().UTC(),
		BTC: &transport.BTCJob{
			Version:        uint32(ver),
			PrevHash:       prev,
			CoinbasePrefix: cb1,
			CoinbaseSuffix: cb2,
			MerklePath:     branch,
			NBits:          uint32(nbits),
			NTime:          uint32(ntime),
		},
	}, nil
}

func parseID(raw json.RawMessage) (int64, bool) {
	if len(raw) == 0 || string(raw) == "null" {
		return 0, false
	}
	var n int64
	if json.Unmarshal(raw, &n) == nil {
		return n, true
	}
	var s string
	if json.Unmarshal(raw, &s) == nil {
		if parsed, err := strconv.ParseInt(s, 10, 64); err == nil {
			return parsed, true
		}
	}
	return 0, false
}

func hasRPCError(raw json.RawMessage) bool {
	s := strings.TrimSpace(string(raw))
	return s != "" && s != "null"
}

func parseRPCError(raw json.RawMessage) (int, string) {
	var arr []any
	if json.Unmarshal(raw, &arr) == nil && len(arr) >= 2 {
		return int(toFloat(arr[0])), fmt.Sprint(arr[1])
	}
	return -1, strings.TrimSpace(string(raw))
}

func toFloat(v any) float64 {
	switch x := v.(type) {
	case float64:
		return x
	case int:
		return float64(x)
	case int64:
		return float64(x)
	case string:
		f, _ := strconv.ParseFloat(x, 64)
		return f
	default:
		return 0
	}
}
