package sv2

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log"
	"net"
	"strconv"
	"sync"
	"time"

	"github.com/NRGdigital/nrg-asic-proxy/internal/telemetry"
	"github.com/NRGdigital/nrg-asic-proxy/internal/transport"
)

const (
	queueSize  = 128
	maxPending = 1024
	// DefaultNominalHashRate is sent when no measured or nameplate rate is known yet (1 TH/s).
	DefaultNominalHashRate float32 = 1e12
)

var (
	ErrQueueFull    = errors.New("sv2: submit queue full")
	ErrNotConnected = errors.New("sv2: no open mining channel")
)

type settings struct {
	worker, slug string
	standard     bool
	minSize      uint16
	rate         float32
	sink         telemetry.Sink
	now          func() time.Time
	dial         func(context.Context, string, string) (net.Conn, error)
}

// Option configures the single upstream mining channel.
type Option func(*settings)

func WithWorker(worker string) Option { return func(o *settings) { o.worker = worker } }
func WithPoolSlug(slug string) Option { return func(o *settings) { o.slug = slug } }
func WithNominalHashRate(hashesPerSecond float32) Option {
	return func(o *settings) { o.rate = hashesPerSecond }
}
func WithSink(sink telemetry.Sink) Option { return func(o *settings) { o.sink = sink } }
func WithStandardChannel() Option         { return func(o *settings) { o.standard = true; o.minSize = 0 } }
func WithExtendedChannel(minExtranonceSize uint16) Option {
	return func(o *settings) { o.standard = false; o.minSize = minExtranonceSize }
}

// WithClock overrides the certificate verification clock. Wire timings always
// use the monotonic clock.
func WithClock(now func() time.Time) Option { return func(o *settings) { o.now = now } }
func WithDialer(dial func(context.Context, string, string) (net.Conn, error)) Option {
	return func(o *settings) { o.dial = dial }
}

// Client owns at most one live SV2 connection. After EvDown the caller may
// reconnect with Connect. Close is terminal and closes Events.
type Client struct {
	endpoint
	opts                    settings
	events                  chan transport.Event
	mu                      sync.Mutex
	current                 *session
	closed, connectedBefore bool
	closeOnce               sync.Once
	wg                      sync.WaitGroup

	statsMu sync.Mutex
	stats   transport.WireStats
}

var _ transport.UpstreamTransport = (*Client)(nil)

// NewClient requires a stratum2+tcp://host:port/authority URL. The default
// extended channel requests at least four downstream extranonce bytes.
func NewClient(raw string, options ...Option) (*Client, error) {
	ep, err := parseEndpoint(raw)
	if err != nil {
		return nil, err
	}
	opts := settings{
		worker:  "nrg-asic-proxy",
		minSize: 4,
		rate:    DefaultNominalHashRate,
		now:     time.Now,
		dial:    (&net.Dialer{}).DialContext,
	}
	for _, apply := range options {
		apply(&opts)
	}
	if opts.rate <= 0 {
		opts.rate = DefaultNominalHashRate
	}
	if opts.sink == nil {
		opts.sink = telemetry.Nop{}
	}
	if opts.dial == nil || opts.now == nil || opts.minSize > 32 {
		return nil, errors.New("sv2: invalid client options")
	}
	// Validate the identity and hash rate locally before dialing a pool.
	if _, err = MarshalFrame(&OpenStandardMiningChannel{UserIdentity: opts.worker, NominalHashRate: opts.rate}); err != nil {
		return nil, err
	}
	return &Client{endpoint: ep, opts: opts, events: make(chan transport.Event, queueSize)}, nil
}

func (c *Client) Name() string                   { return string(transport.ProtoSV2) }
func (c *Client) Events() <-chan transport.Event { return c.events }
func (c *Client) Stats() transport.WireStats {
	c.statsMu.Lock()
	defer c.statsMu.Unlock()
	return c.stats
}

func (c *Client) emit(e telemetry.TelemetryEvent) {
	e.At = time.Now()
	e.Protocol = c.Name()
	e.Coin = transport.CoinBTC
	e.PoolSlug = c.opts.slug
	c.opts.sink.Emit(e)
}

// Authorize sets the identity to send at channel open. SV2 has no separate
// authorization message. An open channel cannot change identities.
func (c *Client) Authorize(ctx context.Context, worker string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if _, err := MarshalFrame(&OpenStandardMiningChannel{UserIdentity: worker}); err != nil {
		return err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return net.ErrClosed
	}
	if c.current != nil {
		if !c.current.ready {
			return ErrNotConnected
		}
		if worker != c.opts.worker {
			return errors.New("sv2: worker differs from open channel identity")
		}
		return nil
	}
	c.opts.worker = worker
	return nil
}

// Connect authenticates the pool and opens the requested channel. ctx
// governs the entire connection, including blocked reads and writes.
func (c *Client) Connect(ctx context.Context) (transport.SessionInfo, error) {
	var empty transport.SessionInfo
	if err := ctx.Err(); err != nil {
		return empty, err
	}
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return empty, net.ErrClosed
	}
	if c.current != nil {
		c.mu.Unlock()
		return empty, errors.New("sv2: connection already active")
	}
	s := &session{
		client:  c,
		queue:   make(chan submission, queueSize),
		updates: make(chan float32, 8),
		future:  make(map[uint32]template),
	}
	s.ctx, s.cancel = context.WithCancelCause(ctx)
	c.current = s
	c.wg.Add(1)
	c.mu.Unlock()

	if err := s.open(); err != nil {
		log.Printf("sv2[%s]: connect failed: %v", c.opts.slug, err)
		s.cancel(err)
		s.finish()
		return empty, context.Cause(s.ctx)
	}
	info := s.snapshot()
	c.mu.Lock()
	if c.closed || s.ctx.Err() != nil {
		c.mu.Unlock()
		s.finish()
		return empty, context.Cause(s.ctx)
	}
	if c.connectedBefore {
		c.statsMu.Lock()
		c.stats.Reconnects++
		c.statsMu.Unlock()
	}
	c.connectedBefore = true
	s.ready = true
	c.mu.Unlock()
	c.emit(telemetry.TelemetryEvent{Kind: telemetry.KindUpstreamConnect, RTT: c.Stats().HandshakeRTT})
	c.emit(telemetry.TelemetryEvent{Kind: telemetry.KindAuthorize, Worker: c.opts.worker, Accepted: true})
	go s.run()
	return info, nil
}

func (c *Client) Submit(ctx context.Context, share transport.Share) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	job, err := strconv.ParseUint(share.JobID, 10, 32)
	if err != nil {
		return errors.New("sv2: invalid job ID")
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return net.ErrClosed
	}
	s := c.current
	if s == nil || !s.ready || s.ctx.Err() != nil {
		return ErrNotConnected
	}
	if len(share.Extranonce) != s.info.ExtranonceSize {
		return fmt.Errorf("sv2: expected %d extranonce bytes", s.info.ExtranonceSize)
	}
	share.Extranonce = bytes.Clone(share.Extranonce)
	share.ZECSolution = nil
	select {
	case s.queue <- submission{share: share, jobID: uint32(job)}:
		return nil
	default:
		return ErrQueueFull
	}
}

// UpdateChannel enqueues a thread-safe SV2 UpdateChannel (0x16) message with the
// live measured hashrate (H/s) for the active mining channel.
func (c *Client) UpdateChannel(hashesPerSecond float32) error {
	if hashesPerSecond <= 0 {
		return errors.New("sv2: nominal hashrate must be > 0")
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return net.ErrClosed
	}
	s := c.current
	if s == nil || !s.ready || s.ctx.Err() != nil {
		return ErrNotConnected
	}
	select {
	case s.updates <- hashesPerSecond:
		return nil
	default:
		// Replace any queued stale rate with the newest reading.
		select {
		case <-s.updates:
		default:
		}
		select {
		case s.updates <- hashesPerSecond:
			return nil
		default:
			return ErrQueueFull
		}
	}
}

func (c *Client) Close() error {
	c.closeOnce.Do(func() {
		c.mu.Lock()
		c.closed = true
		if c.current != nil {
			c.current.cancel(net.ErrClosed)
		}
		c.mu.Unlock()
		c.wg.Wait()
		close(c.events)
	})
	return nil
}

// All mutable protocol state is owned by run, except ready and the
// standard root index, which are protected by the client lock.
type session struct {
	client           *Client
	ctx              context.Context
	cancel           context.CancelCauseFunc
	conn             net.Conn
	noise            *noiseConn
	ready            bool
	info             transport.SessionInfo
	group            uint32
	target           transport.Target
	lastEmittedTgt   transport.Target
	hasEmittedTarget bool
	prev             *SetNewPrevHash
	lastEmittedPrev  [32]byte
	hasEmittedPrev   bool
	lastJobEmitAt    time.Time
	pendingClean     bool
	future           map[uint32]template
	roots            map[string][32]byte

	queue   chan submission
	updates chan float32
	nextSeq uint32
	pending []pendingShare
}

func (s *session) snapshot() transport.SessionInfo {
	info := s.info
	info.ExtranoncePrefix = bytes.Clone(info.ExtranoncePrefix)
	return info
}

func (s *session) publish(ev transport.Event) error {
	select {
	case s.client.events <- ev:
		return nil
	case <-s.ctx.Done():
		return context.Cause(s.ctx)
	}
}

func (s *session) run() {
	incoming := make(chan Message)
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			msg, err := s.receive()
			if err != nil {
				s.cancel(err)
				return
			}
			select {
			case incoming <- msg:
			case <-s.ctx.Done():
				return
			}
		}
	}()
	s.cancel(s.process(incoming))
	<-done
	s.finish()
}

func (s *session) process(incoming <-chan Message) error {
	info := s.snapshot()
	if err := s.publish(transport.Event{Kind: transport.EvSession, Session: &info}); err != nil {
		return err
	}
	if err := s.publishTarget(); err != nil {
		return err
	}
	for {
		q := s.queue
		if len(s.pending) == maxPending {
			q = nil
		}
		select {
		case <-s.ctx.Done():
			return context.Cause(s.ctx)
		case rate := <-s.updates:
			if err := s.sendUpdateChannel(rate); err != nil {
				return err
			}
		case sub := <-q:
			if err := s.forward(sub); err != nil {
				return err
			}
		case msg := <-incoming:
			if err := s.handle(msg); err != nil {
				return err
			}
		}
	}
}

func (s *session) finish() {
	c := s.client
	defer c.wg.Done()
	if s.conn != nil {
		s.conn.Close()
	}
	err := context.Cause(s.ctx)
	if s.ready {
		log.Printf("sv2[%s]: disconnected (channel=%d reason=%v)", c.opts.slug, s.info.ChannelID, err)
		if !errors.Is(err, context.Canceled) && !errors.Is(err, net.ErrClosed) {
			c.emit(telemetry.TelemetryEvent{Kind: telemetry.KindUpstreamDown, Reason: err.Error()})
		}
	}
	c.mu.Lock()
	c.current = nil
	if s.ready && !c.closed {
		// A stopped consumer must never hold Close or a reconnect hostage.
		select {
		case c.events <- transport.Event{Kind: transport.EvDown, Err: err}:
		default:
		}
	}
	c.mu.Unlock()
}
