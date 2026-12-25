// Package sv2test provides a single-connection, in-memory SV2 pool.
// Send job, prevhash and target messages explicitly to control their order.
package sv2test

import (
	"context"
	"errors"
	"net"
	"sync"
	"time"

	"github.com/NRGdigital/nrg-asic-proxy/internal/sv2"
	"github.com/btcsuite/btcd/btcec/v2"
)

const (
	ChannelID = 42
	GroupID   = 7
)

type Options struct {
	Expired, BadSignature, WrongAuthority bool
	ManualAck, FixedVersion               bool
	SetupError, OpenError                 string
}

type Pool struct {
	URL         string
	Submissions chan sv2.Message
	Updates     chan *sv2.UpdateChannel

	openRate          float32
	openUser          string
	opts              Options
	authority         *btcec.PrivateKey
	ready, done, stop chan struct{}
	mu                sync.Mutex
	conn              net.Conn
	wire              *wire
	closeOnce         sync.Once
}

func New(opts Options) (*Pool, error) {
	key, err := btcec.NewPrivateKey()
	if err != nil {
		return nil, err
	}
	pub := key.PubKey()
	if opts.WrongAuthority {
		other, err := btcec.NewPrivateKey()
		if err != nil {
			return nil, err
		}
		pub = other.PubKey()
		other.Zero()
	}
	return &Pool{
		URL:         "stratum2+tcp://pool.invalid:34254/" + sv2.EncodeAuthorityKey(pub),
		Submissions: make(chan sv2.Message, 64),
		Updates:     make(chan *sv2.UpdateChannel, 16),
		opts:        opts, authority: key,
		ready: make(chan struct{}), done: make(chan struct{}), stop: make(chan struct{}),
	}, nil
}

// LastOpenNominalHashRate returns the NominalHashRate sent by the client during channel open.
func (p *Pool) LastOpenNominalHashRate() float32 {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.openRate
}

// LastOpenUserIdentity returns the UserIdentity sent by the client during channel open.
func (p *Pool) LastOpenUserIdentity() string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.openUser
}

// DialContext is passed to sv2.WithDialer. No DNS or socket is used.
func (p *Pool) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	select {
	case <-p.stop:
		return nil, net.ErrClosed
	default:
	}
	if p.conn != nil {
		return nil, errors.New("sv2test: already connected")
	}
	client, server := net.Pipe()
	p.conn = server
	go func() {
		defer close(p.done)
		defer close(p.Submissions)
		defer server.Close()
		p.serve(server)
	}()
	return client, nil
}

func (p *Pool) Close() {
	p.closeOnce.Do(func() {
		close(p.stop)
		p.mu.Lock()
		conn := p.conn
		p.mu.Unlock()
		if conn != nil {
			conn.Close()
			<-p.done
		}
		p.authority.Zero()
	})
}

func (p *Pool) Send(m sv2.Message) error {
	select {
	case <-p.ready:
		return p.wire.write(m)
	case <-p.done:
		return net.ErrClosed
	case <-p.stop:
		return net.ErrClosed
	}
}

func (p *Pool) serve(conn net.Conn) {
	now := time.Now()
	if p.opts.Expired {
		now = now.Add(-24 * time.Hour)
	}
	w, err := respond(conn, p.authority, uint32(now.Add(-time.Hour).Unix()), uint32(now.Add(time.Hour).Unix()), p.opts.BadSignature)
	if err != nil {
		return
	}
	m, err := w.read()
	setup, ok := m.(*sv2.SetupConnection)
	if err != nil || !ok || setup.Protocol != 0 || setup.MinVersion > 2 || setup.MaxVersion < 2 {
		return
	}
	if p.opts.SetupError != "" {
		w.write(&sv2.SetupConnectionError{ErrorCode: p.opts.SetupError})
		return
	}
	var flags uint32
	if p.opts.FixedVersion {
		flags = 1
	}
	if w.write(&sv2.SetupConnectionSuccess{UsedVersion: 2, Flags: flags}) != nil {
		return
	}
	m, err = w.read()
	if err != nil {
		return
	}
	var response sv2.Message
	var request uint32
	prefix := []byte{1, 2, 3, 4}
	target := [32]byte{26: 255, 27: 255}
	switch open := m.(type) {
	case *sv2.OpenStandardMiningChannel:
		if setup.Flags&1 == 0 {
			return
		}
		p.mu.Lock()
		p.openRate = open.NominalHashRate
		p.openUser = open.UserIdentity
		p.mu.Unlock()
		request = open.RequestID
		response = &sv2.OpenStandardMiningChannelSuccess{RequestID: request, ChannelID: ChannelID, Target: target, ExtranoncePrefix: prefix, GroupChannelID: GroupID}
	case *sv2.OpenExtendedMiningChannel:
		if setup.Flags&1 != 0 {
			return
		}
		p.mu.Lock()
		p.openRate = open.NominalHashRate
		p.openUser = open.UserIdentity
		p.mu.Unlock()
		request = open.RequestID
		response = &sv2.OpenExtendedMiningChannelSuccess{RequestID: request, ChannelID: ChannelID, Target: target, ExtranoncePrefix: prefix, ExtranonceSize: 8, GroupChannelID: GroupID}
	default:
		return
	}
	if p.opts.OpenError != "" {
		w.write(&sv2.OpenMiningChannelError{RequestID: request, ErrorCode: p.opts.OpenError})
		return
	}
	if w.write(response) != nil {
		return
	}
	p.wire = w
	close(p.ready)
	for {
		m, err = w.read()
		if err != nil {
			return
		}
		var seq, nonce uint32
		switch s := m.(type) {
		case *sv2.UpdateChannel:
			select {
			case p.Updates <- s:
			case <-p.stop:
				return
			}
			continue
		case *sv2.SubmitSharesStandard:
			seq, nonce = s.SequenceNumber, s.Nonce
		case *sv2.SubmitSharesExtended:
			seq, nonce = s.SequenceNumber, s.Nonce
		default:
			return
		}
		select {
		case p.Submissions <- m:
		case <-p.stop:
			return
		}
		if p.opts.ManualAck {
			continue
		}
		response = &sv2.SubmitSharesSuccess{ChannelID: ChannelID, LastSequenceNumber: seq, NewSubmitsAcceptedCount: 1, NewSharesSum: 1}
		if nonce == 0xffffffff {
			response = &sv2.SubmitSharesError{ChannelID: ChannelID, SequenceNumber: seq, ErrorCode: "duplicate-share"}
		}
		if w.write(response) != nil {
			return
		}
	}
}
