package zectest

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net"
	"slices"
	"sync"

	"github.com/NRGdigital/nrg-asic-proxy/internal/transport"
)

type PoolOptions struct {
	Nonce1 []byte // exact prefix, including an empty prefix if nil
	Resume bool
	Reject bool
}

// Pool is an in-memory ZIP-301 endpoint. Inject DialContext into a client.
// It records well-formed submissions and lets tests script their disposition.
type Pool struct {
	mu       sync.Mutex
	wg       sync.WaitGroup
	opts     PoolOptions
	peers    map[*peer]bool
	sessions map[string]bool
	workers  []string
	shares   []transport.Share
	closed   bool
	outage   bool
	silent   bool
}

type peer struct {
	net.Conn
	out        chan any
	subscribed bool
	authorized map[string]bool
}

func NewPool(opts PoolOptions) *Pool {
	opts.Nonce1 = bytes.Clone(opts.Nonce1)
	return &Pool{opts: opts, peers: make(map[*peer]bool), sessions: make(map[string]bool)}
}

func (p *Pool) DialContext(ctx context.Context, _, _ string) (net.Conn, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if p.closed || p.outage {
		return nil, net.ErrClosed
	}
	client, server := net.Pipe()
	// Allow a full replay batch to arrive while the client is still writing.
	c := &peer{Conn: server, out: make(chan any, 1024), authorized: make(map[string]bool)}
	p.peers[c] = true
	p.wg.Go(func() {
		defer c.Close()
		enc := json.NewEncoder(c)
		for frame := range c.out {
			if enc.Encode(frame) != nil {
				return
			}
		}
	})
	p.wg.Go(func() {
		defer c.Close()
		defer func() {
			p.mu.Lock()
			delete(p.peers, c)
			close(c.out)
			p.mu.Unlock()
		}()
		r := bufio.NewReader(c)
		for {
			request, err := readMessage(r)
			if err != nil || !p.reply(c, request) {
				return
			}
		}
	})
	return client, nil
}

func (p *Pool) reply(c *peer, req Message) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	if !p.peers[c] {
		return false
	}
	result, failure := p.handle(c, req)
	select {
	case c.out <- map[string]any{"id": req.ID, "result": result, "error": failure}:
		return true
	default:
		return false
	}
}

func (p *Pool) handle(c *peer, req Message) (any, []any) {
	params := req.Params
	if req.Method == "mining.subscribe" {
		var id any
		if p.opts.Resume {
			var prior string
			if len(params) > 1 {
				prior, _ = params[1].(string)
			}
			if !p.sessions[prior] {
				prior = rand.Text()
				p.sessions[prior] = true
			}
			id = prior
		}
		c.subscribed = true
		return []any{id, hex.EncodeToString(p.opts.Nonce1)}, nil
	}
	if !c.subscribed {
		return nil, []any{25, "not subscribed", nil}
	}
	args := make([]string, len(params))
	for i, val := range params {
		s, ok := val.(string)
		if !ok {
			return nil, []any{20, "invalid parameter", nil}
		}
		args[i] = s
	}
	switch {
	case req.Method == "mining.authorize" && len(args) == 2 && args[0] != "":
		c.authorized[args[0]] = true
		p.workers = append(p.workers, args[0])
	case req.Method == "mining.submit" && len(args) == 5:
		if !c.authorized[args[0]] {
			return nil, []any{24, "unauthorized worker", nil}
		}
		tm, errTime := hex.DecodeString(args[2])
		nonce2, errNonce := hex.DecodeString(args[3])
		sol, errSol := transport.DecodeEquihashSolutionHex(args[4])
		if errTime != nil || len(tm) != 4 || errNonce != nil || len(nonce2) != transport.Nonce2Size(p.opts.Nonce1) || errSol != nil {
			return nil, []any{20, "invalid share", nil}
		}
		p.shares = append(p.shares, transport.Share{
			Seq: req.ID, Worker: args[0], JobID: args[1], NTime: binary.LittleEndian.Uint32(tm),
			Extranonce: nonce2, ZECSolution: sol,
		})
		if p.opts.Reject {
			return nil, []any{23, "low difficulty share", nil}
		}
	default:
		return nil, []any{20, "unknown or malformed request", nil}
	}
	return true, nil
}

func (p *Pool) Authorized() []string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return slices.Clone(p.workers)
}

func (p *Pool) Submitted() []transport.Share {
	p.mu.Lock()
	defer p.mu.Unlock()
	shares := slices.Clone(p.shares)
	for i := range shares {
		shares[i].Extranonce = bytes.Clone(shares[i].Extranonce)
		shares[i].ZECSolution = bytes.Clone(shares[i].ZECSolution)
	}
	return shares
}

func (p *Pool) SetReject(reject bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.opts.Reject = reject
}

// SetSilent drops notifications while enabled. Replies continue normally.
func (p *Pool) SetSilent(silent bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.silent = silent
}

// SetOutage drops all connections and refuses dials until disabled.
func (p *Pool) SetOutage(outage bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.outage = outage
	if outage {
		for c := range p.peers {
			c.Close()
			delete(p.peers, c)
		}
	}
}

func (p *Pool) Close() error {
	p.mu.Lock()
	p.closed = true
	p.mu.Unlock()
	p.SetOutage(true)
	p.wg.Wait()
	return nil
}

// SetTarget and Notify enqueue frames in order, without waiting for a reader.
func (p *Pool) SetTarget(target transport.Target) error {
	return p.broadcast("mining.set_target", []any{hex.EncodeToString(target[:])})
}

func (p *Pool) Notify(job transport.Job) error {
	if job.ZEC == nil {
		return errors.New("missing ZEC job")
	}
	return p.broadcast("mining.notify", transport.ZIP301Notify(job.ID, job.ZEC, job.Clean))
}

func (p *Pool) broadcast(method string, params []any) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed || p.outage {
		return net.ErrClosed
	}
	if !p.silent {
		for c := range p.peers {
			select {
			case c.out <- map[string]any{"id": nil, "method": method, "params": params}:
			default:
				return errors.New("mock pool output full")
			}
		}
	}
	return nil
}
