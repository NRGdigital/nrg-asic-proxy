// Package zectest provides ZIP-301 peers connected entirely through net.Pipe.
package zectest

import (
	"bufio"
	"context"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"sync"

	"github.com/NRGdigital/nrg-asic-proxy/internal/transport"
)

// Listener pairs each DialContext with one Accept, without binding a socket.
type Listener struct {
	incoming chan net.Conn
	closed   chan struct{}
	once     sync.Once
}

func NewListener() *Listener {
	return &Listener{incoming: make(chan net.Conn), closed: make(chan struct{})}
}

func (l *Listener) Addr() net.Addr { return &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)} }

func (l *Listener) Accept() (net.Conn, error) {
	select {
	case <-l.closed:
		return nil, net.ErrClosed
	case conn := <-l.incoming:
		return conn, nil
	}
}

func (l *Listener) Close() error {
	l.once.Do(func() { close(l.closed) })
	return nil
}

func (l *Listener) DialContext(ctx context.Context, _, _ string) (net.Conn, error) {
	client, server := net.Pipe()
	select {
	case l.incoming <- server:
		return client, nil
	case <-ctx.Done():
	case <-l.closed:
	}
	client.Close()
	server.Close()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return nil, net.ErrClosed
}

func (l *Listener) Dial(ctx context.Context) (*Miner, error) {
	conn, err := l.DialContext(ctx, "", "")
	if err != nil {
		return nil, err
	}
	return NewMiner(conn), nil
}

// Message represents a request, response or notification. Null IDs decode as zero.
type Message struct {
	ID     uint64
	Method string
	Params []any
	Result any
	Error  []any
}

func readMessage(r *bufio.Reader) (Message, error) {
	var msg Message
	var line []byte
	for {
		fragment, err := r.ReadSlice('\n')
		if len(line)+len(fragment) > 4<<20 {
			return msg, errors.New("ZIP-301 line too long")
		}
		line = append(line, fragment...)
		if err == bufio.ErrBufferFull {
			continue
		}
		if err != nil {
			return msg, err
		}
		err = json.Unmarshal(line, &msg)
		return msg, err
	}
}

// Miner is a scripted ASIC. Use one reader and set a deadline on Conn as needed.
type Miner struct {
	net.Conn
	reader  *bufio.Reader
	pending []Message
}

func NewMiner(conn net.Conn) *Miner {
	return &Miner{Conn: conn, reader: bufio.NewReader(conn)}
}

// Send allows tests to issue arbitrary RPCs, including malformed parameters.
func (m *Miner) Send(id uint64, method string, params ...any) error {
	return json.NewEncoder(m.Conn).Encode(map[string]any{"id": id, "method": method, "params": params})
}

func (m *Miner) Read() (Message, error) {
	if len(m.pending) == 0 {
		return readMessage(m.reader)
	}
	msg := m.pending[0]
	m.pending = m.pending[1:]
	return msg, nil
}

func (m *Miner) call(id uint64, method string, params ...any) (any, error) {
	if err := m.Send(id, method, params...); err != nil {
		return nil, err
	}
	for {
		msg, err := readMessage(m.reader)
		if err != nil {
			return nil, err
		}
		if msg.Method != "" {
			m.pending = append(m.pending, msg)
			continue
		}
		if msg.ID != id || msg.Error != nil {
			return nil, fmt.Errorf("unexpected %s response: id=%d error=%v", method, msg.ID, msg.Error)
		}
		return msg.Result, nil
	}
}

func (m *Miner) Subscribe(agent, prior string) (session string, nonce1 []byte, err error) {
	var resume any
	if prior != "" {
		resume = prior
	}
	result, err := m.call(1, "mining.subscribe", agent, resume, "pool.test", 3337)
	if err != nil {
		return "", nil, err
	}
	items, ok := result.([]any)
	if !ok || len(items) != 2 {
		return "", nil, errors.New("invalid subscription")
	}
	session, ok = items[0].(string)
	prefix, valid := items[1].(string)
	if (!ok && items[0] != nil) || !valid {
		return "", nil, errors.New("invalid session or nonce prefix")
	}
	nonce1, err = transport.ValidateNonce1Hex(prefix)
	return session, nonce1, err
}

func (m *Miner) Authorize(worker string) error {
	ok, err := m.call(2, "mining.authorize", worker, "")
	if err == nil && ok != true {
		return errors.New("authorization failed")
	}
	return err
}

// Submit sends a share using s.Seq as its request ID. Read retrieves the reply.
func (m *Miner) Submit(s transport.Share) error {
	solution, err := transport.EncodeEquihashSolution(s.ZECSolution)
	if err != nil {
		return err
	}
	tm := binary.LittleEndian.AppendUint32(nil, s.NTime)
	return m.Send(s.Seq, "mining.submit", s.Worker, s.JobID,
		hex.EncodeToString(tm), hex.EncodeToString(s.Extranonce), hex.EncodeToString(solution))
}
