// Package sv1test provides an in-process mock Bitcoin Stratum V1 pool for unit and E2E tests.
package sv1test

import (
	"bufio"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"sync"
	"sync/atomic"

	"github.com/NRGdigital/nrg-asic-proxy/internal/transport"
)

// SubmittedShare records a mining.submit received by MockPool.
type SubmittedShare struct {
	Worker      string
	JobID       string
	Extranonce2 string
	NTime       string
	Nonce       string
	VersionBits string
}

// MockPool is an in-process TCP Bitcoin Stratum V1 server.
type MockPool struct {
	ln           net.Listener
	Extranonce1  []byte
	Extranonce2  int
	VersionMask  uint32
	AcceptShares bool
	RejectReason string
	Submits      []SubmittedShare

	mu     sync.Mutex
	conns  []net.Conn
	closed atomic.Bool
	wg     sync.WaitGroup
	onConn func(net.Conn)
}

// Start creates and starts a MockPool on an ephemeral loopback port.
func Start(extranonce1 []byte, en2Size int, versionMask uint32) (*MockPool, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	if len(extranonce1) == 0 {
		extranonce1 = []byte{0xde, 0xad, 0xbe, 0xef}
	}
	if en2Size <= 0 {
		en2Size = 4
	}
	p := &MockPool{
		ln:           ln,
		Extranonce1:  append([]byte(nil), extranonce1...),
		Extranonce2:  en2Size,
		VersionMask:  versionMask,
		AcceptShares: true,
	}
	p.wg.Add(1)
	go p.acceptLoop()
	return p, nil
}

// Addr returns the host:port address the pool listens on.
func (p *MockPool) Addr() string {
	return p.ln.Addr().String()
}

// BroadcastJob sends mining.notify to all connected clients.
func (p *MockPool) BroadcastJob(jobID string, j *transport.BTCJob, clean bool) {
	p.broadcast(map[string]any{
		"id":     nil,
		"method": "mining.notify",
		"params": transport.SV1Notify(jobID, j, clean),
	})
}

// BroadcastDifficulty sends mining.set_difficulty to all connected clients.
func (p *MockPool) BroadcastDifficulty(diff float64) {
	p.broadcast(map[string]any{
		"id":     nil,
		"method": "mining.set_difficulty",
		"params": []any{diff},
	})
}

// DropConnections closes all active client sockets (simulating WAN outage).
func (p *MockPool) DropConnections() {
	p.mu.Lock()
	conns := append([]net.Conn(nil), p.conns...)
	p.conns = nil
	p.mu.Unlock()
	for _, c := range conns {
		_ = c.Close()
	}
}

// SnapshotSubmits returns a copy of all shares received.
func (p *MockPool) SnapshotSubmits() []SubmittedShare {
	p.mu.Lock()
	defer p.mu.Unlock()
	return append([]SubmittedShare(nil), p.Submits...)
}

// Close shuts down the listener and waits for goroutines.
func (p *MockPool) Close() {
	if p.closed.Swap(true) {
		return
	}
	_ = p.ln.Close()
	p.DropConnections()
	p.wg.Wait()
}

func (p *MockPool) broadcast(v any) {
	b, _ := json.Marshal(v)
	b = append(b, '\n')
	p.mu.Lock()
	conns := append([]net.Conn(nil), p.conns...)
	p.mu.Unlock()
	for _, c := range conns {
		_, _ = c.Write(b)
	}
}

func (p *MockPool) acceptLoop() {
	defer p.wg.Done()
	for {
		c, err := p.ln.Accept()
		if err != nil {
			return
		}
		p.mu.Lock()
		p.conns = append(p.conns, c)
		p.mu.Unlock()
		p.wg.Add(1)
		go p.serveConn(c)
	}
}

func (p *MockPool) serveConn(c net.Conn) {
	defer p.wg.Done()
	defer func() { _ = c.Close() }()
	sc := bufio.NewScanner(c)
	sc.Buffer(make([]byte, 64*1024), 4<<20)
	write := func(v any) {
		b, _ := json.Marshal(v)
		b = append(b, '\n')
		_, _ = c.Write(b)
	}
	for sc.Scan() {
		var req struct {
			ID     any             `json:"id"`
			Method string          `json:"method"`
			Params json.RawMessage `json:"params"`
		}
		if json.Unmarshal(sc.Bytes(), &req) != nil {
			continue
		}
		switch req.Method {
		case "mining.configure":
			if p.VersionMask != 0 {
				write(map[string]any{
					"id": req.ID,
					"result": map[string]any{
						"version-rolling":      true,
						"version-rolling.mask": fmt.Sprintf("%08x", p.VersionMask),
					},
					"error": nil,
				})
			} else {
				write(map[string]any{"id": req.ID, "result": map[string]any{}, "error": nil})
			}
		case "mining.subscribe":
			write(map[string]any{
				"id": req.ID,
				"result": []any{
					[][]string{{"mining.set_difficulty", "sess-1"}, {"mining.notify", "sess-1"}},
					hex.EncodeToString(p.Extranonce1),
					p.Extranonce2,
				},
				"error": nil,
			})
		case "mining.authorize":
			write(map[string]any{"id": req.ID, "result": true, "error": nil})
		case "mining.submit":
			var arr []string
			_ = json.Unmarshal(req.Params, &arr)
			sub := SubmittedShare{}
			if len(arr) >= 5 {
				sub.Worker = arr[0]
				sub.JobID = arr[1]
				sub.Extranonce2 = arr[2]
				sub.NTime = arr[3]
				sub.Nonce = arr[4]
			}
			if len(arr) >= 6 {
				sub.VersionBits = arr[5]
			}
			p.mu.Lock()
			p.Submits = append(p.Submits, sub)
			ok := p.AcceptShares
			reason := p.RejectReason
			p.mu.Unlock()
			if ok {
				write(map[string]any{"id": req.ID, "result": true, "error": nil})
			} else {
				if reason == "" {
					reason = "low difficulty"
				}
				write(map[string]any{"id": req.ID, "result": false, "error": []any{23, reason, nil}})
			}
		default:
			write(map[string]any{"id": req.ID, "result": nil, "error": []any{20, "unknown method", nil}})
		}
	}
}
