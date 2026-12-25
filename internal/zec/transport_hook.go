package zec

import (
	"context"
	"errors"
	"time"

	"github.com/NRGdigital/nrg-asic-proxy/internal/transport"
)

// UpstreamFactory returns a fresh transport for each dial. A transport may
// resume previousSession, and must report the outcome in SessionInfo.Resumed.
// When WithCredentials selects a fixed worker, Connect must authorize it.
// Otherwise the server authorizes each miner's workers through Authorize.
type UpstreamFactory func(previousSession string) (transport.UpstreamTransport, error)

// NewZIP301Server uses the same options for the pool connection and LAN server.
// Use NewServer directly to supply another transport for ZEC jobs.
func NewZIP301Server(endpoint string, opts ...Option) (*Server, error) {
	opts = append([]Option(nil), opts...)
	return NewServer(func(previous string) (transport.UpstreamTransport, error) {
		return NewClient(endpoint, append(opts, WithSessionID(previous))...)
	}, opts...)
}

func (s *Server) connect(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	s.mu.Lock()
	previous := s.info.SessionID
	s.mu.Unlock()
	up, err := s.factory(previous)
	if err != nil {
		return err
	}
	info, err := up.Connect(ctx)
	if err == nil && len(info.ExtranoncePrefix) >= 32 {
		err = errors.New("unusable upstream NONCE_1")
	}
	if err == nil && s.cfg.Worker == "" {
		for worker := range s.workers() {
			if err = up.Authorize(ctx, worker); err != nil {
				break
			}
		}
	}
	if err != nil {
		up.Close()
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.install(up, info, time.Now())
	return nil
}

func (s *Server) workers() map[string]bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	workers := make(map[string]bool)
	for p := range s.peers {
		for w := range p.workers {
			workers[w] = true
		}
	}
	for _, item := range s.buffer {
		workers[item.share.Worker] = true
	}
	return workers
}

// Only this goroutine replaces the active upstream. Keep the LAN handlers
// and the grace timer running while a connection attempt is blocked.
func (s *Server) follow(ctx context.Context) {
	for {
		s.mu.Lock()
		up, failed := s.up, s.failed
		s.mu.Unlock()
	connected:
		for {
			select {
			case <-ctx.Done():
				break connected
			case <-failed:
				break connected
			case e, ok := <-up.Events():
				if !ok || e.Kind == transport.EvDown {
					break connected
				}
				s.mu.Lock()
				s.event(e, time.Now())
				s.mu.Unlock()
			}
		}
		s.mu.Lock()
		s.disconnect(time.Now())
		s.mu.Unlock()
		up.Close()
		for delay := 250 * time.Millisecond; ; delay = min(2*delay, 5*time.Second) {
			select {
			case <-ctx.Done():
				return
			case <-time.After(delay):
			}
			if s.connect(ctx) == nil {
				break
			}
		}
	}
}
