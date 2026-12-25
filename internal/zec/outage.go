package zec

import (
	"bytes"
	"errors"
	"maps"
	"math"
	"slices"
	"time"

	"github.com/NRGdigital/nrg-asic-proxy/internal/telemetry"
	"github.com/NRGdigital/nrg-asic-proxy/internal/transport"
)

// Called under Server.mu. Session resumption must preserve the entire nonce
// partition and the pool's active job namespace to permit replay.
func (s *Server) install(up transport.UpstreamTransport, info transport.SessionInfo, now time.Time) {
	if !bytes.Equal(info.ExtranoncePrefix, s.info.ExtranoncePrefix) {
		// ZIP-301 has no in-session method for replacing NONCE_1.
		for p := range s.peers {
			p.conn.Close()
		}
		clear(s.peers)
		clear(s.idle)
	}
	if !info.Resumed || info.SessionID == "" || info.SessionID != s.info.SessionID ||
		!bytes.Equal(info.ExtranoncePrefix, s.info.ExtranoncePrefix) {
		s.discard("upstream session replaced")
		s.resetJobs()
		s.haveTarget = false
		s.target = transport.Target{}
	} else if s.expired(now) {
		s.discard("outage grace expired")
	}
	s.lastUpstream = now
	s.info = info
	s.up = up
	s.failed = make(chan struct{})
	s.down = time.Time{}
	s.replay(now)
}

func (s *Server) resetJobs() {
	clear(s.jobs)
	clear(s.seen)
	s.history = nil
	s.latest = nil
}

func (s *Server) event(e transport.Event, now time.Time) {
	if s.up == nil {
		return
	}
	s.lastUpstream = now
	switch e.Kind {
	case transport.EvTarget:
		s.target, s.haveTarget = *e.Target, true
		for p := range s.peers {
			if len(p.workers) > 0 {
				s.setTarget(p, s.target)
			}
		}
	case transport.EvJob:
		if e.Job.ZEC == nil {
			return
		}
		job := *e.Job
		job.ReceivedAt = now
		if job.Clean {
			s.resetJobs()
		}
		if job.Target == (transport.Target{}) && s.haveTarget {
			job.Target = s.target
		}
		if len(s.jobs) >= 64 {
			oldest := s.latest
			for _, j := range s.jobs {
				if j.ReceivedAt.Before(oldest.ReceivedAt) {
					oldest = j
				}
			}
			delete(s.jobs, oldest.ID)
		}
		s.jobs[job.ID] = &job
		s.latest = &job
		for p := range s.peers {
			if len(p.workers) > 0 {
				s.notify(p, &job, job.ZEC.Time, job.Clean)
			}
		}
	case transport.EvResult:
		s.resolve(e.Result)
		s.replay(now)
	}
}

func (s *Server) disconnect(now time.Time) {
	if s.up == nil {
		return
	}
	close(s.failed)
	s.up = nil
	s.down = now
	// Shares without a pool acknowledgement are still outstanding. Preserve
	// wire order, including when the pool drops during a partial replay.
	waiting := s.buffer
	s.buffer = nil
	for _, seq := range slices.Sorted(maps.Keys(s.pending)) {
		s.enqueue(s.pending[seq], now)
		delete(s.pending, seq)
	}
	for _, item := range waiting {
		s.enqueue(item, now)
	}
}

func (s *Server) expired(now time.Time) bool {
	return !s.down.IsZero() && now.Sub(s.down) >= s.cfg.OutageGrace
}

func (s *Server) lose(item *submission, reason string) {
	s.emit(item.miner, telemetry.KindShareLostOutage, reason)
	s.reply(item.miner, item.id, nil, 20, reason)
}

func (s *Server) discard(reason string) {
	for _, item := range s.buffer {
		s.lose(item, reason)
	}
	s.buffer = nil
}

func (s *Server) enqueue(item *submission, now time.Time) bool {
	if s.expired(now) {
		s.lose(item, "outage grace expired")
	} else if len(s.buffer) >= s.cfg.OutageBufferShares {
		s.lose(item, "outage buffer full")
	} else {
		s.buffer = append(s.buffer, item)
		return true
	}
	return false
}

func (s *Server) replay(now time.Time) {
	for len(s.buffer) > 0 && s.up != nil {
		item := s.buffer[0]
		if s.jobs[item.share.JobID] != item.job {
			s.lose(item, "job expired during outage")
		} else if err := s.forward(item); err != nil {
			if !errors.Is(err, ErrQueueFull) {
				s.disconnect(now)
			}
			return
		}
		s.buffer[0] = nil
		s.buffer = s.buffer[1:]
	}
}

func (s *Server) maxDrift() uint32 {
	return uint32(min(s.cfg.MaxNTimeDrift/time.Second, math.MaxUint32))
}

func (s *Server) maintain(now time.Time) {
	for token, l := range s.idle {
		if !now.Before(l.expires) {
			delete(s.idle, token)
		}
	}
	if s.expired(now) {
		s.discard("outage grace expired")
		return
	}
	s.replay(now)
	j := s.latest
	interval := s.cfg.OutageKeepalive
	if j == nil || now.Sub(s.lastUpstream) <= interval || now.Sub(s.lastKeepalive) < interval {
		return
	}

	// Always start at the immutable pool time. Saturate before addition so a
	// timestamp near MaxUint32 cannot wrap or compound across keepalives.
	base := j.ZEC.Time
	elapsed := max(1, now.Sub(j.ReceivedAt)/time.Second)
	drift := min(uint64(elapsed), uint64(s.maxDrift()), uint64(math.MaxUint32-base))
	for p := range s.peers {
		if len(p.workers) > 0 && s.notify(p, j, base+uint32(drift), false) {
			s.emit(p, telemetry.KindKeepaliveJob, "")
			s.lastKeepalive = now
		}
	}
}
