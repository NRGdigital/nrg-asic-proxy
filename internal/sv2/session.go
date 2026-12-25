package sv2

import (
	"bytes"
	"fmt"
	"log"
	"strconv"
	"time"

	"github.com/NRGdigital/nrg-asic-proxy/internal/telemetry"
	"github.com/NRGdigital/nrg-asic-proxy/internal/transport"
)

type submission struct {
	share transport.Share
	jobID uint32
}

type pendingShare struct {
	seq         uint32
	clientSeq   uint64
	worker      string
	difficulty  float64
	submittedAt time.Time
}

type template struct {
	btc *transport.BTCJob
}

func (s *session) sendUpdateChannel(hashesPerSecond float32) error {
	if hashesPerSecond <= 0 {
		return nil
	}
	var ceiling [32]byte
	for i := range ceiling {
		ceiling[i] = 0xff
	}
	msg := &UpdateChannel{
		ChannelID:       s.info.ChannelID,
		NominalHashRate: hashesPerSecond,
		MaxTarget:       ceiling,
	}
	if err := s.send(msg); err != nil {
		return err
	}
	log.Printf("sv2[%s]: sent UpdateChannel (channel=%d nominal_rate=%.2f TH/s)",
		s.client.opts.slug, s.info.ChannelID, hashesPerSecond/1e12)
	return nil
}

func (s *session) forward(sub submission) error {
	s.nextSeq++
	seq := s.nextSeq
	var msg Message
	if s.client.opts.standard {
		msg = &SubmitSharesStandard{
			ChannelID:      s.info.ChannelID,
			SequenceNumber: seq,
			JobID:          sub.jobID,
			Nonce:          sub.share.Nonce,
			NTime:          sub.share.NTime,
			Version:        sub.share.Version,
		}
	} else {
		msg = &SubmitSharesExtended{
			ChannelID:      s.info.ChannelID,
			SequenceNumber: seq,
			JobID:          sub.jobID,
			Nonce:          sub.share.Nonce,
			NTime:          sub.share.NTime,
			Version:        sub.share.Version,
			Extranonce:     sub.share.Extranonce,
		}
	}
	if err := s.send(msg); err != nil {
		return err
	}
	s.pending = append(s.pending, pendingShare{
		seq:         seq,
		clientSeq:   sub.share.Seq,
		worker:      sub.share.Worker,
		difficulty:  sub.share.Difficulty,
		submittedAt: sub.share.SubmittedAt,
	})
	s.client.emit(telemetry.TelemetryEvent{
		Kind:       telemetry.KindShareForwarded,
		Worker:     sub.share.Worker,
		Difficulty: sub.share.Difficulty,
	})
	return nil
}

func (s *session) handle(msg Message) error {
	switch m := msg.(type) {
	case *SetTarget:
		if m.ChannelID != s.info.ChannelID && m.ChannelID != s.group {
			return nil
		}
		s.target = targetFromWire(m.Target)
		return s.publishTarget()

	case *SetExtranoncePrefix:
		if m.ChannelID != s.info.ChannelID {
			return nil
		}
		s.info.ExtranoncePrefix = bytes.Clone(m.ExtranoncePrefix)
		info := s.snapshot()
		return s.publish(transport.Event{Kind: transport.EvSession, Session: &info})

	case *NewExtendedMiningJob:
		if m.ChannelID != s.info.ChannelID && m.ChannelID != s.group {
			return nil
		}
		tpl := template{
			btc: &transport.BTCJob{
				Version:               m.Version,
				VersionRollingAllowed: m.VersionRollingAllowed,
				CoinbasePrefix:        bytes.Clone(m.CoinbaseTxPrefix),
				CoinbaseSuffix:        bytes.Clone(m.CoinbaseTxSuffix),
				MerklePath:            append([][32]byte(nil), m.MerklePath...),
			},
		}
		if m.MinNTime == nil {
			// Future job: cache (bounded) until activated by SetNewPrevHash (emits Clean: true).
			s.storeFuture(m.JobID, tpl)
			log.Printf("sv2[%s]: cached future NewExtendedMiningJob (channel=%d job=%d)", s.client.opts.slug, m.ChannelID, m.JobID)
			return nil
		}
		if s.prev == nil {
			s.storeFuture(m.JobID, tpl)
			log.Printf("sv2[%s]: cached NewExtendedMiningJob awaiting prevhash (channel=%d job=%d)", s.client.opts.slug, m.ChannelID, m.JobID)
			return nil
		}
		tpl.btc.PrevHash = s.prev.PrevHash
		tpl.btc.NBits = s.prev.NBits
		tpl.btc.NTime = *m.MinNTime
		clean := s.computeActiveClean(tpl.btc.PrevHash)
		log.Printf("sv2[%s]: active non-future NewExtendedMiningJob (channel=%d job=%d ntime=%d clean=%v)", s.client.opts.slug, m.ChannelID, m.JobID, *m.MinNTime, clean)
		return s.emitJob(m.JobID, tpl.btc, clean)

	case *NewMiningJob:
		if m.ChannelID != s.info.ChannelID && m.ChannelID != s.group {
			return nil
		}
		tpl := template{
			btc: &transport.BTCJob{
				Version:    m.Version,
				MerklePath: [][32]byte{m.MerkleRoot},
			},
		}
		if s.roots != nil {
			s.roots[strconv.FormatUint(uint64(m.JobID), 10)] = m.MerkleRoot
		}
		if m.MinNTime == nil {
			s.storeFuture(m.JobID, tpl)
			return nil
		}
		if s.prev == nil {
			s.storeFuture(m.JobID, tpl)
			return nil
		}
		tpl.btc.PrevHash = s.prev.PrevHash
		tpl.btc.NBits = s.prev.NBits
		tpl.btc.NTime = *m.MinNTime
		clean := s.computeActiveClean(tpl.btc.PrevHash)
		return s.emitJob(m.JobID, tpl.btc, clean)

	case *SetNewPrevHash:
		if m.ChannelID != s.info.ChannelID && m.ChannelID != s.group {
			return nil
		}
		cp := *m
		s.prev = &cp
		tpl, ok := s.future[m.JobID]
		if !ok {
			s.pendingClean = true
			log.Printf("sv2[%s]: SetNewPrevHash (channel=%d job=%d nbits=%08x) — no cached future template; forcing clean=true on next job", s.client.opts.slug, m.ChannelID, m.JobID, m.NBits)
			return nil
		}
		delete(s.future, m.JobID)
		s.pendingClean = false
		s.lastEmittedPrev = m.PrevHash
		s.hasEmittedPrev = true
		s.lastJobEmitAt = time.Now()
		tpl.btc.PrevHash = m.PrevHash
		tpl.btc.NBits = m.NBits
		tpl.btc.NTime = m.MinNTime
		log.Printf("sv2[%s]: SetNewPrevHash activated future job (channel=%d job=%d ntime=%d nbits=%08x)", s.client.opts.slug, m.ChannelID, m.JobID, m.MinNTime, m.NBits)
		return s.emitJob(m.JobID, tpl.btc, true)

	case *SubmitSharesSuccess:
		if m.ChannelID != s.info.ChannelID {
			return nil
		}
		return s.resolveSuccess(m.LastSequenceNumber)

	case *SubmitSharesError:
		if m.ChannelID != s.info.ChannelID {
			return nil
		}
		return s.resolveError(m.SequenceNumber, m.ErrorCode)

	case *CloseChannel:
		if m.ChannelID == s.info.ChannelID {
			return fmt.Errorf("sv2: pool closed channel: %s", m.ReasonCode)
		}
		return nil

	case *Reconnect:
		return fmt.Errorf("sv2: pool requested reconnect to %s:%d", m.NewHost, m.NewPort)

	case *UpdateChannelError:
		log.Printf("sv2[%s]: UpdateChannelError (channel=%d code=%s)", s.client.opts.slug, m.ChannelID, m.ErrorCode)
		return nil
	}
	return nil
}

// computeActiveClean returns true on new PrevHash / pendingClean or normal template rotation (>2s),
// and false on immediate back-to-back (<2s) same-PrevHash burst jobs to prevent needless local wipes.
func (s *session) computeActiveClean(prevHash [32]byte) bool {
	now := time.Now()
	prevChanged := !s.hasEmittedPrev || prevHash != s.lastEmittedPrev
	clean := true
	if !s.pendingClean && !prevChanged && !s.lastJobEmitAt.IsZero() && now.Sub(s.lastJobEmitAt) <= 2*time.Second {
		clean = false
	}
	s.pendingClean = false
	s.lastEmittedPrev = prevHash
	s.hasEmittedPrev = true
	s.lastJobEmitAt = now
	return clean
}

func (s *session) storeFuture(jobID uint32, tpl template) {
	const maxFutureJobs = 64
	if len(s.future) >= maxFutureJobs {
		for k := range s.future {
			delete(s.future, k)
			break
		}
	}
	s.future[jobID] = tpl
}

func (s *session) emitJob(jobID uint32, btc *transport.BTCJob, clean bool) error {
	now := time.Now().UTC()
	idStr := strconv.FormatUint(uint64(jobID), 10)
	job := &transport.Job{
		ID:         idStr,
		Coin:       transport.CoinBTC,
		Clean:      clean,
		Target:     s.target,
		ReceivedAt: now,
		BTC:        btc,
	}
	s.client.emit(telemetry.TelemetryEvent{Kind: telemetry.KindJob, Reason: idStr})
	return s.publish(transport.Event{Kind: transport.EvJob, Job: job})
}

func (s *session) resolveSuccess(lastSeq uint32) error {
	var remaining []pendingShare
	for _, p := range s.pending {
		if int32(p.seq-lastSeq) <= 0 {
			rtt := time.Duration(0)
			if !p.submittedAt.IsZero() {
				rtt = time.Since(p.submittedAt)
			}
			s.client.emit(telemetry.TelemetryEvent{
				Kind:       telemetry.KindShareAck,
				Worker:     p.worker,
				Difficulty: p.difficulty,
				RTT:        rtt,
				Accepted:   true,
			})
			if err := s.publish(transport.Event{
				Kind: transport.EvResult,
				Result: &transport.ShareResult{
					Seq:      p.clientSeq,
					Accepted: true,
					RTT:      rtt,
				},
			}); err != nil {
				return err
			}
		} else {
			remaining = append(remaining, p)
		}
	}
	s.pending = remaining
	return nil
}

func (s *session) resolveError(seq uint32, code string) error {
	for i, p := range s.pending {
		if p.seq == seq {
			s.pending = append(s.pending[:i], s.pending[i+1:]...)
			rtt := time.Duration(0)
			if !p.submittedAt.IsZero() {
				rtt = time.Since(p.submittedAt)
			}
			s.client.emit(telemetry.TelemetryEvent{
				Kind:       telemetry.KindShareAck,
				Worker:     p.worker,
				Difficulty: p.difficulty,
				RTT:        rtt,
				Accepted:   false,
				Reason:     code,
			})
			return s.publish(transport.Event{
				Kind: transport.EvResult,
				Result: &transport.ShareResult{
					Seq:      p.clientSeq,
					Accepted: false,
					Reason:   code,
					RTT:      rtt,
				},
			})
		}
	}
	return nil
}
