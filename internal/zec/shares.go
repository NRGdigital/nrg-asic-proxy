package zec

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"time"

	"github.com/NRGdigital/nrg-asic-proxy/internal/telemetry"
	"github.com/NRGdigital/nrg-asic-proxy/internal/transport"
)

type submission struct {
	miner *miner
	id    json.RawMessage
	job   *transport.Job
	share transport.Share
}

// Reconstruct the exact nonce hashed by the ASIC. Truncating a fixed pool
// prefix cannot rewrite a proof: reject any missing bytes the ASIC changed.
func parseShare(p *miner, params []json.RawMessage, pool []byte) (transport.Share, error) {
	var share transport.Share
	var tm [4]byte
	var encoded string
	suffix := make([]byte, p.session.Extranonce2Size)
	if len(params) != 5 || !decode(params[0], &share.Worker) || !decode(params[1], &share.JobID) ||
		!decodeHex(params[2], tm[:]) || !decodeHex(params[3], suffix) ||
		!decode(params[4], &encoded) || len(encoded) != 2*(transport.EquihashSolutionLen+len(transport.EquihashCompactPrefix)) {
		return share, errors.New("invalid submission")
	}
	nonce, err := transport.ZECNonce(p.session.Extranonce1, suffix)
	if err != nil || !bytes.HasPrefix(nonce[:], pool) {
		return share, errors.New("invalid nonce prefix")
	}
	share.Extranonce = nonce[len(pool):]
	share.NTime = binary.LittleEndian.Uint32(tm[:])
	share.ZECSolution, err = transport.DecodeEquihashSolutionHex(encoded)
	return share, err
}

func (s *Server) submit(p *miner, r minerRequest, now time.Time) {
	s.emit(p, telemetry.KindShareSubmitted, "")
	share, err := parseShare(p, r.Params, s.info.ExtranoncePrefix)
	if err != nil {
		s.reply(p, r.ID, nil, 20, err.Error())
		return
	}
	if !p.workers[share.Worker] {
		s.reply(p, r.ID, nil, 24, "unauthorized worker")
		return
	}
	j := s.jobs[share.JobID]
	if j == nil || share.NTime < j.ZEC.Time || share.NTime-j.ZEC.Time > s.maxDrift() {
		s.emit(p, telemetry.KindShareDroppedStale, "stale job or time")
		s.reply(p, r.ID, nil, 21, "stale job or time")
		return
	}

	// Check the submitted time and the job's original target, even if a
	// subsequent set_target has arrived. The pool verifies the Equihash proof.
	header := *j.ZEC
	header.Time = share.NTime
	nonce, _ := transport.ZECNonce(s.info.ExtranoncePrefix, share.Extranonce)
	hash := transport.ZECShareHash(transport.BuildZECHeader(&header, nonce), share.ZECSolution)
	if s.seen[hash] {
		s.emit(p, telemetry.KindShareDroppedDup, "duplicate share")
		s.reply(p, r.ID, nil, 22, "duplicate share")
		return
	}
	if !transport.HashMeetsTarget(hash, j.Target) {
		s.emit(p, telemetry.KindShareFiltered, "low difficulty")
		s.reply(p, r.ID, nil, 23, "low difficulty")
		return
	}
	s.seq++
	share.Seq, share.SubmittedAt = s.seq, now
	if s.cfg.Worker != "" {
		share.Worker = s.cfg.Worker
	}
	item := &submission{miner: p, id: r.ID, job: j, share: share}
	if s.up == nil || len(s.buffer) > 0 {
		if !s.enqueue(item, now) {
			return
		}
	} else if err := s.forward(item); err != nil {
		if errors.Is(err, ErrQueueFull) {
			s.reply(p, r.ID, nil, 20, err.Error())
			return
		}
		s.disconnect(now)
		if !s.enqueue(item, now) {
			return
		}
	}
	// Bound the duplicate window even on a pool that never sends clean jobs.
	if len(s.history) == 65536 {
		delete(s.seen, s.history[0])
		s.history = s.history[1:]
	}
	s.history = append(s.history, hash)
	s.seen[hash] = true
}

func (s *Server) forward(item *submission) error {
	if len(s.pending) >= 4096 {
		return ErrQueueFull
	}
	if err := s.up.Submit(s.ctx, item.share); err != nil {
		return err
	}
	s.pending[item.share.Seq] = item
	return nil
}

func (s *Server) resolve(result *transport.ShareResult) {
	item := s.pending[result.Seq]
	if item == nil {
		return
	}
	delete(s.pending, result.Seq)
	if result.Accepted {
		s.reply(item.miner, item.id, true, 0, "")
	} else {
		code := result.Code
		if code == 0 {
			code = 20
		}
		s.reply(item.miner, item.id, nil, code, result.Reason)
	}
}
