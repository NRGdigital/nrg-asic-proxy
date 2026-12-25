package sv2

import (
	"context"
	"errors"
	"fmt"
	"log"
	"slices"
	"time"

	"github.com/NRGdigital/nrg-asic-proxy/internal/telemetry"
	"github.com/NRGdigital/nrg-asic-proxy/internal/transport"
)

// Count raw TCP bytes, including both NX flights, MACs, and partial I/O.
// Frame counts refer to complete SV2 frames, independent of Noise chunking.
func (s *session) Read(buf []byte) (int, error) {
	n, err := s.conn.Read(buf)
	if n > 0 {
		c := s.client
		c.statsMu.Lock()
		c.stats.BytesIn += uint64(n)
		c.statsMu.Unlock()
		c.emit(telemetry.TelemetryEvent{Kind: telemetry.KindBytes, Direction: telemetry.DirWANIn, Bytes: int64(n)})
	}
	return n, err
}

func (s *session) Write(buf []byte) (int, error) {
	n, err := s.conn.Write(buf)
	if n > 0 {
		c := s.client
		c.statsMu.Lock()
		c.stats.BytesOut += uint64(n)
		c.statsMu.Unlock()
		c.emit(telemetry.TelemetryEvent{Kind: telemetry.KindBytes, Direction: telemetry.DirWANOut, Bytes: int64(n)})
	}
	return n, err
}

func (s *session) send(m Message) error {
	frame, err := MarshalFrame(m)
	if err != nil {
		return err
	}
	if err = s.noise.writeFrame(frame); err != nil {
		return err
	}
	c := s.client
	c.statsMu.Lock()
	c.stats.FramesOut++
	c.statsMu.Unlock()
	return nil
}

func (s *session) receive() (Message, error) {
	for {
		frame, err := s.noise.readFrame()
		if err != nil {
			return nil, err
		}
		c := s.client
		c.statsMu.Lock()
		c.stats.FramesIn++
		c.statsMu.Unlock()
		msg, err := UnmarshalFrame(frame)
		if errors.Is(err, ErrUnknownExtension) {
			continue
		}
		return msg, err
	}
}

func (s *session) open() error {
	c := s.client
	opts := c.opts
	conn, err := opts.dial(s.ctx, "tcp", c.addr)
	if err != nil {
		return err
	}
	s.conn = conn
	context.AfterFunc(s.ctx, func() { conn.Close() })
	start := time.Now()
	s.noise, err = initiate(s, c.authority, opts.now)
	if err != nil {
		return fmt.Errorf("sv2: handshake: %w", err)
	}
	c.statsMu.Lock()
	c.stats.HandshakeRTT = time.Since(start)
	hsRTT := c.stats.HandshakeRTT
	c.statsMu.Unlock()
	log.Printf("sv2[%s]: Noise_NX handshake complete (addr=%s rtt=%s)", c.opts.slug, c.addr, hsRTT.Round(100*time.Microsecond))

	setup := &SetupConnection{Protocol: 0, MinVersion: 2, MaxVersion: 2,
		EndpointHost: c.host, EndpointPort: c.port, Vendor: "NRGdigital",
		HardwareVersion: "nrg-asic-proxy", Firmware: "v0.2"}
	if opts.standard {
		setup.Flags = 1
	} // REQUIRES_STANDARD_JOBS
	if err = s.send(setup); err != nil {
		return err
	}
	reply, err := s.receive()
	if err != nil {
		return err
	}
	if failure, ok := reply.(*SetupConnectionError); ok {
		log.Printf("sv2[%s]: SetupConnection rejected: %s (flags=%#x)", c.opts.slug, failure.ErrorCode, failure.Flags)
		return fmt.Errorf("sv2: setup rejected: %s (flags %#x)", failure.ErrorCode, failure.Flags)
	}
	ok, valid := reply.(*SetupConnectionSuccess)
	if !valid || ok.UsedVersion != 2 || ok.Flags & ^uint32(3) != 0 || (opts.standard && ok.Flags&2 != 0) {
		return errors.New("sv2: incompatible setup response")
	}
	log.Printf("sv2[%s]: SetupConnectionSuccess (version=%d flags=%#x)", c.opts.slug, ok.UsedVersion, ok.Flags)
	s.info = transport.SessionInfo{Protocol: transport.ProtoSV2, PoolSlug: opts.slug, Encrypted: true}
	if ok.Flags&1 == 0 {
		// The transport contract exposes the BIP-320 subset of rolling bits.
		s.info.VersionRollingMask = 0x1fffe000
	}
	return s.openChannel(opts)
}

func (s *session) openChannel(opts settings) error {
	const requestID = 1
	var ceiling [32]byte
	for i := range ceiling {
		ceiling[i] = 0xff
	}
	var req Message
	if opts.standard {
		req = &OpenStandardMiningChannel{RequestID: requestID, UserIdentity: opts.worker,
			NominalHashRate: opts.rate, MaxTarget: ceiling}
		log.Printf("sv2[%s]: sending OpenStandardMiningChannel (worker=%q nominal_rate=%.2f TH/s)",
			s.client.opts.slug, opts.worker, opts.rate/1e12)
	} else {
		req = &OpenExtendedMiningChannel{RequestID: requestID, UserIdentity: opts.worker,
			NominalHashRate: opts.rate, MaxTarget: ceiling, MinExtranonceSize: opts.minSize}
		log.Printf("sv2[%s]: sending OpenExtendedMiningChannel (worker=%q nominal_rate=%.2f TH/s min_en=%d)",
			s.client.opts.slug, opts.worker, opts.rate/1e12, opts.minSize)
	}
	if err := s.send(req); err != nil {
		return err
	}
	reply, err := s.receive()
	if err != nil {
		return err
	}
	switch m := reply.(type) {
	case *OpenStandardMiningChannelSuccess:
		if !opts.standard || m.RequestID != requestID {
			return errors.New("sv2: unexpected standard channel")
		}
		s.info.ChannelID, s.group = m.ChannelID, m.GroupChannelID
		s.info.ExtranoncePrefix = m.ExtranoncePrefix
		s.roots = make(map[string][32]byte)
		s.target = targetFromWire(m.Target)
	case *OpenExtendedMiningChannelSuccess:
		if opts.standard || m.RequestID != requestID {
			return errors.New("sv2: unexpected extended channel")
		}
		if m.ExtranonceSize < opts.minSize || m.ExtranonceSize > 32 {
			return fmt.Errorf("sv2: invalid extranonce size %d (need [%d..32])", m.ExtranonceSize, opts.minSize)
		}
		s.info.ChannelID, s.group = m.ChannelID, m.GroupChannelID
		s.info.ExtranoncePrefix = m.ExtranoncePrefix
		s.info.ExtranonceSize = int(m.ExtranonceSize)
		s.target = targetFromWire(m.Target)
		log.Printf("sv2[%s]: OpenExtendedMiningChannelSuccess (channel=%d group=%d prefix=%x en_size=%d worker=%q)",
			s.client.opts.slug, m.ChannelID, m.GroupChannelID, m.ExtranoncePrefix, m.ExtranonceSize, opts.worker)
	case *OpenMiningChannelError:
		log.Printf("sv2[%s]: OpenMiningChannelError (worker=%q code=%s)", s.client.opts.slug, opts.worker, m.ErrorCode)
		return fmt.Errorf("sv2: channel rejected: %s", m.ErrorCode)
	default:
		return fmt.Errorf("sv2: unexpected open response %T", reply)
	}
	return nil
}

// Hashes and merkle branches stay in internal byte order. Only the numeric
// target needs reversal for transport.Target.
func targetFromWire(t [32]byte) transport.Target {
	slices.Reverse(t[:])
	return t
}

func (s *session) publishTarget() error {
	if s.hasEmittedTarget && s.target == s.lastEmittedTgt {
		return nil
	}
	s.lastEmittedTgt = s.target
	s.hasEmittedTarget = true
	target := s.target
	return s.publish(transport.Event{Kind: transport.EvTarget, Target: &target})
}
