// Package zec proxies ZIP-301 Equihash (200,9) jobs and shares.
package zec

import (
	"context"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"net"
	"regexp"
	"strings"
	"time"

	"github.com/NRGdigital/nrg-asic-proxy/internal/telemetry"
	"github.com/NRGdigital/nrg-asic-proxy/internal/transport"
)

// Profile describes downstream behavior. Both Antminer profiles are
// configurable, unverified starting points pending pcap verification.
type Profile struct {
	Name                           string
	MinNonce1Bytes, MaxNonce1Bytes int
	Resume                         bool
	UppercaseTarget                bool
}

// BuiltinProfile returns an independent copy suitable for WithProfile.
func BuiltinProfile(name string) (Profile, error) {
	switch name {
	case "generic":
		return Profile{Name: name, MaxNonce1Bytes: 31, Resume: true}, nil
	case "z15-pro", "z15k":
		// Provisional limits only. Avoid assuming stock firmware can resume.
		return Profile{Name: name, MinNonce1Bytes: 4, MaxNonce1Bytes: 8}, nil
	}
	return Profile{}, errors.New("unknown ZIP-301 profile")
}

var modelPattern = regexp.MustCompile(`(?i)z15[ _-]*(pro|k)\b`)
var firmwarePattern = regexp.MustCompile(`(?i)(?:firmware[=: ]+|fw[=: ]+|/)([a-z0-9_.+-]+)`)

func detectMiner(agent string) (model, firmware string, profile Profile) {
	model, firmware = "unknown", "unknown"
	name := "generic"
	if found := modelPattern.FindStringSubmatch(agent); found != nil {
		if strings.EqualFold(found[1], "pro") {
			model, name = "Antminer Z15 Pro", "z15-pro"
		} else {
			model, name = "Antminer Z15K", "z15k"
		}
	}
	if found := firmwarePattern.FindStringSubmatch(agent); found != nil {
		firmware = found[1]
	}
	profile, _ = BuiltinProfile(name)
	return
}

func (p Profile) formatTarget(target transport.Target) string {
	value := hex.EncodeToString(target[:])
	if p.UppercaseTarget {
		return strings.ToUpper(value)
	}
	return value
}

type settings struct {
	Profile                                     *Profile
	Nonce1Policy                                string
	MaxNonce1Bytes                              int
	OutageGrace, OutageKeepalive, MaxNTimeDrift time.Duration
	OutageBufferShares                          int
	Telemetry                                   telemetry.Sink

	Worker, Password, UserAgent, SessionID, PoolSlug string
	TLSConfig                                        *tls.Config
	DialContext                                      func(context.Context, string, string) (net.Conn, error)
}

type Option func(*settings)

func options(opts []Option) (settings, error) {
	s := settings{
		Nonce1Policy: "auto",
		OutageGrace:  120 * time.Second, OutageKeepalive: 45 * time.Second,
		MaxNTimeDrift: 300 * time.Second, OutageBufferShares: 512,
		Telemetry: telemetry.Nop{}, UserAgent: "nrg-asic-proxy/0.1",
		DialContext: (&net.Dialer{}).DialContext,
	}
	for _, opt := range opts {
		opt(&s)
	}
	switch s.Nonce1Policy {
	case "auto", "strict", "truncate", "pad":
	default:
		return s, errors.New("invalid NONCE_1 policy")
	}
	if p := s.Profile; p != nil && (p.MinNonce1Bytes < 0 || p.MaxNonce1Bytes < p.MinNonce1Bytes || p.MaxNonce1Bytes >= 32) {
		return s, errors.New("invalid profile NONCE_1 limits")
	}
	if s.MaxNonce1Bytes < 0 || s.MaxNonce1Bytes >= 32 || s.OutageGrace < 0 || s.OutageKeepalive <= 0 || s.MaxNTimeDrift < 0 || s.OutageBufferShares < 0 || s.Telemetry == nil || s.DialContext == nil {
		return s, errors.New("invalid ZIP-301 options")
	}
	return s, nil
}

// WithProfile forces a profile instead of selecting it by user-agent.
func WithProfile(p Profile) Option     { return func(s *settings) { s.Profile = &p } }
func WithNonce1Policy(v string) Option { return func(s *settings) { s.Nonce1Policy = v } }

// WithMaxNonce1Bytes overrides the profile ceiling. Zero selects the profile default.
func WithMaxNonce1Bytes(v int) Option            { return func(s *settings) { s.MaxNonce1Bytes = v } }
func WithOutageGrace(v time.Duration) Option     { return func(s *settings) { s.OutageGrace = v } }
func WithOutageKeepalive(v time.Duration) Option { return func(s *settings) { s.OutageKeepalive = v } }
func WithMaxNTimeDrift(v time.Duration) Option   { return func(s *settings) { s.MaxNTimeDrift = v } }
func WithOutageBufferShares(v int) Option        { return func(s *settings) { s.OutageBufferShares = v } }
func WithTelemetry(v telemetry.Sink) Option      { return func(s *settings) { s.Telemetry = v } }
func WithCredentials(worker, password string) Option {
	return func(s *settings) { s.Worker, s.Password = worker, password }
}
func WithUserAgent(v string) Option      { return func(s *settings) { s.UserAgent = v } }
func WithSessionID(v string) Option      { return func(s *settings) { s.SessionID = v } }
func WithPoolSlug(v string) Option       { return func(s *settings) { s.PoolSlug = v } }
func WithTLSConfig(v *tls.Config) Option { return func(s *settings) { s.TLSConfig = v } }
func WithDialContext(dial func(context.Context, string, string) (net.Conn, error)) Option {
	return func(s *settings) { s.DialContext = dial }
}

// nonceSize budgets two proxy bytes when possible. Strict requires a compatible
// pool prefix before slicing. Pad fills the entire configured width. Only
// explicit truncate may hide pool bytes, which must reappear in NONCE_2.
func (s settings) nonceSize(p Profile, pool int) (int, error) {
	limit := p.MaxNonce1Bytes
	if s.MaxNonce1Bytes != 0 {
		limit = s.MaxNonce1Bytes
	}
	floor := min(p.MinNonce1Bytes, limit)
	if pool > limit && s.Nonce1Policy != "truncate" || pool < floor && s.Nonce1Policy == "strict" {
		return 0, errors.New("pool NONCE_1 incompatible with miner profile")
	}
	switch s.Nonce1Policy {
	case "pad":
		return limit, nil
	case "truncate":
		return min(limit, pool+2), nil
	default:
		return min(limit, max(floor, pool+2)), nil
	}
}
