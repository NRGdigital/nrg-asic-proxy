// Package transport defines the frozen interfaces and shared coin encoding
// helpers used by all protocol engines (SV1, SV2, ZIP-301).
// Changes to this package are owned exclusively by Antigravity.
package transport

import (
	"context"
	"net"
	"time"
)

// Coin identifies a supported proof-of-work network.
type Coin string

const (
	CoinBTC Coin = "BTC"
	CoinZEC Coin = "ZEC"
)

// Protocol identifies a Stratum wire protocol family.
type Protocol string

const (
	ProtoSV1    Protocol = "sv1"
	ProtoSV2    Protocol = "sv2"
	ProtoZIP301 Protocol = "zip301"
)

// SessionInfo is the unified extranonce model across SV1, SV2, and ZIP-301.
type SessionInfo struct {
	Protocol           Protocol
	PoolSlug           string // "nrg-monster-btc", "foundry", "antpool", "braiins-sv2", ...
	SessionID          string // SV1 subscribe id / ZIP-301 SESSION_ID (used for resume)
	ChannelID          uint32 // SV2 only
	ExtranoncePrefix   []byte // SV1 extranonce1 | SV2 extranonce_prefix | ZEC NONCE_1
	ExtranonceSize     int    // bytes left for downstream (SV1 en2 size | SV2 extranonce_size | 32-len(NONCE_1))
	VersionRollingMask uint32 // BIP-320 mask granted upstream (0 = none)
	Resumed            bool
	Encrypted          bool // true for SV2 Noise transport
}

// Target is a big-endian 256-bit proof-of-work target.
type Target [32]byte

// BTCJob carries a coinbase-template job for Bitcoin SHA-256d mining.
type BTCJob struct {
	Version               uint32
	VersionRollingAllowed bool
	PrevHash              [32]byte // internal header byte order
	CoinbasePrefix        []byte   // excludes ExtranoncePrefix and downstream extranonce
	CoinbaseSuffix        []byte
	MerklePath            [][32]byte
	NBits                 uint32
	NTime                 uint32 // SV2 min_ntime or SV1 ntime
}

// ZECJob carries a 140-byte Equihash (200,9) header template for Zcash ZIP-301 mining.
type ZECJob struct {
	Version          uint32
	PrevHash         [32]byte // internal header byte order
	MerkleRoot       [32]byte // internal header byte order
	BlockCommitments [32]byte // internal header byte order (RESERVED field in ZIP-301)
	Time             uint32
	Bits             uint32
}

// Job is a normalized mining job delivered by an UpstreamTransport.
// Clean follows SV1 clean_jobs semantics (true invalidates prior jobs).
type Job struct {
	ID         string
	Coin       Coin
	Clean      bool
	Target     Target
	ReceivedAt time.Time
	BTC        *BTCJob
	ZEC        *ZECJob
}

// Share is a candidate solution forwarded from downstream to upstream.
// Extranonce holds the bytes immediately after SessionInfo.ExtranoncePrefix
// (downstream suffix || miner extranonce2 / NONCE_2).
// Version is always the full canonical 32-bit block version after BIP-320 rolling.
type Share struct {
	Seq         uint64
	JobID       string
	Worker      string
	Extranonce  []byte
	Nonce       uint32 // BTC
	NTime       uint32 // BTC / ZEC time
	Version     uint32 // BTC full canonical 32-bit version after BIP-320 rolling
	ZECSolution []byte // ZEC raw 1344-byte Equihash(200,9) solution (without compactSize prefix)
	Difficulty  float64
	SubmittedAt time.Time
}

// ShareResult reports the upstream pool's acknowledgement for a submitted Share.
type ShareResult struct {
	Seq      uint64
	Accepted bool
	Code     int
	Reason   string
	RTT      time.Duration
}

// EventKind identifies the payload carried by an Event.
type EventKind string

const (
	EvSession EventKind = "session"
	EvJob     EventKind = "job"
	EvTarget  EventKind = "target"
	EvResult  EventKind = "result"
	EvDown    EventKind = "down"
)

// Event is pushed from an UpstreamTransport to its router consumer.
type Event struct {
	Kind    EventKind
	Session *SessionInfo
	Job     *Job
	Target  *Target
	Result  *ShareResult
	Err     error
}

// WireStats reports raw wire-level counters for one upstream transport instance.
type WireStats struct {
	BytesIn      uint64
	BytesOut     uint64
	FramesIn     uint64
	FramesOut    uint64
	Reconnects   uint64
	HandshakeRTT time.Duration
}

// UpstreamTransport is implemented by internal/sv1 (BTC SV1), internal/sv2 (BTC SV2),
// and internal/zec (ZIP-301).
type UpstreamTransport interface {
	Name() string
	Connect(ctx context.Context) (SessionInfo, error) // blocks until subscribed/authorized/channel open
	Authorize(ctx context.Context, worker string) error
	Submit(ctx context.Context, s Share) error // non-blocking enqueue; ShareResult arrives via Events()
	Events() <-chan Event                      // closed after Close()
	Stats() WireStats
	Close() error
}

// DownstreamSession describes one connected LAN ASIC miner session.
type DownstreamSession struct {
	ID              uint64
	Worker          string
	UserAgent       string
	ASICModel       string
	Firmware        string
	RemoteIP        string
	Extranonce1     []byte
	Extranonce2Size int
	Difficulty      float64
	VersionMask     uint32
}

// DownstreamServer is implemented by internal/sv1 (BTC) and internal/zec (ZIP-301).
type DownstreamServer interface {
	Serve(ctx context.Context, ln net.Listener) error
	Sessions() []DownstreamSession
}
