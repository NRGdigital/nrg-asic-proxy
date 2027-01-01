// Package audit defines the canonical nrgasic.audit.v1 receipt format,
// SHA-256 verification helpers, and opt-in telemetry consent persistence.
// Phase 2 adds live state aggregation, Poisson verdict, and the consent-gated reporter.
package audit

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math"
	"os"
	"path/filepath"
)

// SchemaVersionV1 identifies the legacy single-summary receipt schema.
const SchemaVersionV1 = "nrgasic.audit.v1"

// SchemaVersionV2 identifies the per-model interval-delta receipt schema.
const SchemaVersionV2 = "nrgasic.audit.v2"

// SchemaVersion identifies the canonical receipt schema emitted by this build.
const SchemaVersion = SchemaVersionV2

// RTTStats summarizes round-trip latency samples in milliseconds.
type RTTStats struct {
	Samples int64   `json:"samples"`
	Min     float64 `json:"min"`
	Avg     float64 `json:"avg"`
	P50     float64 `json:"p50"`
	P95     float64 `json:"p95"`
	Max     float64 `json:"max"`
}

// ReceiptASIC holds privacy-preserving hardware and firmware identity.
// Never store raw wallet addresses or IP addresses here.
type ReceiptASIC struct {
	// ModelCounts is present for mixed fleets. ModelSource stays a v1 detection source.
	ModelCounts      map[string]int `json:"model_counts,omitempty"`
	Model            string         `json:"model"`
	ModelSource      string         `json:"model_source"` // user_agent | asic_api | cli | unknown
	Vendor           string         `json:"vendor"`       // bitmain | microbt | canaan | bitaxe | other | unknown
	FirmwareFamily   string         `json:"firmware_family"`
	FirmwareString   string         `json:"firmware_string"`
	UserAgent        string         `json:"user_agent"`
	WalletHashPrefix string         `json:"wallet_hash_prefix"` // first 12 lowercase hex chars of SHA-256(wallet)
	NameplateHS      *float64       `json:"nameplate_hs"`
}

// ReceiptHashrate captures share-calibrated proxy vs ASIC-reported hashrate.
type ReceiptHashrate struct {
	ProxyVerifiedHS float64  `json:"proxy_verified_hs"`
	ASICReportedHS  *float64 `json:"asic_reported_hs"`
	ASICAPISamples  int64    `json:"asic_api_samples"`
	CILowHS         float64  `json:"ci_low_hs"`
	CIHighHS        float64  `json:"ci_high_hs"`
	AccuracyStatus  string   `json:"accuracy_status"` // insufficient_data | baseline | high_confidence
}

// ReceiptShares tracks wire share counts across LAN and WAN boundaries.
type ReceiptShares struct {
	SubmittedLAN                int64  `json:"submitted_lan"`
	ForwardedWAN                int64  `json:"forwarded_wan"`
	FilteredBelowUpstreamTarget int64  `json:"filtered_below_upstream_target"`
	Accepted                    int64  `json:"accepted"`
	Rejected                    int64  `json:"rejected"`
	DroppedStaleLocal           int64  `json:"dropped_stale_local"`
	DroppedDuplicateLocal       int64  `json:"dropped_duplicate_local"`
	LostDuringOutage            int64  `json:"lost_during_outage"`
	AcceptedWorkSum             string `json:"accepted_work_sum"`
}

// ReceiptLatency captures LAN (cgminer API), WAN (submit->ack), and SV2 handshake latency.
type ReceiptLatency struct {
	LANRTTMS       RTTStats `json:"lan_rtt_ms"`
	WANRTTMS       RTTStats `json:"wan_rtt_ms"`
	SV2HandshakeMS *float64 `json:"sv2_handshake_ms"`
}

// ReceiptBandwidthBreakdown attributes saved WAN bytes by mechanism.
type ReceiptBandwidthBreakdown struct {
	AggregationBytesSaved int64 `json:"aggregation_bytes_saved"`
	ShareFilterBytesSaved int64 `json:"share_filter_bytes_saved"`
	SV2FramingBytesSaved  int64 `json:"sv2_framing_bytes_saved"`
}

// ReceiptBandwidth compares LAN and WAN wire volume.
type ReceiptBandwidth struct {
	LANInBytes   int64                     `json:"lan_in_bytes"`
	LANOutBytes  int64                     `json:"lan_out_bytes"`
	WANInBytes   int64                     `json:"wan_in_bytes"`
	WANOutBytes  int64                     `json:"wan_out_bytes"`
	ReductionPct float64                   `json:"reduction_pct"`
	Breakdown    ReceiptBandwidthBreakdown `json:"breakdown"`
}

// ReceiptOutage summarizes WAN outage survival metrics.
type ReceiptOutage struct {
	Events              int64   `json:"events"`
	TotalSec            float64 `json:"total_sec"`
	ResumedSessions     int64   `json:"resumed_sessions"`
	KeepaliveJobsIssued int64   `json:"keepalive_jobs_issued"`
	LostShares          int64   `json:"lost_shares"`
}

// ReceiptHiddenFee compares ASIC-reported vs proxy-verified hashrate to expose hidden devfees.
type ReceiptHiddenFee struct {
	ASICReportedHS  float64 `json:"asic_reported_hs"`
	ProxyVerifiedHS float64 `json:"proxy_verified_hs"`
	Ratio           float64 `json:"ratio"`
	CILow           float64 `json:"ci_low"`
	CIHigh          float64 `json:"ci_high"`
	Verdict         string  `json:"verdict"` // ok | suspected | insufficient_data
}

// ReceiptPool captures per-pool latency and share counters.
type ReceiptPool struct {
	ID              string   `json:"id"`
	Label           string   `json:"label"`
	Slug            string   `json:"slug"`
	Protocol        string   `json:"protocol"`
	TLS             bool     `json:"tls"`
	Encrypted       bool     `json:"encrypted"`
	TargetWeightPct float64  `json:"target_weight_pct"`
	SharesAccepted  int64    `json:"shares_accepted"`
	SharesRejected  int64    `json:"shares_rejected"`
	WANRTTMS        RTTStats `json:"wan_rtt_ms"`
}

// ReceiptCapabilities lists active proxy subsystems for this sample.
type ReceiptCapabilities struct {
	ASICAPI        bool `json:"asic_api"`
	MultiWorker    bool `json:"multi_worker"`
	Aggregation    bool `json:"aggregation"`
	SV2Translation bool `json:"sv2_translation"`
	PoolSplitting  bool `json:"pool_splitting"`
	AgentHeartbeat bool `json:"agent_heartbeat"`
}

// ReceiptInterval captures route-level deltas since the previous checkpoint receipt.
type ReceiptInterval struct {
	IntervalSec             int64   `json:"interval_sec"`
	DeltaSharesSubmittedLAN int64   `json:"delta_shares_submitted_lan"`
	DeltaSharesAccepted     int64   `json:"delta_shares_accepted"`
	DeltaSharesRejected     int64   `json:"delta_shares_rejected"`
	DeltaSharesSaved        int64   `json:"delta_shares_saved"`
	DeltaSharesLostOutage   int64   `json:"delta_shares_lost_outage"`
	DeltaLANInBytes         int64   `json:"delta_lan_in_bytes"`
	DeltaLANOutBytes        int64   `json:"delta_lan_out_bytes"`
	DeltaWANInBytes         int64   `json:"delta_wan_in_bytes"`
	DeltaWANOutBytes        int64   `json:"delta_wan_out_bytes"`
	BandwidthReductionPct   float64 `json:"bandwidth_reduction_pct"`
}

// ReceiptModel captures per-(canonical_model, firmware_family, firmware_string) interval telemetry.
type ReceiptModel struct {
	Model                   string            `json:"model"`
	ModelSource             string            `json:"model_source"`
	Vendor                  string            `json:"vendor"`
	FirmwareFamily          string            `json:"firmware_family"`
	FirmwareString          string            `json:"firmware_string"`
	UserAgent               string            `json:"user_agent"`
	WorkerCount             int               `json:"worker_count"`
	ASICAPICoveredWorkers   int               `json:"asic_api_covered_workers"`
	SteadyState             bool              `json:"steady_state"`
	ProxyVerifiedHS         float64           `json:"proxy_verified_hs"`
	ASICReportedHS          *float64          `json:"asic_reported_hs"`
	IntervalSec             int64             `json:"interval_sec"`
	DeltaSharesSubmittedLAN int64             `json:"delta_shares_submitted_lan"`
	DeltaSharesAccepted     int64             `json:"delta_shares_accepted"`
	DeltaSharesRejected     int64             `json:"delta_shares_rejected"`
	DeltaSharesSaved        int64             `json:"delta_shares_saved"`
	DeltaBytesIn            int64             `json:"delta_bytes_in"`
	DeltaBytesOut           int64             `json:"delta_bytes_out"`
	DeltaLANBytesIn         int64             `json:"delta_lan_bytes_in"`
	DeltaLANBytesOut        int64             `json:"delta_lan_bytes_out"`
	BandwidthReductionPct   float64           `json:"bandwidth_reduction_pct"`
	AdvertisedDevFeePct     *float64          `json:"advertised_devfee_pct"`
	ObservedDevFeePct       *float64          `json:"observed_devfee_pct"`
	HiddenFeePct            *float64          `json:"hidden_fee_pct"`
	HiddenFee               *ReceiptHiddenFee `json:"hidden_fee"`
}

// Receipt is the canonical nrgasic.audit.v1/v2 document saved locally and submitted
// to asic-api.nrg.monster/v1/audits (opt-out via --no-report).
type Receipt struct {
	SchemaVersion    string              `json:"schema_version"`
	ReceiptID        string              `json:"receipt_id"`
	ReceiptSHA256    string              `json:"receipt_sha256"`
	ProxyVersion     string              `json:"proxy_version"`
	ProxyHashPrefix  string              `json:"proxy_hash_prefix,omitempty"`
	SetupMode        string              `json:"setup_mode"`
	RouteID          string              `json:"route_id"`
	Coin             string              `json:"coin"`
	Algorithm        string              `json:"algorithm"`
	HashrateUnit     string              `json:"hashrate_unit"`
	ProtocolMode     string              `json:"protocol_mode"`     // sv1->sv2 | sv1->sv1 | zip301->zip301
	UpstreamProtocol string              `json:"upstream_protocol"` // sv1 | sv2 | zip301
	UpstreamMode     string              `json:"upstream_mode"`     // passthrough | aggregate | sv2-per-asic | sv2-aggregate
	PoolSlug         string              `json:"pool_slug"`
	WANLatencyTier   string              `json:"wan_latency_tier"` // unknown | lan | good | fair | high | extreme
	StartedAt        int64               `json:"started_at"`
	CapturedAt       int64               `json:"captured_at"`
	DurationSec      int64               `json:"duration_sec"`
	ActiveMiningSec  int64               `json:"active_mining_sec"`
	WorkerCount      int                 `json:"worker_count"`
	Interval         *ReceiptInterval    `json:"interval,omitempty"`
	Models           []ReceiptModel      `json:"models,omitempty"`
	ASIC             ReceiptASIC         `json:"asic"`
	Hashrate         ReceiptHashrate     `json:"hashrate"`
	Shares           ReceiptShares       `json:"shares"`
	Latency          ReceiptLatency      `json:"latency"`
	Bandwidth        ReceiptBandwidth    `json:"bandwidth"`
	Outage           ReceiptOutage       `json:"outage"`
	HiddenFee        *ReceiptHiddenFee   `json:"hidden_fee"`
	Pools            []ReceiptPool       `json:"pools"`
	Capabilities     ReceiptCapabilities `json:"capabilities"`
}

// NewReceiptID returns 16 cryptographically random bytes encoded as 32 lowercase hex chars.
func NewReceiptID() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(b[:]), nil
}

// Finalize computes and embeds ReceiptSHA256 on r.
func Finalize(r *Receipt) error {
	r.ReceiptSHA256 = ""
	sum, err := ComputeReceiptSHA256(r)
	if err != nil {
		return err
	}
	r.ReceiptSHA256 = sum
	return nil
}

// MarshalPretty serializes v with 2-space indentation and HTML escaping disabled.
func MarshalPretty(v any) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// SaveReceipt writes audit_receipt_<id>.json atomically to dir.
func SaveReceipt(dir string, r *Receipt) (string, error) {
	if dir == "" {
		dir = "."
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return "", fmt.Errorf("create receipt dir: %w", err)
	}
	data, err := MarshalPretty(r)
	if err != nil {
		return "", err
	}
	finalPath := filepath.Join(dir, fmt.Sprintf("audit_receipt_%s.json", r.ReceiptID))
	tmpPath := finalPath + ".tmp"
	if err := os.WriteFile(tmpPath, data, 0o644); err != nil {
		return "", fmt.Errorf("write temp receipt: %w", err)
	}
	if err := os.Rename(tmpPath, finalPath); err != nil {
		_ = os.Remove(tmpPath)
		return "", fmt.Errorf("rename receipt: %w", err)
	}
	return finalPath, nil
}

// LatencyTier classifies WAN p50 acknowledgement RTT in milliseconds.
func LatencyTier(p50ms float64, samples int64) string {
	if samples <= 0 || math.IsNaN(p50ms) || math.IsInf(p50ms, 0) {
		return "unknown"
	}
	switch {
	case p50ms < 10:
		return "lan"
	case p50ms < 60:
		return "good"
	case p50ms < 150:
		return "fair"
	case p50ms < 400:
		return "high"
	default:
		return "extreme"
	}
}

// BandwidthReductionPct returns 100 * (1 - wan/lan), rounded to 2 decimal places
// and clamped to [-100, 100]. Returns 0 when total LAN bytes are zero.
func BandwidthReductionPct(lanIn, lanOut, wanIn, wanOut int64) float64 {
	lanTotal := float64(lanIn + lanOut)
	if lanTotal <= 0 {
		return 0
	}
	wanTotal := float64(wanIn + wanOut)
	pct := 100.0 * (1.0 - wanTotal/lanTotal)
	if pct < -100 {
		pct = -100
	}
	if pct > 100 {
		pct = 100
	}
	return math.Round(pct*100) / 100
}
