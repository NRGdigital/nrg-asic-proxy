package audit

import (
	"fmt"
	"math"
	"math/big"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/NRGdigital/nrg-asic-proxy/internal/algo"
	"github.com/NRGdigital/nrg-asic-proxy/internal/asicapi"
	"github.com/NRGdigital/nrg-asic-proxy/internal/telemetry"
	"github.com/NRGdigital/nrg-asic-proxy/internal/transport"
)

const (
	maxRTTSamples           = 1024
	rollingRateWindow       = 5 * time.Minute
	longRateWindow          = 30 * time.Minute
	minRateWindowSec        = 30.0
	indicatorWarmupSec      = 60
	indicatorWarmupAccepted = 5
	devFeeSteadyMinSec      = 900
	devFeeSteadyMinAccepted = 50
)

type shareSample struct {
	at   time.Time
	work *big.Int
}

// WorkerStats holds live per-worker telemetry for the Web UI, MCP, and receipts.
type WorkerStats struct {
	Worker            string            `json:"worker"`
	UptimeSec         int64             `json:"uptime_sec"`
	UpstreamIdentity  string            `json:"upstream_identity,omitempty"`
	UpstreamWorker    string            `json:"upstream_worker,omitempty"`
	PoolIdentities    map[string]string `json:"pool_identities,omitempty"`
	WalletOverride    bool              `json:"wallet_override,omitempty"`
	RemoteIP          string            `json:"remote_ip,omitempty"`
	UserAgent         string            `json:"user_agent,omitempty"`
	ASICModel         string            `json:"asic_model"`
	Firmware          string            `json:"firmware"`
	FirmwareString    string            `json:"firmware_string,omitempty"`
	DetectSource      string            `json:"detect_source,omitempty"`
	ProbeStatus       string            `json:"probe_status,omitempty"`
	Coin              string            `json:"coin"`
	SubmittedLAN      int64             `json:"submitted_lan"`
	Accepted          int64             `json:"accepted"`
	Rejected          int64             `json:"rejected"`
	RejectPct         float64           `json:"reject_pct"`
	LastRejectReason  string            `json:"last_reject_reason,omitempty"`
	DroppedStale      int64             `json:"dropped_stale"`
	DroppedDup        int64             `json:"dropped_dup"`
	ProxyHashrateHS   float64           `json:"proxy_hashrate_hs"`
	ProxyHashrate30m  float64           `json:"proxy_hashrate_30m_hs,omitempty"`
	ASICReportedHS    float64           `json:"asic_reported_hs,omitempty"`
	RateDeltaPct      *float64          `json:"rate_delta_pct,omitempty"`
	RateIndicator     string            `json:"rate_indicator"`
	RateIndicatorTip  string            `json:"rate_indicator_tip,omitempty"`
	PowerWatts        float64           `json:"power_watts,omitempty"`
	TempMaxC          float64           `json:"temp_max_c,omitempty"`
	FanRPM            int               `json:"fan_rpm,omitempty"`
	MinerState        string            `json:"miner_state,omitempty"`
	EfficiencyJTH     float64           `json:"efficiency_j_th,omitempty"`
	VoltageMV         int               `json:"voltage_mv,omitempty"`
	FreqMHz           float64           `json:"freq_mhz,omitempty"`
	FanDutyPct        int               `json:"fan_duty_pct,omitempty"`
	PresetWatts       int               `json:"preset_watts,omitempty"`
	ReportedDevFeePct *float64          `json:"reported_devfee_pct,omitempty"`
	ObservedDevFeePct *float64          `json:"observed_devfee_pct,omitempty"`
	ObservedDevFeeSec int64             `json:"observed_devfee_sec,omitempty"`
	LastShareAgeSec   *int64            `json:"last_share_age_sec,omitempty"`
	LastSeen          time.Time         `json:"last_seen"`
	firstSeen         time.Time
	acceptedWork      *big.Int
	recentWork        []shareSample
	longWork          []shareSample
	lastShareAt       time.Time
	steadyStart       time.Time
	steadyWork        *big.Int
	steadyAccepted    int64
	steadyASICSum     float64
	steadyASICSamples int64
	ivWork            *big.Int
	ivSubmitted       int64
	ivAccepted        int64
	ivRejected        int64
	ivDroppedStale    int64
	ivDroppedDup      int64
	ivLANInBytes      int64
	ivLANOutBytes     int64
	ivWANInBytes      int64
	ivWANOutBytes     int64
	ivASICSum         float64
	ivASICSamples     int64
	ivSawNonSteady    bool
	connected         bool
	vendor            string
	rateKey           string
}

// RouteUpstreamSummary exposes active pool split weights on GET /api/live.
type RouteUpstreamSummary struct {
	ID              string  `json:"id"`
	Label           string  `json:"label"`
	Protocol        string  `json:"protocol"`
	Slug            string  `json:"slug"`
	WeightPct       float64 `json:"weight_pct"`
	Enabled         bool    `json:"enabled"`
	FailoverOnly    bool    `json:"failover_only,omitempty"`
	IdentityMode    string  `json:"identity_mode,omitempty"`
	AccountOverride string  `json:"account_override,omitempty"`
}

// RouteOverrideSummary exposes active per-miner routing rules on GET /api/live.
type RouteOverrideSummary struct {
	Worker  string             `json:"worker"`
	Weights map[string]float64 `json:"weights"`
}

// LiveSnapshot is returned by GET /api/live and MCP get_proxy_status.
type LiveSnapshot struct {
	StartedAt         int64                  `json:"started_at"`
	UptimeSec         int64                  `json:"uptime_sec"`
	RouteID           string                 `json:"route_id"`
	Coin              string                 `json:"coin"`
	Algorithm         string                 `json:"algorithm"`
	HashrateUnit      string                 `json:"hashrate_unit"`
	ProtocolMode      string                 `json:"protocol_mode"`
	PoolSlug          string                 `json:"pool_slug"`
	ActiveSplitPool   string                 `json:"active_split_pool"`
	ActiveSplitPoolID string                 `json:"active_split_pool_id,omitempty"`
	SplitActive       bool                   `json:"split_active"`
	UpstreamStatus    string                 `json:"upstream_status"`
	UpstreamError     string                 `json:"upstream_error,omitempty"`
	ActiveJobID       string                 `json:"active_job_id,omitempty"`
	ActiveJobAgeSec   *int64                 `json:"active_job_age_sec"`
	ConnectedSessions int                    `json:"connected_sessions"`
	ProxyHashrateHS   float64                `json:"proxy_hashrate_hs"`
	ASICReportedHS    float64                `json:"asic_reported_hs"`
	Workers           []WorkerStats          `json:"workers"`
	SubmittedLAN      int64                  `json:"submitted_lan"`
	ForwardedWAN      int64                  `json:"forwarded_wan"`
	Accepted          int64                  `json:"accepted"`
	Rejected          int64                  `json:"rejected"`
	SavedShares       int64                  `json:"saved_shares"`
	DroppedStale      int64                  `json:"dropped_stale"`
	DroppedDup        int64                  `json:"dropped_dup"`
	LostOutage        int64                  `json:"lost_outage"`
	OutageEvents      int64                  `json:"outage_events"`
	KeepaliveJobs     int64                  `json:"keepalive_jobs"`
	ResumedSessions   int64                  `json:"resumed_sessions"`
	LANRTTMS          RTTStats               `json:"lan_rtt_ms"`
	WANRTTMS          RTTStats               `json:"wan_rtt_ms"`
	WANLatencyTier    string                 `json:"wan_latency_tier"`
	LANInBytes        int64                  `json:"lan_in_bytes"`
	LANOutBytes       int64                  `json:"lan_out_bytes"`
	WANInBytes        int64                  `json:"wan_in_bytes"`
	WANOutBytes       int64                  `json:"wan_out_bytes"`
	BandwidthSaved    float64                `json:"bandwidth_reduction_pct"`
	SV2HandshakeMS    *float64               `json:"sv2_handshake_ms"`
	BaselineReady     bool                   `json:"baseline_ready"`
	Upstreams         []RouteUpstreamSummary `json:"upstreams,omitempty"`
	MinerOverrides    []RouteOverrideSummary `json:"miner_overrides,omitempty"`
}

// ReceiptParams carries static identity metadata when building an nrgasic.audit.v2 receipt.
type ReceiptParams struct {
	ProxyVersion     string
	ProxyHashPrefix  string
	SetupMode        string
	RouteID          string
	Coin             transport.Coin
	ProtocolMode     string
	UpstreamProtocol string
	UpstreamMode     string
	PoolSlug         string
	Wallet           string
	ModelOverride    string
	VendorOverride   string
	FirmwareFamily   string
	FirmwareString   string
	UserAgent        string
	NameplateHS      *float64
	Pools            []ReceiptPool
	Capabilities     ReceiptCapabilities
	MinBaselineSec   int
	MinBaselineShare int
	PeekOnly         bool // when true (e.g. dry-run), do not reset interval delta accumulators
}

// Aggregator consumes telemetry.TelemetryEvent values and computes live metrics
// plus finalized nrgasic.audit.v1 receipts.
type Aggregator struct {
	mu                sync.Mutex
	startedAt         time.Time
	now               func() time.Time
	routeID           string
	coin              transport.Coin
	algoProfile       algo.Profile
	protocolMode      string
	poolSlug          string
	activePoolID      string
	splitActive       bool
	submittedLAN      int64
	forwardedWAN      int64
	filteredTarget    int64
	accepted          int64
	rejected          int64
	droppedStale      int64
	droppedDup        int64
	lostOutage        int64
	acceptedWork      *big.Int
	recentWork        []shareSample
	lanInBytes        int64
	lanOutBytes       int64
	wanInBytes        int64
	wanOutBytes       int64
	outageEvents      int64
	outageStart       time.Time
	outageTotalSec    float64
	resumedSessions   int64
	keepaliveJobs     int64
	sv2HandshakeMS    *float64
	upstreamStatus    string
	upstreamError     string
	activeJobID       string
	activeJobAt       time.Time
	connectedSess     int
	lanRTTs           []float64
	wanRTTs           []float64
	workers           map[string]*WorkerStats
	workerAliases     map[string]string
	ipToWorker        map[string]string
	listenPort        int
	apiActive         bool
	asicSamples       int64
	deviceRates       map[string]deviceRate
	asicReportedLast  float64
	minBaselineSec    int
	minBaselineShare  int
	proxyHashPrefix   string
	adoptedWalletHash string
	lastCheckpointAt  time.Time
	ivSubmittedLAN    int64
	ivAccepted        int64
	ivRejected        int64
	ivDroppedStale    int64
	ivDroppedDup      int64
	ivLostOutage      int64
	ivLANInBytes      int64
	ivLANOutBytes     int64
	ivWANInBytes      int64
	ivWANOutBytes     int64
	ivUnattrLANIn     int64
	ivUnattrLANOut    int64
	ivUnattrWANIn     int64
	ivUnattrWANOut    int64
	upstreams         []RouteUpstreamSummary
	minerOverrides    []RouteOverrideSummary
	onFirmwareChange  func(worker, ip, oldFW, newFW string)
}

// NewAggregator constructs a thread-safe Aggregator for a route.
func NewAggregator(routeID string, coin transport.Coin, protocolMode, poolSlug string) *Aggregator {
	now := time.Now().UTC()
	proxyHash, _ := LoadOrCreateProxyHashPrefix("")
	return &Aggregator{
		startedAt:        now,
		lastCheckpointAt: now,
		now:              func() time.Time { return time.Now().UTC() },
		routeID:          routeID,
		coin:             coin,
		algoProfile:      algo.ForCoin(coin),
		protocolMode:     protocolMode,
		poolSlug:         poolSlug,
		upstreamStatus:   "WAITING FOR WORK",
		acceptedWork:     big.NewInt(0),
		workers:          make(map[string]*WorkerStats),
		deviceRates:      make(map[string]deviceRate),
		workerAliases:    make(map[string]string),
		ipToWorker:       make(map[string]string),
		minBaselineSec:   1800,
		minBaselineShare: 20,
		proxyHashPrefix:  proxyHash,
	}
}

// SetProxyHashPrefix sets the persistent hashed instance identifier emitted in v2 receipts.
func (a *Aggregator) SetProxyHashPrefix(prefix string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if p := strings.TrimSpace(prefix); p != "" {
		a.proxyHashPrefix = p
	}
}

// SetClock overrides the clock (used in tests).
func (a *Aggregator) SetClock(fn func() time.Time) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if fn != nil {
		a.now = fn
		a.startedAt = fn()
		a.lastCheckpointAt = fn()
	}
}

// SetBaseline sets baseline readiness thresholds.
func (a *Aggregator) SetBaseline(minSec, minShares int) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if minSec >= 0 {
		a.minBaselineSec = minSec
	}
	if minShares >= 0 {
		a.minBaselineShare = minShares
	}
}

// SetOnFirmwareChange registers an optional callback invoked when a worker's
// confirmed firmware family or version string changes in place.
func (a *Aggregator) SetOnFirmwareChange(fn func(worker, ip, oldFW, newFW string)) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.onFirmwareChange = fn
}

// SetListenPort records this route's local Stratum listen port so :4028 pool
// auditing can detect external pool URLs not pointing at this proxy.
func (a *Aggregator) SetListenPort(port int) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.listenPort = port
}

// SetWorkerIdentity records the payout name displayed for this miner. Multiple
// miners can share a channel, including one using the first miner's login.
func (a *Aggregator) SetWorkerIdentity(minerLogin, upstreamIdentity, remoteIP string, walletOverride bool) {
	a.setWorkerIdentity(minerLogin, upstreamIdentity, remoteIP, walletOverride, false)
}

// RegisterWorkerAlias additionally maps telemetry by upstream identity. Only
// use this when that identity is exclusive to a single downstream worker.
func (a *Aggregator) RegisterWorkerAlias(minerLogin, upstreamIdentity, remoteIP string, walletOverride bool) {
	a.setWorkerIdentity(minerLogin, upstreamIdentity, remoteIP, walletOverride, true)
}

func (a *Aggregator) setWorkerIdentity(minerLogin, upstreamIdentity, remoteIP string, walletOverride, alias bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	canonical := strings.TrimSpace(minerLogin)
	if canonical == "" {
		return
	}
	now := a.now()
	ws := a.ensureWorkerLocked(canonical, "", "", now)
	if ws == nil {
		return
	}
	if remoteIP != "" {
		ws.RemoteIP = remoteIP
		a.ipToWorker[remoteIP] = canonical
	}
	up := strings.TrimSpace(upstreamIdentity)
	ws.UpstreamIdentity = up
	ws.UpstreamWorker = up
	ws.WalletOverride = walletOverride
	if alias && up != "" {
		a.workerAliases[strings.ToLower(up)] = canonical
		// If a stray row was created earlier under the upstream identity, merge & delete it.
		if !strings.EqualFold(up, canonical) {
			if stray, ok := a.workers[up]; ok && stray != ws {
				ws.Accepted += stray.Accepted
				ws.Rejected += stray.Rejected
				ws.SubmittedLAN += stray.SubmittedLAN
				ws.DroppedStale += stray.DroppedStale
				ws.DroppedDup += stray.DroppedDup
				if stray.acceptedWork != nil {
					ws.acceptedWork.Add(ws.acceptedWork, stray.acceptedWork)
				}
				if stray.ivWork != nil {
					if ws.ivWork == nil {
						ws.ivWork = big.NewInt(0)
					}
					ws.ivWork.Add(ws.ivWork, stray.ivWork)
				}
				ws.ivSubmitted += stray.ivSubmitted
				ws.ivAccepted += stray.ivAccepted
				ws.ivRejected += stray.ivRejected
				ws.ivDroppedStale += stray.ivDroppedStale
				ws.ivDroppedDup += stray.ivDroppedDup
				ws.ivLANInBytes += stray.ivLANInBytes
				ws.ivLANOutBytes += stray.ivLANOutBytes
				ws.ivWANInBytes += stray.ivWANInBytes
				ws.ivWANOutBytes += stray.ivWANOutBytes
				ws.recentWork = append(ws.recentWork, stray.recentWork...)
				ws.longWork = append(ws.longWork, stray.longWork...)
				if stray.LastRejectReason != "" && ws.LastRejectReason == "" {
					ws.LastRejectReason = stray.LastRejectReason
				}
				if ws.rateKey == "" {
					ws.rateKey = stray.rateKey
				}
				delete(a.workers, up)
			}
		}
	}
}

// SetWorkerPoolIdentities records the resolved upstream worker login per pool label for tooltip display.
func (a *Aggregator) SetWorkerPoolIdentities(minerLogin string, poolIdentities map[string]string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	canonical := strings.TrimSpace(minerLogin)
	if canonical == "" || len(poolIdentities) == 0 {
		return
	}
	ws := a.ensureWorkerLocked(canonical, "", "", a.now())
	if ws == nil {
		return
	}
	cp := make(map[string]string, len(poolIdentities))
	for k, v := range poolIdentities {
		cp[k] = v
	}
	ws.PoolIdentities = cp
}

// SetRouteSplits attaches active pool summaries and optional overrides for /api/live.
func (a *Aggregator) SetRouteSplits(ups []RouteUpstreamSummary, overrides []RouteOverrideSummary) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.upstreams = append([]RouteUpstreamSummary(nil), ups...)
	a.minerOverrides = append([]RouteOverrideSummary(nil), overrides...)
}

// SetActivePool publishes the fleet slice. Jobs belong to a particular pool
// session, even when the next pool happens to use the same job ID or slug.
func (a *Aggregator) SetActivePool(id, slug, protocolMode string, split bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.activePoolID != id || a.poolSlug != slug || a.protocolMode != protocolMode {
		a.activeJobID = ""
		a.activeJobAt = time.Time{}
		a.upstreamStatus = "WAITING FOR WORK"
		a.upstreamError = ""
	}
	a.activePoolID = id
	a.poolSlug = slug
	a.protocolMode = protocolMode
	a.splitActive = split
}

// SetProbeStatus records the latest :4028 auto-probe result ("ok", "unreachable", "pending", "manual")
// for a worker or IP address.
func (a *Aggregator) SetProbeStatus(ip, worker, status string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	for _, ws := range a.workers {
		if (worker != "" && strings.EqualFold(ws.Worker, worker)) || (ip != "" && ws.RemoteIP == ip) {
			ws.ProbeStatus = status
			a.apiActive = true
		}
	}
}

// Emit implements telemetry.Sink.
func (a *Aggregator) Emit(ev telemetry.TelemetryEvent) {
	a.mu.Lock()
	defer a.mu.Unlock()

	if ev.RouteID != "" && a.routeID != "" && ev.RouteID != a.routeID {
		return
	}
	at := ev.At
	if at.IsZero() {
		at = a.now()
	}
	if ev.PoolSlug != "" && a.poolSlug == "" {
		a.poolSlug = ev.PoolSlug
	}
	if ev.Protocol != "" && a.protocolMode == "" {
		a.protocolMode = ev.Protocol
	}

	ws := a.ensureWorkerLocked(ev.Worker, ev.ASICModel, ev.Firmware, at)

	switch ev.Kind {
	case telemetry.KindBytes:
		switch ev.Direction {
		case telemetry.DirLANIn:
			a.lanInBytes += ev.Bytes
			a.ivLANInBytes += ev.Bytes
			if ws != nil {
				ws.ivLANInBytes += ev.Bytes
			} else {
				a.ivUnattrLANIn += ev.Bytes
			}
		case telemetry.DirLANOut:
			a.lanOutBytes += ev.Bytes
			a.ivLANOutBytes += ev.Bytes
			if ws != nil {
				ws.ivLANOutBytes += ev.Bytes
			} else {
				a.ivUnattrLANOut += ev.Bytes
			}
		case telemetry.DirWANIn:
			a.wanInBytes += ev.Bytes
			a.ivWANInBytes += ev.Bytes
			if ws != nil {
				ws.ivWANInBytes += ev.Bytes
			} else {
				a.ivUnattrWANIn += ev.Bytes
			}
		case telemetry.DirWANOut:
			a.wanOutBytes += ev.Bytes
			a.ivWANOutBytes += ev.Bytes
			if ws != nil {
				ws.ivWANOutBytes += ev.Bytes
			} else {
				a.ivUnattrWANOut += ev.Bytes
			}
		}
	case telemetry.KindShareSubmitted:
		a.submittedLAN++
		a.ivSubmittedLAN++
		if ws != nil {
			ws.SubmittedLAN++
			ws.ivSubmitted++
			ws.lastShareAt = at
		}
	case telemetry.KindShareForwarded:
		a.forwardedWAN++
	case telemetry.KindShareFiltered:
		a.filteredTarget++
	case telemetry.KindShareDroppedStale:
		a.droppedStale++
		a.ivDroppedStale++
		if ws != nil {
			ws.DroppedStale++
			ws.ivDroppedStale++
		}
	case telemetry.KindShareDroppedDup:
		a.droppedDup++
		a.ivDroppedDup++
		if ws != nil {
			ws.DroppedDup++
			ws.ivDroppedDup++
		}
	case telemetry.KindShareLostOutage:
		a.lostOutage++
		a.ivLostOutage++
	case telemetry.KindShareAck:
		work := ev.Work
		if (work == nil || work.Sign() <= 0) && ev.Difficulty > 0 {
			work = algo.DifficultyToWork(a.algoProfile, ev.Difficulty, 1.0)
		}
		if ev.Accepted {
			a.accepted++
			a.ivAccepted++
			if work != nil && work.Sign() > 0 {
				a.acceptedWork.Add(a.acceptedWork, work)
				wCopy := new(big.Int).Set(work)
				a.recentWork = appendShareSampleWindow(a.recentWork, at, wCopy, rollingRateWindow)
				if ws != nil {
					ws.acceptedWork.Add(ws.acceptedWork, wCopy)
					if ws.ivWork == nil {
						ws.ivWork = big.NewInt(0)
					}
					ws.ivWork.Add(ws.ivWork, wCopy)
					ws.recentWork = appendShareSampleWindow(ws.recentWork, at, wCopy, rollingRateWindow)
					ws.longWork = appendShareSampleWindow(ws.longWork, at, wCopy, longRateWindow)
					if isSteadyMiningState(ws.MinerState) {
						if ws.steadyStart.IsZero() {
							ws.steadyStart = at
						}
						if ws.steadyWork == nil {
							ws.steadyWork = big.NewInt(0)
						}
						ws.steadyWork.Add(ws.steadyWork, wCopy)
						ws.steadyAccepted++
					}
				}
			}
			if ws != nil {
				ws.Accepted++
				ws.ivAccepted++
				ws.lastShareAt = at
			}
		} else {
			a.rejected++
			a.ivRejected++
			if ws != nil {
				ws.Rejected++
				ws.ivRejected++
				ws.lastShareAt = at
				if ev.Reason != "" {
					ws.LastRejectReason = ev.Reason
				}
			}
		}
		if ev.RTT > 0 {
			appendBounded(&a.wanRTTs, float64(ev.RTT.Microseconds())/1000.0)
		}
	case telemetry.KindUpstreamConnect:
		if !a.outageStart.IsZero() {
			a.outageTotalSec += at.Sub(a.outageStart).Seconds()
			a.outageStart = time.Time{}
		}
		a.upstreamStatus = "CONNECTED"
		a.upstreamError = ""
		if ev.RTT > 0 {
			ms := round2(float64(ev.RTT.Microseconds()) / 1000.0)
			if ms <= 0 {
				ms = 0.01
			}
			appendBounded(&a.wanRTTs, ms)
			if strings.Contains(strings.ToLower(ev.Protocol), "sv2") {
				a.sv2HandshakeMS = &ms
			}
		}
	case telemetry.KindUpstreamResume:
		a.resumedSessions++
		a.upstreamStatus = "CONNECTED"
		a.upstreamError = ""
		if !a.outageStart.IsZero() {
			a.outageTotalSec += at.Sub(a.outageStart).Seconds()
			a.outageStart = time.Time{}
		}
		if ev.RTT > 0 {
			ms := round2(float64(ev.RTT.Microseconds()) / 1000.0)
			if ms <= 0 {
				ms = 0.01
			}
			appendBounded(&a.wanRTTs, ms)
		}
	case telemetry.KindJob:
		a.activeJobAt = at
		if ev.Reason != "" {
			a.activeJobID = ev.Reason
		}
		if a.upstreamStatus != "CONNECTED" {
			a.upstreamStatus = "CONNECTED"
			a.upstreamError = ""
		}
	case telemetry.KindUpstreamDown:
		a.outageEvents++
		if a.outageStart.IsZero() {
			a.outageStart = at
		}
		a.upstreamStatus = "ERROR"
		if ev.Reason != "" {
			a.upstreamError = ev.Reason
		}
	case telemetry.KindKeepaliveJob:
		a.keepaliveJobs++
	}
}

// SetUpstreamError sets explicit error state shown on the dashboard and /api/live.
func (a *Aggregator) SetUpstreamError(msg string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.upstreamStatus = "ERROR"
	a.upstreamError = msg
}

// SetUpstreamWaiting sets the idle waiting state (e.g. per-asic mode awaiting first ASIC authorize).
func (a *Aggregator) SetUpstreamWaiting(msg string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.upstreamStatus = "WAITING FOR WORK"
	a.upstreamError = msg
}

// SyncSessions updates connected session count and attaches RemoteIP/UserAgent to worker entries.
func (a *Aggregator) SyncSessions(sessions []transport.DownstreamSession) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.connectedSess = len(sessions)
	for _, w := range a.workers {
		w.connected = false
	}
	now := a.now()
	for _, sess := range sessions {
		if sess.Worker == "" {
			continue
		}
		ws := a.ensureWorkerLocked(sess.Worker, sess.ASICModel, sess.Firmware, now)
		if ws == nil {
			continue
		}
		ws.connected = true
		if sess.RemoteIP != "" {
			ws.RemoteIP = sess.RemoteIP
			a.ipToWorker[sess.RemoteIP] = ws.Worker
		}
		if sess.UserAgent != "" {
			ws.UserAgent = sess.UserAgent
		}
		if ws.DetectSource == "" || ws.DetectSource == "unknown" {
			if ws.ASICModel != "" && ws.ASICModel != "unknown" {
				ws.DetectSource = "user_agent"
			} else {
				ws.DetectSource = "unknown"
			}
		}
	}
}

func hasMatchedCoverage(wc, covered int) bool {
	return wc > 0 && covered >= 0 && covered <= wc &&
		(wc < 10 && covered == wc || wc >= 10 && float64(covered)/float64(wc) >= 0.9)
}

// RecordASICSnapshot merges LAN CGMiner/Avalon/Whatsminer polling results into live state.
func (a *Aggregator) RecordASICSnapshot(snap asicapi.Snapshot) {
	var (
		fwChangedCB  func(worker, ip, oldFW, newFW string)
		oldFWLabel   string
		newFWLabel   string
		notifyWorker string
		notifyIP     string
	)
	a.mu.Lock()
	if snap.RTT > 0 {
		appendBounded(&a.lanRTTs, float64(snap.RTT.Microseconds())/1000.0)
	}
	host := endpointHost(snap.Endpoint)
	worker := snap.Worker
	if matched := a.ipToWorker[host]; matched != "" {
		worker = matched
	}
	at := snap.CapturedAt
	if at.IsZero() {
		at = a.now()
	}
	// Pass empty fw so ensureWorkerLocked doesn't overwrite ws.Firmware before we compare.
	ws := a.ensureWorkerLocked(worker, snap.Model, "", at)
	if ws != nil && firmwareChanged(ws.Firmware, ws.FirmwareString, snap.FirmwareFamily, snap.FirmwareString) {
		oldFWLabel = nonEmpty(ws.Firmware, ws.FirmwareString)
		newFWLabel = nonEmpty(snap.FirmwareFamily, snap.FirmwareString)
		notifyWorker = ws.Worker
		notifyIP = nonEmpty(ws.RemoteIP, host)
		fwChangedCB = a.onFirmwareChange
		a.resetWorkerForFirmwareChangeLocked(ws, snap.Endpoint, at)
	}
	a.recordRateLocked(ws, snap.Endpoint, snap.HashrateHS)
	if ws != nil {
		ws.ProbeStatus = "ok"
		switch snap.Vendor {
		case "bitmain", "microbt", "canaan", "bitaxe", "other":
			ws.vendor = snap.Vendor
		}
		if snap.Model != "" && snap.Model != "unknown" {
			ws.ASICModel = snap.Model
			ws.DetectSource = "asic_api"
		}
		if isConfirmedFirmware(snap.FirmwareFamily) {
			ws.Firmware = snap.FirmwareFamily
			ws.DetectSource = "asic_api"
		}
		if strings.TrimSpace(snap.FirmwareString) != "" {
			ws.FirmwareString = strings.TrimSpace(snap.FirmwareString)
		}
		// A zero reading ends the comparison until the ASIC reports a rate again.
		ws.ASICReportedHS = max(0, snap.HashrateHS)
		if snap.PowerWatts > 0 {
			ws.PowerWatts = snap.PowerWatts
		}
		if snap.TempMaxC > 0 {
			ws.TempMaxC = snap.TempMaxC
		}
		if snap.FanRPM > 0 {
			ws.FanRPM = snap.FanRPM
		}
		if snap.MinerState != "" {
			ws.MinerState = snap.MinerState
		}
		if snap.EfficiencyJTH > 0 {
			ws.EfficiencyJTH = snap.EfficiencyJTH
		}
		if snap.VoltageMV > 0 {
			ws.VoltageMV = snap.VoltageMV
		}
		if snap.FreqMHz > 0 {
			ws.FreqMHz = snap.FreqMHz
		}
		if snap.FanDutyPct > 0 {
			ws.FanDutyPct = snap.FanDutyPct
		}
		if snap.PresetWatts > 0 {
			ws.PresetWatts = snap.PresetWatts
		}
		if snap.ReportedDevFeePct != nil && *snap.ReportedDevFeePct > 0 {
			v := round2(*snap.ReportedDevFeePct)
			ws.ReportedDevFeePct = &v
		}
		if !isSteadyMiningState(ws.MinerState) {
			ws.ivSawNonSteady = true
			resetSteadyDevFeeLocked(ws)
		} else if snap.HashrateHS > 0 {
			if ws.steadyStart.IsZero() {
				ws.steadyStart = at
			}
			ws.steadyASICSum += snap.HashrateHS
			ws.steadyASICSamples++
			ws.ivASICSum += snap.HashrateHS
			ws.ivASICSamples++
		}
	}
	a.mu.Unlock()
	if fwChangedCB != nil {
		fwChangedCB(notifyWorker, notifyIP, oldFWLabel, newFWLabel)
	}
}

// Snapshot returns a JSON-safe live view of current metrics.
func (a *Aggregator) Snapshot() LiveSnapshot {
	a.mu.Lock()
	defer a.mu.Unlock()

	now := a.now()
	uptime := int64(now.Sub(a.startedAt).Seconds())
	if uptime < 0 {
		uptime = 0
	}
	activeSec := float64(uptime)
	if activeSec < 1 {
		activeSec = 1
	}

	proxyHS := rollingWorkRateWindow(a.recentWork, now, a.startedAt, rollingRateWindow)
	lanRTT := computeRTTStats(a.lanRTTs)
	wanRTT := computeRTTStats(a.wanRTTs)
	tier := LatencyTier(wanRTT.P50, wanRTT.Samples)

	workers := make([]WorkerStats, 0, len(a.workers))
	for _, w := range a.workers {
		cp := *w
		if w.ReportedDevFeePct != nil {
			v := *w.ReportedDevFeePct
			cp.ReportedDevFeePct = &v
		}
		cp.ObservedDevFeePct = nil
		cp.ObservedDevFeeSec = 0
		if isSteadyMiningState(w.MinerState) && !w.steadyStart.IsZero() {
			steadySec := max(0, int64(now.Sub(w.steadyStart).Seconds()))
			cp.ObservedDevFeeSec = steadySec
			if steadySec >= devFeeSteadyMinSec && w.steadyAccepted >= devFeeSteadyMinAccepted && w.steadyASICSamples > 0 && w.steadyWork != nil && w.steadyWork.Sign() > 0 {
				steadyProxyHS := workPerSecond(w.steadyWork, float64(steadySec))
				steadyASICHS := w.steadyASICSum / float64(w.steadyASICSamples)
				if steadyASICHS > 0 {
					obs := round2((1.0 - steadyProxyHS/steadyASICHS) * 100.0)
					cp.ObservedDevFeePct = &obs
				}
			}
		}
		if cp.UpstreamWorker == "" {
			cp.UpstreamWorker = cp.UpstreamIdentity
		}
		if len(w.PoolIdentities) > 0 {
			cp.PoolIdentities = make(map[string]string, len(w.PoolIdentities))
			for k, v := range w.PoolIdentities {
				cp.PoolIdentities[k] = v
			}
		}
		startRef := w.firstSeen
		if startRef.IsZero() {
			startRef = a.startedAt
		}
		cp.ProxyHashrateHS = rollingWorkRateWindow(w.recentWork, now, startRef, rollingRateWindow)
		cp.ProxyHashrate30m = rollingWorkRateWindow(w.longWork, now, startRef, longRateWindow)
		if totalAck := cp.Accepted + cp.Rejected; totalAck > 0 {
			cp.RejectPct = round2(float64(cp.Rejected) * 100.0 / float64(totalAck))
		}
		if cp.ASICReportedHS > 0 {
			delta := round2((cp.ASICReportedHS - cp.ProxyHashrateHS) * 100.0 / cp.ASICReportedHS)
			cp.RateDeltaPct = &delta
		}
		if !w.lastShareAt.IsZero() {
			age := int64(now.Sub(w.lastShareAt).Seconds())
			if age < 0 {
				age = 0
			}
			cp.LastShareAgeSec = &age
		}
		if cp.DetectSource == "" {
			if cp.ASICModel != "" && cp.ASICModel != "unknown" {
				cp.DetectSource = "user_agent"
			} else {
				cp.DetectSource = "unknown"
			}
		}

		cp.UptimeSec = max(0, int64(now.Sub(startRef).Seconds()))
		// Compare the displayed rolling rate before rounding the percentage.
		isTuning := strings.EqualFold(cp.MinerState, "auto-tuning") || strings.EqualFold(cp.MinerState, "initializing")
		cp.RateIndicator = "none"
		if isTuning {
			cp.RateIndicator = "tuning"
			cp.RateIndicatorTip = fmt.Sprintf("Miner is currently %s (hashrate variance is expected)", cp.MinerState)
		} else if cp.UptimeSec >= indicatorWarmupSec && cp.Accepted >= indicatorWarmupAccepted && cp.RateDeltaPct != nil {
			if cp.ProxyHashrateHS >= 0.8*cp.ASICReportedHS {
				cp.RateIndicator = "good"
				cp.RateIndicatorTip = "Proxy rate is within 20% of :4028 ASIC API or higher"
			} else {
				cp.RateIndicator = "warn"
				cp.RateIndicatorTip = fmt.Sprintf("Proxy rate is %.1f%% below :4028 ASIC API (check ramp-up, diff variance, or rejects)", *cp.RateDeltaPct)
			}
		}

		workers = append(workers, cp)
	}
	sort.Slice(workers, func(i, j int) bool { return workers[i].Worker < workers[j].Worker })

	var sv2MS *float64
	if a.sv2HandshakeMS != nil {
		v := *a.sv2HandshakeMS
		sv2MS = &v
	}

	var jobAge *int64
	if !a.activeJobAt.IsZero() {
		age := int64(now.Sub(a.activeJobAt).Seconds())
		if age < 0 {
			age = 0
		}
		jobAge = &age
	}
	upStatus := a.upstreamStatus
	if upStatus == "" {
		upStatus = "WAITING FOR WORK"
	}

	return LiveSnapshot{
		StartedAt:         a.startedAt.Unix(),
		UptimeSec:         uptime,
		RouteID:           a.routeID,
		Coin:              string(a.coin),
		Algorithm:         a.algoProfile.ID,
		HashrateUnit:      a.algoProfile.DefaultUnit,
		ProtocolMode:      a.protocolMode,
		PoolSlug:          a.poolSlug,
		ActiveSplitPool:   a.poolSlug,
		ActiveSplitPoolID: a.activePoolID,
		SplitActive:       a.splitActive,
		UpstreamStatus:    upStatus,
		UpstreamError:     a.upstreamError,
		ActiveJobID:       a.activeJobID,
		ActiveJobAgeSec:   jobAge,
		ConnectedSessions: a.connectedSess,
		ProxyHashrateHS:   proxyHS,
		ASICReportedHS:    a.asicReportedLast,
		Workers:           workers,
		SubmittedLAN:      a.submittedLAN,
		ForwardedWAN:      a.forwardedWAN,
		Accepted:          a.accepted,
		Rejected:          a.rejected,
		SavedShares:       a.droppedStale + a.droppedDup,
		DroppedStale:      a.droppedStale,
		DroppedDup:        a.droppedDup,
		LostOutage:        a.lostOutage,
		OutageEvents:      a.outageEvents,
		KeepaliveJobs:     a.keepaliveJobs,
		ResumedSessions:   a.resumedSessions,
		LANRTTMS:          lanRTT,
		WANRTTMS:          wanRTT,
		WANLatencyTier:    tier,
		LANInBytes:        a.lanInBytes,
		LANOutBytes:       a.lanOutBytes,
		WANInBytes:        a.wanInBytes,
		WANOutBytes:       a.wanOutBytes,
		BandwidthSaved:    BandwidthReductionPct(a.lanInBytes, a.lanOutBytes, a.wanInBytes, a.wanOutBytes),
		SV2HandshakeMS:    sv2MS,
		BaselineReady:     uptime >= int64(a.minBaselineSec) && a.accepted >= int64(a.minBaselineShare),
		Upstreams:         append([]RouteUpstreamSummary(nil), a.upstreams...),
		MinerOverrides:    append([]RouteOverrideSummary(nil), a.minerOverrides...),
	}
}

// BuildReceipt constructs and SHA-256-finalizes an nrgasic.audit.v2 Receipt
// with persistent proxy_hash_prefix, interval deltas, per-model breakdowns, and
// strictly gated DevFee measurements.
func (a *Aggregator) BuildReceipt(p ReceiptParams) (*Receipt, error) {
	a.mu.Lock()
	defer a.mu.Unlock()

	now := a.now()
	dur := int64(now.Sub(a.startedAt).Seconds())
	if dur < 1 {
		dur = 1
	}
	ckptStart := a.lastCheckpointAt
	if ckptStart.IsZero() {
		ckptStart = a.startedAt
	}
	ivSec := int64(now.Sub(ckptStart).Seconds())
	if ivSec < 1 {
		ivSec = 1
	}
	activeSec := dur
	proxyHS := workPerSecond(a.acceptedWork, float64(activeSec))
	ciLow, ciHigh := poissonCI95(proxyHS, a.accepted)

	accuracy := "insufficient_data"
	if a.accepted >= 100 {
		accuracy = "high_confidence"
	} else if a.accepted >= int64(a.minBaselineShare) {
		accuracy = "baseline"
	}

	asicReported := a.fleetRateLocked()
	p.Capabilities.ASICAPI = p.Capabilities.ASICAPI || a.apiActive || a.asicSamples > 0
	p.Capabilities.MultiWorker = p.Capabilities.MultiWorker || len(a.workers) > 1

	lanRTT := computeRTTStats(a.lanRTTs)
	wanRTT := computeRTTStats(a.wanRTTs)
	tier := LatencyTier(wanRTT.P50, wanRTT.Samples)

	hardware := a.receiptHardwareLocked(p)
	hardware.Model = CanonicalModelName(hardware.Model)

	id, err := NewReceiptID()
	if err != nil {
		return nil, err
	}

	outageSec := a.outageTotalSec
	if !a.outageStart.IsZero() {
		outageSec += now.Sub(a.outageStart).Seconds()
	}

	var sv2MS *float64
	if a.sv2HandshakeMS != nil {
		v := *a.sv2HandshakeMS
		sv2MS = &v
	}

	pools := append([]ReceiptPool(nil), p.Pools...)
	if pools == nil {
		pools = []ReceiptPool{}
	}

	if strings.TrimSpace(p.Wallet) != "" {
		hardware.WalletHashPrefix = HashPrefix12(p.Wallet)
	} else if a.adoptedWalletHash != "" {
		hardware.WalletHashPrefix = a.adoptedWalletHash
	}

	proxyHash := strings.TrimSpace(p.ProxyHashPrefix)
	if proxyHash == "" {
		proxyHash = a.proxyHashPrefix
	}

	interval := &ReceiptInterval{
		IntervalSec:             ivSec,
		DeltaSharesSubmittedLAN: a.ivSubmittedLAN,
		DeltaSharesAccepted:     a.ivAccepted,
		DeltaSharesRejected:     a.ivRejected,
		DeltaSharesSaved:        a.ivDroppedStale + a.ivDroppedDup,
		DeltaSharesLostOutage:   a.ivLostOutage,
		DeltaLANInBytes:         a.ivLANInBytes,
		DeltaLANOutBytes:        a.ivLANOutBytes,
		DeltaWANInBytes:         a.ivWANInBytes,
		DeltaWANOutBytes:        a.ivWANOutBytes,
		BandwidthReductionPct:   BandwidthReductionPct(a.ivLANInBytes, a.ivLANOutBytes, a.ivWANInBytes, a.ivWANOutBytes),
	}

	models := a.buildReceiptModelsLocked(p, hardware, now, ivSec)

	var hiddenFee *ReceiptHiddenFee
	if len(models) == 1 {
		if models[0].WorkerCount > 0 {
			hiddenFee = models[0].HiddenFee
		}
	} else if len(models) > 1 {
		// Prevent mixed-fleet contamination on top-level v1-compatible summary fields.
		for _, m := range models {
			if m.Model == hardware.Model {
				proxyHS = m.ProxyVerifiedHS
				ciLow, ciHigh = poissonCI95(proxyHS, m.DeltaSharesAccepted)
				asicReported = m.ASICReportedHS
				hiddenFee = m.HiddenFee
				break
			}
		}
	}

	r := &Receipt{
		SchemaVersion:    SchemaVersionV2,
		ReceiptID:        id,
		ProxyVersion:     p.ProxyVersion,
		ProxyHashPrefix:  proxyHash,
		SetupMode:        p.SetupMode,
		RouteID:          a.routeID,
		Coin:             string(a.coin),
		Algorithm:        a.algoProfile.ID,
		HashrateUnit:     a.algoProfile.DefaultUnit,
		ProtocolMode:     p.ProtocolMode,
		UpstreamProtocol: p.UpstreamProtocol,
		UpstreamMode:     p.UpstreamMode,
		PoolSlug:         p.PoolSlug,
		WANLatencyTier:   tier,
		StartedAt:        a.startedAt.Unix(),
		CapturedAt:       now.Unix(),
		DurationSec:      dur,
		ActiveMiningSec:  activeSec,
		WorkerCount:      len(a.workers),
		Interval:         interval,
		Models:           models,
		ASIC:             hardware,
		Hashrate: ReceiptHashrate{
			ProxyVerifiedHS: proxyHS,
			ASICReportedHS:  asicReported,
			ASICAPISamples:  a.asicSamples,
			CILowHS:         ciLow,
			CIHighHS:        ciHigh,
			AccuracyStatus:  accuracy,
		},
		Shares: ReceiptShares{
			SubmittedLAN:                a.submittedLAN,
			ForwardedWAN:                a.forwardedWAN,
			FilteredBelowUpstreamTarget: a.filteredTarget,
			Accepted:                    a.accepted,
			Rejected:                    a.rejected,
			DroppedStaleLocal:           a.droppedStale,
			DroppedDuplicateLocal:       a.droppedDup,
			LostDuringOutage:            a.lostOutage,
			AcceptedWorkSum:             a.acceptedWork.String(),
		},
		Latency: ReceiptLatency{
			LANRTTMS:       lanRTT,
			WANRTTMS:       wanRTT,
			SV2HandshakeMS: sv2MS,
		},
		Bandwidth: ReceiptBandwidth{
			LANInBytes:   a.lanInBytes,
			LANOutBytes:  a.lanOutBytes,
			WANInBytes:   a.wanInBytes,
			WANOutBytes:  a.wanOutBytes,
			ReductionPct: BandwidthReductionPct(a.lanInBytes, a.lanOutBytes, a.wanInBytes, a.wanOutBytes),
		},
		Outage: ReceiptOutage{
			Events:              a.outageEvents,
			TotalSec:            round2(outageSec),
			ResumedSessions:     a.resumedSessions,
			KeepaliveJobsIssued: a.keepaliveJobs,
			LostShares:          a.lostOutage,
		},
		HiddenFee:    hiddenFee,
		Pools:        pools,
		Capabilities: p.Capabilities,
	}
	if err := Finalize(r); err != nil {
		return nil, err
	}
	if !p.PeekOnly {
		a.resetIntervalLocked(now)
	}
	return r, nil
}

func (a *Aggregator) resetIntervalLocked(now time.Time) {
	a.lastCheckpointAt = now
	a.ivSubmittedLAN = 0
	a.ivAccepted = 0
	a.ivRejected = 0
	a.ivDroppedStale = 0
	a.ivDroppedDup = 0
	a.ivLostOutage = 0
	a.ivLANInBytes = 0
	a.ivLANOutBytes = 0
	a.ivWANInBytes = 0
	a.ivWANOutBytes = 0
	a.ivUnattrLANIn = 0
	a.ivUnattrLANOut = 0
	a.ivUnattrWANIn = 0
	a.ivUnattrWANOut = 0
	for _, w := range a.workers {
		w.ivWork = big.NewInt(0)
		w.ivSubmitted = 0
		w.ivAccepted = 0
		w.ivRejected = 0
		w.ivDroppedStale = 0
		w.ivDroppedDup = 0
		w.ivLANInBytes = 0
		w.ivLANOutBytes = 0
		w.ivWANInBytes = 0
		w.ivWANOutBytes = 0
		w.ivASICSum = 0
		w.ivASICSamples = 0
		w.ivSawNonSteady = !isSteadyMiningState(w.MinerState)
	}
}

func (a *Aggregator) buildReceiptModelsLocked(p ReceiptParams, fallback ReceiptASIC, now time.Time, ivSec int64) []ReceiptModel {
	type modelKey struct {
		model, family, fwStr string
	}
	type cohort struct {
		key        modelKey
		workers    []*WorkerStats
		meta       ReceiptASIC
		modelSrcs  map[string]int
		vendors    map[string]int
		userAgents map[string]int
	}
	cohorts := make(map[modelKey]*cohort)
	for _, w := range a.workers {
		if a.connectedSess > 0 && !w.connected && w.ivAccepted == 0 && w.ivSubmitted == 0 {
			continue
		}
		hw := workerHardware(w)
		if p.ModelOverride != "" {
			hw.Model = p.ModelOverride
			hw.ModelSource = "cli"
		}
		if p.VendorOverride != "" {
			hw.Vendor = p.VendorOverride
		}
		if p.FirmwareFamily != "" {
			hw.FirmwareFamily = normalizeFirmwareFamily(hw.Vendor, p.FirmwareFamily)
		}
		if p.FirmwareString != "" {
			hw.FirmwareString = safeVersion(p.FirmwareString)
		}
		hw.Model = CanonicalModelName(hw.Model)
		k := modelKey{model: hw.Model, family: hw.FirmwareFamily, fwStr: hw.FirmwareString}
		c := cohorts[k]
		if c == nil {
			c = &cohort{
				key:        k,
				meta:       hw,
				modelSrcs:  make(map[string]int),
				vendors:    make(map[string]int),
				userAgents: make(map[string]int),
			}
			cohorts[k] = c
		}
		c.workers = append(c.workers, w)
		if hw.ModelSource != "" {
			c.modelSrcs[hw.ModelSource]++
		}
		if hw.Vendor != "" {
			c.vendors[hw.Vendor]++
		}
		if hw.UserAgent != "" {
			c.userAgents[hw.UserAgent]++
		}
	}

	if len(cohorts) == 0 {
		return []ReceiptModel{{
			Model:                 CanonicalModelName(fallback.Model),
			ModelSource:           nonEmpty(fallback.ModelSource, "unknown"),
			Vendor:                nonEmpty(fallback.Vendor, "unknown"),
			FirmwareFamily:        nonEmpty(fallback.FirmwareFamily, "unknown"),
			FirmwareString:        fallback.FirmwareString,
			UserAgent:             fallback.UserAgent,
			WorkerCount:           0,
			ASICAPICoveredWorkers: 0,
			SteadyState:           false,
			IntervalSec:           ivSec,
		}}
	}

	ordered := make([]*cohort, 0, len(cohorts))
	for _, c := range cohorts {
		ordered = append(ordered, c)
	}
	sort.Slice(ordered, func(i, j int) bool {
		if ordered[i].key.model != ordered[j].key.model {
			return ordered[i].key.model < ordered[j].key.model
		}
		if ordered[i].key.family != ordered[j].key.family {
			return ordered[i].key.family < ordered[j].key.family
		}
		return ordered[i].key.fwStr < ordered[j].key.fwStr
	})

	// Compute proportional weights for any unattributed route-level bytes.
	weights := make([]int64, len(ordered))
	var weightSum int64
	for i, c := range ordered {
		for _, w := range c.workers {
			weights[i] += w.ivLANInBytes + w.ivLANOutBytes
		}
		weightSum += weights[i]
	}
	if weightSum == 0 {
		for i, c := range ordered {
			for _, w := range c.workers {
				weights[i] += w.ivSubmitted
			}
			weightSum += weights[i]
		}
	}
	if weightSum == 0 {
		for i, c := range ordered {
			for _, w := range c.workers {
				weights[i] += w.ivAccepted
			}
			weightSum += weights[i]
		}
	}
	if weightSum == 0 {
		for i, c := range ordered {
			weights[i] = int64(len(c.workers))
			weightSum += weights[i]
		}
	}
	shareBytes := func(total int64, i int, rem *int64) int64 {
		if total <= 0 || weightSum <= 0 {
			return 0
		}
		if i == len(ordered)-1 {
			return *rem
		}
		part := int64(float64(total) * (float64(weights[i]) / float64(weightSum)))
		if part > *rem {
			part = *rem
		}
		*rem -= part
		return part
	}

	remLANIn, remLANOut := a.ivUnattrLANIn, a.ivUnattrLANOut
	remWANIn, remWANOut := a.ivUnattrWANIn, a.ivUnattrWANOut
	steadyFloor := int64(min(300, a.minBaselineSec))
	if a.minBaselineSec <= 0 {
		steadyFloor = 0
	}

	out := make([]ReceiptModel, 0, len(ordered))
	for i, c := range ordered {
		workSum := big.NewInt(0)
		coveredWorkSum := big.NewInt(0)
		var coveredAccepted int64
		var submitted, accepted, rejected, saved int64
		var lanIn, lanOut, wanIn, wanOut int64
		var covered int
		var asicSum float64
		var advFees []float64
		coveredWorkersAllSteady := true

		for _, w := range c.workers {
			if w.ivWork != nil {
				workSum.Add(workSum, w.ivWork)
			}
			submitted += w.ivSubmitted
			accepted += w.ivAccepted
			rejected += w.ivRejected
			saved += w.ivDroppedStale + w.ivDroppedDup
			lanIn += w.ivLANInBytes
			lanOut += w.ivLANOutBytes
			wanIn += w.ivWANInBytes
			wanOut += w.ivWANOutBytes

			if w.ivASICSamples > 0 && w.ivASICSum > 0 {
				covered++
				asicSum += w.ivASICSum / float64(w.ivASICSamples)
				if w.ivWork != nil {
					coveredWorkSum.Add(coveredWorkSum, w.ivWork)
				}
				coveredAccepted += w.ivAccepted
				startRef := w.firstSeen
				if startRef.IsZero() {
					startRef = a.startedAt
				}
				if !isSteadyMiningState(w.MinerState) || w.ivSawNonSteady || int64(now.Sub(startRef).Seconds()) < steadyFloor {
					coveredWorkersAllSteady = false
				}
			}
			if w.ReportedDevFeePct != nil && *w.ReportedDevFeePct > 0 {
				advFees = append(advFees, *w.ReportedDevFeePct)
			}
		}
		lanIn += shareBytes(a.ivUnattrLANIn, i, &remLANIn)
		lanOut += shareBytes(a.ivUnattrLANOut, i, &remLANOut)
		wanIn += shareBytes(a.ivUnattrWANIn, i, &remWANIn)
		wanOut += shareBytes(a.ivUnattrWANOut, i, &remWANOut)

		wc := len(c.workers)
		steady := wc > 0 && ivSec >= steadyFloor && accepted > 0 && hasMatchedCoverage(wc, covered) && coveredWorkersAllSteady
		proxyHS := workPerSecond(workSum, float64(ivSec))

		var asicReported *float64
		if hasMatchedCoverage(wc, covered) && asicSum > 0 {
			v := asicSum
			asicReported = &v
		}

		var advPtr *float64
		if len(advFees) > 0 {
			sum := 0.0
			for _, f := range advFees {
				sum += f
			}
			v := round2(sum / float64(len(advFees)))
			advPtr = &v
		}

		var obsPtr, hiddenPtr *float64
		var hiddenFee *ReceiptHiddenFee
		if steady && asicReported != nil && *asicReported > 0 {
			coveredProxyHS := workPerSecond(coveredWorkSum, float64(ivSec))
			obs := round2((1.0 - coveredProxyHS / *asicReported) * 100.0)
			obsCopy := obs
			obsPtr = &obs
			hiddenPtr = &obsCopy
			ciLowHS, ciHighHS := poissonCI95(coveredProxyHS, coveredAccepted)
			ratio := round4(coveredProxyHS / *asicReported)
			if ratio > 0 {
				verdict := "insufficient_data"
				if coveredAccepted >= int64(a.minBaselineShare) {
					if (ciHighHS / *asicReported) < 0.96 {
						verdict = "suspected"
					} else {
						verdict = "ok"
					}
				}
				hiddenFee = &ReceiptHiddenFee{
					ASICReportedHS:  *asicReported,
					ProxyVerifiedHS: coveredProxyHS,
					Ratio:           ratio,
					CILow:           round4(ciLowHS / *asicReported),
					CIHigh:          round4(ciHighHS / *asicReported),
					Verdict:         verdict,
				}
			}
		}

		out = append(out, ReceiptModel{
			Model:                   c.key.model,
			ModelSource:             nonEmpty(dominant(c.modelSrcs), "unknown"),
			Vendor:                  nonEmpty(dominant(c.vendors), "unknown"),
			FirmwareFamily:          nonEmpty(c.key.family, "unknown"),
			FirmwareString:          c.key.fwStr,
			UserAgent:               dominant(c.userAgents),
			WorkerCount:             wc,
			ASICAPICoveredWorkers:   covered,
			SteadyState:             steady,
			ProxyVerifiedHS:         proxyHS,
			ASICReportedHS:          asicReported,
			IntervalSec:             ivSec,
			DeltaSharesSubmittedLAN: submitted,
			DeltaSharesAccepted:     accepted,
			DeltaSharesRejected:     rejected,
			DeltaSharesSaved:        saved,
			DeltaBytesIn:            wanIn,
			DeltaBytesOut:           wanOut,
			DeltaLANBytesIn:         lanIn,
			DeltaLANBytesOut:        lanOut,
			BandwidthReductionPct:   BandwidthReductionPct(lanIn, lanOut, wanIn, wanOut),
			AdvertisedDevFeePct:     advPtr,
			ObservedDevFeePct:       obsPtr,
			HiddenFeePct:            hiddenPtr,
			HiddenFee:               hiddenFee,
		})
	}
	return out
}

func (a *Aggregator) ensureWorkerLocked(worker, model, fw string, at time.Time) *WorkerStats {
	key := strings.TrimSpace(worker)
	// SV1 bootstrap logins belong to the upstream connection.
	if key == "" || strings.EqualFold(key, "nrg.proxy") || strings.EqualFold(key, "nrg-asic-proxy") {
		return nil
	}
	if canonical, ok := a.workerAliases[strings.ToLower(key)]; ok && canonical != "" {
		key = canonical
	}
	ws, ok := a.workers[key]
	if !ok {
		ws = &WorkerStats{
			Worker:       key,
			ASICModel:    nonEmpty(model, "unknown"),
			Firmware:     nonEmpty(fw, "unknown"),
			Coin:         string(a.coin),
			LastSeen:     at,
			firstSeen:    at,
			acceptedWork: big.NewInt(0),
			steadyWork:   big.NewInt(0),
			ivWork:       big.NewInt(0),
		}
		a.workers[key] = ws
		if a.adoptedWalletHash == "" {
			if w := ExtractPayoutWallet(key); w != "" {
				a.adoptedWalletHash = HashPrefix12(w)
			}
		}
	} else {
		ws.LastSeen = at
		if ws.firstSeen.IsZero() {
			ws.firstSeen = at
		}
		if model != "" && model != "unknown" && ws.DetectSource != "asic_api" {
			ws.ASICModel = model
		}
		if isConfirmedFirmware(fw) && ws.DetectSource != "asic_api" {
			if isConfirmedFirmware(ws.Firmware) && !strings.EqualFold(strings.TrimSpace(ws.Firmware), strings.TrimSpace(fw)) {
				a.resetWorkerForFirmwareChangeLocked(ws, "", at)
			}
			ws.Firmware = fw
		}
	}
	return ws
}

func isSteadyMiningState(state string) bool {
	s := strings.TrimSpace(state)
	return s == "" || strings.EqualFold(s, "mining")
}

func resetSteadyDevFeeLocked(ws *WorkerStats) {
	ws.steadyStart = time.Time{}
	ws.steadyWork = big.NewInt(0)
	ws.steadyAccepted = 0
	ws.steadyASICSum = 0
	ws.steadyASICSamples = 0
	ws.ObservedDevFeePct = nil
	ws.ObservedDevFeeSec = 0
}

func isConfirmedFirmware(s string) bool {
	v := strings.TrimSpace(s)
	return v != "" && !strings.EqualFold(v, "unknown")
}

func firmwareChanged(oldFamily, oldString, newFamily, newString string) bool {
	if isConfirmedFirmware(oldFamily) && isConfirmedFirmware(newFamily) && !strings.EqualFold(strings.TrimSpace(oldFamily), strings.TrimSpace(newFamily)) {
		return true
	}
	if isConfirmedFirmware(oldString) && isConfirmedFirmware(newString) && !strings.EqualFold(strings.TrimSpace(oldString), strings.TrimSpace(newString)) {
		return true
	}
	return false
}

func (a *Aggregator) resetWorkerForFirmwareChangeLocked(ws *WorkerStats, endpoint string, at time.Time) {
	if at.IsZero() {
		at = a.now()
	}
	// Subtract old worker counters from route totals so old firmware shares are never blended.
	a.submittedLAN = max(0, a.submittedLAN-ws.SubmittedLAN)
	a.accepted = max(0, a.accepted-ws.Accepted)
	a.rejected = max(0, a.rejected-ws.Rejected)
	a.droppedStale = max(0, a.droppedStale-ws.DroppedStale)
	a.droppedDup = max(0, a.droppedDup-ws.DroppedDup)
	if ws.acceptedWork != nil && ws.acceptedWork.Sign() > 0 {
		a.acceptedWork.Sub(a.acceptedWork, ws.acceptedWork)
		if a.acceptedWork.Sign() < 0 {
			a.acceptedWork.SetInt64(0)
		}
	}

	// Remove old benchmark device-rate bucket(s) for this worker.
	seen := make(map[string]struct{}, 2)
	for _, rawKey := range []string{ws.rateKey, strings.TrimPrefix(strings.TrimSpace(endpoint), "tcp://")} {
		if rawKey == "" {
			continue
		}
		if _, dup := seen[rawKey]; dup {
			continue
		}
		seen[rawKey] = struct{}{}
		if dr, ok := a.deviceRates[rawKey]; ok {
			a.asicSamples = max(0, a.asicSamples-dr.samples)
			delete(a.deviceRates, rawKey)
		}
	}

	// Reset worker stats and firmware-specific telemetry; keep identity/connection fields.
	ws.SubmittedLAN = 0
	ws.Accepted = 0
	ws.Rejected = 0
	ws.RejectPct = 0
	ws.LastRejectReason = ""
	ws.DroppedStale = 0
	ws.DroppedDup = 0
	ws.ProxyHashrateHS = 0
	ws.ProxyHashrate30m = 0
	ws.ASICReportedHS = 0
	ws.RateDeltaPct = nil
	ws.RateIndicator = "none"
	ws.RateIndicatorTip = ""
	ws.PowerWatts = 0
	ws.TempMaxC = 0
	ws.FanRPM = 0
	ws.MinerState = ""
	ws.EfficiencyJTH = 0
	ws.VoltageMV = 0
	ws.FreqMHz = 0
	ws.FanDutyPct = 0
	ws.PresetWatts = 0
	ws.ReportedDevFeePct = nil
	resetSteadyDevFeeLocked(ws)
	ws.FirmwareString = ""
	ws.LastShareAgeSec = nil
	ws.firstSeen = at
	ws.LastSeen = at
	ws.lastShareAt = time.Time{}
	ws.acceptedWork = big.NewInt(0)
	ws.ivWork = big.NewInt(0)
	ws.ivSubmitted = 0
	ws.ivAccepted = 0
	ws.ivRejected = 0
	ws.ivDroppedStale = 0
	ws.ivDroppedDup = 0
	ws.ivLANInBytes = 0
	ws.ivLANOutBytes = 0
	ws.ivWANInBytes = 0
	ws.ivWANOutBytes = 0
	ws.ivASICSum = 0
	ws.ivASICSamples = 0
	ws.ivSawNonSteady = false
	ws.recentWork = nil
	ws.longWork = nil

	// Rebuild route-level rolling work slice from remaining workers.
	rebuilt := make([]shareSample, 0)
	for _, other := range a.workers {
		rebuilt = append(rebuilt, other.recentWork...)
	}
	sort.Slice(rebuilt, func(i, j int) bool { return rebuilt[i].at.Before(rebuilt[j].at) })
	a.recentWork = rebuilt

	if len(a.workers) == 1 {
		a.startedAt = at
		a.asicReportedLast = 0
	}
}

func appendShareSampleWindow(samples []shareSample, at time.Time, work *big.Int, window time.Duration) []shareSample {
	cutoff := at.Add(-window)
	keep := 0
	for keep < len(samples) && samples[keep].at.Before(cutoff) {
		keep++
	}
	if keep > 0 {
		samples = append(samples[:0], samples[keep:]...)
	}
	return append(samples, shareSample{at: at, work: work})
}

func rollingWorkRateWindow(samples []shareSample, now, startedAt time.Time, window time.Duration) float64 {
	if len(samples) == 0 {
		return 0
	}
	cutoff := now.Add(-window)
	total := big.NewInt(0)
	for _, s := range samples {
		if !s.at.Before(cutoff) && s.work != nil {
			total.Add(total, s.work)
		}
	}
	if total.Sign() <= 0 {
		return 0
	}
	elapsed := now.Sub(startedAt).Seconds()
	if elapsed < minRateWindowSec {
		elapsed = minRateWindowSec
	}
	if elapsed > window.Seconds() {
		elapsed = window.Seconds()
	}
	return workPerSecond(total, elapsed)
}

func appendBounded(dst *[]float64, v float64) {
	if len(*dst) >= maxRTTSamples {
		copy((*dst)[0:], (*dst)[1:])
		(*dst)[len(*dst)-1] = v
		return
	}
	*dst = append(*dst, v)
}

func computeRTTStats(samples []float64) RTTStats {
	n := len(samples)
	if n == 0 {
		return RTTStats{}
	}
	sorted := append([]float64(nil), samples...)
	sort.Float64s(sorted)
	sum := 0.0
	for _, v := range sorted {
		sum += v
	}
	return RTTStats{
		Samples: int64(n),
		Min:     round2(sorted[0]),
		Avg:     round2(sum / float64(n)),
		P50:     round2(percentile(sorted, 0.50)),
		P95:     round2(percentile(sorted, 0.95)),
		Max:     round2(sorted[n-1]),
	}
}

func percentile(sorted []float64, p float64) float64 {
	if len(sorted) == 0 {
		return 0
	}
	idx := int(math.Ceil(p*float64(len(sorted)))) - 1
	if idx < 0 {
		idx = 0
	}
	if idx >= len(sorted) {
		idx = len(sorted) - 1
	}
	return sorted[idx]
}

func workPerSecond(work *big.Int, sec float64) float64 {
	if work == nil || work.Sign() <= 0 || sec <= 0 {
		return 0
	}
	wf := new(big.Float).SetPrec(256).SetInt(work)
	rate, _ := new(big.Float).SetPrec(256).Quo(wf, new(big.Float).SetPrec(256).SetFloat64(sec)).Float64()
	if math.IsNaN(rate) || math.IsInf(rate, 0) || rate < 0 {
		return 0
	}
	return rate
}

func poissonCI95(hs float64, n int64) (float64, float64) {
	if n <= 0 || hs <= 0 {
		return 0, 0
	}
	nf := float64(n)
	se := math.Sqrt(nf)
	low := math.Max(0, nf-1.96*se) / nf
	high := (nf + 1.96*se) / nf
	return hs * low, hs * high
}

func round2(v float64) float64 { return math.Round(v*100) / 100 }
func round4(v float64) float64 { return math.Round(v*10000) / 10000 }
func nonEmpty(v, fallback string) string {
	if strings.TrimSpace(v) == "" {
		return fallback
	}
	return v
}

func normalizeFirmwareFamily(vendor, fw string) string {
	switch strings.ToLower(strings.TrimSpace(fw)) {
	case "bitmain_stock", "whatsminer_stock", "avalon_stock", "braiins_os", "vnish", "luxos", "bitaxe_axeos", "unknown":
		return strings.ToLower(strings.TrimSpace(fw))
	case "stock":
		switch strings.ToLower(strings.TrimSpace(vendor)) {
		case "bitmain":
			return "bitmain_stock"
		case "microbt":
			return "whatsminer_stock"
		case "canaan":
			return "avalon_stock"
		case "bitaxe":
			return "bitaxe_axeos"
		}
	case "axeos":
		return "bitaxe_axeos"
	}
	return "unknown"
}
