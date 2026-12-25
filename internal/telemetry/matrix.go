package telemetry

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"
)

const (
	DefaultMatrixBaseURL  = "https://asic-api.nrg.monster"
	DefaultBenchmarksURL  = "https://nrg.monster/benchmarks"
	DefaultMatrixCacheTTL = 15 * time.Minute
	DefaultMatrixTimeout  = 3 * time.Second
)

// MatrixSummary mirrors GET /v1/benchmarks/summary data from nrgasic.api.v1.
type MatrixSummary struct {
	Receipts                    int64            `json:"receipts"`
	DistinctRigs                int64            `json:"distinct_rigs"`
	AuditedHours                float64          `json:"audited_hours"`
	MedianBandwidthReductionPct *float64         `json:"median_bandwidth_reduction_pct"`
	MedianSavedSharePct         *float64         `json:"median_saved_share_pct"`
	MedianOutageLossPct         *float64         `json:"median_outage_loss_pct"`
	ByProtocolMode              map[string]int64 `json:"by_protocol_mode,omitempty"`
	LastCapturedAt              *int64           `json:"last_captured_at"`
}

// MatrixBaseline holds manufacturer or NRG lab reference specs.
type MatrixBaseline struct {
	Source     string   `json:"source"`
	HashrateHS float64  `json:"hashrate_hs"`
	PowerW     *float64 `json:"power_w"`
	JPerTH     *float64 `json:"j_per_th"`
	JPerKSol   *float64 `json:"j_per_ksol"`
}

// MatrixLive holds aggregated community telemetry for one ASIC model.
type MatrixLive struct {
	Samples              int64    `json:"samples"`
	DistinctRigs         int64    `json:"distinct_rigs"`
	AuditedHours         float64  `json:"audited_hours"`
	MedianHS             float64  `json:"median_hs"`
	P25HS                float64  `json:"p25_hs"`
	P75HS                float64  `json:"p75_hs"`
	MedianPctOfNameplate *float64 `json:"median_pct_of_nameplate"`
	MedianRejectPct      *float64 `json:"median_reject_pct"`
	MedianSavedPct       *float64 `json:"median_saved_pct"`
}

// MatrixSV2Compat reports observed SV1->SV2 translation compatibility for a model.
type MatrixSV2Compat struct {
	Status     string `json:"status"`
	Receipts   int64  `json:"receipts"`
	LastSeenAt *int64 `json:"last_seen_at"`
}

// MatrixASICRow mirrors one entry from GET /v1/benchmarks/asics data.rows.
type MatrixASICRow struct {
	Model                       string          `json:"model"`
	Vendor                      string          `json:"vendor"`
	Coin                        string          `json:"coin"`
	Algorithm                   string          `json:"algorithm"`
	HashrateUnit                string          `json:"hashrate_unit"`
	VerificationStatus          string          `json:"verification_status"`
	Baseline                    MatrixBaseline  `json:"baseline"`
	Live                        *MatrixLive     `json:"live"`
	MedianBandwidthReductionPct *float64        `json:"median_bandwidth_reduction_pct"`
	SV1ToSV2Compat              MatrixSV2Compat `json:"sv1_to_sv2_compat"`
}

// MatrixSnapshot is served by local GET /api/matrix to power live dashboard comparisons.
type MatrixSnapshot struct {
	Available     bool            `json:"available"`
	SourceURL     string          `json:"source_url"`
	BenchmarksURL string          `json:"benchmarks_url"`
	FetchedAt     int64           `json:"fetched_at"`
	Summary       *MatrixSummary  `json:"summary,omitempty"`
	Models        []MatrixASICRow `json:"models"`
}

// MatrixBaseFromReportURL derives the benchmarks API base URL from a receipt submit URL.
func MatrixBaseFromReportURL(reportURL string) string {
	u := strings.TrimSpace(reportURL)
	if u == "" {
		return DefaultMatrixBaseURL
	}
	u = strings.TrimSuffix(u, "/")
	u = strings.TrimSuffix(u, "/v1/audits")
	if u == "" {
		return DefaultMatrixBaseURL
	}
	return u
}

// MatrixClient fetches and caches public community hardware matrix data without blocking mining.
type MatrixClient struct {
	baseURL       string
	benchmarksURL string
	ttl           time.Duration
	timeout       time.Duration
	httpClient    *http.Client
	now           func() time.Time

	mu        sync.RWMutex
	cached    MatrixSnapshot
	fetchedAt time.Time
	hasCache  bool
}

// NewMatrixClient creates a cached read-only client with a 15-minute TTL and 3-second timeout.
func NewMatrixClient(baseURL string) *MatrixClient {
	base := strings.TrimSuffix(strings.TrimSpace(baseURL), "/")
	if base == "" {
		base = DefaultMatrixBaseURL
	}
	return &MatrixClient{
		baseURL:       base,
		benchmarksURL: DefaultBenchmarksURL,
		ttl:           DefaultMatrixCacheTTL,
		timeout:       DefaultMatrixTimeout,
		httpClient:    &http.Client{Timeout: DefaultMatrixTimeout},
		now:           time.Now,
		cached: MatrixSnapshot{
			SourceURL:     base,
			BenchmarksURL: DefaultBenchmarksURL,
			Models:        []MatrixASICRow{},
		},
	}
}

// Get returns cached community matrix data, refreshing silently when expired.
// Never returns an error or blocks callers past the 3-second HTTP timeout.
func (c *MatrixClient) Get(ctx context.Context) MatrixSnapshot {
	now := c.now()
	c.mu.RLock()
	if c.hasCache && now.Sub(c.fetchedAt) < c.ttl {
		snap := cloneMatrixSnapshot(c.cached)
		c.mu.RUnlock()
		return snap
	}
	fallback := cloneMatrixSnapshot(c.cached)
	c.mu.RUnlock()

	if ctx == nil {
		ctx = context.Background()
	}
	reqCtx, cancel := context.WithTimeout(ctx, c.timeout)
	defer cancel()

	var (
		sumRes   *MatrixSummary
		modelRes []MatrixASICRow
		sumOK    bool
		modelOK  bool
		wg       sync.WaitGroup
	)
	wg.Add(2)
	go func() {
		defer wg.Done()
		var env struct {
			Data MatrixSummary `json:"data"`
		}
		if err := c.fetchJSON(reqCtx, c.baseURL+"/v1/benchmarks/summary", &env); err == nil {
			s := env.Data
			sumRes = &s
			sumOK = true
		}
	}()
	go func() {
		defer wg.Done()
		var env struct {
			Data struct {
				Rows []MatrixASICRow `json:"rows"`
			} `json:"data"`
		}
		if err := c.fetchJSON(reqCtx, c.baseURL+"/v1/benchmarks/asics", &env); err == nil {
			modelRes = env.Data.Rows
			if modelRes == nil {
				modelRes = []MatrixASICRow{}
			}
			modelOK = true
		}
	}()
	wg.Wait()

	if !sumOK && !modelOK {
		// Graceful offline fallback: keep last known cache if any, otherwise unavailable snapshot.
		if fallback.FetchedAt > 0 {
			return fallback
		}
		return MatrixSnapshot{
			Available:     false,
			SourceURL:     c.baseURL,
			BenchmarksURL: c.benchmarksURL,
			Models:        []MatrixASICRow{},
		}
	}

	next := MatrixSnapshot{
		Available:     true,
		SourceURL:     c.baseURL,
		BenchmarksURL: c.benchmarksURL,
		FetchedAt:     now.UTC().Unix(),
		Summary:       fallback.Summary,
		Models:        fallback.Models,
	}
	if sumOK {
		next.Summary = sumRes
	}
	if modelOK {
		next.Models = modelRes
	}
	if next.Models == nil {
		next.Models = []MatrixASICRow{}
	}

	c.mu.Lock()
	c.cached = cloneMatrixSnapshot(next)
	c.fetchedAt = now
	c.hasCache = true
	c.mu.Unlock()
	return next
}

func (c *MatrixClient) fetchJSON(ctx context.Context, url string, dst any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "application/json")
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("matrix api %s returned %d", url, resp.StatusCode)
	}
	return json.NewDecoder(resp.Body).Decode(dst)
}

func cloneMatrixSnapshot(in MatrixSnapshot) MatrixSnapshot {
	out := in
	if in.Summary != nil {
		s := *in.Summary
		if in.Summary.ByProtocolMode != nil {
			s.ByProtocolMode = make(map[string]int64, len(in.Summary.ByProtocolMode))
			for k, v := range in.Summary.ByProtocolMode {
				s.ByProtocolMode[k] = v
			}
		}
		out.Summary = &s
	}
	if in.Models != nil {
		out.Models = make([]MatrixASICRow, len(in.Models))
		copy(out.Models, in.Models)
	} else {
		out.Models = []MatrixASICRow{}
	}
	return out
}
