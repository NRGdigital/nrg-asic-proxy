package asicapi

import (
	"context"
	"encoding/json"
	"io"
	"math"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"
)

const (
	vnishNegativeTTL        = 15 * time.Minute
	vnishMaxHTTPTimeout     = 2 * time.Second
	vnishStatusMaxBytes     = 64 * 1024
	vnishSummaryMaxBytes    = 256 * 1024
	vnishPerfSummaryMaxByte = 32 * 1024
)

type vnishCacheEntry struct {
	isVnish   bool
	expiresAt time.Time
}

type vnishStatusResp struct {
	MinerState     string `json:"miner_state"`
	MinerStateTime int64  `json:"miner_state_time"`
}

type vnishSummaryResp struct {
	Miner struct {
		MinerStatus struct {
			MinerState string `json:"miner_state"`
		} `json:"miner_status"`
		MinerType        string   `json:"miner_type"`
		HRRealtime       float64  `json:"hr_realtime"`       // GH/s
		InstantHashrate  float64  `json:"instant_hashrate"`  // TH/s
		PowerConsumption float64  `json:"power_consumption"` // W
		PowerUsage       float64  `json:"power_usage"`       // W fallback
		PowerEfficiency  float64  `json:"power_efficiency"`  // J/TH
		DevFeePercent    *float64 `json:"devfee_percent"`    // self-reported %
		ChipTemp         struct {
			Max float64 `json:"max"`
		} `json:"chip_temp"`
		Cooling struct {
			FanDuty int `json:"fan_duty"`
			Fans    []struct {
				RPM int `json:"rpm"`
			} `json:"fans"`
		} `json:"cooling"`
		Chains []struct {
			Frequency float64 `json:"frequency"` // MHz
			Voltage   int     `json:"voltage"`   // mV
		} `json:"chains"`
	} `json:"miner"`
}

type vnishPerfSummaryResp struct {
	CurrentPreset struct {
		Name   string `json:"name"`
		Pretty string `json:"pretty"`
	} `json:"current_preset"`
}

func (p *Poller) now() time.Time {
	if p.nowFn != nil {
		return p.nowFn()
	}
	return time.Now()
}

func (p *Poller) vnishHTTPClient() *http.Client {
	p.httpMu.Lock()
	defer p.httpMu.Unlock()
	if p.httpClient == nil {
		timeout := p.Timeout
		if timeout <= 0 || timeout > vnishMaxHTTPTimeout {
			timeout = vnishMaxHTTPTimeout
		}
		p.httpClient = &http.Client{Timeout: timeout}
	}
	return p.httpClient
}

func (p *Poller) vnishBase(host string) string {
	if p.vnishBaseURL != nil {
		return strings.TrimRight(p.vnishBaseURL(host), "/")
	}
	if strings.Contains(host, ":") && !strings.HasPrefix(host, "[") {
		return "http://" + net.JoinHostPort(host, "80")
	}
	return "http://" + host
}

func normalizeVnishHost(raw string) string {
	addr := strings.TrimPrefix(strings.TrimSpace(raw), "tcp://")
	if addr == "" {
		return ""
	}
	if h, _, err := net.SplitHostPort(addr); err == nil {
		return strings.Trim(h, "[]")
	}
	return strings.Trim(addr, "[]")
}

// InvalidateHost clears any cached Vnish probe state and version signature for host
// so the next poll immediately re-probes the miner's firmware over HTTP.
func (p *Poller) InvalidateHost(host string) {
	h := normalizeVnishHost(host)
	if h == "" {
		return
	}
	p.httpMu.Lock()
	defer p.httpMu.Unlock()
	delete(p.vnishCache, h)
	delete(p.lastVerSig, h)
}

func (p *Poller) invalidateIfVersionChanged(host, sig string) {
	h := normalizeVnishHost(host)
	if h == "" || sig == "" {
		return
	}
	p.httpMu.Lock()
	defer p.httpMu.Unlock()
	if p.lastVerSig == nil {
		p.lastVerSig = make(map[string]string)
	}
	if prev, ok := p.lastVerSig[h]; ok && prev != "" && prev != sig {
		delete(p.vnishCache, h)
	}
	p.lastVerSig[h] = sig
}

func (p *Poller) isKnownVnish(host string) bool {
	if host == "" {
		return false
	}
	p.httpMu.Lock()
	defer p.httpMu.Unlock()
	ent, ok := p.vnishCache[host]
	return ok && ent.isVnish
}

func (p *Poller) isNegativeCached(host string) bool {
	p.httpMu.Lock()
	defer p.httpMu.Unlock()
	ent, ok := p.vnishCache[host]
	return ok && !ent.isVnish && p.now().Before(ent.expiresAt)
}

func (p *Poller) setVnishCache(host string, isVnish bool) {
	p.httpMu.Lock()
	defer p.httpMu.Unlock()
	if p.vnishCache == nil {
		p.vnishCache = make(map[string]vnishCacheEntry)
	}
	ent := vnishCacheEntry{isVnish: isVnish}
	if !isVnish {
		ent.expiresAt = p.now().Add(vnishNegativeTTL)
	}
	p.vnishCache[host] = ent
}

func (p *Poller) fetchVnishJSON(ctx context.Context, url string, maxBytes int64, dst any) bool {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return false
	}
	resp, err := p.vnishHTTPClient().Do(req)
	if err != nil {
		return false
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		return false
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxBytes))
	if err != nil || len(body) == 0 {
		return false
	}
	return json.Unmarshal(body, dst) == nil
}

// enrichVnish polls unauthenticated read-only Vnish v1.3.x REST endpoints
// (/api/v1/status, /api/v1/summary, and best-effort /api/v1/perf-summary).
func (p *Poller) enrichVnish(ctx context.Context, host string, snap *Snapshot) bool {
	if host == "" || snap == nil || p.isNegativeCached(host) {
		return false
	}
	base := p.vnishBase(host)

	var st vnishStatusResp
	if !p.fetchVnishJSON(ctx, base+"/api/v1/status", vnishStatusMaxBytes, &st) {
		p.setVnishCache(host, false)
		return false
	}
	state := strings.TrimSpace(st.MinerState)
	if state == "" {
		p.setVnishCache(host, false)
		return false
	}

	p.setVnishCache(host, true)
	snap.Vendor = "bitmain"
	snap.FirmwareFamily = "vnish"
	snap.MinerState = state

	var sum vnishSummaryResp
	if p.fetchVnishJSON(ctx, base+"/api/v1/summary", vnishSummaryMaxBytes, &sum) {
		m := sum.Miner
		if s := strings.TrimSpace(m.MinerStatus.MinerState); s != "" {
			snap.MinerState = s
		}
		if model, fw := parseVnishMinerType(m.MinerType); model != "" {
			snap.Model = model
			if fw != "" {
				snap.FirmwareString = fw
			}
		}
		if m.HRRealtime > 0 {
			snap.HashrateHS = m.HRRealtime * 1e9
		} else if m.InstantHashrate > 0 {
			snap.HashrateHS = m.InstantHashrate * 1e12
		}
		watts := m.PowerConsumption
		if watts <= 0 {
			watts = m.PowerUsage
		}
		if watts > 0 {
			snap.PowerWatts = watts
		}
		if m.PowerEfficiency > 0 {
			snap.EfficiencyJTH = m.PowerEfficiency
		}
		if m.DevFeePercent != nil && *m.DevFeePercent >= 0 && *m.DevFeePercent <= 100 {
			v := math.Round(*m.DevFeePercent*100) / 100
			snap.ReportedDevFeePct = &v
		}
		if m.ChipTemp.Max > 0 {
			snap.TempMaxC = m.ChipTemp.Max
		}
		if m.Cooling.FanDuty > 0 {
			snap.FanDutyPct = m.Cooling.FanDuty
		}
		maxRPM := 0
		for _, f := range m.Cooling.Fans {
			if f.RPM > maxRPM {
				maxRPM = f.RPM
			}
		}
		if maxRPM > 0 {
			snap.FanRPM = maxRPM
		}
		var voltSum, voltCount int
		var freqSum float64
		var freqCount int
		for _, ch := range m.Chains {
			if ch.Voltage > 0 {
				voltSum += ch.Voltage
				voltCount++
			}
			if ch.Frequency > 0 {
				freqSum += ch.Frequency
				freqCount++
			}
		}
		if voltCount > 0 {
			snap.VoltageMV = int(math.Round(float64(voltSum) / float64(voltCount)))
		}
		if freqCount > 0 {
			snap.FreqMHz = math.Round((freqSum/float64(freqCount))*10) / 10
		}
	}

	// Best-effort unauthenticated read-only preset lookup (only after Vnish is confirmed).
	var perf vnishPerfSummaryResp
	if p.fetchVnishJSON(ctx, base+"/api/v1/perf-summary", vnishPerfSummaryMaxByte, &perf) {
		name := strings.TrimSpace(perf.CurrentPreset.Name)
		if w, err := strconv.Atoi(name); err == nil && w > 0 {
			snap.PresetWatts = w
		}
	}
	return true
}

func parseVnishMinerType(raw string) (model, fw string) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", ""
	}
	if idx := strings.Index(s, "("); idx > 0 {
		model = strings.TrimSpace(s[:idx])
		fw = strings.TrimSpace(strings.TrimSuffix(s[idx+1:], ")"))
		return model, fw
	}
	return s, ""
}
