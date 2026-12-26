// Package asicapi polls LAN ASIC miner telemetry over CGMiner/BMMiner/BTMiner TCP :4028
// and supports Canaan Avalon estats, Whatsminer get_version/edevs/summary, and generic JSON APIs.
package asicapi

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Snapshot is one normalized LAN telemetry reading from an ASIC miner.
type Snapshot struct {
	Worker            string        `json:"worker"`
	Endpoint          string        `json:"endpoint"`
	Vendor            string        `json:"vendor"`
	Model             string        `json:"model"`
	FirmwareFamily    string        `json:"firmware_family"`
	FirmwareString    string        `json:"firmware_string"`
	HashrateHS        float64       `json:"hashrate_hs"`
	PowerWatts        float64       `json:"power_watts"`
	TempMaxC          float64       `json:"temp_max_c"`
	FanRPM            int           `json:"fan_rpm"`
	Accepted          int64         `json:"accepted"`
	Rejected          int64         `json:"rejected"`
	PoolURLs          []string      `json:"pool_urls,omitempty"`
	MinerState        string        `json:"miner_state,omitempty"`
	EfficiencyJTH     float64       `json:"efficiency_j_th,omitempty"`
	VoltageMV         int           `json:"voltage_mv,omitempty"`
	FreqMHz           float64       `json:"freq_mhz,omitempty"`
	FanDutyPct        int           `json:"fan_duty_pct,omitempty"`
	PresetWatts       int           `json:"preset_watts,omitempty"`
	ReportedDevFeePct *float64      `json:"reported_devfee_pct,omitempty"`
	RTT               time.Duration `json:"rtt_ns"`
	CapturedAt        time.Time     `json:"captured_at"`
}

// Poller polls CGMiner-compatible TCP :4028 APIs (plus unauthenticated read-only
// Vnish REST endpoints when applicable) with zero external dependencies.
type Poller struct {
	Timeout time.Duration

	httpMu       sync.Mutex
	httpClient   *http.Client
	vnishCache   map[string]vnishCacheEntry
	lastVerSig   map[string]string
	vnishBaseURL func(host string) string // test hook; nil uses "http://" + host
	nowFn        func() time.Time         // test hook; nil uses time.Now
}

// NewPoller returns a Poller with a default 3-second dial/read timeout.
func NewPoller(timeout time.Duration) *Poller {
	if timeout <= 0 {
		timeout = 3 * time.Second
	}
	return &Poller{Timeout: timeout}
}

// Poll queries endpoint (tcp://host:port or host:port) and returns a normalized Snapshot.
func (p *Poller) Poll(ctx context.Context, worker, endpoint string) (Snapshot, error) {
	addr := strings.TrimPrefix(strings.TrimSpace(endpoint), "tcp://")
	host, _, splitErr := net.SplitHostPort(addr)
	if splitErr != nil {
		host = strings.Trim(addr, "[]")
		addr = net.JoinHostPort(host, "4028")
	}

	start := time.Now()
	verRaw, verErr := p.call(ctx, addr, "version", "")
	if verErr != nil {
		// Whatsminer uses get_version on some firmware builds.
		verRaw, verErr = p.call(ctx, addr, "get_version", "")
		if verErr != nil {
			if p.isKnownVnish(host) {
				fallback := Snapshot{
					Worker:         worker,
					Endpoint:       "tcp://" + addr,
					Vendor:         "bitmain",
					Model:          "unknown",
					FirmwareFamily: "vnish",
					CapturedAt:     time.Now().UTC(),
				}
				if p.enrichVnish(ctx, host, &fallback) {
					return fallback, nil
				}
			}
			return Snapshot{}, fmt.Errorf("asicapi %s version: %w", addr, verErr)
		}
	}
	sumRaw, sumErr := p.call(ctx, addr, "summary", "")
	if sumErr != nil {
		if p.isKnownVnish(host) {
			fallback := Snapshot{
				Worker:         worker,
				Endpoint:       "tcp://" + addr,
				Vendor:         "bitmain",
				Model:          "unknown",
				FirmwareFamily: "vnish",
				CapturedAt:     time.Now().UTC(),
			}
			if p.enrichVnish(ctx, host, &fallback) {
				return fallback, nil
			}
		}
		return Snapshot{}, fmt.Errorf("asicapi %s summary: %w", addr, sumErr)
	}
	rtt := time.Since(start)

	snap := Snapshot{
		Worker:         worker,
		Endpoint:       "tcp://" + addr,
		Vendor:         "unknown",
		Model:          "unknown",
		FirmwareFamily: "unknown",
		RTT:            rtt,
		CapturedAt:     time.Now().UTC(),
	}

	parseVersion(verRaw, &snap)
	parseSummary(sumRaw, &snap)

	// Best-effort vendor-specific enrichment.
	// Generic cgminer 4.11.1 miners (e.g., Canaan Avalon Nano 3 / Q) don't always
	// include "avalon" in VERSION, so probe estats/stats when vendor is unknown.
	if snap.Vendor == "canaan" || snap.Vendor == "unknown" || strings.Contains(strings.ToLower(string(verRaw)), "avalon") {
		if estats, err := p.call(ctx, addr, "estats", ""); err == nil && looksLikeAvalonStats(estats) {
			ParseAvalonEstats(estats, &snap)
		} else if stats, err := p.call(ctx, addr, "stats", ""); err == nil && looksLikeAvalonStats(stats) {
			ParseAvalonEstats(stats, &snap)
		}
	}
	if snap.Vendor == "unknown" || snap.Vendor == "microbt" || strings.Contains(strings.ToLower(string(verRaw)), "whatsminer") || strings.Contains(strings.ToLower(string(verRaw)), "btminer") {
		if gv, err := p.call(ctx, addr, "get_version", ""); err == nil {
			ParseWhatsminerVersion(gv, &snap)
		}
		if snap.Vendor == "microbt" {
			if edevs, err := p.call(ctx, addr, "edevs", ""); err == nil {
				ParseWhatsminerEDevs(edevs, &snap)
			}
		}
	}
	if snap.HashrateHS == 0 {
		if devs, err := p.call(ctx, addr, "devs", ""); err == nil {
			parseSummary(devs, &snap)
		}
	}
	if poolsRaw, err := p.call(ctx, addr, "pools", ""); err == nil {
		parsePools(poolsRaw, &snap)
	}
	p.invalidateIfVersionChanged(host, strings.TrimSpace(string(verRaw)))
	if snap.Vendor == "bitmain" || snap.Vendor == "unknown" {
		p.enrichVnish(ctx, host, &snap)
	}
	return snap, nil
}

func parsePools(raw []byte, s *Snapshot) {
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		return
	}
	arr, ok := doc["POOLS"].([]any)
	if !ok {
		return
	}
	seen := make(map[string]struct{}, len(arr))
	for _, item := range arr {
		m, ok := item.(map[string]any)
		if !ok {
			continue
		}
		u := stringField(m, "URL", "url")
		if u == "" {
			continue
		}
		status := strings.ToLower(stringField(m, "Status", "status"))
		// Include Alive or active pools (or any pool if status is empty).
		if status != "" && status != "alive" && status != "active" && status != "enabled" {
			continue
		}
		if _, dup := seen[u]; !dup {
			seen[u] = struct{}{}
			s.PoolURLs = append(s.PoolURLs, u)
		}
	}
}

func (p *Poller) call(ctx context.Context, addr, command, parameter string) ([]byte, error) {
	d := &net.Dialer{Timeout: p.Timeout}
	conn, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, err
	}
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(p.Timeout))

	req := map[string]string{"command": command}
	if parameter != "" {
		req["parameter"] = parameter
	}
	payload, _ := json.Marshal(req)
	if _, err := conn.Write(payload); err != nil {
		return nil, err
	}
	raw, err := io.ReadAll(io.LimitReader(conn, 256*1024))
	if err != nil && !errors.Is(err, io.EOF) {
		return nil, err
	}
	// CGMiner terminates responses with a NUL byte.
	return bytes.TrimSpace(bytes.TrimRight(raw, "\x00")), nil
}

func parseVersion(raw []byte, s *Snapshot) {
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		return
	}
	// Check Whatsminer get_version shape { "Msg": { "fw_ver": ..., "model": ... } }
	if msg, ok := doc["Msg"].(map[string]any); ok && len(msg) > 0 {
		ParseWhatsminerVersion(raw, s)
		return
	}
	arr, ok := doc["VERSION"].([]any)
	if !ok || len(arr) == 0 {
		return
	}
	m, ok := arr[0].(map[string]any)
	if !ok {
		return
	}
	prod := stringField(m, "Type", "Model", "PROD")
	cgm := stringField(m, "CGMiner", "BMMiner", "Miner", "API")
	if prod != "" {
		s.Model = prod
	}
	low := strings.ToLower(prod + " " + cgm + " " + stringField(m, "LBM", "CompileTime"))
	switch {
	case strings.Contains(low, "avalon") || strings.Contains(low, "canaan"):
		s.Vendor = "canaan"
		s.FirmwareFamily = "avalon_stock"
		if s.Model == "unknown" || strings.EqualFold(s.Model, "avalon") {
			s.Model = normalizeAvalonModel(prod, "", cgm, "")
		}
	case strings.Contains(low, "whatsminer") || strings.Contains(low, "btminer"):
		s.Vendor = "microbt"
		s.FirmwareFamily = "whatsminer_stock"
	case strings.Contains(low, "bitaxe") || strings.Contains(low, "axeos"):
		s.Vendor = "bitaxe"
		s.FirmwareFamily = "bitaxe_axeos"
	case strings.Contains(low, "bosminer") || strings.Contains(low, "braiins"):
		s.Vendor = "bitmain"
		s.FirmwareFamily = "braiins_os"
	case strings.Contains(low, "vnish"):
		s.Vendor = "bitmain"
		s.FirmwareFamily = "vnish"
	case strings.Contains(low, "luxos"):
		s.Vendor = "bitmain"
		s.FirmwareFamily = "luxos"
	case strings.Contains(low, "antminer") || strings.Contains(low, "bmminer"):
		s.Vendor = "bitmain"
		s.FirmwareFamily = "bitmain_stock"
	}
	if cgm != "" {
		s.FirmwareString = cgm
	}
}

func parseSummary(raw []byte, s *Snapshot) {
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		return
	}
	for _, key := range []string{"SUMMARY", "DEVS"} {
		arr, ok := doc[key].([]any)
		if !ok || len(arr) == 0 {
			continue
		}
		var totalGHS float64
		for _, item := range arr {
			m, ok := item.(map[string]any)
			if !ok {
				continue
			}
			// Prefer 5s or 1m GHS if present, otherwise average.
			if ghs := floatField(m, "GHS 5s", "GHS 1m", "GHS av", "MHS 5s", "MHS av"); ghs > 0 {
				if hasKey(m, "GHS 5s", "GHS 1m", "GHS av") {
					totalGHS += ghs
				} else {
					totalGHS += ghs / 1000.0
				}
			}
			if w := floatField(m, "Power", "Power Rate", "Watt"); w > s.PowerWatts {
				s.PowerWatts = w
			}
			if t := floatField(m, "Temperature", "Chip Temp Max", "Temp Max"); t > s.TempMaxC {
				s.TempMaxC = t
			}
			if f := floatField(m, "Fan Speed In", "Fan Speed Out", "Fan1"); int(f) > s.FanRPM {
				s.FanRPM = int(f)
			}
			if a := floatField(m, "Accepted"); a > float64(s.Accepted) {
				s.Accepted = int64(a)
			}
			if r := floatField(m, "Rejected"); r > float64(s.Rejected) {
				s.Rejected = int64(r)
			}
		}
		if totalGHS > 0 && s.HashrateHS == 0 {
			s.HashrateHS = totalGHS * 1e9
		}
	}
}

func looksLikeAvalonStats(raw []byte) bool {
	low := strings.ToLower(string(raw))
	return strings.Contains(low, "avanano") ||
		strings.Contains(low, "avaq") ||
		strings.Contains(low, "avalon") ||
		strings.Contains(low, "mm id") ||
		strings.Contains(low, "ghsmm[") ||
		strings.Contains(low, "ghsspd[") ||
		strings.Contains(low, "core[a3")
}

func normalizeAvalonModel(rawModel, statID, ver, core string) string {
	combined := strings.ToLower(rawModel + " " + statID + " " + ver + " " + core)
	switch {
	case strings.Contains(combined, "nano3s") || strings.Contains(combined, "nano 3s"):
		return "Canaan Avalon Nano 3S"
	case strings.Contains(combined, "avanano") || strings.Contains(combined, "nano3") || strings.Contains(combined, "nano 3") || strings.Contains(combined, "a3198"):
		return "Canaan Avalon Nano 3"
	case strings.Contains(combined, "avaq") || strings.Contains(combined, "avalonq") || strings.Contains(combined, "avalon q") || strings.Contains(combined, "avalon-q"):
		return "Canaan Avalon Q"
	case strings.Contains(combined, "a16"):
		return "Canaan Avalon A16 XP"
	case strings.Contains(combined, "1566ha"):
		return "Canaan Avalon A1566HA"
	case strings.Contains(combined, "a15"):
		return "Canaan Avalon A15"
	case strings.TrimSpace(rawModel) != "":
		m := strings.TrimSpace(rawModel)
		if !strings.HasPrefix(strings.ToLower(m), "canaan ") {
			return "Canaan " + m
		}
		return m
	default:
		return "Canaan Avalon"
	}
}

// ParseAvalonEstats parses Canaan Avalon pipe-delimited MM ID0/estats strings embedded
// inside CGMiner JSON responses (Avalon Q, Nano 3, A15/A16).
func ParseAvalonEstats(raw []byte, s *Snapshot) {
	s.Vendor = "canaan"
	if s.FirmwareFamily == "unknown" {
		s.FirmwareFamily = "avalon_stock"
	}
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		return
	}
	stats, ok := doc["STATS"].([]any)
	if !ok {
		return
	}
	for _, entry := range stats {
		m, ok := entry.(map[string]any)
		if !ok {
			continue
		}
		statID := stringField(m, "ID", "Type")
		if statID != "" && s.Model == "unknown" {
			s.Model = normalizeAvalonModel("", statID, "", "")
		}
		for _, v := range m {
			str, ok := v.(string)
			if !ok || !strings.Contains(str, "[") {
				continue
			}
			kvRaw := ParseAvalonKV(str)
			kv := make(map[string]string, len(kvRaw))
			for k, val := range kvRaw {
				kv[strings.ToLower(k)] = val
			}
			ver := kv["ver"]
			core := kv["core"]
			rawModel := kv["model"]
			if rawModel != "" || statID != "" || ver != "" || core != "" {
				cand := normalizeAvalonModel(rawModel, statID, ver, core)
				if cand != "Canaan Avalon" || s.Model == "unknown" {
					s.Model = cand
				}
			}
			if ver != "" {
				s.FirmwareString = ver
			}
			if ghs := parseFirstFloat(kv["ghsspd"]); ghs > 0 {
				s.HashrateHS = ghs * 1e9
			} else if ghs := parseFirstFloat(kv["ghsavg"]); ghs > 0 && s.HashrateHS == 0 {
				s.HashrateHS = ghs * 1e9
			} else if ghs := parseFirstFloat(kv["ghsmm"]); ghs > 0 && s.HashrateHS == 0 {
				s.HashrateHS = ghs * 1e9
			} else if mhs := parseFirstFloat(kv["mhs av"]); mhs > 0 && s.HashrateHS == 0 {
				s.HashrateHS = mhs * 1e6
			}
			if t := parseFirstFloat(kv["mtmax"]); t > s.TempMaxC {
				s.TempMaxC = t
			} else if t := parseFirstFloat(kv["tmax"]); t > s.TempMaxC {
				s.TempMaxC = t
			} else if t := parseFirstFloat(kv["temp"]); t > s.TempMaxC {
				s.TempMaxC = t
			}
			if ps, ok := kv["ps"]; ok {
				fields := strings.Fields(ps)
				if len(fields) >= 5 {
					if w, err := strconv.ParseFloat(fields[4], 64); err == nil && w > s.PowerWatts {
						s.PowerWatts = w
					}
				}
			}
			if fan := parseFirstFloat(kv["fan1"]); int(fan) > s.FanRPM {
				s.FanRPM = int(fan)
			}
		}
	}
}

// ParseAvalonKV extracts KEY[VALUE] pairs from Avalon estats text (space or pipe delimited).
func ParseAvalonKV(text string) map[string]string {
	out := make(map[string]string)
	i := 0
	for i < len(text) {
		for i < len(text) && (text[i] == ' ' || text[i] == '|' || text[i] == '\t') {
			i++
		}
		keyStart := i
		for i < len(text) && text[i] != '[' && text[i] != ' ' && text[i] != '|' {
			i++
		}
		if i >= len(text) || text[i] != '[' {
			i++
			continue
		}
		key := text[keyStart:i]
		i++ // skip '['
		valStart := i
		for i < len(text) && text[i] != ']' {
			i++
		}
		val := text[valStart:i]
		if i < len(text) && text[i] == ']' {
			i++
		}
		if key != "" {
			out[key] = strings.TrimSpace(val)
		}
	}
	return out
}

// ParseWhatsminerVersion parses MicroBT Whatsminer :4028 get_version JSON replies.
func ParseWhatsminerVersion(raw []byte, s *Snapshot) {
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		return
	}
	msg, ok := doc["Msg"].(map[string]any)
	if !ok {
		return
	}
	s.Vendor = "microbt"
	if s.FirmwareFamily == "unknown" {
		s.FirmwareFamily = "whatsminer_stock"
	}
	if fw := stringField(msg, "fw_ver", "api_ver"); fw != "" {
		s.FirmwareString = fw
	}
	if model := stringField(msg, "model", "platform"); model != "" {
		s.Model = model
	}
}

// ParseWhatsminerEDevs parses MicroBT Whatsminer :4028 edevs JSON replies.
func ParseWhatsminerEDevs(raw []byte, s *Snapshot) {
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		return
	}
	arr, ok := doc["DEVS"].([]any)
	if !ok {
		return
	}
	s.Vendor = "microbt"
	var totalMHS float64
	for _, entry := range arr {
		m, ok := entry.(map[string]any)
		if !ok {
			continue
		}
		totalMHS += floatField(m, "MHS 5s", "MHS av")
		if t := floatField(m, "Temperature", "Chip Temp Max"); t > s.TempMaxC {
			s.TempMaxC = t
		}
		if f := floatField(m, "Fan Speed In", "Fan Speed Out"); int(f) > s.FanRPM {
			s.FanRPM = int(f)
		}
		if w := floatField(m, "Power"); w > s.PowerWatts {
			s.PowerWatts = w
		}
	}
	if totalMHS > 0 {
		s.HashrateHS = totalMHS * 1e6
	}
}

func stringField(m map[string]any, keys ...string) string {
	for _, k := range keys {
		if v, ok := m[k]; ok {
			if s := strings.TrimSpace(fmt.Sprint(v)); s != "" && s != "<nil>" {
				return s
			}
		}
	}
	return ""
}

func hasKey(m map[string]any, keys ...string) bool {
	for _, k := range keys {
		if _, ok := m[k]; ok {
			return true
		}
	}
	return false
}

func floatField(m map[string]any, keys ...string) float64 {
	for _, k := range keys {
		v, ok := m[k]
		if !ok {
			continue
		}
		switch x := v.(type) {
		case float64:
			return x
		case int:
			return float64(x)
		case string:
			if f, err := strconv.ParseFloat(strings.TrimSpace(x), 64); err == nil {
				return f
			}
		}
	}
	return 0
}

func parseFirstFloat(s string) float64 {
	fields := strings.Fields(s)
	if len(fields) == 0 {
		return 0
	}
	f, err := strconv.ParseFloat(fields[0], 64)
	if err != nil {
		return 0
	}
	return f
}
