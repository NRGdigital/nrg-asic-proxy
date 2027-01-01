package audit

import (
	"math"
	"net"
	"regexp"
	"sort"
	"strings"

	"github.com/NRGdigital/nrg-asic-proxy/internal/sv1"
)

// CanonicalModelName normalizes known hardware model aliases to canonical catalog names.
func CanonicalModelName(model string) string {
	trimmed := strings.TrimSpace(model)
	if trimmed == "" {
		return "unknown"
	}
	switch strings.ToLower(trimmed) {
	case "avalon q":
		return "Canaan Avalon Q"
	case "avalon nano 3":
		return "Canaan Avalon Nano 3"
	case "bitaxe gamma 601":
		return "Bitaxe Gamma"
	default:
		return trimmed
	}
}

// One accumulator per physical API endpoint, even if a miner changes logins.
// With no endpoint, use the canonical worker. Neither key leaves the process.
type deviceRate struct {
	sum     float64
	samples int64
}

func endpointHost(endpoint string) string {
	addr := strings.TrimPrefix(strings.TrimSpace(endpoint), "tcp://")
	if host, _, err := net.SplitHostPort(addr); err == nil {
		return host
	}
	return strings.Trim(addr, "[]")
}

func (a *Aggregator) recordRateLocked(ws *WorkerStats, endpoint string, hs float64) {
	a.apiActive = true
	if hs <= 0 || math.IsNaN(hs) || math.IsInf(hs, 0) {
		return
	}
	key := strings.TrimPrefix(strings.TrimSpace(endpoint), "tcp://")
	if key == "" && ws != nil {
		key = ws.rateKey
		if key == "" {
			key = "worker:" + ws.Worker
		}
	}
	if ws != nil {
		// Promote worker-only history when a subsequent poll identifies its endpoint.
		if strings.HasPrefix(ws.rateKey, "worker:") && ws.rateKey != key {
			prev, current := a.deviceRates[ws.rateKey], a.deviceRates[key]
			current.sum += prev.sum
			current.samples += prev.samples
			a.deviceRates[key] = current
			delete(a.deviceRates, ws.rateKey)
		}
		ws.rateKey = key
	}
	s := a.deviceRates[key]
	s.sum += hs
	s.samples++
	a.deviceRates[key] = s
	a.asicSamples++
	a.asicReportedLast = hs
}

// The proxy numerator covers the route's whole audit, not its rolling live
// window. Sum each device's mean over that audit, independent of poll cadence.
// A known gap in coverage must not produce a fleet-vs-subset fee verdict.
func (a *Aggregator) fleetRateLocked() *float64 {
	if a.asicSamples == 0 {
		return nil
	}
	if _, anonymous := a.deviceRates[""]; anonymous && (len(a.deviceRates) > 1 || len(a.workers) > 1) {
		return nil
	}
	covered := make(map[string]bool)
	keys := make([]string, 0, len(a.deviceRates))
	for key := range a.deviceRates {
		keys = append(keys, key)
		if host := endpointHost(key); host != "" {
			covered[host] = true
		}
	}
	for _, w := range a.workers {
		if len(a.workers) > 1 && w.acceptedWork.Sign() > 0 && w.rateKey == "" && !covered[w.RemoteIP] {
			return nil
		}
	}
	sort.Strings(keys)
	var total float64
	for _, key := range keys {
		s := a.deviceRates[key]
		total += s.sum / float64(s.samples)
	}
	return &total
}

// Only expose hardware labels, product/version strings and stock build dates.
// Miners can append arbitrary login, address and network data to subscribe.
var (
	modelLabel   = regexp.MustCompile(`(?i)^(?:(?:Antminer|Whatsminer|Innosilicon|Goldshell)(?: [a-z][a-z0-9+]{1,8})?(?: (?:XP|Pro\+?|Hyd|Max|Imm)){0,2}|(?:Canaan )?Avalon(?: (?:Q|Nano 3S?|A[0-9]{2,4}[A-Z]{0,2}(?: XP)?))?|Bitaxe(?: Gamma| Supra| Ultra| Hex)?|NerdQAxe\+\+)$`)
	versionLabel = regexp.MustCompile(`(?i)^(?:(?:bmminer|cgminer|btminer|bosminer|vnish|luxos|axeos|nano3s?)[ /-])?v?[0-9]{1,10}(?:\.[0-9]{1,8}){0,2}(?:\.rel|[-_][a-f0-9]{1,8}){0,2}$`)
	buildDate    = regexp.MustCompile(`^(?:Mon|Tue|Wed|Thu|Fri|Sat|Sun) [A-Z][a-z]{2} +[0-9]{1,2} [0-9]{2}:[0-9]{2}:[0-9]{2} [A-Z]{2,5} [0-9]{4}$`)
)

func safeVersion(s string) string {
	s = strings.TrimSpace(s)
	if versionLabel.MatchString(s) || buildDate.MatchString(s) {
		return s
	}
	return ""
}

func workerHardware(w *WorkerStats) ReceiptASIC {
	fp := sv1.ParseUserAgent(w.UserAgent)
	model, source := strings.TrimSpace(w.ASICModel), w.DetectSource
	if !modelLabel.MatchString(model) || (model == "Antminer" && strings.HasPrefix(fp.Model, "Antminer ")) {
		model, source = fp.Model, "user_agent"
	}
	if model == "unknown" {
		source = "unknown"
	} else if source != "asic_api" {
		source = "user_agent"
	}
	vendor := w.vendor
	if vendor == "" {
		vendor = sv1.ParseUserAgent(model).Vendor
		if vendor == "unknown" {
			vendor = fp.Vendor
		}
	}
	family := normalizeFirmwareFamily(vendor, w.Firmware)
	if family == "unknown" {
		family = fp.FirmwareFamily
	}
	ua := safeVersion(w.UserAgent)
	fw := safeVersion(w.FirmwareString)
	if ua == "" {
		// Preserve a recognized miner/version prefix without arbitrary trailers.
		if first, _, _ := strings.Cut(w.UserAgent, " "); strings.Contains(first, "/") {
			ua = safeVersion(first)
		}
	}
	if product, ver, _ := strings.Cut(strings.TrimSpace(w.UserAgent), "/"); model != "unknown" && strings.EqualFold(product, model) {
		ua = model
		if v := safeVersion(ver); v != "" {
			ua += "/" + v
			if fw == "" {
				fw = v
			}
		}
	}
	if fw == "" {
		if _, ver, ok := strings.Cut(ua, "/"); ok {
			fw = safeVersion(ver)
		}
	}
	return ReceiptASIC{Model: model, ModelSource: source, Vendor: vendor, FirmwareFamily: family, FirmwareString: fw, UserAgent: ua}
}

// Pick the most frequent known value, with stable tie breaking independent
// of map order and polling frequency.
func dominant(counts map[string]int) string {
	best := ""
	for s, n := range counts {
		if n > counts[best] || (n == counts[best] && s < best) {
			best = s
		}
	}
	return best
}

func (a *Aggregator) receiptHardwareLocked(p ReceiptParams) ReceiptASIC {
	counts := make(map[string]int)
	var rows []ReceiptASIC
	for _, w := range a.workers {
		if a.connectedSess > 0 && !w.connected {
			continue
		}
		hw := workerHardware(w)
		rows = append(rows, hw)
		if hw.Model != "unknown" {
			counts[hw.Model]++
		}
	}
	model := nonEmpty(dominant(counts), "unknown")
	if p.ModelOverride != "" {
		model = p.ModelOverride
	}
	// Restrict all metadata to the winning model, then to its firmware.
	pick := func(value func(ReceiptASIC) string) string {
		votes := make(map[string]int)
		for _, row := range rows {
			if row.Model == model {
				if s := value(row); s != "" && s != "unknown" {
					votes[s]++
				}
			}
		}
		return dominant(votes)
	}
	hw := ReceiptASIC{Model: model, NameplateHS: p.NameplateHS}
	if len(counts) > 1 {
		hw.ModelCounts = counts
	}
	hw.ModelSource = nonEmpty(pick(func(r ReceiptASIC) string { return r.ModelSource }), "unknown")
	if p.ModelOverride != "" {
		hw.ModelSource = "cli"
	}
	hw.Vendor = nonEmpty(p.VendorOverride, nonEmpty(pick(func(r ReceiptASIC) string { return r.Vendor }), "unknown"))
	hw.FirmwareFamily = normalizeFirmwareFamily(hw.Vendor, nonEmpty(p.FirmwareFamily, pick(func(r ReceiptASIC) string { return r.FirmwareFamily })))
	hw.FirmwareString = nonEmpty(safeVersion(p.FirmwareString), pick(func(r ReceiptASIC) string {
		if r.FirmwareFamily == hw.FirmwareFamily {
			return r.FirmwareString
		}
		return ""
	}))
	hw.UserAgent = pick(func(r ReceiptASIC) string {
		if r.FirmwareFamily == hw.FirmwareFamily {
			return r.UserAgent
		}
		return ""
	})
	if p.UserAgent != "" {
		hw.UserAgent = workerHardware(&WorkerStats{ASICModel: model, UserAgent: p.UserAgent}).UserAgent
	}
	return hw
}
