// Package algo defines exact difficulty/work constants and rate formatting for
// Bitcoin SHA-256d and Zcash Equihash (200,9).
package algo

import (
	"fmt"
	"math"
	"math/big"
	"strings"
	"time"

	"github.com/NRGdigital/nrg-asic-proxy/internal/transport"
)

const (
	IDSHA256d      = "sha256d"
	IDEquihash2009 = "equihash-200-9"

	UnitKindHashes = "hashes"
	UnitKindSols   = "sols"

	btcDiff1Hex      = "00000000ffff0000000000000000000000000000000000000000000000000000"
	equihashDiff1Hex = "0007ffff00000000000000000000000000000000000000000000000000000000"
)

// Profile describes one ASIC mining algorithm's unit formatting and work constants.
type Profile struct {
	ID                    string         `json:"id"`
	DisplayName           string         `json:"display_name"`
	Coin                  transport.Coin `json:"coin"`
	UnitKind              string         `json:"unit_kind"`
	DefaultUnit           string         `json:"default_unit"`
	Diff1Hex              string         `json:"diff1_hex"`
	DefaultJobTTL         time.Duration  `json:"default_job_ttl"`
	MaxRetainedJobs       int            `json:"max_retained_jobs"`
	DefaultDiffMultiplier float64        `json:"default_diff_multiplier"`

	diff1Int     *big.Int
	diff1Float   *big.Float
	workPerDiff1 *big.Float
}

var (
	twoPow256Int *big.Int
	twoPow256Flt *big.Float
	profilesMap  map[string]Profile
)

func init() {
	twoPow256Int = new(big.Int).Lsh(big.NewInt(1), 256)
	twoPow256Flt = new(big.Float).SetPrec(256).SetInt(twoPow256Int)

	list := []Profile{
		{
			ID:                    IDSHA256d,
			DisplayName:           "SHA-256d",
			Coin:                  transport.CoinBTC,
			UnitKind:              UnitKindHashes,
			DefaultUnit:           "TH/s",
			Diff1Hex:              btcDiff1Hex,
			DefaultJobTTL:         120 * time.Second,
			MaxRetainedJobs:       8,
			DefaultDiffMultiplier: 1.0,
		},
		{
			ID:                    IDEquihash2009,
			DisplayName:           "Equihash (200,9)",
			Coin:                  transport.CoinZEC,
			UnitKind:              UnitKindSols,
			DefaultUnit:           "kSol/s",
			Diff1Hex:              equihashDiff1Hex,
			DefaultJobTTL:         150 * time.Second,
			MaxRetainedJobs:       8,
			DefaultDiffMultiplier: 1.0,
		},
	}

	profilesMap = make(map[string]Profile, len(list))
	for _, p := range list {
		d1, ok := new(big.Int).SetString(p.Diff1Hex, 16)
		if !ok || d1.Sign() <= 0 {
			panic("invalid diff1Hex for algo " + p.ID)
		}
		p.diff1Int = d1
		p.diff1Float = new(big.Float).SetPrec(256).SetInt(d1)
		p.workPerDiff1 = new(big.Float).SetPrec(256).Quo(twoPow256Flt, p.diff1Float)
		profilesMap[p.ID] = p
	}
}

// Get returns the Profile for id (defaulting to sha256d if unrecognized).
func Get(id string) Profile {
	norm := strings.ToLower(strings.TrimSpace(id))
	switch norm {
	case IDSHA256d, "sha256", "btc", "bitcoin":
		return profilesMap[IDSHA256d]
	case IDEquihash2009, "equihash", "equihash2009", "equihash200_9", "zec", "zcash":
		return profilesMap[IDEquihash2009]
	default:
		if p, ok := profilesMap[norm]; ok {
			return p
		}
		return profilesMap[IDSHA256d]
	}
}

// ForCoin returns the canonical algorithm Profile for a supported coin.
func ForCoin(coin transport.Coin) Profile {
	if strings.EqualFold(string(coin), string(transport.CoinZEC)) {
		return profilesMap[IDEquihash2009]
	}
	return profilesMap[IDSHA256d]
}

// NormalizeTargetHex validates and zero-pads a 256-bit hex target to 64 lowercase chars.
func NormalizeTargetHex(raw string) (string, bool) {
	s := strings.TrimSpace(raw)
	s = strings.TrimPrefix(s, "0x")
	s = strings.TrimPrefix(s, "0X")
	if len(s) == 0 || len(s) > 64 {
		return "", false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) {
			return "", false
		}
	}
	if len(s) < 64 {
		s = strings.Repeat("0", 64-len(s)) + s
	}
	return strings.ToLower(s), true
}

// TargetToDifficultyAndWork computes exact difficulty and expected integer work from a 64-hex target.
func TargetToDifficultyAndWork(p Profile, targetHex string) (float64, *big.Int, error) {
	if p.diff1Float == nil {
		p = Get(p.ID)
	}
	norm, ok := NormalizeTargetHex(targetHex)
	if !ok {
		return 0, nil, fmt.Errorf("invalid target hex %q", targetHex)
	}
	targetInt, ok := new(big.Int).SetString(norm, 16)
	if !ok || targetInt.Sign() <= 0 {
		return 0, nil, fmt.Errorf("non-positive target %q", targetHex)
	}
	denom := new(big.Int).Add(targetInt, big.NewInt(1))
	work := new(big.Int).Div(twoPow256Int, denom)

	diffFlt := new(big.Float).SetPrec(256).Quo(p.diff1Float, new(big.Float).SetPrec(256).SetInt(targetInt))
	diff, _ := diffFlt.Float64()
	if math.IsNaN(diff) || math.IsInf(diff, 0) || diff < 0 {
		diff = 0
	}
	return diff, work, nil
}

// DifficultyToWork converts scalar pool difficulty into expected integer hashes or solutions.
func DifficultyToWork(p Profile, diff, multiplier float64) *big.Int {
	if p.workPerDiff1 == nil {
		p = Get(p.ID)
	}
	if diff <= 0 || math.IsNaN(diff) || math.IsInf(diff, 0) {
		return big.NewInt(0)
	}
	if multiplier <= 0 || math.IsNaN(multiplier) || math.IsInf(multiplier, 0) {
		multiplier = p.DefaultDiffMultiplier
	}
	if multiplier <= 0 {
		multiplier = 1.0
	}
	df := new(big.Float).SetPrec(256).SetFloat64(diff * multiplier)
	wf := new(big.Float).SetPrec(256).Mul(df, p.workPerDiff1)
	work, _ := wf.Int(nil)
	if work == nil || work.Sign() < 0 {
		return big.NewInt(0)
	}
	return work
}

// FormatRate formats H/s or Sol/s using the algorithm's unit family.
func FormatRate(p Profile, hs float64) string {
	if hs <= 0 || math.IsNaN(hs) || math.IsInf(hs, 0) {
		if p.UnitKind == UnitKindSols {
			return "0 Sol/s"
		}
		return "0 H/s"
	}
	var units []string
	if p.UnitKind == UnitKindSols {
		units = []string{"Sol/s", "kSol/s", "MSol/s", "GSol/s", "TSol/s"}
	} else {
		units = []string{"H/s", "kH/s", "MH/s", "GH/s", "TH/s", "PH/s", "EH/s"}
	}
	idx := int(math.Floor(math.Log10(hs) / 3.0))
	if idx < 0 {
		idx = 0
	}
	if idx >= len(units) {
		idx = len(units) - 1
	}
	return fmt.Sprintf("%.2f %s", hs/math.Pow(1000, float64(idx)), units[idx])
}

// FormatEfficiency formats hashes-per-watt or sols-per-watt in the natural unit.
func FormatEfficiency(p Profile, hPerW float64) string {
	if hPerW <= 0 || math.IsNaN(hPerW) || math.IsInf(hPerW, 0) {
		return "—"
	}
	if p.UnitKind == UnitKindSols {
		if hPerW >= 1e3 {
			return fmt.Sprintf("%.3f kSol/W", hPerW/1e3)
		}
		return fmt.Sprintf("%.3f Sol/W", hPerW)
	}
	switch {
	case hPerW >= 1e12:
		return fmt.Sprintf("%.3f TH/W", hPerW/1e12)
	case hPerW >= 1e9:
		return fmt.Sprintf("%.3f GH/W", hPerW/1e9)
	case hPerW >= 1e6:
		return fmt.Sprintf("%.3f MH/W", hPerW/1e6)
	case hPerW >= 1e3:
		return fmt.Sprintf("%.3f kH/W", hPerW/1e3)
	default:
		return fmt.Sprintf("%.2f H/W", hPerW)
	}
}

// FormatJoulesPerTH formats energy efficiency in J/TH given watts and hashrate in H/s.
func FormatJoulesPerTH(watts, hs float64) string {
	if watts <= 0 || hs <= 0 || math.IsNaN(watts) || math.IsNaN(hs) {
		return "—"
	}
	ths := hs / 1e12
	if ths <= 0 {
		return "—"
	}
	return fmt.Sprintf("%.2f J/TH", watts/ths)
}
