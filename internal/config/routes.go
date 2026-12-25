package config

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/NRGdigital/nrg-asic-proxy/internal/algo"
	"github.com/NRGdigital/nrg-asic-proxy/internal/transport"
)

// UpstreamPoolConfig defines one upstream Stratum pool in a route's split schedule.
type UpstreamPoolConfig struct {
	ID              string  `json:"id"`
	Label           string  `json:"label"`
	URL             string  `json:"url"`
	WeightPct       float64 `json:"weight_pct"`
	FailoverOnly    bool    `json:"failover_only,omitempty"`
	Enabled         bool    `json:"enabled"`
	Wallet          string  `json:"wallet,omitempty"`
	AuthUser        string  `json:"auth_user,omitempty"`
	IdentityMode    string  `json:"identity_mode,omitempty"` // "adopt" (default) | "override"
	AccountOverride string  `json:"account_override,omitempty"`
	TLSInsecure     bool    `json:"tls_insecure,omitempty"`

	// Derived fields populated by NormalizeRouteConfig.
	Host         string `json:"-"`
	Port         int    `json:"-"`
	TLS          bool   `json:"-"`
	Protocol     string `json:"-"` // "sv1" | "sv2"
	AuthorityKey string `json:"-"`
	Slug         string `json:"-"`
}

// RouteConfig defines one coin listener and its single upstream pool in Open Core.
// Multi-pool splitting and per-miner routing rules are available in NRG ASIC Proxy Pro.
type RouteConfig struct {
	ID             string               `json:"id"`
	Coin           string               `json:"coin"` // "BTC" | "ZEC"
	Algorithm      string               `json:"algorithm"`
	ListenAddr     string               `json:"listen"`
	ListenPort     int                  `json:"-"`
	UpstreamMode   string               `json:"upstream_mode"`           // "passthrough" | "aggregate"
	SV2Channel     string               `json:"sv2_channel"`             // "per-asic" | "aggregate"
	IdentityMode   string               `json:"identity_mode,omitempty"` // "adopt" (default) | "override"
	SplitWindowSec int                  `json:"split_window_sec,omitempty"`
	Upstreams      []UpstreamPoolConfig `json:"upstreams"`
}

// RoutesFile persists multi-coin routes, live pool split weights, and optional ASIC :4028 endpoints to proxy-routes.json.
type RoutesFile struct {
	Version   int               `json:"version"`
	UpdatedAt int64             `json:"updated_at"`
	Routes    []RouteConfig     `json:"routes"`
	ASICAPIs  map[string]string `json:"asic_apis,omitempty"`
}

// LoadRoutesFile reads and parses a RoutesFile from path.
func LoadRoutesFile(path string) (*RoutesFile, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var rf RoutesFile
	if err := json.Unmarshal(data, &rf); err != nil {
		return nil, err
	}
	return &rf, nil
}

// SaveRoutesFile writes rf atomically to path using a temp file and rename.
func SaveRoutesFile(path string, rf RoutesFile) error {
	if rf.Version <= 0 {
		rf.Version = 1
	}
	rf.UpdatedAt = time.Now().UTC().Unix()
	if dir := filepath.Dir(path); dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return err
		}
	}
	data, err := json.MarshalIndent(rf, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o644); err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}

// NormalizeRouteConfig validates and fills derived fields for a RouteConfig.
func NormalizeRouteConfig(rc RouteConfig, defaultTLSInsecure bool) (RouteConfig, error) {
	coin := strings.ToUpper(strings.TrimSpace(rc.Coin))
	switch coin {
	case string(transport.CoinBTC):
		rc.Coin = string(transport.CoinBTC)
		rc.Algorithm = algo.IDSHA256d
	case string(transport.CoinZEC):
		rc.Coin = string(transport.CoinZEC)
		rc.Algorithm = algo.IDEquihash2009
	default:
		return RouteConfig{}, fmt.Errorf("invalid route coin %q: expected BTC or ZEC", rc.Coin)
	}

	rc.ListenAddr = strings.TrimSpace(rc.ListenAddr)
	if rc.ListenAddr == "" {
		if rc.Coin == string(transport.CoinZEC) {
			rc.ListenAddr = DefaultZECListen
		} else {
			rc.ListenAddr = DefaultBTCListen
		}
	}
	_, lp, err := net.SplitHostPort(rc.ListenAddr)
	if err != nil {
		return RouteConfig{}, fmt.Errorf("invalid route listen %q: %w", rc.ListenAddr, err)
	}
	port, err := strconv.Atoi(lp)
	if err != nil || port < 1 || port > 65535 {
		return RouteConfig{}, fmt.Errorf("invalid route listen port %q", lp)
	}
	rc.ListenPort = port

	if len(rc.Upstreams) == 0 {
		return RouteConfig{}, errors.New("route must define one upstream pool")
	}
	if len(rc.Upstreams) > 1 {
		return RouteConfig{}, errors.New("open-core routes support a single upstream pool (multi-pool splitting is available in NRG ASIC Proxy Pro)")
	}

	routeIDMode := strings.ToLower(strings.TrimSpace(rc.IdentityMode))
	if routeIDMode == "" {
		routeIDMode = "adopt"
	}
	if routeIDMode != "adopt" && routeIDMode != "override" {
		return RouteConfig{}, fmt.Errorf("invalid identity_mode %q: expected adopt or override", rc.IdentityMode)
	}
	rc.IdentityMode = routeIDMode

	legacyDefaultAccount := strings.TrimSpace(rc.Upstreams[0].AuthUser)
	if legacyDefaultAccount == "" {
		legacyDefaultAccount = strings.TrimSpace(rc.Upstreams[0].Wallet)
	}

	seenIDs := make(map[string]struct{}, len(rc.Upstreams))
	for i := range rc.Upstreams {
		up := &rc.Upstreams[i]
		ep, err := ParseUpstreamURL(up.URL)
		if err != nil {
			return RouteConfig{}, fmt.Errorf("upstream[%d] %q: %w", i, up.URL, err)
		}
		if rc.Coin == string(transport.CoinZEC) && ep.Protocol == "sv2" {
			return RouteConfig{}, errors.New("zcash SV2 is not supported in v0.1 (transport hook reserved)")
		}
		up.URL = ep.Normalized
		up.Host = ep.Host
		up.Port = ep.Port
		up.TLS = ep.TLS
		up.Protocol = ep.Protocol
		up.AuthorityKey = ep.AuthorityKey
		up.Slug = PoolSlug(ep.Host, ep.Protocol)
		if defaultTLSInsecure {
			up.TLSInsecure = true
		}
		up.Wallet = strings.TrimSpace(up.Wallet)
		up.AuthUser = strings.TrimSpace(up.AuthUser)
		up.IdentityMode = strings.ToLower(strings.TrimSpace(up.IdentityMode))
		up.AccountOverride = strings.TrimSpace(up.AccountOverride)
		if up.IdentityMode == "" {
			if up.AccountOverride != "" {
				up.IdentityMode = "override"
			} else if routeIDMode == "override" {
				// Backward-compatible migration from legacy route-level override.
				up.IdentityMode = "override"
				if up.AuthUser != "" {
					up.AccountOverride = up.AuthUser
				} else if up.Wallet != "" {
					up.AccountOverride = up.Wallet
				} else {
					up.AccountOverride = legacyDefaultAccount
				}
			} else {
				up.IdentityMode = "adopt"
			}
		}
		if up.IdentityMode != "adopt" && up.IdentityMode != "override" {
			return RouteConfig{}, fmt.Errorf("upstream[%d] invalid identity_mode %q: expected adopt or override", i, up.IdentityMode)
		}
		if up.IdentityMode == "override" {
			if up.AccountOverride == "" {
				if up.AuthUser != "" {
					up.AccountOverride = up.AuthUser
				} else if up.Wallet != "" {
					up.AccountOverride = up.Wallet
				}
			}
		} else {
			up.AccountOverride = ""
		}
		up.Label = strings.TrimSpace(up.Label)
		if up.Label == "" {
			up.Label = PoolDisplayLabel(ep.Host)
		}
		up.ID = strings.TrimSpace(up.ID)
		if up.ID == "" {
			up.ID = fmt.Sprintf("pool-%d", i+1)
		}
		// Pool IDs identify live sessions, even when endpoints or slugs coincide.
		baseID := up.ID
		for n := i + 1; ; n++ {
			if _, dup := seenIDs[up.ID]; !dup {
				break
			}
			up.ID = fmt.Sprintf("%s-%d", baseID, n)
		}
		seenIDs[up.ID] = struct{}{}
		if up.WeightPct < 0 {
			up.WeightPct = 0
		}
	}

	rc.Upstreams[0].Enabled = true
	rc.Upstreams[0].FailoverOnly = false
	rc.Upstreams[0].WeightPct = 100

	primaryHost := rc.Upstreams[0].Host
	rc.UpstreamMode = ResolveUpstreamMode(primaryHost, rc.UpstreamMode)
	if rc.UpstreamMode != "passthrough" && rc.UpstreamMode != "aggregate" {
		return RouteConfig{}, fmt.Errorf("invalid upstream_mode %q: expected auto, passthrough, or aggregate", rc.UpstreamMode)
	}

	sv2Ch := strings.ToLower(strings.TrimSpace(rc.SV2Channel))
	if sv2Ch == "" {
		sv2Ch = "per-asic"
	}
	if sv2Ch != "per-asic" && sv2Ch != "aggregate" {
		return RouteConfig{}, fmt.Errorf("invalid sv2_channel %q: expected per-asic or aggregate", rc.SV2Channel)
	}
	rc.SV2Channel = sv2Ch

	rc.ID = strings.TrimSpace(rc.ID)
	if rc.ID == "" {
		if rc.Coin == string(transport.CoinZEC) {
			rc.ID = "zec-equihash"
		} else {
			rc.ID = "btc-sha256d"
		}
	}
	return rc, nil
}
