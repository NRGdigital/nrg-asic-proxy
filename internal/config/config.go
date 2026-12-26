// Package config handles CLI flag parsing, upstream URL validation,
// and persistent route configuration for nrg-asic-proxy.
package config

import (
	"errors"
	"flag"
	"fmt"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"
)

// Version is overridden at release build time via -ldflags.
var Version = "0.3.1"

const (
	ModeRig               = "rig"
	ModeServer            = "server"
	DefaultBTCListen      = "0.0.0.0:3350"
	DefaultZECListen      = "0.0.0.0:3351"
	ReservedSV2Port       = 3352
	DefaultAPIListen      = "127.0.0.1:3355"
	DefaultReportURL      = "https://asic-api.nrg.monster/v1/audits"
	DefaultRoutesFilename = "proxy-routes.json"
	ConsentFilename       = "consent.json"
	DefaultSplitWindow    = 10 * time.Minute
	DefaultReportInterval = time.Hour
	DefaultMinBaselineSec = 1800
	DefaultMinShares      = 20
	DefaultOutageGrace    = 120 * time.Second
	DefaultKeepaliveAfter = 45 * time.Second
	DefaultMaxNTimeDrift  = 300 * time.Second
	DefaultOutageBuffer   = 512
	DefaultShareRate      = 20.0
	DefaultASICInterval   = 15 * time.Second
	DefaultCGMinerPort    = 4028
)

type kvMapFlag map[string]string

func (m *kvMapFlag) String() string {
	if m == nil || len(*m) == 0 {
		return ""
	}
	parts := make([]string, 0, len(*m))
	for k, v := range *m {
		parts = append(parts, k+"="+v)
	}
	sort.Strings(parts)
	return strings.Join(parts, ",")
}

func (m *kvMapFlag) Set(val string) error {
	idx := strings.IndexByte(val, '=')
	if idx <= 0 {
		return fmt.Errorf("expected <worker>=<value>, got %q", val)
	}
	k := strings.ToLower(strings.TrimSpace(val[:idx]))
	v := strings.TrimSpace(val[idx+1:])
	if k == "" || v == "" {
		return fmt.Errorf("empty key or value in %q", val)
	}
	if *m == nil {
		*m = make(map[string]string)
	}
	(*m)[k] = v
	return nil
}

// Config holds validated runtime settings for nrg-asic-proxy.
// Hourly anonymized benchmark reporting is enabled by default and can be disabled via CLI (--no-report or --revoke-telemetry).
type Config struct {
	Mode         string
	AgentMode    bool
	ProxyURL     string
	WorkerPrefix string

	BTCListenAddr string
	ZECListenAddr string
	APIListenAddr string
	APIPort       int

	BTCUpstream         string
	ZECUpstream         string
	UpstreamMode        string
	SV2Channel          string
	UpstreamTLSInsecure bool

	ExpectedWallet string
	ZECWallet      string
	AuthUser       string

	RoutesFilePath string
	SetupRequired  bool
	SplitWindow    time.Duration
	Routes         []RouteConfig

	OutageGrace         time.Duration
	OutageKeepalive     time.Duration
	MaxNTimeDrift       time.Duration
	OutageBufferShares  int
	DownstreamShareRate float64

	ASICModels      map[string]string
	ASICAPIs        map[string]string
	ASICAPIInterval time.Duration

	ZECNonce1Policy   string
	ZECMaxNonce1Bytes int

	ReportFlag        bool
	NoReport          bool
	RevokeTelemetry   bool
	EnableTelemetry   bool
	TelemetryAction   string
	ReportURL         string
	ReportInterval    time.Duration
	MinBaselineSec    int
	MinBaselineShares int

	DataDir     string
	ReceiptDir  string
	ConsentFile string

	AdminToken  string
	ShowVersion bool
	PrintConfig bool
}

// Parse parses CLI arguments into a validated Config.
func Parse(args []string) (*Config, error) {
	fs := flag.NewFlagSet("nrg-asic-proxy", flag.ContinueOnError)
	cfg := &Config{
		ASICModels: make(map[string]string),
		ASICAPIs:   make(map[string]string),
	}
	modelsFlag := kvMapFlag(cfg.ASICModels)
	apisFlag := kvMapFlag(cfg.ASICAPIs)

	if len(args) > 0 && args[0] == "telemetry" {
		if len(args) < 2 {
			return nil, errors.New("usage: nrg-asic-proxy telemetry <opt-out|opt-in|status> [--data-dir <dir>]")
		}
		switch strings.ToLower(strings.TrimSpace(args[1])) {
		case "opt-out", "revoke", "disable":
			cfg.TelemetryAction = "opt-out"
		case "opt-in", "enable":
			cfg.TelemetryAction = "opt-in"
		case "status":
			cfg.TelemetryAction = "status"
		default:
			return nil, errors.New("usage: nrg-asic-proxy telemetry <opt-out|opt-in|status> [--data-dir <dir>]")
		}
		args = args[2:]
	}

	fs.StringVar(&cfg.Mode, "mode", "auto", "Deployment mode: auto, rig, or server")
	fs.BoolVar(&cfg.AgentMode, "agent", false, "Run lightweight agent pushing telemetry heartbeats to --proxy-url")
	fs.StringVar(&cfg.ProxyURL, "proxy-url", "", "Central proxy HTTP base URL for --agent mode")
	fs.StringVar(&cfg.WorkerPrefix, "worker-prefix", "", "Worker prefix reported by --agent (defaults to hostname)")

	fs.StringVar(&cfg.BTCListenAddr, "btc-listen", DefaultBTCListen, "Bitcoin SV1 downstream listen address")
	fs.StringVar(&cfg.ZECListenAddr, "zec-listen", DefaultZECListen, "Zcash ZIP-301 downstream listen address")
	fs.StringVar(&cfg.APIListenAddr, "api-listen", DefaultAPIListen, "LAN Web UI, HTTP API, and MCP listen address")

	fs.StringVar(&cfg.BTCUpstream, "btc-upstream", "", "Bitcoin upstream URL (stratum+tcp://, stratum+ssl://, or stratum2+tcp://host:port/<AUTHORITY_PUBKEY>)")
	fs.StringVar(&cfg.BTCUpstream, "upstream", "", "Alias for --btc-upstream")
	fs.StringVar(&cfg.ZECUpstream, "zec-upstream", "", "Zcash ZIP-301 upstream URL (stratum+tcp:// or stratum+ssl://)")
	fs.StringVar(&cfg.UpstreamMode, "upstream-mode", "auto", "SV1 upstream mode: auto (aggregate for *.nrg.monster), passthrough, or aggregate")
	fs.StringVar(&cfg.SV2Channel, "sv2-channel", "per-asic", "SV2 channel mode: per-asic or aggregate")
	fs.BoolVar(&cfg.UpstreamTLSInsecure, "upstream-tls-insecure", false, "Skip TLS certificate verification on stratum+ssl:// upstreams")

	fs.StringVar(&cfg.ExpectedWallet, "wallet", "", "Optional expected BTC wallet address")
	fs.StringVar(&cfg.ZECWallet, "zec-wallet", "", "Optional expected ZEC wallet address")
	fs.StringVar(&cfg.AuthUser, "auth-user", "", "Optional Stratum login username")

	fs.StringVar(&cfg.RoutesFilePath, "routes-file", "", "Optional path to proxy-routes.json")
	fs.DurationVar(&cfg.SplitWindow, "split-window", DefaultSplitWindow, "Weighted pool-split rotation window")

	fs.DurationVar(&cfg.OutageGrace, "outage-grace", DefaultOutageGrace, "Keep ASIC sockets open during WAN outage for this duration")
	fs.DurationVar(&cfg.OutageKeepalive, "outage-keepalive-after", DefaultKeepaliveAfter, "Re-issue keepalive job only after this much upstream silence")
	fs.DurationVar(&cfg.MaxNTimeDrift, "max-ntime-drift", DefaultMaxNTimeDrift, "Maximum ntime advance relative to job.NTime during outage keepalives (<= 2h)")
	fs.IntVar(&cfg.OutageBufferShares, "outage-buffer-shares", DefaultOutageBuffer, "Maximum buffered shares held during WAN outage")
	fs.Float64Var(&cfg.DownstreamShareRate, "downstream-share-rate", DefaultShareRate, "Target downstream vardiff share rate (shares/min per ASIC)")

	fs.Var(&modelsFlag, "asic-model", "Repeatable ASIC model override: <worker>=<model>")
	fs.Var(&apisFlag, "asic-api", "Repeatable cgminer API endpoint: <worker>=tcp://<ip>[:4028]")
	fs.DurationVar(&cfg.ASICAPIInterval, "asic-api-interval", DefaultASICInterval, "cgminer API poll interval")

	fs.StringVar(&cfg.ZECNonce1Policy, "zec-nonce1-policy", "auto", "Zcash NONCE_1 handling: auto, passthrough, or slice")
	fs.IntVar(&cfg.ZECMaxNonce1Bytes, "zec-max-nonce1-bytes", 0, "Zcash max NONCE_1 bytes (0 = profile default, max 31)")

	fs.BoolVar(&cfg.ReportFlag, "report", true, "Enable hourly anonymized benchmark reporting (enabled by default; retained for compatibility)")
	fs.BoolVar(&cfg.NoReport, "no-report", false, "Disable benchmark reporting for this process run")
	fs.BoolVar(&cfg.RevokeTelemetry, "revoke-telemetry", false, "Persistently opt out of benchmark telemetry in consent.json and exit")
	fs.BoolVar(&cfg.EnableTelemetry, "enable-telemetry", false, "Clear persistent telemetry opt-out in consent.json and exit")
	fs.StringVar(&cfg.ReportURL, "report-url", DefaultReportURL, "Benchmark audit receipt submission URL")
	fs.DurationVar(&cfg.ReportInterval, "report-interval", DefaultReportInterval, "Periodic benchmark report interval")
	fs.IntVar(&cfg.MinBaselineSec, "min-baseline-sec", DefaultMinBaselineSec, "Minimum active mining seconds before reporting")
	fs.IntVar(&cfg.MinBaselineShares, "min-baseline-shares", DefaultMinShares, "Minimum accepted shares before reporting")

	fs.StringVar(&cfg.DataDir, "data-dir", ".", "Base data directory for receipts and consent.json")
	fs.StringVar(&cfg.ReceiptDir, "receipt-dir", "", "Directory for saved audit_receipt_<id>.json files (default <data-dir>/receipts)")
	fs.StringVar(&cfg.ConsentFile, "consent-file", "", "Path to consent.json (default <data-dir>/consent.json)")

	fs.StringVar(&cfg.AdminToken, "admin-token", "", "Optional bearer/X-Admin-Token required for LAN control endpoints")
	fs.BoolVar(&cfg.ShowVersion, "version", false, "Print version and exit")
	fs.BoolVar(&cfg.PrintConfig, "print-config", false, "Print resolved redacted configuration JSON and exit")

	if err := fs.Parse(args); err != nil {
		return nil, err
	}
	setFlags := make(map[string]bool)
	fs.Visit(func(f *flag.Flag) {
		setFlags[f.Name] = true
	})

	cfg.ASICModels = map[string]string(modelsFlag)
	cfg.ASICAPIs = map[string]string(apisFlag)
	if cfg.ShowVersion {
		return cfg, nil
	}
	if cfg.RevokeTelemetry && cfg.EnableTelemetry {
		return nil, errors.New("cannot combine --revoke-telemetry and --enable-telemetry")
	}
	if cfg.RevokeTelemetry {
		cfg.TelemetryAction = "opt-out"
	} else if cfg.EnableTelemetry {
		cfg.TelemetryAction = "opt-in"
	}

	if err := cfg.normalizePathsAndASICs(); err != nil {
		return nil, err
	}
	if cfg.TelemetryAction != "" {
		return cfg, nil
	}
	if err := cfg.resolveModeAndRoutes(setFlags); err != nil {
		return nil, err
	}
	if err := cfg.validate(); err != nil {
		return nil, err
	}
	return cfg, nil
}

// ReportingEnabled reports whether CLI flags allow hourly anonymized benchmark reporting.
// Reporting is enabled by default unless --no-report is specified.
func (c *Config) ReportingEnabled() bool {
	return c != nil && !c.NoReport
}

// ReportingRequested is retained as a compatibility alias for ReportingEnabled.
func (c *Config) ReportingRequested() bool {
	return c.ReportingEnabled()
}

// Redacted masks admin credentials and configured upstream accounts without
// changing the identities used by the running proxy.
func (c *Config) Redacted() *Config {
	cp := *c
	mask := func(v string) string {
		if v == "" {
			return ""
		}
		return "<redacted>"
	}
	cp.AdminToken = mask(c.AdminToken)
	cp.ExpectedWallet = mask(c.ExpectedWallet)
	cp.ZECWallet = mask(c.ZECWallet)
	cp.AuthUser = mask(c.AuthUser)
	cp.Routes = append([]RouteConfig(nil), c.Routes...)
	for i := range cp.Routes {
		ups := append([]UpstreamPoolConfig(nil), c.Routes[i].Upstreams...)
		for j := range ups {
			ups[j].Wallet = mask(ups[j].Wallet)
			ups[j].AuthUser = mask(ups[j].AuthUser)
			ups[j].AccountOverride = mask(ups[j].AccountOverride)
		}
		cp.Routes[i].Upstreams = ups
	}
	return &cp
}

func (c *Config) normalizePathsAndASICs() error {
	c.DataDir = strings.TrimSpace(c.DataDir)
	if c.DataDir == "" {
		c.DataDir = "."
	}
	if strings.TrimSpace(c.ReceiptDir) == "" {
		c.ReceiptDir = filepath.Join(c.DataDir, "receipts")
	}
	if strings.TrimSpace(c.ConsentFile) == "" {
		c.ConsentFile = filepath.Join(c.DataDir, ConsentFilename)
	}
	c.ExpectedWallet = strings.TrimSpace(c.ExpectedWallet)
	c.ZECWallet = strings.TrimSpace(c.ZECWallet)
	c.AuthUser = strings.TrimSpace(c.AuthUser)
	c.AdminToken = strings.TrimSpace(c.AdminToken)

	normAPIs, err := NormalizeASICAPIs(c.ASICAPIs)
	if err != nil {
		return err
	}
	c.ASICAPIs = normAPIs
	return nil
}

// NormalizeASICAPIs validates and normalizes worker->endpoint CGMiner :4028 entries.
// Bare IP/host values default to tcp://<host>:4028.
func NormalizeASICAPIs(in map[string]string) (map[string]string, error) {
	out := make(map[string]string, len(in))
	for k, raw := range in {
		wk := strings.ToLower(strings.TrimSpace(k))
		if wk == "" {
			continue
		}
		norm := strings.TrimSpace(raw)
		if norm == "" {
			continue
		}
		if !strings.Contains(norm, "://") {
			norm = "tcp://" + norm
		}
		u, err := url.Parse(norm)
		if err != nil || u.Scheme != "tcp" || u.Host == "" {
			return nil, fmt.Errorf("invalid --asic-api endpoint %q for worker %q", raw, k)
		}
		host := u.Host
		if _, _, splitErr := net.SplitHostPort(host); splitErr != nil {
			host = net.JoinHostPort(strings.Trim(host, "[]"), strconv.Itoa(DefaultCGMinerPort))
		}
		out[wk] = "tcp://" + host
	}
	return out, nil
}

func (c *Config) resolveModeAndRoutes(setFlags map[string]bool) error {
	if c.AgentMode {
		c.Mode = ModeRig
		c.ProxyURL = strings.TrimRight(strings.TrimSpace(c.ProxyURL), "/")
		if c.ProxyURL == "" {
			return errors.New("--proxy-url is required in --agent mode")
		}
		pu, err := url.Parse(c.ProxyURL)
		if err != nil || (pu.Scheme != "http" && pu.Scheme != "https") || pu.Host == "" {
			return fmt.Errorf("invalid --proxy-url %q", c.ProxyURL)
		}
		if strings.TrimSpace(c.WorkerPrefix) == "" {
			if hn, err := os.Hostname(); err == nil && strings.TrimSpace(hn) != "" {
				c.WorkerPrefix = strings.ToLower(strings.TrimSpace(hn))
			} else {
				c.WorkerPrefix = "asic-site"
			}
		} else {
			c.WorkerPrefix = strings.ToLower(strings.TrimSpace(c.WorkerPrefix))
		}
		return nil
	}

	btcSet := strings.TrimSpace(c.BTCUpstream) != ""
	zecSet := strings.TrimSpace(c.ZECUpstream) != ""
	routesFlagSet := setFlags["routes-file"] && strings.TrimSpace(c.RoutesFilePath) != ""

	if routesFlagSet {
		rf, err := LoadRoutesFile(c.RoutesFilePath)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				c.SetupRequired = true
			} else {
				return fmt.Errorf("load --routes-file %q: %w", c.RoutesFilePath, err)
			}
		} else {
			if len(rf.ASICAPIs) > 0 {
				normAPIs, aErr := NormalizeASICAPIs(rf.ASICAPIs)
				if aErr != nil {
					return fmt.Errorf("routes-file asic_apis: %w", aErr)
				}
				for k, v := range normAPIs {
					if _, exists := c.ASICAPIs[k]; !exists {
						c.ASICAPIs[k] = v
					}
				}
			}
			for i, rc := range rf.Routes {
				norm, err := NormalizeRouteConfig(rc, c.UpstreamTLSInsecure)
				if err != nil {
					return fmt.Errorf("routes-file route[%d]: %w", i, err)
				}
				c.Routes = append(c.Routes, norm)
			}
			if len(c.Routes) == 0 {
				c.SetupRequired = true
			}
		}
	} else if !btcSet && !zecSet {
		if _, err := os.Stat(DefaultRoutesFilename); err == nil {
			c.RoutesFilePath = DefaultRoutesFilename
			rf, err := LoadRoutesFile(DefaultRoutesFilename)
			if err != nil {
				return fmt.Errorf("load %q: %w", DefaultRoutesFilename, err)
			}
			if len(rf.ASICAPIs) > 0 {
				normAPIs, aErr := NormalizeASICAPIs(rf.ASICAPIs)
				if aErr != nil {
					return fmt.Errorf("proxy-routes.json asic_apis: %w", aErr)
				}
				for k, v := range normAPIs {
					if _, exists := c.ASICAPIs[k]; !exists {
						c.ASICAPIs[k] = v
					}
				}
			}
			for i, rc := range rf.Routes {
				norm, err := NormalizeRouteConfig(rc, c.UpstreamTLSInsecure)
				if err != nil {
					return fmt.Errorf("proxy-routes.json route[%d]: %w", i, err)
				}
				c.Routes = append(c.Routes, norm)
			}
			if len(c.Routes) == 0 {
				c.SetupRequired = true
			}
		} else if strings.EqualFold(strings.TrimSpace(c.Mode), ModeServer) {
			c.RoutesFilePath = filepath.Join(c.DataDir, DefaultRoutesFilename)
			c.SetupRequired = true
		}
	} else {
		if btcSet {
			rc, err := NormalizeRouteConfig(RouteConfig{
				ID:             "btc-sha256d",
				Coin:           "BTC",
				ListenAddr:     c.BTCListenAddr,
				UpstreamMode:   c.UpstreamMode,
				SV2Channel:     c.SV2Channel,
				SplitWindowSec: int(c.SplitWindow.Seconds()),
				Upstreams: []UpstreamPoolConfig{
					{
						ID:          "pool-1",
						URL:         c.BTCUpstream,
						WeightPct:   100,
						Enabled:     true,
						Wallet:      c.ExpectedWallet,
						AuthUser:    c.AuthUser,
						TLSInsecure: c.UpstreamTLSInsecure,
					},
				},
			}, c.UpstreamTLSInsecure)
			if err != nil {
				return fmt.Errorf("btc route: %w", err)
			}
			c.Routes = append(c.Routes, rc)
		}
		if zecSet {
			rc, err := NormalizeRouteConfig(RouteConfig{
				ID:             "zec-equihash",
				Coin:           "ZEC",
				ListenAddr:     c.ZECListenAddr,
				UpstreamMode:   c.UpstreamMode,
				SV2Channel:     c.SV2Channel,
				SplitWindowSec: int(c.SplitWindow.Seconds()),
				Upstreams: []UpstreamPoolConfig{
					{
						ID:          "pool-1",
						URL:         c.ZECUpstream,
						WeightPct:   100,
						Enabled:     true,
						Wallet:      c.ZECWallet,
						AuthUser:    c.AuthUser,
						TLSInsecure: c.UpstreamTLSInsecure,
					},
				},
			}, c.UpstreamTLSInsecure)
			if err != nil {
				return fmt.Errorf("zec route: %w", err)
			}
			c.Routes = append(c.Routes, rc)
		}
	}

	if len(c.Routes) == 0 && !c.SetupRequired {
		return errors.New("at least one of --btc-upstream, --zec-upstream or --routes-file is required")
	}

	rawMode := strings.ToLower(strings.TrimSpace(c.Mode))
	switch rawMode {
	case "", "auto":
		if len(c.Routes) > 1 || len(c.ASICAPIs) > 0 || routesFlagSet {
			c.Mode = ModeServer
		} else {
			c.Mode = ModeRig
		}
	case ModeRig, ModeServer:
		c.Mode = rawMode
	default:
		return fmt.Errorf("invalid --mode %q: expected auto, rig, or server", c.Mode)
	}
	return nil
}

func (c *Config) validate() error {
	if c.AgentMode {
		return nil
	}

	um := strings.ToLower(strings.TrimSpace(c.UpstreamMode))
	if um != "auto" && um != "passthrough" && um != "aggregate" {
		return fmt.Errorf("invalid --upstream-mode %q: expected auto, passthrough, or aggregate", c.UpstreamMode)
	}
	c.UpstreamMode = um

	sc := strings.ToLower(strings.TrimSpace(c.SV2Channel))
	if sc != "per-asic" && sc != "aggregate" {
		return fmt.Errorf("invalid --sv2-channel %q: expected per-asic or aggregate", c.SV2Channel)
	}
	c.SV2Channel = sc

	zp := strings.ToLower(strings.TrimSpace(c.ZECNonce1Policy))
	if zp != "auto" && zp != "passthrough" && zp != "slice" {
		return fmt.Errorf("invalid --zec-nonce1-policy %q: expected auto, passthrough, or slice", c.ZECNonce1Policy)
	}
	c.ZECNonce1Policy = zp

	if c.ZECMaxNonce1Bytes < 0 || c.ZECMaxNonce1Bytes > 31 {
		return fmt.Errorf("invalid --zec-max-nonce1-bytes %d: must be in [0,31]", c.ZECMaxNonce1Bytes)
	}

	if c.OutageGrace <= 0 || c.OutageKeepalive <= 0 || c.MaxNTimeDrift <= 0 || c.SplitWindow <= 0 || c.ReportInterval <= 0 || c.ASICAPIInterval <= 0 {
		return errors.New("duration settings must be positive")
	}
	if c.MaxNTimeDrift > 2*time.Hour {
		return fmt.Errorf("invalid --max-ntime-drift %s: must be <= 2h", c.MaxNTimeDrift)
	}
	if c.OutageBufferShares < 0 || c.DownstreamShareRate <= 0 {
		return errors.New("outage buffer must be >= 0 and downstream share rate must be > 0")
	}

	_, ap, err := net.SplitHostPort(c.APIListenAddr)
	if err != nil {
		return fmt.Errorf("invalid --api-listen %q: %w", c.APIListenAddr, err)
	}
	apiPort, err := strconv.Atoi(ap)
	if err != nil || apiPort < 1 || apiPort > 65535 {
		return fmt.Errorf("invalid --api-listen port %q", ap)
	}
	c.APIPort = apiPort

	usedPorts := map[int]string{apiPort: "api-listen"}
	for _, rc := range c.Routes {
		if prev, dup := usedPorts[rc.ListenPort]; dup {
			return fmt.Errorf("listen port %d conflict between %s and route %s", rc.ListenPort, prev, rc.ID)
		}
		usedPorts[rc.ListenPort] = "route " + rc.ID
	}
	return nil
}
