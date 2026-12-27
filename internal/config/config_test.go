package config

import (
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/NRGdigital/nrg-asic-proxy/internal/sv2"
)

// Public Stratum V2 SRI example authority public key (not a secret).
const testSV2Key = "9auqWEzQDVyd2oe1JVGFLMLHZtCo2FFqZwtKA5gd9xbuEu7PH72" //gitleaks:allow

func TestNRGSV2PresetAuthorities(t *testing.T) {
	// Public authority keys for the three independent NRG Monster SV2 upstreams.
	want := map[string]struct {
		url   string
		label string
	}{
		"nrg-btc-sv2": {
			url:   "stratum2+tcp://btc.nrg.monster:34265/9cDaR9d6NHV7BkkQLLJg2xY6kX6YUrPbwGTFEhT3HKkxxnmbriA",
			label: "NRG Monster GridPool (Stratum V2)",
		},
		"nrg-solo-sv2": {
			url:   "stratum2+tcp://solo.nrg.monster:34266/9b649aR917UDhrXTa9vSdrjKK4qRzqmzyhiPVcWckMLtWV8vDTD",
			label: "NRG Monster Solo (Stratum V2)",
		},
		"nrg-datum-sv2": {
			url:   "stratum2+tcp://datum.nrg.monster:34267/9bR2xDqm2fDe6vLjjGf6uKKAuGgsGTAAXZ2ZgBnUD1rb29wFkjd",
			label: "NRG Monster DATUM (Stratum V2)",
		},
	}
	wantLabels := map[string]string{
		"nrg-btc-sv1": "NRG Monster GridPool (Stratum V1)",
	}
	var ups []UpstreamPoolConfig
	var btcOrder []string
	var recommended []string
	for _, preset := range DefaultPresets() {
		if preset.Coin == "BTC" {
			btcOrder = append(btcOrder, preset.ID)
			if preset.Recommended {
				recommended = append(recommended, preset.ID)
			}
		}
		if preset.ID == "nrg-datum-sv2" {
			if !strings.Contains(preset.Notes, "1% TIDES, 0% NRG, DATUM block templates") {
				t.Fatalf("unexpected DATUM preset notes: %q", preset.Notes)
			}
		}
		if expected, ok := want[preset.ID]; ok {
			if preset.URL != expected.url || preset.Label != expected.label || preset.Protocol != "sv2" {
				t.Fatalf("unexpected preset %+v", preset)
			}
			ups = append(ups, UpstreamPoolConfig{ID: preset.ID, URL: preset.URL, WeightPct: 50, Enabled: true})
			delete(want, preset.ID)
		}
		if expectedLabel, ok := wantLabels[preset.ID]; ok {
			if preset.Label != expectedLabel {
				t.Fatalf("preset %s label=%q want %q", preset.ID, preset.Label, expectedLabel)
			}
			delete(wantLabels, preset.ID)
		}
	}
	wantOrder := []string{
		"nrg-datum-sv2",
		"nrg-btc-sv2",
		"nrg-solo-sv2",
		"braiins-sv2",
		"demand-sv2",
		"foundry-sv1",
		"antpool-sv1",
		"f2pool-sv1",
		"nrg-btc-sv1",
		"nrg-solo-sv1",
	}
	if !slices.Equal(btcOrder, wantOrder) {
		t.Fatalf("BTC preset order=%v want %v", btcOrder, wantOrder)
	}
	if !slices.Equal(recommended, []string{"nrg-datum-sv2"}) {
		t.Fatalf("recommended BTC presets=%v want [nrg-datum-sv2]", recommended)
	}
	if len(want) != 0 {
		t.Fatalf("missing SV2 presets %v", want)
	}
	if len(wantLabels) != 0 {
		t.Fatalf("missing preset labels %v", wantLabels)
	}
	seenKeys := make(map[string]string, len(ups))
	for _, up := range ups {
		route, err := NormalizeRouteConfig(RouteConfig{Coin: "BTC", Upstreams: []UpstreamPoolConfig{up}}, false)
		if err != nil {
			t.Fatalf("%s normalize: %v", up.ID, err)
		}
		key := route.Upstreams[0].AuthorityKey
		if _, err := sv2.DecodeAuthorityKey(key); err != nil {
			t.Fatalf("%s: %v", up.ID, err)
		}
		if prev, dup := seenKeys[key]; dup {
			t.Fatalf("%s and %s share the same authority key", prev, up.ID)
		}
		seenKeys[key] = up.ID
	}
	if got := PoolSlug("datum.nrg.monster", "sv2"); got != "nrg-monster-datum-sv2" {
		t.Fatalf("datum slug=%q want nrg-monster-datum-sv2", got)
	}
	if got := PoolDisplayLabel("datum.nrg.monster"); got != "NRG Monster DATUM" {
		t.Fatalf("datum label=%q want NRG Monster DATUM", got)
	}
	if got := PoolDisplayLabel("btc.nrg.monster"); got != "NRG Monster GridPool" {
		t.Fatalf("btc label=%q want NRG Monster GridPool", got)
	}
	// Multi-pool splitting is reserved for NRG ASIC Proxy Pro.
	if _, err := NormalizeRouteConfig(RouteConfig{Coin: "BTC", Upstreams: ups[:2]}, false); err == nil {
		t.Fatal("expected multi-pool route to be rejected in Open Core")
	}
}

func TestOpenCoreRejectsMultipleUpstreams(t *testing.T) {
	_, err := NormalizeRouteConfig(RouteConfig{
		Coin: "BTC",
		Upstreams: []UpstreamPoolConfig{
			{ID: "a", URL: "stratum+tcp://pool.invalid:3333", Enabled: true, WeightPct: 50},
			{ID: "b", URL: "stratum+tcp://pool.invalid:3334", Enabled: true, WeightPct: 50},
		},
	}, false)
	if err == nil {
		t.Fatal("expected Open Core multi-pool rejection")
	}
}

func TestParseUpstreamURL(t *testing.T) {
	cases := []struct {
		name     string
		raw      string
		wantProt string
		wantTLS  bool
		wantErr  bool
	}{
		{"sv1 tcp", "stratum+tcp://btc.nrg.monster:3333", "sv1", false, false},
		{"sv1 ssl", "stratum+ssl://us.foundryusapool.com:443", "sv1", true, false},
		{"sv2 valid", "stratum2+tcp://sv2.example.org:34254/" + testSV2Key, "sv2", false, false},
		{"sv2 missing key", "stratum2+tcp://sv2.example.org:34254", "", false, true},
		{"sv2 bad base58 0OIl", "stratum2+tcp://sv2.example.org:34254/0OIl" + testSV2Key, "", false, true},
		{"missing port", "stratum+tcp://btc.nrg.monster", "", false, true},
		{"http rejected", "http://btc.nrg.monster:3333", "", false, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ep, err := ParseUpstreamURL(tc.raw)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("expected error, got %+v", ep)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if ep.Protocol != tc.wantProt || ep.TLS != tc.wantTLS {
				t.Fatalf("got prot=%s tls=%v want prot=%s tls=%v", ep.Protocol, ep.TLS, tc.wantProt, tc.wantTLS)
			}
		})
	}
}

func TestPoolSlugAndUpstreamMode(t *testing.T) {
	if got := PoolSlug("btc.nrg.monster", "sv1"); got != "nrg-monster-btc" {
		t.Fatalf("got %q", got)
	}
	if got := PoolSlug("us.stratum.braiins.com", "sv2"); got != "braiins-sv2" {
		t.Fatalf("got %q", got)
	}
	if got := PoolSlug("sv2.example.org", "sv2"); got != "sv2-example-org-sv2" {
		t.Fatalf("got %q", got)
	}

	if got := ResolveUpstreamMode("btc.nrg.monster", "auto"); got != "aggregate" {
		t.Fatalf("btc.nrg.monster mode=%q want aggregate", got)
	}
	if got := ResolveUpstreamMode("solo.nrg.monster", "auto"); got != "aggregate" {
		t.Fatalf("solo.nrg.monster mode=%q want aggregate", got)
	}
	if got := ResolveUpstreamMode("nrg.monster.evil.com", "auto"); got != "passthrough" {
		t.Fatalf("nrg.monster.evil.com mode=%q want passthrough", got)
	}
	if got := ResolveUpstreamMode("foundryusapool.com", "auto"); got != "passthrough" {
		t.Fatalf("foundryusapool.com mode=%q want passthrough", got)
	}
}

func TestParseValidationAndDefaults(t *testing.T) {
	if _, err := Parse(nil); err == nil {
		t.Fatal("expected error when no upstream or routes-file given")
	}

	cfg, err := Parse([]string{
		"--btc-upstream", "stratum2+tcp://sv2.example.org:34254/" + testSV2Key,
		"--zec-upstream", "stratum+tcp://zec.nrg.monster:3333",
	})
	if err != nil {
		t.Fatalf("Parse dual route: %v", err)
	}
	if cfg.BTCListenAddr != DefaultBTCListen || cfg.ZECListenAddr != DefaultZECListen || cfg.APIListenAddr != DefaultAPIListen {
		t.Fatalf("unexpected defaults: btc=%s zec=%s api=%s", cfg.BTCListenAddr, cfg.ZECListenAddr, cfg.APIListenAddr)
	}
	if len(cfg.Routes) != 2 {
		t.Fatalf("len(Routes)=%d want 2", len(cfg.Routes))
	}
	if cfg.Routes[0].Upstreams[0].Protocol != "sv2" || cfg.Routes[0].Upstreams[0].Slug != "sv2-example-org-sv2" {
		t.Fatalf("unexpected BTC route: %+v", cfg.Routes[0].Upstreams[0])
	}
	if cfg.Routes[1].UpstreamMode != "aggregate" {
		t.Fatalf("expected ZEC nrg.monster auto mode=aggregate, got %q", cfg.Routes[1].UpstreamMode)
	}
	if !cfg.ReportingEnabled() || !cfg.ReportingRequested() {
		t.Fatal("reporting must be ON by default")
	}

	// Alias --upstream works and --report remains accepted for compatibility.
	aliasCfg, err := Parse([]string{"--upstream", "stratum+tcp://btc.nrg.monster:3333", "--report"})
	if err != nil {
		t.Fatalf("--upstream alias failed: %v", err)
	}
	if !aliasCfg.ReportingEnabled() {
		t.Fatal("expected ReportingEnabled true with --report")
	}
	// --no-report disables reporting (and overrides --report).
	overrideCfg, err := Parse([]string{"--upstream", "stratum+tcp://btc.nrg.monster:3333", "--report", "--no-report"})
	if err != nil {
		t.Fatalf("--no-report override parse failed: %v", err)
	}
	if overrideCfg.ReportingEnabled() || overrideCfg.ReportingRequested() {
		t.Fatal("expected --no-report to disable reporting")
	}

	// CLI telemetry actions work standalone without requiring --btc-upstream or --routes-file.
	dataDir := t.TempDir()
	for _, tc := range []struct {
		args       []string
		wantAction string
	}{
		{[]string{"--revoke-telemetry", "--data-dir", dataDir}, "opt-out"},
		{[]string{"--enable-telemetry", "--data-dir", dataDir}, "opt-in"},
		{[]string{"telemetry", "opt-out", "--data-dir", dataDir}, "opt-out"},
		{[]string{"telemetry", "opt-in", "--data-dir", dataDir}, "opt-in"},
		{[]string{"telemetry", "status", "--data-dir", dataDir}, "status"},
	} {
		tcfg, err := Parse(tc.args)
		if err != nil {
			t.Fatalf("Parse(%v) unexpected error: %v", tc.args, err)
		}
		if tcfg.TelemetryAction != tc.wantAction {
			t.Fatalf("Parse(%v) TelemetryAction=%q want %q", tc.args, tcfg.TelemetryAction, tc.wantAction)
		}
	}
	if _, err := Parse([]string{"--revoke-telemetry", "--enable-telemetry"}); err == nil {
		t.Fatal("expected conflict error combining --revoke-telemetry and --enable-telemetry")
	}
	if _, err := Parse([]string{"telemetry", "bogus"}); err == nil {
		t.Fatal("expected usage error for unknown telemetry subcommand")
	}

	// SV2 rejected on ZEC
	if _, err := Parse([]string{"--zec-upstream", "stratum2+tcp://sv2.example.org:34254/" + testSV2Key}); err == nil {
		t.Fatal("expected SV2 on ZEC to be rejected")
	}

	// Missing --routes-file enters Setup Mode cleanly instead of failing.
	missingRoutes := filepath.Join(t.TempDir(), "missing-routes.json")
	setupCfg, err := Parse([]string{"--mode=server", "--routes-file", missingRoutes})
	if err != nil {
		t.Fatalf("expected setup mode for missing routes file, got error: %v", err)
	}
	if !setupCfg.SetupRequired || len(setupCfg.Routes) != 0 {
		t.Fatalf("expected SetupRequired=true with 0 routes, got %+v", setupCfg)
	}
	if len(DefaultPresets()) < 9 {
		t.Fatalf("expected at least 9 pool presets, got %d", len(DefaultPresets()))
	}

	// Duplicate listen ports rejected
	if _, err := Parse([]string{
		"--btc-listen", "0.0.0.0:3350",
		"--zec-listen", "0.0.0.0:3350",
		"--btc-upstream", "stratum+tcp://btc.nrg.monster:3333",
		"--zec-upstream", "stratum+tcp://zec.nrg.monster:3333",
	}); err == nil {
		t.Fatal("expected duplicate listen port error")
	}

	// API / Stratum collision rejected
	if _, err := Parse([]string{
		"--btc-listen", "0.0.0.0:3355",
		"--api-listen", "0.0.0.0:3355",
		"--btc-upstream", "stratum+tcp://btc.nrg.monster:3333",
	}); err == nil {
		t.Fatal("expected API/Stratum port collision error")
	}
}

func TestRoutesFileRoundTrip(t *testing.T) {
	path := filepath.Join(t.TempDir(), "proxy-routes.json")
	in := RoutesFile{
		Routes: []RouteConfig{
			{
				ID:         "btc-sha256d",
				Coin:       "BTC",
				ListenAddr: "0.0.0.0:3350",
				Upstreams: []UpstreamPoolConfig{
					{ID: "pool-1", URL: "stratum+tcp://btc.nrg.monster:3333", WeightPct: 100, Enabled: true, AccountOverride: "  test-account  "},
				},
			},
		},
	}
	if err := SaveRoutesFile(path, in); err != nil {
		t.Fatalf("SaveRoutesFile: %v", err)
	}
	out, err := LoadRoutesFile(path)
	if err != nil {
		t.Fatalf("LoadRoutesFile: %v", err)
	}
	if len(out.Routes) != 1 || out.Routes[0].Upstreams[0].URL != "stratum+tcp://btc.nrg.monster:3333" {
		t.Fatalf("round-trip mismatch: %+v", out)
	}
	cfg, err := Parse([]string{"--routes-file", path})
	if err != nil {
		t.Fatalf("Parse --routes-file failed: %v", err)
	}
	if got := cfg.Redacted().Routes[0].Upstreams[0].AccountOverride; got != "<redacted>" {
		t.Fatal("account override missing or not redacted")
	}
	if got := cfg.Routes[0].Upstreams[0].AccountOverride; got != "test-account" {
		t.Fatalf("account override changed after redaction or round-trip: %q", got)
	}
}

func TestPerPoolIdentityAndLegacyMigration(t *testing.T) {
	rc, err := NormalizeRouteConfig(RouteConfig{
		Coin: "BTC", IdentityMode: "adopt",
		Upstreams: []UpstreamPoolConfig{
			{ID: "f2pool", URL: "stratum+tcp://btc.f2pool.com:3333", WeightPct: 100, Enabled: true, IdentityMode: "override", AccountOverride: "nrgdigital"},
		},
	}, false)
	if err != nil {
		t.Fatal(err)
	}
	if rc.Upstreams[0].IdentityMode != "override" || rc.Upstreams[0].AccountOverride != "nrgdigital" {
		t.Fatalf("pool 0 unexpected: %+v", rc.Upstreams[0])
	}

	adopt, err := NormalizeRouteConfig(RouteConfig{
		Coin: "BTC", IdentityMode: "adopt",
		Upstreams: []UpstreamPoolConfig{
			{ID: "nrg", URL: "stratum+tcp://btc.nrg.monster:3337", WeightPct: 100, Enabled: true, IdentityMode: "adopt", AccountOverride: "ignored"},
		},
	}, false)
	if err != nil {
		t.Fatal(err)
	}
	if adopt.Upstreams[0].IdentityMode != "adopt" || adopt.Upstreams[0].AccountOverride != "" {
		t.Fatalf("adopt pool must clear account_override: %+v", adopt.Upstreams[0])
	}

	// Legacy route-level override migrates cleanly onto the pool.
	legacy, err := NormalizeRouteConfig(RouteConfig{
		Coin: "BTC", IdentityMode: "override",
		Upstreams: []UpstreamPoolConfig{
			{ID: "p1", URL: "stratum+tcp://btc.f2pool.com:3333", WeightPct: 100, Enabled: true, Wallet: "legacyacct"},
		},
	}, false)
	if err != nil {
		t.Fatal(err)
	}
	if legacy.Upstreams[0].IdentityMode != "override" || legacy.Upstreams[0].AccountOverride != "legacyacct" {
		t.Fatalf("legacy pool 0 failed migration: %+v", legacy.Upstreams[0])
	}
}
