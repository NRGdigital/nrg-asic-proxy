package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"math/rand/v2"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/NRGdigital/nrg-asic-proxy/internal/agent"
	"github.com/NRGdigital/nrg-asic-proxy/internal/asicapi"
	"github.com/NRGdigital/nrg-asic-proxy/internal/audit"
	"github.com/NRGdigital/nrg-asic-proxy/internal/config"
	"github.com/NRGdigital/nrg-asic-proxy/internal/mcp"
	"github.com/NRGdigital/nrg-asic-proxy/internal/router"
	"github.com/NRGdigital/nrg-asic-proxy/internal/sv1"
	"github.com/NRGdigital/nrg-asic-proxy/internal/sv2"
	"github.com/NRGdigital/nrg-asic-proxy/internal/telemetry"
	"github.com/NRGdigital/nrg-asic-proxy/internal/transport"
	"github.com/NRGdigital/nrg-asic-proxy/internal/web"
	"github.com/NRGdigital/nrg-asic-proxy/internal/zec"
)

type routeRuntime struct {
	route         config.RouteConfig
	agg           *audit.Aggregator
	rt            *router.Router
	btcSrv        *sv1.Server
	zecSrv        *zec.Server
	listener      net.Listener
	hookMu        sync.RWMutex
	onIPReconnect func(string)
}

type routeManager struct {
	rootCtx  context.Context
	cfg      *config.Config
	reloadMu sync.Mutex
	mu       sync.RWMutex
	genCanc  context.CancelFunc
	genWG    sync.WaitGroup
	items    []*routeRuntime
	asicAPIs map[string]string
	setupReq bool
}

func newRouteManager(rootCtx context.Context, cfg *config.Config) *routeManager {
	apis := make(map[string]string, len(cfg.ASICAPIs))
	for k, v := range cfg.ASICAPIs {
		apis[k] = v
	}
	return &routeManager{
		rootCtx:  rootCtx,
		cfg:      cfg,
		asicAPIs: apis,
		setupReq: cfg.SetupRequired,
	}
}

func (rm *routeManager) SetupRequired() bool {
	rm.mu.RLock()
	defer rm.mu.RUnlock()
	return rm.setupReq || len(rm.items) == 0
}

func (rm *routeManager) ListASICAPIs() map[string]string {
	rm.mu.RLock()
	defer rm.mu.RUnlock()
	out := make(map[string]string, len(rm.asicAPIs))
	for k, v := range rm.asicAPIs {
		out[k] = v
	}
	return out
}

func (rm *routeManager) ListRoutes() []config.RouteConfig {
	rm.mu.RLock()
	defer rm.mu.RUnlock()
	out := make([]config.RouteConfig, 0, len(rm.items))
	for _, it := range rm.items {
		out = append(out, it.rt.Route())
	}
	return out
}

func (it *routeRuntime) sessions() []transport.DownstreamSession {
	if it.btcSrv != nil {
		return it.btcSrv.Sessions()
	}
	if it.zecSrv != nil {
		return it.zecSrv.Sessions()
	}
	return nil
}

// Manual endpoints are configured globally. Match the route by login or IP
// when several listeners are running.
func (it *routeRuntime) matchesMiner(worker, endpoint string) bool {
	host, _, _ := net.SplitHostPort(strings.TrimPrefix(endpoint, "tcp://"))
	for _, sess := range it.sessions() {
		if strings.EqualFold(sess.Worker, worker) || (host != "" && sess.RemoteIP == host) {
			return true
		}
	}
	return false
}

func (rm *routeManager) Snapshots() []audit.LiveSnapshot {
	rm.mu.RLock()
	items := append([]*routeRuntime(nil), rm.items...)
	rm.mu.RUnlock()
	out := make([]audit.LiveSnapshot, 0, len(items))
	for _, it := range items {
		it.agg.SyncSessions(it.sessions())
		out = append(out, it.agg.Snapshot())
	}
	return out
}

func (rm *routeManager) StartInitial(routes []config.RouteConfig) error {
	rm.mu.Lock()
	defer rm.mu.Unlock()
	return rm.startLocked(routes, rm.asicAPIs)
}

func (rm *routeManager) ApplyConfig(routes []config.RouteConfig, asicAPIs map[string]string) error {
	rm.reloadMu.Lock()
	defer rm.reloadMu.Unlock()
	return rm.applyConfig(routes, asicAPIs)
}

func (rm *routeManager) applyConfig(routes []config.RouteConfig, asicAPIs map[string]string) error {
	savePath := rm.cfg.RoutesFilePath
	if strings.TrimSpace(savePath) == "" {
		savePath = filepath.Join(rm.cfg.DataDir, config.DefaultRoutesFilename)
		rm.cfg.RoutesFilePath = savePath
	}
	if err := config.SaveRoutesFile(savePath, config.RoutesFile{
		Version:  1,
		Routes:   routes,
		ASICAPIs: asicAPIs,
	}); err != nil {
		return fmt.Errorf("save %s: %w", savePath, err)
	}
	log.Printf("config: saved %d route(s) and %d ASIC API endpoint(s) to %s — hot-reloading", len(routes), len(asicAPIs), savePath)
	// Retire all sessions and their aggregators before publishing the new run.
	rm.stop()
	rm.mu.Lock()
	defer rm.mu.Unlock()
	rm.asicAPIs = make(map[string]string, len(asicAPIs))
	for k, v := range asicAPIs {
		rm.asicAPIs[k] = v
	}
	rm.setupReq = len(routes) == 0
	return rm.startLocked(routes, rm.asicAPIs)
}

func (rm *routeManager) Stop() {
	rm.reloadMu.Lock()
	defer rm.reloadMu.Unlock()
	rm.stop()
}

func (rm *routeManager) stop() {
	rm.mu.Lock()
	cancel := rm.genCanc
	items := append([]*routeRuntime(nil), rm.items...)
	rm.genCanc = nil
	rm.items = nil
	rm.mu.Unlock()
	if cancel != nil {
		cancel()
	}
	for _, it := range items {
		_ = it.listener.Close()
	}
	rm.genWG.Wait()
}

func (rm *routeManager) startLocked(routes []config.RouteConfig, asicAPIs map[string]string) error {
	genCtx, genCancel := context.WithCancel(rm.rootCtx)
	rm.genCanc = genCancel
	rm.items = nil

	for _, route := range routes {
		it, err := startRoute(genCtx, rm.cfg, route, &rm.genWG)
		if err != nil {
			genCancel()
			rm.genWG.Wait()
			rm.items = nil
			return err
		}
		rm.items = append(rm.items, it)
	}
	rm.setupReq = len(rm.items) == 0

	// Automatic non-blocking :4028 miner prober (1.5s timeout, cached per IP, refreshed every 30s)
	// plus manual asic_apis overrides (which take precedence for that worker).
	manualAPIs := make(map[string]string, len(asicAPIs))
	manualIPs := make(map[string]bool, len(asicAPIs))
	for k, v := range asicAPIs {
		manualAPIs[k] = v
		host := strings.TrimPrefix(strings.TrimSpace(v), "tcp://")
		if h, _, err := net.SplitHostPort(host); err == nil {
			manualIPs[h] = true
		} else if host != "" {
			manualIPs[strings.Trim(host, "[]")] = true
		}
	}
	rm.genWG.Add(1)
	manualPoller := asicapi.NewPoller(3 * time.Second)
	autoPoller := asicapi.NewPoller(1500 * time.Millisecond)
	invalidateIP := func(ip string) {
		manualPoller.InvalidateHost(ip)
		autoPoller.InvalidateHost(ip)
	}
	for _, it := range rm.items {
		it.hookMu.Lock()
		it.onIPReconnect = invalidateIP
		it.hookMu.Unlock()
		it.agg.SetOnFirmwareChange(func(_, ip, _, _ string) {
			invalidateIP(ip)
		})
	}
	go func() {
		defer rm.genWG.Done()
		type probeCacheEntry struct {
			lastAttempt time.Time
			probing     bool
		}
		var cacheMu sync.Mutex
		cache := make(map[string]*probeCacheEntry)

		pollManual := func() {
			for worker, ep := range manualAPIs {
				snap, pErr := manualPoller.Poll(genCtx, worker, ep)
				rm.mu.RLock()
				items := append([]*routeRuntime(nil), rm.items...)
				rm.mu.RUnlock()
				for _, it := range items {
					if len(items) > 1 && !it.matchesMiner(worker, ep) {
						continue
					}
					if pErr != nil {
						it.agg.SetProbeStatus("", worker, "unreachable")
						continue
					}
					it.agg.RecordASICSnapshot(snap)
				}
			}
		}

		triggerAutoProbes := func() {
			rm.mu.RLock()
			items := append([]*routeRuntime(nil), rm.items...)
			rm.mu.RUnlock()
			now := time.Now()
			for _, it := range items {
				for _, sess := range it.sessions() {
					ip := strings.TrimSpace(sess.RemoteIP)
					if ip == "" || manualIPs[ip] {
						continue
					}
					cacheMu.Lock()
					cacheKey := it.route.ID + "\x00" + ip
					ent, exists := cache[cacheKey]
					if !exists {
						ent = &probeCacheEntry{}
						cache[cacheKey] = ent
					}
					if ent.probing || (!ent.lastAttempt.IsZero() && now.Sub(ent.lastAttempt) < 30*time.Second) {
						cacheMu.Unlock()
						continue
					}
					ent.probing = true
					ent.lastAttempt = now
					cacheMu.Unlock()

					worker := sess.Worker
					it.agg.SetProbeStatus(ip, worker, "pending")
					go func(targetIP, targetWorker string) {
						defer func() {
							cacheMu.Lock()
							if e, ok := cache[cacheKey]; ok {
								e.probing = false
							}
							cacheMu.Unlock()
						}()
						ep := "tcp://" + net.JoinHostPort(strings.Trim(targetIP, "[]"), "4028")
						snap, pErr := autoPoller.Poll(genCtx, targetWorker, ep)
						if pErr != nil {
							it.agg.SetProbeStatus(targetIP, targetWorker, "unreachable")
							return
						}
						it.agg.RecordASICSnapshot(snap)
					}(ip, worker)
				}
			}
		}

		pollManual()
		triggerAutoProbes()
		manualInterval := rm.cfg.ASICAPIInterval
		if manualInterval <= 0 {
			manualInterval = 15 * time.Second
		}
		manualTick := time.NewTicker(manualInterval)
		autoTick := time.NewTicker(5 * time.Second)
		defer manualTick.Stop()
		defer autoTick.Stop()
		for {
			select {
			case <-genCtx.Done():
				return
			case <-manualTick.C:
				pollManual()
			case <-autoTick.C:
				triggerAutoProbes()
			}
		}
	}()
	return nil
}

func main() {
	cfg, err := config.Parse(os.Args[1:])
	if err != nil {
		fmt.Fprintf(os.Stderr, "nrg-asic-proxy: %v\n", err)
		os.Exit(2)
	}
	if cfg.ShowVersion {
		fmt.Printf("nrg-asic-proxy v%s (NRG Digital)\n", config.Version)
		return
	}
	if cfg.TelemetryAction != "" {
		switch cfg.TelemetryAction {
		case "opt-out":
			if err := audit.SaveOptOut(cfg.ConsentFile, cfg.ReportURL); err != nil {
				fmt.Fprintf(os.Stderr, "nrg-asic-proxy: save opt-out: %v\n", err)
				os.Exit(1)
			}
			fmt.Printf("Telemetry opted out persistently (%s)\n", cfg.ConsentFile)
		case "opt-in":
			if err := audit.ClearOptOut(cfg.ConsentFile); err != nil {
				fmt.Fprintf(os.Stderr, "nrg-asic-proxy: clear opt-out: %v\n", err)
				os.Exit(1)
			}
			fmt.Printf("Telemetry enabled (%s cleared; hourly anonymized benchmarks active)\n", cfg.ConsentFile)
		case "status":
			rep := audit.NewReporter(audit.ReporterConfig{
				NoReport:    cfg.NoReport,
				ReportURL:   cfg.ReportURL,
				ConsentFile: cfg.ConsentFile,
				ReceiptDir:  cfg.ReceiptDir,
				Interval:    cfg.ReportInterval,
			})
			if ok, reason := rep.CanUpload(); ok {
				fmt.Printf("Telemetry: ACTIVE -> %s (every %s; anonymized)\n", cfg.ReportURL, cfg.ReportInterval)
			} else {
				fmt.Printf("Telemetry: DISABLED (%s)\n", reason)
			}
		}
		return
	}
	if cfg.PrintConfig {
		enc := json.NewEncoder(os.Stdout)
		enc.SetEscapeHTML(false)
		enc.SetIndent("", "  ")
		if err := enc.Encode(cfg.Redacted()); err != nil {
			fmt.Fprintf(os.Stderr, "nrg-asic-proxy: encode config: %v\n", err)
			os.Exit(1)
		}
		return
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	if cfg.AgentMode {
		log.Printf("nrg-asic-proxy v%s starting in --agent mode (prefix=%s -> %s)", config.Version, cfg.WorkerPrefix, cfg.ProxyURL)
		poller := asicapi.NewPoller(3 * time.Second)
		ag := agent.New(agent.Config{
			ProxyURL:     cfg.ProxyURL,
			WorkerPrefix: cfg.WorkerPrefix,
			AdminToken:   cfg.AdminToken,
			Interval:     cfg.ASICAPIInterval,
			StatsFunc: func(pctx context.Context) (int, float64) {
				count := 0
				totalHS := 0.0
				for w, ep := range cfg.ASICAPIs {
					if snap, pErr := poller.Poll(pctx, w, ep); pErr == nil {
						count++
						totalHS += snap.HashrateHS
					}
				}
				return count, totalHS
			},
		})
		if err := ag.Run(ctx); err != nil {
			log.Fatalf("agent exited: %v", err)
		}
		return
	}

	proxyHashPrefix, err := audit.LoadOrCreateProxyHashPrefix(cfg.DataDir)
	if err != nil {
		log.Printf("proxy instance id warning: %v (using ephemeral id)", err)
		proxyHashPrefix, _ = audit.LoadOrCreateProxyHashPrefix("")
	}

	reporter := audit.NewReporter(audit.ReporterConfig{
		NoReport:    cfg.NoReport,
		ReportURL:   cfg.ReportURL,
		ConsentFile: cfg.ConsentFile,
		ReceiptDir:  cfg.ReceiptDir,
		Interval:    cfg.ReportInterval,
	})

	fmt.Printf("NRG ASIC Proxy v%s — mode=%s routes=%d setup_required=%v api=%s\n", config.Version, cfg.Mode, len(cfg.Routes), cfg.SetupRequired, cfg.APIListenAddr)
	if ok, reason := reporter.CanUpload(); ok {
		fmt.Printf("Telemetry: ACTIVE -> %s (every %s; anonymized, opt out via --no-report)\n", cfg.ReportURL, cfg.ReportInterval)
	} else {
		fmt.Printf("Telemetry: DISABLED (%s)\n", reason)
	}

	rm := newRouteManager(ctx, cfg)
	if len(cfg.Routes) > 0 {
		if err := rm.StartInitial(cfg.Routes); err != nil {
			log.Fatalf("start routes: %v", err)
		}
	} else {
		log.Printf("Setup mode active — open http://%s to configure your pool in the browser", cfg.APIListenAddr)
	}

	buildAndSubmit := func(sctx context.Context, dryRun bool) (map[string]any, error) {
		rm.mu.RLock()
		items := append([]*routeRuntime(nil), rm.items...)
		rm.mu.RUnlock()
		results := make([]map[string]any, 0, len(items))
		for _, it := range items {
			// Manual submissions can run before the first live dashboard refresh.
			it.agg.SyncSessions(it.sessions())
			snap := it.agg.Snapshot()
			upProto := "sv1"
			if strings.Contains(snap.ProtocolMode, "sv2") {
				upProto = "sv2"
			} else if it.route.Coin == "ZEC" {
				upProto = "zip301"
			}
			wallet := cfg.ExpectedWallet
			if it.route.Coin == "ZEC" && cfg.ZECWallet != "" {
				wallet = cfg.ZECWallet
			}
			if len(it.route.Upstreams) > 0 && it.route.Upstreams[0].Wallet != "" {
				wallet = it.route.Upstreams[0].Wallet
			}
			rec, err := it.agg.BuildReceipt(audit.ReceiptParams{
				ProxyVersion:     config.Version,
				ProxyHashPrefix:  proxyHashPrefix,
				SetupMode:        cfg.Mode,
				RouteID:          it.route.ID,
				Coin:             transport.Coin(it.route.Coin),
				ProtocolMode:     snap.ProtocolMode,
				UpstreamProtocol: upProto,
				UpstreamMode:     it.route.UpstreamMode,
				PoolSlug:         snap.PoolSlug,
				Wallet:           wallet,
				MinBaselineSec:   cfg.MinBaselineSec,
				MinBaselineShare: cfg.MinBaselineShares,
				PeekOnly:         dryRun,
				Capabilities: audit.ReceiptCapabilities{
					ASICAPI:        len(items) == 1 && len(rm.ListASICAPIs()) > 0,
					MultiWorker:    len(snap.Workers) > 1,
					Aggregation:    it.route.UpstreamMode == "aggregate",
					SV2Translation: upProto == "sv2",
					PoolSplitting:  len(it.route.Upstreams) > 1,
				},
			})
			if err != nil {
				return nil, err
			}
			path, uploaded, code, subErr := reporter.Submit(sctx, rec, dryRun)
			entry := map[string]any{
				"route_id":       it.route.ID,
				"receipt_id":     rec.ReceiptID,
				"receipt_sha256": rec.ReceiptSHA256,
				"saved_path":     path,
				"uploaded":       uploaded,
				"http_status":    code,
			}
			if subErr != nil {
				entry["error"] = subErr.Error()
			}
			results = append(results, entry)
		}
		return map[string]any{"results": results}, nil
	}

	// Dynamic hourly reporting check (enabled by default; respects --no-report and CLI opt-out in consent.json).
	var bgWG sync.WaitGroup
	if !cfg.NoReport {
		bgWG.Add(1)
		go func() {
			defer bgWG.Done()
			t := time.NewTicker(cfg.ReportInterval)
			defer t.Stop()
			for {
				select {
				case <-ctx.Done():
					return
				case <-t.C:
					if ok, _ := reporter.CanUpload(); !ok {
						continue
					}
					ready := false
					for _, sn := range rm.Snapshots() {
						if sn.BaselineReady {
							ready = true
							break
						}
					}
					if ready {
						if _, err := buildAndSubmit(ctx, false); err != nil {
							log.Printf("periodic report warning: %v", err)
						}
					}
				}
			}
		}()
	}

	matrixClient := telemetry.NewMatrixClient(telemetry.MatrixBaseFromReportURL(cfg.ReportURL))
	mcpSrv := mcp.NewServer(mcp.Config{
		Version:   config.Version,
		Snapshots: rm.Snapshots,
		Routes:    rm.ListRoutes,
		Submit:    buildAndSubmit,
	})
	webSrv := web.NewServer(web.ServerConfig{
		Version:         config.Version,
		AdminToken:      cfg.AdminToken,
		ReportURL:       cfg.ReportURL,
		TelemetryStatus: reporter.CanUpload,
		Snapshots:       rm.Snapshots,
		Routes:          rm,
		Matrix:          matrixClient.Get,
		MCPHandler:      mcpSrv,
	})

	httpSrv := &http.Server{
		Addr:              cfg.APIListenAddr,
		Handler:           webSrv.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
	}
	go func() {
		log.Printf("LAN Web UI / Setup Wizard / API / MCP listening on http://%s", cfg.APIListenAddr)
		if err := httpSrv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			log.Printf("http server error: %v", err)
		}
	}()

	<-ctx.Done()
	log.Printf("shutting down nrg-asic-proxy...")
	shCtx, shCancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer shCancel()
	_ = httpSrv.Shutdown(shCtx)
	rm.Stop()
	bgWG.Wait()
}

func mapZECNonce1Policy(policy string) string {
	switch strings.ToLower(strings.TrimSpace(policy)) {
	case "slice":
		return "truncate"
	case "passthrough":
		return "auto"
	default:
		return "auto"
	}
}

func resolveWorkerIdentity(route config.RouteConfig, pool config.UpstreamPoolConfig, minerLogin string) string {
	login := strings.TrimSpace(minerLogin)
	mode := strings.ToLower(strings.TrimSpace(pool.IdentityMode))
	account := strings.TrimSpace(pool.AccountOverride)
	if mode == "" {
		if account != "" {
			mode = "override"
		} else if strings.ToLower(strings.TrimSpace(route.IdentityMode)) == "override" {
			mode = "override"
		} else {
			mode = "adopt"
		}
	}
	if mode == "override" {
		if account == "" {
			account = strings.TrimSpace(pool.AuthUser)
		}
		if account == "" {
			account = strings.TrimSpace(pool.Wallet)
		}
		if account == "" && pool.IdentityMode == "" && len(route.Upstreams) > 0 {
			account = strings.TrimSpace(route.Upstreams[0].AuthUser)
			if account == "" {
				account = strings.TrimSpace(route.Upstreams[0].Wallet)
			}
		}
		if account == "" {
			return login
		}
		if route.SV2Channel != "aggregate" {
			if _, suffix, ok := strings.Cut(login, "."); ok && suffix != "" {
				prefix, _, _ := strings.Cut(account, ".")
				return prefix + "." + suffix
			}
		}
		return account
	}
	// Adopt mode: pass through the ASIC's raw wallet.worker untouched.
	if login != "" {
		return login
	}
	if auth := strings.TrimSpace(pool.AuthUser); auth != "" {
		return auth
	}
	return strings.TrimSpace(pool.Wallet)
}

const (
	defaultMinBackoff     = time.Second
	authRejectMinBackoff  = 5 * time.Second
	maxReconnectBackoff   = 60 * time.Second
	stableSessionDuration = 30 * time.Second
)

func nextBackoff(cur time.Duration) time.Duration {
	if cur <= 0 {
		return defaultMinBackoff
	}
	cur *= 2
	if cur > maxReconnectBackoff {
		return maxReconnectBackoff
	}
	return cur
}

func isAuthRejectionError(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, sv1.ErrAuthRejected) {
		return true
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "mining.authorize rejected") ||
		strings.Contains(msg, "mining.authorize returned false") ||
		strings.Contains(msg, "expected address.worker") ||
		strings.Contains(msg, "invalid-user-identity")
}

func computeReconnectBackoff(cur time.Duration, wasAuthorized bool, authorizedFor time.Duration, authRejected bool) (base, next time.Duration) {
	if !authRejected && wasAuthorized && authorizedFor >= stableSessionDuration {
		cur = defaultMinBackoff
	}
	if authRejected && cur < authRejectMinBackoff {
		cur = authRejectMinBackoff
	}
	if cur <= 0 {
		cur = defaultMinBackoff
	}
	if cur > maxReconnectBackoff {
		cur = maxReconnectBackoff
	}
	return cur, nextBackoff(cur)
}

func applyBackoffJitter(base time.Duration, r float64) time.Duration {
	if r < 0 {
		r = 0
	} else if r > 1 {
		r = 1
	}
	d := time.Duration(float64(base) * (0.8 + 0.4*r))
	if d > maxReconnectBackoff {
		return maxReconnectBackoff
	}
	if d < time.Millisecond {
		return time.Millisecond
	}
	return d
}

func syncRouteSplits(agg *audit.Aggregator, route config.RouteConfig) {
	ups := make([]audit.RouteUpstreamSummary, 0, len(route.Upstreams))
	for _, u := range route.Upstreams {
		ups = append(ups, audit.RouteUpstreamSummary{
			ID:              u.ID,
			Label:           u.Label,
			Protocol:        u.Protocol,
			Slug:            u.Slug,
			WeightPct:       u.WeightPct,
			Enabled:         u.Enabled,
			FailoverOnly:    u.FailoverOnly,
			IdentityMode:    u.IdentityMode,
			AccountOverride: u.AccountOverride,
		})
	}
	agg.SetRouteSplits(ups, nil)
}

func initialNominalHashRate(agg *audit.Aggregator, worker string) float32 {
	if agg != nil {
		snap := agg.Snapshot()
		if worker != "" {
			for _, w := range snap.Workers {
				if strings.EqualFold(w.Worker, worker) {
					if w.ASICReportedHS > 0 {
						return float32(w.ASICReportedHS)
					}
					if w.ProxyHashrateHS > 0 {
						return float32(w.ProxyHashrateHS)
					}
				}
			}
		} else {
			if snap.ASICReportedHS > 0 {
				return float32(snap.ASICReportedHS)
			}
			if snap.ProxyHashrateHS > 0 {
				return float32(snap.ProxyHashrateHS)
			}
		}
	}
	return sv2.DefaultNominalHashRate
}

// computeUpdateChannelRate returns a smoothed, clamped NominalHashRate (H/s) for SV2 UpdateChannel (0x16).
// Prevents startup/restart 1 PH/s spikes by preferring ASIC API when available, requiring >=60s session
// uptime before using proxy share rate, and clamping any rate to at most 2.0 * asicHS when asicHS > 0.
func computeUpdateChannelRate(sessionUptime time.Duration, asicHS, proxyHS float64) float32 {
	var rate float64
	if asicHS > 0 {
		rate = asicHS
	} else {
		if sessionUptime < 60*time.Second || proxyHS <= 0 {
			return 0
		}
		rate = proxyHS
	}
	if asicHS > 0 && rate > 2.0*asicHS {
		rate = 2.0 * asicHS
	}
	if rate <= 0 {
		return 0
	}
	return float32(rate)
}

// shouldSendUpdateChannel returns true once after initial settle, and afterwards
// ONLY when newRate differs from lastSent by more than 15% (prevents minute-by-minute churn).
func shouldSendUpdateChannel(sentOnce bool, lastSent, newRate float32) bool {
	if newRate <= 0 {
		return false
	}
	if !sentOnce || lastSent <= 0 {
		return true
	}
	diff := newRate - lastSent
	if diff < 0 {
		diff = -diff
	}
	return (diff / lastSent) > 0.15
}

const (
	updateChannelNormalAlpha    = 0.25
	updateChannelTuningAlpha    = 0.15
	updateChannelNormalCooldown = 60 * time.Second
	updateChannelTuningCooldown = 90 * time.Second
	updateChannelNormalDeadband = 0.15
	updateChannelTuningDeadband = 0.25
)

// updateChannelSmoother dampens SV2 UpdateChannel (0x16) emissions using EWMA smoothing,
// a cooldown floor, and a drift deadband (widened during Vnish auto-tuning/initializing).
type updateChannelSmoother struct {
	ewma       float64
	lastSent   float32
	lastSentAt time.Time
	sentOnce   bool
}

func newUpdateChannelSmoother(initialRate float32) *updateChannelSmoother {
	return &updateChannelSmoother{lastSent: initialRate}
}

func (s *updateChannelSmoother) Evaluate(now time.Time, rawRate float32, tuning bool) (float32, bool) {
	if rawRate <= 0 {
		return 0, false
	}
	alpha := updateChannelNormalAlpha
	cooldown := updateChannelNormalCooldown
	deadband := updateChannelNormalDeadband
	if tuning {
		alpha = updateChannelTuningAlpha
		cooldown = updateChannelTuningCooldown
		deadband = updateChannelTuningDeadband
	}
	if s.ewma <= 0 {
		s.ewma = float64(rawRate)
	} else {
		s.ewma = alpha*float64(rawRate) + (1-alpha)*s.ewma
	}
	smoothed := float32(s.ewma)
	if !s.sentOnce || s.lastSent <= 0 {
		return smoothed, true
	}
	if !s.lastSentAt.IsZero() && now.Sub(s.lastSentAt) < cooldown {
		return 0, false
	}
	diff := smoothed - s.lastSent
	if diff < 0 {
		diff = -diff
	}
	if float64(diff/s.lastSent) <= deadband {
		return 0, false
	}
	return smoothed, true
}

func (s *updateChannelSmoother) MarkSent(now time.Time, sentRate float32) {
	s.lastSent = sentRate
	s.lastSentAt = now
	s.sentOnce = true
}

func isTuningState(state string) bool {
	return strings.EqualFold(state, "auto-tuning") || strings.EqualFold(state, "initializing")
}

func runUpdateChannelLoop(ctx context.Context, slug string, tr *sv2.Client, agg *audit.Aggregator, worker string, initialRate float32) {
	startedAt := time.Now()
	smoother := newUpdateChannelSmoother(initialRate)
	t := time.NewTicker(15 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			var asicHS, proxyHS float64
			var tuning bool
			snap := agg.Snapshot()
			if worker != "" {
				for _, w := range snap.Workers {
					if strings.EqualFold(w.Worker, worker) {
						asicHS = w.ASICReportedHS
						proxyHS = w.ProxyHashrateHS
						tuning = isTuningState(w.MinerState)
						break
					}
				}
			} else {
				asicHS = snap.ASICReportedHS
				proxyHS = snap.ProxyHashrateHS
				for _, w := range snap.Workers {
					if isTuningState(w.MinerState) {
						tuning = true
						break
					}
				}
			}
			now := time.Now()
			rawRate := computeUpdateChannelRate(now.Sub(startedAt), asicHS, proxyHS)
			rate, send := smoother.Evaluate(now, rawRate, tuning)
			if !send {
				continue
			}
			if err := tr.UpdateChannel(rate); err != nil {
				log.Printf("sv2[%s]: UpdateChannel enqueue failed (worker=%q): %v", slug, worker, err)
				continue
			}
			smoother.MarkSent(now, rate)
		}
	}
}

func startRoute(ctx context.Context, cfg *config.Config, route config.RouteConfig, wg *sync.WaitGroup) (*routeRuntime, error) {
	ln, err := net.Listen("tcp", route.ListenAddr)
	if err != nil {
		return nil, fmt.Errorf("listen %s: %w", route.ListenAddr, err)
	}
	if route.Coin != "ZEC" {
		return startBTCRoute(ctx, cfg, route, wg, ln, nil), nil
	}
	primary := route.Upstreams[0]
	protoMode := "zip301->zip301"

	agg := audit.NewAggregator(route.ID, transport.Coin(route.Coin), protoMode, primary.Slug)
	agg.SetBaseline(cfg.MinBaselineSec, cfg.MinBaselineShares)
	agg.SetListenPort(route.ListenPort)
	syncRouteSplits(agg, route)

	log.Printf("route %s (%s %s channel=%s identity=%s) listening on %s -> %s",
		route.ID, route.Coin, protoMode, route.SV2Channel, route.IdentityMode, route.ListenAddr, primary.Slug)

	it := &routeRuntime{route: route, agg: agg}

	opts := []zec.Option{
		zec.WithNonce1Policy(mapZECNonce1Policy(cfg.ZECNonce1Policy)),
		zec.WithMaxNonce1Bytes(cfg.ZECMaxNonce1Bytes),
		zec.WithOutageGrace(cfg.OutageGrace),
		zec.WithOutageKeepalive(cfg.OutageKeepalive),
		zec.WithMaxNTimeDrift(cfg.MaxNTimeDrift),
		zec.WithOutageBufferShares(cfg.OutageBufferShares),
		zec.WithTelemetry(agg),
		zec.WithPoolSlug(primary.Slug),
	}
	if primary.TLS {
		opts = append(opts, zec.WithTLSConfig(&tls.Config{InsecureSkipVerify: primary.TLSInsecure})) //nolint:gosec
	}
	if primary.Wallet != "" || primary.AuthUser != "" {
		w := primary.AuthUser
		if w == "" {
			w = primary.Wallet
		}
		opts = append(opts, zec.WithCredentials(w, "x"))
	}
	srv, err := zec.NewZIP301Server(primary.URL, opts...)
	if err != nil {
		_ = ln.Close()
		return nil, err
	}
	it.zecSrv = srv
	it.rt = router.New(route, cfg.RoutesFilePath, nil)
	it.listener = ln
	wg.Add(1)
	go func() {
		defer wg.Done()
		if err := srv.Serve(ctx, ln); err != nil {
			log.Printf("zec route %s exited: %v", route.ID, err)
		}
	}()
	return it, nil
}

// A poolGroup owns the single-pool upstream connection for either the aggregate
// route or one dedicated per-ASIC session.
type poolGroup struct {
	*routeRuntime
	ctx        context.Context
	cancel     context.CancelFunc
	dialer     transport.UpstreamDialer
	book       router.JobBook
	authorized chan struct{}

	mu         sync.Mutex // serializes job/session events
	clientID   uint64
	worker     string
	ip         string
	active     *poolState
	dispatched *poolState
	pools      map[string]*poolState
	handoff    bool
	nowFn      func() time.Time
	sleepFn    func(context.Context, time.Duration) bool
	randFn     func() float64
}

func (g *poolGroup) now() time.Time {
	if g.nowFn != nil {
		return g.nowFn()
	}
	return time.Now()
}

func (g *poolGroup) randFloat() float64 {
	if g.randFn != nil {
		return g.randFn()
	}
	return rand.Float64()
}

func (g *poolGroup) sleep(ctx context.Context, d time.Duration) bool {
	if g.sleepFn != nil {
		return g.sleepFn(ctx, d)
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}

type poolState struct {
	config       config.UpstreamPoolConfig
	link         *poolLink
	session      *transport.SessionInfo
	job          *transport.Job
	diff         float64
	jobDiff      float64
	lastErr      error
	needClean    bool
	authorized   bool
	authorizedAt time.Time
}

// poolLink lives for exactly one connection. SV1 needs the configured payout
// identity on the wire, but its ACK must still count for the submitting ASIC.
type poolLink struct {
	transport.UpstreamTransport
	group   *poolGroup
	pool    *poolState
	user    string
	mu      sync.Mutex
	pending map[uint64]transport.Share
}

func (c *poolLink) Submit(ctx context.Context, share transport.Share) error {
	if c.pool.config.Protocol == "sv2" {
		// The SV2 identity was fixed at channel open.
		return c.UpstreamTransport.Submit(ctx, share)
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.pending) >= 4096 {
		return fmt.Errorf("too many outstanding SV1 shares")
	}
	original := share
	share.Worker = c.user
	if err := c.UpstreamTransport.Submit(ctx, share); err != nil {
		return err
	}
	c.pending[share.Seq] = original
	return nil
}

func (c *poolLink) ack(result *transport.ShareResult) {
	c.mu.Lock()
	share, ok := c.pending[result.Seq]
	delete(c.pending, result.Seq)
	c.mu.Unlock()
	if ok {
		c.group.agg.Emit(telemetry.TelemetryEvent{
			Kind: telemetry.KindShareAck, Worker: share.Worker, PoolSlug: c.pool.config.Slug,
			Difficulty: share.Difficulty, Accepted: result.Accepted, Reason: result.Reason, RTT: result.RTT,
		})
	}
}

// Pool clients also emit events for standby jobs and upstream logins.
// Only the dispatcher knows which job the miners actually received.
func (c *poolLink) Emit(ev telemetry.TelemetryEvent) {
	switch ev.Kind {
	case telemetry.KindAuthorize, telemetry.KindJob, telemetry.KindUpstreamDown:
		return
	case telemetry.KindUpstreamConnect, telemetry.KindUpstreamResume:
		c.group.mu.Lock()
		defer c.group.mu.Unlock()
		if c.group.active != c.pool {
			return
		}
	case telemetry.KindShareAck:
		if c.pool.config.Protocol == "sv1" {
			return // correlated by EvResult.Seq
		}
	case telemetry.KindShareForwarded:
		if c.pool.config.Protocol == "sv1" {
			ev.Worker = ""
		}
	case telemetry.KindBytes:
		if ev.Worker == "" && c.group.route.SV2Channel != "aggregate" {
			c.group.mu.Lock()
			ev.Worker = c.group.worker
			c.group.mu.Unlock()
		}
	}
	c.group.agg.Emit(ev)
}

func startBTCRoute(ctx context.Context, cfg *config.Config, route config.RouteConfig, wg *sync.WaitGroup, ln net.Listener,
	dialer transport.UpstreamDialer) *routeRuntime {
	rt := router.New(route, cfg.RoutesFilePath, nil)
	first, _, split, _ := rt.SelectPool("", time.Now())
	proto := "sv1->" + first.Config.Protocol
	agg := audit.NewAggregator(route.ID, transport.CoinBTC, proto, first.Config.Slug)
	agg.SetBaseline(cfg.MinBaselineSec, cfg.MinBaselineShares)
	agg.SetListenPort(route.ListenPort)
	syncRouteSplits(agg, route)
	agg.SetActivePool(first.Config.ID, first.Config.Slug, proto, split)
	it := &routeRuntime{route: route, agg: agg, rt: rt, listener: ln}
	perASIC := route.SV2Channel != "aggregate"
	var mu sync.Mutex
	groups := make(map[uint64]*poolGroup)
	waiting := make(map[string]*poolGroup)
	newGroup := func() *poolGroup {
		gctx, cancel := context.WithCancel(ctx)
		g := &poolGroup{
			routeRuntime: it, ctx: gctx, cancel: cancel, dialer: dialer,
			pools: make(map[string]*poolState), authorized: make(chan struct{}),
		}
		for _, up := range route.Upstreams {
			if up.Enabled {
				g.pools[up.ID] = &poolState{config: up}
			}
		}
		g.refreshLocked(nil, true)
		for _, p := range g.pools {
			wg.Go(func() { g.runPool(p) })
		}
		wg.Go(g.runSchedule)
		return g
	}
	lookup := func(id uint64) *poolGroup {
		mu.Lock()
		defer mu.Unlock()
		if !perASIC {
			return groups[0]
		}
		return groups[id]
	}
	it.btcSrv = sv1.NewServer(sv1.ServerConfig{
		RouteID: route.ID, PoolSlug: first.Config.Slug, ProtocolMode: proto,
		Aggregate: !perASIC && route.UpstreamMode == "aggregate", PerASIC: perASIC, Split: false,
		OutageGrace: cfg.OutageGrace, OutageKeepalive: cfg.OutageKeepalive,
		MaxNTimeDrift: cfg.MaxNTimeDrift, OutageBufferShares: cfg.OutageBufferShares,
		Telemetry: agg,
		OnConnect: func(sess transport.DownstreamSession) {
			it.hookMu.RLock()
			cb := it.onIPReconnect
			it.hookMu.RUnlock()
			if cb != nil {
				cb(sess.RemoteIP)
			}
			if !perASIC {
				return
			}
			mu.Lock()
			g := waiting[sess.RemoteIP]
			delete(waiting, sess.RemoteIP)
			if g == nil {
				g = groups[0] // first ASIC can use the pre-subscribed SV1 session
				delete(groups, 0)
			}
			if g == nil {
				g = newGroup()
			}
			groups[sess.ID] = g
			mu.Unlock()
			g.mu.Lock()
			g.clientID, g.ip, g.handoff = sess.ID, sess.RemoteIP, false
			g.refreshLocked(nil, true)
			g.mu.Unlock()
		},
		OnAuthorizeSession: func(_ context.Context, sess transport.DownstreamSession, worker, _ string) (bool, error) {
			g := lookup(sess.ID)
			g.mu.Lock()
			if g.worker == "" {
				g.worker = worker
				close(g.authorized)
			} else if perASIC && g.worker != worker {
				// Never reuse someone else's authorized per-ASIC channel.
				g.handoff = false
				g.mu.Unlock()
				it.btcSrv.CloseClient(sess.ID)
				return false, fmt.Errorf("worker changed, reconnect required")
			}
			g.refreshLocked(nil, false)
			if g.active != nil {
				g.showIdentity(g.active, worker, sess.RemoteIP)
			}
			g.mu.Unlock()

			// In per-asic mode, immediately supersede any older session for the same (RemoteIP, worker)
			// so daemon restarts (e.g. Vnish tuning/preset switches) leave zero overlapping SV2 channels.
			if perASIC && worker != "" {
				var staleIDs []uint64
				var staleGroups []*poolGroup
				mu.Lock()
				for cid, og := range groups {
					if cid == sess.ID || og == g {
						continue
					}
					og.mu.Lock()
					match := og.ip == sess.RemoteIP && strings.EqualFold(og.worker, worker)
					og.mu.Unlock()
					if match {
						delete(groups, cid)
						staleIDs = append(staleIDs, cid)
						staleGroups = append(staleGroups, og)
					}
				}
				if wgOld := waiting[sess.RemoteIP]; wgOld != nil && wgOld != g {
					wgOld.mu.Lock()
					match := strings.EqualFold(wgOld.worker, worker)
					wgOld.mu.Unlock()
					if match {
						delete(waiting, sess.RemoteIP)
						staleGroups = append(staleGroups, wgOld)
					}
				}
				mu.Unlock()

				for _, og := range staleGroups {
					og.mu.Lock()
					og.handoff = false
					og.clientID = 0
					for pid := range og.pools {
						og.book.Invalidate(pid)
					}
					og.cancel()
					og.mu.Unlock()
				}
				for _, oldID := range staleIDs {
					log.Printf("sv1[%s]: superseded stale session id=%d with id=%d (worker=%q ip=%s)",
						route.ID, oldID, sess.ID, worker, sess.RemoteIP)
					it.btcSrv.CloseClient(oldID)
				}
			}
			return true, nil
		},
		OnDisconnect: func(sess transport.DownstreamSession) {
			if !perASIC {
				return
			}
			mu.Lock()
			g := groups[sess.ID]
			delete(groups, sess.ID)
			if g != nil {
				g.mu.Lock()
				g.clientID = 0
				if g.handoff && ctx.Err() == nil && waiting[sess.RemoteIP] == nil {
					waiting[sess.RemoteIP] = g
					time.AfterFunc(15*time.Second, func() {
						mu.Lock()
						defer mu.Unlock()
						if waiting[sess.RemoteIP] == g {
							delete(waiting, sess.RemoteIP)
							g.cancel()
						}
					})
				} else {
					g.cancel()
				}
				g.mu.Unlock()
			}
			empty := len(groups) == 0
			mu.Unlock()
			if empty {
				agg.SetUpstreamWaiting("waiting for ASIC mining.authorize")
			}
		},
		OnShare: func(ctx context.Context, sess transport.DownstreamSession, share transport.Share) error {
			g := lookup(sess.ID)
			if g == nil {
				return fmt.Errorf("miner session expired")
			}
			target, original, ok := g.book.Resolve(share.JobID)
			if !ok {
				return sv1.ErrStaleJob
			}
			g.mu.Lock()
			dispatched := g.dispatched
			g.mu.Unlock()
			if dispatched != nil && target.Config.ID != dispatched.config.ID {
				return sv1.ErrStaleJob
			}
			share.JobID, share.Worker = original, sess.Worker
			return target.Transport.Submit(ctx, share)
		},
	})
	if perASIC {
		agg.SetUpstreamWaiting("waiting for ASIC mining.authorize")
	}
	groups[0] = newGroup()
	log.Printf("route %s (%s channel=%s upstream=%s) listening on %s",
		route.ID, proto, route.SV2Channel, first.Config.Slug, ln.Addr())
	wg.Go(func() {
		if err := it.btcSrv.Serve(ctx, ln); err != nil {
			log.Printf("btc route %s exited: %v", route.ID, err)
		}
	})
	return it
}

func (g *poolGroup) showIdentity(p *poolState, worker, ip string) {
	route := g.rt.Route()
	user := resolveWorkerIdentity(route, p.config, g.worker)
	if route.SV2Channel == "aggregate" && p.authorized {
		user = p.link.user
	}
	g.agg.SetWorkerIdentity(worker, user, ip, user != worker)
	poolMap := make(map[string]string, len(g.pools))
	for _, ps := range g.pools {
		u := resolveWorkerIdentity(route, ps.config, g.worker)
		if route.SV2Channel == "aggregate" && ps.authorized && ps.link != nil {
			u = ps.link.user
		}
		key := ps.config.Label
		if key == "" {
			key = ps.config.Slug
		}
		poolMap[key] = u
	}
	g.agg.SetWorkerPoolIdentities(worker, poolMap)
}

// runSchedule manages initial upstream activation for the single-pool route.
func (g *poolGroup) runSchedule() {
	authorized := g.authorized
	for {
		g.mu.Lock()
		next := g.refreshLocked(nil, false)
		g.mu.Unlock()
		var alarm <-chan time.Time
		if !next.IsZero() {
			alarm = time.After(time.Until(next))
		}
		select {
		case <-g.ctx.Done():
			return
		case <-authorized:
			authorized = nil
		case <-alarm:
		}
	}
}

// refreshLocked activates the planned single upstream pool and dispatches its job.
func (g *poolGroup) refreshLocked(updated *poolState, force bool) time.Time {
	now := time.Now()
	route := g.rt.Route()
	fleet, next, split, err := g.rt.SelectPool(g.worker, now)
	if err != nil {
		g.agg.SetUpstreamError(err.Error())
		return time.Time{}
	}
	g.agg.SetActivePool(fleet.Config.ID, fleet.Config.Slug, "sv1->"+fleet.Config.Protocol, split)
	perASIC := route.SV2Channel != "aggregate"
	p := g.pools[fleet.Config.ID]
	if p == nil {
		return next
	}
	prev := g.active
	switching := p != g.active
	g.active = p
	if perASIC && g.clientID == 0 {
		return next
	}
	if !switching && updated != p && !(force && updated == nil) {
		return next
	}
	if switching && prev != nil && prev != p {
		g.book.Invalidate(prev.config.ID)
	}
	if !p.authorized || p.job == nil || p.session == nil || p.link == nil {
		if switching || force {
			p.needClean = true
			if g.btcSrv.ActivatePool(g.clientID, transport.Protocol(p.config.Protocol), p.session) {
				g.handoff = true
			}
			if perASIC && g.worker != "" {
				g.showIdentity(p, g.worker, g.ip)
			} else if !perASIC {
				for _, sess := range g.btcSrv.Sessions() {
					if sess.Worker != "" {
						g.showIdentity(p, sess.Worker, sess.RemoteIP)
					}
				}
			}
			if p.lastErr != nil {
				g.agg.SetUpstreamError(p.lastErr.Error())
			}
			if switching {
				log.Printf("split[%s]: slice target %s not ready yet (auth=%v job=%v sess=%v err=%v)",
					g.route.ID, p.config.Slug, p.authorized, p.job != nil, p.session != nil, p.lastErr)
			}
		}
		return next
	}
	prevDispatched := g.dispatched
	switchingPool := prevDispatched != nil && prevDispatched != p
	if switchingPool {
		g.book.Invalidate(prevDispatched.config.ID)
		p.needClean = true
		log.Printf("split[%s]: slice switch %s -> %s (worker=%q job=%s clean=true)",
			g.route.ID, prevDispatched.config.Slug, p.config.Slug, g.worker, p.job.ID)
	}
	if switching || force || switchingPool {
		p.needClean = true
		if g.btcSrv.ActivatePool(g.clientID, transport.Protocol(p.config.Protocol), p.session) {
			g.handoff = true
			if perASIC {
				g.dispatched = p
				return next
			}
		}
		if perASIC && g.worker != "" {
			g.showIdentity(p, g.worker, g.ip)
		} else if !perASIC {
			for _, sess := range g.btcSrv.Sessions() {
				if sess.Worker != "" {
					g.showIdentity(p, sess.Worker, sess.RemoteIP)
				}
			}
		}
		if p.lastErr != nil {
			g.agg.SetUpstreamError(p.lastErr.Error())
		}
	}
	g.dispatched = p
	job := *p.job
	job.Clean = job.Clean || p.needClean
	p.needClean = false
	job.ID = g.book.Bind(router.PoolTarget{Config: p.config, Transport: p.link}, p.job.ID)
	if perASIC {
		g.btcSrv.SendClientDifficulty(g.clientID, p.jobDiff)
		g.btcSrv.SendClientJob(g.clientID, &job)
	} else {
		g.btcSrv.SetDifficulty(p.jobDiff)
		g.btcSrv.BroadcastJob(&job)
	}
	if p.config.ID == fleet.Config.ID {
		g.agg.Emit(telemetry.TelemetryEvent{
			Kind: telemetry.KindJob, PoolSlug: p.config.Slug, Reason: p.job.ID, At: now,
		})
	}
	return next
}

func (g *poolGroup) runPool(p *poolState) {
	backoff := defaultMinBackoff
	for g.ctx.Err() == nil {
		err := g.connectAndServe(p)
		if g.ctx.Err() != nil {
			return
		}
		g.mu.Lock()
		wasAuthorized := p.authorized
		var authorizedFor time.Duration
		if wasAuthorized && !p.authorizedAt.IsZero() {
			authorizedFor = g.now().Sub(p.authorizedAt)
		}
		authRejected := isAuthRejectionError(err)
		baseWait, nextWait := computeReconnectBackoff(backoff, wasAuthorized, authorizedFor, authRejected)
		wait := applyBackoffJitter(baseWait, g.randFloat())
		g.book.Invalidate(p.config.ID)
		p.authorized = false
		p.authorizedAt = time.Time{}
		p.link, p.session, p.job, p.diff, p.lastErr = nil, nil, nil, 0, err
		if g.active == p {
			if g.route.SV2Channel == "aggregate" && len(g.pools) == 1 {
				g.btcSrv.MarkUpstreamDown(g.now())
			} else {
				g.refreshLocked(p, true)
			}
			g.agg.Emit(telemetry.TelemetryEvent{Kind: telemetry.KindUpstreamDown, PoolSlug: p.config.Slug, Reason: err.Error()})
		}
		g.mu.Unlock()
		if authRejected {
			log.Printf("upstream[%s]: auth rejected (backing off %s): %v", p.config.Slug, wait.Round(time.Millisecond), err)
		} else {
			log.Printf("upstream[%s]: %v (retrying in %s)", p.config.Slug, err, wait.Round(time.Millisecond))
		}
		if !g.sleep(g.ctx, wait) {
			return
		}
		backoff = nextWait
	}
}

func (g *poolGroup) connectAndServe(p *poolState) error {
	ctx, cancel := context.WithCancel(g.ctx)
	defer cancel()
	up := p.config
	c := &poolLink{group: g, pool: p}
	ready := g.authorized
	var rateWorker string
	var rate float32
	if g.route.SV2Channel == "aggregate" {
		c.user = resolveWorkerIdentity(g.route, up, "")
		if c.user != "" {
			ready = nil
		}
	}
	// SV1 subscribe can complete before the miner identifies itself. SV2
	// requires the identity at OpenExtendedMiningChannel, never a dummy.
	if up.Protocol == "sv2" {
		if ready != nil {
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-ready:
			}
			c.user = resolveWorkerIdentity(g.rt.Route(), up, g.worker)
			if g.route.SV2Channel != "aggregate" {
				rateWorker = g.worker
			}
			ready = nil
		}
		rate = initialNominalHashRate(g.agg, rateWorker)
		opts := []sv2.Option{sv2.WithPoolSlug(up.Slug), sv2.WithWorker(c.user),
			sv2.WithNominalHashRate(rate), sv2.WithExtendedChannel(8), sv2.WithSink(c)}
		if g.dialer != nil {
			opts = append(opts, sv2.WithDialer(g.dialer.DialContext))
		}
		// Each normalized URL contains that pool's own authority public key.
		tr, err := sv2.NewClient(up.URL, opts...)
		if err != nil {
			return err
		}
		c.UpstreamTransport = tr
	} else {
		opts := []sv1.ClientOption{sv1.WithClientRouteID(g.route.ID), sv1.WithClientPoolSlug(up.Slug),
			sv1.WithClientCredentials(c.user, "x"), sv1.WithClientTelemetry(c)}
		if up.TLS {
			opts = append(opts, sv1.WithClientTLS(&tls.Config{InsecureSkipVerify: up.TLSInsecure})) //nolint:gosec
		}
		c.pending = make(map[uint64]transport.Share)
		c.UpstreamTransport = sv1.NewClient(net.JoinHostPort(up.Host, fmt.Sprint(up.Port)), opts...)
	}
	defer c.Close()
	session, err := c.Connect(ctx)
	if err != nil {
		return err
	}
	if tr, ok := c.UpstreamTransport.(*sv2.Client); ok {
		go runUpdateChannelLoop(ctx, up.Slug, tr, g.agg, rateWorker, rate)
	}
	g.mu.Lock()
	p.link, p.session, p.lastErr = c, &session, nil
	p.authorized = ready == nil
	if p.authorized {
		p.authorizedAt = g.now()
	} else {
		p.authorizedAt = time.Time{}
	}
	g.refreshLocked(p, true)
	g.mu.Unlock()
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ready:
			ready = nil
			c.user = resolveWorkerIdentity(g.rt.Route(), up, g.worker)
			if err := c.Authorize(ctx, c.user); err != nil {
				return err
			}
			g.mu.Lock()
			p.authorized = true
			p.authorizedAt = g.now()
			if p.job != nil {
				g.refreshLocked(p, false)
			}
			g.mu.Unlock()
		case ev, ok := <-c.Events():
			if !ok || ev.Kind == transport.EvDown {
				if ev.Err != nil {
					return ev.Err
				}
				return net.ErrClosed
			}
			if ev.Kind == transport.EvResult && ev.Result != nil {
				c.ack(ev.Result)
				continue
			}
			g.mu.Lock()
			switch ev.Kind {
			case transport.EvSession:
				if s := ev.Session; s != nil && (s.ExtranonceSize != p.session.ExtranonceSize ||
					!bytes.Equal(s.ExtranoncePrefix, p.session.ExtranoncePrefix) ||
					s.VersionRollingMask != p.session.VersionRollingMask || s.ChannelID != p.session.ChannelID) {
					g.book.Invalidate(up.ID)
					p.session, p.job = s, nil
					g.refreshLocked(p, true)
				}
			case transport.EvTarget:
				if ev.Target != nil {
					p.diff = transport.TargetToDifficulty(*ev.Target)
				}
			case transport.EvJob:
				if job := ev.Job; job != nil && job.BTC != nil {
					diff := transport.TargetToDifficulty(job.Target)
					if diff <= 0 {
						diff = p.diff
					}
					prevChanged := p.job != nil && p.job.BTC.PrevHash != job.BTC.PrevHash
					if p.job == nil || p.job.ID != job.ID || p.jobDiff != diff || prevChanged {
						// Clean work on this pool may retire its own jobs, never
						// those of a different pool still receiving in-flight shares.
						if prevChanged || (up.Protocol == "sv1" && job.Clean) {
							g.book.Invalidate(up.ID)
						}
						p.job, p.jobDiff = job, diff
						g.refreshLocked(p, false)
					}
				}
			}
			g.mu.Unlock()
		}
	}
}
