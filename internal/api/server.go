package api

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"vaultnet/internal/accounts"
	"vaultnet/internal/aggregator"
	"vaultnet/internal/cages"
	"vaultnet/internal/channeltest"
	"vaultnet/internal/egressgate"
	"vaultnet/internal/killswitch"
	"vaultnet/internal/launcher"
	"vaultnet/internal/proxy"
	"vaultnet/internal/redact"
	"vaultnet/internal/scanner"
	"vaultnet/internal/store"
	"vaultnet/internal/sysctrl"
	"vaultnet/internal/types"
	"vaultnet/internal/vault"
	"vaultnet/internal/vps"
)

// Server hosts the localhost REST + SSE control plane and embedded React UI.
type Server struct {
	store        *store.Store
	vaultStore   *vault.Store
	proxyMgr     *proxy.Manager
	cageMgr      *cages.Manager
	termMgr      *cages.TerminalManager
	portMgr      *cages.PortForwardManager
	idleMon      *cages.IdleMonitor
	selfBinary   string
	uiFS         fs.FS
	sessionToken string
	requireAuth  bool

	mu            sync.RWMutex
	tunMu         sync.Mutex
	activeSysSlot string
	vaultOpMu     sync.Mutex
	cageOpMu      sync.Mutex
	vaultBridges  map[string]vaultBridgeRange // guarded by vaultOpMu
	gates         map[string]*egressgate.Gate
	leaseCancels  map[string]context.CancelFunc
	lastWakeAt    string
	lifecycleCtx  context.Context
	netWatchStop  context.CancelFunc

	cacheMu         sync.Mutex
	envCache        cachedEnvironment
	engineCache     cachedEngine
	sysRuntimeCache cachedSysRuntime
	cageStatusCache map[string]cachedCageStatus
}

type cachedEnvironment struct {
	singBoxPath     string
	singBoxVersion  string
	xrayPath        string
	xrayVersion     string
	helperInstalled bool
	helperVersion   string
	physicalNIC     string
	browsers        []launcher.BrowserCandidate
	desktopApps     []launcher.DesktopAppCandidate
	expiresAt       time.Time
}

type cachedEngine struct {
	info      types.ContainerEngineInfo
	expiresAt time.Time
}

type cachedSysRuntime struct {
	key       string
	rt        types.SystemRuntime
	expiresAt time.Time
}

type cachedCageStatus struct {
	key       string
	st        types.AGYCageStatus
	expiresAt time.Time
}

// New creates a VaultNet daemon API server.
func New(st *store.Store, uiFS fs.FS) (*Server, error) {
	pm, err := proxy.NewManager(filepath.Join(st.DataDir(), "run"))
	if err != nil {
		return nil, err
	}
	vs, err := vault.Open(st.DataDir())
	if err != nil {
		return nil, err
	}
	selfBin, _ := os.Executable()
	if macOS := filepath.Dir(selfBin); filepath.Base(macOS) == "MacOS" &&
		filepath.Base(filepath.Dir(macOS)) == "Contents" &&
		filepath.Ext(filepath.Dir(filepath.Dir(macOS))) == ".app" {
		selfBin = filepath.Join(macOS, "vaultnet-cli")
	}
	watchCtx, watchStop := context.WithCancel(context.Background())
	srv := &Server{
		store:        st,
		vaultStore:   vs,
		proxyMgr:     pm,
		cageMgr:      cages.NewManager(st.DataDir()),
		termMgr:      cages.NewTerminalManager(),
		portMgr:      cages.NewPortForwardManager(),
		idleMon:      cages.NewIdleMonitor(),
		selfBinary:   selfBin,
		uiFS:         uiFS,
		sessionToken: randHex(32),
		gates:           make(map[string]*egressgate.Gate),
		leaseCancels:    make(map[string]context.CancelFunc),
		lifecycleCtx:    watchCtx,
		netWatchStop:    watchStop,
		cageStatusCache: make(map[string]cachedCageStatus),
	}
	// Drop a stale app-timezone override & orphan non-system Xray bridges left behind by a prior crash.
	snap := st.Snapshot()
	tunRunning := sysctrl.InspectRuntime(st.DataDir(), snap.Routing, snap.KillSwitch).TUNRunning
	if !tunRunning {
		sysctrl.ClearAppTimezone(st.DataDir())
	}
	proxy.CleanupOrphanXrayBridges(st.DataDir(), tunRunning)
	go srv.watchNetworkChanges(watchCtx)
	go srv.autoRefreshSubscriptionsLoop(watchCtx)
	go srv.idleAutoStopLoop(watchCtx)
	return srv, nil
}

// EnableSessionAuth requires a per-launch secret token (X-VaultNet-Token, Authorization: Bearer,
// or ?token= for SSE) on all /api/* endpoints and persists it to <dataDir>/run/daemon.token (0600)
// for local CLI tools such as `vaultnet mcp`.
func (s *Server) EnableSessionAuth() {
	s.mu.Lock()
	s.requireAuth = true
	tok := s.sessionToken
	s.mu.Unlock()

	runDir := filepath.Join(s.store.DataDir(), "run")
	_ = os.MkdirAll(runDir, 0o700)
	_ = os.WriteFile(filepath.Join(runDir, "daemon.token"), []byte(tok+"\n"), 0o600)
}

// SessionToken returns the per-launch local API session token.
func (s *Server) SessionToken() string {
	return s.sessionToken
}

// Close shuts down all running gates and sing-box sidecars cleanly.
func (s *Server) Close() {
	if s.netWatchStop != nil {
		s.netWatchStop()
	}
	s.mu.Lock()
	cancels := make([]context.CancelFunc, 0, len(s.leaseCancels))
	for k, c := range s.leaseCancels {
		cancels = append(cancels, c)
		delete(s.leaseCancels, k)
	}
	gates := make([]*egressgate.Gate, 0, len(s.gates))
	for k, g := range s.gates {
		gates = append(gates, g)
		delete(s.gates, k)
	}
	s.mu.Unlock()

	for _, c := range cancels {
		c()
	}
	for _, g := range gates {
		_ = g.Stop()
	}
	if s.termMgr != nil {
		s.termMgr.CloseAll()
	}
	if s.portMgr != nil {
		s.portMgr.CloseAll()
	}
	_ = os.Remove(filepath.Join(s.store.DataDir(), "run", "daemon.token"))
	s.proxyMgr.StopAll()
	// Always stop vault/ephemeral Xray bridges so quitting VaultNet never leaves orphan xray processes behind.
	proxy.StopAllNonSystemXrayBridges(s.store.DataDir())
	if snap := s.store.Snapshot(); snap.Preferences != nil && snap.Preferences.DisconnectOnQuit {
		if sysctrl.InspectRuntime(s.store.DataDir(), snap.Routing, snap.KillSwitch).TUNRunning {
			_ = sysctrl.StopSystemTUN(s.store.DataDir())
			sysctrl.ClearAppTimezone(s.store.DataDir())
		}
		proxy.StopXrayBridgesByPrefix(s.store.DataDir(), "system-a")
		proxy.StopXrayBridgesByPrefix(s.store.DataDir(), "system-b")
		proxy.StopXrayBridgesByPrefix(s.store.DataDir(), "system")
	}
}

func (s *Server) getActiveSysSlot() string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.activeSysSlot
}

func (s *Server) setActiveSysSlot(slot string) {
	s.mu.Lock()
	s.activeSysSlot = slot
	s.mu.Unlock()
}

func (s *Server) invalidateRuntimeCaches(includeEnv, includeEngine bool) {
	s.cacheMu.Lock()
	s.sysRuntimeCache.expiresAt = time.Time{}
	clear(s.cageStatusCache)
	if includeEnv {
		s.envCache.expiresAt = time.Time{}
	}
	if includeEngine {
		s.engineCache.expiresAt = time.Time{}
	}
	s.cacheMu.Unlock()
}

func (s *Server) getEnvironmentCached(ctx context.Context) cachedEnvironment {
	now := time.Now()
	s.cacheMu.Lock()
	if now.Before(s.envCache.expiresAt) {
		env := s.envCache
		s.cacheMu.Unlock()
		return env
	}
	s.cacheMu.Unlock()

	pCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()

	sbPath, _ := exec.LookPath("sing-box")
	sbVersion := ""
	if sbPath != "" {
		if out, err := exec.CommandContext(pCtx, sbPath, "version").CombinedOutput(); err == nil {
			lines := strings.Split(strings.TrimSpace(string(out)), "\n")
			if len(lines) > 0 {
				sbVersion = strings.TrimSpace(lines[0])
			}
		}
	}
	xrayPath := proxy.ResolveXrayBinary()
	xrayVersion := ""
	if xrayPath != "" {
		if out, err := exec.CommandContext(pCtx, xrayPath, "version").CombinedOutput(); err == nil {
			lines := strings.Split(strings.TrimSpace(string(out)), "\n")
			if len(lines) > 0 {
				xrayVersion = strings.TrimSpace(lines[0])
			}
		}
	}
	helperInstalled := false
	helperVersion := ""
	if stInfo, stErr := os.Stat(sysctrl.InstalledHelperPath); stErr == nil && !stInfo.IsDir() {
		helperInstalled = true
		if out, err := exec.CommandContext(pCtx, sysctrl.InstalledHelperPath, "--version").Output(); err == nil {
			helperVersion = strings.TrimSpace(string(out))
		}
	}
	browsers := launcher.DetectBrowsers()
	if browsers == nil {
		browsers = []launcher.BrowserCandidate{}
	}
	desktopApps := launcher.DetectDesktopApps()
	if desktopApps == nil {
		desktopApps = []launcher.DesktopAppCandidate{}
	}
	env := cachedEnvironment{
		singBoxPath:     sbPath,
		singBoxVersion:  sbVersion,
		xrayPath:        xrayPath,
		xrayVersion:     xrayVersion,
		helperInstalled: helperInstalled,
		helperVersion:   helperVersion,
		physicalNIC:     proxy.DetectPhysicalNIC(),
		browsers:        browsers,
		desktopApps:     desktopApps,
		expiresAt:       time.Now().Add(45 * time.Second),
	}
	s.cacheMu.Lock()
	s.envCache = env
	s.cacheMu.Unlock()
	return env
}

func (s *Server) inspectEngineCached(ctx context.Context) types.ContainerEngineInfo {
	now := time.Now()
	s.cacheMu.Lock()
	if now.Before(s.engineCache.expiresAt) {
		info := s.engineCache.info
		s.cacheMu.Unlock()
		return info
	}
	s.cacheMu.Unlock()

	info := s.cageMgr.InspectEngine(ctx)
	s.cacheMu.Lock()
	s.engineCache = cachedEngine{info: info, expiresAt: time.Now().Add(15 * time.Second)}
	s.cacheMu.Unlock()
	return info
}

func (s *Server) inspectSystemRuntimeCached(routing types.RoutingConfig, ks types.KillSwitchConfig) types.SystemRuntime {
	key := fmt.Sprintf("%s|%s|%t|%d", routing.TUNInterface, ks.AnchorName, ks.Enabled, ks.ProtectedRanges)
	now := time.Now()
	s.cacheMu.Lock()
	if s.sysRuntimeCache.key == key && now.Before(s.sysRuntimeCache.expiresAt) {
		rt := s.sysRuntimeCache.rt
		s.cacheMu.Unlock()
		return rt
	}
	s.cacheMu.Unlock()

	rt := sysctrl.InspectRuntime(s.store.DataDir(), routing, ks)
	s.cacheMu.Lock()
	s.sysRuntimeCache = cachedSysRuntime{key: key, rt: rt, expiresAt: time.Now().Add(4 * time.Second)}
	s.cacheMu.Unlock()
	return rt
}

func (s *Server) inspectCageCached(ctx context.Context, c types.AGYCageConfig, vrt types.VaultRuntime, tz string) types.AGYCageStatus {
	key := fmt.Sprintf("%s|%s|%s|%t|%s|%s|%s|%s|%s",
		c.ID, c.RuntimeMode, c.VaultID, c.FirewallLock, c.Program, c.WrapperPath, vrt.State, vrt.ExitIP, tz)
	now := time.Now()
	s.cacheMu.Lock()
	if ent, ok := s.cageStatusCache[c.ID]; ok && ent.key == key && now.Before(ent.expiresAt) {
		st := ent.st
		s.cacheMu.Unlock()
		return st
	}
	s.cacheMu.Unlock()

	st := s.cageMgr.InspectCage(ctx, c, vrt, tz, s.selfBinary)
	s.cacheMu.Lock()
	if s.cageStatusCache == nil {
		s.cageStatusCache = make(map[string]cachedCageStatus)
	}
	s.cageStatusCache[c.ID] = cachedCageStatus{key: key, st: st, expiresAt: time.Now().Add(4 * time.Second)}
	s.cacheMu.Unlock()
	return st
}

// Handler returns the HTTP handler with localhost origin protection and SPA fallback.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()

	// Core state
	mux.HandleFunc("GET /api/state", s.handleGetState)

	// Leak Scanner & Host-vs-Safebox Compare
	mux.HandleFunc("POST /api/scan", s.handleScan)
	mux.HandleFunc("GET /api/scan/stream", s.handleScanStream)
	mux.HandleFunc("POST /api/scan/markdown", s.handleScanMarkdown)
	mux.HandleFunc("POST /api/scan/compare", s.handleScanCompare)

	// Channel Quality Benchmark ("Test Канала")
	mux.HandleFunc("GET /api/channeltest/stream", s.handleChannelTestStream)
	mux.HandleFunc("POST /api/channeltest/batch", s.handleChannelTestBatch)

	// VPN Client Aggregator & Subscriptions
	mux.HandleFunc("GET /api/aggregator/local", s.handleDiscoverLocalClients)
	mux.HandleFunc("POST /api/aggregator/import-local", s.handleImportLocalClient)
	mux.HandleFunc("POST /api/subscriptions", s.handleAddSubscription)
	mux.HandleFunc("POST /api/subscriptions/refresh-all", s.handleRefreshAllSubscriptions)
	mux.HandleFunc("POST /api/subscriptions/{id}/refresh", s.handleRefreshSubscription)
	mux.HandleFunc("POST /api/subscriptions/{id}/ping", s.handlePingSubscription)
	mux.HandleFunc("POST /api/subscriptions/{id}/activate-best", s.handleActivateBestSubscriptionNode)
	mux.HandleFunc("POST /api/subscriptions/{id}/settings", s.handleUpdateSubscriptionSettings)
	mux.HandleFunc("DELETE /api/subscriptions/{id}", s.handleDeleteSubscription)

	// Nodes & Routing
	mux.HandleFunc("POST /api/nodes/import", s.handleImportNodes)
	mux.HandleFunc("POST /api/nodes/ping", s.handlePingNodes)
	mux.HandleFunc("DELETE /api/nodes/{id}", s.handleDeleteNode)
	mux.HandleFunc("POST /api/routing", s.handleUpdateRouting)
	mux.HandleFunc("POST /api/routing/simulate", s.handleSimulateRoute)
	mux.HandleFunc("GET /api/routing/singbox-config", s.handleSystemSingBoxConfig)
	mux.HandleFunc("POST /api/system/tun/start", s.handleStartSystemTUN)
	mux.HandleFunc("POST /api/system/tun/stop", s.handleStopSystemTUN)
	mux.HandleFunc("POST /api/system/wake", s.handleSystemWake)

	// Safeboxes (Claude-Cage Workspaces)
	mux.HandleFunc("POST /api/vaults", s.handleCreateVault)
	mux.HandleFunc("POST /api/vaults/panic-pause", s.handlePanicPauseAll)
	mux.HandleFunc("DELETE /api/vaults/{id}", s.handleDeleteVault)
	mux.HandleFunc("POST /api/vaults/{id}/start", s.handleStartVault)
	mux.HandleFunc("POST /api/vaults/{id}/stop", s.handleStopVault)
	mux.HandleFunc("POST /api/vaults/{id}/node", s.handleUpdateVaultNode)
	mux.HandleFunc("POST /api/vaults/{id}/ipv6", s.handleUpdateVaultIPv6)
	mux.HandleFunc("POST /api/vaults/{id}/repin-anchor", s.handleRepinAnchor)
	mux.HandleFunc("POST /api/vaults/{id}/fault-test", s.handleVaultFaultTest)
	mux.HandleFunc("POST /api/vaults/{id}/selfcheck", s.handleVaultSelfCheck11)
	mux.HandleFunc("POST /api/vaults/{id}/launch-browser", s.handleLaunchBrowser)
	mux.HandleFunc("POST /api/vaults/{id}/launch-app", s.handleLaunchDesktopApp)
	mux.HandleFunc("POST /api/vaults/{id}/launch-terminal", s.handleLaunchTerminal)
	mux.HandleFunc("GET /api/vaults/{id}/shell-script", s.handleVaultShellScript)
	mux.HandleFunc("GET /api/vaults/{id}/journal", s.handleGetVaultJournal)
	mux.HandleFunc("POST /api/vaults/{id}/journal/clear", s.handleClearVaultJournal)
	mux.HandleFunc("POST /api/vaults/{id}/block-host", s.handleBlockVaultHost)
	mux.HandleFunc("DELETE /api/vaults/{id}/block-host", s.handleUnblockVaultHost)

	// Container & Native Cages, Live Workspace Telemetry, Quarantine, PTY Terminal & Connect App
	mux.HandleFunc("POST /api/cages", s.handleCreateCage)
	mux.HandleFunc("POST /api/cages/preset-dual-agy", s.handlePresetDualAGY)
	mux.HandleFunc("POST /api/cages/build-image", s.handleBuildCageImage)
	mux.HandleFunc("POST /api/cages/folders", s.handleUpsertCageFolder)
	mux.HandleFunc("DELETE /api/cages/folders/{id}", s.handleDeleteCageFolder)
	mux.HandleFunc("DELETE /api/cages/{id}", s.handleDeleteCage)
	mux.HandleFunc("POST /api/cages/{id}/start", s.handleStartCage)
	mux.HandleFunc("POST /api/cages/{id}/one-click-start", s.handleOneClickStartCage)
	mux.HandleFunc("POST /api/cages/{id}/stop", s.handleStopCage)
	mux.HandleFunc("POST /api/cages/{id}/verify", s.handleVerifyCage)
	mux.HandleFunc("POST /api/cages/{id}/install-wrapper", s.handleInstallCageWrapper)
	mux.HandleFunc("GET /api/cages/{id}/t3", s.handleGetCageT3Status)
	mux.HandleFunc("POST /api/cages/{id}/t3/connect", s.handleConnectCageT3)
	mux.HandleFunc("DELETE /api/cages/{id}/t3/connect", s.handleDisconnectCageT3)
	mux.HandleFunc("POST /api/cages/{id}/meta", s.handleUpdateCageMeta)
	mux.HandleFunc("GET /api/cages/{id}/metrics", s.handleGetCageMetrics)
	mux.HandleFunc("POST /api/cages/{id}/ports/open", s.handleOpenCagePort)
	mux.HandleFunc("POST /api/cages/{id}/ports/close", s.handleCloseCagePort)
	mux.HandleFunc("GET /api/cages/{id}/quarantine", s.handleGetCageQuarantine)
	mux.HandleFunc("POST /api/cages/{id}/quarantine/accept", s.handleAcceptCageQuarantine)
	mux.HandleFunc("POST /api/cages/{id}/quarantine/revert", s.handleRevertCageQuarantine)
	mux.HandleFunc("POST /api/cages/{id}/probe", s.handleProbeCage)
	mux.HandleFunc("POST /api/cages/{id}/open-url", s.handleOpenCageURL)
	mux.HandleFunc("POST /api/cages/{id}/terminal/start", s.handleStartCageTerminal)
	mux.HandleFunc("GET /api/cages/{id}/terminal/{sid}/stream", s.handleStreamCageTerminal)
	mux.HandleFunc("POST /api/cages/{id}/terminal/{sid}/input", s.handleInputCageTerminal)
	mux.HandleFunc("POST /api/cages/{id}/terminal/{sid}/resize", s.handleResizeCageTerminal)
	mux.HandleFunc("POST /api/cages/{id}/terminal/{sid}/close", s.handleCloseCageTerminal)

	// Wave 2: Encrypted Profile Vault + TOTP, AI CLI Harnesses, Clone, .vaultnet Bundles & Idle Auto-Stop
	mux.HandleFunc("GET /api/cages/{id}/vault", s.handleListCageVault)
	mux.HandleFunc("POST /api/cages/{id}/vault", s.handleUpsertCageVault)
	mux.HandleFunc("DELETE /api/cages/{id}/vault/{entryId}", s.handleDeleteCageVault)
	mux.HandleFunc("POST /api/cages/{id}/vault/{entryId}/reveal", s.handleRevealCageVault)
	mux.HandleFunc("GET /api/cages/{id}/harnesses", s.handleListCageHarnesses)
	mux.HandleFunc("POST /api/cages/{id}/harnesses/install", s.handleInstallCageHarness)
	mux.HandleFunc("POST /api/cages/{id}/clone", s.handleCloneCage)
	mux.HandleFunc("POST /api/cages/{id}/export-bundle", s.handleExportCageBundle)
	mux.HandleFunc("POST /api/cages/import-bundle", s.handleImportCageBundle)
	mux.HandleFunc("POST /api/cages/{id}/idle/snooze", s.handleSnoozeCageIdle)
	mux.HandleFunc("POST /api/cages/{id}/idle/touch", s.handleTouchCageIdle)

	// External Editors & AI Managers (1-Click Connect App)
	mux.HandleFunc("GET /api/apps/external", s.handleListExternalApps)
	mux.HandleFunc("POST /api/apps/open", s.handleOpenExternalApp)
	mux.HandleFunc("POST /api/apps/reveal", s.handleRevealInFinder)

	// Per-Account Exit Profiles
	mux.HandleFunc("POST /api/accounts", s.handleCreateAccount)
	mux.HandleFunc("DELETE /api/accounts/{id}", s.handleDeleteAccount)
	mux.HandleFunc("POST /api/accounts/{id}/login", s.handleAccountLogin)

	// macOS pf Kill Switch
	mux.HandleFunc("GET /api/killswitch/preview", s.handleKillSwitchPreview)
	mux.HandleFunc("POST /api/killswitch/sync-google", s.handleKillSwitchSyncGoogle)
	mux.HandleFunc("POST /api/killswitch/mode", s.handleUpdateKillSwitchMode)
	mux.HandleFunc("POST /api/killswitch/enable", s.handleEnableKillSwitch)
	mux.HandleFunc("POST /api/killswitch/disable", s.handleDisableKillSwitch)

	// Personal VPS Setup, Same-ASN SNI Scanner, ~/.ssh/config & 1-Click SSH Deploy
	mux.HandleFunc("GET /api/vps/ssh-hosts", s.handleVPSSSHHosts)
	mux.HandleFunc("POST /api/vps/script", s.handleVPSScript)
	mux.HandleFunc("POST /api/vps/scan-sni", s.handleVPSScanSNI)
	mux.HandleFunc("POST /api/vps/probe-hostkey", s.handleVPSProbeHostKey)
	mux.HandleFunc("POST /api/vps/deploy", s.handleVPSDeploy)
	mux.HandleFunc("POST /api/vps/deploy/stream", s.handleVPSDeployStream)

	// Privacy Tools & Sanitized Diagnostics
	mux.HandleFunc("POST /api/privacy/strip-exif", s.handleStripEXIF)
	mux.HandleFunc("GET /api/diagnostics/export", s.handleExportDiagnostics)
	mux.HandleFunc("POST /api/history/clear", s.handleClearHistory)
	mux.HandleFunc("POST /api/preferences", s.handleUpdatePreferences)
	mux.HandleFunc("POST /api/preferences/reset", s.handleResetPreferences)
	mux.HandleFunc("GET /api/system/logs", s.handleSystemLogs)

	if s.uiFS != nil {
		fileServer := http.FileServer(http.FS(s.uiFS))
		serveIndex := func(w http.ResponseWriter) {
			raw, err := fs.ReadFile(s.uiFS, "index.html")
			if err != nil {
				http.Error(w, "UI index missing", http.StatusInternalServerError)
				return
			}
			html := string(raw)
			metaTag := fmt.Sprintf(`<meta name="vaultnet-token" content="%s" />`, s.sessionToken)
			if strings.Contains(html, "</head>") {
				html = strings.Replace(html, "</head>", "  "+metaTag+"\n  </head>", 1)
			} else {
				html = metaTag + html
			}
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.Header().Set("Cache-Control", "no-store")
			_, _ = io.WriteString(w, html)
		}
		mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
			if strings.HasPrefix(r.URL.Path, "/api/") {
				writeJSON(w, http.StatusNotFound, map[string]string{"error": "endpoint not found"})
				return
			}
			clean := strings.TrimPrefix(filepath.Clean(r.URL.Path), "/")
			if clean == "" || clean == "." || clean == "index.html" {
				serveIndex(w)
				return
			}
			if f, err := s.uiFS.Open(clean); err == nil {
				_ = f.Close()
				fileServer.ServeHTTP(w, r)
				return
			}
			serveIndex(w)
		})
	}

	return originGuardMiddleware(s.authMiddleware(mux))
}

func (s *Server) authMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.mu.RLock()
		reqAuth := s.requireAuth
		expected := s.sessionToken
		s.mu.RUnlock()

		if !reqAuth || r.Method == http.MethodOptions || !strings.HasPrefix(r.URL.Path, "/api/") {
			next.ServeHTTP(w, r)
			return
		}
		got := strings.TrimSpace(r.Header.Get("X-VaultNet-Token"))
		if got == "" {
			if auth := strings.TrimSpace(r.Header.Get("Authorization")); strings.HasPrefix(strings.ToLower(auth), "bearer ") {
				got = strings.TrimSpace(auth[7:])
			}
		}
		if got == "" {
			got = strings.TrimSpace(r.URL.Query().Get("token"))
		}
		if len(got) != len(expected) || subtle.ConstantTimeCompare([]byte(got), []byte(expected)) != 1 {
			writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized: invalid or missing session token"})
			return
		}
		next.ServeHTTP(w, r)
	})
}

func originGuardMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		origin := r.Header.Get("Origin")
		if origin != "" {
			u, err := url.Parse(origin)
			if err != nil || (u.Hostname() != "127.0.0.1" && u.Hostname() != "localhost") {
				writeJSON(w, http.StatusForbidden, map[string]string{"error": "cross-origin request rejected"})
				return
			}
			w.Header().Set("Access-Control-Allow-Origin", origin)
			w.Header().Set("Access-Control-Allow-Methods", "GET, POST, DELETE, OPTIONS")
			w.Header().Set("Access-Control-Allow-Headers", "Content-Type, Authorization, X-VaultNet-Token")
		}
		if r.Method == http.MethodOptions {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		next.ServeHTTP(w, r)
	})
}

type sanitizedNode struct {
	ID              string             `json:"id"`
	Name            string             `json:"name"`
	Protocol        types.NodeProtocol `json:"protocol"`
	Server          string             `json:"server"`
	Port            int                `json:"port"`
	SNI             string             `json:"sni,omitempty"`
	Transport       string             `json:"transport,omitempty"`
	XHTTPMode       string             `json:"xhttp_mode,omitempty"`
	HasReality      bool               `json:"has_reality"`
	HasAuth         bool               `json:"has_auth"`
	Country         string             `json:"country,omitempty"`
	Source          string             `json:"source,omitempty"`
	SubscriptionID  string             `json:"subscription_id,omitempty"`
	UnderlyingProxy string             `json:"underlying_proxy,omitempty"`
	LastLatencyMs   int                `json:"last_latency_ms,omitempty"`
	CreatedAt       time.Time          `json:"created_at"`
	StrippedDirects int                `json:"stripped_directs,omitempty"`
}

func sanitizeNodes(nodes []types.ProxyNode) []sanitizedNode {
	out := make([]sanitizedNode, 0, len(nodes))
	for _, n := range nodes {
		out = append(out, sanitizedNode{
			ID:              n.ID,
			Name:            n.Name,
			Protocol:        n.Protocol,
			Server:          n.Server,
			Port:            n.Port,
			SNI:             n.SNI,
			Transport:       n.Transport,
			XHTTPMode:       n.XHTTPMode,
			HasReality:      n.PublicKey != "",
			HasAuth:         n.UUID != "" || n.Password != "" || n.PrivateKey != "",
			Country:         n.Country,
			Source:          n.Source,
			SubscriptionID:  n.SubscriptionID,
			UnderlyingProxy: n.UnderlyingProxy,
			LastLatencyMs:   n.LastLatencyMs,
			CreatedAt:       n.CreatedAt,
			StrippedDirects: n.StrippedDirects,
		})
	}
	return out
}

func sanitizeSubscriptions(subs []types.Subscription) []types.Subscription {
	out := make([]types.Subscription, 0, len(subs))
	for _, sub := range subs {
		cp := sub
		if u, err := url.Parse(sub.URL); err == nil && u.Hostname() != "" {
			if cp.HostHint == "" {
				cp.HostHint = u.Hostname()
			}
			cp.URL = u.Scheme + "://" + u.Hostname() + "/•••"
		} else {
			cp.URL = "<redacted>"
		}
		out = append(out, cp)
	}
	return out
}

func (s *Server) handleGetState(w http.ResponseWriter, r *http.Request) {
	snap := s.store.Snapshot()

	runtimes := make(map[string]types.VaultRuntime, len(snap.Vaults))
	s.mu.RLock()
	for _, v := range snap.Vaults {
		if g, ok := s.gates[v.ID]; ok {
			rt := g.Runtime()
			if running, pid, _ := s.proxyMgr.Status(v.ID); running {
				rt.SidecarPID = pid
			}
			runtimes[v.ID] = rt
		} else {
			runtimes[v.ID] = types.VaultRuntime{
				VaultID: v.ID,
				State:   types.GateClosed,
			}
		}
	}
	s.mu.RUnlock()

	env := s.getEnvironmentCached(r.Context())

	vaults := snap.Vaults
	if vaults == nil {
		vaults = []types.VaultConfig{}
	}
	accts := snap.Accounts
	if accts == nil {
		accts = []types.AccountProfile{}
	}
	lastScans := snap.LastScans
	if lastScans == nil {
		lastScans = []types.ScanReport{}
	}
	lastChannels := snap.LastChannels
	if lastChannels == nil {
		lastChannels = []types.ChannelTestReport{}
	}

	sysRT := s.inspectSystemRuntimeCached(snap.Routing, snap.KillSwitch)
	s.mu.RLock()
	sysRT.LastWakeAt = s.lastWakeAt
	s.mu.RUnlock()

	cageList := snap.Cages
	if cageList == nil {
		cageList = []types.AGYCageConfig{}
	}
	cageFolders := snap.CageFolders
	if cageFolders == nil {
		cageFolders = []types.ProfileFolder{}
	}
	cageStatuses := make(map[string]types.AGYCageStatus, len(cageList))
	runningMap := make(map[string]bool, len(cageList))
	if len(cageList) > 0 {
		var wg sync.WaitGroup
		var statusMu sync.Mutex
		sem := make(chan struct{}, 4)
		for _, c := range cageList {
			wg.Add(1)
			go func(cage types.AGYCageConfig) {
				defer wg.Done()
				sem <- struct{}{}
				defer func() { <-sem }()
				vrt := runtimes[cage.VaultID]
				tz := ""
				if v, ok := findVault(vaults, cage.VaultID); ok {
					tz = v.Timezone
				}
				st := s.inspectCageCached(r.Context(), cage, vrt, tz)
				statusMu.Lock()
				cageStatuses[cage.ID] = st
				runningMap[cage.ID] = st.Running
				statusMu.Unlock()
			}(c)
		}
		wg.Wait()
	}
	idleStatuses, _ := s.idleMon.Evaluate(cageList, runningMap, time.Now().UTC())
	vaultCounts := map[string]types.VaultCageSummary{}
	if s.vaultStore != nil {
		vaultCounts = s.vaultStore.CountsByCage()
	}
	containerEngine := s.inspectEngineCached(r.Context())

	prefs := store.DefaultPreferences()
	if snap.Preferences != nil {
		prefs = *snap.Preferences
		store.NormalizePreferences(&prefs)
	}
	prefs.LaunchAtLogin = sysctrl.IsLaunchAtLoginEnabled()

	writeJSON(w, http.StatusOK, map[string]any{
		"preferences":      prefs,
		"nodes":            sanitizeNodes(snap.Nodes),
		"subscriptions":    sanitizeSubscriptions(snap.Subscriptions),
		"vaults":           vaults,
		"cages":            cageList,
		"cage_folders":     cageFolders,
		"cage_statuses":    cageStatuses,
		"idle_statuses":    idleStatuses,
		"vault_counts":     vaultCounts,
		"container_engine": containerEngine,
		"accounts":         accts,
		"runtimes":         runtimes,
		"routing":          snap.Routing,
		"kill_switch":      snap.KillSwitch,
		"system":           sysRT,
		"last_scans":       lastScans,
		"last_channels":    lastChannels,
		"environment": map[string]any{
			"sing_box_path":    env.singBoxPath,
			"sing_box_version": env.singBoxVersion,
			"xray_path":        env.xrayPath,
			"xray_version":     env.xrayVersion,
			"helper_installed": env.helperInstalled,
			"helper_version":   env.helperVersion,
			"physical_nic":     env.physicalNIC,
			"browsers":         env.browsers,
			"desktop_apps":     env.desktopApps,
			"data_dir":         s.store.DataDir(),
		},
	})
}

func (s *Server) buildScanOptions(target string) (scanner.Options, error) {
	snap := s.store.Snapshot()
	timeoutSec := 7
	if snap.Preferences != nil && snap.Preferences.ScanTimeoutSec >= 3 && snap.Preferences.ScanTimeoutSec <= 30 {
		timeoutSec = snap.Preferences.ScanTimeoutSec
	}
	opts := scanner.Options{Timeout: time.Duration(timeoutSec) * time.Second}
	if target == "" || target == "host" {
		opts.Target = "host"
		opts.TargetLabel = "Host Network (OS Routing)"
		return opts, nil
	}

	vaultID, isVault := strings.CutPrefix(target, "vault:")
	if !isVault || strings.TrimSpace(vaultID) == "" {
		return scanner.Options{}, fmt.Errorf("invalid scan target %q (expected host or vault:<id>)", target)
	}
	found, ok := findVault(snap.Vaults, vaultID)
	if !ok {
		return scanner.Options{}, fmt.Errorf("safebox %q not found", vaultID)
	}
	s.mu.RLock()
	g := s.gates[vaultID]
	s.mu.RUnlock()
	if g == nil || g.Runtime().State != types.GateOpen {
		return scanner.Options{}, fmt.Errorf("safebox %q is not active (arm it first)", found.Name)
	}
	opts.Target = target
	opts.TargetLabel = fmt.Sprintf("Safebox: %s (127.0.0.1:%d)", found.Name, found.ListenPort)
	opts.ProxyURL = fmt.Sprintf("socks5://127.0.0.1:%d", found.ListenPort)
	opts.ExpectedAnchorIP = g.Anchor().ExpectedIP
	opts.ExpectedCountry = found.CountryCode
	opts.ExpectedTimezone = found.Timezone
	return opts, nil
}

func (s *Server) saveScanReport(rep types.ScanReport) {
	_ = s.store.Update(func(st *types.AppState) error {
		st.LastScans = append([]types.ScanReport{rep}, st.LastScans...)
		if len(st.LastScans) > 10 {
			st.LastScans = st.LastScans[:10]
		}
		return nil
	})
}

func (s *Server) saveChannelReport(rep types.ChannelTestReport) {
	_ = s.store.Update(func(st *types.AppState) error {
		st.LastChannels = append([]types.ChannelTestReport{rep}, st.LastChannels...)
		if len(st.LastChannels) > 10 {
			st.LastChannels = st.LastChannels[:10]
		}
		return nil
	})
}

func (s *Server) handleScan(w http.ResponseWriter, r *http.Request) {
	var body *struct {
		Target json.RawMessage `json:"target"`
	}
	var target string
	decoder := json.NewDecoder(io.LimitReader(r.Body, 4096))
	if err := decoder.Decode(&body); err != io.EOF {
		if err != nil || body == nil || decoder.Decode(new(json.RawMessage)) != io.EOF {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid scan payload"})
			return
		}
		if body.Target != nil && (string(body.Target) == "null" || json.Unmarshal(body.Target, &target) != nil) {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "scan target must be a string"})
			return
		}
	}
	opts, err := s.buildScanOptions(target)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	rep, err := scanner.Run(r.Context(), opts)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	s.saveScanReport(rep)
	writeJSON(w, http.StatusOK, rep)
}

func (s *Server) handleScanStream(w http.ResponseWriter, r *http.Request) {
	target := r.URL.Query().Get("target")
	opts, err := s.buildScanOptions(target)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	flusher, ok := w.(http.Flusher)
	if !ok {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "streaming unsupported"})
		return
	}

	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")

	var writeMu sync.Mutex
	sendEvent := func(eventName string, payload any) {
		b, err := json.Marshal(payload)
		if err != nil {
			return
		}
		writeMu.Lock()
		defer writeMu.Unlock()
		_, _ = fmt.Fprintf(w, "event: %s\ndata: %s\n\n", eventName, b)
		flusher.Flush()
	}

	opts.OnProgress = func(ev scanner.ProgressEvent) {
		sendEvent("progress", ev)
	}

	rep, err := scanner.Run(r.Context(), opts)
	if err != nil {
		sendEvent("error", map[string]string{"error": err.Error()})
		return
	}
	s.saveScanReport(rep)
	sendEvent("report", rep)
}

func (s *Server) handleScanCompare(w http.ResponseWriter, r *http.Request) {
	s.scanCompare(w, r, scanner.Run)
}

func (s *Server) scanCompare(w http.ResponseWriter, r *http.Request, run func(context.Context, scanner.Options) (types.ScanReport, error)) {
	var body struct {
		VaultID string `json:"vault_id"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&body); err != nil || body.VaultID == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "vault_id is required"})
		return
	}
	vaultOpts, err := s.buildScanOptions("vault:" + body.VaultID)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	hostOpts, err := s.buildScanOptions("host")
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}

	var (
		wg                sync.WaitGroup
		hostRep, vaultRep types.ScanReport
		hostErr, vaultErr error
	)
	wg.Add(2)
	go func() {
		defer wg.Done()
		hostRep, hostErr = run(r.Context(), hostOpts)
	}()
	go func() {
		defer wg.Done()
		vaultRep, vaultErr = run(r.Context(), vaultOpts)
	}()
	wg.Wait()

	if hostErr != nil || vaultErr != nil {
		writeJSON(w, http.StatusBadGateway, map[string]string{"error": fmt.Sprintf("compare scan failed (host=%v, vault=%v)", hostErr, vaultErr)})
		return
	}

	hostIP, vaultIP := net.ParseIP(hostRep.PrimaryIP), net.ParseIP(vaultRep.PrimaryIP)
	differentIPs := hostIP != nil && vaultIP != nil && !hostIP.Equal(vaultIP)
	var summary string
	switch {
	case hostIP == nil || vaultIP == nil:
		summary = "Could not verify the primary IP for both Host Network and Safebox."
	case differentIPs:
		summary = "Host Network and Safebox reported different primary IPs. This comparison checks only the primary IPs."
	default:
		summary = "Host Network and Safebox reported the same primary IP."
	}
	writeJSON(w, http.StatusOK, types.ScanCompareReport{
		Host:        hostRep,
		Safebox:     vaultRep,
		IPsIsolated: differentIPs,
		Summary:     summary,
	})
}

func (s *Server) handleChannelTestStream(w http.ResponseWriter, r *http.Request) {
	target := r.URL.Query().Get("target")
	samples, _ := strconv.Atoi(r.URL.Query().Get("samples"))
	if samples <= 0 {
		samples = 24
	}
	includeSpeed := r.URL.Query().Get("speed") == "true" || r.URL.Query().Get("speed") == "1"

	scanOpts, err := s.buildScanOptions(target)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}

	flusher, ok := w.(http.Flusher)
	if !ok {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "streaming unsupported"})
		return
	}
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")

	var writeMu sync.Mutex
	sendEvent := func(name string, payload any) {
		b, err := json.Marshal(payload)
		if err != nil {
			return
		}
		writeMu.Lock()
		defer writeMu.Unlock()
		_, _ = fmt.Fprintf(w, "event: %s\ndata: %s\n\n", name, b)
		flusher.Flush()
	}

	rep, err := channeltest.Run(r.Context(), channeltest.Options{
		Target:       scanOpts.Target,
		TargetLabel:  scanOpts.TargetLabel,
		ProxyURL:     scanOpts.ProxyURL,
		SampleCount:  samples,
		IncludeSpeed: includeSpeed,
		OnProgress: func(ev channeltest.ProgressEvent) {
			sendEvent("progress", ev)
		},
	})
	if err != nil {
		sendEvent("error", map[string]string{"error": err.Error()})
		return
	}
	s.saveChannelReport(rep)
	sendEvent("report", rep)
}

func (s *Server) handleScanMarkdown(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Report types.ScanReport `json:"report"`
		HideIP bool             `json:"hide_ip"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid payload"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{
		"markdown": scanner.FormatMarkdown(body.Report, body.HideIP),
	})
}

func (s *Server) handleDiscoverLocalClients(w http.ResponseWriter, r *http.Request) {
	sources := aggregator.DiscoverLocalClients("")
	if sources == nil {
		sources = []types.LocalClientSource{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"sources": sources})
}

func (s *Server) handleImportLocalClient(w http.ResponseWriter, r *http.Request) {
	var body struct {
		SourceID string `json:"source_id"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&body); err != nil || body.SourceID == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "source_id is required"})
		return
	}
	sources := aggregator.DiscoverLocalClients("")
	var chosen *types.LocalClientSource
	for i := range sources {
		if sources[i].ID == body.SourceID {
			chosen = &sources[i]
			break
		}
	}
	if chosen == nil {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "local client source not found"})
		return
	}
	nodes, audit, err := aggregator.ImportLocalSource(*chosen)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error(), "audit": audit})
		return
	}
	if err := s.store.Update(func(st *types.AppState) error {
		mergeImportedNodesInPlace(st, nodes)
		return nil
	}); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"imported": sanitizeNodes(nodes),
		"audit":    audit,
	})
}

func (s *Server) handleAddSubscription(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Name           string `json:"name"`
		URL            string `json:"url"`
		ViaProxyURL    string `json:"via_proxy_url"`
		ViaProxy       bool   `json:"via_proxy"`
		AutoUpdate     *bool  `json:"auto_update"`
		UpdateHours    int    `json:"update_hours"`
		SmartEnabled   bool   `json:"smart_enabled"`
		SmartStrategy  string `json:"smart_strategy"`
		IncludeFilter  string `json:"include_filter"`
		ExcludeFilter  string `json:"exclude_filter"`
		AutoPingOnSync *bool  `json:"auto_ping_on_sync"`
		AutoSelectBest bool   `json:"auto_select_best"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 16384)).Decode(&body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid payload"})
		return
	}
	autoUpd := true
	if body.AutoUpdate != nil {
		autoUpd = *body.AutoUpdate
	}
	autoPing := body.SmartEnabled
	if body.AutoPingOnSync != nil {
		autoPing = *body.AutoPingOnSync
	}
	strategy := strings.TrimSpace(body.SmartStrategy)
	if strategy == "" && body.SmartEnabled {
		strategy = "lowest_latency"
	}
	sub := types.Subscription{
		ID:             aggregator.NewSubscriptionID(),
		Name:           strings.TrimSpace(body.Name),
		URL:            strings.TrimSpace(body.URL),
		AutoUpdate:     autoUpd,
		UpdateHours:    body.UpdateHours,
		SmartEnabled:   body.SmartEnabled,
		SmartStrategy:  strategy,
		IncludeFilter:  strings.TrimSpace(body.IncludeFilter),
		ExcludeFilter:  strings.TrimSpace(body.ExcludeFilter),
		AutoPingOnSync: autoPing,
		AutoSelectBest: body.AutoSelectBest,
		ViaProxy:       body.ViaProxy,
		CreatedAt:      time.Now().UTC(),
	}
	viaURL := strings.TrimSpace(body.ViaProxyURL)
	if viaURL == "" && sub.ViaProxy {
		viaURL = s.pickActiveProxyForFetch()
	}
	created, audit, err := s.addOrUpdateSubscription(r.Context(), sub, viaURL)
	if err != nil {
		writeJSON(w, http.StatusBadGateway, map[string]any{"error": redact.Text(err.Error()), "audit": audit})
		return
	}

	var latencies map[string]int
	if created.SmartEnabled || created.AutoPingOnSync {
		pCtx, cancel := context.WithTimeout(r.Context(), 12*time.Second)
		latencies, _ = s.pingSubscriptionNodes(pCtx, created.ID, "tcp")
		cancel()
		if created.AutoSelectBest {
			_, _ = s.applyBestSubscriptionRouting(r.Context(), created.ID, created.SmartStrategy == "lowest_latency" || created.SmartStrategy == "failover")
		}
		for _, cur := range s.store.Snapshot().Subscriptions {
			if cur.ID == created.ID {
				created = cur
				break
			}
		}
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"subscription": sanitizeSubscriptions([]types.Subscription{created})[0],
		"audit":        audit,
		"latencies":    latencies,
	})
}

func (s *Server) addOrUpdateSubscription(ctx context.Context, sub types.Subscription, viaProxyURL string) (types.Subscription, types.ImportAudit, error) {
	nodes, meta, audit, err := aggregator.FetchSubscriptionWithMeta(ctx, sub, viaProxyURL)
	if err != nil {
		return sub, audit, err
	}
	if sub.Name == "" || sub.Name == "Subscription" {
		if meta.Title != "" {
			sub.Name = meta.Title
		} else if meta.HostHint != "" {
			sub.Name = meta.HostHint
		} else {
			sub.Name = "Subscription"
		}
		for i := range nodes {
			nodes[i].Source = "Sub: " + sub.Name
		}
	}
	if sub.UpdateHours <= 0 {
		if meta.UpdateHours > 0 {
			sub.UpdateHours = meta.UpdateHours
		} else {
			sub.UpdateHours = 6
		}
	}
	now := time.Now().UTC()
	sub.HostHint = meta.HostHint
	sub.NodeCount = len(nodes)
	sub.HasUserinfo = meta.HasUserinfo
	sub.UploadBytes = meta.UploadBytes
	sub.DownloadBytes = meta.DownloadBytes
	sub.TotalBytes = meta.TotalBytes
	sub.ExpireUnix = meta.ExpireUnix
	sub.QuotaNote = meta.QuotaNote
	sub.SupportURL = meta.SupportURL
	sub.LastUpdatedAt = &now
	sub.LastAudit = audit
	sub.LastError = ""

	if err := s.store.Update(func(st *types.AppState) error {
		// If identical subscription URL already exists, refresh it in place instead of duplicating
		for i := range st.Subscriptions {
			if strings.EqualFold(strings.TrimSpace(st.Subscriptions[i].URL), sub.URL) {
				existingID := st.Subscriptions[i].ID
				for j := range nodes {
					nodes[j].SubscriptionID = existingID
				}
				if _, mErr := aggregator.MergeSubscriptionNodes(st, existingID, nodes); mErr != nil {
					return mErr
				}
				sub.ID = existingID
				sub.CreatedAt = st.Subscriptions[i].CreatedAt
				st.Subscriptions[i] = sub
				return nil
			}
		}
		st.Subscriptions = append(st.Subscriptions, sub)
		mergeImportedNodesInPlace(st, nodes)
		return nil
	}); err != nil {
		return sub, audit, err
	}
	return sub, audit, nil
}

func (s *Server) refreshOneSubscription(ctx context.Context, id string) (types.ImportAudit, int, error) {
	snap := s.store.Snapshot()
	var target *types.Subscription
	for i := range snap.Subscriptions {
		if snap.Subscriptions[i].ID == id {
			cp := snap.Subscriptions[i]
			target = &cp
			break
		}
	}
	if target == nil {
		return types.ImportAudit{}, 0, errors.New("subscription not found")
	}
	viaURL := ""
	if target.ViaProxy {
		viaURL = s.pickActiveProxyForFetch()
	}
	fresh, meta, audit, err := aggregator.FetchSubscriptionWithMeta(ctx, *target, viaURL)
	if err != nil {
		_ = s.store.Update(func(st *types.AppState) error {
			for i := range st.Subscriptions {
				if st.Subscriptions[i].ID == id {
					st.Subscriptions[i].LastError = redact.Text(err.Error())
					break
				}
			}
			return nil
		})
		return audit, 0, err
	}
	var protectedKept int
	if err := s.store.Update(func(st *types.AppState) error {
		var mErr error
		protectedKept, mErr = aggregator.MergeSubscriptionNodes(st, id, fresh)
		if mErr != nil {
			return mErr
		}
		now := time.Now().UTC()
		for i := range st.Subscriptions {
			if st.Subscriptions[i].ID == id {
				if (st.Subscriptions[i].Name == "" || st.Subscriptions[i].Name == "Subscription") && meta.Title != "" {
					st.Subscriptions[i].Name = meta.Title
				}
				if meta.HostHint != "" {
					st.Subscriptions[i].HostHint = meta.HostHint
				}
				if meta.HasUserinfo || meta.TotalBytes > 0 || meta.DownloadBytes > 0 || meta.UploadBytes > 0 {
					st.Subscriptions[i].HasUserinfo = true
					st.Subscriptions[i].UploadBytes = meta.UploadBytes
					st.Subscriptions[i].DownloadBytes = meta.DownloadBytes
					st.Subscriptions[i].TotalBytes = meta.TotalBytes
				}
				if meta.HasUserinfo || meta.ExpireUnix > 0 {
					st.Subscriptions[i].ExpireUnix = meta.ExpireUnix
				}
				if meta.QuotaNote != "" || meta.HasUserinfo {
					st.Subscriptions[i].QuotaNote = meta.QuotaNote
				}
				if meta.UpdateHours > 0 && st.Subscriptions[i].UpdateHours <= 0 {
					st.Subscriptions[i].UpdateHours = meta.UpdateHours
				}
				if meta.SupportURL != "" {
					st.Subscriptions[i].SupportURL = meta.SupportURL
				}
				st.Subscriptions[i].NodeCount = len(fresh)
				st.Subscriptions[i].LastUpdatedAt = &now
				st.Subscriptions[i].LastAudit = audit
				st.Subscriptions[i].LastError = ""
				break
			}
		}
		return nil
	}); err != nil {
		return audit, 0, err
	}
	if target.SmartEnabled || target.AutoPingOnSync {
		pCtx, cancel := context.WithTimeout(ctx, 12*time.Second)
		_, _ = s.pingSubscriptionNodes(pCtx, id, "tcp")
		cancel()
		if target.AutoSelectBest {
			_, _ = s.applyBestSubscriptionRouting(ctx, id, target.SmartStrategy == "lowest_latency" || target.SmartStrategy == "failover")
		}
	}
	return audit, protectedKept, nil
}

func (s *Server) handleRefreshSubscription(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	audit, protectedKept, err := s.refreshOneSubscription(r.Context(), id)
	if err != nil {
		status := http.StatusBadGateway
		if err.Error() == "subscription not found" {
			status = http.StatusNotFound
		}
		writeJSON(w, status, map[string]any{"error": redact.Text(err.Error()), "audit": audit})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"audit":          audit,
		"protected_kept": protectedKept,
	})
}

func (s *Server) handleDeleteSubscription(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if err := s.store.Update(func(st *types.AppState) error {
		nextSubs := make([]types.Subscription, 0, len(st.Subscriptions))
		for _, sub := range st.Subscriptions {
			if sub.ID != id {
				nextSubs = append(nextSubs, sub)
			}
		}
		st.Subscriptions = nextSubs
		removedIDs := make(map[string]bool)
		nextNodes := make([]types.ProxyNode, 0, len(st.Nodes))
		for _, n := range st.Nodes {
			if n.SubscriptionID == id {
				removedIDs[n.ID] = true
			} else {
				nextNodes = append(nextNodes, n)
			}
		}
		st.Nodes = nextNodes
		pruneDeletedNodeRefs(st, removedIDs)
		return nil
	}); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "deleted"})
}

func pruneDeletedNodeRefs(st *types.AppState, removed map[string]bool) {
	if len(removed) == 0 {
		return
	}
	filterIDs := func(ids []string) []string {
		if len(ids) == 0 {
			return ids
		}
		out := make([]string, 0, len(ids))
		for _, nid := range ids {
			if !removed[nid] {
				out = append(out, nid)
			}
		}
		return out
	}
	if removed[st.Routing.ActiveNodeID] {
		st.Routing.ActiveNodeID = ""
	}
	if removed[st.Routing.ExitHopNodeID] {
		st.Routing.ExitHopNodeID = ""
	}
	st.Routing.TransitNodeIDs = filterIDs(st.Routing.TransitNodeIDs)
	if st.Routing.ActiveNodeID == "" && len(st.Routing.TransitNodeIDs) > 0 {
		st.Routing.ActiveNodeID = st.Routing.TransitNodeIDs[0]
	}
	for i := range st.Vaults {
		if removed[st.Vaults[i].NodeID] {
			st.Vaults[i].NodeID = ""
		}
		if removed[st.Vaults[i].ExitHopNodeID] {
			st.Vaults[i].ExitHopNodeID = ""
		}
		st.Vaults[i].TransitNodeIDs = filterIDs(st.Vaults[i].TransitNodeIDs)
		if st.Vaults[i].NodeID == "" && len(st.Vaults[i].TransitNodeIDs) > 0 {
			st.Vaults[i].NodeID = st.Vaults[i].TransitNodeIDs[0]
		}
	}
}

func (s *Server) handleImportNodes(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Input  string `json:"input"`
		Source string `json:"source"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 512<<10)).Decode(&body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid json"})
		return
	}
	src := strings.TrimSpace(body.Source)
	if src == "" {
		src = "Manual"
	}
	// If the user pasted a subscription URL into Paste Links, register & fetch it as a Subscription automatically.
	if proxy.LooksLikeSubscriptionURL(body.Input) {
		sub := types.Subscription{
			ID:          aggregator.NewSubscriptionID(),
			Name:        "",
			URL:         strings.TrimSpace(body.Input),
			AutoUpdate:  true,
			UpdateHours: 6,
			CreatedAt:   time.Now().UTC(),
		}
		created, audit, sErr := s.addOrUpdateSubscription(r.Context(), sub, "")
		if sErr != nil {
			writeJSON(w, http.StatusBadGateway, map[string]any{"error": redact.Text(sErr.Error()), "audit": audit})
			return
		}
		snap := s.store.Snapshot()
		var subNodes []types.ProxyNode
		for _, n := range snap.Nodes {
			if n.SubscriptionID == created.ID {
				subNodes = append(subNodes, n)
			}
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"imported":         sanitizeNodes(subNodes),
			"subscription":     sanitizeSubscriptions([]types.Subscription{created})[0],
			"stripped_directs": audit.StrippedDirects,
			"audit":            audit,
		})
		return
	}
	nodes, audit, err := proxy.ParseInputWithAudit(body.Input, src)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error(), "audit": audit})
		return
	}
	if err := s.store.Update(func(st *types.AppState) error {
		mergeImportedNodesInPlace(st, nodes)
		return nil
	}); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"imported":         sanitizeNodes(nodes),
		"stripped_directs": audit.StrippedDirects,
		"audit":            audit,
	})
}

func (s *Server) handleDeleteNode(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if err := s.store.Update(func(st *types.AppState) error {
		next := make([]types.ProxyNode, 0, len(st.Nodes))
		for _, n := range st.Nodes {
			if n.ID != id {
				next = append(next, n)
			}
		}
		st.Nodes = next
		pruneDeletedNodeRefs(st, map[string]bool{id: true})
		return nil
	}); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "deleted"})
}

func (s *Server) handleUpdateRouting(w http.ResponseWriter, r *http.Request) {
	var next types.RoutingConfig
	if err := json.NewDecoder(io.LimitReader(r.Body, 256<<10)).Decode(&next); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid routing payload"})
		return
	}
	if next.Mode == "" {
		next.Mode = types.RoutingSmartSplit
	}
	if next.TUNInterface == "" {
		next.TUNInterface = "utun99"
	}
	if next.RemoteDoH == "" {
		next.RemoteDoH = firstNonEmptyStr(next.DNS.RemoteDoH, "1.1.1.1")
	}
	if next.DNS.RemoteDoH == "" {
		next.DNS.RemoteDoH = next.RemoteDoH
	}
	next.RemoteDoH = next.DNS.RemoteDoH
	if len(next.DNS.BootstrapServers) == 0 {
		next.DNS.BootstrapServers = []string{"1.1.1.1", "9.9.9.9", "223.5.5.5"}
	}
	if next.DNS.Strategy == "" {
		next.DNS.Strategy = "ipv4_only"
	}
	if next.DNS.StaticHosts == nil {
		next.DNS.StaticHosts = map[string]string{}
	}
	// Keep single-node TransitNodeIDs synchronized with ActiveNodeID so dropdown protocol switches always take effect.
	if next.ActiveNodeID != "" && len(next.TransitNodeIDs) <= 1 {
		next.TransitNodeIDs = []string{next.ActiveNodeID}
	}
	if err := s.store.Update(func(st *types.AppState) error {
		st.Routing = next
		st.KillSwitch.TUNInterface = next.TUNInterface
		return nil
	}); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, next)
}

func (s *Server) handleSystemSingBoxConfig(w http.ResponseWriter, r *http.Request) {
	snap := s.store.Snapshot()
	if snap.Routing.Mode == types.RoutingProxyOnly {
		writeJSON(w, http.StatusOK, map[string]any{
			"enabled": false,
			"message": "System VPN is set to Safeboxes-Only mode. Switch to Smart Split or Full Tunnel to generate a TUN config.",
		})
		return
	}
	transitPool := resolveTransitPool(snap.Nodes, snap.Routing.ActiveNodeID, snap.Routing.TransitNodeIDs)
	if len(transitPool) == 0 {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "No active proxy node selected. Import and select at least one node first."})
		return
	}
	var exitHop *types.ProxyNode
	if snap.Routing.ExitHopNodeID != "" {
		if n, ok := findNode(snap.Nodes, snap.Routing.ExitHopNodeID); ok {
			exitHop = &n
		}
	}

	cfgBytes, err := proxy.BuildSystemVPNChainConfig(snap.Routing, transitPool, exitHop)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}

	validated := false
	validationErr := ""
	if err := proxy.ValidateWithSingBox(r.Context(), cfgBytes); err == nil {
		validated = true
	} else {
		validationErr = err.Error()
	}

	cfgPath := filepath.Join(s.store.DataDir(), "system-vpn.singbox.json")
	_ = os.WriteFile(cfgPath, cfgBytes, 0o600)

	writeJSON(w, http.StatusOK, map[string]any{
		"enabled":        true,
		"config_path":    cfgPath,
		"config_json":    string(cfgBytes),
		"validated":      validated,
		"validation_err": validationErr,
		"run_command":    fmt.Sprintf("sudo sing-box run -c %q", cfgPath),
	})
}

func (s *Server) handleCreateVault(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Name            string                 `json:"name"`
		AccountLabel    string                 `json:"account_label"`
		CountryCode     string                 `json:"country_code"`
		Timezone        string                 `json:"timezone"`
		AutoSyncTZ      bool                   `json:"auto_sync_tz"`
		Locale          string                 `json:"locale"`
		BadgeColor      string                 `json:"badge_color"`
		NodeID          string                 `json:"node_id"`
		TransitNodeIDs  []string               `json:"transit_node_ids"`
		TransitStrategy types.TransitStrategy  `json:"transit_strategy"`
		ExitHopNodeID   string                 `json:"exit_hop_node_id"`
		TLSSplit        bool                   `json:"tls_split"`
		AllowIPv6       *bool                  `json:"allow_ipv6"`
		Disposable      bool                   `json:"disposable"`
		CustomRemoteDoH string                 `json:"custom_remote_doh"`
		AnchorPolicy    types.ExitAnchorPolicy `json:"anchor_policy"`
		TargetApps      []string               `json:"target_apps"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 64<<10)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid vault payload"})
		return
	}
	if strings.TrimSpace(req.Name) == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "vault name is required"})
		return
	}
	if req.AnchorPolicy == "" {
		req.AnchorPolicy = types.AnchorStatic
	}
	if req.Timezone == "" {
		req.Timezone = "America/New_York"
	}
	if req.Locale == "" {
		req.Locale = "en_US.UTF-8"
	}
	if req.BadgeColor == "" {
		req.BadgeColor = "#3CF59A"
	}
	if req.TransitStrategy == "" {
		req.TransitStrategy = types.TransitLowestLatency
	}
	if req.NodeID == "" && len(req.TransitNodeIDs) > 0 {
		req.NodeID = req.TransitNodeIDs[0]
	}

	s.vaultOpMu.Lock()
	defer s.vaultOpMu.Unlock()

	var created types.VaultConfig
	if err := s.store.Update(func(st *types.AppState) error {
		listenPort, sidecarPort, err := allocateVaultPorts(s.usedVaultPorts(st.Vaults), loopbackTCPPortAvailable)
		if err != nil {
			return err
		}
		allowIPv6 := st.Routing.DNS.Strategy == "prefer_ipv6"
		if req.AllowIPv6 != nil {
			allowIPv6 = *req.AllowIPv6
		}
		id := "vault-" + randHex(4)
		created = types.VaultConfig{
			ID:              id,
			Name:            strings.TrimSpace(req.Name),
			AccountLabel:    strings.TrimSpace(req.AccountLabel),
			BadgeColor:      req.BadgeColor,
			CountryCode:     strings.ToUpper(strings.TrimSpace(req.CountryCode)),
			Timezone:        req.Timezone,
			AutoSyncTZ:      req.AutoSyncTZ,
			Locale:          req.Locale,
			ListenPort:      listenPort,
			SidecarPort:     sidecarPort,
			NodeID:          req.NodeID,
			TransitNodeIDs:  req.TransitNodeIDs,
			TransitStrategy: req.TransitStrategy,
			ExitHopNodeID:   req.ExitHopNodeID,
			PhysicalNIC:     proxy.DetectPhysicalNIC(),
			TLSSplit:        req.TLSSplit,
			AllowIPv6:       allowIPv6,
			Anchor: types.ExitAnchor{
				Policy:  req.AnchorPolicy,
				Country: strings.ToUpper(strings.TrimSpace(req.CountryCode)),
			},
			ProfileDir:      filepath.Join(s.store.DataDir(), "profiles", id),
			Disposable:      req.Disposable,
			ClaudeConfigDir: filepath.Join(s.store.DataDir(), "claude-configs", id),
			CustomRemoteDoH: strings.TrimSpace(req.CustomRemoteDoH),
			TargetApps:      req.TargetApps,
			CreatedAt:       time.Now().UTC(),
		}
		st.Vaults = append(st.Vaults, created)
		return nil
	}); err != nil {
		status := http.StatusInternalServerError
		if errors.Is(err, errVaultPortsUnavailable) {
			status = http.StatusConflict
		}
		writeJSON(w, status, map[string]string{"error": err.Error()})
		return
	}

	writeJSON(w, http.StatusOK, created)
}

func (s *Server) handleDeleteVault(w http.ResponseWriter, r *http.Request) {
	s.vaultOpMu.Lock()
	defer s.vaultOpMu.Unlock()

	id := r.PathValue("id")
	if err := checkVaultReferences(s.store.Snapshot(), id); err != nil {
		writeJSON(w, http.StatusConflict, map[string]string{"error": err.Error()})
		return
	}

	removed := types.VaultConfig{ID: id}
	var conflict error
	if err := s.store.Update(func(st *types.AppState) error {
		if conflict = checkVaultReferences(*st, id); conflict != nil {
			return conflict
		}
		next := make([]types.VaultConfig, 0, len(st.Vaults))
		for _, v := range st.Vaults {
			if v.ID == id {
				removed = v
			} else {
				next = append(next, v)
			}
		}
		st.Vaults = next
		return nil
	}); err != nil {
		status := http.StatusInternalServerError
		if conflict != nil {
			status = http.StatusConflict
		}
		writeJSON(w, status, map[string]string{"error": err.Error()})
		return
	}
	s.stopVaultInternal(removed)
	writeJSON(w, http.StatusOK, map[string]string{"status": "deleted"})
}

func checkVaultReferences(st types.AppState, id string) error {
	for _, cage := range st.Cages {
		if cage.VaultID == id {
			return fmt.Errorf("safebox is linked to cage %q. Reassign or remove the cage before deleting the safebox", cage.Name)
		}
	}
	for _, account := range st.Accounts {
		if account.VaultID == id {
			return fmt.Errorf("safebox is linked to account %q. Remove the account before deleting the safebox", account.Name)
		}
	}
	return nil
}

func (s *Server) handleStartVault(w http.ResponseWriter, r *http.Request) {
	s.vaultOpMu.Lock()
	defer s.vaultOpMu.Unlock()

	id := r.PathValue("id")
	rt, status, err := s.startVaultLocked(r.Context(), id)
	if err != nil {
		writeJSON(w, status, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, rt)
}

func (s *Server) handleUpdateVaultNode(w http.ResponseWriter, r *http.Request) {
	s.vaultOpMu.Lock()
	defer s.vaultOpMu.Unlock()

	id := r.PathValue("id")
	var body struct {
		NodeID string `json:"node_id"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&body); err != nil || strings.TrimSpace(body.NodeID) == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "node_id is required"})
		return
	}
	nodeID := strings.TrimSpace(body.NodeID)
	snap := s.store.Snapshot()
	if _, ok := findNode(snap.Nodes, nodeID); !ok {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "proxy node not found"})
		return
	}

	var updated types.VaultConfig
	if err := s.store.Update(func(st *types.AppState) error {
		for i := range st.Vaults {
			if st.Vaults[i].ID == id {
				if st.Vaults[i].NodeID != nodeID {
					st.Vaults[i].NodeID = nodeID
					st.Vaults[i].TransitNodeIDs = []string{nodeID}
					if st.Vaults[i].Anchor.Policy == types.AnchorStatic {
						st.Vaults[i].Anchor.ExpectedIP = ""
						st.Vaults[i].Anchor.LockedAt = nil
					}
				}
				updated = st.Vaults[i]
				return nil
			}
		}
		return fmt.Errorf("safebox not found")
	}); err != nil {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": err.Error()})
		return
	}

	s.mu.RLock()
	_, wasRunning := s.gates[id]
	s.mu.RUnlock()

	if wasRunning {
		rt, status, err := s.startVaultLocked(r.Context(), id)
		if err != nil {
			writeJSON(w, status, map[string]string{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"vault":     updated,
			"runtime":   rt,
			"restarted": true,
		})
		return
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"vault":     updated,
		"restarted": false,
	})
}

func (s *Server) handleUpdateVaultIPv6(w http.ResponseWriter, r *http.Request) {
	s.vaultOpMu.Lock()
	defer s.vaultOpMu.Unlock()

	id := r.PathValue("id")
	var body struct {
		AllowIPv6 bool `json:"allow_ipv6"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid ipv6 payload"})
		return
	}

	var updated types.VaultConfig
	if err := s.store.Update(func(st *types.AppState) error {
		for i := range st.Vaults {
			if st.Vaults[i].ID == id {
				if st.Vaults[i].AllowIPv6 != body.AllowIPv6 {
					st.Vaults[i].AllowIPv6 = body.AllowIPv6
					// Switching IP family (IPv4 <-> IPv6) changes the observed exit IP; clear static pin so it re-locks cleanly.
					if st.Vaults[i].Anchor.Policy == types.AnchorStatic {
						st.Vaults[i].Anchor.ExpectedIP = ""
						st.Vaults[i].Anchor.LockedAt = nil
					}
				}
				updated = st.Vaults[i]
				return nil
			}
		}
		return fmt.Errorf("safebox not found")
	}); err != nil {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": err.Error()})
		return
	}

	s.mu.RLock()
	_, wasRunning := s.gates[id]
	s.mu.RUnlock()

	if wasRunning {
		rt, status, err := s.startVaultLocked(r.Context(), id)
		if err != nil {
			writeJSON(w, status, map[string]string{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"vault":     updated,
			"runtime":   rt,
			"restarted": true,
		})
		return
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"vault":     updated,
		"restarted": false,
	})
}

func (s *Server) startVaultLocked(ctx context.Context, id string) (types.VaultRuntime, int, error) {
	snap := s.store.Snapshot()
	vault, ok := findVault(snap.Vaults, id)
	if !ok {
		return types.VaultRuntime{}, http.StatusNotFound, errors.New("safebox not found")
	}
	transitPool := resolveTransitPool(snap.Nodes, vault.NodeID, vault.TransitNodeIDs)
	if len(transitPool) == 0 {
		return types.VaultRuntime{}, http.StatusBadRequest, errors.New("assigned transit node(s) not found")
	}
	var exitHop *types.ProxyNode
	if vault.ExitHopNodeID != "" {
		if n, ok := findNode(snap.Nodes, vault.ExitHopNodeID); ok {
			exitHop = &n
		}
	}

	liveSys := sysctrl.InspectRuntime(s.store.DataDir(), snap.Routing, snap.KillSwitch)
	if liveSys.PFEnabled || snap.KillSwitch.Enabled {
		_ = s.refreshArmedKillSwitchServers(ctx, snap)
	}

	s.stopVaultInternal(vault)

	physNIC := strings.TrimSpace(vault.PhysicalNIC)
	if physNIC == "" {
		physNIC = proxy.DetectPhysicalNIC()
	}
	usedPorts := s.usedVaultPorts(snap.Vaults)
	bridge, err := allocateVaultBridgeRange(usedPorts, transitPool, loopbackTCPPortAvailable)
	if err != nil {
		return types.VaultRuntime{}, http.StatusConflict, err
	}

	startAndProbe := func(pool []types.ProxyNode, bridge vaultBridgeRange) (*proxy.SidecarInstance, *egressgate.Gate, string, string, error) {
		preparedTransit, pErr := proxy.PrepareTransitPoolForSingBox(ctx, s.store.DataDir(), id, pool, bridge.base, physNIC)
		if pErr != nil {
			proxy.StopXrayBridgesByPrefix(s.store.DataDir(), id)
			return nil, nil, "", "", pErr
		}
		cfgJSON, cErr := proxy.BuildVaultChainSingBoxConfig(vault, preparedTransit, vault.TransitStrategy, exitHop)
		if cErr != nil {
			proxy.StopXrayBridgesByPrefix(s.store.DataDir(), id)
			return nil, nil, "", "", cErr
		}
		inst, sErr := s.proxyMgr.Start(ctx, id, cfgJSON)
		if sErr != nil {
			proxy.StopXrayBridgesByPrefix(s.store.DataDir(), id)
			return nil, nil, "", "", errors.New(redact.Text(sErr.Error()))
		}
		gate := egressgate.New(
			vault.ID,
			fmt.Sprintf("127.0.0.1:%d", vault.ListenPort),
			fmt.Sprintf("127.0.0.1:%d", vault.SidecarPort),
			vault.Anchor,
		)
		gate.TLSSplit = vault.TLSSplit
		gate.SetAllowIPv6(vault.AllowIPv6)
		gate.MarkChecking()
		if gErr := gate.Start(context.Background()); gErr != nil {
			s.proxyMgr.Stop(id)
			proxy.StopXrayBridgesByPrefix(s.store.DataDir(), id)
			return nil, nil, "", "", gErr
		}
		waitTCPListener(fmt.Sprintf("127.0.0.1:%d", vault.SidecarPort), 2500*time.Millisecond)
		probeCtx, cancel := context.WithTimeout(ctx, 12*time.Second)
		defer cancel()
		obsIP, obsCountry, probeErr := scanner.ProbeFastExitPreferIPv6(probeCtx, fmt.Sprintf("socks5://127.0.0.1:%d", vault.SidecarPort), vault.AllowIPv6)
		if probeErr != nil {
			diag := proxy.DiagnoseXrayBridgeLogs(s.store.DataDir(), id)
			_ = gate.Stop()
			s.proxyMgr.Stop(id)
			proxy.StopXrayBridgesByPrefix(s.store.DataDir(), id)
			if diag != "" {
				return nil, nil, "", "", fmt.Errorf("%s", diag)
			}
			return nil, nil, "", "", probeErr
		}
		return inst, gate, obsIP, obsCountry, nil
	}

	inst, gate, obsIP, obsCountry, probeErr := startAndProbe(transitPool, bridge)
	if probeErr != nil && s.tryAutoHealRotatedNodes(ctx, transitPool) {
		// Reload healed node credentials from store and retry once automatically
		snap2 := s.store.Snapshot()
		if v2, ok2 := findVault(snap2.Vaults, id); ok2 {
			vault = v2
		}
		healedPool := resolveTransitPool(snap2.Nodes, vault.NodeID, vault.TransitNodeIDs)
		if len(healedPool) > 0 {
			bridge, err = allocateVaultBridgeRange(s.usedVaultPorts(snap2.Vaults), healedPool, loopbackTCPPortAvailable)
			if err != nil {
				return types.VaultRuntime{}, http.StatusConflict, err
			}
			inst, gate, obsIP, obsCountry, probeErr = startAndProbe(healedPool, bridge)
		}
	}
	if probeErr != nil {
		return types.VaultRuntime{}, http.StatusBadGateway, fmt.Errorf("Fail-Closed: exit self-check failed (%v). Gate remains locked.", probeErr)
	}

	if err := gate.GrantLease(obsIP, obsCountry); err != nil {
		_ = gate.Stop()
		s.proxyMgr.Stop(id)
		proxy.StopXrayBridgesByPrefix(s.store.DataDir(), id)
		return types.VaultRuntime{}, http.StatusConflict, err
	}

	// Persist newly pinned static anchor + auto-synced TZ if requested
	pinnedAnchor := gate.Anchor()
	_ = s.store.Update(func(st *types.AppState) error {
		for i := range st.Vaults {
			if st.Vaults[i].ID == id {
				st.Vaults[i].Anchor = pinnedAnchor
				if st.Vaults[i].AutoSyncTZ && obsCountry != "" {
					tz, loc := accounts.ResolveTimezoneForCountry(obsCountry)
					st.Vaults[i].Timezone = tz
					st.Vaults[i].Locale = loc
					st.Vaults[i].CountryCode = obsCountry
				}
				break
			}
		}
		return nil
	})

	if bridge.count > 0 {
		if s.vaultBridges == nil {
			s.vaultBridges = make(map[string]vaultBridgeRange)
		}
		s.vaultBridges[id] = bridge
	}

	watchCtx, watchCancel := context.WithCancel(context.Background())
	s.mu.Lock()
	s.gates[id] = gate
	s.leaseCancels[id] = watchCancel
	s.mu.Unlock()

	go s.leaseRenewalLoop(watchCtx, id, gate, vault.SidecarPort)

	s.invalidateRuntimeCaches(false, false)
	rt := gate.Runtime()
	rt.SidecarPID = inst.PID
	return rt, http.StatusOK, nil
}

func (s *Server) handleVaultFaultTest(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	s.mu.RLock()
	g, ok := s.gates[id]
	s.mu.RUnlock()
	if !ok {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "safebox is not running"})
		return
	}
	passed, err := g.RunFailClosedSelfTest()
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"passed":  passed,
		"runtime": g.Runtime(),
	})
}

func (s *Server) leaseRenewalLoop(ctx context.Context, vaultID string, gate *egressgate.Gate, sidecarPort int) {
	const normalInterval = 55 * time.Second
	backoff := 15 * time.Second
	timer := time.NewTimer(normalInterval)
	defer timer.Stop()

	resetTimer := func(d time.Duration) {
		if !timer.Stop() {
			select {
			case <-timer.C:
			default:
			}
		}
		timer.Reset(d)
	}

	for {
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
			preferV6 := false
			if v, ok := findVault(s.store.Snapshot().Vaults, vaultID); ok {
				preferV6 = v.AllowIPv6
			}
			pCtx, cancel := context.WithTimeout(ctx, 8*time.Second)
			ip, country, err := scanner.ProbeFastExitPreferIPv6(pCtx, fmt.Sprintf("socks5://127.0.0.1:%d", sidecarPort), preferV6)
			cancel()
			if err != nil {
				if closed := gate.RecordTransientFailure("exit check failed: " + err.Error()); closed {
					nextWait := backoff
					if backoff < 300*time.Second {
						backoff *= 2
						if backoff > 300*time.Second {
							backoff = 300 * time.Second
						}
					}
					resetTimer(nextWait)
					continue
				}
				select {
				case <-ctx.Done():
					return
				case <-time.After(4 * time.Second):
				}
				rCtx, rCancel := context.WithTimeout(ctx, 7*time.Second)
				ip2, country2, err2 := scanner.ProbeFastExitPreferIPv6(rCtx, fmt.Sprintf("socks5://127.0.0.1:%d", sidecarPort), preferV6)
				rCancel()
				if err2 != nil {
					if closed := gate.RecordTransientFailure(fmt.Sprintf("lease renewal failed (next retry %s): %v", backoff, err2)); closed {
						nextWait := backoff
						if backoff < 300*time.Second {
							backoff *= 2
							if backoff > 300*time.Second {
								backoff = 300 * time.Second
							}
						}
						resetTimer(nextWait)
						continue
					}
					resetTimer(backoff)
					continue
				}
				backoff = 15 * time.Second
				_ = gate.GrantLease(ip2, country2)
				resetTimer(normalInterval)
				continue
			}
			backoff = 15 * time.Second
			_ = gate.GrantLease(ip, country)
			resetTimer(normalInterval)
		}
	}
}

func probeSidecarExit(ctx context.Context, sidecarProxyURL string) (string, string, error) {
	return scanner.ProbeFastExit(ctx, sidecarProxyURL)
}

func waitTCPListener(addr string, maxWait time.Duration) {
	deadline := time.Now().Add(maxWait)
	for time.Now().Before(deadline) {
		c, err := net.DialTimeout("tcp", addr, 200*time.Millisecond)
		if err == nil {
			_ = c.Close()
			return
		}
		time.Sleep(80 * time.Millisecond)
	}
}

func (s *Server) handleStopVault(w http.ResponseWriter, r *http.Request) {
	s.vaultOpMu.Lock()
	defer s.vaultOpMu.Unlock()

	id := r.PathValue("id")
	vault, _ := findVault(s.store.Snapshot().Vaults, id)
	vault.ID = id
	s.stopVaultInternal(vault)
	writeJSON(w, http.StatusOK, types.VaultRuntime{
		VaultID: id,
		State:   types.GateClosed,
	})
}

func (s *Server) stopVaultInternal(vault types.VaultConfig) {
	id := vault.ID
	s.mu.Lock()
	cancel := s.leaseCancels[id]
	delete(s.leaseCancels, id)
	gate := s.gates[id]
	delete(s.gates, id)
	s.mu.Unlock()

	if cancel != nil {
		cancel()
	}
	if gate != nil {
		_ = gate.Stop()
	}
	s.proxyMgr.Stop(id)
	proxy.StopXrayBridgesByPrefix(s.store.DataDir(), id)
	delete(s.vaultBridges, id)
	s.invalidateRuntimeCaches(false, false)

	// Wipe browser profile directory on stop when Disposable one-time mode is enabled.
	if vault.Disposable && vault.ProfileDir != "" {
		_ = os.RemoveAll(vault.ProfileDir)
	}
}

func (s *Server) handleLaunchBrowser(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	snap := s.store.Snapshot()
	vault, ok := findVault(snap.Vaults, id)
	if !ok {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "safebox not found"})
		return
	}
	var body struct {
		URL         string `json:"url"`
		BrowserPath string `json:"browser_path"`
	}
	_ = json.NewDecoder(io.LimitReader(r.Body, 8192)).Decode(&body)
	pid, err := launcher.LaunchBrowser(vault, body.BrowserPath, body.URL, s.selfBinary)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"pid": pid, "status": "launched"})
}

func (s *Server) handleLaunchTerminal(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	snap := s.store.Snapshot()
	vault, ok := findVault(snap.Vaults, id)
	if !ok {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "safebox not found"})
		return
	}
	if err := launcher.LaunchTerminal(vault, s.selfBinary); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "launched"})
}

func (s *Server) handleVaultShellScript(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	snap := s.store.Snapshot()
	vault, ok := findVault(snap.Vaults, id)
	if !ok {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "safebox not found"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{
		"command": launcher.BuildShellInitCommand(vault, s.selfBinary),
	})
}

func (s *Server) handleCreateAccount(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Name     string `json:"name"`
		Provider string `json:"provider"`
		VaultID  string `json:"vault_id"`
		Notes    string `json:"notes"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 16384)).Decode(&body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid account payload"})
		return
	}
	prof, err := accounts.NewProfile(s.store.DataDir(), body.Name, body.Provider, body.VaultID, body.Notes)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	errSafeboxNotFound := errors.New("safebox not found")
	if err := s.store.Update(func(st *types.AppState) error {
		if _, ok := findVault(st.Vaults, prof.VaultID); !ok {
			return errSafeboxNotFound
		}
		st.Accounts = append(st.Accounts, prof)
		return nil
	}); err != nil {
		status := http.StatusInternalServerError
		if errors.Is(err, errSafeboxNotFound) {
			status = http.StatusBadRequest
		}
		writeJSON(w, status, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, prof)
}

func (s *Server) handleDeleteAccount(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if err := s.store.Update(func(st *types.AppState) error {
		next := make([]types.AccountProfile, 0, len(st.Accounts))
		for _, a := range st.Accounts {
			if a.ID != id {
				next = append(next, a)
			}
		}
		st.Accounts = next
		return nil
	}); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "deleted"})
}

func (s *Server) handleAccountLogin(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	snap := s.store.Snapshot()
	var acct *types.AccountProfile
	for i := range snap.Accounts {
		if snap.Accounts[i].ID == id {
			acct = &snap.Accounts[i]
			break
		}
	}
	if acct == nil {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "account not found"})
		return
	}
	vault, ok := findVault(snap.Vaults, acct.VaultID)
	if !ok {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "linked safebox not found"})
		return
	}
	vault.ClaudeConfigDir = acct.ConfigDir
	pid, err := launcher.LaunchBrowser(vault, "", acct.LoginURL, s.selfBinary)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"pid": pid, "url": acct.LoginURL})
}

func (s *Server) handleKillSwitchPreview(w http.ResponseWriter, r *http.Request) {
	snap := s.store.Snapshot()
	vpnIPs := s.collectConfiguredNodeIPs(r.Context(), snap.Nodes)
	prev, err := killswitch.BuildPreviewWithServers(snap.KillSwitch, s.store.DataDir(), snap.KillSwitch.ProtectedRanges, vpnIPs)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, prev)
}

func (s *Server) handleKillSwitchSyncGoogle(w http.ResponseWriter, r *http.Request) {
	snap := s.store.Snapshot()
	cidrs, err := killswitch.FetchProtectedCIDRs(r.Context())
	if err != nil {
		writeJSON(w, http.StatusBadGateway, map[string]string{"error": err.Error()})
		return
	}
	vpnIPs := s.collectConfiguredNodeIPs(r.Context(), snap.Nodes)
	prev, err := killswitch.WriteAnchorFiles(s.store.DataDir(), snap.KillSwitch, cidrs, vpnIPs)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	_ = s.store.Update(func(st *types.AppState) error {
		st.KillSwitch.AnchorName = prev.AnchorName
		st.KillSwitch.ProtectedRanges = len(cidrs)
		return nil
	})
	writeJSON(w, http.StatusOK, prev)
}

func (s *Server) handleVPSScript(w http.ResponseWriter, r *http.Request) {
	var opts vps.DeployOptions
	if err := json.NewDecoder(io.LimitReader(r.Body, 16384)).Decode(&opts); err != nil && !errors.Is(err, io.EOF) {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid vps options"})
		return
	}
	script := vps.GenerateBootstrapScript(opts)
	host := strings.TrimSpace(opts.ServerHost)
	if host == "" {
		host = "<YOUR_VPS_IP>"
	}
	writeJSON(w, http.StatusOK, map[string]string{
		"script":      script,
		"ssh_command": fmt.Sprintf("ssh root@%s 'bash -s' < vaultnet-vps-setup.sh", host),
	})
}

func (s *Server) handleVPSScanSNI(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Host string `json:"host"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&body); err != nil || strings.TrimSpace(body.Host) == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "host IP or domain is required"})
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	cands, err := vps.ScanSameASNSNI(ctx, body.Host)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	if cands == nil {
		cands = []vps.SNICandidate{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"candidates": cands})
}

func (s *Server) handleVPSProbeHostKey(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Host string `json:"host"`
		Port int    `json:"port"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&body); err != nil || strings.TrimSpace(body.Host) == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "host is required"})
		return
	}
	fp, err := vps.ProbeHostKey(r.Context(), body.Host, body.Port)
	if err != nil {
		writeJSON(w, http.StatusBadGateway, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"fingerprint": fp})
}

func (s *Server) handleVPSDeploy(w http.ResponseWriter, r *http.Request) {
	var req vps.SSHDeployRequest
	if err := json.NewDecoder(io.LimitReader(r.Body, 16384)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid ssh deploy request"})
		return
	}
	res, err := vps.DeployOverSSH(r.Context(), req, nil)
	if err != nil {
		writeJSON(w, http.StatusBadGateway, map[string]any{
			"error":    redact.Text(err.Error()),
			"log_tail": redact.Text(res.LogTail),
		})
		return
	}
	importedCount := 0
	if len(res.ImportURIs) > 0 {
		nodes, _, pErr := proxy.ParseInputWithAudit(strings.Join(res.ImportURIs, "\n"), "My VPS")
		if pErr == nil && len(nodes) > 0 {
			_ = s.store.Update(func(st *types.AppState) error {
				st.Nodes = append(st.Nodes, nodes...)
				if st.Routing.ActiveNodeID == "" {
					st.Routing.ActiveNodeID = nodes[0].ID
				}
				return nil
			})
			importedCount = len(nodes)
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"status":         "deployed",
		"imported_nodes": importedCount,
		"log_tail":       redact.Text(res.LogTail),
	})
}

func resolveTransitPool(all []types.ProxyNode, singleID string, poolIDs []string) []types.ProxyNode {
	var out []types.ProxyNode
	seen := make(map[string]bool)

	// Primary selected node (ActiveNodeID / vault.NodeID) always takes top priority.
	if singleID != "" {
		if n, ok := findNode(all, singleID); ok {
			out = append(out, n)
			seen[singleID] = true
		}
	}

	// Only expand additional pool members when an explicit multi-node pool (>1) is configured,
	// or as a fallback when singleID was unset/missing.
	if len(poolIDs) > 1 || len(out) == 0 {
		for _, id := range poolIDs {
			if id == "" || seen[id] {
				continue
			}
			if n, ok := findNode(all, id); ok {
				out = append(out, n)
				seen[id] = true
			}
		}
	}
	return out
}

func findNode(nodes []types.ProxyNode, id string) (types.ProxyNode, bool) {
	for _, n := range nodes {
		if n.ID == id {
			return n, true
		}
	}
	return types.ProxyNode{}, false
}

func findVault(vaults []types.VaultConfig, id string) (types.VaultConfig, bool) {
	for _, v := range vaults {
		if v.ID == id {
			return v, true
		}
	}
	return types.VaultConfig{}, false
}

const (
	vaultPortPoolFirst = 20000
	vaultPortPoolLast  = 24799
)

var errVaultPortsUnavailable = errors.New("no available ports for a new Safebox")

type vaultBridgeRange struct {
	base  int
	count int
}

func (s *Server) usedVaultPorts(vaults []types.VaultConfig) map[int]bool {
	used := map[int]bool{24880: true, 24895: true} // System VPN SOCKS and preflight.
	for _, v := range vaults {
		used[v.ListenPort] = true
		used[v.SidecarPort] = true
	}
	for _, bridge := range s.vaultBridges {
		for port := bridge.base; port < bridge.base+bridge.count; port++ {
			used[port] = true
		}
	}
	return used
}

func allocateVaultPorts(used map[int]bool, available func(int) bool) (listenPort, sidecarPort int, err error) {
	// Keep the familiar defaults until full. System Xray ranges start above these ports.
	next := func(first, last int) int {
		for port := first; port <= last; port++ {
			if port != listenPort && !used[port] && available(port) {
				return port
			}
		}
		for port := vaultPortPoolLast; port >= vaultPortPoolFirst; port-- {
			if port != listenPort && !used[port] && available(port) {
				return port
			}
		}
		return 0
	}

	listenPort = next(24801, 24850)
	if listenPort == 0 {
		return 0, 0, errVaultPortsUnavailable
	}
	sidecarPort = next(24851, 24899)
	if sidecarPort == 0 {
		return 0, 0, errVaultPortsUnavailable
	}
	return listenPort, sidecarPort, nil
}

func allocateVaultBridgeRange(used map[int]bool, pool []types.ProxyNode, available func(int) bool) (vaultBridgeRange, error) {
	count := 0
	for _, node := range pool {
		if proxy.NeedsXrayBridge(node) {
			count++
		}
	}
	if count == 0 {
		return vaultBridgeRange{}, nil
	}

	run := 0
	for port := vaultPortPoolFirst; port <= vaultPortPoolLast; port++ {
		if used[port] || !available(port) {
			run = 0
			continue
		}
		run++
		if run == count {
			return vaultBridgeRange{base: port - count + 1, count: count}, nil
		}
	}
	return vaultBridgeRange{}, fmt.Errorf("no contiguous range of %d available ports for Safebox Xray bridges", count)
}

func loopbackTCPPortAvailable(port int) bool {
	listener, err := net.Listen("tcp4", "127.0.0.1:"+strconv.Itoa(port))
	if err != nil {
		return false
	}
	_ = listener.Close()
	return true
}

func randHex(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}
