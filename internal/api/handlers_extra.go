package api

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"vaultnet/internal/accounts"
	"vaultnet/internal/aggregator"
	"vaultnet/internal/cages"
	"vaultnet/internal/egressgate"
	"vaultnet/internal/killswitch"
	"vaultnet/internal/launcher"
	"vaultnet/internal/privacy"
	"vaultnet/internal/proxy"
	"vaultnet/internal/redact"
	"vaultnet/internal/scanner"
	"vaultnet/internal/selfcheck"
	"vaultnet/internal/store"
	"vaultnet/internal/sysctrl"
	"vaultnet/internal/types"
	"vaultnet/internal/vps"
)

// NotifySystemWake is invoked by macOS NSWorkspaceDidWakeNotification (or POST /api/system/wake).
// It immediately invalidates all active Safebox leases into GateClosed until Exit Anchor re-verification succeeds.
func (s *Server) NotifySystemWake(reason string) {
	if reason == "" {
		reason = "macOS wake / network change"
	}
	nowStr := time.Now().UTC().Format(time.RFC3339)

	snap := s.store.Snapshot()
	s.invalidateRuntimeCaches(true, false)
	type activeTarget struct {
		id          string
		sidecarPort int
		allowIPv6   bool
		gate        *egressgate.Gate
	}
	var active []activeTarget

	s.mu.Lock()
	s.lastWakeAt = nowStr
	for id, g := range s.gates {
		g.CloseGate("Sleep/Wake Guard: re-verifying exit anchor (" + reason + ")")
		v, ok := findVault(snap.Vaults, id)
		if ok {
			active = append(active, activeTarget{id: id, sidecarPort: v.SidecarPort, allowIPv6: v.AllowIPv6, gate: g})
		}
	}
	s.mu.Unlock()

	baseCtx := s.lifecycleCtx
	if baseCtx == nil {
		baseCtx = context.Background()
	}

	for _, item := range active {
		go func(t activeTarget) {
			backoffs := []time.Duration{500 * time.Millisecond, 3 * time.Second, 15 * time.Second}
			for _, wait := range backoffs {
				select {
				case <-baseCtx.Done():
					return
				case <-time.After(wait):
				}
				s.mu.RLock()
				stillCurrent := s.gates[t.id] == t.gate
				s.mu.RUnlock()
				if !stillCurrent {
					return
				}
				ctx, cancel := context.WithTimeout(baseCtx, 7*time.Second)
				ip, country, err := scanner.ProbeFastExitPreferIPv6(ctx, fmt.Sprintf("socks5://127.0.0.1:%d", t.sidecarPort), t.allowIPv6)
				cancel()
				if err == nil && ip != "" {
					if gErr := t.gate.GrantLease(ip, country); gErr == nil {
						return
					}
				}
			}
		}(item)
	}
}

func (s *Server) watchNetworkChanges(ctx context.Context) {
	lastSig := interfaceSignature()
	ticker := time.NewTicker(4 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			cur := interfaceSignature()
			if cur != "" && lastSig != "" && cur != lastSig {
				lastSig = cur
				s.NotifySystemWake("host network interface changed")
			} else if cur != "" {
				lastSig = cur
			}
		}
	}
}

func interfaceSignature() string {
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return ""
	}
	list := make([]string, 0, len(addrs))
	for _, a := range addrs {
		s := a.String()
		if strings.HasPrefix(s, "127.") || strings.HasPrefix(s, "::1") || strings.HasPrefix(s, "172.19.0.") {
			continue
		}
		list = append(list, s)
	}
	sort.Strings(list)
	return strings.Join(list, ",")
}

func (s *Server) handleSimulateRoute(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Query       string `json:"query"`
		ProcessName string `json:"process_name"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 8192)).Decode(&body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid simulation query"})
		return
	}
	snap := s.store.Snapshot()
	res := proxy.SimulateRoute(snap.Routing, body.Query, body.ProcessName)
	writeJSON(w, http.StatusOK, res)
}

// detectActiveSysSlot recovers the active Xray warm-bridge slot ("system-a" on 24950 or "system-b" on 24955)
// even across VaultNet.app restarts so hot protocol switches never collide with an already-running bridge.
func (s *Server) detectActiveSysSlot() string {
	if slot := s.getActiveSysSlot(); slot != "" {
		return slot
	}
	runDir := filepath.Join(s.store.DataDir(), "run")
	if m, _ := filepath.Glob(filepath.Join(runDir, "xray-system-a-*.pid")); len(m) > 0 {
		return "system-a"
	}
	if m, _ := filepath.Glob(filepath.Join(runDir, "xray-system-b-*.pid")); len(m) > 0 {
		return "system-b"
	}
	if raw, err := os.ReadFile(filepath.Join(s.store.DataDir(), "system-vpn.singbox.json")); err == nil {
		txt := string(raw)
		if strings.Contains(txt, "24950") {
			return "system-a"
		}
		if strings.Contains(txt, "24955") {
			return "system-b"
		}
	}
	return ""
}

// effectiveSystemRouting upgrades Smart Split / Selective VPN to Full Tunnel while strict PF Kill Switch is armed,
// preventing sing-box's direct outbound on en0 from hitting pf's `block return-rst` (connect: connection refused).
func effectiveSystemRouting(routing types.RoutingConfig, ks types.KillSwitchConfig, pfArmed bool) types.RoutingConfig {
	eff := routing
	ksMode := strings.ToLower(strings.TrimSpace(ks.Mode))
	if ksMode == "" {
		ksMode = "strict"
	}
	if pfArmed && ksMode == "strict" && eff.Mode != types.RoutingProxyOnly {
		eff.Mode = types.RoutingFullTunnel
	}
	return eff
}

func (s *Server) handleStartSystemTUN(w http.ResponseWriter, r *http.Request) {
	s.tunMu.Lock()
	defer s.tunMu.Unlock()

	// If a rapid burst of protocol switches queued up and this request was already aborted by the client, skip cleanly.
	if r.Context().Err() != nil {
		return
	}

	opCtx, cancel := context.WithTimeout(context.Background(), 32*time.Second)
	defer cancel()

	rt, status, err := s.startOrReloadSystemTUNLocked(opCtx)
	if err != nil {
		writeJSON(w, status, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, rt)
}

func (s *Server) startOrReloadSystemTUNLocked(opCtx context.Context) (types.SystemRuntime, int, error) {
	snap := s.store.Snapshot()
	if snap.Routing.Mode == types.RoutingProxyOnly {
		return types.SystemRuntime{}, http.StatusBadRequest, errors.New("Switch routing mode to Smart Split, Selective VPN, or Full Tunnel before connecting System VPN.")
	}
	transitPool := resolveTransitPool(snap.Nodes, snap.Routing.ActiveNodeID, snap.Routing.TransitNodeIDs)
	if len(transitPool) == 0 {
		return types.SystemRuntime{}, http.StatusBadRequest, errors.New("Import and select at least one proxy node first.")
	}
	var exitHop *types.ProxyNode
	if snap.Routing.ExitHopNodeID != "" {
		if n, ok := findNode(snap.Nodes, snap.Routing.ExitHopNodeID); ok {
			exitHop = &n
		}
	}
	physNIC := strings.TrimSpace(snap.Routing.PhysicalNIC)
	if physNIC == "" {
		physNIC = proxy.DetectPhysicalNIC()
	}

	// If pf Kill Switch is genuinely armed, ensure configured VPN server IPs are in <vaultnet_vpn> BEFORE preflight.
	liveSys := sysctrl.InspectRuntime(s.store.DataDir(), snap.Routing, snap.KillSwitch)
	pfArmed := liveSys.PFEnabled || snap.KillSwitch.Enabled
	if pfArmed {
		_ = s.refreshArmedKillSwitchServers(opCtx, snap)
	}
	effRouting := effectiveSystemRouting(snap.Routing, snap.KillSwitch, pfArmed)

	// Alternating warm bridge slot ("system-a" on 24950 <-> "system-b" on 24955):
	// We launch & verify the new bridge ONCE using a single-stream check, then promote that exact warm bridge
	// directly to utun99 before tearing down the previous slot (zero wasted upstream handshakes, zero connection-refused).
	oldSlot := s.detectActiveSysSlot()
	nextSlot := "system-a"
	nextBasePort := 24950
	if oldSlot == "system-a" {
		nextSlot = "system-b"
		nextBasePort = 24955
	}

	observedCountry := ""
	stageAndVerify := func(pool []types.ProxyNode) ([]types.ProxyNode, error) {
		prepared, pErr := proxy.PrepareTransitPoolForSingBox(opCtx, s.store.DataDir(), nextSlot, pool, nextBasePort, physNIC)
		if pErr != nil {
			return nil, pErr
		}
		cc, vErr := s.verifyPreparedSystemChain(opCtx, effRouting, prepared, exitHop, nextSlot)
		observedCountry = cc
		if vErr != nil {
			proxy.StopXrayBridgesByPrefix(s.store.DataDir(), nextSlot)
			return nil, vErr
		}
		return prepared, nil
	}

	preparedTransit, err := stageAndVerify(transitPool)
	if err != nil {
		allowHeal := snap.Preferences == nil || snap.Preferences.AutoHealKeys
		if allowHeal && s.tryAutoHealRotatedNodes(opCtx, transitPool) {
			snap = s.store.Snapshot()
			transitPool = resolveTransitPool(snap.Nodes, snap.Routing.ActiveNodeID, snap.Routing.TransitNodeIDs)
			preparedTransit, err = stageAndVerify(transitPool)
		}
		if err != nil {
			reason := err.Error()
			if errors.Is(err, context.DeadlineExceeded) || strings.Contains(reason, "deadline exceeded") || reason == "timeout" {
				reason = "VPN server did not answer in time — retry or pick another protocol for this node"
			}
			return types.SystemRuntime{}, http.StatusBadGateway, fmt.Errorf("VPN pre-flight check failed (%s). Active connection was left untouched.", reason)
		}
	}

	cfgBytes, err := proxy.BuildSystemVPNChainConfig(effRouting, preparedTransit, exitHop)
	if err != nil {
		proxy.StopXrayBridgesByPrefix(s.store.DataDir(), nextSlot)
		return types.SystemRuntime{}, http.StatusBadRequest, err
	}
	if err := proxy.ValidateWithSingBox(opCtx, cfgBytes); err != nil {
		proxy.StopXrayBridgesByPrefix(s.store.DataDir(), nextSlot)
		return types.SystemRuntime{}, http.StatusBadRequest, err
	}
	cfgPath := filepath.Join(s.store.DataDir(), "system-vpn.singbox.json")
	if err := os.WriteFile(cfgPath, cfgBytes, 0o600); err != nil {
		proxy.StopXrayBridgesByPrefix(s.store.DataDir(), nextSlot)
		return types.SystemRuntime{}, http.StatusInternalServerError, err
	}

	// Bring down old utun99 BEFORE retiring the old Xray bridge slot, then immediately start utun99 on the warm nextSlot bridge.
	if liveSys.TUNRunning {
		_ = sysctrl.StopSystemTUN(s.store.DataDir())
	}
	if oldSlot != "" && oldSlot != nextSlot {
		proxy.StopXrayBridgesByPrefix(s.store.DataDir(), oldSlot)
	}
	proxy.StopXrayBridgesByPrefix(s.store.DataDir(), "system")

	tunName := firstNonEmptyStr(snap.Routing.TUNInterface, "utun99")
	if err := sysctrl.StartSystemTUN(s.store.DataDir(), cfgPath, tunName); err != nil {
		proxy.StopXrayBridgesByPrefix(s.store.DataDir(), nextSlot)
		return types.SystemRuntime{}, http.StatusBadGateway, err
	}
	s.setActiveSysSlot(nextSlot)
	s.invalidateRuntimeCaches(false, false)
	if snap.Preferences == nil || snap.Preferences.SyncAppTimezone {
		s.applyExitTimezone(observedCountry, exitHop, preparedTransit, transitPool)
	} else {
		sysctrl.ClearAppTimezone(s.store.DataDir())
	}
	if snap.Preferences != nil && snap.Preferences.AutoArmKillSwitch && !pfArmed {
		if prev, pErr := s.prepareKillSwitchAnchor(opCtx, snap); pErr == nil {
			if kErr := sysctrl.EnablePFKillSwitch(prev.AnchorName, prev.AnchorFile, prev.TUNInterface); kErr == nil {
				_ = s.store.Update(func(st *types.AppState) error {
					st.KillSwitch.Enabled = true
					return nil
				})
			}
		}
	}
	return sysctrl.InspectRuntime(s.store.DataDir(), snap.Routing, snap.KillSwitch), http.StatusOK, nil
}

func (s *Server) verifyPreparedSystemChain(
	ctx context.Context,
	routing types.RoutingConfig,
	prepared []types.ProxyNode,
	exitHop *types.ProxyNode,
	bridgePrefix string,
) (string, error) {
	// Fast path: single Xray bridge without multi-hop exit — probe the local SOCKS5 bridge directly (1 connection, stays warm!)
	if len(prepared) == 1 && exitHop == nil && prepared[0].Protocol == types.ProtoSOCKS5 && prepared[0].Server == "127.0.0.1" {
		cc, probeErr := probeExitWithRetry(ctx, fmt.Sprintf("socks5://127.0.0.1:%d", prepared[0].Port))
		if probeErr != nil {
			if diag := proxy.DiagnoseXrayBridgeLogs(s.store.DataDir(), bridgePrefix); diag != "" {
				return "", errors.New(diag)
			}
			return "", probeErr
		}
		return cc, nil
	}

	const preflightID = "sys-preflight"
	const preflightPort = 24895
	defer s.proxyMgr.Stop(preflightID)

	cfgBytes, err := proxy.BuildSystemPreflightSingBoxConfig(routing, prepared, exitHop, preflightPort)
	if err != nil {
		return "", err
	}
	if _, err := s.proxyMgr.Start(ctx, preflightID, cfgBytes); err != nil {
		return "", errors.New(redact.Text(err.Error()))
	}
	waitTCPListener(fmt.Sprintf("127.0.0.1:%d", preflightPort), 2500*time.Millisecond)
	cc, probeErr := probeExitWithRetry(ctx, fmt.Sprintf("socks5://127.0.0.1:%d", preflightPort))
	if probeErr != nil {
		if diag := proxy.DiagnoseXrayBridgeLogs(s.store.DataDir(), bridgePrefix); diag != "" {
			return "", errors.New(diag)
		}
		return "", probeErr
	}
	return cc, nil
}

// probeExitWithRetry gives a cold tunnel two chances: the first XHTTP/REALITY handshake through
// TSPU occasionally stalls, while a fresh connection a moment later goes through in <1s.
func probeExitWithRetry(ctx context.Context, proxyURL string) (string, error) {
	var lastErr error
	for attempt := 0; attempt < 2; attempt++ {
		budget := 8 * time.Second
		if dl, ok := ctx.Deadline(); ok {
			left := time.Until(dl) - 500*time.Millisecond
			if attempt > 0 && left < 3*time.Second {
				break
			}
			if left < budget {
				budget = left
			}
		}
		pCtx, cancel := context.WithTimeout(ctx, budget)
		_, cc, err := probeSidecarExit(pCtx, proxyURL)
		cancel()
		if err == nil {
			return cc, nil
		}
		lastErr = err
		if ctx.Err() != nil {
			break
		}
	}
	return "", lastErr
}

// applyExitTimezone makes newly launched apps (browsers included) report the VPN exit region's
// timezone while the system clock stays on the user's local time.
func (s *Server) applyExitTimezone(observed string, exitHop *types.ProxyNode, prepared, pool []types.ProxyNode) {
	cc := strings.TrimSpace(observed)
	if cc == "" && exitHop != nil {
		cc = exitHop.Country
	}
	if cc == "" && len(pool) > 0 {
		cc = pool[0].Country
	}
	if cc == "" && len(prepared) > 0 {
		cc = prepared[0].Country
	}
	if cc == "" {
		return
	}
	tz, _ := accounts.ResolveTimezoneForCountry(cc)
	if tz == "" || tz == "UTC" && !strings.EqualFold(cc, "UTC") {
		// Unknown country: don't guess a wrong zone.
		return
	}
	_ = sysctrl.ApplyAppTimezone(s.store.DataDir(), tz)
}

func (s *Server) handleStopSystemTUN(w http.ResponseWriter, r *http.Request) {
	s.tunMu.Lock()
	defer s.tunMu.Unlock()

	// Stop utun99 BEFORE terminating xray-system-* bridges so sing-box never logs connection-refused during teardown.
	stopErr := sysctrl.StopSystemTUN(s.store.DataDir())
	sysctrl.ClearAppTimezone(s.store.DataDir())
	proxy.StopXrayBridgesByPrefix(s.store.DataDir(), "system-a")
	proxy.StopXrayBridgesByPrefix(s.store.DataDir(), "system-b")
	proxy.StopXrayBridgesByPrefix(s.store.DataDir(), "system")
	s.setActiveSysSlot("")
	s.invalidateRuntimeCaches(false, false)
	if stopErr != nil {
		writeJSON(w, http.StatusBadGateway, map[string]string{"error": stopErr.Error()})
		return
	}
	snap := s.store.Snapshot()
	writeJSON(w, http.StatusOK, sysctrl.InspectRuntime(s.store.DataDir(), snap.Routing, snap.KillSwitch))
}

func (s *Server) handleSystemWake(w http.ResponseWriter, r *http.Request) {
	s.NotifySystemWake("manual / OS wake signal")
	writeJSON(w, http.StatusOK, map[string]string{"status": "wake_guard_triggered"})
}

func (s *Server) handlePanicPauseAll(w http.ResponseWriter, r *http.Request) {
	s.mu.RLock()
	count := len(s.gates)
	for _, g := range s.gates {
		g.Freeze("Panic Pause triggered by user — all active sockets severed")
	}
	s.mu.RUnlock()
	writeJSON(w, http.StatusOK, map[string]any{"status": "frozen", "frozen_count": count})
}

func (s *Server) handleRepinAnchor(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	var (
		newIP string
		gate  *egressgate.Gate
	)
	s.mu.RLock()
	if g, ok := s.gates[id]; ok {
		gate = g
		newIP = g.Runtime().ExitIP
	}
	s.mu.RUnlock()

	if err := s.store.Update(func(st *types.AppState) error {
		for i := range st.Vaults {
			if st.Vaults[i].ID == id {
				st.Vaults[i].Anchor.ExpectedIP = newIP
				now := time.Now().UTC()
				st.Vaults[i].Anchor.LockedAt = &now
				return nil
			}
		}
		return fmt.Errorf("safebox not found")
	}); err != nil {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": err.Error()})
		return
	}
	if gate != nil {
		gate.UpdateAnchor(newIP)
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "repinned", "expected_ip": newIP})
}

func (s *Server) handleVaultSelfCheck11(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	snap := s.store.Snapshot()
	vault, ok := findVault(snap.Vaults, id)
	if !ok {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "safebox not found"})
		return
	}
	s.mu.RLock()
	g := s.gates[id]
	s.mu.RUnlock()
	if g == nil || g.Runtime().State != types.GateOpen {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "Arm the Safebox first before running the 11-vector hermetic audit."})
		return
	}
	_, pid, _ := s.proxyMgr.Status(id)
	rep := selfcheck.Run11Vectors(r.Context(), vault, g, pid, s.selfBinary)
	writeJSON(w, http.StatusOK, rep)
}

func (s *Server) handleLaunchDesktopApp(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	snap := s.store.Snapshot()
	vault, ok := findVault(snap.Vaults, id)
	if !ok {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "safebox not found"})
		return
	}
	var body struct {
		App string `json:"app"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&body); err != nil || strings.TrimSpace(body.App) == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "app id or path is required"})
		return
	}
	pid, err := launcher.LaunchDesktopApp(vault, body.App, s.selfBinary)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"pid": pid, "status": "launched"})
}

func (s *Server) collectConfiguredNodeIPs(ctx context.Context, nodes []types.ProxyNode) []string {
	seenHost := make(map[string]bool)
	seenIP := make(map[string]bool)
	var out []string
	for _, n := range nodes {
		h := strings.TrimSpace(n.Server)
		if h == "" || seenHost[strings.ToLower(h)] {
			continue
		}
		seenHost[strings.ToLower(h)] = true
		for _, ip := range proxy.ResolveUpstreamServerIPs(ctx, h) {
			if !seenIP[ip] {
				seenIP[ip] = true
				out = append(out, ip)
			}
		}
	}
	sort.Strings(out)
	return out
}

func (s *Server) prepareKillSwitchAnchor(ctx context.Context, snap types.AppState) (killswitch.Preview, error) {
	ks := snap.KillSwitch
	ks.AnchorName = killswitch.NormalizeAnchorName(ks.AnchorName)
	if ks.Mode == "" {
		ks.Mode = "strict"
	}
	vpnIPs := s.collectConfiguredNodeIPs(ctx, snap.Nodes)
	tablePath := filepath.Join(s.store.DataDir(), "killswitch_cidrs.txt")

	needCIDRs := ks.Mode == "targeted"
	cidrs, _ := killswitch.LoadCachedCIDRs(tablePath)
	if len(cidrs) < killswitch.MinValidPrefixes {
		fetched, fErr := killswitch.FetchProtectedCIDRs(ctx)
		if fErr != nil && needCIDRs {
			return killswitch.Preview{}, fmt.Errorf("sync protected CIDRs failed: %w", fErr)
		}
		if len(fetched) >= killswitch.MinValidPrefixes {
			cidrs = fetched
		}
	}

	prev, err := killswitch.WriteAnchorFiles(s.store.DataDir(), ks, cidrs, vpnIPs)
	if err != nil {
		return killswitch.Preview{}, err
	}
	_ = s.store.Update(func(st *types.AppState) error {
		st.KillSwitch.AnchorName = prev.AnchorName
		st.KillSwitch.Mode = prev.Mode
		if len(cidrs) >= killswitch.MinValidPrefixes {
			st.KillSwitch.ProtectedRanges = len(cidrs)
		}
		return nil
	})
	return prev, nil
}

func (s *Server) refreshArmedKillSwitchServers(ctx context.Context, snap types.AppState) error {
	prev, err := s.prepareKillSwitchAnchor(ctx, snap)
	if err != nil {
		return err
	}
	return sysctrl.EnablePFKillSwitch(prev.AnchorName, prev.AnchorFile, prev.TUNInterface)
}

func (s *Server) reloadRunningSystemTUNIfNeeded() {
	snap := s.store.Snapshot()
	liveSys := sysctrl.InspectRuntime(s.store.DataDir(), snap.Routing, snap.KillSwitch)
	if !liveSys.TUNRunning || snap.Routing.Mode == types.RoutingFullTunnel || snap.Routing.Mode == types.RoutingProxyOnly {
		return
	}
	s.tunMu.Lock()
	defer s.tunMu.Unlock()
	opCtx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	_, _, _ = s.startOrReloadSystemTUNLocked(opCtx)
}

func (s *Server) handleEnableKillSwitch(w http.ResponseWriter, r *http.Request) {
	snap := s.store.Snapshot()
	prev, err := s.prepareKillSwitchAnchor(r.Context(), snap)
	if err != nil {
		writeJSON(w, http.StatusBadGateway, map[string]string{"error": err.Error()})
		return
	}
	if err := sysctrl.EnablePFKillSwitchWithOptions(prev.AnchorName, prev.AnchorFile, prev.TUNInterface, snap.KillSwitch.AutoRollback); err != nil {
		writeJSON(w, http.StatusBadGateway, map[string]string{"error": err.Error()})
		return
	}
	_ = s.store.Update(func(st *types.AppState) error {
		st.KillSwitch.Enabled = true
		st.KillSwitch.AnchorName = prev.AnchorName
		st.KillSwitch.Mode = prev.Mode
		return nil
	})
	s.invalidateRuntimeCaches(false, false)
	if prev.Mode == "strict" {
		s.reloadRunningSystemTUNIfNeeded()
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"status": "enabled",
		"anchor": prev.AnchorName,
		"mode":   prev.Mode,
	})
}

func (s *Server) handleDisableKillSwitch(w http.ResponseWriter, r *http.Request) {
	snap := s.store.Snapshot()
	wasStrict := strings.ToLower(strings.TrimSpace(snap.KillSwitch.Mode)) != "targeted"
	anchor := killswitch.NormalizeAnchorName(snap.KillSwitch.AnchorName)
	if err := sysctrl.DisablePFKillSwitch(anchor); err != nil {
		writeJSON(w, http.StatusBadGateway, map[string]string{"error": err.Error()})
		return
	}
	_ = s.store.Update(func(st *types.AppState) error {
		st.KillSwitch.Enabled = false
		st.KillSwitch.AnchorName = anchor
		return nil
	})
	s.invalidateRuntimeCaches(false, false)
	if wasStrict {
		s.reloadRunningSystemTUNIfNeeded()
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "disabled", "anchor": anchor})
}

func (s *Server) handleUpdateKillSwitchMode(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Mode string `json:"mode"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid killswitch mode payload"})
		return
	}
	mode := strings.ToLower(strings.TrimSpace(body.Mode))
	if mode != "strict" && mode != "targeted" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "mode must be 'strict' or 'targeted'"})
		return
	}
	prevSnap := s.store.Snapshot()
	prevMode := strings.ToLower(strings.TrimSpace(prevSnap.KillSwitch.Mode))
	if prevMode == "" {
		prevMode = "strict"
	}
	_ = s.store.Update(func(st *types.AppState) error {
		st.KillSwitch.Mode = mode
		st.KillSwitch.AnchorName = killswitch.NormalizeAnchorName(st.KillSwitch.AnchorName)
		return nil
	})
	snap := s.store.Snapshot()
	prev, err := s.prepareKillSwitchAnchor(r.Context(), snap)
	if err != nil {
		writeJSON(w, http.StatusBadGateway, map[string]string{"error": err.Error()})
		return
	}
	liveSys := sysctrl.InspectRuntime(s.store.DataDir(), snap.Routing, snap.KillSwitch)
	if liveSys.PFEnabled {
		if err := sysctrl.EnablePFKillSwitchWithOptions(prev.AnchorName, prev.AnchorFile, prev.TUNInterface, snap.KillSwitch.AutoRollback); err != nil {
			writeJSON(w, http.StatusBadGateway, map[string]string{"error": err.Error()})
			return
		}
		if prevMode != mode {
			s.reloadRunningSystemTUNIfNeeded()
		}
	}
	s.invalidateRuntimeCaches(false, false)
	writeJSON(w, http.StatusOK, prev)
}

func (s *Server) handleVPSSSHHosts(w http.ResponseWriter, r *http.Request) {
	hosts := vps.DiscoverSSHConfigHosts()
	writeJSON(w, http.StatusOK, map[string]any{"hosts": hosts})
}

func (s *Server) handleStripEXIF(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Base64 string `json:"base64"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 25<<20)).Decode(&body); err != nil || body.Base64 == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "base64 image payload is required"})
		return
	}
	raw, err := base64.StdEncoding.DecodeString(body.Base64)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid base64 image"})
		return
	}
	cleaned, mime, removed, err := privacy.StripImageMetadata(raw)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"mime":             mime,
		"removed_segments": removed,
		"clean_base64":     base64.StdEncoding.EncodeToString(cleaned),
		"original_bytes":   len(raw),
		"clean_bytes":      len(cleaned),
	})
}

func (s *Server) handleUpdatePreferences(w http.ResponseWriter, r *http.Request) {
	var body types.AppPreferences
	if err := json.NewDecoder(io.LimitReader(r.Body, 16384)).Decode(&body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid preferences payload"})
		return
	}
	store.NormalizePreferences(&body)
	if err := sysctrl.SetLaunchAtLogin(body.LaunchAtLogin); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "launch at login: " + err.Error()})
		return
	}
	if !body.SyncAppTimezone {
		sysctrl.ClearAppTimezone(s.store.DataDir())
	}
	if err := s.store.Update(func(st *types.AppState) error {
		cp := body
		st.Preferences = &cp
		return nil
	}); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	body.LaunchAtLogin = sysctrl.IsLaunchAtLoginEnabled()
	writeJSON(w, http.StatusOK, body)
}

func (s *Server) handleResetPreferences(w http.ResponseWriter, r *http.Request) {
	def := store.DefaultPreferences()
	_ = sysctrl.SetLaunchAtLogin(false)
	if err := s.store.Update(func(st *types.AppState) error {
		cp := def
		st.Preferences = &cp
		return nil
	}); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, def)
}

func (s *Server) handleSystemLogs(w http.ResponseWriter, r *http.Request) {
	runDir := filepath.Join(s.store.DataDir(), "run")
	readTail := func(path string, maxBytes int64) string {
		b, err := os.ReadFile(path)
		if err != nil {
			return ""
		}
		if int64(len(b)) > maxBytes {
			b = b[int64(len(b))-maxBytes:]
		}
		return redact.Text(strings.TrimSpace(string(b)))
	}
	tunLog := readTail(filepath.Join(runDir, "system-tun.log"), 12000)
	xrayLog := ""
	if slot := s.detectActiveSysSlot(); slot != "" {
		xrayLog = readTail(filepath.Join(runDir, "xray-"+slot+"-0.log"), 8000)
	}
	if xrayLog == "" {
		for _, cand := range []string{"xray-system-a-0.log", "xray-system-b-0.log"} {
			if txt := readTail(filepath.Join(runDir, cand), 8000); txt != "" {
				xrayLog = txt
				break
			}
		}
	}
	writeJSON(w, http.StatusOK, map[string]string{
		"tun_log":  tunLog,
		"xray_log": xrayLog,
	})
}

func (s *Server) handleClearHistory(w http.ResponseWriter, r *http.Request) {
	if err := s.store.Update(func(st *types.AppState) error {
		st.LastScans = []types.ScanReport{}
		st.LastChannels = []types.ChannelTestReport{}
		return nil
	}); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "cleared"})
}

func (s *Server) handleExportDiagnostics(w http.ResponseWriter, r *http.Request) {
	snap := s.store.Snapshot()
	payload := map[string]any{
		"exported_at":  time.Now().UTC().Format(time.RFC3339),
		"nodes_count":  len(snap.Nodes),
		"vaults_count": len(snap.Vaults),
	}
	var export any = payload
	hideIP := r.URL.Query().Get("hide_ip") == "1"
	if hideIP {
		addDiagnosticsSummary(payload, snap)
	} else {
		payload["nodes_meta"] = sanitizeNodes(snap.Nodes)
		payload["routing_mode"] = snap.Routing.Mode
		payload["dns_config"] = snap.Routing.DNS
		payload["kill_switch"] = snap.KillSwitch
		payload["latest_scan"] = firstOrNil(snap.LastScans)
		payload["latest_channel"] = firstOrNil(snap.LastChannels)

		// Redact decoded strings and keys so replacements cannot break JSON syntax.
		raw, err := json.Marshal(payload)
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "Could not encode diagnostics"})
			return
		}
		decoder := json.NewDecoder(bytes.NewReader(raw))
		decoder.UseNumber()
		var decoded any
		if err := decoder.Decode(&decoded); err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "Could not encode diagnostics"})
			return
		}
		export = redactDiagnosticsValue(decoded)
	}

	raw, err := json.MarshalIndent(export, "", "  ")
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "Could not encode diagnostics"})
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="vaultnet-diagnostics.json"`)
	_, _ = w.Write(raw)
}

func addDiagnosticsSummary(payload map[string]any, snap types.AppState) {
	// Only include fixed keys and numeric or boolean metrics from stored data.
	dns := snap.Routing.DNS
	payload["dns_config"] = map[string]any{
		"bootstrap_servers_count": len(dns.BootstrapServers),
		"backup_dohs_count":       len(dns.BackupDoHs),
		"static_hosts_count":      len(dns.StaticHosts),
		"blocked_domains_count":   len(dns.BlockedDomains),
		"tunnel_direct_queries":   dns.TunnelDirectQueries,
		"fake_ip":                 dns.FakeIP,
		"block_dot_853":           dns.BlockDoT853,
	}
	payload["kill_switch"] = map[string]any{
		"enabled":          snap.KillSwitch.Enabled,
		"auto_rollback":    snap.KillSwitch.AutoRollback,
		"protected_ranges": snap.KillSwitch.ProtectedRanges,
	}
	payload["latest_scan"] = nil
	if len(snap.LastScans) > 0 {
		scan := snap.LastScans[0]
		payload["latest_scan"] = map[string]any{
			"score":              scan.Score,
			"duration_ms":        scan.DurationMs,
			"services_count":     len(scan.Services),
			"findings_count":     len(scan.Findings),
			"unique_ips_count":   scan.MultiIP.UniqueCount,
			"ipv6_reachable":     scan.Leaks.IPv6Reachable,
			"dns_leak_suspected": scan.Leaks.DNSLeakSuspected,
		}
	}
	payload["latest_channel"] = nil
	if len(snap.LastChannels) > 0 {
		channel := snap.LastChannels[0]
		payload["latest_channel"] = map[string]any{
			"duration_ms":   channel.DurationMs,
			"samples_count": len(channel.Samples),
			"median_rtt_ms": channel.MedianRTTMs,
			"p95_rtt_ms":    channel.P95RTTMs,
			"jitter_ms":     channel.JitterMs,
			"loss_pct":      channel.LossPct,
			"speed_tested":  channel.SpeedTested,
			"download_mbps": channel.DownloadMbps,
			"upload_mbps":   channel.UploadMbps,
		}
	}
}

func redactDiagnosticsValue(value any) any {
	switch value := value.(type) {
	case string:
		return redact.Text(value)
	case map[string]any:
		redacted := make(map[string]any, len(value))
		for key, item := range value {
			redacted[redact.Text(key)] = redactDiagnosticsValue(item)
		}
		return redacted
	case []any:
		for i, item := range value {
			value[i] = redactDiagnosticsValue(item)
		}
	}
	return value
}

func firstOrNil[T any](s []T) any {
	if len(s) == 0 {
		return nil
	}
	return s[0]
}

func firstNonEmptyStr(vals ...string) string {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

// mergeImportedNodesInPlace updates existing nodes matching (Server, Port, Protocol, Transport) in place
// (preserving their IDs so ActiveNodeID and Safebox bindings stay intact!) and appends genuinely new nodes.
func mergeImportedNodesInPlace(st *types.AppState, incoming []types.ProxyNode) {
	for _, inc := range incoming {
		matchedIdx := -1
		for i := range st.Nodes {
			ex := st.Nodes[i]
			if ex.SubscriptionID != "" && inc.SubscriptionID != "" && ex.SubscriptionID != inc.SubscriptionID {
				continue
			}
			sameEndpoint := strings.EqualFold(ex.Server, inc.Server) &&
				ex.Port == inc.Port &&
				ex.Protocol == inc.Protocol &&
				strings.EqualFold(firstNonEmptyStr(ex.Transport, "tcp"), firstNonEmptyStr(inc.Transport, "tcp"))
			if sameEndpoint {
				matchedIdx = i
				break
			}
		}
		if matchedIdx >= 0 {
			keepID := st.Nodes[matchedIdx].ID
			keepCreated := st.Nodes[matchedIdx].CreatedAt
			keepSub := st.Nodes[matchedIdx].SubscriptionID
			if inc.SubscriptionID != "" {
				keepSub = inc.SubscriptionID
			}
			inc.ID = keepID
			inc.CreatedAt = keepCreated
			inc.SubscriptionID = keepSub
			st.Nodes[matchedIdx] = inc
		} else {
			st.Nodes = append(st.Nodes, inc)
		}
	}
	if st.Routing.ActiveNodeID == "" && len(st.Nodes) > 0 {
		st.Routing.ActiveNodeID = st.Nodes[0].ID
	}
}

// tryAutoHealRotatedNodes attempts to refresh rotated REALITY/XHTTP keys from configured Subscriptions
// or read-only discovered local macOS clients (such as Happ) when a node handshake fails.
func (s *Server) tryAutoHealRotatedNodes(ctx context.Context, failedPool []types.ProxyNode) bool {
	if len(failedPool) == 0 {
		return false
	}
	healed := false

	// 1. Refresh owning subscriptions if any failed node belongs to a subscription
	seenSub := make(map[string]bool)
	for _, n := range failedPool {
		if n.SubscriptionID != "" && !seenSub[n.SubscriptionID] {
			seenSub[n.SubscriptionID] = true
			if _, _, err := s.refreshOneSubscription(ctx, n.SubscriptionID); err == nil {
				healed = true
			}
		}
	}
	if healed {
		return true
	}

	// 2. Check discovered local macOS clients (e.g. Happ) for fresher credentials on the exact same server:port
	sources := aggregator.DiscoverLocalClients("")
	for _, src := range sources {
		if src.Encrypted {
			continue
		}
		freshNodes, _, err := aggregator.ImportLocalSource(src)
		if err != nil || len(freshNodes) == 0 {
			continue
		}
		matchedAny := false
		for _, fn := range freshNodes {
			for _, old := range failedPool {
				if strings.EqualFold(fn.Server, old.Server) && fn.Port == old.Port && fn.Protocol == old.Protocol {
					if fn.PublicKey != old.PublicKey || fn.ShortID != old.ShortID || fn.TransportPath != old.TransportPath || fn.UUID != old.UUID ||
						fn.Password != old.Password || fn.Obfs != old.Obfs || fn.ObfsPassword != old.ObfsPassword || fn.Flow != old.Flow {
						matchedAny = true
					}
				}
			}
		}
		if matchedAny {
			if uErr := s.store.Update(func(st *types.AppState) error {
				mergeImportedNodesInPlace(st, freshNodes)
				return nil
			}); uErr == nil {
				healed = true
			}
		}
	}
	return healed
}

func (s *Server) handleRefreshAllSubscriptions(w http.ResponseWriter, r *http.Request) {
	snap := s.store.Snapshot()
	if len(snap.Subscriptions) == 0 {
		writeJSON(w, http.StatusOK, map[string]any{"updated": 0, "total": 0})
		return
	}
	updated := 0
	var errs []string
	for _, sub := range snap.Subscriptions {
		if _, _, err := s.refreshOneSubscription(r.Context(), sub.ID); err == nil {
			updated++
		} else {
			errs = append(errs, fmt.Sprintf("%s: %s", sub.Name, redact.Text(err.Error())))
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"updated": updated,
		"total":   len(snap.Subscriptions),
		"errors":  errs,
	})
}

func (s *Server) handleUpdateSubscriptionSettings(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	var body struct {
		Name           *string `json:"name"`
		AutoUpdate     *bool   `json:"auto_update"`
		UpdateHours    *int    `json:"update_hours"`
		SmartEnabled   *bool   `json:"smart_enabled"`
		SmartStrategy  *string `json:"smart_strategy"`
		IncludeFilter  *string `json:"include_filter"`
		ExcludeFilter  *string `json:"exclude_filter"`
		AutoPingOnSync *bool   `json:"auto_ping_on_sync"`
		AutoSelectBest *bool   `json:"auto_select_best"`
		ViaProxy       *bool   `json:"via_proxy"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 8192)).Decode(&body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid payload"})
		return
	}
	var updated *types.Subscription
	err := s.store.Update(func(st *types.AppState) error {
		for i := range st.Subscriptions {
			if st.Subscriptions[i].ID == id {
				if body.Name != nil && strings.TrimSpace(*body.Name) != "" {
					st.Subscriptions[i].Name = strings.TrimSpace(*body.Name)
				}
				if body.AutoUpdate != nil {
					st.Subscriptions[i].AutoUpdate = *body.AutoUpdate
				}
				if body.UpdateHours != nil && *body.UpdateHours > 0 {
					st.Subscriptions[i].UpdateHours = *body.UpdateHours
				}
				if body.SmartEnabled != nil {
					st.Subscriptions[i].SmartEnabled = *body.SmartEnabled
					if *body.SmartEnabled && st.Subscriptions[i].SmartStrategy == "" {
						st.Subscriptions[i].SmartStrategy = "lowest_latency"
					}
				}
				if body.SmartStrategy != nil {
					st.Subscriptions[i].SmartStrategy = strings.TrimSpace(*body.SmartStrategy)
				}
				if body.IncludeFilter != nil {
					st.Subscriptions[i].IncludeFilter = strings.TrimSpace(*body.IncludeFilter)
				}
				if body.ExcludeFilter != nil {
					st.Subscriptions[i].ExcludeFilter = strings.TrimSpace(*body.ExcludeFilter)
				}
				if body.AutoPingOnSync != nil {
					st.Subscriptions[i].AutoPingOnSync = *body.AutoPingOnSync
				}
				if body.AutoSelectBest != nil {
					st.Subscriptions[i].AutoSelectBest = *body.AutoSelectBest
				}
				if body.ViaProxy != nil {
					st.Subscriptions[i].ViaProxy = *body.ViaProxy
				}
				cp := st.Subscriptions[i]
				updated = &cp
				return nil
			}
		}
		return fmt.Errorf("subscription not found")
	})
	if err != nil || updated == nil {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "subscription not found"})
		return
	}
	writeJSON(w, http.StatusOK, sanitizeSubscriptions([]types.Subscription{*updated})[0])
}

func (s *Server) autoRefreshSubscriptionsLoop(ctx context.Context) {
	ticker := time.NewTicker(15 * time.Minute)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			snap := s.store.Snapshot()
			if snap.Preferences != nil && !snap.Preferences.AutoSyncSubs {
				continue
			}
			now := time.Now().UTC()
			for _, sub := range snap.Subscriptions {
				if !sub.AutoUpdate {
					continue
				}
				hrs := sub.UpdateHours
				if hrs <= 0 {
					hrs = 6
				}
				if sub.LastUpdatedAt == nil || now.Sub(*sub.LastUpdatedAt) >= time.Duration(hrs)*time.Hour {
					rctx, cancel := context.WithTimeout(ctx, 25*time.Second)
					_, _, _ = s.refreshOneSubscription(rctx, sub.ID)
					cancel()
				}
			}
		}
	}
}

func (s *Server) pickActiveProxyForFetch() string {
	snap := s.store.Snapshot()
	if sysctrl.InspectRuntime(s.store.DataDir(), snap.Routing, snap.KillSwitch).TUNRunning {
		return "http://127.0.0.1:24880"
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, v := range snap.Vaults {
		if g, ok := s.gates[v.ID]; ok && g.Runtime().State == types.GateOpen {
			return fmt.Sprintf("http://127.0.0.1:%d", v.ListenPort)
		}
	}
	return ""
}

// PingNodeDetail reports per-node ping telemetry (wire TCP/ICMP or real tunnel HTTP 204).
type PingNodeDetail struct {
	MS        int    `json:"ms"`
	Reachable bool   `json:"reachable"`
	Method    string `json:"method"` // tcp | icmp | proxy
	Error     string `json:"error,omitempty"`
}

var icmpTimeRe = regexp.MustCompile(`time=([0-9]+(?:\.[0-9]+)?)\s*ms`)

func (s *Server) handlePingNodes(w http.ResponseWriter, r *http.Request) {
	var body struct {
		NodeID         string   `json:"node_id"`
		NodeIDs        []string `json:"node_ids"`
		SubscriptionID string   `json:"subscription_id"`
		Mode           string   `json:"mode"` // "tcp" (default fast) or "proxy" (end-to-end tunnel HTTP 204)
	}
	_ = json.NewDecoder(io.LimitReader(r.Body, 16384)).Decode(&body)
	mode := strings.ToLower(strings.TrimSpace(body.Mode))
	if mode == "" {
		mode = "tcp"
	}

	snap := s.store.Snapshot()
	wanted := make(map[string]bool)
	if body.NodeID != "" {
		wanted[body.NodeID] = true
	}
	for _, id := range body.NodeIDs {
		if id != "" {
			wanted[id] = true
		}
	}

	var targets []types.ProxyNode
	for _, n := range snap.Nodes {
		if body.SubscriptionID != "" && n.SubscriptionID != body.SubscriptionID {
			continue
		}
		if len(wanted) > 0 && !wanted[n.ID] {
			continue
		}
		targets = append(targets, n)
	}

	latencies, details := s.pingTargetNodes(r.Context(), snap, targets, mode)
	writeJSON(w, http.StatusOK, map[string]any{
		"latencies": latencies,
		"details":   details,
		"mode":      mode,
	})
}

func (s *Server) handlePingSubscription(w http.ResponseWriter, r *http.Request) {
	subID := r.PathValue("id")
	var body struct {
		Mode string `json:"mode"`
	}
	_ = json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&body)
	mode := strings.ToLower(strings.TrimSpace(body.Mode))
	if mode == "" {
		mode = "tcp"
	}

	snap := s.store.Snapshot()
	found := false
	for _, sub := range snap.Subscriptions {
		if sub.ID == subID {
			found = true
			break
		}
	}
	if !found {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "subscription not found"})
		return
	}

	latencies, details := s.pingSubscriptionNodes(r.Context(), subID, mode)
	var updatedSub types.Subscription
	for _, sub := range s.store.Snapshot().Subscriptions {
		if sub.ID == subID {
			updatedSub = sub
			break
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"subscription": sanitizeSubscriptions([]types.Subscription{updatedSub})[0],
		"latencies":    latencies,
		"details":      details,
		"mode":         mode,
	})
}

func (s *Server) handleActivateBestSubscriptionNode(w http.ResponseWriter, r *http.Request) {
	subID := r.PathValue("id")
	var body struct {
		UsePool *bool `json:"use_pool"`
		Reping  bool  `json:"reping"`
	}
	_ = json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&body)

	snap := s.store.Snapshot()
	var targetSub *types.Subscription
	for i := range snap.Subscriptions {
		if snap.Subscriptions[i].ID == subID {
			cp := snap.Subscriptions[i]
			targetSub = &cp
			break
		}
	}
	if targetSub == nil {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "subscription not found"})
		return
	}

	// Ensure we have fresh latencies before choosing fastest
	needPing := body.Reping
	if !needPing {
		hasMeasured := false
		for _, n := range snap.Nodes {
			if n.SubscriptionID == subID && n.LastLatencyMs > 0 {
				hasMeasured = true
				break
			}
		}
		needPing = !hasMeasured
	}
	if needPing {
		pCtx, cancel := context.WithTimeout(r.Context(), 12*time.Second)
		_, _ = s.pingSubscriptionNodes(pCtx, subID, "tcp")
		cancel()
	}

	usePool := targetSub.SmartEnabled
	if body.UsePool != nil {
		usePool = *body.UsePool
	}
	res, err := s.applyBestSubscriptionRouting(r.Context(), subID, usePool)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) pingSubscriptionNodes(ctx context.Context, subID, mode string) (map[string]int, map[string]PingNodeDetail) {
	snap := s.store.Snapshot()
	var targets []types.ProxyNode
	for _, n := range snap.Nodes {
		if n.SubscriptionID == subID {
			targets = append(targets, n)
		}
	}
	return s.pingTargetNodes(ctx, snap, targets, mode)
}

func (s *Server) pingTargetNodes(ctx context.Context, snap types.AppState, targets []types.ProxyNode, mode string) (map[string]int, map[string]PingNodeDetail) {
	results := make(map[string]int, len(targets))
	details := make(map[string]PingNodeDetail, len(targets))
	if len(targets) == 0 {
		return results, details
	}

	var mu sync.Mutex
	var wg sync.WaitGroup
	concurrency := 8
	if mode == "proxy" {
		concurrency = 3
	}
	sem := make(chan struct{}, concurrency)

	physNIC := strings.TrimSpace(snap.Routing.PhysicalNIC)
	if physNIC == "" {
		physNIC = proxy.DetectPhysicalNIC()
	}
	var physIndex int
	if physNIC != "" {
		if iface, iErr := net.InterfaceByName(physNIC); iErr == nil {
			physIndex = iface.Index
		}
	}

	for _, n := range targets {
		wg.Add(1)
		go func(node types.ProxyNode) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()

			var det PingNodeDetail
			if mode == "proxy" {
				det = s.probeSingleNodeViaProxy(ctx, snap, node, physNIC)
			} else {
				det = probeSingleNodeWire(ctx, node, physIndex)
			}
			mu.Lock()
			results[node.ID] = det.MS
			details[node.ID] = det
			mu.Unlock()
		}(n)
	}
	wg.Wait()

	_ = s.store.Update(func(st *types.AppState) error {
		for i := range st.Nodes {
			if ms, ok := results[st.Nodes[i].ID]; ok {
				st.Nodes[i].LastLatencyMs = ms
			}
		}
		recomputeSubscriptionBestNodesLocked(st)
		return nil
	})
	return results, details
}

func recomputeSubscriptionBestNodesLocked(st *types.AppState) {
	for i := range st.Subscriptions {
		subID := st.Subscriptions[i].ID
		bestID, bestName, bestMs := "", "", 0
		for _, n := range st.Nodes {
			if n.SubscriptionID != subID || n.LastLatencyMs <= 0 {
				continue
			}
			if bestMs == 0 || n.LastLatencyMs < bestMs {
				bestID = n.ID
				bestName = n.Name
				bestMs = n.LastLatencyMs
			}
		}
		st.Subscriptions[i].BestNodeID = bestID
		st.Subscriptions[i].BestNodeName = bestName
		st.Subscriptions[i].BestLatencyMs = bestMs
	}
}

func (s *Server) applyBestSubscriptionRouting(ctx context.Context, subID string, usePool bool) (map[string]any, error) {
	snap := s.store.Snapshot()
	var candidates []types.ProxyNode
	var subStrategy string
	for _, sub := range snap.Subscriptions {
		if sub.ID == subID {
			subStrategy = sub.SmartStrategy
			break
		}
	}
	for _, n := range snap.Nodes {
		if n.SubscriptionID == subID {
			candidates = append(candidates, n)
		}
	}
	if len(candidates) == 0 {
		return nil, errors.New("subscription has no nodes")
	}

	sort.SliceStable(candidates, func(i, j int) bool {
		li, lj := candidates[i].LastLatencyMs, candidates[j].LastLatencyMs
		if li <= 0 && lj <= 0 {
			return false
		}
		if li <= 0 {
			return false
		}
		if lj <= 0 {
			return true
		}
		return li < lj
	})

	best := candidates[0]
	poolIDs := []string{best.ID}
	if usePool {
		for _, c := range candidates[1:] {
			if c.LastLatencyMs > 0 && len(poolIDs) < 3 {
				poolIDs = append(poolIDs, c.ID)
			}
		}
	}
	transitStrategy := types.TransitLowestLatency
	if subStrategy == "failover" {
		transitStrategy = types.TransitFailover
	}

	if err := s.store.Update(func(st *types.AppState) error {
		st.Routing.ActiveNodeID = best.ID
		st.Routing.TransitNodeIDs = poolIDs
		if usePool {
			st.Routing.TransitStrategy = transitStrategy
		}
		recomputeSubscriptionBestNodesLocked(st)
		return nil
	}); err != nil {
		return nil, err
	}

	restarted := false
	freshSnap := s.store.Snapshot()
	if sysctrl.InspectRuntime(s.store.DataDir(), freshSnap.Routing, freshSnap.KillSwitch).TUNRunning {
		s.tunMu.Lock()
		_, _, tunErr := s.startOrReloadSystemTUNLocked(ctx)
		s.tunMu.Unlock()
		if tunErr == nil {
			restarted = true
		}
	}
	return map[string]any{
		"best_node_id":     best.ID,
		"best_node_name":   best.Name,
		"best_latency_ms":  best.LastLatencyMs,
		"transit_node_ids": poolIDs,
		"restarted_tun":    restarted,
	}, nil
}

func probeSingleNodeWire(ctx context.Context, node types.ProxyNode, physIndex int) PingNodeDetail {
	host := strings.TrimSpace(node.Server)
	if host == "" {
		return PingNodeDetail{MS: -1, Reachable: false, Method: "tcp", Error: "missing server host"}
	}
	resolvedHost := host
	if _, err := netip.ParseAddr(host); err != nil {
		if ips := proxy.ResolveUpstreamServerIPs(ctx, host); len(ips) > 0 {
			resolvedHost = ips[0]
		}
	}

	isUDPOnly := node.Protocol == types.ProtoHysteria2 || node.Protocol == types.ProtoWireGuard || node.Protocol == types.ProtoTUIC
	if isUDPOnly {
		if ms, ok := probeICMPPing(ctx, resolvedHost); ok {
			return PingNodeDetail{MS: ms, Reachable: true, Method: "icmp"}
		}
	}

	// TCP connect probe bound to physical NIC (bypasses local utun SYN-ACK interception).
	isV6 := false
	isLoopback := false
	if addr, err := netip.ParseAddr(resolvedHost); err == nil {
		isV6 = addr.Is6()
		isLoopback = addr.IsLoopback()
	}
	addr := net.JoinHostPort(resolvedHost, fmt.Sprintf("%d", node.Port))
	dialer := net.Dialer{Timeout: 3 * time.Second}
	if physIndex > 0 && !isLoopback {
		dialer.Control = func(network, address string, c syscall.RawConn) error {
			_ = c.Control(func(fd uintptr) {
				if strings.HasSuffix(network, "6") || isV6 {
					// IPV6_BOUND_IF (125 on macOS)
					_ = syscall.SetsockoptInt(int(fd), syscall.IPPROTO_IPV6, 125, physIndex)
				} else {
					// IP_BOUND_IF (25 on macOS)
					_ = syscall.SetsockoptInt(int(fd), syscall.IPPROTO_IP, 25, physIndex)
				}
			})
			return nil
		}
	}
	network := "tcp4"
	if isV6 {
		network = "tcp6"
	}
	t0 := time.Now()
	c, err := dialer.DialContext(ctx, network, addr)
	if err == nil {
		ms := int(time.Since(t0).Milliseconds())
		if ms <= 0 {
			ms = 1
		}
		_ = c.Close()
		return PingNodeDetail{MS: ms, Reachable: true, Method: "tcp"}
	}
	if isUDPOnly {
		return PingNodeDetail{MS: -1, Reachable: false, Method: "icmp", Error: "UDP server did not reply to ICMP; try Tunnel test"}
	}
	return PingNodeDetail{MS: -1, Reachable: false, Method: "tcp", Error: "timeout / unreachable"}
}

func probeICMPPing(ctx context.Context, target string) (int, bool) {
	pCtx, cancel := context.WithTimeout(ctx, 2500*time.Millisecond)
	defer cancel()
	bin := "/sbin/ping"
	args := []string{"-c", "1", "-t", "2", target}
	if addr, err := netip.ParseAddr(target); err == nil && addr.Is6() {
		bin = "/sbin/ping6"
		args = []string{"-c", "1", target}
	}
	out, err := exec.CommandContext(pCtx, bin, args...).CombinedOutput()
	if err != nil {
		return -1, false
	}
	if m := icmpTimeRe.FindSubmatch(out); len(m) == 2 {
		if f, pErr := strconv.ParseFloat(string(m[1]), 64); pErr == nil {
			ms := int(f + 0.5)
			if ms <= 0 {
				ms = 1
			}
			return ms, true
		}
	}
	return -1, false
}

func (s *Server) probeSingleNodeViaProxy(ctx context.Context, snap types.AppState, node types.ProxyNode, physNIC string) PingNodeDetail {
	port, err := pickFreeLoopbackPort()
	if err != nil {
		return PingNodeDetail{MS: -1, Reachable: false, Method: "proxy", Error: "no free loopback port"}
	}
	runID := "ping-" + cages.SanitizeSlug(node.ID) + "-" + randHex(3)
	nodeCopy := node
	if proxy.NeedsXrayBridge(nodeCopy) {
		bPort, bErr := pickFreeLoopbackPort()
		if bErr != nil {
			return PingNodeDetail{MS: -1, Reachable: false, Method: "proxy", Error: "bridge port unavailable"}
		}
		bridged, xErr := proxy.EnsureXrayBridge(ctx, s.store.DataDir(), runID, nodeCopy, bPort, physNIC)
		if xErr != nil {
			return PingNodeDetail{MS: -1, Reachable: false, Method: "proxy", Error: redact.Text(xErr.Error())}
		}
		nodeCopy = bridged
		defer proxy.StopXrayBridge(s.store.DataDir(), runID)
	}

	tmpVault := types.VaultConfig{
		ID:              runID,
		SidecarPort:     port,
		PhysicalNIC:     physNIC,
		AllowIPv6:       snap.Routing.DNS.Strategy == "prefer_ipv6",
		CustomRemoteDoH: snap.Routing.DNS.RemoteDoH,
	}
	cfgJSON, err := proxy.BuildVaultSingBoxConfig(tmpVault, nodeCopy, nil)
	if err != nil {
		return PingNodeDetail{MS: -1, Reachable: false, Method: "proxy", Error: err.Error()}
	}
	if _, err := s.proxyMgr.Start(ctx, runID, cfgJSON); err != nil {
		return PingNodeDetail{MS: -1, Reachable: false, Method: "proxy", Error: redact.Text(err.Error())}
	}
	defer s.proxyMgr.Stop(runID)
	waitTCPReady(fmt.Sprintf("127.0.0.1:%d", port), 1800*time.Millisecond)

	pu, _ := url.Parse(fmt.Sprintf("socks5://127.0.0.1:%d", port))
	client := &http.Client{
		Transport: &http.Transport{
			Proxy:               http.ProxyURL(pu),
			DisableKeepAlives:   true,
			TLSHandshakeTimeout: 6 * time.Second,
		},
		Timeout: 7 * time.Second,
	}
	pCtx, cancel := context.WithTimeout(ctx, 7*time.Second)
	defer cancel()
	req, _ := http.NewRequestWithContext(pCtx, http.MethodGet, "https://cp.cloudflare.com/generate_204", nil)
	t0 := time.Now()
	resp, err := client.Do(req)
	if err != nil {
		return PingNodeDetail{MS: -1, Reachable: false, Method: "proxy", Error: redact.Text(err.Error())}
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	ms := int(time.Since(t0).Milliseconds())
	if ms <= 0 {
		ms = 1
	}
	return PingNodeDetail{MS: ms, Reachable: resp.StatusCode >= 200 && resp.StatusCode < 400, Method: "proxy"}
}
