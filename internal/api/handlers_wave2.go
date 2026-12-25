package api

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"vaultnet/internal/cages"
	"vaultnet/internal/channeltest"
	"vaultnet/internal/proxy"
	"vaultnet/internal/redact"
	"vaultnet/internal/types"
	"vaultnet/internal/vps"
)

// --- Encrypted Profile Vault & TOTP 2FA ---

func (s *Server) handleListCageVault(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	snap := s.store.Snapshot()
	if _, ok := s.findCageInSnapshot(snap, id); !ok {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "cage not found"})
		return
	}
	if s.vaultStore == nil {
		writeJSON(w, http.StatusOK, map[string]any{"items": []types.VaultEntrySummary{}})
		return
	}
	items := s.vaultStore.ListSummaries(id, time.Now().UTC())
	writeJSON(w, http.StatusOK, map[string]any{"items": items})
}

func (s *Server) handleUpsertCageVault(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	snap := s.store.Snapshot()
	if _, ok := s.findCageInSnapshot(snap, id); !ok {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "cage not found"})
		return
	}
	if s.vaultStore == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "vault store unavailable"})
		return
	}
	var req types.VaultEntry
	if err := json.NewDecoder(io.LimitReader(r.Body, 64<<10)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid vault entry payload"})
		return
	}
	req.CageID = id
	sum, err := s.vaultStore.Upsert(req)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"entry": sum,
		"items": s.vaultStore.ListSummaries(id, time.Now().UTC()),
	})
}

func (s *Server) handleDeleteCageVault(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	entryID := r.PathValue("entryId")
	if s.vaultStore == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "vault store unavailable"})
		return
	}
	if err := s.vaultStore.Delete(id, entryID); err != nil {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"deleted": entryID,
		"items":   s.vaultStore.ListSummaries(id, time.Now().UTC()),
	})
}

func (s *Server) handleRevealCageVault(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	entryID := r.PathValue("entryId")
	if s.vaultStore == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "vault store unavailable"})
		return
	}
	var req struct {
		Field string `json:"field"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 2048)).Decode(&req); err != nil || strings.TrimSpace(req.Field) == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "field is required (password, totp_secret, totp_code, username, notes)"})
		return
	}
	val, err := s.vaultStore.RevealSecret(id, entryID, strings.TrimSpace(req.Field))
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, map[string]string{
		"field": req.Field,
		"value": val,
	})
}

// --- AI CLI Harnesses Catalog & Safebox-Proxied Installer ---

func (s *Server) handleListCageHarnesses(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	snap := s.store.Snapshot()
	cage, ok := s.findCageInSnapshot(snap, id)
	if !ok {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "cage not found"})
		return
	}
	var vrt types.VaultRuntime
	s.mu.RLock()
	if g := s.gates[cage.VaultID]; g != nil {
		vrt = g.Runtime()
	}
	s.mu.RUnlock()
	tz := ""
	if v, found := findVault(snap.Vaults, cage.VaultID); found {
		tz = v.Timezone
	}
	status := s.cageMgr.InspectCage(r.Context(), cage, vrt, tz, s.selfBinary)
	harnesses := s.cageMgr.InspectHarnesses(r.Context(), cage, status)
	writeJSON(w, http.StatusOK, map[string]any{"harnesses": harnesses})
}

func (s *Server) handleInstallCageHarness(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	var req struct {
		HarnessID string `json:"harness_id"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&req); err != nil || strings.TrimSpace(req.HarnessID) == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "harness_id is required"})
		return
	}
	snap := s.store.Snapshot()
	cage, ok := s.findCageInSnapshot(snap, id)
	if !ok {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "cage not found"})
		return
	}
	vault, ok := findVault(snap.Vaults, cage.VaultID)
	if !ok {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "linked Safebox not found"})
		return
	}
	vault, _, statusCode, err := s.ensureCageSafeboxOpen(r.Context(), cage, vault)
	if err != nil {
		writeJSON(w, statusCode, map[string]string{"error": err.Error()})
		return
	}
	if cage.RuntimeMode == types.CageModeContainer {
		if _, err := s.cageMgr.StartCageForShell(r.Context(), cage, vault); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
	}
	s.idleMon.Touch(cage.ID, time.Now().UTC())
	out, err := s.cageMgr.InstallHarness(r.Context(), cage, vault, strings.TrimSpace(req.HarnessID))
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{
			"error":  err.Error(),
			"output": redact.Text(out),
		})
		return
	}
	var vrt types.VaultRuntime
	s.mu.RLock()
	if g := s.gates[cage.VaultID]; g != nil {
		vrt = g.Runtime()
	}
	s.mu.RUnlock()
	status := s.cageMgr.InspectCage(r.Context(), cage, vrt, vault.Timezone, s.selfBinary)
	harnesses := s.cageMgr.InspectHarnesses(r.Context(), cage, status)
	writeJSON(w, http.StatusOK, map[string]any{
		"installed": req.HarnessID,
		"output":    redact.Text(out),
		"harnesses": harnesses,
	})
}

// --- 1-Click Clone & Encrypted .vaultnet Profile Bundles ---

func (s *Server) handleCloneCage(w http.ResponseWriter, r *http.Request) {
	s.cageOpMu.Lock()
	defer s.cageOpMu.Unlock()

	id := r.PathValue("id")
	var req struct {
		Name    string `json:"name"`
		VaultID string `json:"vault_id"`
	}
	_ = json.NewDecoder(io.LimitReader(r.Body, 8192)).Decode(&req)

	var cloned types.AGYCageConfig
	err := s.store.Update(func(st *types.AppState) error {
		var src *types.AGYCageConfig
		existing := make(map[string]bool, len(st.Cages))
		for i := range st.Cages {
			existing[st.Cages[i].ID] = true
			if st.Cages[i].ID == id {
				cp := st.Cages[i]
				src = &cp
			}
		}
		if src == nil {
			return errCageMissing
		}
		vaultID := strings.TrimSpace(req.VaultID)
		if vaultID != "" {
			if _, ok := findVault(st.Vaults, vaultID); !ok {
				return fmt.Errorf("%w: Safebox %q not found", errCageInvalid, vaultID)
			}
		}
		cloned = s.cageMgr.CloneCageConfig(*src, req.Name, vaultID, existing)
		st.Cages = append(st.Cages, cloned)
		return nil
	})
	if err != nil {
		writeCageError(w, err)
		return
	}
	result := map[string]any{"cage": cloned}
	s.installCageWrapper(result, cloned)
	s.invalidateRuntimeCaches(false, false)
	writeJSON(w, http.StatusOK, result)
}

func (s *Server) handleExportCageBundle(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	var req struct {
		Passphrase string `json:"passphrase"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid export request"})
		return
	}
	snap := s.store.Snapshot()
	cage, ok := s.findCageInSnapshot(snap, id)
	if !ok {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "cage not found"})
		return
	}
	var vaultPtr *types.VaultConfig
	if v, found := findVault(snap.Vaults, cage.VaultID); found {
		cp := v
		vaultPtr = &cp
	}
	blob, err := cages.ExportEncryptedBundle(cage, vaultPtr, req.Passphrase)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"filename":      cages.SanitizeSlug(cage.ID) + ".vaultnet",
		"bundle_base64": base64.StdEncoding.EncodeToString(blob),
		"bytes":         len(blob),
	})
}

func (s *Server) handleImportCageBundle(w http.ResponseWriter, r *http.Request) {
	s.cageOpMu.Lock()
	defer s.cageOpMu.Unlock()

	var req struct {
		BundleBase64 string `json:"bundle_base64"`
		Passphrase   string `json:"passphrase"`
		VaultID      string `json:"vault_id"`
		Name         string `json:"name"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 2<<20)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid import payload"})
		return
	}
	blob, err := base64.StdEncoding.DecodeString(strings.TrimSpace(req.BundleBase64))
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid base64 bundle encoding"})
		return
	}
	payload, err := cages.ImportEncryptedBundle(blob, req.Passphrase)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}

	var created types.AGYCageConfig
	err = s.store.Update(func(st *types.AppState) error {
		existing := make(map[string]bool, len(st.Cages))
		for _, c := range st.Cages {
			existing[c.ID] = true
		}
		vaultID := strings.TrimSpace(req.VaultID)
		if vaultID == "" {
			if len(st.Vaults) > 0 {
				vaultID = st.Vaults[0].ID
			} else {
				// Auto-provision a Safebox from the bundle's VaultHint if none exists yet.
				listenPort, sidecarPort, pErr := allocateVaultPorts(s.usedVaultPorts(st.Vaults), loopbackTCPPortAvailable)
				if pErr != nil {
					return pErr
				}
				vid := "v-" + randHex(3)
				tz, loc, cc := "Europe/Amsterdam", "en_US.UTF-8", "NL"
				policy := types.AnchorCity
				tlsSplit := true
				if payload.VaultHint != nil {
					if payload.VaultHint.Timezone != "" {
						tz = payload.VaultHint.Timezone
					}
					if payload.VaultHint.Locale != "" {
						loc = payload.VaultHint.Locale
					}
					if payload.VaultHint.CountryCode != "" {
						cc = payload.VaultHint.CountryCode
					}
					if payload.VaultHint.Anchor != "" {
						policy = payload.VaultHint.Anchor
					}
					tlsSplit = payload.VaultHint.TLSSplit
				}
				var nodeID string
				if len(st.Nodes) > 0 {
					nodeID = st.Nodes[0].ID
				}
				st.Vaults = append(st.Vaults, types.VaultConfig{
					ID:              vid,
					Name:            strings.TrimSpace(payload.Cage.Name) + " Safebox",
					BadgeColor:      nonEmptyStr(payload.Cage.BadgeColor, "#38bdf8"),
					CountryCode:     cc,
					Timezone:        tz,
					AutoSyncTZ:      true,
					Locale:          loc,
					ListenPort:      listenPort,
					SidecarPort:     sidecarPort,
					NodeID:          nodeID,
					TransitStrategy: types.TransitLowestLatency,
					TLSSplit:        tlsSplit,
					Anchor:          types.ExitAnchor{Policy: policy},
					ProfileDir:      filepath.Join(s.store.DataDir(), "profiles", vid),
					ClaudeConfigDir: filepath.Join(s.store.DataDir(), "profiles", vid, "claude"),
					CreatedAt:       time.Now().UTC(),
				})
				vaultID = vid
			}
		} else if _, ok := findVault(st.Vaults, vaultID); !ok {
			return fmt.Errorf("%w: Safebox %q not found", errCageInvalid, vaultID)
		}

		name := strings.TrimSpace(req.Name)
		if name == "" {
			name = nonEmptyStr(payload.Cage.Name, "Imported Profile")
		}
		created = s.cageMgr.CloneCageConfig(payload.Cage, name, vaultID, existing)
		if created.RuntimeMode == "" {
			created.RuntimeMode = s.cageRuntime(r.Context(), "", "")
		}
		st.Cages = append(st.Cages, created)
		return nil
	})
	if err != nil {
		writeCageError(w, err)
		return
	}

	result := map[string]any{
		"cage":       created,
		"vault_hint": payload.VaultHint,
	}
	s.installCageWrapper(result, created)
	s.invalidateRuntimeCaches(false, false)
	writeJSON(w, http.StatusOK, result)
}

// --- Smart Idle Auto-Stop Snooze / Touch & Background Loop ---

func (s *Server) handleSnoozeCageIdle(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	var req struct {
		Minutes int `json:"minutes"`
	}
	_ = json.NewDecoder(io.LimitReader(r.Body, 2048)).Decode(&req)
	if req.Minutes <= 0 {
		req.Minutes = 30
	}
	if req.Minutes > 480 {
		req.Minutes = 480
	}
	until := s.idleMon.Snooze(id, time.Duration(req.Minutes)*time.Minute, time.Now().UTC())
	writeJSON(w, http.StatusOK, map[string]any{
		"cage_id":       id,
		"snoozed_until": until,
	})
}

func (s *Server) handleTouchCageIdle(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	s.idleMon.Touch(id, time.Now().UTC())
	writeJSON(w, http.StatusOK, map[string]any{"cage_id": id, "ok": true})
}

func (s *Server) idleAutoStopLoop(ctx context.Context) {
	ticker := time.NewTicker(10 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			snap := s.store.Snapshot()
			if len(snap.Cages) == 0 {
				continue
			}
			hasEnabled := false
			for _, c := range snap.Cages {
				if c.IdleStopMinutes > 0 && c.RuntimeMode == types.CageModeContainer {
					hasEnabled = true
					break
				}
			}
			if !hasEnabled {
				continue
			}

			running := make(map[string]bool, len(snap.Cages))
			for _, c := range snap.Cages {
				if c.IdleStopMinutes <= 0 || c.RuntimeMode != types.CageModeContainer {
					continue
				}
				var vrt types.VaultRuntime
				s.mu.RLock()
				if g := s.gates[c.VaultID]; g != nil {
					vrt = g.Runtime()
				}
				s.mu.RUnlock()
				st := s.cageMgr.InspectCage(ctx, c, vrt, "", s.selfBinary)
				running[c.ID] = st.Running
			}

			_, toStop := s.idleMon.Evaluate(snap.Cages, running, time.Now().UTC())
			for _, cageID := range toStop {
				if cage, ok := s.findCageInSnapshot(snap, cageID); ok {
					s.cageOpMu.Lock()
					if s.termMgr != nil {
						s.termMgr.CloseAllForCage(cage.ID)
					}
					_ = s.cageMgr.StopCage(ctx, cage)
					s.portMgr.CloseAllForCage(cage.ID)
					s.idleMon.Clear(cage.ID)
					s.cageOpMu.Unlock()
					s.invalidateRuntimeCaches(false, false)
				}
			}
		}
	}
}

// --- Batch Channel Benchmark ---

func (s *Server) handleChannelTestBatch(w http.ResponseWriter, r *http.Request) {
	var req struct {
		NodeIDs     []string `json:"node_ids"`
		Samples     int      `json:"samples"`
		Concurrency int      `json:"concurrency"`
	}
	_ = json.NewDecoder(io.LimitReader(r.Body, 16384)).Decode(&req)
	if req.Samples <= 0 {
		req.Samples = 8
	}
	if req.Samples > 24 {
		req.Samples = 24
	}
	if req.Concurrency <= 0 || req.Concurrency > 4 {
		req.Concurrency = 3
	}

	snap := s.store.Snapshot()
	selected := make([]types.ProxyNode, 0)
	if len(req.NodeIDs) > 0 {
		wanted := make(map[string]bool, len(req.NodeIDs))
		for _, id := range req.NodeIDs {
			wanted[id] = true
		}
		for _, n := range snap.Nodes {
			if wanted[n.ID] {
				selected = append(selected, n)
			}
		}
	} else {
		for _, n := range snap.Nodes {
			selected = append(selected, n)
			if len(selected) >= 8 {
				break
			}
		}
	}
	if len(selected) == 0 {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "no proxy nodes available for batch benchmark"})
		return
	}

	var batchTargets []channeltest.BatchTarget
	var cleanupIDs []string
	var cleanupXrayKeys []string
	var startErrors []types.ChannelBatchItem

	defer func() {
		for _, sid := range cleanupIDs {
			s.proxyMgr.Stop(sid)
		}
		for _, key := range cleanupXrayKeys {
			proxy.StopXrayBridge(s.store.DataDir(), key)
		}
	}()

	physNIC := snap.Routing.PhysicalNIC
	if physNIC == "" {
		physNIC = proxy.DetectPhysicalNIC()
	}

	for _, node := range selected {
		port, err := pickFreeLoopbackPort()
		if err != nil {
			startErrors = append(startErrors, types.ChannelBatchItem{
				NodeID: node.ID, NodeName: node.Name, Protocol: node.Protocol, Country: node.Country,
				Error: "no free loopback port",
			})
			continue
		}
		runID := "batch-" + cages.SanitizeSlug(node.ID) + "-" + randHex(3)
		nodeCopy := node
		if proxy.NeedsXrayBridge(nodeCopy) {
			bPort, bErr := pickFreeLoopbackPort()
			if bErr != nil {
				startErrors = append(startErrors, types.ChannelBatchItem{
					NodeID: node.ID, NodeName: node.Name, Protocol: node.Protocol, Country: node.Country,
					Error: "failed to allocate xray bridge port",
				})
				continue
			}
			bridged, xErr := proxy.EnsureXrayBridge(r.Context(), s.store.DataDir(), runID, nodeCopy, bPort, physNIC)
			if xErr != nil {
				startErrors = append(startErrors, types.ChannelBatchItem{
					NodeID: node.ID, NodeName: node.Name, Protocol: node.Protocol, Country: node.Country,
					Error: xErr.Error(),
				})
				continue
			}
			nodeCopy = bridged
			cleanupXrayKeys = append(cleanupXrayKeys, runID)
		}

		tmpVault := types.VaultConfig{
			ID:              runID,
			SidecarPort:     port,
			PhysicalNIC:     physNIC,
			CustomRemoteDoH: snap.Routing.DNS.RemoteDoH,
		}
		cfgJSON, err := proxy.BuildVaultSingBoxConfig(tmpVault, nodeCopy, nil)
		if err != nil {
			startErrors = append(startErrors, types.ChannelBatchItem{
				NodeID: node.ID, NodeName: node.Name, Protocol: node.Protocol, Country: node.Country,
				Error: err.Error(),
			})
			continue
		}
		if _, err := s.proxyMgr.Start(r.Context(), runID, cfgJSON); err != nil {
			startErrors = append(startErrors, types.ChannelBatchItem{
				NodeID: node.ID, NodeName: node.Name, Protocol: node.Protocol, Country: node.Country,
				Error: err.Error(),
			})
			continue
		}
		cleanupIDs = append(cleanupIDs, runID)
		waitTCPReady(fmt.Sprintf("127.0.0.1:%d", port), 1500*time.Millisecond)
		batchTargets = append(batchTargets, channeltest.BatchTarget{
			NodeID:      node.ID,
			NodeName:    node.Name,
			Protocol:    node.Protocol,
			Country:     node.Country,
			ProxyURL:    fmt.Sprintf("socks5://127.0.0.1:%d", port),
			TargetLabel: node.Name,
		})
	}

	results := channeltest.RunBatch(r.Context(), batchTargets, req.Concurrency, req.Samples)
	results = append(results, startErrors...)

	// Persist measured latency/jitter/loss back to node list
	byID := make(map[string]*types.ChannelTestReport, len(results))
	for _, it := range results {
		if it.Report != nil {
			byID[it.NodeID] = it.Report
		}
	}
	if len(byID) > 0 {
		_ = s.store.Update(func(st *types.AppState) error {
			for i := range st.Nodes {
				if rep, ok := byID[st.Nodes[i].ID]; ok {
					st.Nodes[i].LastLatencyMs = int(rep.MedianRTTMs)
					st.Nodes[i].LastJitterMs = rep.JitterMs
					st.Nodes[i].LastLossPct = rep.LossPct
					if rep.ExitCountry != "" && st.Nodes[i].Country == "" {
						st.Nodes[i].Country = rep.ExitCountry
					}
				}
			}
			return nil
		})
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"items":   results,
		"samples": req.Samples,
	})
}

// --- SSE Live VPS Deploy Stream ---

func (s *Server) handleVPSDeployStream(w http.ResponseWriter, r *http.Request) {
	var req vps.SSHDeployRequest
	if err := json.NewDecoder(io.LimitReader(r.Body, 16384)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid ssh deploy request"})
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

	sendEvent("log", map[string]string{"line": fmt.Sprintf("Connecting to %s:%d…", req.Host, max(req.Port, 22))})
	res, err := vps.DeployOverSSH(r.Context(), req, func(line string) {
		sendEvent("log", map[string]string{"line": redact.Text(line)})
	})
	if err != nil {
		sendEvent("error", map[string]any{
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
	sendEvent("done", map[string]any{
		"status":         "deployed",
		"imported_nodes": importedCount,
		"log_tail":       redact.Text(res.LogTail),
	})
}

func pickFreeLoopbackPort() (int, error) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return 0, err
	}
	defer ln.Close()
	return ln.Addr().(*net.TCPAddr).Port, nil
}

func waitTCPReady(addr string, timeout time.Duration) {
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		c, err := net.DialTimeout("tcp", addr, 150*time.Millisecond)
		if err == nil {
			_ = c.Close()
			return
		}
		time.Sleep(60 * time.Millisecond)
	}
}

func nonEmptyStr(v, fallback string) string {
	if strings.TrimSpace(v) != "" {
		return strings.TrimSpace(v)
	}
	return fallback
}
