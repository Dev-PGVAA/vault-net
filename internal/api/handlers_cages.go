package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"path/filepath"
	"strings"
	"time"

	"vaultnet/internal/cages"
	"vaultnet/internal/types"
)

var (
	errCageConflict = errors.New("cage already exists or its wrapper path is occupied")
	errCageMissing  = errors.New("cage not found")
	errCageInvalid  = errors.New("invalid cage configuration")
)

func writeCageError(w http.ResponseWriter, err error) {
	status := http.StatusInternalServerError
	switch {
	case errors.Is(err, errCageConflict), errors.Is(err, errVaultPortsUnavailable):
		status = http.StatusConflict
	case errors.Is(err, errCageMissing):
		status = http.StatusNotFound
	case errors.Is(err, errCageInvalid):
		status = http.StatusBadRequest
	}
	writeJSON(w, status, map[string]string{"error": err.Error()})
}

func (s *Server) cageRuntime(ctx context.Context, requested types.CageRuntimeMode, image string) types.CageRuntimeMode {
	if requested != "" {
		return requested
	}
	if image != "" || s.cageMgr.InspectEngine(ctx).DockerAvailable {
		return types.CageModeContainer
	}
	return types.CageModeNative
}

func (s *Server) handleCreateCage(w http.ResponseWriter, r *http.Request) {
	s.cageOpMu.Lock()
	defer s.cageOpMu.Unlock()

	var req struct {
		ID               string                `json:"id"`
		Update           bool                  `json:"update"`
		Name             *string               `json:"name"`
		ProviderName     *string               `json:"provider_name"`
		VaultID          *string               `json:"vault_id"`
		RuntimeMode         types.CageRuntimeMode `json:"runtime_mode"`
		Program             *string               `json:"program"`
		PreinstallHarnesses []string              `json:"preinstall_harnesses"`
		Args                []string              `json:"args"`
		LoginArgs        []string              `json:"login_args"`
		Image            *string               `json:"image"`
		WorkspaceRoot    *string               `json:"workspace_root"`
		DisableTelemetry *bool                 `json:"disable_telemetry"`
		FirewallLock     *bool                 `json:"firewall_lock"`
		BadgeColor       *string               `json:"badge_color"`
		Notes            *string               `json:"notes"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeCageError(w, fmt.Errorf("%w: invalid JSON payload", errCageInvalid))
		return
	}
	if req.Update && (req.ID == "" || req.ID != cages.SanitizeSlug(req.ID)) {
		writeCageError(w, fmt.Errorf("%w: update requires an exact cage ID", errCageInvalid))
		return
	}

	id := req.ID
	if id == "" && req.Name != nil {
		id = *req.Name
	}
	if strings.TrimSpace(id) == "" {
		id = "agy-cage"
	}
	id = cages.SanitizeSlug(id)
	cfg := types.AGYCageConfig{
		ID:    id,
		Image: cages.DefaultImageName, ContainerName: "vaultnet-cage-" + id,
		HomeDir: s.cageMgr.NewHomeDir(id), MachineID: cages.RandomMachineID(),
		Hostname: "cage-" + id, WrapperPath: cages.DefaultWrapperPath(id),
		DisableTelemetry: true, FirewallLock: true, BadgeColor: "#A77BFF",
		CreatedAt: time.Now().UTC(),
	}
	if !req.Update {
		image := ""
		if req.Image != nil && strings.TrimSpace(*req.Image) != cages.DefaultImageName {
			image = strings.TrimSpace(*req.Image)
		}
		cfg.RuntimeMode = s.cageRuntime(r.Context(), req.RuntimeMode, image)
	}

	err := s.store.Update(func(st *types.AppState) error {
		index := -1
		for i := range st.Cages {
			if st.Cages[i].ID == id {
				index = i
				break
			}
		}
		if index >= 0 && !req.Update {
			return errCageConflict
		}
		if req.Update && index < 0 {
			return errCageMissing
		}
		if index >= 0 {
			cfg = st.Cages[index]
		}
		old := cfg
		for _, field := range []struct {
			target *string
			value  *string
		}{
			{&cfg.Name, req.Name}, {&cfg.ProviderName, req.ProviderName}, {&cfg.VaultID, req.VaultID},
			{&cfg.Program, req.Program}, {&cfg.Image, req.Image}, {&cfg.WorkspaceRoot, req.WorkspaceRoot},
			{&cfg.BadgeColor, req.BadgeColor}, {&cfg.Notes, req.Notes},
		} {
			if field.value != nil {
				*field.target = strings.TrimSpace(*field.value)
			}
		}
		if cfg.Name == "" {
			cfg.Name = "AGY Cage"
			if cfg.Program != "" {
				cfg.Name = filepath.Base(cfg.Program)
			}
		}
		if cfg.ProviderName == "" {
			cfg.ProviderName = cfg.Name
		}
		if cfg.Image == "" {
			cfg.Image = cages.DefaultImageName
		}
		if req.RuntimeMode != "" {
			cfg.RuntimeMode = req.RuntimeMode
		}
		if cfg.RuntimeMode == types.CageModeContainer && cfg.WorkspaceRoot == "" && (!req.Update || req.WorkspaceRoot != nil || old.RuntimeMode != cfg.RuntimeMode) {
			cfg.WorkspaceRoot = cages.DefaultWorkspaceRoot()
		}
		if req.Args != nil {
			cfg.Args = req.Args
		}
		if req.PreinstallHarnesses != nil {
			cfg.PreinstallHarnesses = req.PreinstallHarnesses
		}
		if req.LoginArgs != nil {
			cfg.LoginArgs = req.LoginArgs
		}
		if req.FirewallLock != nil {
			cfg.FirewallLock = *req.FirewallLock
		}
		if req.DisableTelemetry != nil {
			cfg.DisableTelemetry = *req.DisableTelemetry
		}
		if err := cages.ValidateCommand(cfg); err != nil {
			return fmt.Errorf("%w: %v", errCageInvalid, err)
		}
		if cfg.RuntimeMode != types.CageModeNative && cfg.RuntimeMode != types.CageModeContainer {
			return fmt.Errorf("%w: unknown runtime mode %q", errCageInvalid, cfg.RuntimeMode)
		}
		if cfg.RuntimeMode == types.CageModeNative && cfg.Image != cages.DefaultImageName {
			return fmt.Errorf("%w: a custom image requires container mode", errCageInvalid)
		}
		if _, ok := findVault(st.Vaults, cfg.VaultID); !ok {
			return fmt.Errorf("%w: linked Safebox %q not found", errCageInvalid, cfg.VaultID)
		}
		for i := range st.Cages {
			if i != index && cages.WrapperPath(st.Cages[i]) == cages.WrapperPath(cfg) {
				return errCageConflict
			}
		}
		if index < 0 {
			st.Cages = append(st.Cages, cfg)
		} else {
			if cages.Program(old) != cages.Program(cfg) || old.VaultID != cfg.VaultID {
				cfg.HomeDir = s.cageMgr.NewHomeDir(id)
				cfg.MachineID = cages.RandomMachineID()
			}
			if old.RuntimeMode == types.CageModeContainer && (old.RuntimeMode != cfg.RuntimeMode ||
				old.HomeDir != cfg.HomeDir || old.Image != cfg.Image || old.WorkspaceRoot != cfg.WorkspaceRoot ||
				old.FirewallLock != cfg.FirewallLock) {
				if err := s.cageMgr.StopCage(r.Context(), old); err != nil {
					return fmt.Errorf("stop previous cage container: %w", err)
				}
			}
			st.Cages[index] = cfg
		}
		return nil
	})
	if err != nil {
		writeCageError(w, err)
		return
	}

	result := map[string]any{"cage": cfg, "instructions": cages.BuildT3ProviderInstructions(cfg)}
	s.installCageWrapper(result, cfg)
	s.invalidateRuntimeCaches(false, false)
	writeJSON(w, http.StatusOK, result)
}

func (s *Server) installCageWrapper(result map[string]any, cage types.AGYCageConfig) {
	if _, err := s.cageMgr.InstallWrapper(cage, s.selfBinary); err != nil {
		result["wrapper_error"] = err.Error()
	}
}

func (s *Server) handlePresetDualAGY(w http.ResponseWriter, r *http.Request) {
	s.cageOpMu.Lock()
	defer s.cageOpMu.Unlock()
	s.vaultOpMu.Lock()
	defer s.vaultOpMu.Unlock()

	var req struct {
		Node1ID       string                `json:"node_1_id"`
		Node2ID       string                `json:"node_2_id"`
		RuntimeMode   types.CageRuntimeMode `json:"runtime_mode"`
		WorkspaceRoot string                `json:"workspace_root"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil && !errors.Is(err, io.EOF) {
		writeCageError(w, fmt.Errorf("%w: invalid JSON payload", errCageInvalid))
		return
	}
	mode := s.cageRuntime(r.Context(), req.RuntimeMode, "")
	if mode != types.CageModeNative && mode != types.CageModeContainer {
		writeCageError(w, fmt.Errorf("%w: unknown runtime mode %q", errCageInvalid, mode))
		return
	}
	ws := strings.TrimSpace(req.WorkspaceRoot)
	if ws == "" && mode == types.CageModeContainer {
		ws = cages.DefaultWorkspaceRoot()
	}

	var created []types.AGYCageConfig
	err := s.store.Update(func(st *types.AppState) error {
		specs := []struct{ id, provider, node, tz, color string }{
			{"agy-1", "Antigravity #1 (Cage A)", strings.TrimSpace(req.Node1ID), "Europe/Amsterdam", "#A77BFF"},
			{"agy-2", "Antigravity #2 (Cage B)", strings.TrimSpace(req.Node2ID), "America/New_York", "#E7F87E"},
		}
		for i, spec := range specs {
			vaultID := "vault-" + spec.id
			wrapper := cages.DefaultWrapperPath(spec.id)
			if _, found := findVault(st.Vaults, vaultID); found {
				return fmt.Errorf("%w: Safebox %q already exists", errCageConflict, vaultID)
			}
			for _, cage := range st.Cages {
				if cage.ID == spec.id || cages.WrapperPath(cage) == wrapper {
					return fmt.Errorf("%w: preset cage %q", errCageConflict, spec.id)
				}
			}
			node := spec.node
			if node == "" && len(st.Nodes) > 0 {
				node = st.Nodes[min(i, len(st.Nodes)-1)].ID
			}
			if node != "" {
				if _, ok := findNode(st.Nodes, node); !ok {
					return fmt.Errorf("%w: transit node %q not found", errCageInvalid, node)
				}
			}
			listenPort, sidecarPort, err := allocateVaultPorts(s.usedVaultPorts(st.Vaults), loopbackTCPPortAvailable)
			if err != nil {
				return err
			}
			name := fmt.Sprintf("AGY Account #%d", i+1)
			home := s.cageMgr.NewHomeDir(spec.id)
			vault := types.VaultConfig{
				ID: vaultID, Name: name + " Safebox", AccountLabel: spec.id, BadgeColor: spec.color,
				Timezone: spec.tz, AutoSyncTZ: true, Locale: "en_US.UTF-8", ListenPort: listenPort, SidecarPort: sidecarPort,
				NodeID: node, TransitStrategy: types.TransitLowestLatency, TLSSplit: true,
				Anchor: types.ExitAnchor{Policy: types.AnchorStatic}, ProfileDir: filepath.Join(s.store.DataDir(), "profiles", vaultID),
				ClaudeConfigDir: filepath.Join(s.store.DataDir(), "profiles", vaultID, "claude"), TargetApps: []string{"Antigravity", "T3 Code"}, CreatedAt: time.Now().UTC(),
			}
			cfg := types.AGYCageConfig{
				ID: spec.id, Name: name, ProviderName: spec.provider, VaultID: vaultID, RuntimeMode: mode,
				Image: cages.DefaultImageName, ContainerName: "vaultnet-cage-" + spec.id, WorkspaceRoot: ws,
				HomeDir: home, MachineID: cages.RandomMachineID(), Hostname: "cage-" + spec.id,
				WrapperPath: wrapper, DisableTelemetry: true, FirewallLock: true, BadgeColor: spec.color, CreatedAt: time.Now().UTC(),
			}
			st.Vaults = append(st.Vaults, vault)
			st.Cages = append(st.Cages, cfg)
			created = append(created, cfg)
		}
		return nil
	})
	if err != nil {
		writeCageError(w, err)
		return
	}

	instructions := make(map[string]string, len(created))
	result := map[string]any{"cages": created, "instructions": instructions}
	var wrapperErrors []string
	for _, c := range created {
		if _, err := s.cageMgr.InstallWrapper(c, s.selfBinary); err != nil {
			wrapperErrors = append(wrapperErrors, c.ID+": "+err.Error())
		}
		instructions[c.ID] = cages.BuildT3ProviderInstructions(c)
	}
	if len(wrapperErrors) > 0 {
		result["wrapper_error"] = strings.Join(wrapperErrors, "\n")
	}
	s.invalidateRuntimeCaches(false, false)
	writeJSON(w, http.StatusOK, result)
}

func (s *Server) handleDeleteCage(w http.ResponseWriter, r *http.Request) {
	s.cageOpMu.Lock()
	defer s.cageOpMu.Unlock()

	id := r.PathValue("id")
	var deletedCage types.AGYCageConfig
	err := s.store.Update(func(st *types.AppState) error {
		for i, cage := range st.Cages {
			if cage.ID != id {
				continue
			}
			if err := s.cageMgr.StopCage(r.Context(), cage); err != nil {
				return err
			}
			if err := s.cageMgr.RemoveWrapper(cage); err != nil {
				return err
			}
			deletedCage = cage
			st.Cages = append(st.Cages[:i], st.Cages[i+1:]...)
			return nil
		}
		return errCageMissing
	})
	if err != nil {
		writeCageError(w, err)
		return
	}
	_, _ = s.cageMgr.DisconnectCageFromT3(deletedCage)
	if s.vaultStore != nil {
		_ = s.vaultStore.DeleteAllForCage(id)
	}
	if s.termMgr != nil {
		s.termMgr.CloseAllForCage(id)
	}
	s.idleMon.Clear(id)
	s.portMgr.CloseAllForCage(id)
	s.invalidateRuntimeCaches(false, false)
	writeJSON(w, http.StatusOK, map[string]string{"deleted": id})
}

func (s *Server) handleBuildCageImage(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 6*time.Minute)
	defer cancel()

	// Route build traffic through an active Safebox EgressGate or System VPN mixed port if open
	activeGatePort := 0
	snap := s.store.Snapshot()
	s.mu.RLock()
	for _, v := range snap.Vaults {
		if g, ok := s.gates[v.ID]; ok && g.Runtime().State == types.GateOpen {
			activeGatePort = v.ListenPort
			break
		}
	}
	s.mu.RUnlock()

	out, err := s.cageMgr.BuildImageWithGate(ctx, activeGatePort)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{
			"error":  err.Error(),
			"output": out,
		})
		return
	}
	s.invalidateRuntimeCaches(false, true)
	writeJSON(w, http.StatusOK, map[string]any{
		"image":  cages.DefaultImageName,
		"output": out,
	})
}

func (s *Server) handleStartCage(w http.ResponseWriter, r *http.Request) {
	s.cageOpMu.Lock()
	defer s.cageOpMu.Unlock()

	id := r.PathValue("id")
	snap := s.store.Snapshot()
	var cage *types.AGYCageConfig
	for i := range snap.Cages {
		if snap.Cages[i].ID == id {
			cage = &snap.Cages[i]
			break
		}
	}
	if cage == nil {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "cage not found"})
		return
	}
	vault, ok := findVault(snap.Vaults, cage.VaultID)
	if !ok {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": fmt.Sprintf("linked Safebox %q not found", cage.VaultID)})
		return
	}

	if !s.cageGateOpen(vault.ID) {
		writeJSON(w, http.StatusConflict, map[string]string{"error": "linked Safebox gate is not open"})
		return
	}
	cid, err := s.cageMgr.StartCage(r.Context(), *cage, vault)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	result := map[string]any{"cage_id": cage.ID, "container_id": cid, "wrapper_path": cages.WrapperPath(*cage)}
	s.installCageWrapper(result, *cage)
	s.invalidateRuntimeCaches(false, false)
	writeJSON(w, http.StatusOK, result)
}

func (s *Server) handleStopCage(w http.ResponseWriter, r *http.Request) {
	s.cageOpMu.Lock()
	defer s.cageOpMu.Unlock()

	id := r.PathValue("id")
	snap := s.store.Snapshot()
	for _, c := range snap.Cages {
		if c.ID == id {
			if s.termMgr != nil {
				s.termMgr.CloseAllForCage(id)
			}
			if s.portMgr != nil {
				s.portMgr.CloseAllForCage(id)
			}
			if err := s.cageMgr.StopCage(r.Context(), c); err != nil {
				writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
				return
			}
			s.invalidateRuntimeCaches(false, false)
			writeJSON(w, http.StatusOK, map[string]string{"stopped": id})
			return
		}
	}
	writeJSON(w, http.StatusNotFound, map[string]string{"error": "cage not found"})
}

func (s *Server) handleVerifyCage(w http.ResponseWriter, r *http.Request) {
	s.cageOpMu.Lock()
	defer s.cageOpMu.Unlock()

	id := r.PathValue("id")
	snap := s.store.Snapshot()
	var cage *types.AGYCageConfig
	for i := range snap.Cages {
		if snap.Cages[i].ID == id {
			cage = &snap.Cages[i]
			break
		}
	}
	if cage == nil {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "cage not found"})
		return
	}
	vault, ok := findVault(snap.Vaults, cage.VaultID)
	if !ok {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "linked Safebox not found"})
		return
	}

	if !s.cageGateOpen(vault.ID) {
		writeJSON(w, http.StatusConflict, map[string]string{"error": "linked Safebox gate is not open"})
		return
	}
	ip, fwLocked, directBlocked, err := s.cageMgr.VerifyCageExit(r.Context(), *cage, vault)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{
			"error":           err.Error(),
			"firewall_locked": fwLocked,
			"direct_blocked":  directBlocked,
		})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"cage_id":         cage.ID,
		"exit_ip":         ip,
		"firewall_locked": fwLocked,
		"direct_blocked":  directBlocked,
		"isolated":        cage.RuntimeMode == types.CageModeContainer && fwLocked && directBlocked,
	})
}

func (s *Server) handleInstallCageWrapper(w http.ResponseWriter, r *http.Request) {
	s.cageOpMu.Lock()
	defer s.cageOpMu.Unlock()

	id := r.PathValue("id")
	snap := s.store.Snapshot()
	for _, c := range snap.Cages {
		if c.ID == id {
			wp, err := s.cageMgr.InstallWrapper(c, s.selfBinary)
			if err != nil {
				writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
				return
			}
			s.invalidateRuntimeCaches(false, false)
			writeJSON(w, http.StatusOK, map[string]any{
				"wrapper_path": wp,
				"instructions": cages.BuildT3ProviderInstructions(c),
			})
			return
		}
	}
	writeJSON(w, http.StatusNotFound, map[string]string{"error": "cage not found"})
}

func (s *Server) cageGateOpen(id string) bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	g := s.gates[id]
	return g != nil && g.Runtime().State == types.GateOpen
}

// CageGateOpen checks the running gate for the desktop login bridge.
func (s *Server) CageGateOpen(id string) bool {
	return s.cageGateOpen(id)
}
