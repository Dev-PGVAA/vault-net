package api

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"vaultnet/internal/cages"
	"vaultnet/internal/types"
)

func (s *Server) findCageInSnapshot(snap types.AppState, id string) (types.AGYCageConfig, bool) {
	for _, c := range snap.Cages {
		if c.ID == id {
			return c, true
		}
	}
	return types.AGYCageConfig{}, false
}

// ensureCageSafeboxOpen arms the cage's linked Safebox gate if it is not yet open
// (for example, right after restarting VaultNet while a Docker cage container stayed running).
func (s *Server) ensureCageSafeboxOpen(ctx context.Context, cage types.AGYCageConfig, vault types.VaultConfig) (types.VaultConfig, types.VaultRuntime, int, error) {
	var vaultRT types.VaultRuntime
	if !s.cageGateOpen(vault.ID) {
		s.vaultOpMu.Lock()
		rt, statusCode, err := s.startVaultLocked(ctx, vault.ID)
		s.vaultOpMu.Unlock()
		if err != nil {
			return vault, types.VaultRuntime{}, statusCode, fmt.Errorf("Safebox activation failed: %w", err)
		}
		vaultRT = rt
		snap := s.store.Snapshot()
		if v2, found := findVault(snap.Vaults, vault.ID); found {
			vault = v2
		}
	} else {
		s.mu.RLock()
		if g := s.gates[vault.ID]; g != nil {
			vaultRT = g.Runtime()
		}
		s.mu.RUnlock()
	}

	if len(cage.BlockedHosts) > 0 {
		s.mu.RLock()
		if g := s.gates[vault.ID]; g != nil {
			for _, h := range cage.BlockedHosts {
				g.BlockHost(h)
			}
		}
		s.mu.RUnlock()
	}
	return vault, vaultRT, http.StatusOK, nil
}

// handleOneClickStartCage arms the linked Safebox if closed, snapshots quarantine baselines,
// starts the container (or validates Native mode), installs the wrapper, and opens pinned ports.
func (s *Server) handleOneClickStartCage(w http.ResponseWriter, r *http.Request) {
	s.cageOpMu.Lock()
	defer s.cageOpMu.Unlock()

	id := r.PathValue("id")
	snap := s.store.Snapshot()
	cage, ok := s.findCageInSnapshot(snap, id)
	if !ok {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "cage not found"})
		return
	}
	vault, ok := findVault(snap.Vaults, cage.VaultID)
	if !ok {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": fmt.Sprintf("linked Safebox %q not found", cage.VaultID)})
		return
	}

	vault, vaultRT, statusCode, err := s.ensureCageSafeboxOpen(r.Context(), cage, vault)
	if err != nil {
		writeJSON(w, statusCode, map[string]string{"error": err.Error()})
		return
	}

	_ = s.cageMgr.SnapshotQuarantine(cage, false)

	var cid string
	var startWarning string
	var installedHarnesses []string
	if cage.RuntimeMode == types.CageModeContainer {
		// Start container first (without failing if template CLI hasn't been installed yet).
		var err error
		cid, err = s.cageMgr.StartCageForShell(r.Context(), cage, vault)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		// Auto-install required template / selected harnesses inside the container via Safebox.
		if len(cages.RequiredContainerHarnesses(cage)) > 0 {
			installed, instErr := s.cageMgr.EnsureContainerHarnesses(r.Context(), cage, vault)
			installedHarnesses = installed
			if instErr != nil {
				startWarning = "Container is running, but auto-install did not finish: " + instErr.Error()
			}
		} else if !cages.IsBlankShellProgram(cage.Program) {
			// Custom non-catalog program: verify it exists, otherwise surface helpful warning while keeping shell running.
			if _, checkErr := s.cageMgr.StartCage(r.Context(), cage, vault); checkErr != nil && strings.Contains(checkErr.Error(), "is unavailable in cage image") {
				startWarning = checkErr.Error()
			}
		}
		for _, gp := range cage.PinnedPorts {
			_, _ = s.portMgr.Open(cage, gp)
		}
	} else {
		cid = "native-ready"
	}
	s.idleMon.Touch(cage.ID, time.Now().UTC())

	result := map[string]any{
		"cage_id":       cage.ID,
		"container_id":  cid,
		"vault_runtime": vaultRT,
		"wrapper_path":  cages.WrapperPath(cage),
	}
	if len(installedHarnesses) > 0 {
		result["installed_harnesses"] = installedHarnesses
	}
	if startWarning != "" {
		result["warning"] = startWarning
	}
	s.installCageWrapper(result, cage)
	s.invalidateRuntimeCaches(false, false)
	writeJSON(w, http.StatusOK, result)
}

// handleUpdateCageMeta updates workspace metadata (folder, pinned, projects, modules, pinned_ports, blocked_hosts).
func (s *Server) handleUpdateCageMeta(w http.ResponseWriter, r *http.Request) {
	s.cageOpMu.Lock()
	defer s.cageOpMu.Unlock()

	id := r.PathValue("id")
	var req struct {
		FolderID        *string              `json:"folder_id"`
		Pinned          *bool                `json:"pinned"`
		Projects        *[]types.CageProject `json:"projects"`
		Modules         *types.CageModules   `json:"modules"`
		PinnedPorts     *[]int               `json:"pinned_ports"`
		BlockedHosts    *[]string            `json:"blocked_hosts"`
		IdleStopMinutes *int                 `json:"idle_stop_minutes"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON payload"})
		return
	}

	var (
		updated         types.AGYCageConfig
		projectsChanged bool
		linkedVault     types.VaultConfig
		hasLinkedVault  bool
	)
	err := s.store.Update(func(st *types.AppState) error {
		idx := -1
		for i := range st.Cages {
			if st.Cages[i].ID == id {
				idx = i
				break
			}
		}
		if idx < 0 {
			return errCageMissing
		}
		c := st.Cages[idx]
		oldProjects := cages.EffectiveProjects(c)
		if req.FolderID != nil {
			c.FolderID = strings.TrimSpace(*req.FolderID)
		}
		if req.Pinned != nil {
			c.Pinned = *req.Pinned
		}
		if req.Projects != nil {
			cleaned := make([]types.CageProject, 0, len(*req.Projects))
			seenHost := make(map[string]bool)
			for _, p := range *req.Projects {
				hp := strings.TrimSpace(p.HostPath)
				if hp == "" {
					continue
				}
				if !filepath.IsAbs(hp) {
					return fmt.Errorf("%w: project path %q must be an absolute directory", errCageInvalid, hp)
				}
				cleanHP := filepath.Clean(hp)
				if seenHost[cleanHP] {
					continue
				}
				name := strings.TrimSpace(p.Name)
				if name == "" {
					name = filepath.Base(cleanHP)
				}
				gp := strings.TrimSpace(p.GuestPath)
				if gp == "" {
					gp = cleanHP
				}
				cand := types.CageProject{
					Name:      name,
					HostPath:  cleanHP,
					GuestPath: filepath.Clean(gp),
					Ignore:    p.Ignore,
				}
				if c.RuntimeMode == types.CageModeContainer {
					if _, _, vErr := s.cageMgr.ValidateProjectMount(cand); vErr != nil {
						return fmt.Errorf("%w: %v", errCageInvalid, vErr)
					}
				}
				seenHost[cleanHP] = true
				cleaned = append(cleaned, cand)
			}
			c.Projects = cleaned
			if len(cleaned) > 0 {
				c.WorkspaceRoot = cleaned[0].HostPath
			} else {
				c.WorkspaceRoot = ""
			}
			projectsChanged = !equalCageProjects(oldProjects, cages.EffectiveProjects(c))
		}
		if req.Modules != nil {
			m := *req.Modules
			c.Modules = &m
		}
		if req.PinnedPorts != nil {
			var valid []int
			seen := make(map[int]bool)
			for _, p := range *req.PinnedPorts {
				if p > 0 && p <= 65535 && !seen[p] {
					seen[p] = true
					valid = append(valid, p)
				}
			}
			sort.Ints(valid)
			c.PinnedPorts = valid
		}
		if req.BlockedHosts != nil {
			c.BlockedHosts = *req.BlockedHosts
		}
		if req.IdleStopMinutes != nil {
			mins := *req.IdleStopMinutes
			if mins < 0 {
				mins = 0
			}
			if mins > 1440 {
				mins = 1440
			}
			c.IdleStopMinutes = mins
		}
		st.Cages[idx] = c
		updated = c
		if v, ok := findVault(st.Vaults, c.VaultID); ok {
			linkedVault = v
			hasLinkedVault = true
		}
		return nil
	})
	if err != nil {
		writeCageError(w, err)
		return
	}

	if req.Projects != nil {
		_ = s.cageMgr.SnapshotQuarantine(updated, false)
	}
	if projectsChanged && updated.RuntimeMode == types.CageModeContainer {
		// Apply updated bind mounts immediately to any existing container:
		// if its Safebox gate is already open and the container is live, recreate it in place;
		// otherwise remove the stale container so the next Start mounts the new folders.
		var vrt types.VaultRuntime
		s.mu.RLock()
		if g := s.gates[updated.VaultID]; g != nil {
			vrt = g.Runtime()
		}
		s.mu.RUnlock()
		curStatus := s.cageMgr.InspectCage(r.Context(), updated, vrt, linkedVault.Timezone, s.selfBinary)
		if curStatus.Running && hasLinkedVault && vrt.State == types.GateOpen {
			if _, err := s.cageMgr.StartCageForShell(r.Context(), updated, linkedVault); err != nil {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": "saved project mounts, but container reload failed: " + err.Error()})
				return
			}
		} else if curStatus.ContainerID != "" {
			_ = s.cageMgr.StopCage(r.Context(), updated)
		}
		s.invalidateRuntimeCaches(false, false)
	}
	if req.BlockedHosts != nil && updated.VaultID != "" {
		s.mu.RLock()
		if g := s.gates[updated.VaultID]; g != nil {
			g.SetBlockedHosts(updated.BlockedHosts)
		}
		s.mu.RUnlock()
	}
	writeJSON(w, http.StatusOK, updated)
}

func equalCageProjects(a, b []types.CageProject) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i].HostPath != b[i].HostPath || a[i].GuestPath != b[i].GuestPath {
			return false
		}
	}
	return true
}

// handleUpsertCageFolder creates or renames a sidebar profile folder (e.g., Agents, Privacy, Labs).
func (s *Server) handleUpsertCageFolder(w http.ResponseWriter, r *http.Request) {
	var req types.ProfileFolder
	if err := json.NewDecoder(io.LimitReader(r.Body, 16384)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid folder payload"})
		return
	}
	req.Name = strings.TrimSpace(req.Name)
	if req.Name == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "folder name is required"})
		return
	}
	if req.ID == "" {
		req.ID = cages.SanitizeSlug(req.Name)
	}
	if req.Color == "" {
		req.Color = "#38bdf8"
	}

	var folders []types.ProfileFolder
	_ = s.store.Update(func(st *types.AppState) error {
		found := false
		for i := range st.CageFolders {
			if st.CageFolders[i].ID == req.ID {
				st.CageFolders[i] = req
				found = true
				break
			}
		}
		if !found {
			st.CageFolders = append(st.CageFolders, req)
		}
		folders = st.CageFolders
		return nil
	})
	writeJSON(w, http.StatusOK, map[string]any{"folder": req, "folders": folders})
}

func (s *Server) handleDeleteCageFolder(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	var folders []types.ProfileFolder
	_ = s.store.Update(func(st *types.AppState) error {
		next := make([]types.ProfileFolder, 0, len(st.CageFolders))
		for _, f := range st.CageFolders {
			if f.ID != id {
				next = append(next, f)
			}
		}
		st.CageFolders = next
		for i := range st.Cages {
			if st.Cages[i].FolderID == id {
				st.Cages[i].FolderID = ""
			}
		}
		folders = st.CageFolders
		return nil
	})
	writeJSON(w, http.StatusOK, map[string]any{"deleted": id, "folders": folders})
}

func (s *Server) handleGetCageMetrics(w http.ResponseWriter, r *http.Request) {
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
	if v, ok := findVault(snap.Vaults, cage.VaultID); ok {
		tz = v.Timezone
	}
	status := s.inspectCageCached(r.Context(), cage, vrt, tz)
	forwards := s.portMgr.ActiveHostPorts(cage.ID)
	metrics := s.cageMgr.CollectMetrics(r.Context(), cage, status, forwards)
	writeJSON(w, http.StatusOK, metrics)
}

func (s *Server) handleOpenCagePort(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	var req struct {
		GuestPort int  `json:"guest_port"`
		Pin       bool `json:"pin"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&req); err != nil || req.GuestPort <= 0 || req.GuestPort > 65535 {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "valid guest_port (1..65535) required"})
		return
	}
	snap := s.store.Snapshot()
	cage, ok := s.findCageInSnapshot(snap, id)
	if !ok {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "cage not found"})
		return
	}
	hostPort, err := s.portMgr.Open(cage, req.GuestPort)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	if req.Pin {
		_ = s.store.Update(func(st *types.AppState) error {
			for i := range st.Cages {
				if st.Cages[i].ID == id {
					exists := false
					for _, p := range st.Cages[i].PinnedPorts {
						if p == req.GuestPort {
							exists = true
							break
						}
					}
					if !exists {
						st.Cages[i].PinnedPorts = append(st.Cages[i].PinnedPorts, req.GuestPort)
						sort.Ints(st.Cages[i].PinnedPorts)
					}
					break
				}
			}
			return nil
		})
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"guest_port": req.GuestPort,
		"host_port":  hostPort,
		"url":        fmt.Sprintf("http://127.0.0.1:%d", hostPort),
	})
}

func (s *Server) handleCloseCagePort(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	var req struct {
		GuestPort int  `json:"guest_port"`
		Unpin     bool `json:"unpin"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&req); err != nil || req.GuestPort <= 0 {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "valid guest_port required"})
		return
	}
	s.portMgr.Close(id, req.GuestPort)
	if req.Unpin {
		_ = s.store.Update(func(st *types.AppState) error {
			for i := range st.Cages {
				if st.Cages[i].ID == id {
					next := make([]int, 0, len(st.Cages[i].PinnedPorts))
					for _, p := range st.Cages[i].PinnedPorts {
						if p != req.GuestPort {
							next = append(next, p)
						}
					}
					st.Cages[i].PinnedPorts = next
					break
				}
			}
			return nil
		})
	}
	writeJSON(w, http.StatusOK, map[string]any{"closed": req.GuestPort})
}

func (s *Server) handleGetCageQuarantine(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	snap := s.store.Snapshot()
	cage, ok := s.findCageInSnapshot(snap, id)
	if !ok {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "cage not found"})
		return
	}
	items := s.cageMgr.ScanQuarantine(cage)
	if items == nil {
		items = []types.QuarantineItem{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items})
}

func (s *Server) handleAcceptCageQuarantine(w http.ResponseWriter, r *http.Request) {
	s.handleQuarantineAction(w, r, true)
}

func (s *Server) handleRevertCageQuarantine(w http.ResponseWriter, r *http.Request) {
	s.handleQuarantineAction(w, r, false)
}

func (s *Server) handleQuarantineAction(w http.ResponseWriter, r *http.Request, accept bool) {
	id := r.PathValue("id")
	var req struct {
		ProjectName string `json:"project_name"`
		RelPath     string `json:"rel_path"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 8192)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid quarantine payload"})
		return
	}
	snap := s.store.Snapshot()
	cage, ok := s.findCageInSnapshot(snap, id)
	if !ok {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "cage not found"})
		return
	}
	var err error
	if accept {
		err = s.cageMgr.AcceptQuarantine(cage, req.ProjectName, req.RelPath)
	} else {
		err = s.cageMgr.RevertQuarantine(cage, req.ProjectName, req.RelPath)
	}
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	items := s.cageMgr.ScanQuarantine(cage)
	if items == nil {
		items = []types.QuarantineItem{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items})
}

func (s *Server) handleProbeCage(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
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
	rep, err := s.cageMgr.RunIsolationProbe(r.Context(), cage, vault)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, rep)
}

func (s *Server) handleListExternalApps(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"apps": cages.DiscoverExternalApps()})
}

func (s *Server) handleGetCageT3Status(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	snap := s.store.Snapshot()
	cage, ok := s.findCageInSnapshot(snap, id)
	if !ok {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "cage not found"})
		return
	}
	writeJSON(w, http.StatusOK, s.cageMgr.InspectT3Integration(cage))
}

func (s *Server) handleConnectCageT3(w http.ResponseWriter, r *http.Request) {
	s.cageOpMu.Lock()
	defer s.cageOpMu.Unlock()

	id := r.PathValue("id")
	var req struct {
		DisplayName string `json:"display_name"`
	}
	_ = json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&req)

	snap := s.store.Snapshot()
	cage, ok := s.findCageInSnapshot(snap, id)
	if !ok {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "cage not found"})
		return
	}
	status, err := s.cageMgr.ConnectCageToT3(cage, s.selfBinary, req.DisplayName)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error(), "status": status})
		return
	}
	s.invalidateRuntimeCaches(false, false)
	writeJSON(w, http.StatusOK, status)
}

func (s *Server) handleDisconnectCageT3(w http.ResponseWriter, r *http.Request) {
	s.cageOpMu.Lock()
	defer s.cageOpMu.Unlock()

	id := r.PathValue("id")
	snap := s.store.Snapshot()
	cage, ok := s.findCageInSnapshot(snap, id)
	if !ok {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "cage not found"})
		return
	}
	removed, err := s.cageMgr.DisconnectCageFromT3(cage)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"removed": removed,
		"status":  s.cageMgr.InspectT3Integration(cage),
	})
}

func (s *Server) handleOpenExternalApp(w http.ResponseWriter, r *http.Request) {
	var req struct {
		AppID       string `json:"app_id"`
		ProjectPath string `json:"project_path"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 8192)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid payload"})
		return
	}
	if err := cages.OpenInExternalApp(req.AppID, req.ProjectPath); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"opened": req.AppID})
}

func (s *Server) handleRevealInFinder(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Path string `json:"path"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 8192)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid payload"})
		return
	}
	if err := cages.RevealInFinder(req.Path); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"revealed": req.Path})
}

// --- In-App Interactive PTY Terminal & Sign-In + OAuth Browser Bridge ---

func (s *Server) handleStartCageTerminal(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	var req struct {
		Mode string `json:"mode"` // shell | login
		Cwd  string `json:"cwd"`
		Cols uint16 `json:"cols"`
		Rows uint16 `json:"rows"`
	}
	_ = json.NewDecoder(io.LimitReader(r.Body, 8192)).Decode(&req)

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
		if req.Mode == "login" && len(cages.RequiredContainerHarnesses(cage)) > 0 {
			if _, instErr := s.cageMgr.EnsureContainerHarnesses(r.Context(), cage, vault); instErr != nil {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": instErr.Error()})
				return
			}
		}
	}
	sess, err := s.termMgr.Start(s.cageMgr, cage, vault, req.Mode, req.Cwd, req.Cols, req.Rows)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	s.idleMon.Touch(cage.ID, time.Now().UTC())
	writeJSON(w, http.StatusOK, map[string]any{
		"session_id": sess.ID,
		"cage_id":    sess.CageID,
		"mode":       sess.Mode,
	})
}

func (s *Server) handleStreamCageTerminal(w http.ResponseWriter, r *http.Request) {
	cageID := r.PathValue("id")
	sid := r.PathValue("sid")
	sess, ok := s.termMgr.Get(cageID, sid)
	if !ok {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "terminal session not found"})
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

	sendEvent := func(ev cages.TerminalEvent) {
		payload, _ := json.Marshal(ev)
		_, _ = fmt.Fprintf(w, "event: %s\ndata: %s\n\n", ev.Type, payload)
		flusher.Flush()
	}

	initEvents, ch, unsub := sess.Subscribe()
	defer unsub()

	for _, ev := range initEvents {
		sendEvent(ev)
		if ev.Type == "exit" {
			return
		}
	}

	for {
		select {
		case <-r.Context().Done():
			return
		case ev := <-ch:
			sendEvent(ev)
			if ev.Type == "exit" {
				return
			}
		}
	}
}

func (s *Server) handleInputCageTerminal(w http.ResponseWriter, r *http.Request) {
	cageID := r.PathValue("id")
	sid := r.PathValue("sid")
	sess, ok := s.termMgr.Get(cageID, sid)
	if !ok {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "terminal session not found"})
		return
	}
	var req struct {
		Data string `json:"data"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 32768)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid input payload"})
		return
	}
	if err := sess.WriteInput(req.Data); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	s.idleMon.Touch(cageID, time.Now().UTC())
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleResizeCageTerminal(w http.ResponseWriter, r *http.Request) {
	cageID := r.PathValue("id")
	sid := r.PathValue("sid")
	sess, ok := s.termMgr.Get(cageID, sid)
	if !ok {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "terminal session not found"})
		return
	}
	var req struct {
		Cols uint16 `json:"cols"`
		Rows uint16 `json:"rows"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 1024)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid resize payload"})
		return
	}
	_ = sess.Resize(req.Cols, req.Rows)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleCloseCageTerminal(w http.ResponseWriter, r *http.Request) {
	cageID := r.PathValue("id")
	sid := r.PathValue("sid")
	s.termMgr.CloseSession(cageID, sid)
	writeJSON(w, http.StatusOK, map[string]any{"closed": sid})
}

func (s *Server) handleOpenCageURL(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	var req struct {
		URL string `json:"url"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 16384)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid payload"})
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
	if err := s.cageMgr.OpenURLInCageBrowser(r.Context(), cage, vault, req.URL); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"opened": true})
}

// --- Per-Safebox Request Journal & Host Blocker ---

func (s *Server) handleGetVaultJournal(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	s.mu.RLock()
	g := s.gates[id]
	s.mu.RUnlock()
	if g == nil {
		writeJSON(w, http.StatusOK, map[string]any{
			"entries":       []types.JournalEntry{},
			"blocked_hosts": []string{},
		})
		return
	}
	blocked := g.BlockedHosts()
	sort.Strings(blocked)
	writeJSON(w, http.StatusOK, map[string]any{
		"entries":       g.Journal(250),
		"blocked_hosts": blocked,
	})
}

func (s *Server) handleClearVaultJournal(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	s.mu.RLock()
	g := s.gates[id]
	s.mu.RUnlock()
	if g != nil {
		g.ClearJournal()
	}
	writeJSON(w, http.StatusOK, map[string]any{"cleared": true})
}

func (s *Server) handleBlockVaultHost(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	var req struct {
		Host string `json:"host"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&req); err != nil || strings.TrimSpace(req.Host) == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "host is required"})
		return
	}
	s.mu.RLock()
	g := s.gates[id]
	s.mu.RUnlock()
	norm := strings.ToLower(strings.TrimSpace(req.Host))
	if g != nil {
		norm = g.BlockHost(req.Host)
	}
	// Persist on linked cages so the block survives restarts
	_ = s.store.Update(func(st *types.AppState) error {
		for i := range st.Cages {
			if st.Cages[i].VaultID != id {
				continue
			}
			exists := false
			for _, h := range st.Cages[i].BlockedHosts {
				if strings.EqualFold(h, norm) {
					exists = true
					break
				}
			}
			if !exists {
				st.Cages[i].BlockedHosts = append(st.Cages[i].BlockedHosts, norm)
			}
		}
		return nil
	})
	var blocked []string
	if g != nil {
		blocked = g.BlockedHosts()
		sort.Strings(blocked)
	}
	writeJSON(w, http.StatusOK, map[string]any{"blocked": norm, "blocked_hosts": blocked})
}

func (s *Server) handleUnblockVaultHost(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	host := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("host")))
	if host == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "host query parameter required"})
		return
	}
	s.mu.RLock()
	g := s.gates[id]
	s.mu.RUnlock()
	if g != nil {
		g.UnblockHost(host)
	}
	_ = s.store.Update(func(st *types.AppState) error {
		for i := range st.Cages {
			if st.Cages[i].VaultID != id {
				continue
			}
			next := make([]string, 0, len(st.Cages[i].BlockedHosts))
			for _, h := range st.Cages[i].BlockedHosts {
				if !strings.EqualFold(h, host) {
					next = append(next, h)
				}
			}
			st.Cages[i].BlockedHosts = next
		}
		return nil
	})
	var blocked []string
	if g != nil {
		blocked = g.BlockedHosts()
		sort.Strings(blocked)
	}
	writeJSON(w, http.StatusOK, map[string]any{"unblocked": host, "blocked_hosts": blocked})
}
