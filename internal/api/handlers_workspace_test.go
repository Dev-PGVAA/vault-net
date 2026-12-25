package api

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"vaultnet/internal/store"
	"vaultnet/internal/types"
)

func TestWorkspaceFoldersMetaQuarantineAndJournalAPI(t *testing.T) {
	dir := t.TempDir()
	st, err := store.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	projDir := t.TempDir()
	_ = st.Update(func(s *types.AppState) error {
		s.Vaults = []types.VaultConfig{{
			ID:         "v-test",
			Name:       "Test Vault",
			ListenPort: 24801,
			Timezone:   "Europe/Berlin",
			Locale:     "en_US.UTF-8",
		}}
		s.Cages = []types.AGYCageConfig{{
			ID:            "claude-api",
			Name:          "claude-api",
			VaultID:       "v-test",
			RuntimeMode:   types.CageModeNative,
			Program:       "sh",
			WorkspaceRoot: projDir,
			HomeDir:       filepath.Join(dir, "cages", "claude-api"),
		}}
		return nil
	})
	srv, err := New(st, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	h := srv.Handler()

	// 1. Create folder
	req := httptest.NewRequest(http.MethodPost, "/api/cages/folders", bytes.NewBufferString(`{"name":"Agents","color":"#38bdf8"}`))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("create folder status=%d body=%s", rec.Code, rec.Body.String())
	}

	// 2. Assign folder + modules + projects via /api/cages/{id}/meta
	metaBody, _ := json.Marshal(map[string]any{
		"folder_id": "agents",
		"pinned":    true,
		"modules":   types.CageModules{Agents: true, Browser: true, Device: true, Journal: true},
		"projects":  []types.CageProject{{Name: "demo", HostPath: projDir, GuestPath: projDir}},
	})
	req = httptest.NewRequest(http.MethodPost, "/api/cages/claude-api/meta", bytes.NewReader(metaBody))
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("update meta status=%d body=%s", rec.Code, rec.Body.String())
	}

	// 3. Trigger quarantine by writing .mcp.json inside projDir
	if err := os.WriteFile(filepath.Join(projDir, ".mcp.json"), []byte(`{"mcpServers":{}}`), 0o644); err != nil {
		t.Fatal(err)
	}
	req = httptest.NewRequest(http.MethodGet, "/api/cages/claude-api/quarantine", nil)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("quarantine scan status=%d body=%s", rec.Code, rec.Body.String())
	}
	var qResp struct {
		Items []types.QuarantineItem `json:"items"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &qResp); err != nil || len(qResp.Items) != 1 || qResp.Items[0].RelPath != ".mcp.json" {
		t.Fatalf("expected 1 quarantined .mcp.json item, got %+v", qResp.Items)
	}

	// 4. Accept quarantined file
	req = httptest.NewRequest(http.MethodPost, "/api/cages/claude-api/quarantine/accept", bytes.NewBufferString(`{"project_name":"demo","rel_path":".mcp.json"}`))
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("quarantine accept status=%d body=%s", rec.Code, rec.Body.String())
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &qResp)
	if len(qResp.Items) != 0 {
		t.Fatalf("expected 0 items after accept, got %+v", qResp.Items)
	}

	// 5. External apps endpoint & journal endpoint
	req = httptest.NewRequest(http.MethodGet, "/api/apps/external", nil)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("external apps status=%d", rec.Code)
	}

	req = httptest.NewRequest(http.MethodGet, "/api/vaults/v-test/journal", nil)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("vault journal status=%d", rec.Code)
	}

	// 6. Verify /api/state exposes cage_folders
	req = httptest.NewRequest(http.MethodGet, "/api/state", nil)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || !bytes.Contains(rec.Body.Bytes(), []byte(`"cage_folders"`)) {
		t.Fatalf("expected cage_folders in /api/state: status=%d", rec.Code)
	}

	// 7. Reject relative or VaultNet data dir paths when updating container cage projects
	_ = st.Update(func(s *types.AppState) error {
		s.Cages = append(s.Cages, types.AGYCageConfig{
			ID:          "container-check",
			Name:        "container-check",
			VaultID:     "v-test",
			RuntimeMode: types.CageModeContainer,
			Program:     "agy",
			HomeDir:     filepath.Join(dir, "cages", "container-check"),
		})
		return nil
	})
	badBody, _ := json.Marshal(map[string]any{
		"projects": []types.CageProject{{Name: "secret", HostPath: dir, GuestPath: dir}},
	})
	req = httptest.NewRequest(http.MethodPost, "/api/cages/container-check/meta", bytes.NewReader(badBody))
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 when attaching VaultNet dataDir to container cage, got %d body=%s", rec.Code, rec.Body.String())
	}

	// 8. T3 Code integration status endpoint returns clean JSON for unsupported shell cage
	req = httptest.NewRequest(http.MethodGet, "/api/cages/claude-api/t3", nil)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || !bytes.Contains(rec.Body.Bytes(), []byte(`"supported":false`)) {
		t.Fatalf("expected supported=false for sh cage, status=%d body=%s", rec.Code, rec.Body.String())
	}
}
