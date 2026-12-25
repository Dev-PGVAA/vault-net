package api

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"vaultnet/internal/cages"
	"vaultnet/internal/store"
	"vaultnet/internal/types"
)

func TestCageCreateUpdateAndRecreate(t *testing.T) {
	s := newCageTestServer(t)
	create := func(body string, status int) types.AGYCageConfig {
		t.Helper()
		w := httptest.NewRecorder()
		s.handleCreateCage(w, httptest.NewRequest(http.MethodPost, "/api/cages", strings.NewReader(body)))
		if w.Code != status {
			t.Fatalf("unexpected status %d, want %d: %s", w.Code, status, w.Body)
		}
		var result struct {
			Cage         types.AGYCageConfig
			WrapperError string `json:"wrapper_error"`
		}
		if err := json.Unmarshal(w.Body.Bytes(), &result); err != nil {
			t.Fatal(err)
		}
		if status == http.StatusOK && result.WrapperError != "" {
			t.Fatal(result.WrapperError)
		}
		return result.Cage
	}

	first := create(`{"name":"Работа","program":"tool","args":["a b"],"login_args":[],"runtime_mode":"native","vault_id":"test"}`, 200)
	if first.ID == "agy-1" || first.HomeDir == "" || first.LoginArgs == nil {
		t.Fatalf("unexpected cage: %+v", first)
	}
	create(`{"name":"Работа","program":"another","runtime_mode":"native","vault_id":"test"}`, 409)
	create(`{"id":"missing","update":true}`, 404)
	updated := create(`{"id":"`+first.ID+`","update":true,"args":[]}`, 200)
	if updated.HomeDir != first.HomeDir || updated.Program != "tool" || updated.Args == nil {
		t.Fatalf("unexpected update: %+v", updated)
	}
	reopened, err := store.Open(s.store.DataDir())
	if err != nil {
		t.Fatal(err)
	}
	if saved := reopened.Snapshot().Cages[0]; saved.Args == nil || saved.LoginArgs == nil {
		t.Fatalf("config lost explicit empty argument lists: %+v", saved)
	}

	if err := os.MkdirAll(first.HomeDir, 0o700); err != nil {
		t.Fatal(err)
	}
	r := httptest.NewRequest(http.MethodDelete, "/api/cages/"+first.ID, nil)
	r.SetPathValue("id", first.ID)
	w := httptest.NewRecorder()
	s.handleDeleteCage(w, r)
	if w.Code != 200 {
		t.Fatalf("delete: %d %s", w.Code, w.Body)
	}
	recreated := create(`{"name":"Работа","program":"tool","runtime_mode":"native","vault_id":"test"}`, 200)
	if recreated.ID != first.ID || recreated.HomeDir == first.HomeDir {
		t.Fatalf("recreated cage reused its old profile: %+v", recreated)
	}
	if _, err := os.Stat(first.HomeDir); err != nil {
		t.Fatalf("old profile should remain on disk: %v", err)
	}
}

func TestCageWrapperAndPresetCollisions(t *testing.T) {
	s := newCageTestServer(t)
	occupied := cages.DefaultWrapperPath("work")
	if err := os.MkdirAll(filepath.Dir(occupied), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(occupied, []byte("existing program"), 0o755); err != nil {
		t.Fatal(err)
	}
	w := httptest.NewRecorder()
	s.handleCreateCage(w, httptest.NewRequest("POST", "/api/cages", strings.NewReader(`{"id":"work","runtime_mode":"native","vault_id":"test"}`)))
	if w.Code != 200 || !strings.Contains(w.Body.String(), "wrapper_error") {
		t.Fatalf("expected wrapper error and saved configuration: %d %s", w.Code, w.Body)
	}
	if raw, err := os.ReadFile(occupied); err != nil || string(raw) != "existing program" {
		t.Fatalf("existing wrapper was altered: %q, %v", raw, err)
	}
	w = httptest.NewRecorder()
	s.handleCreateCage(w, httptest.NewRequest("POST", "/api/cages", strings.NewReader(`{"id":"agy-work","runtime_mode":"native","vault_id":"test"}`)))
	if w.Code != 409 {
		t.Fatalf("wrapper alias conflict: %d %s", w.Code, w.Body)
	}
	w = httptest.NewRecorder()
	s.handlePresetDualAGY(w, httptest.NewRequest("POST", "/api/cages/preset-dual-agy", strings.NewReader(`{"runtime_mode":"native"}`)))
	if w.Code != 200 {
		t.Fatalf("preset: %d %s", w.Code, w.Body)
	}
	snap := s.store.Snapshot()
	ports := map[int]bool{}
	for _, vault := range snap.Vaults {
		if ports[vault.ListenPort] || ports[vault.SidecarPort] || vault.ListenPort == vault.SidecarPort {
			t.Fatalf("duplicate vault port: %+v", vault)
		}
		ports[vault.ListenPort], ports[vault.SidecarPort] = true, true
	}
	w = httptest.NewRecorder()
	s.handlePresetDualAGY(w, httptest.NewRequest("POST", "/api/cages/preset-dual-agy", strings.NewReader(`{"runtime_mode":"native"}`)))
	if w.Code != 409 || len(s.store.Snapshot().Cages) != len(snap.Cages) {
		t.Fatalf("preset overwrote existing cage: %d %s", w.Code, w.Body)
	}
}

func newCageTestServer(t *testing.T) *Server {
	t.Helper()
	fakeHome := t.TempDir()
	t.Setenv("HOME", fakeHome)
	t.Setenv("USERPROFILE", fakeHome)
	st, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := st.Update(func(state *types.AppState) error {
		state.Cages = nil
		state.Vaults = []types.VaultConfig{{ID: "test", ListenPort: 24801, SidecarPort: 24851}}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	fakeBin := filepath.Join(t.TempDir(), "vaultnet-test-cli")
	if err := os.WriteFile(fakeBin, []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	return &Server{store: st, cageMgr: cages.NewManager(st.DataDir()), selfBinary: fakeBin}
}
