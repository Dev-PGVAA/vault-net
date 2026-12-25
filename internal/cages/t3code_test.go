package cages

import (
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"vaultnet/internal/types"
)

func TestT3CodeIntegrationConnectSyncAndDisconnect(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX wrapper symlink test is skipped on Windows")
	}
	fakeHome := t.TempDir()
	t.Setenv("HOME", fakeHome)

	dataDir := filepath.Join(fakeHome, ".config", "vaultnet")
	mgr := NewManager(dataDir)

	// Seed pre-existing T3 Code settings with unrelated keys and an existing manually-named provider.
	t3Dir := filepath.Join(fakeHome, ".t3", "userdata")
	if err := os.MkdirAll(t3Dir, 0o700); err != nil {
		t.Fatal(err)
	}
	settingsPath := filepath.Join(t3Dir, "settings.json")
	seed := map[string]any{
		"mcpGatewayEnabled": true,
		"providerInstances": map[string]any{
			"antigravity": map[string]any{
				"driver":      "antigravity",
				"displayName": "Host Antigravity",
				"enabled":     true,
			},
		},
	}
	rawSeed, _ := json.MarshalIndent(seed, "", "  ")
	if err := os.WriteFile(settingsPath, rawSeed, 0o600); err != nil {
		t.Fatal(err)
	}

	// 1. AGY cage with signed-in OAuth token
	agyHome := filepath.Join(dataDir, "cages", "agy-1", "home")
	tokenSrc := filepath.Join(agyHome, ".gemini", "antigravity-cli", "antigravity-oauth-token")
	if err := os.MkdirAll(filepath.Dir(tokenSrc), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(tokenSrc, []byte(`{"access_token":"tok"}`), 0o600); err != nil {
		t.Fatal(err)
	}

	agyCage := types.AGYCageConfig{
		ID:           "agy-1",
		Name:         "AGY Account #1",
		ProviderName: "Antigravity #1 (Cage)",
		Program:      "agy",
		HomeDir:      agyHome,
		WrapperPath:  filepath.Join(fakeHome, ".local", "bin", "vaultnet-agy-1"),
		BadgeColor:   "#2563eb",
	}

	before := mgr.InspectT3Integration(agyCage)
	if !before.Supported || before.Connected || !before.AuthReady || before.Driver != "antigravity" {
		t.Fatalf("unexpected pre-connect status: %+v", before)
	}

	connected, err := mgr.ConnectCageToT3(agyCage, "/bin/sh", "Custom AGY #1")
	if err != nil {
		t.Fatalf("ConnectCageToT3(agy): %v", err)
	}
	if !connected.Connected || !connected.TokenLinked || connected.DisplayName != "Custom AGY #1" {
		t.Fatalf("unexpected connected agy status: %+v", connected)
	}
	if filepath.Base(connected.BinaryPath) != "agy" {
		t.Fatalf("expected basename 'agy' for T3 Antigravity validation, got %q", connected.BinaryPath)
	}
	if target, err := os.Readlink(connected.BinaryPath); err != nil || target != agyCage.WrapperPath {
		t.Fatalf("expected named symlink -> %q, got %q (err=%v)", agyCage.WrapperPath, target, err)
	}

	// Verify backup + preserved unrelated keys + OAuth token symlink
	if _, err := os.Stat(settingsPath + ".vaultnet.bak"); err != nil {
		t.Fatalf("expected settings backup file: %v", err)
	}
	tokenLink := filepath.Join(t3AntigravityProfileDir(t3Dir, connected.InstanceID), "antigravity-oauth-token")
	if target, err := os.Readlink(tokenLink); err != nil || target != tokenSrc {
		t.Fatalf("expected OAuth token symlink -> %q, got %q (err=%v)", tokenSrc, target, err)
	}

	// Re-sync without custom display name must preserve existing instance ID and custom label (no duplicate).
	resynced, err := mgr.ConnectCageToT3(agyCage, "/bin/sh", "")
	if err != nil {
		t.Fatalf("re-sync agy: %v", err)
	}
	if resynced.InstanceID != connected.InstanceID || resynced.DisplayName != "Custom AGY #1" {
		t.Fatalf("re-sync drifted identity: %+v", resynced)
	}

	// 2. Codex cage sets setupMode=existing and homePath=<home>/.codex
	codexHome := filepath.Join(dataDir, "cages", "codex-1", "home")
	if err := os.MkdirAll(filepath.Join(codexHome, ".codex"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(codexHome, ".codex", "auth.json"), []byte(`{"tokens":{}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	codexCage := types.AGYCageConfig{
		ID:          "codex-1",
		Name:        "Codex #1",
		Program:     "codex",
		HomeDir:     codexHome,
		WrapperPath: filepath.Join(fakeHome, ".local", "bin", "vaultnet-agy-codex-1"),
	}
	codexStatus, err := mgr.ConnectCageToT3(codexCage, "/bin/sh", "")
	if err != nil {
		t.Fatalf("ConnectCageToT3(codex): %v", err)
	}
	if !codexStatus.Connected || !codexStatus.TokenLinked || codexStatus.Driver != "codex" ||
		filepath.Base(codexStatus.BinaryPath) != "codex" ||
		codexStatus.HomePath != filepath.Join(codexHome, ".codex") {
		t.Fatalf("unexpected codex status: %+v", codexStatus)
	}

	// 3. Claude Code cage uses claudeAgent driver
	claudeCage := types.AGYCageConfig{
		ID:          "claude-1",
		Name:        "Claude #1",
		Program:     "claude",
		HomeDir:     filepath.Join(dataDir, "cages", "claude-1", "home"),
		WrapperPath: filepath.Join(fakeHome, ".local", "bin", "vaultnet-agy-claude-1"),
	}
	claudeStatus, err := mgr.ConnectCageToT3(claudeCage, "/bin/sh", "")
	if err != nil {
		t.Fatalf("ConnectCageToT3(claude): %v", err)
	}
	if !claudeStatus.Connected || claudeStatus.Driver != "claudeAgent" || filepath.Base(claudeStatus.BinaryPath) != "claude" {
		t.Fatalf("unexpected claude status: %+v", claudeStatus)
	}

	// 4. Unsupported blank shell returns clean error
	blankCage := types.AGYCageConfig{ID: "shell-1", Name: "Shell", Program: "/bin/bash"}
	if st := mgr.InspectT3Integration(blankCage); st.Supported {
		t.Fatalf("expected /bin/bash to be unsupported for T3 auto-connect")
	}
	if _, err := mgr.ConnectCageToT3(blankCage, "/bin/sh", ""); err == nil {
		t.Fatalf("expected error connecting unsupported /bin/bash cage")
	}

	// 5. Disconnect removes only the targeted cage and preserves unrelated providers & keys
	removed, err := mgr.DisconnectCageFromT3(agyCage)
	if err != nil || !removed {
		t.Fatalf("DisconnectCageFromT3(agy): removed=%v err=%v", removed, err)
	}
	if after := mgr.InspectT3Integration(agyCage); after.Connected {
		t.Fatalf("expected agy to be disconnected, got %+v", after)
	}
	rawAfter, _ := os.ReadFile(settingsPath)
	var parsed map[string]any
	if err := json.Unmarshal(rawAfter, &parsed); err != nil {
		t.Fatal(err)
	}
	if parsed["mcpGatewayEnabled"] != true {
		t.Fatalf("unrelated setting lost: %+v", parsed)
	}
	insts := parsed["providerInstances"].(map[string]any)
	if _, ok := insts["antigravity"]; !ok {
		t.Fatalf("host antigravity provider was unexpectedly removed")
	}
	if _, ok := insts[codexStatus.InstanceID]; !ok {
		t.Fatalf("codex provider was unexpectedly removed")
	}

	// 6. RemoveWrapper cleans up the named bin/agy symlink as well
	if err := mgr.RemoveWrapper(agyCage); err != nil {
		t.Fatalf("RemoveWrapper: %v", err)
	}
	if _, err := os.Lstat(connected.BinaryPath); !os.IsNotExist(err) {
		t.Fatalf("expected named symlink %q to be removed, err=%v", connected.BinaryPath, err)
	}
}
