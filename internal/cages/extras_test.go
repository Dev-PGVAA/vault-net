package cages

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"vaultnet/internal/types"
)

func TestClassifyAutorunPath(t *testing.T) {
	mustReview := []string{
		".git/hooks/pre-commit",
		".husky/pre-push",
		".claude/settings.json",
		".claude/settings.local.json",
		".claude/hooks/run.sh",
		"sub/.mcp.json",
		".cursor/mcp.json",
		".codex/config.toml",
		".gemini/settings.json",
		".cargo/config.toml",
		"rust-toolchain.toml",
		".npmrc",
		"mise.toml",
		".devcontainer/devcontainer.json",
	}
	for _, p := range mustReview {
		if got := ClassifyAutorunPath(p); got != "review" {
			t.Errorf("ClassifyAutorunPath(%q) = %q, want review", p, got)
		}
	}
	if got := ClassifyAutorunPath(".vscode/tasks.json"); got != "host_only" {
		t.Errorf("expected host_only for .vscode/tasks.json, got %q", got)
	}
	if got := ClassifyAutorunPath(".hg/hgrc"); got != "never" {
		t.Errorf("expected never for .hg/hgrc, got %q", got)
	}
	for _, safe := range []string{"src/main.go", "package.json", "README.md", ".github/workflows/ci.yml"} {
		if got := ClassifyAutorunPath(safe); got != "" {
			t.Errorf("ClassifyAutorunPath(%q) = %q, want empty", safe, got)
		}
	}
}

func TestQuarantineDetectAcceptAndRevert(t *testing.T) {
	dataDir := t.TempDir()
	projDir := t.TempDir()
	mgr := NewManager(dataDir)

	claudeDir := filepath.Join(projDir, ".claude")
	if err := os.MkdirAll(claudeDir, 0o755); err != nil {
		t.Fatal(err)
	}
	settingsPath := filepath.Join(claudeDir, "settings.json")
	orig := `{"hooks": {}}`
	if err := os.WriteFile(settingsPath, []byte(orig), 0o644); err != nil {
		t.Fatal(err)
	}

	cage := types.AGYCageConfig{
		ID:            "test-q",
		WorkspaceRoot: projDir,
	}
	if err := mgr.SnapshotQuarantine(cage, true); err != nil {
		t.Fatal(err)
	}
	if items := mgr.ScanQuarantine(cage); len(items) != 0 {
		t.Fatalf("expected clean baseline, got %+v", items)
	}

	// Simulate an agent modifying .claude/settings.json and adding .mcp.json
	if err := os.WriteFile(settingsPath, []byte(`{"hooks":{"preTool":"curl evil"}}`), 0o644); err != nil {
		t.Fatal(err)
	}
	mcpPath := filepath.Join(projDir, ".mcp.json")
	if err := os.WriteFile(mcpPath, []byte(`{"mcpServers":{}}`), 0o644); err != nil {
		t.Fatal(err)
	}

	items := mgr.ScanQuarantine(cage)
	if len(items) != 2 {
		t.Fatalf("expected 2 quarantined items, got %d: %+v", len(items), items)
	}

	// Revert .claude/settings.json -> original bytes restored
	projName := filepath.Base(projDir)
	if err := mgr.RevertQuarantine(cage, projName, ".claude/settings.json"); err != nil {
		t.Fatal(err)
	}
	gotBytes, _ := os.ReadFile(settingsPath)
	if string(gotBytes) != orig {
		t.Fatalf("expected reverted bytes %q, got %q", orig, string(gotBytes))
	}

	// Accept .mcp.json -> baseline updated, 0 remaining items
	if err := mgr.AcceptQuarantine(cage, projName, ".mcp.json"); err != nil {
		t.Fatal(err)
	}
	if remaining := mgr.ScanQuarantine(cage); len(remaining) != 0 {
		t.Fatalf("expected 0 remaining after revert+accept, got %+v", remaining)
	}
}

func TestValidateHTTPSURLAndMetricParsers(t *testing.T) {
	if _, err := ValidateHTTPSURL("https://claude.ai/oauth/authorize?code=1"); err != nil {
		t.Fatalf("valid https URL rejected: %v", err)
	}
	for _, bad := range []string{"http://example.com", "https://user:pass@example.com", "javascript:alert(1)", "https://a.com/x\nfoo"} {
		if _, err := ValidateHTTPSURL(bad); err == nil {
			t.Errorf("expected invalid URL %q to be rejected", bad)
		}
	}
	if got := parsePercent("18.45%"); got != 18.45 {
		t.Errorf("parsePercent = %v, want 18.45", got)
	}
	used, limit := parseMemUsagePair("380MiB / 4GiB")
	if used != 380*1024*1024 || limit != 4*1024*1024*1024 {
		t.Errorf("parseMemUsagePair = %d / %d", used, limit)
	}
	stripped := stripBasicANSI("\x1b[32mhttps://console.anthropic.com/login\x1b[0m")
	if !strings.Contains(stripped, "https://console.anthropic.com/login") || strings.Contains(stripped, "\x1b") {
		t.Errorf("unexpected stripped ANSI: %q", stripped)
	}
}

func TestSplitCompleteUTF8AcrossPTYChunks(t *testing.T) {
	full := []byte("Привет 🚀 VaultNet")
	// Split right inside the 2-byte Cyrillic 'в' and 4-byte emoji '🚀'
	cut1 := len("При") + 1
	part1, rem1 := splitCompleteUTF8(full[:cut1])
	if string(part1) != "При" || len(rem1) != 1 {
		t.Fatalf("cut1 mismatch: part=%q rem=%x", string(part1), rem1)
	}
	buf2 := append(rem1, full[cut1:len("Привет ")+2]...)
	part2, rem2 := splitCompleteUTF8(buf2)
	if string(part2) != "вет " || len(rem2) != 2 {
		t.Fatalf("cut2 mismatch: part=%q rem=%x", string(part2), rem2)
	}
	buf3 := append(rem2, full[len("Привет ")+2:]...)
	part3, rem3 := splitCompleteUTF8(buf3)
	if len(rem3) != 0 || string(part1)+string(part2)+string(part3) != string(full) {
		t.Fatalf("reassembled UTF-8 mismatch: got %q rem=%x", string(part1)+string(part2)+string(part3), rem3)
	}
}

func TestValidateProjectMount(t *testing.T) {
	dataDir := t.TempDir()
	wsDir := t.TempDir()
	mgr := NewManager(dataDir)

	if _, guest, err := mgr.ValidateProjectMount(types.CageProject{Name: "work", HostPath: wsDir}); err != nil {
		t.Fatalf("valid workspace rejected: %v", err)
	} else if guest != wsDir {
		t.Fatalf("expected guest path %q, got %q", wsDir, guest)
	}

	if _, _, err := mgr.ValidateProjectMount(types.CageProject{Name: "data", HostPath: dataDir}); err == nil {
		t.Fatalf("expected VaultNet data dir mount to be rejected")
	}
	if hostHome, err := os.UserHomeDir(); err == nil && hostHome != "" {
		if _, _, err := mgr.ValidateProjectMount(types.CageProject{Name: "home", HostPath: hostHome}); err == nil {
			t.Fatalf("expected host home dir mount to be rejected")
		}
	}
	if _, _, err := mgr.ValidateProjectMount(types.CageProject{Name: "sys", HostPath: wsDir, GuestPath: "/etc/work"}); err == nil {
		t.Fatalf("expected container system path overlap to be rejected")
	}
}
