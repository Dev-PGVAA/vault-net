package cages

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"vaultnet/internal/types"
)

func TestSanitizeSlugAndWrapperPath(t *testing.T) {
	if got := SanitizeSlug("AGY Account #1"); got != "agy-account-1" {
		t.Fatalf("unexpected slug: %q", got)
	}
	wp1 := DefaultWrapperPath("agy-1")
	if !strings.HasSuffix(filepath.ToSlash(wp1), "/.local/bin/vaultnet-agy-1") {
		t.Fatalf("expected no duplicate agy prefix, got %q", wp1)
	}
	wpCustom := DefaultWrapperPath("work")
	if !strings.HasSuffix(filepath.ToSlash(wpCustom), "/.local/bin/vaultnet-agy-work") {
		t.Fatalf("expected vaultnet-agy-work, got %q", wpCustom)
	}
}

func TestWriteBuildContextAndInstallWrapper(t *testing.T) {
	dir := t.TempDir()
	mgr := NewManager(dir)

	ctxDir, err := mgr.WriteBuildContext()
	if err != nil {
		t.Fatalf("WriteBuildContext: %v", err)
	}
	df, err := os.ReadFile(filepath.Join(ctxDir, "Dockerfile"))
	if err != nil || !strings.Contains(string(df), "FROM debian:bookworm-slim") {
		t.Fatalf("unexpected Dockerfile: err=%v", err)
	}
	ep, err := os.ReadFile(filepath.Join(ctxDir, "entrypoint.sh"))
	if err != nil || !strings.Contains(string(ep), "iptables -P OUTPUT DROP") {
		t.Fatalf("expected fail-closed iptables lock in entrypoint.sh, err=%v", err)
	}

	wrapperPath := filepath.Join(dir, "vaultnet-agy-1")
	cage := types.AGYCageConfig{
		ID:           "agy-1",
		ProviderName: "Antigravity #1",
		RuntimeMode:  types.CageModeContainer,
		WrapperPath:  wrapperPath,
	}
	bin := filepath.Join(dir, "vaultnet $(unsafe) ' CLI")
	if err := os.WriteFile(bin, []byte("#!/bin/sh\nprintf '%s\\n' \"$@\"\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	got, err := mgr.InstallWrapper(cage, bin)
	if err != nil {
		t.Fatalf("InstallWrapper: %v", err)
	}
	if got != wrapperPath {
		t.Fatalf("wrapper path mismatch: %q vs %q", got, wrapperPath)
	}
	raw, err := os.ReadFile(wrapperPath)
	if err != nil {
		t.Fatalf("read wrapper: %v", err)
	}
	if !mgr.wrapperCurrent(cage, bin) || mgr.wrapperCurrent(cage, "/bin/sh") {
		t.Fatalf("unexpected wrapper status: %s", raw)
	}
	if runtime.GOOS != "windows" {
		argv, err := exec.Command(wrapperPath, "--login", "one two", "$(false)").CombinedOutput()
		if err != nil || !strings.HasSuffix(string(argv), "--cage\nagy-1\n--\n--login\none two\n$(false)\n") {
			t.Fatalf("unexpected wrapper execution: %q, %v", argv, err)
		}
	}
	other := NewManager(t.TempDir())
	if _, err := other.InstallWrapper(cage, bin); err == nil {
		t.Fatal("overwrote a wrapper owned by a different data directory")
	}
}
