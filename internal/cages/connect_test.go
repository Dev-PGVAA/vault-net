package cages

import (
	"os"
	"path/filepath"
	"testing"
)

func TestDiscoverExternalAppsInSubfolders(t *testing.T) {
	root := t.TempDir()
	mustMkdir := func(rel string) {
		t.Helper()
		if err := os.MkdirAll(filepath.Join(root, rel), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	mustMkdir("Zed.app")
	mustMkdir(filepath.Join("AI", "T3 Code (Beta).app"))
	mustMkdir(filepath.Join("AI", "Claude.app"))

	apps := discoverExternalAppsInRoots([]string{root})
	byID := map[string]struct {
		installed bool
		path      string
	}{}
	for _, a := range apps {
		byID[a.ID] = struct {
			installed bool
			path      string
		}{a.Installed, a.Path}
	}

	for _, id := range []string{"zed", "t3code", "claude"} {
		if !byID[id].installed {
			t.Fatalf("expected %s to be discovered in %s", id, root)
		}
	}
	wantT3 := filepath.Join(root, "AI", "T3 Code (Beta).app")
	if byID["t3code"].path != wantT3 {
		t.Fatalf("t3code path = %q, want %q", byID["t3code"].path, wantT3)
	}
	if byID["cursor"].installed {
		t.Fatalf("unexpected cursor discovery")
	}
}
