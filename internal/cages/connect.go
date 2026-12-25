package cages

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"

	"vaultnet/internal/types"
)

type externalAppSpec struct {
	id      string
	title   string
	kind    string // editor | manager
	bundles []string
	scheme  string
}

var externalAppCatalog = []externalAppSpec{
	// 1-Click Editors
	{id: "antigravity", title: "Antigravity", kind: "editor", bundles: []string{"Antigravity.app"}, scheme: "antigravity"},
	{id: "cursor", title: "Cursor", kind: "editor", bundles: []string{"Cursor.app"}, scheme: "cursor"},
	{id: "vscode", title: "VS Code", kind: "editor", bundles: []string{"Visual Studio Code.app", "Visual Studio Code - Insiders.app"}, scheme: "vscode"},
	{id: "windsurf", title: "Windsurf", kind: "editor", bundles: []string{"Windsurf.app"}, scheme: "windsurf"},
	{id: "zed", title: "Zed", kind: "editor", bundles: []string{"Zed.app", "Zed Preview.app"}, scheme: "zed"},
	{id: "kiro", title: "Kiro", kind: "editor", bundles: []string{"Kiro.app"}, scheme: "kiro"},
	{id: "vscodium", title: "VSCodium", kind: "editor", bundles: []string{"VSCodium.app"}, scheme: "vscodium"},
	// AI Managers
	{id: "t3code", title: "T3 Code", kind: "manager", bundles: []string{"T3 Code.app", "T3 Code (Beta).app", "T3 Code (Alpha).app"}},
	{id: "orca", title: "Orca", kind: "manager", bundles: []string{"Orca.app"}},
	{id: "claude", title: "Claude Desktop", kind: "manager", bundles: []string{"Claude.app"}},
	{id: "codex", title: "Codex", kind: "manager", bundles: []string{"Codex.app"}},
	{id: "opencode", title: "OpenCode", kind: "manager", bundles: []string{"OpenCode.app"}},
	{id: "herdr", title: "herdr", kind: "manager", bundles: []string{"Herdr.app", "herdr.app"}},
	{id: "cmux", title: "cmux", kind: "manager", bundles: []string{"cmux.app", "Cmux.app"}},
	{id: "superset", title: "Superset", kind: "manager", bundles: []string{"Superset.app", "Paradev.app"}},
}

// indexAppBundles walks application roots up to maxDepth subfolders (never descending into .app bundles)
// and maps lowercase bundle names (e.g. "t3 code (beta).app") to their absolute paths.
func indexAppBundles(roots []string, maxDepth int) map[string]string {
	index := make(map[string]string)
	var walk func(dir string, depth int)
	walk = func(dir string, depth int) {
		entries, err := os.ReadDir(dir)
		if err != nil {
			return
		}
		for _, ent := range entries {
			name := ent.Name()
			if strings.HasPrefix(name, ".") {
				continue
			}
			full := filepath.Join(dir, name)
			isDir := ent.IsDir()
			if !isDir && ent.Type()&os.ModeSymlink != 0 {
				if st, err := os.Stat(full); err == nil {
					isDir = st.IsDir()
				}
			}
			if !isDir {
				continue
			}
			low := strings.ToLower(name)
			if strings.HasSuffix(low, ".app") {
				if _, exists := index[low]; !exists {
					index[low] = full
				}
				continue
			}
			if depth < maxDepth && !strings.HasSuffix(low, ".localized") {
				walk(full, depth+1)
			}
		}
	}
	for _, r := range roots {
		if r != "" {
			walk(r, 0)
		}
	}
	return index
}

func discoverExternalAppsInRoots(roots []string) []types.ExternalAppInfo {
	bundles := indexAppBundles(roots, 2)
	out := make([]types.ExternalAppInfo, 0, len(externalAppCatalog))
	for _, spec := range externalAppCatalog {
		found := ""
		for _, b := range spec.bundles {
			if p, ok := bundles[strings.ToLower(b)]; ok {
				found = p
				break
			}
		}
		out = append(out, types.ExternalAppInfo{
			ID:        spec.id,
			Title:     spec.title,
			Kind:      spec.kind,
			Installed: found != "",
			Path:      found,
			Scheme:    spec.scheme,
		})
	}
	return out
}

// DiscoverExternalApps scans /Applications and ~/Applications (including subfolders such as /Applications/AI)
// for supported editors & AI coding managers.
func DiscoverExternalApps() []types.ExternalAppInfo {
	roots := []string{"/Applications"}
	if home, err := os.UserHomeDir(); err == nil && home != "" {
		roots = append(roots, filepath.Join(home, "Applications"))
	}
	return discoverExternalAppsInRoots(roots)
}

// OpenInExternalApp launches an allowlisted macOS editor or AI manager with an optional project folder.
func OpenInExternalApp(appID, projectPath string) error {
	if runtime.GOOS != "darwin" {
		return errors.New("external app launcher requires macOS")
	}
	var target *types.ExternalAppInfo
	for _, app := range DiscoverExternalApps() {
		if app.ID == appID {
			a := app
			target = &a
			break
		}
	}
	if target == nil {
		return fmt.Errorf("unknown external app %q", appID)
	}
	if !target.Installed || target.Path == "" {
		return fmt.Errorf("%s is not installed in /Applications", target.Title)
	}
	args := []string{"-a", target.Path}
	if clean := strings.TrimSpace(projectPath); clean != "" && target.Kind == "editor" {
		if st, err := os.Stat(clean); err == nil && st.IsDir() {
			args = append(args, clean)
		}
	}
	cmd := exec.Command("/usr/bin/open", args...)
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("open %s: %w: %s", target.Title, err, strings.TrimSpace(string(out)))
	}
	return nil
}

// RevealInFinder reveals a file or folder in macOS Finder safely.
func RevealInFinder(targetPath string) error {
	if runtime.GOOS != "darwin" {
		return errors.New("Finder is only available on macOS")
	}
	clean := strings.TrimSpace(targetPath)
	if clean == "" || !filepath.IsAbs(clean) {
		return errors.New("absolute path required")
	}
	if _, err := os.Stat(clean); err != nil {
		return err
	}
	cmd := exec.Command("/usr/bin/open", "-R", clean)
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("reveal in Finder: %w: %s", err, strings.TrimSpace(string(out)))
	}
	return nil
}
