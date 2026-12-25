package cages

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"vaultnet/internal/types"
)

// autorunRule mirrors anclav/crates/sync/src/autorun.rs: files that tools on the host
// run automatically on commit, folder open, or agent invocation.
type autorunRule struct {
	segments []string
	category string // review | host_only | never
}

var autorunRules = compileAutorunRules([]struct {
	pattern  string
	category string
}{
	// Git hooks & config
	{".git/hooks/**", "review"},
	{".gitmodules", "review"},
	{".lfsconfig", "review"},
	{".gitattributes", "review"},
	{".husky/**", "review"},
	{".pre-commit-config.yaml", "review"},
	{"lefthook*", "review"},
	{".lefthook*", "review"},
	{".lefthook*/**", "review"},
	{".overcommit.yml", "review"},
	{".git-hooks/**", "review"},
	// AI coding agents
	{".claude/settings*.json", "review"},
	{".claude/hooks/**", "review"},
	{".claude/plugins/**", "review"},
	{".claude-plugin/**", "review"},
	{".mcp.json", "review"},
	{".cursor/**", "review"},
	{".gemini/**", "review"},
	{".codex/**", "review"},
	{".opencode/**", "review"},
	{"opencode.json", "review"},
	{"opencode.jsonc", "review"},
	{".copilot/**", "review"},
	{".github/hooks/**", "review"},
	{".windsurf/**", "review"},
	// IDEs & editors
	{".vscode/**", "host_only"},
	{"*.code-workspace", "review"},
	{".idea/**", "host_only"},
	{".run/*.run.xml", "review"},
	{".zed/**", "review"},
	{".helix/**", "review"},
	{".devcontainer/**", "review"},
	{".devcontainer.json", "review"},
	{".fleet/**", "review"},
	{"*.sublime-project", "review"},
	// Toolchains & package managers
	{".cargo/config.toml", "review"},
	{".cargo/config", "review"},
	{"rust-toolchain", "review"},
	{"rust-toolchain.toml", "review"},
	{".yarnrc.yml", "review"},
	{".yarn/releases/**", "review"},
	{".yarn/plugins/**", "review"},
	{".npmrc", "review"},
	{"mise*.toml", "review"},
	{".mise*.toml", "review"},
	{".mise/**", "review"},
	{".config/mise/**", "review"},
	{".hg/hgrc", "never"},
	{".jj/repo/config.toml", "never"},
})

func compileAutorunRules(raw []struct{ pattern, category string }) []autorunRule {
	out := make([]autorunRule, 0, len(raw))
	for _, r := range raw {
		out = append(out, autorunRule{
			segments: strings.Split(strings.ToLower(r.pattern), "/"),
			category: r.category,
		})
	}
	return out
}

// ClassifyAutorunPath returns the quarantine category ("review", "host_only", "never") or "" if safe.
func ClassifyAutorunPath(relPath string) string {
	clean := filepath.ToSlash(strings.TrimPrefix(filepath.Clean(relPath), "./"))
	if clean == "" || clean == "." {
		return ""
	}
	parts := strings.Split(strings.ToLower(clean), "/")
	for _, r := range autorunRules {
		for i := 0; i < len(parts); i++ {
			if matchSegments(r.segments, parts[i:]) {
				return r.category
			}
		}
	}
	return ""
}

func matchSegments(pattern, names []string) bool {
	if len(pattern) == 0 {
		return len(names) == 0
	}
	if pattern[0] == "**" {
		if len(pattern) == 1 {
			return len(names) > 0
		}
		for i := 0; i <= len(names); i++ {
			if matchSegments(pattern[1:], names[i:]) {
				return true
			}
		}
		return false
	}
	if len(names) == 0 {
		return false
	}
	if !matchSingleStar(pattern[0], names[0]) {
		return false
	}
	return matchSegments(pattern[1:], names[1:])
}

func matchSingleStar(pattern, name string) bool {
	before, after, hasStar := strings.Cut(pattern, "*")
	if !hasStar {
		return pattern == name
	}
	return len(name) >= len(before)+len(after) && strings.HasPrefix(name, before) && strings.HasSuffix(name, after)
}

type quarantineFileSnap struct {
	SHA256  string `json:"sha256"`
	Content string `json:"content,omitempty"` // capped at 64 KiB for diff & revert
}

type quarantineBaseline struct {
	Projects map[string]map[string]quarantineFileSnap `json:"projects"` // projectName -> relPath -> snap
}

const maxQuarantineSnapBytes = 64 * 1024

func (m *Manager) quarantinePath(cageID string) string {
	return filepath.Join(m.dataDir, "quarantine", SanitizeSlug(cageID)+".json")
}

// EffectiveProjects returns a cage's projects, falling back to WorkspaceRoot when Projects is empty.
func EffectiveProjects(cage types.AGYCageConfig) []types.CageProject {
	if len(cage.Projects) > 0 {
		return cage.Projects
	}
	if strings.TrimSpace(cage.WorkspaceRoot) == "" {
		return nil
	}
	return []types.CageProject{{
		Name:      filepath.Base(cage.WorkspaceRoot),
		HostPath:  cage.WorkspaceRoot,
		GuestPath: cage.WorkspaceRoot,
	}}
}

func (m *Manager) loadBaseline(cageID string) quarantineBaseline {
	b := quarantineBaseline{Projects: make(map[string]map[string]quarantineFileSnap)}
	raw, err := os.ReadFile(m.quarantinePath(cageID))
	if err != nil {
		return b
	}
	_ = json.Unmarshal(raw, &b)
	if b.Projects == nil {
		b.Projects = make(map[string]map[string]quarantineFileSnap)
	}
	return b
}

func (m *Manager) saveBaseline(cageID string, b quarantineBaseline) error {
	p := m.quarantinePath(cageID)
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		return err
	}
	raw, err := json.MarshalIndent(b, "", "  ")
	if err != nil {
		return err
	}
	return atomicWrite(p, raw, 0o600, false)
}

// SnapshotQuarantine captures current autorun file hashes across all projects of a cage.
// Only records projects not yet baselined (unless force is true).
func (m *Manager) SnapshotQuarantine(cage types.AGYCageConfig, force bool) error {
	base := m.loadBaseline(cage.ID)
	changed := false
	for _, proj := range EffectiveProjects(cage) {
		if !force {
			if _, ok := base.Projects[proj.Name]; ok {
				continue
			}
		}
		snaps, err := scanProjectAutorunFiles(proj.HostPath)
		if err != nil {
			continue
		}
		base.Projects[proj.Name] = snaps
		changed = true
	}
	if !changed {
		return nil
	}
	return m.saveBaseline(cage.ID, base)
}

// ScanQuarantine compares live autorun files in each cage project against the saved baseline.
func (m *Manager) ScanQuarantine(cage types.AGYCageConfig) []types.QuarantineItem {
	projects := EffectiveProjects(cage)
	if len(projects) == 0 {
		return nil
	}
	base := m.loadBaseline(cage.ID)
	needSave := false
	var items []types.QuarantineItem

	for _, proj := range projects {
		cur, err := scanProjectAutorunFiles(proj.HostPath)
		if err != nil {
			continue
		}
		prev, ok := base.Projects[proj.Name]
		if !ok {
			base.Projects[proj.Name] = cur
			needSave = true
			continue
		}
		for rel, snap := range cur {
			cat := ClassifyAutorunPath(rel)
			if cat == "" {
				continue
			}
			oldSnap, existed := prev[rel]
			if !existed {
				items = append(items, types.QuarantineItem{
					ProjectName: proj.Name,
					RelPath:     rel,
					Category:    cat,
					Status:      "added",
					Diff:        simpleUnifiedDiff(rel, "", snap.Content),
				})
			} else if oldSnap.SHA256 != snap.SHA256 {
				items = append(items, types.QuarantineItem{
					ProjectName: proj.Name,
					RelPath:     rel,
					Category:    cat,
					Status:      "modified",
					Diff:        simpleUnifiedDiff(rel, oldSnap.Content, snap.Content),
				})
			}
		}
		for rel, oldSnap := range prev {
			if _, exists := cur[rel]; !exists {
				cat := ClassifyAutorunPath(rel)
				if cat == "" {
					continue
				}
				items = append(items, types.QuarantineItem{
					ProjectName: proj.Name,
					RelPath:     rel,
					Category:    cat,
					Status:      "deleted",
					Diff:        simpleUnifiedDiff(rel, oldSnap.Content, ""),
				})
			}
		}
	}

	if needSave {
		_ = m.saveBaseline(cage.ID, base)
	}
	sort.Slice(items, func(i, j int) bool {
		if items[i].ProjectName != items[j].ProjectName {
			return items[i].ProjectName < items[j].ProjectName
		}
		return items[i].RelPath < items[j].RelPath
	})
	return items
}

// AcceptQuarantine updates the baseline to trust the current version of a reviewed autorun file.
func (m *Manager) AcceptQuarantine(cage types.AGYCageConfig, projectName, relPath string) error {
	proj, ok := findProject(cage, projectName)
	if !ok {
		return errors.New("project not found")
	}
	cleanRel := filepath.ToSlash(filepath.Clean(relPath))
	if strings.HasPrefix(cleanRel, "..") || filepath.IsAbs(cleanRel) {
		return errors.New("invalid relative path")
	}
	full := filepath.Join(proj.HostPath, filepath.FromSlash(cleanRel))
	base := m.loadBaseline(cage.ID)
	if base.Projects[proj.Name] == nil {
		base.Projects[proj.Name] = make(map[string]quarantineFileSnap)
	}
	data, err := os.ReadFile(full)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			delete(base.Projects[proj.Name], cleanRel)
			return m.saveBaseline(cage.ID, base)
		}
		return err
	}
	base.Projects[proj.Name][cleanRel] = makeFileSnap(data)
	return m.saveBaseline(cage.ID, base)
}

// RevertQuarantine restores the baseline file content or deletes an untrusted newly added autorun file.
func (m *Manager) RevertQuarantine(cage types.AGYCageConfig, projectName, relPath string) error {
	proj, ok := findProject(cage, projectName)
	if !ok {
		return errors.New("project not found")
	}
	cleanRel := filepath.ToSlash(filepath.Clean(relPath))
	if strings.HasPrefix(cleanRel, "..") || filepath.IsAbs(cleanRel) {
		return errors.New("invalid relative path")
	}
	full := filepath.Join(proj.HostPath, filepath.FromSlash(cleanRel))
	base := m.loadBaseline(cage.ID)
	oldSnap, existed := base.Projects[proj.Name][cleanRel]
	if !existed {
		if err := os.Remove(full); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
		return err
	}
	return os.WriteFile(full, []byte(oldSnap.Content), 0o644)
}

func findProject(cage types.AGYCageConfig, name string) (types.CageProject, bool) {
	for _, p := range EffectiveProjects(cage) {
		if p.Name == name {
			return p, true
		}
	}
	return types.CageProject{}, false
}

func scanProjectAutorunFiles(root string) (map[string]quarantineFileSnap, error) {
	if root == "" {
		return nil, errors.New("empty project path")
	}
	info, err := os.Stat(root)
	if err != nil || !info.IsDir() {
		return nil, errors.New("project path unavailable")
	}
	out := make(map[string]quarantineFileSnap)
	skipDirs := map[string]bool{
		"node_modules": true, "target": true, "dist": true, "build": true,
		".next": true, ".venv": true, "venv": true, "vendor": true,
		"__pycache__": true, ".pytest_cache": true, ".mypy_cache": true,
		".cache": true, "Caches": true, "Library": true, "Pods": true,
		"DerivedData": true, ".gradle": true, ".terraform": true, "coverage": true,
		".Trash": true, ".obsidian": true, "Photos Library.photoslibrary": true,
	}
	const maxDepth = 7
	const maxVisited = 15000
	visited := 0
	_ = filepath.WalkDir(root, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return nil
		}
		visited++
		if visited > maxVisited {
			return fs.SkipAll
		}
		rel, err := filepath.Rel(root, path)
		if err != nil || rel == "." {
			return nil
		}
		slash := filepath.ToSlash(rel)
		if d.IsDir() {
			base := d.Name()
			if skipDirs[base] || strings.Count(slash, "/") >= maxDepth {
				return filepath.SkipDir
			}
			// Inside .git, only walk .git/hooks
			if strings.HasPrefix(slash, ".git/") && slash != ".git/hooks" && !strings.HasPrefix(slash, ".git/hooks/") {
				return filepath.SkipDir
			}
			return nil
		}
		if ClassifyAutorunPath(slash) == "" {
			return nil
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return nil
		}
		out[slash] = makeFileSnap(data)
		return nil
	})
	return out, nil
}

func makeFileSnap(data []byte) quarantineFileSnap {
	sum := sha256.Sum256(data)
	content := ""
	if len(data) <= maxQuarantineSnapBytes {
		content = string(data)
	} else {
		content = string(data[:maxQuarantineSnapBytes]) + "\n... [truncated]"
	}
	return quarantineFileSnap{
		SHA256:  hex.EncodeToString(sum[:]),
		Content: content,
	}
}

func simpleUnifiedDiff(relPath, before, after string) string {
	var b strings.Builder
	fmt.Fprintf(&b, "--- a/%s\n+++ b/%s\n", relPath, relPath)
	oldLines := splitLinesNonEmpty(before)
	newLines := splitLinesNonEmpty(after)
	maxShow := 80
	shown := 0
	for _, l := range oldLines {
		if shown >= maxShow {
			b.WriteString("... (truncated)\n")
			return b.String()
		}
		b.WriteString("-" + l + "\n")
		shown++
	}
	for _, l := range newLines {
		if shown >= maxShow {
			b.WriteString("... (truncated)\n")
			return b.String()
		}
		b.WriteString("+" + l + "\n")
		shown++
	}
	return b.String()
}

func splitLinesNonEmpty(s string) []string {
	if s == "" {
		return nil
	}
	return strings.Split(strings.TrimRight(s, "\n"), "\n")
}
