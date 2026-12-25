package cages

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"vaultnet/internal/types"
)

func t3DriverForProgram(program string) (driver string, supported bool, hint string) {
	base := strings.ToLower(filepath.Base(strings.TrimSpace(program)))
	switch base {
	case "", "agy", "antigravity":
		return "antigravity", true, ""
	case "codex":
		return "codex", true, ""
	case "claude":
		return "claudeAgent", true, ""
	case "opencode":
		return "opencode", true, ""
	default:
		return "", false, fmt.Sprintf("T3 Code auto-connect supports Antigravity (agy), Codex, Claude Code, and OpenCode. Program %q can still be run via its CLI wrapper.", program)
	}
}

func t3UserDataDir() string {
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		return ""
	}
	return filepath.Join(home, ".t3", "userdata")
}

func t3AntigravityProfileDir(userDataDir, instanceID string) string {
	sum := sha256.Sum256([]byte(instanceID))
	return filepath.Join(userDataDir, "providers", "antigravity", hex.EncodeToString(sum[:]), "antigravity-acp")
}

func t3InstalledOnHost() bool {
	for _, app := range DiscoverExternalApps() {
		if app.ID == "t3code" && app.Installed {
			return true
		}
	}
	return false
}

func (m *Manager) cageAuthFilePath(cage types.AGYCageConfig, driver string) string {
	home := m.HomeDir(cage)
	switch driver {
	case "antigravity":
		return filepath.Join(home, ".gemini", "antigravity-cli", "antigravity-oauth-token")
	case "codex":
		return filepath.Join(home, ".codex", "auth.json")
	case "claudeAgent":
		return filepath.Join(home, ".claude", ".credentials.json")
	default:
		return ""
	}
}

func pathsMatchCageWrapper(candidate, wrapperPath, namedBinPath string) bool {
	c := strings.TrimSpace(candidate)
	if c == "" {
		return false
	}
	cleanC := filepath.Clean(c)
	cleanW := filepath.Clean(wrapperPath)
	cleanN := filepath.Clean(namedBinPath)
	if cleanC == cleanW || cleanC == cleanN {
		return true
	}
	if resolved, err := filepath.EvalSymlinks(cleanC); err == nil {
		if resolved == cleanW {
			return true
		}
		if rw, wErr := filepath.EvalSymlinks(cleanW); wErr == nil && resolved == rw {
			return true
		}
	}
	return false
}

func findMatchingT3Instance(instances map[string]any, cage types.AGYCageConfig, wrapperPath, namedBinPath string) (string, map[string]any) {
	defaultID := "vaultnet-" + SanitizeSlug(cage.ID)
	if raw, ok := instances[defaultID]; ok {
		if m, ok := raw.(map[string]any); ok {
			return defaultID, m
		}
	}
	for id, raw := range instances {
		entry, ok := raw.(map[string]any)
		if !ok {
			continue
		}
		cfg, _ := entry["config"].(map[string]any)
		if cfg == nil {
			continue
		}
		if bp, _ := cfg["binaryPath"].(string); pathsMatchCageWrapper(bp, wrapperPath, namedBinPath) {
			return id, entry
		}
	}
	return "", nil
}

// InspectT3Integration checks whether a cage is registered as a provider in ~/.t3/userdata/settings.json.
func (m *Manager) InspectT3Integration(cage types.AGYCageConfig) types.T3IntegrationStatus {
	wrapperPath := WrapperPath(cage)
	namedBin := m.T3BinaryPath(cage)
	driver, supported, hint := t3DriverForProgram(Program(cage))

	st := types.T3IntegrationStatus{
		Supported:       supported,
		Driver:          driver,
		T3Installed:     t3InstalledOnHost(),
		BinaryPath:      namedBin,
		WrapperPath:     wrapperPath,
		UnsupportedHint: hint,
	}
	if driver == "codex" {
		st.HomePath = filepath.Join(m.HomeDir(cage), ".codex")
	}
	if authFile := m.cageAuthFilePath(cage, driver); authFile != "" {
		if info, err := os.Stat(authFile); err == nil && !info.IsDir() && info.Size() > 0 {
			st.AuthReady = true
		}
	}

	ud := t3UserDataDir()
	if ud == "" {
		return st
	}
	settingsPath := filepath.Join(ud, "settings.json")
	st.SettingsPath = settingsPath
	raw, err := os.ReadFile(settingsPath)
	if err != nil {
		if st.T3Installed {
			st.T3Detected = true
		}
		return st
	}
	st.T3Detected = true

	var root map[string]any
	if err := json.Unmarshal(raw, &root); err != nil {
		return st
	}
	instances, _ := root["providerInstances"].(map[string]any)
	if instances == nil {
		return st
	}
	id, entry := findMatchingT3Instance(instances, cage, wrapperPath, namedBin)
	if id == "" || entry == nil {
		return st
	}
	enabled, hasEnabled := entry["enabled"].(bool)
	if hasEnabled && !enabled {
		st.InstanceID = id
		st.DisplayName, _ = entry["displayName"].(string)
		return st
	}

	st.Connected = true
	st.InstanceID = id
	st.DisplayName, _ = entry["displayName"].(string)
	if cfg, ok := entry["config"].(map[string]any); ok {
		if bp, _ := cfg["binaryPath"].(string); strings.TrimSpace(bp) != "" {
			st.BinaryPath = bp
		}
		if hp, _ := cfg["homePath"].(string); strings.TrimSpace(hp) != "" {
			st.HomePath = hp
		}
	}

	switch driver {
	case "antigravity":
		tokenLink := filepath.Join(t3AntigravityProfileDir(ud, id), "antigravity-oauth-token")
		if info, err := os.Stat(tokenLink); err == nil && !info.IsDir() && info.Size() > 0 {
			st.TokenLinked = true
		}
	case "codex":
		st.TokenLinked = st.AuthReady && st.HomePath == filepath.Join(m.HomeDir(cage), ".codex")
	default:
		st.TokenLinked = st.AuthReady
	}
	return st
}

// ConnectCageToT3 installs the cage's named wrapper symlink, registers/updates the provider
// in ~/.t3/userdata/settings.json atomically, and links Antigravity OAuth tokens when present.
func (m *Manager) ConnectCageToT3(cage types.AGYCageConfig, vaultnetBin, customDisplayName string) (types.T3IntegrationStatus, error) {
	driver, supported, hint := t3DriverForProgram(Program(cage))
	if !supported {
		return m.InspectT3Integration(cage), fmt.Errorf("%s", hint)
	}
	ud := t3UserDataDir()
	if ud == "" {
		return m.InspectT3Integration(cage), fmt.Errorf("could not resolve user home directory for T3 Code settings")
	}

	wrapperPath := WrapperPath(cage)
	if vaultnetBin != "" {
		if _, err := m.InstallWrapper(cage, vaultnetBin); err != nil {
			return m.InspectT3Integration(cage), fmt.Errorf("install cage wrapper: %w", err)
		}
	} else {
		_ = m.ensureNamedWrapperSymlink(cage, wrapperPath)
	}
	namedBin := m.T3BinaryPath(cage)

	if err := os.MkdirAll(ud, 0o700); err != nil {
		return m.InspectT3Integration(cage), fmt.Errorf("create T3 userdata dir: %w", err)
	}
	settingsPath := filepath.Join(ud, "settings.json")

	root := make(map[string]any)
	mode := os.FileMode(0o644)
	if info, err := os.Stat(settingsPath); err == nil {
		mode = info.Mode().Perm()
		raw, rErr := os.ReadFile(settingsPath)
		if rErr != nil {
			return m.InspectT3Integration(cage), fmt.Errorf("read T3 Code settings: %w", rErr)
		}
		if len(strings.TrimSpace(string(raw))) > 0 {
			if err := json.Unmarshal(raw, &root); err != nil {
				return m.InspectT3Integration(cage), fmt.Errorf("parse T3 Code settings.json: %w", err)
			}
		}
		// Keep a one-time safety backup before VaultNet first edits settings.json.
		bakPath := settingsPath + ".vaultnet.bak"
		if _, bErr := os.Stat(bakPath); os.IsNotExist(bErr) {
			_ = atomicWrite(bakPath, raw, mode, false)
		}
	}

	instances, _ := root["providerInstances"].(map[string]any)
	if instances == nil {
		instances = make(map[string]any)
	}

	instanceID, existing := findMatchingT3Instance(instances, cage, wrapperPath, namedBin)
	if instanceID == "" {
		instanceID = "vaultnet-" + SanitizeSlug(cage.ID)
	}

	displayName := strings.TrimSpace(customDisplayName)
	if displayName == "" && existing != nil {
		displayName, _ = existing["displayName"].(string)
	}
	if displayName == "" {
		displayName = nonEmpty(cage.ProviderName, cage.Name)
	}
	accent := nonEmpty(cage.BadgeColor, "#34d399")
	if existing != nil {
		if exColor, _ := existing["accentColor"].(string); strings.TrimSpace(exColor) != "" {
			accent = exColor
		}
	}

	cfg := make(map[string]any)
	if existing != nil {
		if exCfg, ok := existing["config"].(map[string]any); ok {
			for k, v := range exCfg {
				cfg[k] = v
			}
		}
	}

	switch driver {
	case "antigravity":
		cfg["authMethod"] = "oauth-personal"
		cfg["binaryPath"] = namedBin
	case "codex":
		cfg["setupMode"] = "existing"
		cfg["binaryPath"] = namedBin
		cfg["homePath"] = filepath.Join(m.HomeDir(cage), ".codex")
	case "claudeAgent", "opencode":
		cfg["binaryPath"] = namedBin
	}

	entry := make(map[string]any)
	for k, v := range existing {
		entry[k] = v
	}
	entry["driver"] = driver
	entry["displayName"] = displayName
	entry["accentColor"] = accent
	entry["enabled"] = true
	if _, hasUsage := entry["usageAccess"]; !hasUsage {
		entry["usageAccess"] = "allowed"
	}
	entry["config"] = cfg
	instances[instanceID] = entry
	root["providerInstances"] = instances

	encoded, err := json.MarshalIndent(root, "", "  ")
	if err != nil {
		return m.InspectT3Integration(cage), fmt.Errorf("encode T3 Code settings: %w", err)
	}
	encoded = append(encoded, '\n')
	if err := atomicWrite(settingsPath, encoded, mode, false); err != nil {
		return m.InspectT3Integration(cage), fmt.Errorf("write T3 Code settings: %w", err)
	}

	// For Antigravity cages, link the cage's OAuth token into T3 Code's hashed profile directory
	// so T3 Code recognizes the signed-in account and quota probe immediately.
	if driver == "antigravity" {
		srcToken := m.cageAuthFilePath(cage, driver)
		if info, err := os.Stat(srcToken); err == nil && !info.IsDir() && info.Size() > 0 {
			acpDir := t3AntigravityProfileDir(ud, instanceID)
			if err := os.MkdirAll(acpDir, 0o700); err == nil {
				dstToken := filepath.Join(acpDir, "antigravity-oauth-token")
				if cur, lErr := os.Readlink(dstToken); lErr != nil || cur != srcToken {
					_ = os.Remove(dstToken)
					_ = os.Symlink(srcToken, dstToken)
				}
			}
		}
	}

	return m.InspectT3Integration(cage), nil
}

// DisconnectCageFromT3 removes a cage's provider instance from ~/.t3/userdata/settings.json if present.
func (m *Manager) DisconnectCageFromT3(cage types.AGYCageConfig) (bool, error) {
	ud := t3UserDataDir()
	if ud == "" {
		return false, nil
	}
	settingsPath := filepath.Join(ud, "settings.json")
	info, err := os.Stat(settingsPath)
	if err != nil {
		if os.IsNotExist(err) {
			return false, nil
		}
		return false, err
	}
	raw, err := os.ReadFile(settingsPath)
	if err != nil {
		return false, err
	}
	var root map[string]any
	if err := json.Unmarshal(raw, &root); err != nil {
		return false, err
	}
	instances, _ := root["providerInstances"].(map[string]any)
	if instances == nil {
		return false, nil
	}
	id, _ := findMatchingT3Instance(instances, cage, WrapperPath(cage), m.T3BinaryPath(cage))
	if id == "" {
		return false, nil
	}
	delete(instances, id)
	root["providerInstances"] = instances
	encoded, err := json.MarshalIndent(root, "", "  ")
	if err != nil {
		return false, err
	}
	encoded = append(encoded, '\n')
	if err := atomicWrite(settingsPath, encoded, info.Mode().Perm(), false); err != nil {
		return false, err
	}
	return true, nil
}
