package aggregator

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"

	"vaultnet/internal/proxy"
	"vaultnet/internal/types"
)

type clientCandidate struct {
	AppName string
	RelDir  string
	Format  string // clash_yaml, surge_conf, singbox_json
	Globs   []string
}

var macOSClientCandidates = []clientCandidate{
	{
		AppName: "Clash Verge Rev",
		RelDir:  "Library/Application Support/io.github.clash-verge-rev.clash-verge-rev/profiles",
		Format:  "clash_yaml",
		Globs:   []string{"*.yaml", "*.yml"},
	},
	{
		AppName: "Mihomo Party",
		RelDir:  "Library/Application Support/mihomo-party/profiles",
		Format:  "clash_yaml",
		Globs:   []string{"*.yaml", "*.yml"},
	},
	{
		AppName: "Clash Nyanpasu",
		RelDir:  "Library/Application Support/clash-nyanpasu/profiles",
		Format:  "clash_yaml",
		Globs:   []string{"*.yaml", "*.yml"},
	},
	{
		AppName: "FlClash",
		RelDir:  "Library/Application Support/com.follow.clash/profiles",
		Format:  "clash_yaml",
		Globs:   []string{"*.yaml", "*.yml"},
	},
	{
		AppName: "ClashX Meta",
		RelDir:  ".config/clash.meta",
		Format:  "clash_yaml",
		Globs:   []string{"*.yaml", "*.yml"},
	},
	{
		AppName: "ClashX",
		RelDir:  ".config/clash",
		Format:  "clash_yaml",
		Globs:   []string{"*.yaml", "*.yml"},
	},
	{
		AppName: "Surge Mac",
		RelDir:  "Library/Application Support/com.nssurge.surge-mac",
		Format:  "surge_conf",
		Globs:   []string{"*.conf"},
	},
	{
		AppName: "Hiddify",
		RelDir:  "Library/Application Support/app.hiddify.com",
		Format:  "xray_json",
		Globs:   []string{"*.json", "*.yaml"},
	},
	{
		AppName: "sing-box",
		RelDir:  ".config/sing-box",
		Format:  "xray_json",
		Globs:   []string{"*.json"},
	},
}

// DiscoverLocalClients scans well-known macOS proxy app directories read-only and returns importable profiles.
// Never executes third-party binaries, decrypts private vendor vaults, or modifies source files.
func DiscoverLocalClients(homeDir string) []types.LocalClientSource {
	if homeDir == "" {
		var err error
		homeDir, err = os.UserHomeDir()
		if err != nil {
			return []types.LocalClientSource{}
		}
	}

	var found []types.LocalClientSource

	// 1. Check Happ (macOS App Group container plist holding live Xray JSON config)
	if src, ok := inspectHappMacOS(homeDir); ok {
		found = append(found, src)
	}

	// 2. Scan Clash / Mihomo / Surge / Hiddify / sing-box profile directories
	for _, cand := range macOSClientCandidates {
		dir := filepath.Join(homeDir, cand.RelDir)
		info, err := os.Stat(dir)
		if err != nil || !info.IsDir() {
			continue
		}
		for _, pattern := range cand.Globs {
			matches, _ := filepath.Glob(filepath.Join(dir, pattern))
			for _, filePath := range matches {
				src, ok := inspectProfileFile(cand.AppName, cand.Format, filePath)
				if ok {
					found = append(found, src)
				}
			}
		}
	}
	return found
}

// ImportLocalSource reads a discovered local profile file and returns sanitized nodes + ImportAudit.
func ImportLocalSource(src types.LocalClientSource) ([]types.ProxyNode, types.ImportAudit, error) {
	if src.Encrypted {
		return nil, types.ImportAudit{Source: src.AppName}, fmt.Errorf("%s profile is encrypted (%s): export plain YAML or paste subscription URL", src.AppName, src.Warning)
	}
	if src.Format == "happ_plist" {
		cfgJSON, err := readHappConnectedJSON(src.ConfigPath)
		if err != nil {
			return nil, types.ImportAudit{Source: src.AppName}, err
		}
		return proxy.ParseInputWithAudit(cfgJSON, src.AppName)
	}
	raw, err := os.ReadFile(src.ConfigPath)
	if err != nil {
		return nil, types.ImportAudit{Source: src.AppName}, fmt.Errorf("read %s profile: %w", src.AppName, err)
	}
	return proxy.ParseInputWithAudit(string(raw), src.AppName)
}

func inspectHappMacOS(homeDir string) (types.LocalClientSource, bool) {
	plistPath := filepath.Join(homeDir, "Library", "Group Containers", "group.su.ffg.happ", "Library", "Preferences", "group.su.ffg.happ.plist")
	cfgJSON, err := readHappConnectedJSON(plistPath)
	if err != nil || cfgJSON == "" {
		return types.LocalClientSource{}, false
	}
	nodes, _, err := proxy.ParseInputWithAudit(cfgJSON, "Happ")
	if err != nil || len(nodes) == 0 {
		return types.LocalClientSource{}, false
	}
	profileLabel := "Active Happ Profile"
	if nodes[0].Name != "" {
		profileLabel = nodes[0].Name
	}
	return types.LocalClientSource{
		ID:             shortPathID(plistPath),
		AppName:        "Happ",
		ProfileName:    profileLabel,
		ConfigPath:     plistPath,
		Format:         "happ_plist",
		EstimatedNodes: len(nodes),
	}, true
}

func readHappConnectedJSON(plistPath string) (string, error) {
	if runtime.GOOS != "darwin" {
		return "", fmt.Errorf("Happ plist discovery requires macOS")
	}
	st, err := os.Stat(plistPath)
	if err != nil || st.IsDir() || st.Size() == 0 {
		return "", fmt.Errorf("Happ preferences plist not found")
	}
	// Use -extract raw so Date/Data keys elsewhere in the plist never cause plutil JSON conversion errors.
	out, err := exec.Command("/usr/bin/plutil", "-extract", "connectedConfigJson", "raw", "-o", "-", plistPath).Output()
	if err != nil {
		return "", fmt.Errorf("extract Happ connectedConfigJson: %w", err)
	}
	rawCfg := strings.TrimSpace(string(out))
	if rawCfg == "" || !strings.HasPrefix(rawCfg, "{") {
		return "", fmt.Errorf("Happ has no active connected profile")
	}
	return rawCfg, nil
}

func inspectProfileFile(appName, format, filePath string) (types.LocalClientSource, bool) {
	st, err := os.Stat(filePath)
	if err != nil || st.IsDir() || st.Size() == 0 || st.Size() > 8<<20 {
		return types.LocalClientSource{}, false
	}
	raw, err := os.ReadFile(filePath)
	if err != nil {
		return types.LocalClientSource{}, false
	}
	text := string(raw)
	base := filepath.Base(filePath)
	if strings.EqualFold(base, "profiles.yaml") || strings.EqualFold(base, "verge.yaml") || strings.EqualFold(base, "config.yaml") && !strings.Contains(text, "proxies:") && !strings.Contains(text, "[Proxy]") {
		// Skip client metadata files that don't carry actual proxy entries
		if !strings.HasPrefix(text, "age-encryption.org/") && !strings.HasPrefix(text, "FLEN") {
			return types.LocalClientSource{}, false
		}
	}

	id := shortPathID(filePath)
	if strings.HasPrefix(text, "age-encryption.org/") || strings.HasPrefix(text, "FLEN") {
		return types.LocalClientSource{
			ID:          id,
			AppName:     appName,
			ProfileName: base,
			ConfigPath:  filePath,
			Format:      "encrypted",
			Encrypted:   true,
			Warning:     "Encrypted vendor config (age/FLEN) — export plain Clash/Mihomo YAML from the original client.",
		}, true
	}

	nodes, _, err := proxy.ParseInputWithAudit(text, appName)
	if err != nil || len(nodes) == 0 {
		return types.LocalClientSource{}, false
	}

	return types.LocalClientSource{
		ID:             id,
		AppName:        appName,
		ProfileName:    base,
		ConfigPath:     filePath,
		Format:         format,
		EstimatedNodes: len(nodes),
	}, true
}

func shortPathID(p string) string {
	sum := sha256.Sum256([]byte(p))
	return "src-" + hex.EncodeToString(sum[:5])
}
