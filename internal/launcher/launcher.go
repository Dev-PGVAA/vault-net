package launcher

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"

	"vaultnet/internal/types"
)

// BrowserCandidate represents an installed Chromium-family browser on macOS.
type BrowserCandidate struct {
	Name string `json:"name"`
	Path string `json:"path"`
}

// DetectBrowsers locates Chromium-based browsers on macOS that support isolated proxy & WebRTC flags.
func macAppSearchDirs() []string {
	home, _ := os.UserHomeDir()
	roots := []string{"/Applications"}
	if home != "" {
		roots = append(roots, filepath.Join(home, "Applications"))
	}
	out := make([]string, 0, len(roots)*4)
	seen := make(map[string]bool)
	var addDir func(dir string, depth int)
	addDir = func(dir string, depth int) {
		if seen[dir] {
			return
		}
		seen[dir] = true
		out = append(out, dir)
		if depth >= 2 {
			return
		}
		entries, err := os.ReadDir(dir)
		if err != nil {
			return
		}
		for _, ent := range entries {
			name := ent.Name()
			if !ent.IsDir() || strings.HasPrefix(name, ".") {
				continue
			}
			low := strings.ToLower(name)
			if strings.HasSuffix(low, ".app") || strings.HasSuffix(low, ".localized") {
				continue
			}
			addDir(filepath.Join(dir, name), depth+1)
		}
	}
	for _, r := range roots {
		addDir(r, 0)
	}
	return out
}

func DetectBrowsers() []BrowserCandidate {
	switch runtime.GOOS {
	case "linux":
		return detectLinuxBrowsers()
	case "windows":
		return detectWindowsBrowsers()
	case "darwin":
		return detectMacBrowsers()
	default:
		return nil
	}
}

func detectMacBrowsers() []BrowserCandidate {
	apps := []struct {
		AppName string
		BinName string
	}{
		{"Google Chrome", "Google Chrome"},
		{"Brave Browser", "Brave Browser"},
		{"Chromium", "Chromium"},
		{"Microsoft Edge", "Microsoft Edge"},
		{"Arc", "Arc"},
	}
	dirs := macAppSearchDirs()

	var found []BrowserCandidate
	for _, a := range apps {
		for _, d := range dirs {
			p := filepath.Join(d, a.AppName+".app", "Contents", "MacOS", a.BinName)
			if st, err := os.Stat(p); err == nil && !st.IsDir() {
				found = append(found, BrowserCandidate{Name: a.AppName, Path: p})
				break
			}
		}
	}
	return found
}

func detectLinuxBrowsers() []BrowserCandidate {
	candidates := []struct {
		Name string
		Bins []string
	}{
		{"Google Chrome", []string{"google-chrome", "google-chrome-stable"}},
		{"Brave Browser", []string{"brave-browser", "brave"}},
		{"Chromium", []string{"chromium", "chromium-browser"}},
		{"Microsoft Edge", []string{"microsoft-edge", "microsoft-edge-stable"}},
	}
	var found []BrowserCandidate
	for _, c := range candidates {
		for _, bin := range c.Bins {
			if p, err := exec.LookPath(bin); err == nil && p != "" {
				found = append(found, BrowserCandidate{Name: c.Name, Path: p})
				break
			}
		}
	}
	return found
}

func detectWindowsBrowsers() []BrowserCandidate {
	roots := []string{}
	for _, envKey := range []string{"ProgramFiles", "ProgramFiles(x86)", "LocalAppData"} {
		if v := strings.TrimSpace(os.Getenv(envKey)); v != "" {
			roots = append(roots, v)
		}
	}
	candidates := []struct {
		Name string
		Rel  string
	}{
		{"Google Chrome", filepath.Join("Google", "Chrome", "Application", "chrome.exe")},
		{"Brave Browser", filepath.Join("BraveSoftware", "Brave-Browser", "Application", "brave.exe")},
		{"Microsoft Edge", filepath.Join("Microsoft", "Edge", "Application", "msedge.exe")},
		{"Chromium", filepath.Join("Chromium", "Application", "chrome.exe")},
	}
	var found []BrowserCandidate
	for _, c := range candidates {
		for _, root := range roots {
			p := filepath.Join(root, c.Rel)
			if st, err := os.Stat(p); err == nil && !st.IsDir() {
				found = append(found, BrowserCandidate{Name: c.Name, Path: p})
				break
			}
		}
	}
	return found
}

// BuildVaultEnv constructs a clean, leak-free environment for CLI agents, terminals, and Chromium inside a Safebox.
// Ambient host *_PROXY variables are stripped so nothing accidentally routes through a host VPN proxy.
func BuildVaultEnv(baseEnv []string, vault types.VaultConfig, selfBinary string) []string {
	strip := map[string]bool{
		"HTTP_PROXY": true, "HTTPS_PROXY": true, "ALL_PROXY": true, "NO_PROXY": true,
		"http_proxy": true, "https_proxy": true, "all_proxy": true, "no_proxy": true,
		"TZ": true, "LANG": true, "LC_ALL": true, "BROWSER": true,
	}

	out := make([]string, 0, len(baseEnv)+12)
	for _, kv := range baseEnv {
		k, _, ok := strings.Cut(kv, "=")
		if !ok || strip[k] {
			continue
		}
		out = append(out, kv)
	}

	proxyAddr := fmt.Sprintf("127.0.0.1:%d", vault.ListenPort)
	socksURL := "socks5h://" + proxyAddr
	httpURL := "http://" + proxyAddr

	out = append(out,
		"ALL_PROXY="+socksURL,
		"all_proxy="+socksURL,
		"HTTP_PROXY="+httpURL,
		"http_proxy="+httpURL,
		"HTTPS_PROXY="+httpURL,
		"https_proxy="+httpURL,
		"NO_PROXY=127.0.0.1,localhost",
		"no_proxy=127.0.0.1,localhost",
		"VAULTNET_VAULT_ID="+vault.ID,
		"VAULTNET_VAULT_NAME="+vault.Name,
	)

	if vault.Timezone != "" {
		out = append(out, "TZ="+vault.Timezone)
	}
	if vault.Locale != "" {
		out = append(out, "LANG="+vault.Locale, "LC_ALL="+vault.Locale)
	}
	if vault.ClaudeConfigDir != "" {
		out = append(out, "CLAUDE_CONFIG_DIR="+vault.ClaudeConfigDir)
	}
	if selfBinary != "" {
		// OAuth interception: claude login / gh auth / CLI tools open inside this Safebox browser!
		out = append(out, fmt.Sprintf("BROWSER=%s open --vault=%s", selfBinary, vault.ID))
	}
	return out
}

// BuildBrowserArgs returns hardened Chromium launch flags pinned to the Safebox EgressGate.
func BuildBrowserArgs(vault types.VaultConfig, initialURL string) []string {
	profileDir := vault.ProfileDir
	if profileDir == "" {
		home, _ := os.UserHomeDir()
		profileDir = filepath.Join(home, ".config", "vaultnet", "profiles", vault.ID)
	}

	args := []string{
		"--user-data-dir=" + profileDir,
		fmt.Sprintf("--proxy-server=socks5://127.0.0.1:%d", vault.ListenPort),
		"--host-resolver-rules=MAP * ~NOTFOUND , EXCLUDE 127.0.0.1",
		"--disable-quic",
		"--force-webrtc-ip-handling-policy=disable_non_proxied_udp",
		"--no-first-run",
		"--no-default-browser-check",
		"--disable-sync",
		"--disable-background-networking",
		"--disable-component-update",
	}
	if initialURL != "" {
		args = append(args, initialURL)
	}
	return args
}

// LaunchBrowser starts an isolated Chromium browser bound to the Safebox EgressGate.
func LaunchBrowser(vault types.VaultConfig, browserPath, initialURL, selfBinary string) (int, error) {
	if browserPath == "" {
		cands := DetectBrowsers()
		if len(cands) == 0 {
			return 0, fmt.Errorf("no Chromium-based browser found (install Google Chrome, Brave, Chromium, or Microsoft Edge)")
		}
		browserPath = cands[0].Path
	}
	if vault.ProfileDir != "" {
		if err := os.MkdirAll(vault.ProfileDir, 0o700); err != nil {
			return 0, fmt.Errorf("create browser profile dir: %w", err)
		}
	}

	args := BuildBrowserArgs(vault, initialURL)
	cmd := exec.Command(browserPath, args...)
	cmd.Env = BuildVaultEnv(os.Environ(), vault, selfBinary)
	if err := cmd.Start(); err != nil {
		return 0, fmt.Errorf("launch browser: %w", err)
	}
	return cmd.Process.Pid, nil
}

// LaunchTerminal opens a new macOS Terminal window pre-loaded with Safebox proxy, TZ, and OAuth BROWSER hook.
func LaunchTerminal(vault types.VaultConfig, selfBinary string) error {
	if runtime.GOOS != "darwin" {
		return fmt.Errorf("terminal launcher currently supports macOS only")
	}
	shellLine := BuildShellInitCommand(vault, selfBinary)
	appleScript := fmt.Sprintf(`tell application "Terminal"
	activate
	do script %q
end tell`, shellLine)
	cmd := exec.Command("osascript", "-e", appleScript)
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("open Terminal: %v: %s", err, strings.TrimSpace(string(out)))
	}
	return nil
}

// BuildShellInitCommand generates a safe single-line zsh export snippet for entering a Safebox shell.
func BuildShellInitCommand(vault types.VaultConfig, selfBinary string) string {
	parts := []string{
		"unset HTTP_PROXY HTTPS_PROXY ALL_PROXY NO_PROXY http_proxy https_proxy all_proxy no_proxy",
		fmt.Sprintf("export ALL_PROXY=socks5h://127.0.0.1:%d", vault.ListenPort),
		fmt.Sprintf("export HTTP_PROXY=http://127.0.0.1:%d", vault.ListenPort),
		fmt.Sprintf("export HTTPS_PROXY=http://127.0.0.1:%d", vault.ListenPort),
		"export NO_PROXY=127.0.0.1,localhost",
	}
	if vault.Timezone != "" {
		parts = append(parts, fmt.Sprintf("export TZ=%q", vault.Timezone))
	}
	if vault.Locale != "" {
		parts = append(parts, fmt.Sprintf("export LANG=%q LC_ALL=%q", vault.Locale, vault.Locale))
	}
	if vault.ClaudeConfigDir != "" {
		parts = append(parts, fmt.Sprintf("export CLAUDE_CONFIG_DIR=%q", vault.ClaudeConfigDir))
	}
	if selfBinary != "" {
		parts = append(parts, fmt.Sprintf("export BROWSER=%q", fmt.Sprintf("%s open --vault=%s", selfBinary, vault.ID)))
	}
	parts = append(parts, fmt.Sprintf("echo 'VaultNet Safebox [%s] active via 127.0.0.1:%d (TZ=%s)'", vault.Name, vault.ListenPort, vault.Timezone))
	return strings.Join(parts, "; ")
}

// DesktopAppCandidate represents an installed AI IDE or desktop client on macOS.
type DesktopAppCandidate struct {
	ID   string `json:"id"`
	Name string `json:"name"`
	Path string `json:"path"`
}

// DetectDesktopApps locates installed macOS AI IDEs and desktop apps (Cursor, Windsurf, Claude, Antigravity, ChatGPT, VS Code).
func DetectDesktopApps() []DesktopAppCandidate {
	apps := []struct {
		ID      string
		AppName string
		BinName string
	}{
		{"cursor", "Cursor", "Cursor"},
		{"windsurf", "Windsurf", "Windsurf"},
		{"claude", "Claude", "Claude"},
		{"antigravity", "Antigravity", "Antigravity"},
		{"t3code", "T3 Code", "T3 Code"},
		{"t3code", "T3 Code (Beta)", "T3 Code (Beta)"},
		{"chatgpt", "ChatGPT", "ChatGPT"},
		{"vscode", "Visual Studio Code", "Electron"},
	}
	dirs := macAppSearchDirs()

	var found []DesktopAppCandidate
	seenID := make(map[string]bool)
	for _, a := range apps {
		if seenID[a.ID] {
			continue
		}
		for _, d := range dirs {
			p := filepath.Join(d, a.AppName+".app", "Contents", "MacOS", a.BinName)
			if st, err := os.Stat(p); err == nil && !st.IsDir() {
				found = append(found, DesktopAppCandidate{ID: a.ID, Name: a.AppName, Path: p})
				seenID[a.ID] = true
				break
			}
		}
	}
	return found
}

// LaunchDesktopApp launches an Electron/macOS desktop app (e.g. Cursor, Claude Desktop, Windsurf, Antigravity)
// routed strictly through the Safebox EgressGate with isolated user-data-dir, TZ, and OAuth interceptor.
func LaunchDesktopApp(vault types.VaultConfig, appIDOrPath, selfBinary string) (int, error) {
	binPath := appIDOrPath
	appSlug := "app"
	for _, cand := range DetectDesktopApps() {
		if cand.ID == appIDOrPath || cand.Path == appIDOrPath || strings.EqualFold(cand.Name, appIDOrPath) {
			binPath = cand.Path
			appSlug = cand.ID
			break
		}
	}
	if _, err := os.Stat(binPath); err != nil {
		return 0, fmt.Errorf("desktop app %q not found on this Mac", appIDOrPath)
	}
	appDataDir := filepath.Join(vault.ProfileDir+"-"+appSlug)
	_ = os.MkdirAll(appDataDir, 0o700)

	args := []string{
		"--user-data-dir=" + appDataDir,
		fmt.Sprintf("--proxy-server=socks5://127.0.0.1:%d", vault.ListenPort),
		"--host-resolver-rules=MAP * ~NOTFOUND , EXCLUDE 127.0.0.1",
		"--disable-quic",
		"--force-webrtc-ip-handling-policy=disable_non_proxied_udp",
	}
	cmd := exec.Command(binPath, args...)
	cmd.Env = BuildVaultEnv(os.Environ(), vault, selfBinary)
	if err := cmd.Start(); err != nil {
		return 0, fmt.Errorf("launch %s: %w", appSlug, err)
	}
	return cmd.Process.Pid, nil
}

// RunCommandInVault executes a CLI command (e.g. claude, codex, curl) interactively inside the Safebox environment.
func RunCommandInVault(vault types.VaultConfig, accountConfigDir, selfBinary string, cmdArgs []string) error {
	if len(cmdArgs) == 0 {
		return fmt.Errorf("command is required")
	}
	v := vault
	if accountConfigDir != "" {
		v.ClaudeConfigDir = accountConfigDir
		_ = os.MkdirAll(accountConfigDir, 0o700)
	}
	cmd := exec.Command(cmdArgs[0], cmdArgs[1:]...)
	cmd.Env = BuildVaultEnv(os.Environ(), v, selfBinary)
	cmd.Stdin = os.Stdin
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	return cmd.Run()
}
