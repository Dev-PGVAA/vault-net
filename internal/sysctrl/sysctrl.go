package sysctrl

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"

	"vaultnet/internal/killswitch"
	"vaultnet/internal/types"
)

const (
	InstalledHelperPath   = "/usr/local/libexec/vaultnet-helper"
	SudoersRulePath       = "/etc/sudoers.d/vaultnet-helper"
	ExpectedHelperVersion = "vaultnet-helper v4"
	LegacyV2HelperVersion = "vaultnet-helper v2"
)

type pfHelperStatus struct {
	Version   string `json:"version"`
	PFActive  bool   `json:"pf_active"`
	Enabled   bool   `json:"enabled"`
	RuleCount int    `json:"rule_count"`
	CIDRCount int    `json:"cidr_count"`
}

// normalizePFStatus adjusts counts if an older v2 helper binary is currently installed in /usr/local/libexec:
// v2 used CombinedOutput() on pfctl, which always included 1 stderr line ("ALTQ related functions disabled")
// in rule_count and 1..2 stderr lines ("ALTQ..." + "pfctl: Table does not exist.") in cidr_count.
func normalizePFStatus(st pfHelperStatus, helperVersion string) (enabled bool, ruleCount, cidrCount int) {
	ver := strings.TrimSpace(st.Version)
	if ver == "" {
		ver = strings.TrimSpace(helperVersion)
	}
	if ver == LegacyV2HelperVersion {
		realRules := st.RuleCount - 1
		if realRules < 0 {
			realRules = 0
		}
		realCIDRs := 0
		if st.CIDRCount > 2 {
			realCIDRs = st.CIDRCount - 1
		}
		return st.PFActive && realRules > 0, realRules, realCIDRs
	}
	return st.Enabled && st.RuleCount > 0, st.RuleCount, st.CIDRCount
}

func countPFRuleLines(raw string) int {
	lines := 0
	for _, l := range strings.Split(raw, "\n") {
		t := strings.TrimSpace(l)
		if t == "" ||
			strings.HasPrefix(t, "#") ||
			strings.HasPrefix(t, "No ALTQ") ||
			strings.HasPrefix(t, "ALTQ related") ||
			strings.HasPrefix(t, "pfctl:") {
			continue
		}
		lines++
	}
	return lines
}

// ResolveHelperPath locates bundled `vaultnet-helper` inside VaultNet.app/Contents/MacOS or ./bin/.
func ResolveHelperPath() string {
	if self, err := os.Executable(); err == nil {
		sameDir := filepath.Join(filepath.Dir(self), "vaultnet-helper")
		if st, err := os.Stat(sameDir); err == nil && !st.IsDir() {
			return sameDir
		}
	}
	if st, err := os.Stat("./bin/vaultnet-helper"); err == nil && !st.IsDir() {
		abs, _ := filepath.Abs("./bin/vaultnet-helper")
		return abs
	}
	return "vaultnet-helper"
}

// InspectRuntime checks live macOS System TUN interface, TUN pidfile, and pf anchor status without sudo prompts.
func InspectRuntime(dataDir string, routing types.RoutingConfig, ks types.KillSwitchConfig) types.SystemRuntime {
	tunName := strings.TrimSpace(routing.TUNInterface)
	if tunName == "" {
		tunName = "utun99"
	}
	rt := types.SystemRuntime{
		TUNInterface: tunName,
		PFCIDRCount:  ks.ProtectedRanges,
	}

	if iface, err := net.InterfaceByName(tunName); err == nil && (iface.Flags&net.FlagUp) != 0 {
		rt.TUNRunning = true
	}
	rt.ConflictingVPN = detectConflictingVPN(tunName)
	pidFile := filepath.Join(dataDir, "run", "system-tun.pid")
	if b, err := os.ReadFile(pidFile); err == nil {
		if pid, err := strconv.Atoi(strings.TrimSpace(string(b))); err == nil && pid > 0 {
			rt.TUNPID = pid
		}
	}

	anchorName := killswitch.NormalizeAnchorName(ks.AnchorName)
	ctx, cancel := context.WithTimeout(context.Background(), 1500*time.Millisecond)
	defer cancel()

	// Query pf kernel status via passwordless root-owned vaultnet-helper (unprivileged /sbin/pfctl cannot read /dev/pf on macOS).
	if stInfo, stErr := os.Stat(InstalledHelperPath); stErr == nil && !stInfo.IsDir() {
		verOut, _ := exec.CommandContext(ctx, InstalledHelperPath, "--version").Output()
		installedVer := strings.TrimSpace(string(verOut))
		if out, err := exec.CommandContext(ctx, "/usr/bin/sudo", "-n", InstalledHelperPath, "pf-status", "--anchor", anchorName).Output(); err == nil {
			var status pfHelperStatus
			if json.Unmarshal(out, &status) == nil {
				enabled, rules, cidrs := normalizePFStatus(status, installedVer)
				rt.PFRuleCount = rules
				if cidrs > 0 {
					rt.PFCIDRCount = cidrs
				}
				if enabled {
					rt.PFEnabled = true
					if !ks.Enabled {
						rt.PFOrphanDetected = true
					}
				}
				return rt
			}
		}
	}

	if os.Geteuid() == 0 {
		if out, err := exec.CommandContext(ctx, "/sbin/pfctl", "-a", anchorName, "-sr").Output(); err == nil {
			lines := countPFRuleLines(string(out))
			rt.PFRuleCount = lines
			if lines > 0 {
				rt.PFEnabled = true
				if !ks.Enabled {
					rt.PFOrphanDetected = true
				}
			}
		}
	}
	return rt
}

// isInstalledHelperCurrent checks that /usr/local/libexec/vaultnet-helper is root-owned, non-writable by others,
// and at the current v2 protocol (or byte-identical to bundledPath).
func isInstalledHelperCurrent(bundledPath string) bool {
	st, err := os.Stat(InstalledHelperPath)
	if err != nil || st.IsDir() {
		return false
	}
	if statT, ok := st.Sys().(*syscall.Stat_t); ok {
		if statT.Uid != 0 || (st.Mode().Perm()&0o022) != 0 {
			return false
		}
	}
	if a, err1 := os.ReadFile(InstalledHelperPath); err1 == nil {
		if b, err2 := os.ReadFile(bundledPath); err2 == nil {
			ha := sha256.Sum256(a)
			hb := sha256.Sum256(b)
			if bytes.Equal(ha[:], hb[:]) {
				return true
			}
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 800*time.Millisecond)
	defer cancel()
	out, err := exec.CommandContext(ctx, InstalledHelperPath, "--version").Output()
	ver := strings.TrimSpace(string(out))
	if err == nil && ver == ExpectedHelperVersion {
		return true
	}
	return false
}

// runPrivilegedHelper executes vaultnet-helper passwordlessly if installed via sudoers;
// on first use (or after helper update), asks for macOS admin authorization ONCE to install
// root-owned /usr/local/libexec/vaultnet-helper + validated /etc/sudoers.d/vaultnet-helper,
// and executes the requested action immediately in the same elevation.
func runPrivilegedHelper(helperArgs ...string) error {
	bundled := ResolveHelperPath()

	// Fast path: passwordless sudo -n on installed, up-to-date root-owned helper
	if isInstalledHelperCurrent(bundled) {
		args := append([]string{"-n", InstalledHelperPath}, helperArgs...)
		cmd := exec.Command("/usr/bin/sudo", args...)
		out, err := cmd.CombinedOutput()
		if err == nil {
			return nil
		}
		// If error is NOT a sudo password/auth failure, return the real helper error directly
		msg := strings.TrimSpace(string(out))
		low := strings.ToLower(msg)
		if !strings.Contains(low, "password is required") && !strings.Contains(low, "not allowed") {
			if msg != "" {
				return fmt.Errorf("%s", msg)
			}
			return err
		}
	}

	// One-time elevated install + execute via macOS native admin prompt
	curUser, err := user.Current()
	if err != nil || curUser.Username == "" {
		return fmt.Errorf("resolve current macOS username: %v", err)
	}
	quotedArgs := make([]string, 0, len(helperArgs))
	for _, a := range helperArgs {
		quotedArgs = append(quotedArgs, shellQuote(a))
	}
	sudoLine := fmt.Sprintf("%s ALL=(root) NOPASSWD: %s", curUser.Username, InstalledHelperPath)

	installAndRun := fmt.Sprintf(
		"mkdir -p /usr/local/libexec && "+
			"install -o root -g wheel -m 0755 %s %s && "+
			"tmpf=$(mktemp /tmp/vaultnet-sudoers.XXXXXX) && "+
			"printf '%%s\\n' %s > \"$tmpf\" && "+
			"chmod 0440 \"$tmpf\" && "+
			"/usr/sbin/visudo -cf \"$tmpf\" >/dev/null && "+
			"mv -f \"$tmpf\" %s && "+
			"chown root:wheel %s && "+
			"%s %s",
		shellQuote(bundled),
		shellQuote(InstalledHelperPath),
		shellQuote(sudoLine),
		shellQuote(SudoersRulePath),
		shellQuote(SudoersRulePath),
		shellQuote(InstalledHelperPath),
		strings.Join(quotedArgs, " "),
	)
	return runWithMacOSAdminPrompt(installAndRun)
}

// EnablePFKillSwitch arms pf via vaultnet-helper (passwordless after 1-time setup).
func EnablePFKillSwitch(anchorName, anchorFile, tunName string) error {
	return EnablePFKillSwitchWithOptions(anchorName, anchorFile, tunName, false)
}

// EnablePFKillSwitchWithOptions arms pf via vaultnet-helper. When autoRollback is true,
// passes --keep=false so vaultnet-helper runs its 2-leg selftest and rolls back if both fail.
func EnablePFKillSwitchWithOptions(anchorName, anchorFile, tunName string, autoRollback bool) error {
	if runtime.GOOS != "darwin" {
		return fmt.Errorf("macOS pf kill switch requires darwin")
	}
	args := []string{"pf-enable", "--anchor", anchorName, "--anchor-file", anchorFile, "--tun", tunName}
	if autoRollback {
		args = append(args, "--keep=false")
	}
	return runPrivilegedHelper(args...)
}

// DisablePFKillSwitch flushes the VaultNet pf anchor cleanly (passwordless after 1-time setup).
func DisablePFKillSwitch(anchorName string) error {
	if runtime.GOOS != "darwin" {
		return fmt.Errorf("macOS pf kill switch requires darwin")
	}
	return runPrivilegedHelper("pf-disable", "--anchor", anchorName)
}

// StartSystemTUN launches sing-box in System TUN mode via vaultnet-helper (passwordless after 1-time setup).
func StartSystemTUN(dataDir, configPath, tunName string) error {
	if runtime.GOOS != "darwin" {
		return fmt.Errorf("System TUN launcher requires macOS")
	}
	sbBin := ""
	for _, candidate := range []string{"/opt/homebrew/bin/sing-box", "/usr/local/bin/sing-box"} {
		if _, stErr := os.Stat(candidate); stErr == nil {
			sbBin = candidate
			break
		}
	}
	if sbBin == "" {
		return fmt.Errorf("sing-box binary not found (install via `brew install sing-box`)")
	}
	runDir := filepath.Join(dataDir, "run")
	_ = os.MkdirAll(runDir, 0o700)
	pidFile := filepath.Join(runDir, "system-tun.pid")
	logFile := filepath.Join(runDir, "system-tun.log")

	if err := runPrivilegedHelper("tun-start", "--config", configPath, "--pid-file", pidFile, "--log-file", logFile, "--sing-box", sbBin); err != nil {
		return err
	}

	deadline := time.Now().Add(4 * time.Second)
	for time.Now().Before(deadline) {
		if iface, err := net.InterfaceByName(tunName); err == nil && (iface.Flags&net.FlagUp) != 0 {
			// Give tun-supervise a brief beat to finish applying macOS DNS override & flushing mDNSResponder.
			time.Sleep(250 * time.Millisecond)
			return nil
		}
		time.Sleep(150 * time.Millisecond)
	}

	logTail := ""
	if b, rErr := os.ReadFile(logFile); rErr == nil {
		logTail = strings.TrimSpace(string(b))
		if len(logTail) > 280 {
			logTail = logTail[len(logTail)-280:]
		}
	}
	if logTail != "" {
		return fmt.Errorf("System TUN %s did not come up: %s", tunName, logTail)
	}
	return fmt.Errorf("System TUN %s did not come up within 4s (check %s)", tunName, logFile)
}

// StopSystemTUN terminates the background System TUN sing-box instance (passwordless after 1-time setup).
func StopSystemTUN(dataDir string) error {
	if runtime.GOOS != "darwin" {
		return fmt.Errorf("System TUN requires macOS")
	}
	pidFile := filepath.Join(dataDir, "run", "system-tun.pid")
	return runPrivilegedHelper("tun-stop", "--pid-file", pidFile)
}

func runWithMacOSAdminPrompt(shCmd string) error {
	escaped := strings.ReplaceAll(shCmd, `\`, `\\`)
	escaped = strings.ReplaceAll(escaped, `"`, `\"`)
	appleScript := fmt.Sprintf(`do shell script "%s" with administrator privileges`, escaped)
	out, err := exec.Command("/usr/bin/osascript", "-e", appleScript).CombinedOutput()
	if err != nil {
		msg := strings.TrimSpace(string(out))
		if strings.Contains(strings.ToLower(msg), "user canceled") {
			return fmt.Errorf("administrator authorization canceled by user")
		}
		return fmt.Errorf("%v: %s", err, msg)
	}
	return nil
}

func shellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

// detectConflictingVPN returns another active utun interface that holds an IPv4 address
// (for example Happ / Clash / WireGuard running simultaneously with VaultNet utun99).
func detectConflictingVPN(ownTUN string) string {
	ifaces, err := net.Interfaces()
	if err != nil {
		return ""
	}
	for _, iface := range ifaces {
		if iface.Name == ownTUN || !strings.HasPrefix(iface.Name, "utun") {
			continue
		}
		if (iface.Flags & net.FlagUp) == 0 {
			continue
		}
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, a := range addrs {
			ipNet, ok := a.(*net.IPNet)
			if !ok {
				continue
			}
			if ip4 := ipNet.IP.To4(); ip4 != nil && !ip4.IsLoopback() && !ip4.IsLinkLocalUnicast() {
				return fmt.Sprintf("%s (%s)", iface.Name, ip4.String())
			}
		}
	}
	return ""
}
