package sysctrl

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

// App timezone override.
//
// macOS GUI apps inherit their environment from the per-user launchd domain.
// Setting TZ there makes every app launched afterwards (Chrome, Safari, Firefox,
// Electron apps, ...) report the VPN exit region's timezone to JS/ICU, while the
// system timezone (/etc/localtime) — and therefore the menu bar clock and already
// running apps — stays untouched. No root required.
//
// A marker file records that VaultNet owns the override so we never clobber a TZ
// the user set themselves, and so a crash can be cleaned up on next start.

const appTZMarker = "app-tz.override"

func launchctlTZ() string {
	out, err := exec.Command("launchctl", "getenv", "TZ").Output()
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(out))
}

// CurrentAppTimezone returns the TZ new GUI apps will inherit ("" = system timezone).
func CurrentAppTimezone() string {
	if runtime.GOOS != "darwin" {
		return ""
	}
	return launchctlTZ()
}

// ApplyAppTimezone points newly launched apps at tz. It is a no-op if the user
// already set their own TZ in launchd.
func ApplyAppTimezone(dataDir, tz string) error {
	if runtime.GOOS != "darwin" || tz == "" {
		return nil
	}
	if _, err := time.LoadLocation(tz); err != nil {
		return err
	}
	marker := filepath.Join(dataDir, appTZMarker)
	cur := launchctlTZ()
	if cur != "" {
		if _, err := os.Stat(marker); err != nil {
			return nil // user-owned TZ; leave it alone
		}
		if cur == tz {
			return nil
		}
	}
	if err := exec.Command("launchctl", "setenv", "TZ", tz).Run(); err != nil {
		return err
	}
	return os.WriteFile(marker, []byte(tz+"\n"), 0o600)
}

// ClearAppTimezone removes the override if (and only if) VaultNet set it.
func ClearAppTimezone(dataDir string) {
	if runtime.GOOS != "darwin" {
		return
	}
	marker := filepath.Join(dataDir, appTZMarker)
	raw, err := os.ReadFile(marker)
	if err != nil {
		return
	}
	if cur := launchctlTZ(); cur == "" || cur == strings.TrimSpace(string(raw)) {
		_ = exec.Command("launchctl", "unsetenv", "TZ").Run()
	}
	_ = os.Remove(marker)
}
