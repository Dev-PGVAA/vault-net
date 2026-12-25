package sysctrl

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
)

const launchAgentLabel = "com.vaultnet.app"

func launchAgentPath() (string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(home, "Library", "LaunchAgents", launchAgentLabel+".plist"), nil
}

// IsLaunchAtLoginEnabled reports whether the macOS LaunchAgent plist for VaultNet exists.
func IsLaunchAtLoginEnabled() bool {
	if runtime.GOOS != "darwin" {
		return false
	}
	p, err := launchAgentPath()
	if err != nil {
		return false
	}
	_, err = os.Stat(p)
	return err == nil
}

// SetLaunchAtLogin creates or removes ~/Library/LaunchAgents/com.vaultnet.app.plist on macOS.
func SetLaunchAtLogin(enable bool) error {
	if runtime.GOOS != "darwin" {
		return nil
	}
	p, err := launchAgentPath()
	if err != nil {
		return err
	}
	if !enable {
		if err := os.Remove(p); err != nil && !os.IsNotExist(err) {
			return err
		}
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		return err
	}
	appExec := "/Applications/VaultNet.app/Contents/MacOS/VaultNet"
	if _, err := os.Stat(appExec); err != nil {
		if exe, eErr := os.Executable(); eErr == nil && exe != "" {
			appExec = exe
		}
	}
	plist := fmt.Sprintf(`<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>Label</key>
	<string>%s</string>
	<key>ProgramArguments</key>
	<array>
		<string>%s</string>
	</array>
	<key>RunAtLoad</key>
	<true/>
	<key>LimitLoadToSessionType</key>
	<string>Aqua</string>
</dict>
</plist>
`, launchAgentLabel, appExec)
	return os.WriteFile(p, []byte(plist), 0o644)
}
