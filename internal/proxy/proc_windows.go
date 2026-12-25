//go:build windows

package proxy

import (
	"os"
	"os/exec"
)

func detachCmd(_ *exec.Cmd) {}

func stopXrayPID(pid int) {
	if pid <= 1 {
		return
	}
	if p, err := os.FindProcess(pid); err == nil {
		_ = p.Kill()
	}
}
