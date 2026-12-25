//go:build !windows

package proxy

import (
	"os/exec"
	"strconv"
	"strings"
	"syscall"
	"time"
)

func detachCmd(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
}

func stopXrayPID(pid int) {
	if pid <= 1 {
		return
	}
	out, cErr := exec.Command("/bin/ps", "-p", strconv.Itoa(pid), "-o", "comm=").Output()
	if cErr == nil && strings.Contains(strings.ToLower(string(out)), "xray") {
		_ = syscall.Kill(pid, syscall.SIGTERM)
		for i := 0; i < 8; i++ {
			time.Sleep(40 * time.Millisecond)
			if syscall.Kill(pid, 0) != nil {
				break
			}
		}
		if syscall.Kill(pid, 0) == nil {
			_ = syscall.Kill(pid, syscall.SIGKILL)
			time.Sleep(40 * time.Millisecond)
		}
	}
}
