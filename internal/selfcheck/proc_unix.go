//go:build !windows

package selfcheck

import "syscall"

func isProcessAlive(pid int) bool {
	return pid > 0 && syscall.Kill(pid, 0) == nil
}
