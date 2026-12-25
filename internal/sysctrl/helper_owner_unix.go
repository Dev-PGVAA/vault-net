//go:build !windows

package sysctrl

import (
	"os"
	"syscall"
)

func isRootOwnedHelper(st os.FileInfo) bool {
	if statT, ok := st.Sys().(*syscall.Stat_t); ok {
		return statT.Uid == 0 && (st.Mode().Perm()&0o022) == 0
	}
	return true
}
