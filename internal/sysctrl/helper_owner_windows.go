//go:build windows

package sysctrl

import "os"

func isRootOwnedHelper(_ os.FileInfo) bool {
	return false
}
