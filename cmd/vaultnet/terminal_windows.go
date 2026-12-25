//go:build windows

package main

import "os"

func isTerminal(file *os.File) bool {
	if file == nil {
		return false
	}
	fi, err := file.Stat()
	return err == nil && (fi.Mode()&os.ModeCharDevice) != 0
}
