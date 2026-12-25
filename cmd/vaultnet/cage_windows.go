//go:build windows

package main

import (
	"os"
	"os/exec"
)

func execReplace(cmd *exec.Cmd) error {
	cmd.Stdin = os.Stdin
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	return cmd.Run()
}
