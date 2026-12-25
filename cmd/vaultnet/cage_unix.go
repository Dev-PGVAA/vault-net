//go:build !windows

package main

import (
	"os/exec"
	"syscall"
)

func execReplace(cmd *exec.Cmd) error {
	return syscall.Exec(cmd.Path, cmd.Args, cmd.Env)
}
