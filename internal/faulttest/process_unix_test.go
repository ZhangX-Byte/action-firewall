//go:build unix

package faulttest

import (
	"os/exec"
	"syscall"
)

const exeSuffix = ""

func ownGroup(*exec.Cmd) {}

func suspend(pid int) error   { return syscall.Kill(pid, syscall.SIGSTOP) }
func resume(pid int) error    { return syscall.Kill(pid, syscall.SIGCONT) }
func terminate(pid int) error { return syscall.Kill(pid, syscall.SIGTERM) }
