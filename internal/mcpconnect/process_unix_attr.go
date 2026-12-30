//go:build unix && !linux

package mcpconnect

import "syscall"

func managedChildSysProcAttr() *syscall.SysProcAttr {
	return &syscall.SysProcAttr{
		Setpgid: true,
	}
}
