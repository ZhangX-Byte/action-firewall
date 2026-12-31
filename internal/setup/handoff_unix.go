//go:build unix

package setup

import "syscall"

// A path replaced after Lstat must not follow a link or wait for a FIFO writer.
const handoffReadFlags = syscall.O_NOFOLLOW | syscall.O_NONBLOCK
