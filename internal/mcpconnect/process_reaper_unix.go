//go:build unix

package mcpconnect

import (
	"errors"
	"io"
	"os"
	"strconv"
	"syscall"
	"time"
)

const (
	reaperModeEnv  = "_AF_INTERNAL_MCP_PGID_REAPER"
	reaperModeArg  = "--af-internal-pgid-reaper"
	reaperPGIDEnv  = "_AF_REAPER_PGID"
	reaperPPIDEnv  = "_AF_REAPER_PPID"
	reaperCleanAck = byte('Q')
)

// init intercepts the internal PGID reaper invocation before main() or
// testing.Main() runs. This allows both the action-firewall CLI binary and
// compiled go test binaries to supervise stdio MCP child process groups so that
// even if the proxy receives SIGKILL, the OS kernel closes the watchdog pipe
// and the supervisor immediately terminates the entire child process group.
func init() {
	if os.Getenv(reaperModeEnv) == "1" && len(os.Args) == 2 && os.Args[1] == reaperModeArg {
		runInternalPGIDReaper()
		os.Exit(0)
	}
}

func runInternalPGIDReaper() {
	pgid, err := strconv.Atoi(os.Getenv(reaperPGIDEnv))
	if err != nil || pgid <= 1 {
		return
	}
	ppid, err := strconv.Atoi(os.Getenv(reaperPPIDEnv))
	if err != nil || ppid <= 1 {
		return
	}
	selfPID := os.Getpid()
	selfPGID := syscall.Getpgrp()
	// Safety invariant: NEVER signal self, own group, PID 1, or negative/zero PGID.
	if pgid == selfPID || pgid == selfPGID || pgid == ppid {
		return
	}

	pipeFile := os.NewFile(3, "af-reaper-pipe")
	if pipeFile == nil {
		return
	}
	defer func() { _ = pipeFile.Close() }()

	fi, err := pipeFile.Stat()
	if err != nil || (fi.Mode()&os.ModeNamedPipe) == 0 {
		return
	}

	var buf [1]byte
	n, err := pipeFile.Read(buf[:])
	if err == nil && n == 1 && buf[0] == reaperCleanAck {
		// Parent cleanly completed shutdown and reaped the process group.
		return
	}
	if err != nil && !errors.Is(err, io.EOF) {
		// Unexpected pipe error; still check whether parent died before reaping.
	}

	// Wait briefly if parent is mid-exit so kernel finishes tearing down parent.
	deadline := time.Now().Add(100 * time.Millisecond)
	for time.Now().Before(deadline) {
		if os.Getppid() == 1 || !processAlive(ppid) {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	reapProcessGroup(pgid, 400*time.Millisecond, 1200*time.Millisecond)
}

func processAlive(pid int) bool {
	if pid <= 1 {
		return false
	}
	err := syscall.Kill(pid, 0)
	return err == nil || errors.Is(err, syscall.EPERM)
}

func processGroupAlive(pgid int) bool {
	if pgid <= 1 {
		return false
	}
	err := syscall.Kill(-pgid, 0)
	return err == nil || errors.Is(err, syscall.EPERM)
}

func signalProcessGroup(pgid int, sig syscall.Signal) {
	if pgid <= 1 {
		return
	}
	_ = syscall.Kill(-pgid, sig)
}

// reapProcessGroup performs graded SIGTERM -> SIGKILL reclamation of an
// isolated process group (-pgid) until no member process remains (ESRCH) or
// the bounded wait expires.
func reapProcessGroup(pgid int, termGrace, killGrace time.Duration) {
	if !processGroupAlive(pgid) {
		return
	}
	signalProcessGroup(pgid, syscall.SIGTERM)
	termDeadline := time.Now().Add(termGrace)
	for time.Now().Before(termDeadline) {
		if !processGroupAlive(pgid) {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	if !processGroupAlive(pgid) {
		return
	}
	signalProcessGroup(pgid, syscall.SIGKILL)
	killDeadline := time.Now().Add(killGrace)
	lastKill := time.Now()
	for time.Now().Before(killDeadline) {
		if !processGroupAlive(pgid) {
			return
		}
		if time.Since(lastKill) >= 100*time.Millisecond {
			signalProcessGroup(pgid, syscall.SIGKILL)
			lastKill = time.Now()
		}
		time.Sleep(20 * time.Millisecond)
	}
}
