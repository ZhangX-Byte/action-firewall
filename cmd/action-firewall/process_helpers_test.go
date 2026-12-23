package main

import (
	"os"
	"os/exec"
	"runtime"
	"time"
)

// exeName appends the platform's executable suffix so tests can launch the
// binaries they build on Windows as well as on Linux and macOS.
func exeName(name string) string {
	if runtime.GOOS == "windows" {
		return name + ".exe"
	}
	return name
}

// stopProcess asks a test child process to exit and falls back to killing it.
// Windows cannot deliver os.Interrupt to another process, so it kills at once.
func stopProcess(cmd *exec.Cmd) {
	if cmd == nil || cmd.Process == nil {
		return
	}
	if err := cmd.Process.Signal(os.Interrupt); err != nil {
		_ = cmd.Process.Kill()
	}
	done := make(chan struct{})
	go func() {
		_ = cmd.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		_ = cmd.Process.Kill()
		<-done
	}
}
