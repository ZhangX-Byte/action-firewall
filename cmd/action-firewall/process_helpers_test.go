package main

import (
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"runtime"
	"sync"
	"testing"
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

// startGateway runs "serve" with the environment of the test and waits until it is
// ready. stop ends it before the test does.
func startGateway(t *testing.T, bin string, args ...string) (base string, stop func()) {
	t.Helper()
	addr := fmt.Sprintf("127.0.0.1:%d", freePort(t))
	cmd := exec.Command(bin, append([]string{"serve", "-addr", addr, "-audit", "off"}, args...)...)
	logs := &lockedBuffer{}
	cmd.Stdout, cmd.Stderr = logs, logs
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	stop = sync.OnceFunc(func() { stopProcess(cmd) })
	t.Cleanup(stop)
	for deadline := time.Now().Add(15 * time.Second); ; time.Sleep(50 * time.Millisecond) {
		if res, err := http.Get("http://" + addr + "/readyz"); err == nil {
			_ = res.Body.Close()
			if res.StatusCode == http.StatusOK {
				return "http://" + addr, stop
			}
		}
		if time.Now().After(deadline) {
			t.Fatalf("serve %v is not ready:\n%s", args, logs)
		}
	}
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
