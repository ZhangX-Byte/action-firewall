//go:build unix

package mcpconnect

import (
	"context"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strconv"
	"sync"
	"syscall"
	"time"
)

const (
	defaultStdioGraceDuration = 400 * time.Millisecond
	defaultStdioTermDuration  = 500 * time.Millisecond
	defaultStdioKillDuration  = 1500 * time.Millisecond
)

// managedStdioProcess owns the complete OS lifecycle of a stdio MCP child
// process and its isolated process group (macOS/Linux), including graded
// EOF -> SIGTERM(-pgid) -> SIGKILL(-pgid) teardown, single-Wait reaping,
// and an independent pipe-backed parent-death supervisor for SIGKILL recovery.
type managedStdioProcess struct {
	cmd          *exec.Cmd
	pid          int
	pgid         int
	stdinW       *os.File
	stdoutR      *os.File
	grace        time.Duration
	termGrace    time.Duration
	killGrace    time.Duration
	waitDone     chan struct{}
	waitErr      error
	reaperCmd    *exec.Cmd
	reaperW      *os.File
	reaperDone   chan struct{}
	stopCtxWatch chan struct{}
	closeOnce    sync.Once
}

var reaperExecutableFunc = os.Executable

func startManagedStdio(ctx context.Context, command string, args, env []string, grace time.Duration) (*managedStdioProcess, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if grace <= 0 {
		grace = defaultStdioGraceDuration
	}

	stdinR, stdinW, err := os.Pipe()
	if err != nil {
		return nil, fmt.Errorf("create stdio stdin pipe: %w", err)
	}
	stdoutR, stdoutW, err := os.Pipe()
	if err != nil {
		_ = stdinR.Close()
		_ = stdinW.Close()
		return nil, fmt.Errorf("create stdio stdout pipe: %w", err)
	}
	devNull, err := os.OpenFile(os.DevNull, os.O_WRONLY, 0)
	if err != nil {
		_ = stdinR.Close()
		_ = stdinW.Close()
		_ = stdoutR.Close()
		_ = stdoutW.Close()
		return nil, fmt.Errorf("open %s: %w", os.DevNull, err)
	}

	// Never invoke a shell and never use exec.CommandContext (which kills only
	// the direct PID and leaves descendants running). We manage the entire
	// process group explicitly below.
	cmd := exec.Command(command, args...)
	cmd.Env = env
	cmd.Stdin = stdinR
	cmd.Stdout = stdoutW
	cmd.Stderr = devNull
	cmd.SysProcAttr = managedChildSysProcAttr()

	if err := cmd.Start(); err != nil {
		_ = stdinR.Close()
		_ = stdinW.Close()
		_ = stdoutR.Close()
		_ = stdoutW.Close()
		_ = devNull.Close()
		return nil, err
	}
	// Close child-side descriptors in parent immediately so EOF and exit
	// detection work reliably even when descendants exist.
	_ = stdinR.Close()
	_ = stdoutW.Close()
	_ = devNull.Close()

	p := &managedStdioProcess{
		cmd:          cmd,
		pid:          cmd.Process.Pid,
		pgid:         cmd.Process.Pid, // Setpgid=true makes child PID == PGID
		stdinW:       stdinW,
		stdoutR:      stdoutR,
		grace:        grace,
		termGrace:    defaultStdioTermDuration,
		killGrace:    defaultStdioKillDuration,
		waitDone:     make(chan struct{}),
		stopCtxWatch: make(chan struct{}),
	}

	// Start exactly one Wait goroutine so the direct child is ALWAYS reaped
	// (preventing zombies and double-Wait races).
	go func() {
		p.waitErr = cmd.Wait()
		close(p.waitDone)
	}()

	// Launch lightweight self-reaper supervising -pgid if this parent process
	// is terminated abruptly (e.g. SIGKILL). Fail closed if supervision cannot
	// be established so we never leave an unsupervised child process tree.
	if err := p.startPGIDReaper(); err != nil {
		_ = p.Close()
		return nil, fmt.Errorf("start stdio process-group supervisor: %w", err)
	}

	// Tear down the full process group if ctx cancels or times out before
	// explicit Close() (e.g. stuck handshake or Ctrl-C / SIGTERM).
	go func() {
		select {
		case <-ctx.Done():
			_ = p.Close()
		case <-p.stopCtxWatch:
		}
	}()

	return p, nil
}

func (p *managedStdioProcess) startPGIDReaper() error {
	exe, err := reaperExecutableFunc()
	if err != nil || exe == "" {
		if err == nil {
			err = fmt.Errorf("empty supervisor executable path")
		}
		return err
	}
	reaperR, reaperW, err := os.Pipe()
	if err != nil {
		return err
	}
	reaperCmd := exec.Command(exe, reaperModeArg)
	reaperCmd.Env = []string{
		reaperModeEnv + "=1",
		reaperPGIDEnv + "=" + strconv.Itoa(p.pgid),
		reaperPPIDEnv + "=" + strconv.Itoa(os.Getpid()),
	}
	reaperCmd.Stdin = nil
	reaperCmd.Stdout = nil
	reaperCmd.Stderr = nil
	reaperCmd.ExtraFiles = []*os.File{reaperR}
	reaperCmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if err := reaperCmd.Start(); err != nil {
		_ = reaperR.Close()
		_ = reaperW.Close()
		return err
	}
	_ = reaperR.Close()
	done := make(chan struct{})
	go func() {
		_ = reaperCmd.Wait()
		close(done)
	}()
	p.reaperCmd = reaperCmd
	p.reaperW = reaperW
	p.reaperDone = done
	return nil
}

func (p *managedStdioProcess) PID() int  { return p.pid }
func (p *managedStdioProcess) PGID() int { return p.pgid }

func (p *managedStdioProcess) Read(b []byte) (int, error)  { return p.stdoutR.Read(b) }
func (p *managedStdioProcess) Write(b []byte) (int, error) { return p.stdinW.Write(b) }

func (p *managedStdioProcess) waitDirectExited(timeout time.Duration) bool {
	select {
	case <-p.waitDone:
		return true
	default:
	}
	if timeout <= 0 {
		return false
	}
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case <-p.waitDone:
		return true
	case <-timer.C:
		return false
	}
}

func (p *managedStdioProcess) directExited() bool {
	select {
	case <-p.waitDone:
		return true
	default:
		return false
	}
}

// Close shuts down the stdio child and its entire process group using graded
// reclamation: close stdin -> brief graceful wait -> SIGTERM(-pgid) ->
// SIGKILL(-pgid), ensuring direct Wait completion and zero orphan descendants.
func (p *managedStdioProcess) Close() error {
	p.closeOnce.Do(func() {
		close(p.stopCtxWatch)

		// 1. Graceful EOF to direct child.
		_ = p.stdinW.Close()
		_ = p.waitDirectExited(p.grace)

		// 2. Even if the direct child exited on EOF, inspect -pgid for
		//    remaining descendants and reclaim them cleanly.
		if !p.directExited() || processGroupAlive(p.pgid) {
			signalProcessGroup(p.pgid, syscall.SIGTERM)
			termDeadline := time.Now().Add(p.termGrace)
			for time.Now().Before(termDeadline) {
				if p.directExited() && !processGroupAlive(p.pgid) {
					break
				}
				time.Sleep(20 * time.Millisecond)
			}
		}

		// 3. Force-kill any unresponsive direct child or remaining descendants.
		if !p.directExited() || processGroupAlive(p.pgid) {
			signalProcessGroup(p.pgid, syscall.SIGKILL)
			killDeadline := time.Now().Add(p.killGrace)
			lastKill := time.Now()
			for time.Now().Before(killDeadline) {
				if p.directExited() && !processGroupAlive(p.pgid) {
					break
				}
				if time.Since(lastKill) >= 100*time.Millisecond {
					signalProcessGroup(p.pgid, syscall.SIGKILL)
					lastKill = time.Now()
				}
				time.Sleep(20 * time.Millisecond)
			}
		}

		// 4. Unblock any concurrent reader on stdout.
		_ = p.stdoutR.Close()

		// 5. Notify the SIGKILL reaper that cleanup succeeded and reap it so
		//    no supervisor process or zombie remains.
		if p.reaperW != nil {
			_, _ = p.reaperW.Write([]byte{reaperCleanAck})
			_ = p.reaperW.Close()
		}
		if p.reaperDone != nil {
			select {
			case <-p.reaperDone:
			case <-time.After(2 * time.Second):
				if p.reaperCmd != nil && p.reaperCmd.Process != nil {
					_ = p.reaperCmd.Process.Kill()
				}
				select {
				case <-p.reaperDone:
				case <-time.After(500 * time.Millisecond):
				}
			}
		}
	})
	return nil
}

// managedStdioReader / Writer wrap managedStdioProcess for mcp.IOTransport.
type managedStdioReader struct{ p *managedStdioProcess }

func (r managedStdioReader) Read(b []byte) (int, error) { return r.p.Read(b) }
func (r managedStdioReader) Close() error               { return r.p.Close() }

type managedStdioWriter struct{ p *managedStdioProcess }

func (w managedStdioWriter) Write(b []byte) (int, error) { return w.p.Write(b) }
func (w managedStdioWriter) Close() error                { return w.p.Close() }

var _ io.ReadCloser = managedStdioReader{}
var _ io.WriteCloser = managedStdioWriter{}
