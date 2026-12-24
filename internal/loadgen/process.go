package loadgen

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"syscall"
	"time"
)

// Installation is a set of gateway processes on this machine.
type Installation struct {
	Program    string // the action-firewall binary
	Migrations string
	Dir        string // of Setup.Write; the logs go there, too
	Setup      Setup
	DSN        string

	running []*Process
}

// Process is one gateway.
type Process struct {
	URL     string
	LogPath string
	cmd     *exec.Cmd
	exited  chan struct{}
}

func (in *Installation) command(extra []string, args ...string) *exec.Cmd {
	cmd := exec.Command(in.Program, args...)
	// Settings of the caller would change what is tested.
	env := slices.DeleteFunc(os.Environ(), func(v string) bool { return strings.HasPrefix(v, "ACTION_FIREWALL_") || strings.HasPrefix(v, "PORT=") })
	env = append(env, in.Setup.Env(filepath.Join(in.Dir, "actions"))...)
	cmd.Env = append(append(env, "ACTION_FIREWALL_MYSQL_DSN="+in.DSN), extra...)
	return cmd
}

// Do runs a command of the gateway, such as migrate or audit verify.
func (in *Installation) Do(args ...string) (string, error) {
	out, err := in.command(nil, args...).CombinedOutput()
	if err != nil {
		return string(out), fmt.Errorf("action-firewall %s: %w: %s", strings.Join(args, " "), err, strings.TrimSpace(string(out)))
	}
	return string(out), nil
}

func (in *Installation) Migrate() error {
	_, err := in.Do("migrate", "-migrations", in.Migrations)
	return err
}

// Start runs serve and waits until it is ready.
func (in *Installation) Start(ctx context.Context, role string, settings ...string) (*Process, error) {
	log, err := os.CreateTemp(in.Dir, role+"-*.log")
	if err != nil {
		return nil, err
	}
	defer log.Close()
	p := &Process{cmd: in.command(settings, "serve", "-role", role, "-addr", "127.0.0.1:0"), LogPath: log.Name(), exited: make(chan struct{})}
	p.cmd.Stdout, p.cmd.Stderr = log, log
	if err := p.cmd.Start(); err != nil {
		return nil, err
	}
	go func() {
		defer close(p.exited)
		_ = p.cmd.Wait()
	}()
	in.running = append(in.running, p)
	ctx, cancel := context.WithTimeout(ctx, time.Minute)
	defer cancel()
	for {
		if p.URL == "" {
			if line := p.logged("listening on "); line != "" {
				_, rest, _ := strings.Cut(line, "listening on ")
				address, _, _ := strings.Cut(rest, " ")
				p.URL = "http://" + address
			}
		} else if res, err := http.Get(p.URL + "/readyz"); err == nil {
			_ = res.Body.Close()
			if res.StatusCode == http.StatusOK {
				return p, nil
			}
		}
		select {
		case <-p.exited:
			return nil, fmt.Errorf("the %s process has ended: %s", role, p.lastLine())
		case <-ctx.Done():
			return nil, fmt.Errorf("the %s process is not ready, see %s", role, p.LogPath)
		case <-time.After(50 * time.Millisecond):
		}
	}
}

// logged returns the first line of the log with a text.
func (p *Process) logged(text string) string {
	f, err := os.Open(p.LogPath)
	if err != nil {
		return ""
	}
	defer f.Close()
	for lines := bufio.NewScanner(f); lines.Scan(); {
		if strings.Contains(lines.Text(), text) {
			return lines.Text()
		}
	}
	return ""
}

func (p *Process) lastLine() string {
	raw, _ := os.ReadFile(p.LogPath)
	lines := strings.Split(strings.TrimSpace(string(raw)), "\n")
	return lines[len(lines)-1]
}

// Kill ends the process like the loss of its host.
func (p *Process) Kill() {
	_ = p.cmd.Process.Kill()
	<-p.exited
}

// Stop lets the process finish what it does.
func (p *Process) Stop() error {
	if runtime.GOOS == "windows" { // which has no signal for that
		p.Kill()
		return nil
	}
	_ = p.cmd.Process.Signal(syscall.SIGTERM)
	select {
	case <-p.exited:
		return nil
	case <-time.After(100 * time.Second):
		p.Kill()
		return errors.New("the process did not stop and was killed")
	}
}

// StopAll stops what still runs.
func (in *Installation) StopAll() error {
	errs := make([]error, len(in.running))
	var all sync.WaitGroup
	for i, p := range in.running {
		all.Go(func() { errs[i] = p.Stop() })
	}
	all.Wait()
	in.running = nil
	return errors.Join(errs...)
}
