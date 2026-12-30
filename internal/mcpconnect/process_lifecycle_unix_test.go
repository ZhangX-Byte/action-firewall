//go:build unix

package mcpconnect

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/ZhangX-Byte/action-firewall/internal/local"
	"github.com/ZhangX-Byte/action-firewall/internal/mcpexec"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// TestHelperStdioMCPProcess is a self-re-exec helper used by
// TestStdioProcessTreeLifecycle to simulate realistic stdio MCP servers that
// spawn grandchildren, ignore EOF/SIGTERM, fail initialization, or hang.
func TestHelperStdioMCPProcess(t *testing.T) {
	mode := os.Getenv("SYNTH_MCP_HELPER_MODE")
	if mode == "" {
		return
	}
	defer os.Exit(0)

	pidFile := os.Getenv("SYNTH_MCP_PID_FILE")
	switch mode {
	case "grandchild":
		if os.Getenv("SYNTH_MCP_IGNORE_TERM") == "1" {
			ch := make(chan os.Signal, 4)
			signal.Notify(ch, syscall.SIGTERM, syscall.SIGINT)
		}
		time.Sleep(120 * time.Second)
		return
	}

	// Spawn a real grandchild process in the same process group.
	exe, err := os.Executable()
	if err != nil {
		os.Exit(2)
	}
	gc := exec.Command(exe, "-test.run=^TestHelperStdioMCPProcess$")
	gc.Env = append(os.Environ(), "SYNTH_MCP_HELPER_MODE=grandchild")
	if mode == "ignore_eof" {
		gc.Env = append(gc.Env, "SYNTH_MCP_IGNORE_TERM=1")
	}
	gc.Stdin = nil
	gc.Stdout = nil
	gc.Stderr = nil
	if err := gc.Start(); err != nil {
		os.Exit(3)
	}
	info := map[string]int{
		"child_pid":      os.Getpid(),
		"child_ppid":     os.Getppid(),
		"child_pgid":     syscall.Getpgrp(),
		"grandchild_pid": gc.Process.Pid,
	}
	if pidFile != "" {
		b, _ := json.Marshal(info)
		_ = os.WriteFile(pidFile, b, 0o600)
	}

	switch mode {
	case "fail_init":
		_, _ = os.Stdout.WriteString("not-valid-json-handshake\n")
		time.Sleep(30 * time.Second)
		return

	case "hang_init":
		time.Sleep(60 * time.Second)
		return

	case "hang_list":
		// Complete initialize handshake cleanly, then hang indefinitely on initial tools/list!
		sc := bufio.NewScanner(os.Stdin)
		sc.Buffer(make([]byte, 0, 64*1024), 1<<20)
		for sc.Scan() {
			line := bytes.TrimSpace(sc.Bytes())
			var req struct {
				ID     json.RawMessage `json:"id"`
				Method string          `json:"method"`
			}
			if json.Unmarshal(line, &req) != nil {
				continue
			}
			if req.Method == "server/discover" || req.Method == "initialize" {
				_, _ = fmt.Fprintf(os.Stdout, `{"jsonrpc":"2.0","id":%s,"result":{"protocolVersion":"2026-07-28","capabilities":{"tools":{}},"serverInfo":{"name":"hang-list","version":"1.0.0"}}}`+"\n", string(req.ID))
			} else if req.Method == "tools/list" {
				time.Sleep(60 * time.Second)
				return
			}
		}
		time.Sleep(60 * time.Second)
		return

	case "ignore_eof":
		ch := make(chan os.Signal, 4)
		signal.Notify(ch, syscall.SIGTERM, syscall.SIGINT)
		srv := buildSyntheticStdioServer()
		_ = srv.Run(context.Background(), &mcp.StdioTransport{})
		// Deliberately ignore stdin EOF and stay alive until killed!
		time.Sleep(60 * time.Second)
		return

	default: // "normal"
		srv := buildSyntheticStdioServer()
		_ = srv.Run(context.Background(), &mcp.StdioTransport{})
		return
	}
}

func buildSyntheticStdioServer() *mcp.Server {
	srv := mcp.NewServer(&mcp.Implementation{Name: "synthetic-stdio-mcp", Version: "1.0.0"}, nil)
	srv.AddTool(&mcp.Tool{
		Name:        "ping_tool",
		Description: "Synthetic ping tool for process tree testing.",
		InputSchema: map[string]any{"type": "object"},
	}, func(_ context.Context, _ *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		return &mcp.CallToolResult{
			StructuredContent: map[string]any{"ok": true, "pid": os.Getpid()},
			Content:           []mcp.Content{&mcp.TextContent{Text: `{"ok":true}`}},
		}, nil
	})
	return srv
}

type procSnapshot struct {
	PID  int
	PPID int
	PGID int
	Stat string
}

func inspectPID(pid int) (procSnapshot, bool) {
	if pid <= 1 {
		return procSnapshot{}, false
	}
	out, err := exec.Command("ps", "-p", strconv.Itoa(pid), "-o", "pid=,ppid=,pgid=,stat=").Output()
	if err != nil {
		return procSnapshot{}, false
	}
	fields := strings.Fields(strings.TrimSpace(string(out)))
	if len(fields) < 4 {
		return procSnapshot{}, false
	}
	p, _ := strconv.Atoi(fields[0])
	pp, _ := strconv.Atoi(fields[1])
	pg, _ := strconv.Atoi(fields[2])
	return procSnapshot{PID: p, PPID: pp, PGID: pg, Stat: fields[3]}, true
}

func waitForPIDFile(t *testing.T, path string) map[string]int {
	t.Helper()
	deadline := time.Now().Add(8 * time.Second)
	for time.Now().Before(deadline) {
		raw, err := os.ReadFile(path)
		if err == nil && len(bytes.TrimSpace(raw)) > 0 {
			var info map[string]int
			if json.Unmarshal(raw, &info) == nil && info["child_pid"] > 1 && info["grandchild_pid"] > 1 {
				return info
			}
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for helper PID file %s", path)
	return nil
}

func assertReclaimed(t *testing.T, label string, pids ...int) time.Duration {
	t.Helper()
	start := time.Now()
	deadline := start.Add(5 * time.Second)
	for time.Now().Before(deadline) {
		anyAlive := false
		for _, pid := range pids {
			if _, ok := inspectPID(pid); ok {
				anyAlive = true
				break
			}
		}
		if !anyAlive {
			elapsed := time.Since(start)
			t.Logf("[P1-1 %s] reclaimed pids=%v elapsed=%s (0 alive, 0 zombies)", label, pids, elapsed.Round(time.Millisecond))
			return elapsed
		}
		time.Sleep(25 * time.Millisecond)
	}
	var aliveDesc []string
	for _, pid := range pids {
		if snap, ok := inspectPID(pid); ok {
			aliveDesc = append(aliveDesc, fmt.Sprintf("pid=%d ppid=%d pgid=%d stat=%s", snap.PID, snap.PPID, snap.PGID, snap.Stat))
			_ = syscall.Kill(pid, syscall.SIGKILL)
		}
	}
	t.Fatalf("[P1-1 %s] leaked processes after 5s: %s", label, strings.Join(aliveDesc, "; "))
	return 0
}

func setupHelperBinding(t *testing.T, mode, pidFile string) (dataDir, bindingID string, exe string) {
	t.Helper()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	dataDir = t.TempDir()
	st, err := local.Open(dataDir)
	if err != nil {
		t.Fatal(err)
	}
	tool := &mcp.Tool{
		Name:        "ping_tool",
		Description: "Synthetic ping tool for process tree testing.",
		InputSchema: map[string]any{"type": "object"},
	}
	digest, err := mcpexec.ToolContractSHA256(tool)
	if err != nil {
		t.Fatal(err)
	}
	b, err := st.UpsertMCPBinding(local.MCPBinding{
		Client:           "cursor",
		ConfigPath:       filepath.Join(t.TempDir(), "mcp.json"),
		ServerName:       "synth",
		Transport:        "stdio",
		UpstreamCommand:  exe,
		UpstreamArgs:     []string{"-test.run=^TestHelperStdioMCPProcess$"},
		UpstreamEnvNames: []string{"SYNTH_MCP_HELPER_MODE", "SYNTH_MCP_PID_FILE"},
		SelectedTools: []local.MCPToolBinding{
			{Name: "ping_tool", Mode: local.MCPModeObserve, ContractSHA256: digest, ContractVersion: mcpexec.ToolContractVersion},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	return dataDir, b.ID, exe
}

// TestStdioProcessTreeLifecycle verifies P1-1 end-to-end with real child and
// grandchild OS processes across EOF, SIGINT/SIGTERM, SIGKILL, EOF-ignoring
// children, init failure, startup timeout, 20 repeated cycles, and concurrent
// proxy isolation.
func TestStdioProcessTreeLifecycle(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}

	// Note: To spawn `proxy_runner` without colliding with the child's
	// AF_TEST_STDIO_HELPER_MODE env var, launch real proxy via RunProxy in a
	// dedicated subprocess using cmd/action-firewall binary for signal/SIGKILL tests.
	tmpBinDir := t.TempDir()
	afBin := filepath.Join(tmpBinDir, "action-firewall")
	buildCmd := exec.Command("go", "build", "-buildvcs=false", "-o", afBin, "../../cmd/action-firewall")
	if out, err := buildCmd.CombinedOutput(); err != nil {
		t.Fatalf("build action-firewall for P1-1 signal tests: %v\n%s", err, string(out))
	}

	spawnRealProxy := func(t *testing.T, helperMode string) (proxyCmd *exec.Cmd, stdinW io.WriteCloser, session *mcp.ClientSession, pidInfo map[string]int) {
		t.Helper()
		pidFile := filepath.Join(t.TempDir(), "pids.json")
		dataDir, bindingID, _ := setupHelperBinding(t, helperMode, pidFile)
		cmd := exec.Command(afBin, "mcp", "proxy", "--binding", bindingID, "--data-dir", dataDir)
		cmd.Env = append(os.Environ(),
			"SYNTH_MCP_HELPER_MODE="+helperMode,
			"SYNTH_MCP_PID_FILE="+pidFile,
		)
		inR, inW, err := os.Pipe()
		if err != nil {
			t.Fatal(err)
		}
		outR, outW, err := os.Pipe()
		if err != nil {
			t.Fatal(err)
		}
		cmd.Stdin = inR
		cmd.Stdout = outW
		cmd.Stderr = io.Discard
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		_ = inR.Close()
		_ = outW.Close()

		client := mcp.NewClient(&mcp.Implementation{Name: "p1-1-client", Version: "1.0.0"}, nil)
		connCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		sess, err := client.Connect(connCtx, &mcp.IOTransport{Reader: outR, Writer: inW}, nil)
		if err != nil {
			_ = cmd.Process.Kill()
			_, _ = cmd.Process.Wait()
			t.Fatalf("connect to real proxy subprocess (%s): %v", helperMode, err)
		}
		info := waitForPIDFile(t, pidFile)
		childSnap, okC := inspectPID(info["child_pid"])
		gcSnap, okG := inspectPID(info["grandchild_pid"])
		if !okC || !okG {
			t.Fatalf("expected both child (%v) and grandchild (%v) alive before shutdown", okC, okG)
		}
		t.Logf("[P1-1 %s] before shutdown: proxy_pid=%d child=(pid=%d ppid=%d pgid=%d stat=%s) grandchild=(pid=%d ppid=%d pgid=%d stat=%s)",
			helperMode, cmd.Process.Pid,
			childSnap.PID, childSnap.PPID, childSnap.PGID, childSnap.Stat,
			gcSnap.PID, gcSnap.PPID, gcSnap.PGID, gcSnap.Stat)
		return cmd, inW, sess, info
	}

	t.Run("normal_eof_reclaims_child_and_grandchild", func(t *testing.T) {
		cmd, _, sess, info := spawnRealProxy(t, "normal")
		_ = sess.Close()
		_ = cmd.Wait()
		assertReclaimed(t, "normal_eof", info["child_pid"], info["grandchild_pid"])
	})

	t.Run("sigterm_reclaims_child_and_grandchild", func(t *testing.T) {
		cmd, _, sess, info := spawnRealProxy(t, "normal")
		defer func() { _ = sess.Close() }()
		if err := cmd.Process.Signal(syscall.SIGTERM); err != nil {
			t.Fatal(err)
		}
		_ = cmd.Wait()
		assertReclaimed(t, "sigterm", info["child_pid"], info["grandchild_pid"])
	})

	t.Run("sigint_reclaims_child_and_grandchild", func(t *testing.T) {
		cmd, _, sess, info := spawnRealProxy(t, "normal")
		defer func() { _ = sess.Close() }()
		if err := cmd.Process.Signal(syscall.SIGINT); err != nil {
			t.Fatal(err)
		}
		_ = cmd.Wait()
		assertReclaimed(t, "sigint", info["child_pid"], info["grandchild_pid"])
	})

	t.Run("sigkill_proxy_reclaims_child_and_grandchild", func(t *testing.T) {
		cmd, _, sess, info := spawnRealProxy(t, "normal")
		defer func() { _ = sess.Close() }()
		if err := cmd.Process.Kill(); err != nil {
			t.Fatal(err)
		}
		_ = cmd.Wait()
		assertReclaimed(t, "sigkill_normal", info["child_pid"], info["grandchild_pid"])
	})

	t.Run("sigkill_proxy_when_child_ignores_eof_and_sigterm", func(t *testing.T) {
		cmd, _, sess, info := spawnRealProxy(t, "ignore_eof")
		defer func() { _ = sess.Close() }()
		if err := cmd.Process.Kill(); err != nil {
			t.Fatal(err)
		}
		_ = cmd.Wait()
		assertReclaimed(t, "sigkill_ignore_eof", info["child_pid"], info["grandchild_pid"])
	})

	t.Run("init_failure_reclaims_child_and_grandchild", func(t *testing.T) {
		pidFile := filepath.Join(t.TempDir(), "pids-fail-init.json")
		t.Setenv("SYNTH_MCP_HELPER_MODE", "fail_init")
		t.Setenv("SYNTH_MCP_PID_FILE", pidFile)
		_, err := ProbeServer(context.Background(), ProbeOptions{
			Transport:     "stdio",
			Command:       exe,
			Args:          []string{"-test.run=^TestHelperStdioMCPProcess$"},
			AllowEnvNames: []string{"SYNTH_MCP_HELPER_MODE", "SYNTH_MCP_PID_FILE"},
			Timeout:       3 * time.Second,
		})
		if err == nil {
			t.Fatal("expected ProbeServer to fail on malformed handshake")
		}
		info := waitForPIDFile(t, pidFile)
		assertReclaimed(t, "init_failure", info["child_pid"], info["grandchild_pid"])
	})

	t.Run("startup_timeout_reclaims_child_and_grandchild", func(t *testing.T) {
		pidFile := filepath.Join(t.TempDir(), "pids-timeout.json")
		t.Setenv("SYNTH_MCP_HELPER_MODE", "hang_init")
		t.Setenv("SYNTH_MCP_PID_FILE", pidFile)
		_, err := ProbeServer(context.Background(), ProbeOptions{
			Transport:     "stdio",
			Command:       exe,
			Args:          []string{"-test.run=^TestHelperStdioMCPProcess$"},
			AllowEnvNames: []string{"SYNTH_MCP_HELPER_MODE", "SYNTH_MCP_PID_FILE"},
			Timeout:       700 * time.Millisecond,
		})
		if err == nil {
			t.Fatal("expected ProbeServer to fail on startup timeout")
		}
		info := waitForPIDFile(t, pidFile)
		assertReclaimed(t, "startup_timeout", info["child_pid"], info["grandchild_pid"])
	})

	t.Run("20_consecutive_start_close_cycles_zero_leaks", func(t *testing.T) {
		t.Setenv("SYNTH_MCP_HELPER_MODE", "normal")
		allPIDs := make([]int, 0, 40)
		for i := 0; i < 20; i++ {
			pidFile := filepath.Join(t.TempDir(), fmt.Sprintf("pids-%d.json", i))
			t.Setenv("SYNTH_MCP_PID_FILE", pidFile)
			res, err := ProbeServer(context.Background(), ProbeOptions{
				Transport:     "stdio",
				Command:       exe,
				Args:          []string{"-test.run=^TestHelperStdioMCPProcess$"},
				AllowEnvNames: []string{"SYNTH_MCP_HELPER_MODE", "SYNTH_MCP_PID_FILE"},
				Timeout:       5 * time.Second,
			})
			if err != nil || len(res.Tools) != 1 {
				t.Fatalf("cycle %d failed: res=%+v err=%v", i, res, err)
			}
			info := waitForPIDFile(t, pidFile)
			allPIDs = append(allPIDs, info["child_pid"], info["grandchild_pid"])
		}
		assertReclaimed(t, "20_cycles", allPIDs...)
	})

	t.Run("concurrent_proxies_isolated_on_close", func(t *testing.T) {
		cmd1, _, sess1, info1 := spawnRealProxy(t, "normal")
		cmd2, _, sess2, info2 := spawnRealProxy(t, "normal")
		defer func() {
			_ = sess2.Close()
			_ = cmd2.Wait()
			assertReclaimed(t, "concurrent_proxy2", info2["child_pid"], info2["grandchild_pid"])
		}()

		// Kill proxy 1 via SIGKILL and confirm proxy 1's entire tree exits while
		// proxy 2's child, grandchild, and RPC tool calls remain completely intact!
		if err := cmd1.Process.Kill(); err != nil {
			t.Fatal(err)
		}
		_ = cmd1.Wait()
		_ = sess1.Close()
		assertReclaimed(t, "concurrent_proxy1", info1["child_pid"], info1["grandchild_pid"])

		if _, ok := inspectPID(info2["child_pid"]); !ok {
			t.Fatalf("closing proxy 1 killed proxy 2 child pid=%d", info2["child_pid"])
		}
		if _, ok := inspectPID(info2["grandchild_pid"]); !ok {
			t.Fatalf("closing proxy 1 killed proxy 2 grandchild pid=%d", info2["grandchild_pid"])
		}
		callRes, err := sess2.CallTool(context.Background(), &mcp.CallToolParams{
			Name:      "ping_tool",
			Arguments: map[string]any{},
		})
		if err != nil || callRes.IsError {
			t.Fatalf("proxy 2 tool call failed after proxy 1 exit: res=%+v err=%v", callRes, err)
		}
	})

	t.Run("real_cli_proxy_eof_during_startup_handshake_exits_promptly", func(t *testing.T) {
		pidFile := filepath.Join(t.TempDir(), "pids-start-eof.json")
		dataDir, bindingID, _ := setupHelperBinding(t, "hang_init", pidFile)
		cmd := exec.Command(afBin, "mcp", "proxy", "--binding", bindingID, "--data-dir", dataDir)
		cmd.Env = append(os.Environ(),
			"SYNTH_MCP_HELPER_MODE=hang_init",
			"SYNTH_MCP_PID_FILE="+pidFile,
		)
		inR, inW, err := os.Pipe()
		if err != nil {
			t.Fatal(err)
		}
		cmd.Stdin = inR
		cmd.Stdout = io.Discard
		cmd.Stderr = io.Discard
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		_ = inR.Close()

		info := waitForPIDFile(t, pidFile)
		proxyPID := cmd.Process.Pid
		start := time.Now()
		// Close client stdin while upstream is hung inside initialize!
		_ = inW.Close()

		waitCh := make(chan error, 1)
		go func() { waitCh <- cmd.Wait() }()
		select {
		case <-waitCh:
		case <-time.After(4 * time.Second):
			_ = cmd.Process.Kill()
			<-waitCh
			t.Fatalf("real CLI proxy hung >4s after client EOF during startup handshake")
		}
		elapsed := time.Since(start)
		t.Logf("[P2 startup_eof_handshake] proxy_pid=%d exited in %s", proxyPID, elapsed.Round(time.Millisecond))
		assertReclaimed(t, "startup_eof_handshake", proxyPID, info["child_pid"], info["grandchild_pid"])
	})

	t.Run("real_cli_proxy_eof_during_initial_tools_list_exits_promptly", func(t *testing.T) {
		pidFile := filepath.Join(t.TempDir(), "pids-list-eof.json")
		dataDir, bindingID, _ := setupHelperBinding(t, "hang_list", pidFile)
		cmd := exec.Command(afBin, "mcp", "proxy", "--binding", bindingID, "--data-dir", dataDir)
		cmd.Env = append(os.Environ(),
			"SYNTH_MCP_HELPER_MODE=hang_list",
			"SYNTH_MCP_PID_FILE="+pidFile,
		)
		inR, inW, err := os.Pipe()
		if err != nil {
			t.Fatal(err)
		}
		cmd.Stdin = inR
		cmd.Stdout = io.Discard
		cmd.Stderr = io.Discard
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		_ = inR.Close()

		info := waitForPIDFile(t, pidFile)
		proxyPID := cmd.Process.Pid
		// Give upstream a moment to finish initialize and enter tools/list hang.
		time.Sleep(150 * time.Millisecond)
		start := time.Now()
		_ = inW.Close()

		waitCh := make(chan error, 1)
		go func() { waitCh <- cmd.Wait() }()
		select {
		case <-waitCh:
		case <-time.After(4 * time.Second):
			_ = cmd.Process.Kill()
			<-waitCh
			t.Fatalf("real CLI proxy hung >4s after client EOF during initial tools/list")
		}
		elapsed := time.Since(start)
		t.Logf("[P2 startup_eof_list] proxy_pid=%d exited in %s", proxyPID, elapsed.Round(time.Millisecond))
		assertReclaimed(t, "startup_eof_list", proxyPID, info["child_pid"], info["grandchild_pid"])
	})

	t.Run("real_cli_proxy_startup_timeout_on_hung_initial_list", func(t *testing.T) {
		pidFile := filepath.Join(t.TempDir(), "pids-list-timeout.json")
		dataDir, bindingID, _ := setupHelperBinding(t, "hang_list", pidFile)
		cmd := exec.Command(afBin, "mcp", "proxy", "--binding", bindingID, "--data-dir", dataDir)
		cmd.Env = append(os.Environ(),
			"SYNTH_MCP_HELPER_MODE=hang_list",
			"SYNTH_MCP_PID_FILE="+pidFile,
			"AF_MCP_PROXY_STARTUP_TIMEOUT=800ms",
		)
		inR, inW, err := os.Pipe()
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = inW.Close() }()
		cmd.Stdin = inR
		cmd.Stdout = io.Discard
		cmd.Stderr = io.Discard
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		_ = inR.Close()

		info := waitForPIDFile(t, pidFile)
		proxyPID := cmd.Process.Pid
		start := time.Now()
		waitCh := make(chan error, 1)
		go func() { waitCh <- cmd.Wait() }()
		select {
		case err := <-waitCh:
			if err == nil {
				t.Fatal("expected non-zero exit when initial tools/list times out")
			}
		case <-time.After(5 * time.Second):
			_ = cmd.Process.Kill()
			<-waitCh
			t.Fatalf("real CLI proxy did not enforce startup timeout on hung initial tools/list")
		}
		t.Logf("[P2 startup_list_timeout] proxy_pid=%d exited in %s", proxyPID, time.Since(start).Round(time.Millisecond))
		assertReclaimed(t, "startup_list_timeout", proxyPID, info["child_pid"], info["grandchild_pid"])
	})

	t.Run("healthy_session_survives_past_startup_timeout", func(t *testing.T) {
		pidFile := filepath.Join(t.TempDir(), "pids-survive.json")
		dataDir, bindingID, _ := setupHelperBinding(t, "normal", pidFile)
		cmd := exec.Command(afBin, "mcp", "proxy", "--binding", bindingID, "--data-dir", dataDir)
		cmd.Env = append(os.Environ(),
			"SYNTH_MCP_HELPER_MODE=normal",
			"SYNTH_MCP_PID_FILE="+pidFile,
			"AF_MCP_PROXY_STARTUP_TIMEOUT=600ms",
		)
		inR, inW, err := os.Pipe()
		if err != nil {
			t.Fatal(err)
		}
		outR, outW, err := os.Pipe()
		if err != nil {
			t.Fatal(err)
		}
		cmd.Stdin = inR
		cmd.Stdout = outW
		cmd.Stderr = io.Discard
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		_ = inR.Close()
		_ = outW.Close()

		client := mcp.NewClient(&mcp.Implementation{Name: "survive-client", Version: "1.0.0"}, nil)
		sess, err := client.Connect(context.Background(), &mcp.IOTransport{Reader: outR, Writer: inW}, nil)
		if err != nil {
			_ = cmd.Process.Kill()
			_ = cmd.Wait()
			t.Fatalf("connect: %v", err)
		}
		info := waitForPIDFile(t, pidFile)

		// Wait LONGER than AF_MCP_PROXY_STARTUP_TIMEOUT (600ms) and verify session is STILL healthy!
		time.Sleep(1100 * time.Millisecond)
		res, err := sess.CallTool(context.Background(), &mcp.CallToolParams{
			Name:      "ping_tool",
			Arguments: map[string]any{},
		})
		if err != nil || res.IsError {
			_ = sess.Close()
			_ = cmd.Process.Kill()
			_ = cmd.Wait()
			t.Fatalf("healthy session was prematurely killed by startup timeout: res=%+v err=%v", res, err)
		}
		_ = sess.Close()
		_ = cmd.Wait()
		assertReclaimed(t, "survive_then_eof", cmd.Process.Pid, info["child_pid"], info["grandchild_pid"])
	})

	t.Run("supervisor_start_failure_fails_closed_and_reaps_child", func(t *testing.T) {
		orig := reaperExecutableFunc
		reaperExecutableFunc = func() (string, error) {
			return "", fmt.Errorf("simulated supervisor executable error")
		}
		defer func() { reaperExecutableFunc = orig }()

		pidFile := filepath.Join(t.TempDir(), "pids-reaper-fail.json")
		t.Setenv("SYNTH_MCP_HELPER_MODE", "normal")
		t.Setenv("SYNTH_MCP_PID_FILE", pidFile)
		_, err := ProbeServer(context.Background(), ProbeOptions{
			Transport:     "stdio",
			Command:       exe,
			Args:          []string{"-test.run=^TestHelperStdioMCPProcess$"},
			AllowEnvNames: []string{"SYNTH_MCP_HELPER_MODE", "SYNTH_MCP_PID_FILE"},
			Timeout:       3 * time.Second,
		})
		if err == nil || !strings.Contains(err.Error(), "supervisor") {
			t.Fatalf("expected explicit supervisor startup error, got %v", err)
		}
		// If the child had time to write pidFile before immediate reap, confirm 0 alive!
		if raw, err := os.ReadFile(pidFile); err == nil {
			var info map[string]int
			if json.Unmarshal(raw, &info) == nil && info["child_pid"] > 1 {
				assertReclaimed(t, "reaper_start_failure", info["child_pid"], info["grandchild_pid"])
			}
		}
	})
}
