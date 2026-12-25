package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ZhangX-Byte/action-firewall/internal/demobackend"
	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/pelletier/go-toml/v2"
)

func TestMCPCLI(t *testing.T) {
	t.Setenv("AF_CALLER_TOKEN", "")
	for _, args := range [][]string{
		{"stdio"}, {"stdio", "--url", "https://gateway.example/mcp"},
		{"configure", "cursor", "--demo", "--url", "https://gateway.example/mcp"},
		{"configure", "cursor", "--url", "http://gateway.example/mcp"},
		{"configure", "cursor", "--url", "https://marker@gateway.example/mcp"},
		{"configure", "cursor", "--url", "https://gateway.example/mcp?marker"},
		{"configure", "cursor", "--url", "https://gateway.example/api"},
		{"configure", "unknown"}, {"stdio", "--token", "marker"},
	} {
		var out bytes.Buffer
		err := run(append([]string{"mcp"}, args...), strings.NewReader(""), &out)
		if err == nil || strings.Contains(err.Error(), "marker") || out.Len() != 0 {
			t.Fatalf("unexpected result for %q", args)
		}
	}
}

func TestMCPTeamCaller(t *testing.T) {
	const token = "synthetic-test-caller"
	t.Setenv("AF_CALLER_TOKEN", token)
	for _, code := range []int{200, 307, 401} {
		t.Run(fmt.Sprint(code), func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path != "/mcp" || r.Header.Get("Authorization") != "Bearer "+token {
					t.Error("wrong endpoint or caller")
				}
				if code != 200 {
					w.Header().Set("Location", "/unexpected")
					http.Error(w, token, code)
					return
				}
				w.Header().Set("Content-Type", "application/json")
				fmt.Fprintln(w, `{"jsonrpc":"2.0","id":7,"result":{"exact":9007199254740993}}`)
			}))
			defer srv.Close()
			var out bytes.Buffer
			in := strings.NewReader("{\"jsonrpc\":\"2.0\",\"method\":\"ping\",\"id\":7}\n")
			err := run([]string{"mcp", "stdio", "--url", srv.URL + "/mcp"}, in, &out)
			if code == 200 {
				if err != nil || !json.Valid(out.Bytes()) || !strings.Contains(out.String(), "9007199254740993") {
					t.Fatal(err, out.String())
				}
			} else if err == nil || out.Len() != 0 || strings.Contains(err.Error(), token) {
				t.Fatal("expected a safe error")
			}
		})
	}
}

// The SDK plays the MCP client here. Run the actual command from each generated
// profile in a fresh process, then verify the shared gateway's stored decision.
func TestMCPConfiguredStdio(t *testing.T) {
	bin := filepath.Join(t.TempDir(), exeName("action firewall"))
	if output, err := exec.Command("go", "build", "-o", bin, ".").CombinedOutput(); err != nil {
		t.Fatalf("build: %v %s", err, output)
	}
	for _, client := range []string{"codex", "claude-code", "cursor", "antigravity", "workbuddy", "opencode"} {
		t.Run(client, func(t *testing.T) {
			rt, err := buildDemoRuntime("")
			if err != nil {
				t.Fatal(err)
			}
			defer rt.close()
			ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
			defer cancel()
			if err := rt.console.start(ctx); err != nil {
				t.Fatal(err)
			}
			srv := httptest.NewServer(rt.handler)
			defer srv.Close()
			config := filepath.Join(t.TempDir(), "client")
			configure := exec.CommandContext(ctx, bin, "mcp", "configure", client, "--demo", "--url", srv.URL+"/mcp", "--config", config, "--apply")
			if output, err := configure.CombinedOutput(); err != nil {
				t.Fatalf("configure: %v %s", err, output)
			}
			cmd := profileCommand(t, ctx, client, config)
			cmd.Env = append(os.Environ(), "AF_CALLER_TOKEN=ignored-in-demo")
			session, err := mcp.NewClient(&mcp.Implementation{Name: "test", Version: "1"}, nil).Connect(ctx, &mcp.CommandTransport{Command: cmd}, nil)
			if err != nil {
				t.Fatal(err)
			}
			defer session.Close()
			list, err := session.ListTools(ctx, nil)
			if err != nil {
				t.Fatal(err)
			}
			for _, name := range []string{"execute_sql", "get_action_status"} {
				if !slices.ContainsFunc(list.Tools, func(tool *mcp.Tool) bool { return tool.Name == name }) {
					t.Fatal("missing", name)
				}
			}
			call := func(name string, args map[string]any) map[string]any {
				t.Helper()
				result, err := session.CallTool(ctx, &mcp.CallToolParams{Name: name, Arguments: args})
				if err != nil || result.IsError {
					t.Fatalf("%s failed: %v", name, err)
				}
				return result.StructuredContent.(map[string]any)
			}
			for _, tc := range []struct{ target, query, state string }{
				{"staging_orders_db", "UPDATE orders SET status = 'archived' WHERE id = 42", "SUCCEEDED"},
				{"prod_orders_db", "UPDATE orders SET status = 'reconciled' WHERE batch_id = 99", "PENDING_APPROVAL"},
				{"staging_orders_db", "UPDATE orders SET status = (SELECT s FROM states WHERE id = 1)", "REJECTED"},
			} {
				result := call("execute_sql", map[string]any{"target_id": tc.target, "arguments": map[string]string{"sql": tc.query}})
				if result["status"] != tc.state || result["executed"] != (tc.state == "SUCCEEDED") {
					t.Fatalf("expected %s, got %v", tc.state, result["status"])
				}
				id := result["action_id"].(string)
				status := call("get_action_status", map[string]any{"action_id": id})
				intent, err := rt.store.GetIntent(ctx, demobackend.WorkspaceEngineering, id)
				if err != nil || intent.ActorID != "user_alice" || string(intent.State) != tc.state || status["state"] != tc.state {
					t.Fatalf("state mismatch for %s: %v %s %v", id, err, intent.State, status["state"])
				}
			}
		})
	}
}

func profileCommand(t *testing.T, ctx context.Context, client, path string) *exec.Cmd {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]map[string]struct {
		Command string
		Args    []string
	}
	var argv []string
	switch client {
	case "codex":
		if err := toml.Unmarshal(b, &doc); err != nil {
			t.Fatal(err)
		}
		entry := doc["mcp_servers"]["action_firewall"]
		argv = append([]string{entry.Command}, entry.Args...)
	case "opencode":
		var local struct {
			MCP map[string]struct{ Command []string }
		}
		if err := json.Unmarshal(b, &local); err != nil {
			t.Fatal(err)
		}
		argv = local.MCP["action_firewall"].Command
	default:
		if err := json.Unmarshal(b, &doc); err != nil {
			t.Fatal(err)
		}
		entry := doc["mcpServers"]["action_firewall"]
		argv = append([]string{entry.Command}, entry.Args...)
	}
	cmd := exec.CommandContext(ctx, argv[0], argv[1:]...)
	cmd.Stderr = io.Discard
	return cmd
}
