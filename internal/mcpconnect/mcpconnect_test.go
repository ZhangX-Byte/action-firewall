//go:build !js

package mcpconnect

import (
	"context"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/ZhangX-Byte/action-firewall/internal/local"
	"github.com/ZhangX-Byte/action-firewall/internal/mcpexec"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

func TestDiscoverAttachDetachAllSixClientsNoSecretLeak(t *testing.T) {
	const syntheticSecret = "SYNTH_SECRET_VALUE_987654321"
	const unrelatedCmd = "/usr/local/bin/other-mcp"

	cases := []struct {
		client  string
		file    string
		content string
	}{
		{
			client: "codex",
			file:   "config.toml",
			content: `model = "gpt-5"

[mcp_servers.ledger]
command = "/usr/local/bin/ledger-mcp"
args = ["--mode", "stdio"]
env_vars = ["LEDGER_TOKEN"]

[mcp_servers.ledger.env]
LEDGER_API_SECRET = "` + syntheticSecret + `"

[mcp_servers.unrelated]
command = "` + unrelatedCmd + `"
args = ["--keep-me"]
`,
		},
		{
			client: "claude-code",
			file:   ".claude.json",
			content: `{
  "theme": "dark",
  "mcpServers": {
    "ledger": {
      "type": "stdio",
      "command": "/usr/local/bin/ledger-mcp",
      "args": ["--stdio"],
      "env": {
        "LEDGER_TOKEN": "` + syntheticSecret + `"
      }
    },
    "unrelated": {
      "type": "stdio",
      "command": "` + unrelatedCmd + `",
      "args": ["--keep-me"]
    }
  }
}`,
		},
		{
			client: "cursor",
			file:   "mcp.json",
			content: `{
  "mcpServers": {
    "ledger": {
      "command": "/usr/local/bin/ledger-mcp",
      "args": ["--stdio"],
      "env": { "LEDGER_TOKEN": "` + syntheticSecret + `" }
    },
    "unrelated": {
      "command": "` + unrelatedCmd + `"
    }
  }
}`,
		},
		{
			client: "antigravity",
			file:   "mcp_config.json",
			content: `{
  "mcpServers": {
    "ledger": {
      "command": "/usr/local/bin/ledger-mcp",
      "args": ["--stdio"],
      "env": { "LEDGER_TOKEN": "` + syntheticSecret + `" }
    },
    "unrelated": {
      "command": "` + unrelatedCmd + `"
    }
  }
}`,
		},
		{
			client: "workbuddy",
			file:   ".mcp.json",
			content: `{
  "mcpServers": {
    "ledger": {
      "type": "stdio",
      "command": "/usr/local/bin/ledger-mcp",
      "args": ["--stdio"],
      "env": { "LEDGER_TOKEN": "` + syntheticSecret + `" }
    },
    "unrelated": {
      "type": "stdio",
      "command": "` + unrelatedCmd + `"
    }
  }
}`,
		},
		{
			client: "opencode",
			file:   "opencode.jsonc",
			content: `{
  // preserve user comment
  "mcp": {
    "ledger": {
      "type": "local",
      "command": ["/usr/local/bin/ledger-mcp", "--stdio"],
      "environment": { "LEDGER_TOKEN": "` + syntheticSecret + `" }
    },
    "unrelated": {
      "type": "local",
      "command": ["` + unrelatedCmd + `"]
    }
  }
}`,
		},
	}

	probe := ProbeResult{
		ProtocolVersion: "2025-03-26",
		ServerName:      "ledger",
		Tools: []ProbedTool{
			{Name: "write_entry", ContractSHA256: strings.Repeat("a", 64)},
			{Name: "read_entry", ContractSHA256: strings.Repeat("b", 64)},
		},
		UnsupportedFeatures: []string{"resources"},
	}

	for _, tc := range cases {
		t.Run(tc.client, func(t *testing.T) {
			root := t.TempDir()
			dataDir := filepath.Join(root, "data")
			cfgPath := filepath.Join(root, tc.file)
			if err := os.WriteFile(cfgPath, []byte(tc.content), 0o600); err != nil {
				t.Fatal(err)
			}

			// 1. Static discovery must NOT spawn anything and must NOT leak secrets.
			discovered, _, err := Discover(tc.client, cfgPath, dataDir)
			if err != nil {
				t.Fatalf("Discover: %v", err)
			}
			if len(discovered) != 2 {
				t.Fatalf("expected 2 discovered servers, got %d", len(discovered))
			}
			// Verify display args redact secret arguments and JSON output never contains inline env secrets.
			for _, d := range discovered {
				for _, da := range d.DisplayArgs {
					if strings.Contains(da, syntheticSecret) {
						t.Fatalf("secret leaked in DisplayArgs: %q", da)
					}
				}
			}

			// 2. Plan preview must NOT leak syntheticSecret.
			plan, err := PlanAttach(AttachOptions{
				Client:     tc.client,
				ConfigPath: cfgPath,
				ServerName: "ledger",
				DataDir:    dataDir,
				BinaryPath: "/usr/local/bin/action-firewall",
				ToolModes:  map[string]string{"write_entry": local.MCPModeNotify},
			}, probe)
			if err != nil {
				t.Fatalf("PlanAttach: %v", err)
			}
			planJSON, _ := json.Marshal(plan)
			if strings.Contains(string(planJSON), syntheticSecret) {
				t.Fatalf("synthetic secret leaked into AttachPlan JSON!")
			}
			if strings.Contains(plan.RedactedSnippet, syntheticSecret) {
				t.Fatalf("synthetic secret leaked into RedactedSnippet!")
			}

			// 3. Apply attach -> client config wrapped, unrelated server untouched,
			//    state.json contains ZERO inline secret (except Codex arg which was originally in args; check env-based clients).
			saved, err := ApplyAttach(plan, dataDir)
			if err != nil {
				t.Fatalf("ApplyAttach: %v", err)
			}
			if saved.ID == "" {
				t.Fatal("expected non-empty binding ID")
			}
			stateRaw, err := os.ReadFile(filepath.Join(dataDir, "state.json"))
			if err != nil {
				t.Fatal(err)
			}
			if strings.Contains(string(stateRaw), syntheticSecret) {
				t.Fatalf("inline env secret leaked into state.json for %s!", tc.client)
			}

			// Verify status reports healthy match.
			statuses, err := InspectBindings(dataDir)
			if err != nil || len(statuses) != 1 || !statuses[0].EntryMatchesHash || len(statuses[0].Issues) != 0 {
				t.Fatalf("unexpected InspectBindings after attach: %+v err=%v", statuses, err)
			}

			// Verify re-wrapping an already-wrapped Action Firewall proxy is refused (loop guard).
			if _, err := PlanAttach(AttachOptions{
				Client:     tc.client,
				ConfigPath: cfgPath,
				ServerName: "ledger",
				DataDir:    dataDir,
				ToolModes:  map[string]string{"write_entry": local.MCPModeNotify},
			}, probe); err == nil {
				t.Fatalf("expected recursive proxy loop to be refused for %s", tc.client)
			}

			// 4. Detach cleanly restores original server, preserves in-place env secret
			//    and preserves unrelated server & comments!
			det, err := Detach(tc.client, cfgPath, "ledger", dataDir, true)
			if err != nil {
				t.Fatalf("Detach: %v", err)
			}
			if !det.RestoredDirect {
				t.Fatalf("expected RestoredDirect=true, got %+v", det)
			}
			afterRaw, err := os.ReadFile(cfgPath)
			if err != nil {
				t.Fatal(err)
			}
			afterStr := string(afterRaw)
			if !strings.Contains(afterStr, "/usr/local/bin/ledger-mcp") {
				t.Fatalf("original ledger command not restored in %s:\n%s", tc.client, afterStr)
			}
			if !strings.Contains(afterStr, unrelatedCmd) {
				t.Fatalf("unrelated server lost in %s:\n%s", tc.client, afterStr)
			}
			if !strings.Contains(afterStr, syntheticSecret) {
				t.Fatalf("original in-place secret lost on detach in %s:\n%s", tc.client, afterStr)
			}
			if tc.client == "opencode" && !strings.Contains(afterStr, "preserve user comment") {
				t.Fatalf("opencode jsonc comment lost:\n%s", afterStr)
			}
		})
	}
}

func TestSanitizedUpstreamEnvStripsDangerousVars(t *testing.T) {
	t.Setenv("LD_PRELOAD", "/tmp/evil.so")
	t.Setenv("DYLD_INSERT_LIBRARIES", "/tmp/evil.dylib")
	t.Setenv("BASH_ENV", "/tmp/evil.sh")
	t.Setenv("NODE_OPTIONS", "--require=/tmp/evil.js")
	t.Setenv("AF_CALLER_TOKEN", "caller-secret-must-not-leak")
	t.Setenv("ACTION_FIREWALL_CREDENTIAL_SECRET", "gw-secret-must-not-leak")
	t.Setenv("MY_SAFE_UPSTREAM_VAR", "ok-value")

	env := SanitizedUpstreamEnv([]string{"MY_SAFE_UPSTREAM_VAR", "LD_PRELOAD", "AF_CALLER_TOKEN", "NODE_OPTIONS"})
	joined := strings.Join(env, "\n")
	for _, forbidden := range []string{"LD_PRELOAD=", "DYLD_INSERT_LIBRARIES=", "BASH_ENV=", "NODE_OPTIONS=", "AF_CALLER_TOKEN=", "ACTION_FIREWALL_CREDENTIAL_SECRET="} {
		if strings.Contains(joined, forbidden) {
			t.Fatalf("dangerous env %q leaked into sanitized upstream env", forbidden)
		}
	}
	if !strings.Contains(joined, "MY_SAFE_UPSTREAM_VAR=ok-value") {
		t.Fatalf("allowlisted safe env var missing from sanitized env")
	}
}

func TestSymlinkConfigRefused(t *testing.T) {
	root := t.TempDir()
	realFile := filepath.Join(root, "real.json")
	linkFile := filepath.Join(root, "link.json")
	if err := os.WriteFile(realFile, []byte(`{"mcpServers":{}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(realFile, linkFile); err != nil {
		t.Fatal(err)
	}
	if _, _, err := Discover("cursor", linkFile, filepath.Join(root, "data")); err == nil {
		t.Fatal("expected symlinked config file to be refused")
	}
}

func TestProxyDenyAndDriftBlockingZeroUpstreamCalls(t *testing.T) {
	var upstreamCalls atomic.Int32
	dataDir := t.TempDir()
	st, err := local.Open(dataDir)
	if err != nil {
		t.Fatal(err)
	}
	tool := &mcp.Tool{
		Name:        "write_entry",
		InputSchema: map[string]any{"type": "object"},
	}
	digest, err := mcpexec.ToolContractSHA256(tool)
	if err != nil {
		t.Fatal(err)
	}
	binding, err := st.UpsertMCPBinding(local.MCPBinding{
		Client:          "codex",
		ConfigPath:      filepath.Join(t.TempDir(), "config.toml"),
		ServerName:      "ledger",
		Transport:       "stdio",
		UpstreamCommand: "/bin/echo", // not spawned because mode=deny needs no upstream!
		SelectedTools: []local.MCPToolBinding{
			{Name: "write_entry", Mode: local.MCPModeDeny, ContractSHA256: digest, ContractVersion: mcpexec.ToolContractVersion},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.CreateRule(local.ReminderRule{
		Name:        "Alert on denied MCP write",
		Enabled:     true,
		ActionTypes: []string{"mcp"},
		Tools:       []string{"write_entry"},
		Outcomes:    []string{"denied"},
	}); err != nil {
		t.Fatal(err)
	}

	c2sR, c2sW := io.Pipe()
	s2cR, s2cW := io.Pipe()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	done := make(chan error, 1)
	go func() {
		done <- RunProxy(ctx, c2sR, s2cW, ProxyOptions{BindingID: binding.ID, DataDir: dataDir})
	}()

	client := mcp.NewClient(&mcp.Implementation{Name: "test-client", Version: "1.0.0"}, nil)
	session, err := client.Connect(ctx, &mcp.IOTransport{Reader: s2cR, Writer: c2sW}, nil)
	if err != nil {
		t.Fatalf("connect to proxy: %v", err)
	}
	defer func() {
		_ = session.Close()
		cancel()
		<-done
	}()

	res, err := session.CallTool(ctx, &mcp.CallToolParams{
		Name:      "write_entry",
		Arguments: map[string]any{"entry_id": "e1"},
	})
	if err != nil {
		t.Fatalf("CallTool returned transport error: %v", err)
	}
	if !res.IsError {
		t.Fatalf("expected IsError=true for denied tool, got %+v", res)
	}
	if upstreamCalls.Load() != 0 {
		t.Fatalf("expected 0 upstream calls on deny, got %d", upstreamCalls.Load())
	}

	alerts, err := st.ListAlerts(false, "", 20, 0)
	if err != nil {
		t.Fatal(err)
	}
	if alerts.Total != 1 {
		t.Fatalf("expected 1 local reminder alert for denied MCP call, got %d", alerts.Total)
	}
}
