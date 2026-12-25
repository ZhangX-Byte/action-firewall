package mcpclient

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/pelletier/go-toml/v2"
)

func TestClientProfiles(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	t.Setenv("CODEX_HOME", "")
	t.Setenv("XDG_CONFIG_HOME", "")
	t.Setenv("AF_CALLER_TOKEN", "synthetic-marker")
	exe := filepath.Join(home, "with spaces", "action-firewall")
	for _, tc := range []struct{ client, path, group string }{
		{"codex", ".codex/config.toml", "mcp_servers"},
		{"claude-code", ".claude.json", "mcpServers"},
		{"cursor", ".cursor/mcp.json", "mcpServers"},
		{"antigravity", ".gemini/config/mcp_config.json", "mcpServers"},
		{"workbuddy", ".codebuddy/.mcp.json", "mcpServers"},
		{"opencode", ".config/opencode/opencode.json", "mcp"},
	} {
		t.Run(tc.client, func(t *testing.T) {
			cfg := Config{Client: tc.client, URL: "https://gateway.example/mcp"}
			path := filepath.Join(home, tc.path)
			var preview bytes.Buffer
			if err := cfg.Configure(exe, false, &preview); err != nil {
				t.Fatal(err)
			}
			if _, err := os.Stat(path); !os.IsNotExist(err) || strings.Contains(preview.String(), "synthetic-marker") {
				t.Fatal("preview wrote a file or printed credentials")
			}
			for _, demo := range []bool{false, true} {
				cfg.Demo, cfg.Remove = demo, false
				if demo {
					cfg.URL = "http://127.0.0.1:8080/mcp"
				}
				if err := cfg.Configure(exe, true, io.Discard); err != nil {
					t.Fatal(err)
				}
				data, err := os.ReadFile(path)
				if err != nil {
					t.Fatal(err)
				}
				info, err := os.Stat(path)
				if err != nil || (runtime.GOOS != "windows" && info.Mode().Perm() != 0600) {
					t.Fatal("unsafe permissions")
				}
				if bytes.Contains(data, []byte("synthetic-marker")) {
					t.Fatal("credential in config")
				}
				var result map[string]map[string]map[string]any
				parse := json.Unmarshal
				if tc.client == "codex" {
					parse = toml.Unmarshal
				}
				if err := parse(data, &result); err != nil {
					t.Fatal(err)
				}
				entry := result[tc.group]["action_firewall"]
				command := []any{entry["command"]}
				if tc.client == "opencode" {
					if entry["type"] != "local" {
						t.Fatal(entry)
					}
					command = entry["command"].([]any)
				} else {
					command = append(command, entry["args"].([]any)...)
				}
				want := []any{exe, "mcp", "stdio"}
				if demo {
					want = append(want, "--demo")
				}
				want = append(want, "--url", cfg.URL)
				got, _ := json.Marshal(command)
				expected, _ := json.Marshal(want)
				if !bytes.Equal(got, expected) {
					t.Fatalf("command = %s", got)
				}
				if tc.client == "codex" && bytes.Contains(data, []byte("AF_CALLER_TOKEN")) == demo {
					t.Fatal("incorrect Codex environment")
				}
				if tc.client == "cursor" && bytes.Contains(data, []byte("${env:AF_CALLER_TOKEN}")) == demo {
					t.Fatal("incorrect Cursor environment")
				}
				if err := cfg.Configure(exe, true, io.Discard); err != nil {
					t.Fatal(err)
				}
				if second, _ := os.ReadFile(path); !bytes.Equal(data, second) {
					t.Fatal("second apply changed config")
				}
				cfg.Remove = true
				if err := cfg.Configure(exe, true, io.Discard); err != nil {
					t.Fatal(err)
				}
				if after, _ := os.ReadFile(path); bytes.Contains(after, []byte("action_firewall")) {
					t.Fatal("server still present")
				}
			}
		})
	}
}

func TestConfigPreservesExistingSettings(t *testing.T) {
	for _, tc := range []struct{ client, data string }{
		{"codex", "# keep\n[mcp_servers.other]\ncommand = 'preserved'\n"},
		{"opencode", "{ // keep\n \"mcp\":{\"other\":{\"command\":[\"preserved\"]},},\n}"},
		{"claude-code", "{\"keep\":9007199254740993,\"mcpServers\":{\"other\":{\"command\":\"preserved\"}}}"},
	} {
		cfg := Config{Client: tc.client, Path: filepath.Join(t.TempDir(), "settings"), Demo: true}
		if err := os.WriteFile(cfg.Path, []byte(tc.data), 0600); err != nil {
			t.Fatal(err)
		}
		for _, remove := range []bool{false, true} {
			cfg.Remove = remove
			var out bytes.Buffer
			if err := cfg.Configure("binary", true, &out); err != nil {
				t.Fatal(err)
			}
			data, _ := os.ReadFile(cfg.Path)
			if !bytes.Contains(data, []byte("keep")) || !bytes.Contains(data, []byte("preserved")) || strings.Contains(out.String(), "preserved") {
				t.Fatal("existing config lost or echoed")
			}
			if tc.client == "claude-code" && (!json.Valid(data) || !bytes.Contains(data, []byte("9007199254740993"))) {
				t.Fatal("invalid or lossy JSON")
			}
		}
	}
}

func TestConfigRefusesConflicts(t *testing.T) {
	for _, s := range []string{"invalid", "[]", "{\"mcpServers\":false}", "{\"mcpServers\":{},\"mcpServers\":{}}", "{\"mcpServers\":{\"action_firewall\":{\"command\":\"custom\"}}}"} {
		cfg := Config{Client: "cursor", Path: filepath.Join(t.TempDir(), "settings")}
		if err := os.WriteFile(cfg.Path, []byte(s), 0600); err != nil {
			t.Fatal(err)
		}
		for _, remove := range []bool{false, true} {
			cfg.Remove = remove
			err := cfg.Configure("binary", true, io.Discard)
			if !errors.Is(err, errInvalid) && !errors.Is(err, errConflict) {
				t.Fatal("expected refusal", err)
			}
			if data, _ := os.ReadFile(cfg.Path); string(data) != s {
				t.Fatal("changed original config")
			}
		}
	}
}
