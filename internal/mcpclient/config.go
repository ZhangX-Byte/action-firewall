package mcpclient

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"reflect"

	"github.com/pelletier/go-toml/v2"
	"github.com/tailscale/hujson"
)

const server = "action_firewall"

var (
	errConflict = errors.New("action_firewall already has a different configuration. Review it manually or use --config with another file")
	errInvalid  = errors.New("invalid or ambiguous client config. No changes made")
)

type Config struct {
	Client, Path, URL string
	Demo, Remove      bool
}

func (c Config) destination() (string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	var path string
	switch c.Client {
	case "codex":
		base := os.Getenv("CODEX_HOME")
		if base == "" {
			base = filepath.Join(home, ".codex")
		}
		path = filepath.Join(base, "config.toml")
	case "claude-code":
		path = filepath.Join(home, ".claude.json")
	case "cursor":
		path = filepath.Join(home, ".cursor", "mcp.json")
	case "antigravity":
		path = filepath.Join(home, ".gemini", "config", "mcp_config.json")
	case "workbuddy":
		path = filepath.Join(home, ".codebuddy", ".mcp.json")
	case "opencode":
		base := os.Getenv("XDG_CONFIG_HOME")
		if base == "" {
			base = filepath.Join(home, ".config")
		}
		path = filepath.Join(base, "opencode", "opencode.json")
		if _, err := os.Lstat(path + "c"); err == nil {
			path += "c"
		}
	default:
		return "", errors.New("unknown MCP client. See action-firewall mcp --help")
	}
	if c.Path != "" {
		path = c.Path
	}
	return filepath.Abs(path)
}

func (c Config) entry(exe string) (string, map[string]any) {
	args := []string{"mcp", "stdio"}
	if c.Demo {
		args = append(args, "--demo")
	}
	if c.URL != "" {
		args = append(args, "--url", c.URL)
	}
	entry := map[string]any{"command": exe, "args": args}
	switch c.Client {
	case "codex":
		if !c.Demo {
			entry["env_vars"] = []string{"AF_CALLER_TOKEN"}
		}
		return "mcp_servers", entry
	case "opencode":
		return "mcp", map[string]any{"type": "local", "command": append([]string{exe}, args...)}
	case "cursor":
		// Cursor filters the inherited environment of stdio children.
		if !c.Demo {
			entry["env"] = map[string]string{"AF_CALLER_TOKEN": "${env:AF_CALLER_TOKEN}"}
		}
	case "claude-code", "workbuddy":
		entry["type"] = "stdio"
	}
	return "mcpServers", entry
}

func (c Config) Configure(exe string, apply bool, out io.Writer) error {
	path, err := c.destination()
	if err != nil {
		return err
	}
	group, entry := c.entry(exe)
	doc := map[string]any{group: map[string]any{server: entry}}
	var snippet []byte
	if c.Client == "codex" {
		// Marshal only the new table, never reserialize a user's TOML file.
		var body []byte
		body, err = toml.Marshal(entry)
		snippet = append([]byte("[mcp_servers.action_firewall]\n"), body...)
	} else {
		snippet, err = json.MarshalIndent(doc, "", "  ")
	}
	if err != nil {
		return errInvalid
	}
	if !apply {
		verb := "add"
		if c.Remove {
			verb = "remove"
		}
		fmt.Fprintf(out, "Preview: %s in %s (use --apply to write)\n%s\n", verb, path, snippet)
		return nil
	}
	before, err := readConfig(path)
	if err != nil {
		return err
	}
	var after []byte
	if c.Client == "codex" {
		after, err = c.editTOML(before, snippet)
	} else {
		after, err = c.editJSON(before, group, entry)
	}
	if err != nil {
		return err
	}
	if bytes.Equal(before, after) {
		fmt.Fprintln(out, "No changes:", path)
		return nil
	}
	if err := writeConfig(path, before, after); err != nil {
		return err
	}
	fmt.Fprintln(out, "Updated:", path)
	return nil
}

func (c Config) editTOML(before, snippet []byte) ([]byte, error) {
	var current, expected map[string]any
	if toml.Unmarshal(before, &current) != nil || toml.Unmarshal(snippet, &expected) != nil {
		return nil, errInvalid
	}
	servers, _ := current["mcp_servers"].(map[string]any)
	existing, exists := servers[server]
	if exists && !reflect.DeepEqual(existing, expected["mcp_servers"].(map[string]any)[server]) {
		return nil, errConflict
	}
	if exists != c.Remove {
		return before, nil
	}
	var after []byte
	if c.Remove {
		if bytes.Count(before, snippet) != 1 {
			return nil, errConflict
		}
		after = bytes.Replace(before, snippet, nil, 1)
	} else {
		after = append(bytes.Clone(before), '\n')
		after = append(after, snippet...)
	}
	var check map[string]any
	if toml.Unmarshal(after, &check) != nil {
		return nil, errInvalid
	}
	if c.Remove {
		delete(servers, server)
		if len(servers) == 0 && check["mcp_servers"] == nil {
			delete(current, "mcp_servers")
		}
		if len(check) != len(current) || (len(check) > 0 && !reflect.DeepEqual(check, current)) {
			return nil, errConflict
		}
	}
	return after, nil
}

func uniqueObject(v *hujson.Value) bool {
	obj, ok := v.Value.(*hujson.Object)
	if !ok {
		return false
	}
	seen := make(map[string]bool)
	for _, m := range obj.Members {
		name := m.Name.Value.(hujson.Literal).String()
		if seen[name] {
			return false
		}
		seen[name] = true
	}
	return true
}

func (c Config) editJSON(before []byte, group string, entry map[string]any) ([]byte, error) {
	input := before
	if before == nil {
		input = []byte("{}")
	}
	root, err := hujson.Parse(input)
	if err != nil || !uniqueObject(&root) {
		return nil, errInvalid
	}
	path := "/" + group
	servers := root.Find(path)
	if servers != nil && !uniqueObject(servers) {
		return nil, errInvalid
	}
	op := "add"
	value := entry
	if servers == nil {
		if c.Remove {
			return before, nil
		}
		value = map[string]any{server: entry}
	} else {
		path += "/" + server
		if existing := root.Find(path); existing != nil {
			if !uniqueObject(existing) {
				return nil, errConflict
			}
			want, _ := json.Marshal(entry)
			actual := existing.Clone()
			actual.Standardize()
			var a, b any
			if json.Unmarshal(want, &a) != nil || json.Unmarshal(actual.Pack(), &b) != nil || !reflect.DeepEqual(a, b) {
				return nil, errConflict
			}
			if !c.Remove {
				return before, nil
			}
			op = "remove"
		} else if c.Remove {
			return before, nil
		}
	}
	patch, _ := json.Marshal([]map[string]any{{"op": op, "path": path, "value": value}})
	if err := root.Patch(patch); err != nil {
		return nil, errInvalid
	}
	if before == nil {
		root.Format()
	}
	after := root.Pack()
	if json.Valid(input) && !json.Valid(after) {
		return nil, errInvalid
	}
	return after, nil
}

func readConfig(path string) ([]byte, error) {
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, errors.New("refusing non-regular or symlinked config")
	}
	return os.ReadFile(path)
}

func writeConfig(path string, before, after []byte) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	f, err := os.CreateTemp(dir, ".action-firewall-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	_, err = f.Write(after)
	if closeErr := f.Close(); err != nil {
		return err
	} else if closeErr != nil {
		return closeErr
	}
	// A running client may have saved settings while we prepared the change.
	now, err := readConfig(path)
	if err != nil || !bytes.Equal(now, before) || (now == nil) != (before == nil) {
		return errors.New("client config changed during update. Retry after closing the client")
	}
	return os.Rename(f.Name(), path)
}
