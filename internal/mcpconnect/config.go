//go:build !js

package mcpconnect

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"

	"github.com/ZhangX-Byte/action-firewall/internal/local"
	"github.com/ZhangX-Byte/action-firewall/internal/mcpexec"
	"github.com/pelletier/go-toml/v2"
	"github.com/tailscale/hujson"
)

var SupportedClients = []string{"codex", "claude-code", "cursor", "antigravity", "workbuddy", "opencode"}

const (
	ReservedServerName = "action_firewall"
	ReservedStatusTool = "get_action_status"
)

var (
	ErrUnsupportedClient = errors.New("unsupported MCP client")
	ErrSymlinkConfig     = errors.New("refusing symlinked MCP configuration file")
	ErrConfigConflict    = errors.New("MCP client configuration changed externally or conflicts; inspect manually")
	ErrConfigLoop        = errors.New("refusing recursive MCP proxy loop")
	ErrInlineSecretHTTP  = errors.New("HTTP MCP server has inline headers; cannot wrap in-place reversibly without copying secrets (use --keep-original or move credentials to environment variables)")
	ErrInlineSecretArgs  = errors.New("MCP server passes secret-like values in command arguments; move credentials to environment variables before attaching so secrets are never copied")
	ErrInlineSecretURL   = errors.New("HTTP MCP server URL contains embedded credentials, query parameters, or fragment; remove inline URL parameters before attaching")
)

// DiscoveredServer describes one MCP server entry parsed statically from a
// client config file WITHOUT spawning any process or leaking any secret value.
type DiscoveredServer struct {
	Client              string   `json:"client"`
	ConfigPath          string   `json:"config_path"`
	ServerName          string   `json:"server_name"`
	Transport           string   `json:"transport"` // "stdio" | "http" | "unknown"
	Command             string   `json:"command,omitempty"`
	Args                []string `json:"-"`                      // internal raw args; NEVER serialized to JSON
	DisplayArgs         []string `json:"display_args,omitempty"` // redacted for display/logs
	URL                 string   `json:"url,omitempty"`          // redacted (no userinfo, query, or fragment)
	EnvNames            []string `json:"env_names,omitempty"`
	HeaderNames         []string `json:"header_names,omitempty"`
	HasInlineSecrets    bool     `json:"has_inline_secrets,omitempty"`
	HasInlineHeaders    bool     `json:"has_inline_headers,omitempty"`
	HasInlineSecretArgs bool     `json:"has_inline_secret_args,omitempty"`
	HasInlineURLSecrets bool     `json:"has_inline_url_secrets,omitempty"`
	IsActionFirewall    bool     `json:"is_action_firewall,omitempty"`
	ManagedBindingID    string   `json:"managed_binding_id,omitempty"`
	UnsupportedReason   string   `json:"unsupported_reason,omitempty"`
	rawEntry            map[string]any
}

// ClientConfigPath resolves the default (or overridden) configuration file path
// for one of the 6 supported MCP clients.
func ClientConfigPath(client, override string) (string, error) {
	if !slices.Contains(SupportedClients, client) {
		return "", fmt.Errorf("%w: %q (supported: %s)", ErrUnsupportedClient, client, strings.Join(SupportedClients, ", "))
	}
	if strings.TrimSpace(override) != "" {
		return filepath.Abs(override)
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	var p string
	switch client {
	case "codex":
		base := os.Getenv("CODEX_HOME")
		if base == "" {
			base = filepath.Join(home, ".codex")
		}
		p = filepath.Join(base, "config.toml")
	case "claude-code":
		p = filepath.Join(home, ".claude.json")
	case "cursor":
		p = filepath.Join(home, ".cursor", "mcp.json")
	case "antigravity":
		p = filepath.Join(home, ".gemini", "config", "mcp_config.json")
	case "workbuddy":
		p = filepath.Join(home, ".codebuddy", ".mcp.json")
	case "opencode":
		base := os.Getenv("XDG_CONFIG_HOME")
		if base == "" {
			base = filepath.Join(home, ".config")
		}
		p = filepath.Join(base, "opencode", "opencode.json")
		if _, err := os.Lstat(p + "c"); err == nil {
			p += "c"
		}
	}
	return filepath.Abs(p)
}

func clientServerGroup(client string) string {
	switch client {
	case "codex":
		return "mcp_servers"
	case "opencode":
		return "mcp"
	default:
		return "mcpServers"
	}
}

func readSafeConfigFile(path string) ([]byte, bool, error) {
	if err := local.SafeDir(filepath.Dir(path)); err != nil {
		return nil, false, fmt.Errorf("%w: %v", ErrSymlinkConfig, err)
	}
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return nil, false, fmt.Errorf("%w: %s", ErrSymlinkConfig, path)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, false, err
	}
	return data, true, nil
}

// Discover performs strictly static, read-only discovery of MCP servers in a
// single user-selected client configuration. It NEVER spawns external commands
// and NEVER returns secret values.
func Discover(client, configOverride, dataDir string) ([]DiscoveredServer, string, error) {
	path, err := ClientConfigPath(client, configOverride)
	if err != nil {
		return nil, "", err
	}
	raw, exists, err := readSafeConfigFile(path)
	if err != nil {
		return nil, path, err
	}
	if !exists || len(bytes.TrimSpace(raw)) == 0 {
		return []DiscoveredServer{}, path, nil
	}
	servers, err := parseClientServers(client, path, raw)
	if err != nil {
		return nil, path, err
	}

	// Enrich with read-only binding IDs if local data dir exists (strictly read-only).
	if snap, err := local.ReadStateReadOnly(dataDir); err == nil && snap.Exists {
		canonCfg, _ := local.CanonicalFilePath(path)
		for i := range servers {
			for _, b := range snap.MCPBindings {
				if b.Client == client && local.SamePath(b.ConfigPath, canonCfg) && b.ServerName == servers[i].ServerName {
					servers[i].ManagedBindingID = b.ID
				}
			}
		}
	}
	return servers, path, nil
}

func parseClientServers(client, path string, raw []byte) ([]DiscoveredServer, error) {
	group := clientServerGroup(client)
	var doc map[string]any
	if client == "codex" {
		if err := toml.Unmarshal(raw, &doc); err != nil {
			return nil, fmt.Errorf("parse %s TOML: %w", path, err)
		}
	} else {
		std, err := hujson.Standardize(bytes.Clone(raw))
		if err != nil {
			return nil, fmt.Errorf("parse %s JSON: %w", path, err)
		}
		if err := json.Unmarshal(std, &doc); err != nil {
			return nil, fmt.Errorf("parse %s JSON: %w", path, err)
		}
	}
	rawGroup, ok := doc[group].(map[string]any)
	if !ok || len(rawGroup) == 0 {
		return []DiscoveredServer{}, nil
	}
	names := make([]string, 0, len(rawGroup))
	for name := range rawGroup {
		names = append(names, name)
	}
	sort.Strings(names)

	out := make([]DiscoveredServer, 0, len(names))
	for _, name := range names {
		entry, ok := rawGroup[name].(map[string]any)
		if !ok {
			continue
		}
		ds := parseOneServer(client, path, name, entry)
		out = append(out, ds)
	}
	return out, nil
}

func parseOneServer(client, path, name string, entry map[string]any) DiscoveredServer {
	ds := DiscoveredServer{
		Client:     client,
		ConfigPath: path,
		ServerName: name,
		Transport:  "unknown",
		rawEntry:   entry,
	}

	// Parse command/args vs url across all 6 client formats.
	if client == "opencode" {
		typ, _ := entry["type"].(string)
		if cmdArr := toStringSlice(entry["command"]); len(cmdArr) > 0 {
			ds.Transport = "stdio"
			ds.Command = cmdArr[0]
			if len(cmdArr) > 1 {
				ds.Args = cmdArr[1:]
			}
		} else if u, ok := entry["url"].(string); ok && strings.TrimSpace(u) != "" {
			ds.Transport = "http"
			ds.URL = strings.TrimSpace(u)
		} else if typ == "remote" {
			ds.UnsupportedReason = "missing remote url"
		}
	} else {
		if cmd, ok := entry["command"].(string); ok && strings.TrimSpace(cmd) != "" {
			ds.Transport = "stdio"
			ds.Command = strings.TrimSpace(cmd)
			ds.Args = toStringSlice(entry["args"])
		} else if u := firstStringField(entry, "url", "serverUrl", "httpUrl"); u != "" {
			ds.Transport = "http"
			ds.URL = u
		}
	}
	if ds.Transport == "http" && ds.URL != "" {
		redactedURL, hadSensitive := RedactURLForDisplay(ds.URL)
		if hadSensitive {
			ds.HasInlineSecrets = true
			ds.HasInlineURLSecrets = true
		}
		ds.URL = redactedURL
	}
	ds.DisplayArgs = RedactArgsForDisplay(ds.Args)
	if HasSecretArgs(ds.Args) {
		ds.HasInlineSecrets = true
		ds.HasInlineSecretArgs = true
	}

	// Extract env variable NAMES only (NEVER store or display values).
	if envMap, ok := entry["env"].(map[string]any); ok {
		for k, v := range envMap {
			ds.EnvNames = append(ds.EnvNames, k)
			if s, ok := v.(string); ok && s != "" && !strings.HasPrefix(s, "${") {
				ds.HasInlineSecrets = true
			}
		}
	}
	if envMap, ok := entry["environment"].(map[string]any); ok {
		for k, v := range envMap {
			ds.EnvNames = append(ds.EnvNames, k)
			if s, ok := v.(string); ok && s != "" && !strings.HasPrefix(s, "${") {
				ds.HasInlineSecrets = true
			}
		}
	}
	for _, k := range toStringSlice(entry["env_vars"]) {
		if !slices.Contains(ds.EnvNames, k) {
			ds.EnvNames = append(ds.EnvNames, k)
		}
	}
	sort.Strings(ds.EnvNames)

	if hdrs, ok := entry["headers"].(map[string]any); ok {
		for k, v := range hdrs {
			ds.HeaderNames = append(ds.HeaderNames, k)
			s, isStr := v.(string)
			if !isStr || !isSafeEnvRefString(s) {
				ds.HasInlineHeaders = true
				ds.HasInlineSecrets = true
			}
		}
		sort.Strings(ds.HeaderNames)
	}

	// Detect Action Firewall managed/gateway entries (prevents recursion/loop).
	if name == ReservedServerName || isActionFirewallCommand(ds.Command, ds.Args) {
		ds.IsActionFirewall = true
		for i := 0; i+1 < len(ds.Args); i++ {
			if ds.Args[i] == "--binding" {
				ds.ManagedBindingID = ds.Args[i+1]
			}
		}
	}
	return ds
}

func isActionFirewallCommand(cmd string, args []string) bool {
	base := strings.ToLower(filepath.Base(cmd))
	if len(args) >= 2 && args[0] == "mcp" {
		if args[1] == "proxy" && slices.Contains(args[2:], "--binding") {
			return true
		}
		if strings.Contains(base, "action-firewall") && (args[1] == "proxy" || args[1] == "stdio") {
			return true
		}
	}
	return false
}

func firstStringField(m map[string]any, keys ...string) string {
	for _, k := range keys {
		if s, ok := m[k].(string); ok && strings.TrimSpace(s) != "" {
			return strings.TrimSpace(s)
		}
	}
	return ""
}

func toStringSlice(v any) []string {
	switch arr := v.(type) {
	case []string:
		return slices.Clone(arr)
	case []any:
		out := make([]string, 0, len(arr))
		for _, item := range arr {
			if s, ok := item.(string); ok {
				out = append(out, s)
			}
		}
		return out
	default:
		return nil
	}
}

// AttachOptions configures planning or applying an attachment for an existing
// MCP server in one client configuration.
type AttachOptions struct {
	Client            string
	ConfigPath        string
	ServerName        string
	DataDir           string
	BinaryPath        string
	ToolModes         map[string]string // tool_name -> observe|notify|deny|controlled
	GatewayURL        string
	GatewayDemo       bool
	GatewayTools      map[string]string // upstream_tool -> gateway_tool (optional; defaults to same name)
	GatewayTargets    map[string]string // upstream_tool -> pinned target_id
	UpstreamTokenEnv  string            // env var name for HTTP upstream auth
	AllowLoopback     bool              // explicit dev opt-in for loopback HTTP upstream
	KeepOriginal      bool              // keep original entry and add a separate managed entry (emits M7 warning)
	ManagedServerName string            // target name when KeepOriginal is true (defaults to serverName + "_af")
	PassthroughOthers bool              // expose non-selected tools through proxy as passthrough (default false: only selected tools)
}

// AttachPlan is a strictly read-only, secret-free preview of what Connect will do.
type AttachPlan struct {
	Client              string                     `json:"client"`
	ConfigPath          string                     `json:"config_path"`
	TargetServerName    string                     `json:"target_server_name"`
	OriginalServerName  string                     `json:"original_server_name"`
	Transport           string                     `json:"transport"`
	UpstreamSummary     string                     `json:"upstream_summary"`
	ProtocolVersion     string                     `json:"protocol_version,omitempty"`
	Probed              bool                       `json:"probed"`
	NotifyAutoRule      bool                       `json:"notify_auto_rule,omitempty"`
	BindingID           string                     `json:"binding_id"`
	SelectedTools       []local.MCPToolBinding     `json:"selected_tools"`
	PassthroughTools    []string                   `json:"passthrough_tools,omitempty"`
	ExcludedTools       []string                   `json:"excluded_tools,omitempty"`
	UnsupportedFeatures []string                   `json:"unsupported_features,omitempty"`
	CoverageWarnings    []local.MCPCoverageWarning `json:"coverage_warnings,omitempty"`
	RedactedSnippet     string                     `json:"redacted_snippet"`
	UndoCommand         string                     `json:"undo_command"`
	ConfigSHA256        string                     `json:"config_sha256"`
	binding             local.MCPBinding
	managedEntry        map[string]any
}

// PlanAttachStatic builds a strictly read-only, zero-spawn, secret-free preview
// of attaching an existing MCP server BEFORE any active probe launches a
// process or accesses a remote endpoint (P1-6).
func PlanAttachStatic(opts AttachOptions) (AttachPlan, error) {
	return buildAttachPlan(opts, nil)
}

// PlanAttach builds a complete, secret-free preview of connecting an existing
// MCP server after explicitly probing its tools and pinning contract digests.
func PlanAttach(opts AttachOptions, probe ProbeResult) (AttachPlan, error) {
	return buildAttachPlan(opts, &probe)
}

func buildAttachPlan(opts AttachOptions, probe *ProbeResult) (AttachPlan, error) {
	if strings.TrimSpace(opts.ServerName) == "" {
		return AttachPlan{}, errors.New("--server is required")
	}
	if opts.ServerName == ReservedServerName {
		return AttachPlan{}, fmt.Errorf("%w: %q is reserved for Action Firewall gateway", ErrConfigLoop, ReservedServerName)
	}
	servers, cfgPath, err := Discover(opts.Client, opts.ConfigPath, opts.DataDir)
	if err != nil {
		return AttachPlan{}, err
	}
	var target *DiscoveredServer
	for i := range servers {
		if servers[i].ServerName == opts.ServerName {
			target = &servers[i]
			break
		}
	}
	if target == nil {
		return AttachPlan{}, fmt.Errorf("MCP server %q not found in %s", opts.ServerName, cfgPath)
	}
	if target.IsActionFirewall {
		return AttachPlan{}, fmt.Errorf("%w: server %q already invokes action-firewall", ErrConfigLoop, target.ServerName)
	}
	if target.Transport != "stdio" && target.Transport != "http" {
		return AttachPlan{}, fmt.Errorf("MCP server %q uses unsupported transport %q", target.ServerName, target.Transport)
	}
	// P1-6 & P1-5: Never copy inline secret command arguments, non-reversible
	// inline HTTP headers, or unsupported credentialed/query URLs into
	// state/JSON/API. Static preview warns cleanly with secrets redacted;
	// probed/apply attach strictly refuses before touching the client
	// configuration or launching any process. Note: --keep-original does NOT
	// relax URL credential/query boundaries (P1-6).
	var blockedReason string
	if target.Transport == "stdio" && target.HasInlineSecretArgs {
		if probe != nil {
			return AttachPlan{}, fmt.Errorf("%w: server %q", ErrInlineSecretArgs, target.ServerName)
		}
		blockedReason = ErrInlineSecretArgs.Error()
	}
	if target.Transport == "http" && target.HasInlineURLSecrets {
		if probe != nil {
			return AttachPlan{}, fmt.Errorf("%w: server %q", ErrInlineSecretURL, target.ServerName)
		}
		blockedReason = ErrInlineSecretURL.Error()
	}
	if target.Transport == "http" && !opts.KeepOriginal && target.HasInlineHeaders {
		if probe != nil {
			return AttachPlan{}, fmt.Errorf("%w: server %q", ErrInlineSecretHTTP, target.ServerName)
		}
		blockedReason = ErrInlineSecretHTTP.Error()
	}
	if opts.UpstreamTokenEnv != "" && IsDangerousEnvName(opts.UpstreamTokenEnv) {
		return AttachPlan{}, fmt.Errorf("refusing dangerous or Action Firewall env var %q for upstream token", opts.UpstreamTokenEnv)
	}

	rawCfg, _, err := readSafeConfigFile(cfgPath)
	if err != nil {
		return AttachPlan{}, err
	}
	cfgSum := sha256.Sum256(rawCfg)

	if len(opts.ToolModes) == 0 {
		return AttachPlan{}, errors.New("at least one tool must be selected with --tool name=mode")
	}
	probedByName := map[string]ProbedTool{}
	if probe != nil {
		for _, pt := range probe.Tools {
			probedByName[pt.Name] = pt
		}
	}
	selectedNames := make([]string, 0, len(opts.ToolModes))
	for name := range opts.ToolModes {
		selectedNames = append(selectedNames, name)
	}
	sort.Strings(selectedNames)

	selected := make([]local.MCPToolBinding, 0, len(selectedNames))
	hasControlled := false
	hasNotify := false
	for _, name := range selectedNames {
		if name == ReservedStatusTool {
			return AttachPlan{}, fmt.Errorf("tool name %q is reserved by Action Firewall", ReservedStatusTool)
		}
		mode := strings.ToLower(strings.TrimSpace(opts.ToolModes[name]))
		if !local.ValidMCPMode(mode) {
			return AttachPlan{}, fmt.Errorf("invalid mode %q for tool %q (use observe, notify, deny, or controlled)", mode, name)
		}
		var contractSHA string
		var contractVer int
		if probe != nil {
			pt, ok := probedByName[name]
			if !ok {
				return AttachPlan{}, fmt.Errorf("selected tool %q was not advertised by server %q", name, target.ServerName)
			}
			contractSHA = pt.ContractSHA256
			contractVer = mcpexec.ToolContractVersion
		}
		if mode == local.MCPModeControlled {
			hasControlled = true
		}
		if mode == local.MCPModeNotify {
			hasNotify = true
		}
		gwTool := opts.GatewayTools[name]
		if gwTool == "" && mode == local.MCPModeControlled {
			gwTool = name
		}
		selected = append(selected, local.MCPToolBinding{
			Name:            name,
			Mode:            mode,
			ContractSHA256:  contractSHA,
			ContractVersion: contractVer,
			GatewayTool:     gwTool,
			GatewayTargetID: opts.GatewayTargets[name],
		})
	}
	if hasControlled && strings.TrimSpace(opts.GatewayURL) == "" && !opts.GatewayDemo {
		return AttachPlan{}, errors.New("controlled mode requires --gateway-url https://host/mcp or --demo; personal mode cannot fake enterprise approval")
	}

	var passthrough, excluded []string
	var passthroughBindings []local.MCPPassthroughBinding
	if probe != nil {
		for _, pt := range probe.Tools {
			if _, isSel := opts.ToolModes[pt.Name]; isSel {
				continue
			}
			if opts.PassthroughOthers {
				passthrough = append(passthrough, pt.Name)
				passthroughBindings = append(passthroughBindings, local.MCPPassthroughBinding{
					Name:            pt.Name,
					ContractSHA256:  pt.ContractSHA256,
					ContractVersion: mcpexec.ToolContractVersion,
				})
			} else {
				excluded = append(excluded, pt.Name)
			}
		}
	}

	targetServerName := target.ServerName
	if opts.KeepOriginal {
		targetServerName = strings.TrimSpace(opts.ManagedServerName)
		if targetServerName == "" {
			targetServerName = target.ServerName + "_af"
		}
		if targetServerName == ReservedServerName || targetServerName == target.ServerName {
			return AttachPlan{}, fmt.Errorf("invalid managed server name %q", targetServerName)
		}
		// P1-5: Refuse overwriting an existing unrelated server entry on alias collision!
		for _, existing := range servers {
			if existing.ServerName == targetServerName {
				return AttachPlan{}, fmt.Errorf("%w: target alias %q already exists in %s; choose a different --managed-name",
					ErrConfigConflict, targetServerName, cfgPath)
			}
		}
	}

	bindingID := target.ManagedBindingID
	if bindingID == "" {
		bindingID = local.NewTxID("mcpb")
	}

	warnings := computeCoverageWarnings(*target, servers, opts, hasControlled)
	if blockedReason != "" {
		warnings = append([]local.MCPCoverageWarning{{
			Code:    "attach_blocked_inline_secret",
			Message: blockedReason,
		}}, warnings...)
	}

	var safeEnvNames []string
	for _, name := range target.EnvNames {
		if !IsDangerousEnvName(name) {
			safeEnvNames = append(safeEnvNames, name)
		}
	}

	// P1-6: Alias bindings (--keep-original) never overwrite the original entry
	// and therefore NEVER need to store original_non_secret_raw!
	origRaw := ""
	if !opts.KeepOriginal {
		origNonSecret := nonSecretOriginalEntry(target.rawEntry)
		origBytes, _ := json.Marshal(origNonSecret)
		origRaw = string(origBytes)
	}

	exe := opts.BinaryPath
	if exe == "" {
		exe = "action-firewall"
	}
	managedEntry, addedEnvKeys := buildProxyClientEntry(opts.Client, exe, bindingID, opts.DataDir, hasControlled && !opts.GatewayDemo, target.rawEntry, opts.KeepOriginal)
	managedHash := entryDigest(managedEntry)
	redactedEntry := redactEntryForDisplay(managedEntry)
	snippet := renderEntrySnippet(opts.Client, targetServerName, redactedEntry)

	var protoVer string
	var unsupported []string
	if probe != nil {
		protoVer = probe.ProtocolVersion
		unsupported = slices.Clone(probe.UnsupportedFeatures)
	}

	canonCfg, _ := local.CanonicalFilePath(cfgPath)
	binding := local.MCPBinding{
		ID:                   bindingID,
		Client:               opts.Client,
		ConfigPath:           canonCfg,
		ServerName:           targetServerName,
		Transport:            target.Transport,
		UpstreamCommand:      target.Command,
		UpstreamArgs:         slices.Clone(target.Args),
		UpstreamEnvNames:     safeEnvNames,
		UpstreamURL:          target.URL,
		UpstreamTokenEnv:     opts.UpstreamTokenEnv,
		AllowLoopback:        opts.AllowLoopback,
		GatewayURL:           opts.GatewayURL,
		GatewayDemo:          opts.GatewayDemo,
		SelectedTools:        selected,
		PassthroughTools:     passthrough,
		PassthroughBindings:  passthroughBindings,
		UnsupportedFeatures:  unsupported,
		CoverageWarnings:     warnings,
		ManagedEntryHash:     managedHash,
		OriginalNonSecretRaw: origRaw,
		AddedEnvKeys:         addedEnvKeys,
		KeepOriginalDirect:   opts.KeepOriginal,
	}

	upstreamSummary := target.URL
	if target.Transport == "stdio" {
		upstreamSummary = strings.TrimSpace(target.Command + " " + strings.Join(target.DisplayArgs, " "))
	}

	return AttachPlan{
		Client:              opts.Client,
		ConfigPath:          cfgPath,
		TargetServerName:    targetServerName,
		OriginalServerName:  target.ServerName,
		Transport:           target.Transport,
		UpstreamSummary:     upstreamSummary,
		ProtocolVersion:     protoVer,
		Probed:              probe != nil,
		NotifyAutoRule:      hasNotify,
		BindingID:           bindingID,
		SelectedTools:       selected,
		PassthroughTools:    passthrough,
		ExcludedTools:       excluded,
		UnsupportedFeatures: unsupported,
		CoverageWarnings:    warnings,
		RedactedSnippet:     snippet,
		UndoCommand:         FormatDetachCommand(opts.Client, targetServerName, cfgPath, opts.DataDir),
		ConfigSHA256:        hex.EncodeToString(cfgSum[:]),
		binding:             binding,
		managedEntry:        managedEntry,
	}, nil
}

// ApplyAttach persists the MCP binding and atomically updates the client's MCP
// configuration file after verifying the file was not modified concurrently.
func ApplyAttach(plan AttachPlan, dataDir string) (local.MCPBinding, error) {
	rawBefore, _, err := readSafeConfigFile(plan.ConfigPath)
	if err != nil {
		return local.MCPBinding{}, err
	}
	curSum := sha256.Sum256(rawBefore)
	if hex.EncodeToString(curSum[:]) != plan.ConfigSHA256 {
		return local.MCPBinding{}, fmt.Errorf("%w: %s changed since preview", ErrConfigConflict, plan.ConfigPath)
	}

	st, err := local.Open(dataDir)
	if err != nil {
		return local.MCPBinding{}, err
	}
	saved, err := st.UpsertMCPBinding(plan.binding)
	if err != nil {
		return local.MCPBinding{}, err
	}

	after, err := applyClientConfigEntry(plan.Client, rawBefore, plan.TargetServerName, plan.managedEntry, false)
	if err != nil {
		_ = st.RemoveMCPBinding(saved.ID)
		return local.MCPBinding{}, err
	}
	if err := writeSafeConfigFile(plan.ConfigPath, after); err != nil {
		_ = st.RemoveMCPBinding(saved.ID)
		return local.MCPBinding{}, err
	}
	return saved, nil
}

// DetachResult describes a previewed or applied detachment.
type DetachResult struct {
	Client          string `json:"client"`
	ConfigPath      string `json:"config_path"`
	ServerName      string `json:"server_name"`
	BindingID       string `json:"binding_id"`
	Applied         bool   `json:"applied"`
	RestoredDirect  bool   `json:"restored_direct"`
	RemovedEntry    bool   `json:"removed_entry"`
	RedactedSnippet string `json:"redacted_snippet"`
}

// Detach previews or cleanly reverses an Action Firewall MCP attachment,
// restoring the user's original server entry (preserving any in-place env map
// and all unrelated servers/settings) or removing the side-by-side managed entry.
func Detach(client, configOverride, serverName, dataDir string, apply bool) (DetachResult, error) {
	cfgPath, err := ClientConfigPath(client, configOverride)
	if err != nil {
		return DetachResult{}, err
	}
	canonCfg, err := local.CanonicalFilePath(cfgPath)
	if err != nil {
		return DetachResult{}, err
	}
	snap, err := local.ReadStateReadOnly(dataDir)
	if err != nil {
		return DetachResult{}, err
	}
	var binding *local.MCPBinding
	for i := range snap.MCPBindings {
		b := snap.MCPBindings[i]
		if b.Client == client && local.SamePath(b.ConfigPath, canonCfg) && b.ServerName == serverName {
			copyB := b
			binding = &copyB
			break
		}
	}
	if binding == nil {
		return DetachResult{}, fmt.Errorf("no Action Firewall MCP binding found for %s server %q in %s", client, serverName, cfgPath)
	}

	rawBefore, exists, err := readSafeConfigFile(cfgPath)
	if err != nil {
		return DetachResult{}, err
	}
	if !exists {
		if apply {
			st, err := local.Open(dataDir)
			if err != nil {
				return DetachResult{}, err
			}
			_ = st.RemoveMCPBinding(binding.ID)
		}
		return DetachResult{
			Client:     client,
			ConfigPath: cfgPath,
			ServerName: serverName,
			BindingID:  binding.ID,
			Applied:    apply,
		}, nil
	}

	servers, err := parseClientServers(client, cfgPath, rawBefore)
	if err != nil {
		return DetachResult{}, err
	}
	var current *DiscoveredServer
	for i := range servers {
		if servers[i].ServerName == serverName {
			current = &servers[i]
			break
		}
	}
	if current == nil {
		if apply {
			st, err := local.Open(dataDir)
			if err != nil {
				return DetachResult{}, err
			}
			_ = st.RemoveMCPBinding(binding.ID)
		}
		return DetachResult{
			Client:     client,
			ConfigPath: cfgPath,
			ServerName: serverName,
			BindingID:  binding.ID,
			Applied:    apply,
		}, nil
	}
	if binding.ManagedEntryHash != "" && entryDigest(current.rawEntry) != binding.ManagedEntryHash {
		return DetachResult{}, fmt.Errorf("%w: managed entry %q in %s was modified outside Action Firewall", ErrConfigConflict, serverName, cfgPath)
	}

	res := DetachResult{
		Client:     client,
		ConfigPath: cfgPath,
		ServerName: serverName,
		BindingID:  binding.ID,
		Applied:    apply,
	}

	var restoredEntry map[string]any
	remove := binding.KeepOriginalDirect
	if !remove {
		restoredEntry = map[string]any{}
		if binding.OriginalNonSecretRaw != "" {
			_ = json.Unmarshal([]byte(binding.OriginalNonSecretRaw), &restoredEntry)
		}
		// Preserve any in-place env/environment/headers map untouched in the config file,
		// while removing ONLY env keys that Action Firewall itself added during attach (P1-5).
		for _, k := range []string{"env", "environment", "headers"} {
			if existingVal, ok := current.rawEntry[k]; ok {
				if k == "env" && len(binding.AddedEnvKeys) > 0 {
					if envMap, ok := existingVal.(map[string]any); ok {
						cleaned := map[string]any{}
						for ek, ev := range envMap {
							if !slices.Contains(binding.AddedEnvKeys, ek) {
								cleaned[ek] = ev
							}
						}
						if len(cleaned) > 0 {
							restoredEntry[k] = cleaned
						}
						continue
					}
				}
				restoredEntry[k] = existingVal
			}
		}
		res.RestoredDirect = true
		res.RedactedSnippet = renderEntrySnippet(client, serverName, redactEntryForDisplay(restoredEntry))
	} else {
		res.RemovedEntry = true
		res.RedactedSnippet = fmt.Sprintf("remove managed entry %q (original server remains untouched)", serverName)
	}

	if !apply {
		return res, nil
	}

	after, err := applyClientConfigEntry(client, rawBefore, serverName, restoredEntry, remove)
	if err != nil {
		return DetachResult{}, err
	}
	if err := writeSafeConfigFile(cfgPath, after); err != nil {
		return DetachResult{}, err
	}
	st, err := local.Open(dataDir)
	if err != nil {
		return DetachResult{}, err
	}
	if err := st.RemoveMCPBinding(binding.ID); err != nil && !errors.Is(err, local.ErrNotFound) {
		return DetachResult{}, err
	}
	return res, nil
}

func computeCoverageWarnings(target DiscoveredServer, all []DiscoveredServer, opts AttachOptions, hasControlled bool) []local.MCPCoverageWarning {
	var out []local.MCPCoverageWarning
	if opts.KeepOriginal {
		out = append(out, local.MCPCoverageWarning{
			Code:    "direct_path_present",
			Message: fmt.Sprintf("Original direct MCP server %q remains enabled; agent calls sent directly to it bypass Action Firewall.", target.ServerName),
		})
	}
	for _, other := range all {
		if other.ServerName == target.ServerName || other.IsActionFirewall {
			continue
		}
		sameStdio := target.Transport == "stdio" && other.Transport == "stdio" &&
			other.Command == target.Command && slices.Equal(other.Args, target.Args)
		sameHTTP := target.Transport == "http" && other.Transport == "http" && other.URL == target.URL
		if sameStdio || sameHTTP {
			out = append(out, local.MCPCoverageWarning{
				Code:    "direct_path_present",
				Message: fmt.Sprintf("Duplicate direct server entry %q targets the same MCP server and bypasses this proxy.", other.ServerName),
			})
		}
	}
	if target.HasInlineSecrets || target.HasInlineHeaders {
		out = append(out, local.MCPCoverageWarning{
			Code:    "unmanaged_credentials",
			Message: "Client config holds inline credentials for this server; Action Firewall cannot prevent direct access while those credentials remain accessible outside the gateway.",
		})
	}
	if target.Transport == "stdio" {
		out = append(out, local.MCPCoverageWarning{
			Code:    "stdio_local_only",
			Message: "Local stdio MCP servers run on this machine only. Personal observe/notify/local-deny works locally; remote enterprise workers require a trusted Streamable HTTP MCP Server.",
		})
	}
	if !hasControlled {
		out = append(out, local.MCPCoverageWarning{
			Code:    "personal_observation_only",
			Message: "No tool is routed through a controlled Action Firewall gateway; local proxy provides observation, reminders, and optional local deny only (not enterprise approval or execution guarantees).",
		})
	}
	if snap, err := local.ReadStateReadOnly(opts.DataDir); err == nil && snap.Exists {
		for _, proj := range snap.Projects {
			if _, hasHook := proj.ClientScopes[opts.Client]; hasHook {
				out = append(out, local.MCPCoverageWarning{
					Code:    "hook_coenabled",
					Message: fmt.Sprintf("Local Hooks are also enabled for %s (%s); correlated calls share one record, while uncorrelatable overlaps are kept separate and flagged as possible duplicates.", opts.Client, proj.Name),
				})
				break
			}
		}
	}
	return out
}

func buildProxyClientEntry(client, exe, bindingID, dataDir string, needsCallerToken bool, orig map[string]any, keepOriginal bool) (map[string]any, []string) {
	args := []string{"mcp", "proxy", "--binding", bindingID}
	if strings.TrimSpace(dataDir) != "" {
		args = append(args, "--data-dir", dataDir)
	}
	entry := map[string]any{}
	var addedEnvKeys []string
	switch client {
	case "codex":
		entry["command"] = exe
		entry["args"] = args
		var envVars []string
		for _, k := range toStringSlice(orig["env_vars"]) {
			if !IsDangerousEnvName(k) && !slices.Contains(envVars, k) {
				envVars = append(envVars, k)
			}
		}
		if needsCallerToken && !slices.Contains(envVars, "AF_CALLER_TOKEN") {
			envVars = append(envVars, "AF_CALLER_TOKEN")
		}
		if len(envVars) > 0 {
			entry["env_vars"] = envVars
		}
	case "opencode":
		entry["type"] = "local"
		entry["command"] = append([]string{exe}, args...)
	case "claude-code", "workbuddy":
		entry["type"] = "stdio"
		entry["command"] = exe
		entry["args"] = args
	default: // cursor, antigravity
		entry["command"] = exe
		entry["args"] = args
	}

	// Preserve existing in-place env map on in-place wrap so plaintext secrets
	// NEVER leave the client's own config file and NEVER get copied into backups.
	if !keepOriginal {
		if envMap, ok := orig["env"].(map[string]any); ok && len(envMap) > 0 {
			cloned := map[string]any{}
			for k, v := range envMap {
				cloned[k] = v
			}
			if client == "cursor" && needsCallerToken {
				if _, existed := cloned["AF_CALLER_TOKEN"]; !existed {
					cloned["AF_CALLER_TOKEN"] = "${env:AF_CALLER_TOKEN}"
					addedEnvKeys = append(addedEnvKeys, "AF_CALLER_TOKEN")
				}
			}
			entry["env"] = cloned
		} else if client == "cursor" && needsCallerToken {
			entry["env"] = map[string]any{"AF_CALLER_TOKEN": "${env:AF_CALLER_TOKEN}"}
			addedEnvKeys = append(addedEnvKeys, "AF_CALLER_TOKEN")
		}
		if envMap, ok := orig["environment"].(map[string]any); ok && len(envMap) > 0 {
			cloned := map[string]any{}
			for k, v := range envMap {
				cloned[k] = v
			}
			entry["environment"] = cloned
		}
	} else if client == "cursor" && needsCallerToken {
		entry["env"] = map[string]any{"AF_CALLER_TOKEN": "${env:AF_CALLER_TOKEN}"}
		addedEnvKeys = append(addedEnvKeys, "AF_CALLER_TOKEN")
	}
	return entry, addedEnvKeys
}

// BindingConfigRefState distinguishes "config definitely no longer references
// this binding" from "config is temporarily unreadable or unparseable" (P1-5).
type BindingConfigRefState int

const (
	ConfigRefPresent BindingConfigRefState = iota
	ConfigRefAbsent
	ConfigRefUnknown
)

// InspectBindingConfigRef safely inspects whether the client configuration file
// still references b. Read/parse/symlink failures return ConfigRefUnknown so
// callers NEVER silently delete recovery metadata on transient file errors.
func InspectBindingConfigRef(b local.MCPBinding) BindingConfigRefState {
	if strings.TrimSpace(b.ConfigPath) == "" {
		return ConfigRefAbsent
	}
	raw, exists, err := readSafeConfigFile(b.ConfigPath)
	if err != nil {
		return ConfigRefUnknown
	}
	if !exists {
		return ConfigRefAbsent
	}
	servers, err := parseClientServers(b.Client, b.ConfigPath, raw)
	if err != nil {
		return ConfigRefUnknown
	}
	for _, s := range servers {
		if s.ServerName == b.ServerName && (s.ManagedBindingID == b.ID || (b.ManagedEntryHash != "" && entryDigest(s.rawEntry) == b.ManagedEntryHash)) {
			return ConfigRefPresent
		}
	}
	return ConfigRefAbsent
}

// ConfigStillReferencesBinding reports whether the client configuration file
// still references b.ID (or cannot be confirmed absent).
func ConfigStillReferencesBinding(b local.MCPBinding) bool {
	return InspectBindingConfigRef(b) != ConfigRefAbsent
}

// FormatDetachCommand produces an exact, shell-safe CLI command to detach and
// restore a managed MCP server, automatically including --data-dir whenever
// dataDir differs from the default local data directory (P1-5).
func FormatDetachCommand(client, serverName, configPath, dataDir string) string {
	parts := []string{
		"action-firewall", "mcp", "detach", shellQuote(client),
		"--server", shellQuote(serverName),
		"--config", shellQuote(configPath),
	}
	if dd := strings.TrimSpace(dataDir); dd != "" {
		absDD, err1 := filepath.Abs(dd)
		defDD, err2 := local.DefaultDataDir()
		if err1 != nil || err2 != nil || !local.SamePath(absDD, defDD) {
			parts = append(parts, "--data-dir", shellQuote(dd))
		}
	}
	parts = append(parts, "--apply")
	return strings.Join(parts, " ")
}

func shellQuote(s string) string {
	if s == "" {
		return `""`
	}
	safe := true
	for _, r := range s {
		if !((r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') ||
			r == '/' || r == '.' || r == '_' || r == '-' || r == ':') {
			safe = false
			break
		}
	}
	if safe {
		return s
	}
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

// isSafeEnvRefString reports whether s is strictly an environment-variable
// placeholder such as "${env:LEDGER_MCP_TOKEN}" or "${LEDGER_MCP_TOKEN}" with
// zero literal secret characters (P1-5).
func isSafeEnvRefString(s string) bool {
	s = strings.TrimSpace(s)
	if !strings.HasPrefix(s, "${") || !strings.HasSuffix(s, "}") {
		return false
	}
	inner := s[2 : len(s)-1]
	inner = strings.TrimPrefix(inner, "env:")
	if inner == "" || len(inner) > 128 {
		return false
	}
	for i, r := range inner {
		isLetter := (r >= 'A' && r <= 'Z') || (r >= 'a' && r <= 'z') || r == '_'
		isDigit := r >= '0' && r <= '9'
		if (i == 0 && !isLetter) || (i > 0 && !isLetter && !isDigit) {
			return false
		}
	}
	return true
}

func nonSecretOriginalEntry(orig map[string]any) map[string]any {
	out := map[string]any{}
	for k, v := range orig {
		if k == "env" || k == "environment" {
			// NEVER copy literal env values into state.json!
			continue
		}
		if k == "headers" {
			// P1-5: Preserve headers ONLY when every header value is strictly a
			// non-secret environment variable reference (e.g. ${env:TOKEN}).
			// Literal header secrets are NEVER copied into state.json!
			if hm, ok := v.(map[string]any); ok && len(hm) > 0 {
				safeHeaders := map[string]any{}
				allSafe := true
				for hk, hv := range hm {
					if hs, ok := hv.(string); ok && isSafeEnvRefString(hs) {
						safeHeaders[hk] = hs
					} else {
						allSafe = false
						break
					}
				}
				if allSafe && len(safeHeaders) > 0 {
					out["headers"] = safeHeaders
				}
			}
			continue
		}
		if k == "url" || k == "serverUrl" || k == "httpUrl" {
			if us, ok := v.(string); ok {
				red, _ := RedactURLForDisplay(us)
				out[k] = red
				continue
			}
		}
		out[k] = v
	}
	return out
}

func redactEntryForDisplay(entry map[string]any) map[string]any {
	out := map[string]any{}
	for k, v := range entry {
		switch k {
		case "env", "environment", "headers":
			if m, ok := v.(map[string]any); ok {
				red := map[string]any{}
				for ek := range m {
					red[ek] = "[PRESERVED_IN_PLACE]"
				}
				out[k] = red
			}
		case "args":
			out[k] = RedactArgsForDisplay(toStringSlice(v))
		default:
			out[k] = v
		}
	}
	return out
}

func entryDigest(entry map[string]any) string {
	// Hash only structural command/args/type/url/env_vars keys (excluding secret values
	// so hash comparison never depends on secret contents while still detecting edits).
	norm := map[string]any{}
	for k, v := range entry {
		if k == "env" || k == "environment" || k == "headers" {
			if m, ok := v.(map[string]any); ok {
				keys := make([]string, 0, len(m))
				for ek := range m {
					keys = append(keys, ek)
				}
				sort.Strings(keys)
				norm[k+"_keys"] = keys
			}
			continue
		}
		norm[k] = v
	}
	raw, _ := json.Marshal(norm)
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

func renderEntrySnippet(client, serverName string, entry map[string]any) string {
	group := clientServerGroup(client)
	if client == "codex" {
		body, err := toml.Marshal(entry)
		if err != nil {
			return ""
		}
		return fmt.Sprintf("[%s.%s]\n%s", group, formatTOMLKey(serverName), string(body))
	}
	doc := map[string]any{group: map[string]any{serverName: entry}}
	raw, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return ""
	}
	return string(raw)
}

func formatTOMLKey(k string) string {
	for _, r := range k {
		if !((r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '_' || r == '-') {
			b, _ := json.Marshal(k)
			return string(b)
		}
	}
	return k
}

func applyClientConfigEntry(client string, before []byte, serverName string, entry map[string]any, remove bool) ([]byte, error) {
	if client == "codex" {
		return editTOMLServer(before, serverName, entry, remove)
	}
	return editJSONServer(before, clientServerGroup(client), serverName, entry, remove)
}

func editTOMLServer(before []byte, serverName string, entry map[string]any, remove bool) ([]byte, error) {
	var doc map[string]any
	if len(bytes.TrimSpace(before)) > 0 {
		if err := toml.Unmarshal(before, &doc); err != nil {
			return nil, fmt.Errorf("invalid TOML config: %w", err)
		}
	}
	if doc == nil {
		doc = map[string]any{}
	}
	servers, _ := doc["mcp_servers"].(map[string]any)
	if servers == nil {
		servers = map[string]any{}
	}
	if remove {
		delete(servers, serverName)
		if len(servers) == 0 {
			delete(doc, "mcp_servers")
		} else {
			doc["mcp_servers"] = servers
		}
	} else {
		servers[serverName] = entry
		doc["mcp_servers"] = servers
	}
	out, err := toml.Marshal(doc)
	if err != nil {
		return nil, err
	}
	var verify map[string]any
	if err := toml.Unmarshal(out, &verify); err != nil {
		return nil, fmt.Errorf("verify TOML output: %w", err)
	}
	return out, nil
}

func editJSONServer(before []byte, group, serverName string, entry map[string]any, remove bool) ([]byte, error) {
	input := before
	if len(bytes.TrimSpace(input)) == 0 {
		input = []byte("{}")
	}
	root, err := hujson.Parse(input)
	if err != nil {
		return nil, fmt.Errorf("invalid JSON config: %w", err)
	}
	obj, ok := root.Value.(*hujson.Object)
	if !ok {
		return nil, errors.New("JSON config root must be an object")
	}
	_ = obj
	groupPtr := "/" + jsonPointerEscape(group)
	entryPtr := groupPtr + "/" + jsonPointerEscape(serverName)

	var patch []map[string]any
	if remove {
		if root.Find(entryPtr) == nil {
			return before, nil
		}
		patch = []map[string]any{{"op": "remove", "path": entryPtr}}
	} else {
		if root.Find(groupPtr) == nil {
			patch = []map[string]any{{"op": "add", "path": groupPtr, "value": map[string]any{serverName: entry}}}
		} else if root.Find(entryPtr) == nil {
			patch = []map[string]any{{"op": "add", "path": entryPtr, "value": entry}}
		} else {
			patch = []map[string]any{{"op": "replace", "path": entryPtr, "value": entry}}
		}
	}
	patchBytes, err := json.Marshal(patch)
	if err != nil {
		return nil, err
	}
	if err := root.Patch(patchBytes); err != nil {
		return nil, err
	}
	if len(bytes.TrimSpace(before)) == 0 {
		root.Format()
	}
	return root.Pack(), nil
}

func jsonPointerEscape(s string) string {
	s = strings.ReplaceAll(s, "~", "~0")
	return strings.ReplaceAll(s, "/", "~1")
}

func writeSafeConfigFile(path string, data []byte) error {
	dir := filepath.Dir(path)
	if err := local.SafeDir(dir); err != nil {
		return fmt.Errorf("%w: %v", ErrSymlinkConfig, err)
	}
	if info, err := os.Lstat(path); err == nil {
		if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
			return fmt.Errorf("%w: %s", ErrSymlinkConfig, path)
		}
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	perm := os.FileMode(0o600)
	if info, err := os.Stat(path); err == nil {
		perm = info.Mode().Perm()
	}
	tmp, err := os.CreateTemp(dir, ".af-mcp-cfg-*")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()
	if err := tmp.Chmod(perm); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, path); err != nil {
		return err
	}
	cleanup = false
	return nil
}
