//go:build !js

// Package localhooks manages reversible, project-scoped Hook installation,
// status inspection, and removal for Codex and Claude Code.
//
// Supported v1.7.0 clients:
//   - claude-code: <project>/.claude/settings.local.json (top-level "hooks" object;
//     registers PostToolUse, PostToolUseFailure, and PreToolUse for selected tool categories).
//   - codex: <project>/.codex/hooks.json (top-level "hooks" object; registers PostToolUse
//     and PreToolUse for selected tool categories; also inspects $CODEX_HOME/config.toml
//     for codex_hooks feature status without silently modifying user global config).
//
// Non-tool events (UserPromptSubmit, Stop, SessionStart, SessionEnd, etc.) are
// NEVER registered. All existing hooks and unrelated settings are preserved in order.
package localhooks

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"unicode"

	"github.com/ZhangX-Byte/action-firewall/internal/local"
	"github.com/pelletier/go-toml/v2"
)

const (
	ClientClaudeCode = "claude-code"
	ClientCodex      = "codex"
)

var SupportedClients = []string{ClientCodex, ClientClaudeCode}

var (
	ErrUnsupportedClient   = errors.New("unsupported hook client; choose codex or claude-code")
	ErrConfigChanged       = errors.New("client hook configuration changed since preview; run plan again")
	ErrInvalidConfig       = errors.New("existing hook configuration is invalid JSON; no changes made")
	ErrConfirmMismatch     = errors.New("confirmation digest does not match current preview; run plan again")
	ErrManagedHookModified = errors.New("an Action Firewall hook entry was manually modified; resolve the conflict before applying")
	ErrConfigAlreadyBound  = local.ErrConfigAlreadyBound
)

// Options controls hook planning, installation, status inspection, and removal.
type Options struct {
	Client     string   // "codex" or "claude-code"
	ProjectDir string   // target project directory (default cwd)
	ConfigPath string   // optional explicit override config path
	DataDir    string   // private local data dir (default ~/.action-firewall/local)
	BinaryPath string   // path to action-firewall executable
	Tools      []string // categories: "file", "terminal", "mcp" (default: file, terminal)
	MCPTools   []string // explicit MCP tool patterns or server names when "mcp" selected
}

// Plan describes the exact Action Firewall managed changes, scope, data
// destination, and reusable apply/undo commands before any disk write occurs.
// It NEVER echoes unrelated user settings, env vars, or existing hook commands.
type Plan struct {
	Operation       string            `json:"operation"` // "install" or "remove"
	Client          string            `json:"client"`
	ProjectID       string            `json:"project_id"`
	ProjectPath     string            `json:"project_path"`
	ConfigPath      string            `json:"config_path"`
	DataDir         string            `json:"data_dir"`
	BinaryPath      string            `json:"binary_path"`
	Categories      []string          `json:"categories"`
	MCPTools        []string          `json:"mcp_tools,omitempty"`
	Events          []string          `json:"events"`
	Matcher         string            `json:"matcher"`
	FileWillChange  bool              `json:"file_will_change"`
	AuthWillChange  bool              `json:"auth_will_change"`
	WillChange      bool              `json:"will_change"`
	ConfirmDigest   string            `json:"confirm"`
	ManagedChanges  []ManagedChange   `json:"managed_changes"`
	Conflicts       []ManagedConflict `json:"conflicts,omitempty"`
	DiffPreview     string            `json:"diff_preview"`
	ApplyCommand    string            `json:"apply_command"`
	UndoCommand     string            `json:"undo_command"`
	ReloadNotes     []string          `json:"reload_notes"`
	PrivacySummary  string            `json:"privacy_summary"`
	beforeBytes     []byte
	afterBytes      []byte
	existedBefore   bool
	resolvedProject string
	bindingPath     string
	isCustomConfig  bool
	authBefore      bool
	catsBefore      []string
	mcpBefore       []string
	managedRecords  []local.ManagedHookRecord
}

// ManagedConflict reports a previously installed Action Firewall hook entry
// that appears to have been manually edited by the user and is therefore
// preserved untouched instead of being silently overwritten or deleted.
type ManagedConflict struct {
	Event  string `json:"event"`
	Reason string `json:"reason"`
}

// ManagedChange describes one Action Firewall managed hook entry to add, update, or remove.
type ManagedChange struct {
	Action  string `json:"action"` // "add" | "update" | "remove"
	Event   string `json:"event"`
	Matcher string `json:"matcher,omitempty"`
	Command string `json:"command,omitempty"`
}

// ClientStatus reports separate, verifiable states for one client in one project:
// tool installation, config written, binary path health, reload/trust prerequisites,
// and whether real events have been received.
type ClientStatus struct {
	Client             string            `json:"client"`
	ProjectID          string            `json:"project_id"`
	ProjectPath        string            `json:"project_path"`
	ConfigPath         string            `json:"config_path"`
	OtherConfigPaths   []string          `json:"other_config_paths,omitempty"`
	ClientInstalled    bool              `json:"client_installed"`
	ClientBinaryPath   string            `json:"client_binary_path,omitempty"`
	ClientVersion      string            `json:"client_version,omitempty"`
	ClientNote         string            `json:"client_note,omitempty"`
	ConfigWritten      bool              `json:"config_written"`
	RegisteredEvents   []string          `json:"registered_events,omitempty"`
	HookBinaryPath     string            `json:"hook_binary_path,omitempty"`
	BinaryStatus       string            `json:"binary_status"` // "current" | "outdated" | "missing" | "not_configured"
	Conflicts          []ManagedConflict `json:"conflicts,omitempty"`
	ClientReadyNote    string            `json:"client_ready_note,omitempty"`
	CodexHooksEnabled  *bool             `json:"codex_hooks_enabled,omitempty"`
	ProjectAuthorized  bool              `json:"project_authorized"`
	Paused             bool              `json:"paused"`
	RealEventsReceived int64             `json:"real_events_received"`
	LastEventAt        string            `json:"last_event_at,omitempty"`
	RepairCommand      string            `json:"repair_command,omitempty"`
	CleanupCommand     string            `json:"cleanup_command,omitempty"`
}

func normalizeClient(c string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(c)) {
	case "codex":
		return ClientCodex, nil
	case "claude", "claude-code", "claude_code":
		return ClientClaudeCode, nil
	default:
		return "", ErrUnsupportedClient
	}
}

func normalizeCategories(raw []string, mcpTools []string) ([]string, error) {
	if len(raw) == 0 {
		if len(mcpTools) > 0 {
			// When the user explicitly specifies --mcp-tools without --tools,
			// restrict scope strictly to MCP rather than silently adding file/terminal.
			return []string{"mcp"}, nil
		}
		return []string{"file", "terminal"}, nil
	}
	seen := map[string]bool{}
	var out []string
	for _, item := range raw {
		for _, part := range strings.Split(item, ",") {
			p := strings.ToLower(strings.TrimSpace(part))
			if p == "" {
				continue
			}
			switch p {
			case "file", "files", "file_edit", "edit":
				p = "file"
			case "terminal", "shell", "bash":
				p = "terminal"
			case "mcp":
				p = "mcp"
			default:
				return nil, fmt.Errorf("%w: unknown tool category %q (choose file, terminal, mcp)", local.ErrInvalidInput, part)
			}
			if !seen[p] {
				seen[p] = true
				out = append(out, p)
			}
		}
	}
	if len(out) == 0 {
		return []string{"file", "terminal"}, nil
	}
	return out, nil
}

// resolveAndValidateConfigPath separates the actual target path on disk
// (preserving symlinks so they are detected and refused before any read/write)
// from the canonical binding path used to identify the same binding across runs.
func resolveAndValidateConfigPath(client, rawProjDir, canonProj, override string) (targetPath string, bindingPath string, isCustom bool, err error) {
	isCustom = strings.TrimSpace(override) != ""
	if !isCustom {
		switch client {
		case ClientClaudeCode:
			targetPath = filepath.Join(canonProj, ".claude", "settings.local.json")
		case ClientCodex:
			targetPath = filepath.Join(canonProj, ".codex", "hooks.json")
		default:
			return "", "", false, ErrUnsupportedClient
		}
		if err := validateConfigTargetPath(canonProj, targetPath, false); err != nil {
			return "", "", false, err
		}
		bindingPath, err = local.CanonicalFilePath(targetPath)
		if err != nil {
			return "", "", false, err
		}
		return targetPath, bindingPath, false, nil
	}

	absCfg, err := filepath.Abs(override)
	if err != nil {
		return "", "", true, err
	}
	absProj, _ := filepath.Abs(rawProjDir)
	sep := string(filepath.Separator)
	if absProj != "" && strings.HasPrefix(filepath.Clean(absCfg), filepath.Clean(absProj)+sep) {
		rel := strings.TrimPrefix(filepath.Clean(absCfg), filepath.Clean(absProj)+sep)
		targetPath = filepath.Join(canonProj, rel)
		if err := validateNoSymlinksBelow(canonProj, targetPath); err != nil {
			return "", "", true, err
		}
	} else {
		targetPath = filepath.Clean(absCfg)
		if err := validateConfigTargetPath(canonProj, targetPath, true); err != nil {
			return "", "", true, err
		}
	}
	bindingPath, err = local.CanonicalFilePath(targetPath)
	if err != nil {
		return "", "", true, err
	}
	return targetPath, bindingPath, true, nil
}

// validateConfigTargetPath ensures the target config file and its containing
// client settings directory are NOT symlinks (protecting shared external files
// while still supporting canonical project root aliases).
func validateConfigTargetPath(canonProj, targetPath string, isCustom bool) error {
	if !isCustom {
		if err := validateNoSymlinksBelow(canonProj, targetPath); err != nil {
			return err
		}
		// Ensure target lies strictly within canonProj.
		if _, ok := local.RelativeWithinProject(canonProj, targetPath); !ok {
			return fmt.Errorf("refusing client hook config path outside project %s", targetPath)
		}
		return nil
	}
	// Custom explicit config path: check whether it sits under canonProj (allowing
	// project root aliases) or validate full parent directory chain with SafeDir.
	sep := string(filepath.Separator)
	if canonProj != "" && strings.HasPrefix(filepath.Clean(targetPath), filepath.Clean(canonProj)+sep) {
		return validateNoSymlinksBelow(canonProj, targetPath)
	}
	if err := local.SafeDir(filepath.Dir(targetPath)); err != nil {
		return err
	}
	return validateTargetLeafNotSymlink(targetPath)
}

func validateNoSymlinksBelow(baseDir, targetPath string) error {
	rel, err := filepath.Rel(baseDir, targetPath)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) || filepath.IsAbs(rel) {
		return fmt.Errorf("refusing hook config path outside project boundary: %s", targetPath)
	}
	parts := strings.Split(filepath.Clean(rel), string(filepath.Separator))
	cur := filepath.Clean(baseDir)
	for i, part := range parts {
		if part == "" || part == "." {
			continue
		}
		cur = filepath.Join(cur, part)
		isLeaf := i == len(parts)-1
		info, lErr := os.Lstat(cur)
		if errors.Is(lErr, os.ErrNotExist) {
			continue
		}
		if lErr != nil {
			return lErr
		}
		if info.Mode()&os.ModeSymlink != 0 {
			if isLeaf {
				return fmt.Errorf("refusing symlinked hook config file at %s", cur)
			}
			return fmt.Errorf("refusing symlinked client settings directory at %s", cur)
		}
		if isLeaf {
			if !info.Mode().IsRegular() {
				return fmt.Errorf("refusing non-regular hook config file at %s", cur)
			}
		} else if !info.IsDir() {
			return fmt.Errorf("refusing non-directory path component at %s", cur)
		}
	}
	return nil
}

func validateTargetLeafNotSymlink(targetPath string) error {
	info, err := os.Lstat(targetPath)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return fmt.Errorf("refusing symlink or non-regular config file at %s", targetPath)
	}
	return nil
}

// resolveConfigPath is retained for internal tests that compute the default config location.
func lookupBoundConfigPath(snap local.ReadOnlySnapshot, projID, canonProj, client string) string {
	for _, p := range snap.Projects {
		if p.ID == projID || local.SamePath(p.CanonicalPath, canonProj) {
			if sc, ok := p.ClientScopes[client]; ok && strings.TrimSpace(sc.ConfigPath) != "" {
				return sc.ConfigPath
			}
		}
	}
	for _, b := range snap.InstalledHooks {
		sameProj := b.ProjectID == projID || (b.ProjectPath != "" && local.SamePath(b.ProjectPath, canonProj))
		if sameProj && b.Client == client && strings.TrimSpace(b.ConfigPath) != "" {
			return b.ConfigPath
		}
	}
	return ""
}

// findOtherBoundConfig checks whether (data-dir, project, client) already has
// an active or installed hook binding for a DIFFERENT config file path.
// Allowing only one bound config per (data-dir, project, client) prevents
// ambiguous authorization and duplicate hook ingestion into the same store.
func findOtherBoundConfig(snap local.ReadOnlySnapshot, projID, canonProj, client, bindingPath string) string {
	canonOrRaw := func(p string) string {
		p = strings.TrimSpace(p)
		if p == "" {
			return ""
		}
		if c, err := local.CanonicalFilePath(p); err == nil {
			return c
		}
		return p
	}
	for _, p := range snap.Projects {
		if p.ID == projID || local.SamePath(p.CanonicalPath, canonProj) {
			if sc, ok := p.ClientScopes[client]; ok {
				existing := canonOrRaw(sc.ConfigPath)
				if existing != "" && !local.SamePath(existing, bindingPath) {
					return existing
				}
			}
		}
	}
	for _, b := range snap.InstalledHooks {
		sameProj := b.ProjectID == projID || (b.ProjectPath != "" && local.SamePath(b.ProjectPath, canonProj))
		if sameProj && b.Client == client {
			existing := canonOrRaw(b.ConfigPath)
			if existing != "" && !local.SamePath(existing, bindingPath) {
				return existing
			}
		}
	}
	return ""
}

func resolveConfigPath(client, projectPath, override string) (string, error) {
	canonProj, err := local.CanonicalProjectPath(projectPath)
	if err != nil {
		return "", err
	}
	target, _, _, err := resolveAndValidateConfigPath(client, projectPath, canonProj, override)
	return target, err
}

func otherConfigPaths(client, projectPath, primary string) []string {
	home, _ := os.UserHomeDir()
	var cands []string
	switch client {
	case ClientClaudeCode:
		cands = append(cands, filepath.Join(projectPath, ".claude", "settings.json"))
		if home != "" {
			cands = append(cands, filepath.Join(home, ".claude", "settings.json"))
		}
	case ClientCodex:
		base := os.Getenv("CODEX_HOME")
		if base == "" && home != "" {
			base = filepath.Join(home, ".codex")
		}
		if base != "" {
			cands = append(cands, filepath.Join(base, "hooks.json"))
		}
	}
	var existing []string
	for _, p := range cands {
		if local.SamePath(p, primary) {
			continue
		}
		if fi, err := os.Lstat(p); err == nil && fi.Mode().IsRegular() {
			existing = append(existing, p)
		}
	}
	return existing
}

func buildMatcher(client string, categories, mcpTools []string) string {
	var parts []string
	for _, cat := range categories {
		switch cat {
		case "file":
			if client == ClientClaudeCode {
				parts = append(parts, "Edit", "Write", "MultiEdit", "NotebookEdit")
			} else {
				parts = append(parts, "apply_patch", "edit_file", "write_file", "create_file", "Edit", "Write")
			}
		case "terminal":
			if client == ClientClaudeCode {
				parts = append(parts, "Bash")
			} else {
				parts = append(parts, "Bash", "shell", "shell_command", "exec_command", "local_shell")
			}
		case "mcp":
			if len(mcpTools) == 0 {
				parts = append(parts, "mcp__.*")
			} else {
				for _, m := range mcpTools {
					m = strings.TrimSpace(m)
					if m == "" {
						continue
					}
					if strings.HasPrefix(m, "mcp__") {
						parts = append(parts, escapeMatcherLiteral(m))
					} else {
						parts = append(parts, "mcp__"+escapeMatcherLiteral(m)+"__.*")
					}
				}
			}
		}
	}
	return strings.Join(parts, "|")
}

func escapeMatcherLiteral(s string) string {
	var b strings.Builder
	for _, r := range s {
		if strings.ContainsRune(`.+?^$()[]{}|\`, r) {
			b.WriteByte('\\')
		}
		b.WriteRune(r)
	}
	return b.String()
}

func eventsForClient(client string) []string {
	if client == ClientClaudeCode {
		return []string{"PostToolUse", "PostToolUseFailure", "PreToolUse"}
	}
	return []string{"PostToolUse", "PreToolUse"}
}

// buildCommand constructs a portable, properly quoted hook command invoking
// `action-firewall hooks ingest` with explicit source, project, and data-dir.
func buildCommand(binPath, client, projectPath, dataDir string) string {
	if runtime.GOOS == "windows" && !safeWindowsHookArgs(binPath, client, projectPath, dataDir) {
		return ""
	}
	args := []string{
		quoteShellArg(binPath),
		"hooks", "ingest",
		"--source", client,
		"--project", quoteShellArg(projectPath),
	}
	if dataDir != "" {
		args = append(args, "--data-dir", quoteShellArg(dataDir))
	}
	return strings.Join(args, " ")
}

func quoteShellArg(s string) string {
	if runtime.GOOS == "windows" {
		return `"` + s + `"`
	}
	// POSIX single-quote escaping: completely safe against $, `, spaces, Unicode.
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

// Windows clients may interpret command strings with different shells. Do
// not emit a command when quoting alone cannot preserve a literal argument.
func safeWindowsHookArgs(args ...string) bool {
	for _, s := range args {
		if strings.ContainsAny(s, "\"%!$`&|<>^") || strings.HasSuffix(s, `\`) || strings.IndexFunc(s, unicode.IsControl) >= 0 {
			return false
		}
	}
	return true
}

type hookOwnership int

const (
	ownershipUnrelated hookOwnership = iota
	ownershipManagedExact
	ownershipManagedModified
	ownershipLegacyUnverified
)

// ownershipSpec binds hook ownership checks strictly to one client, project,
// canonical config file, data directory, and install-time hook fingerprints.
// Active collection authorization is strictly decoupled from hook ownership so
// revoking a project stops collection without losing cleanup fingerprints.
type ownershipSpec struct {
	Client                    string
	ProjectPath               string
	DataDir                   string
	ConfigPath                string
	ManagedHooks              []local.ManagedHookRecord
	HasInstalledBinding       bool
	LegacyWithoutFingerprints bool
	Authorized                bool
	AuthorizedCategories      []string
	AuthorizedMCPTools        []string
}

func sha256Hex(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

func computeManagedEntryHash(event, matcher string, hookObj map[string]any) string {
	canonical := map[string]any{
		"event":   event,
		"matcher": matcher,
		"hook":    hookObj,
	}
	b, _ := json.Marshal(canonical)
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func buildManagedHookRecords(events []string, matcher, command string) []local.ManagedHookRecord {
	hookObj := map[string]any{
		"type":    "command",
		"command": command,
		"timeout": 5,
	}
	cmdHash := sha256Hex(command)
	recs := make([]local.ManagedHookRecord, 0, len(events))
	for _, ev := range events {
		recs = append(recs, local.ManagedHookRecord{
			Event:         ev,
			Matcher:       matcher,
			Command:       command,
			CommandSHA256: cmdHash,
			EntrySHA256:   computeManagedEntryHash(ev, matcher, hookObj),
		})
	}
	return recs
}

// loadOwnershipSpec reads any existing install-time ownership binding for
// (client, project, cfgPath) strictly read-only: it NEVER creates directories,
// recovers commit.wal, drains spool/, mutates counters, or swallows corruption.
func loadOwnershipSpec(dataDir, client, canonProj, cfgPath string) (ownershipSpec, error) {
	snap, err := local.ReadStateReadOnly(dataDir)
	if err != nil {
		return ownershipSpec{}, err
	}
	return ownershipSpecFromReadOnly(snap, dataDir, client, canonProj, cfgPath), nil
}

func ownershipSpecFromReadOnly(snap local.ReadOnlySnapshot, dataDir, client, canonProj, cfgPath string) ownershipSpec {
	spec := ownershipSpec{
		Client:      client,
		ProjectPath: canonProj,
		DataDir:     dataDir,
		ConfigPath:  cfgPath,
	}
	projID := local.ProjectIDForPath(canonProj)

	// 1. Authoritative non-authorizing hook ownership bindings (survive project revoke).
	for _, b := range snap.InstalledHooks {
		sameProj := b.ProjectID == projID || (b.ProjectPath != "" && local.SamePath(b.ProjectPath, canonProj))
		if sameProj && b.Client == client && local.SamePath(b.ConfigPath, cfgPath) && len(b.Hooks) > 0 {
			spec.ManagedHooks = slices.Clone(b.Hooks)
			spec.HasInstalledBinding = true
			break
		}
	}

	// 2. Inspect active project collection authorization for this (project, client, cfgPath).
	for _, p := range snap.Projects {
		if p.ID == projID || local.SamePath(p.CanonicalPath, canonProj) {
			if sc, ok := p.ClientScopes[client]; ok {
				existingCfg := sc.ConfigPath
				if existingCfg != "" {
					if c, err := local.CanonicalFilePath(existingCfg); err == nil {
						existingCfg = c
					}
				}
				if existingCfg == "" || local.SamePath(existingCfg, cfgPath) {
					spec.Authorized = true
					spec.AuthorizedCategories = slices.Clone(sc.Categories)
					spec.AuthorizedMCPTools = slices.Clone(sc.MCPTools)
					if len(spec.ManagedHooks) == 0 {
						if len(sc.ManagedHooks) > 0 {
							spec.ManagedHooks = slices.Clone(sc.ManagedHooks)
							spec.HasInstalledBinding = true
						} else {
							spec.LegacyWithoutFingerprints = true
						}
					}
				}
			}
			break
		}
	}
	return spec
}

// splitShellCommand parses POSIX single/double quotes and backslash escapes so
// commands with spaces or Unicode paths can be inspected structurally.
func splitShellCommand(cmd string) ([]string, bool) {
	var args []string
	var cur strings.Builder
	inToken := false
	inSingle := false
	inDouble := false
	for i := 0; i < len(cmd); i++ {
		ch := cmd[i]
		if inSingle {
			if ch == '\'' {
				inSingle = false
			} else {
				cur.WriteByte(ch)
			}
			continue
		}
		if inDouble {
			if ch == '\\' && i+1 < len(cmd) && (cmd[i+1] == '"' || cmd[i+1] == '\\') {
				i++
				cur.WriteByte(cmd[i])
			} else if ch == '"' {
				inDouble = false
			} else {
				cur.WriteByte(ch)
			}
			continue
		}
		switch ch {
		case '\'':
			inSingle = true
			inToken = true
		case '"':
			inDouble = true
			inToken = true
		case '\\':
			if i+1 < len(cmd) {
				i++
				cur.WriteByte(cmd[i])
				inToken = true
			}
		case ' ', '\t', '\r', '\n':
			if inToken {
				args = append(args, cur.String())
				cur.Reset()
				inToken = false
			}
		default:
			cur.WriteByte(ch)
			inToken = true
		}
	}
	if inSingle || inDouble {
		return nil, false
	}
	if inToken {
		args = append(args, cur.String())
	}
	return args, len(args) > 0
}

type parsedIngestCmd struct {
	Binary      string
	Source      string
	Project     string
	DataDir     string
	HasUnknown  bool
	HasShellOps bool
}

func parseActionFirewallIngestCommand(cmd string) (parsedIngestCmd, bool) {
	argv, ok := splitShellCommand(cmd)
	if !ok || len(argv) < 5 {
		return parsedIngestCmd{}, false
	}
	if argv[1] != "hooks" || argv[2] != "ingest" {
		return parsedIngestCmd{}, false
	}
	out := parsedIngestCmd{Binary: argv[0]}
	for i := 3; i < len(argv); i++ {
		tok := argv[i]
		if tok == "|" || tok == "&&" || tok == "||" || tok == ";" || strings.HasPrefix(tok, ">") || strings.HasPrefix(tok, "<") {
			out.HasShellOps = true
			continue
		}
		switch tok {
		case "--source":
			if i+1 >= len(argv) {
				out.HasUnknown = true
				continue
			}
			i++
			out.Source = argv[i]
		case "--project":
			if i+1 >= len(argv) {
				out.HasUnknown = true
				continue
			}
			i++
			out.Project = argv[i]
		case "--data-dir":
			if i+1 >= len(argv) {
				out.HasUnknown = true
				continue
			}
			i++
			out.DataDir = argv[i]
		default:
			if strings.HasPrefix(tok, "--source=") {
				out.Source = strings.TrimPrefix(tok, "--source=")
			} else if strings.HasPrefix(tok, "--project=") {
				out.Project = strings.TrimPrefix(tok, "--project=")
			} else if strings.HasPrefix(tok, "--data-dir=") {
				out.DataDir = strings.TrimPrefix(tok, "--data-dir=")
			} else {
				out.HasUnknown = true
			}
		}
	}
	if out.Source == "" || out.Project == "" {
		return parsedIngestCmd{}, false
	}
	return out, true
}

// collectMissingManagedEvents returns the set of events where Action Firewall
// previously installed a managed hook (per ManagedHooks fingerprints), whose
// exact CommandSHA256 is no longer present in the config file.
func collectMissingManagedEvents(hooksMap map[string]any, spec ownershipSpec) map[string]local.ManagedHookRecord {
	missing := map[string]local.ManagedHookRecord{}
	if len(spec.ManagedHooks) == 0 {
		return missing
	}
	for _, rec := range spec.ManagedHooks {
		foundExactCmd := false
		if arr, ok := hooksMap[rec.Event].([]any); ok {
			for _, elem := range arr {
				entry, ok := elem.(map[string]any)
				if !ok {
					continue
				}
				inner, ok := entry["hooks"].([]any)
				if !ok {
					continue
				}
				for _, h := range inner {
					hm, ok := h.(map[string]any)
					if !ok {
						continue
					}
					cmd, _ := hm["command"].(string)
					if cmd != "" && sha256Hex(cmd) == rec.CommandSHA256 {
						foundExactCmd = true
						break
					}
				}
				if foundExactCmd {
					break
				}
			}
		}
		if !foundExactCmd {
			missing[rec.Event] = rec
		}
	}
	return missing
}

// classifyHookEntry is the single authoritative ownership classifier shared by
// plan, install, status, repair, and remove.
func classifyHookEntry(spec ownershipSpec, evName, matcher string, hookObj map[string]any, missingManaged map[string]local.ManagedHookRecord) hookOwnership {
	if len(spec.ManagedHooks) == 0 && !spec.LegacyWithoutFingerprints {
		// Never claim ownership when this (client, project, config) has no Action Firewall registration.
		return ownershipUnrelated
	}
	if typ, _ := hookObj["type"].(string); typ != "" && typ != "command" {
		return ownershipUnrelated
	}
	cmd, _ := hookObj["command"].(string)
	if strings.TrimSpace(cmd) == "" {
		return ownershipUnrelated
	}

	// 1. Authoritative fingerprint match against install-time ManagedHooks records.
	if len(spec.ManagedHooks) > 0 {
		cmdHash := sha256Hex(cmd)
		entryHash := computeManagedEntryHash(evName, matcher, hookObj)
		for _, rec := range spec.ManagedHooks {
			if rec.Event != evName {
				continue
			}
			if rec.CommandSHA256 == cmdHash {
				if rec.Matcher != "" && matcher != rec.Matcher {
					return ownershipManagedModified
				}
				if rec.EntrySHA256 != "" && entryHash != rec.EntrySHA256 {
					return ownershipManagedModified
				}
				return ownershipManagedExact
			}
		}
		// If our previously recorded command hash for this event disappeared from the file,
		// detect whether this entry is a user-edited version of our own hook so we warn & preserve it.
		if missingRec, ok := missingManaged[evName]; ok {
			if parsed, ok := parseActionFirewallIngestCommand(cmd); ok {
				if parsed.Source == spec.Client && local.SamePath(parsed.Project, spec.ProjectPath) {
					sameDataDir := parsed.DataDir != "" && local.SamePath(parsed.DataDir, spec.DataDir)
					recordedBin := extractBinaryFromCommand(missingRec.Command)
					sameBin := recordedBin != "" && local.SamePath(parsed.Binary, recordedBin)
					if sameDataDir || sameBin {
						return ownershipManagedModified
					}
				}
			}
		}
		return ownershipUnrelated
	}

	// 2. Legacy registration lacking install-time fingerprints: NEVER auto-claim
	// or auto-delete any entry (doing so could delete a third-party executable
	// sharing the same flags). Preserve all entries untouched and report an
	// explicit conflict when a candidate command targets this project/client/data-dir.
	if spec.LegacyWithoutFingerprints {
		parsed, ok := parseActionFirewallIngestCommand(cmd)
		if !ok || parsed.HasUnknown || parsed.HasShellOps {
			return ownershipUnrelated
		}
		if parsed.Source != spec.Client || !local.SamePath(parsed.Project, spec.ProjectPath) {
			return ownershipUnrelated
		}
		if parsed.DataDir != "" && !local.SamePath(parsed.DataDir, spec.DataDir) {
			return ownershipUnrelated
		}
		if parsed.DataDir == "" {
			if defDir, err := local.DefaultDataDir(); err != nil || !local.SamePath(defDir, spec.DataDir) {
				return ownershipUnrelated
			}
		}
		return ownershipLegacyUnverified
	}
	return ownershipUnrelated
}

func extractBinaryFromCommand(cmd string) string {
	if argv, ok := splitShellCommand(cmd); ok && len(argv) > 0 {
		return argv[0]
	}
	return ""
}

// PlanInstall previews installing Action Firewall observation hooks without writing to disk.
func PlanInstall(opts Options) (*Plan, error) {
	return buildPlan("install", opts, false)
}

// PlanRemove previews removing Action Firewall observation hooks without writing to disk.
func PlanRemove(opts Options) (*Plan, error) {
	return buildPlan("remove", opts, false)
}

// ExecuteChange coordinates recovery, planning, single-config binding validation,
// config write, store commit, and journal cleanup inside ONE cross-process
// hook.lock critical section so parallel CLI installers can never race or
// overwrite each other's hook-tx.wal.
func ExecuteChange(op string, opts Options, confirmDigest string) (*Plan, error) {
	if op != "install" && op != "remove" {
		return nil, fmt.Errorf("unsupported hook operation %q", op)
	}
	// Resolve & validate client, project, and config path BEFORE creating any dataDir.
	client, err := normalizeClient(opts.Client)
	if err != nil {
		return nil, err
	}
	projDir := opts.ProjectDir
	if strings.TrimSpace(projDir) == "" {
		projDir, err = os.Getwd()
		if err != nil {
			return nil, err
		}
	}
	canonProj, err := local.CanonicalProjectPath(projDir)
	if err != nil {
		return nil, err
	}
	if _, _, _, err := resolveAndValidateConfigPath(client, projDir, canonProj, opts.ConfigPath); err != nil {
		return nil, err
	}
	dataDir := opts.DataDir
	if strings.TrimSpace(dataDir) == "" {
		dataDir, err = local.DefaultDataDir()
		if err != nil {
			return nil, err
		}
	} else {
		dataDir, err = filepath.Abs(dataDir)
		if err != nil {
			return nil, err
		}
	}

	var plan *Plan
	err = local.WithHookLock(dataDir, true, local.DefaultHookLockTimeout, func() error {
		if err := recoverPendingLocked(dataDir); err != nil {
			return err
		}
		p, err := buildPlan(op, opts, true)
		if err != nil {
			return err
		}
		if err := applyLocked(p, confirmDigest); err != nil {
			return err
		}
		plan = p
		return nil
	})
	if err != nil {
		return nil, err
	}
	return plan, nil
}

func buildPlan(op string, opts Options, hookLockHeld bool) (*Plan, error) {
	client, err := normalizeClient(opts.Client)
	if err != nil {
		return nil, err
	}
	projDir := opts.ProjectDir
	if strings.TrimSpace(projDir) == "" {
		projDir, err = os.Getwd()
		if err != nil {
			return nil, err
		}
	}
	canonProj, err := local.CanonicalProjectPath(projDir)
	if err != nil {
		return nil, err
	}
	dataDir := opts.DataDir
	if strings.TrimSpace(dataDir) == "" {
		dataDir, err = local.DefaultDataDir()
		if err != nil {
			return nil, err
		}
	} else {
		dataDir, err = filepath.Abs(dataDir)
		if err != nil {
			return nil, err
		}
	}
	binPath := opts.BinaryPath
	if strings.TrimSpace(binPath) == "" {
		binPath, err = os.Executable()
		if err != nil {
			return nil, fmt.Errorf("locate action-firewall binary: %w", err)
		}
	}
	binPath, err = filepath.Abs(binPath)
	if err != nil {
		return nil, err
	}
	cfgPath, bindingPath, isCustomCfg, err := resolveAndValidateConfigPath(client, projDir, canonProj, opts.ConfigPath)
	if err != nil {
		return nil, err
	}
	cats, err := normalizeCategories(opts.Tools, opts.MCPTools)
	if err != nil {
		return nil, err
	}

	before, existed, err := readRegularFile(cfgPath)
	if err != nil {
		return nil, err
	}

	events := eventsForClient(client)
	matcher := buildMatcher(client, cats, opts.MCPTools)
	var cmd string
	if op == "install" {
		cmd = buildCommand(binPath, client, canonProj, dataDir)
		if cmd == "" || (runtime.GOOS == "windows" && !safeWindowsHookArgs(cfgPath, strings.Join(opts.MCPTools, ","))) {
			return nil, errors.New("unsafe Windows hook argument: use paths and tool names without shell expansion, control characters or trailing backslashes")
		}
	}
	var snap local.ReadOnlySnapshot
	if hookLockHeld {
		snap, err = local.ReadStateUnderHookLock(dataDir)
	} else {
		snap, err = local.ReadStateReadOnly(dataDir)
	}
	if err != nil {
		return nil, err
	}
	if op == "install" {
		if otherCfg := findOtherBoundConfig(snap, local.ProjectIDForPath(canonProj), canonProj, client, bindingPath); otherCfg != "" {
			otherIsCustom := true
			if defCfg, _, _, dErr := resolveAndValidateConfigPath(client, projDir, canonProj, ""); dErr == nil && local.SamePath(otherCfg, defCfg) {
				otherIsCustom = false
			}
			removeCmd := formatHooksCommand("remove", client, canonProj, dataDir, otherCfg, nil, nil, strings.TrimSpace(opts.DataDir) != "", otherIsCustom, false, "", true)
			return nil, fmt.Errorf(
				"%w: %s for %s is already bound to %s in %s; remove it first (`%s`) or use a separate --data-dir",
				ErrConfigAlreadyBound, client, canonProj, otherCfg, dataDir, removeCmd,
			)
		}
	}
	spec := ownershipSpecFromReadOnly(snap, dataDir, client, canonProj, bindingPath)

	var after []byte
	var conflicts []ManagedConflict
	if op == "install" {
		after, conflicts, err = applyInstallToJSON(before, spec, events, matcher, cmd)
	} else {
		after, conflicts, err = applyRemoveToJSON(before, spec)
	}
	if err != nil {
		return nil, err
	}

	fileWillChange := !existed && op == "install" || !bytes.Equal(before, after)
	authBefore := spec.Authorized
	catsBefore := normalizeSortedStrings(spec.AuthorizedCategories)
	mcpBefore := normalizeSortedStrings(spec.AuthorizedMCPTools)

	authAfter := false
	var catsAfter, mcpAfter []string
	var authWillChange bool
	if op == "install" {
		authAfter = true
		catsAfter = normalizeSortedStrings(cats)
		mcpAfter = normalizeSortedStrings(opts.MCPTools)
		authWillChange = !authBefore || !slices.Equal(catsBefore, catsAfter) || !slices.Equal(mcpBefore, mcpAfter)
	} else {
		authAfter = false
		authWillChange = authBefore || spec.HasInstalledBinding
	}
	willChange := fileWillChange || authWillChange
	digest := computeConfirmDigest(
		op, client, canonProj, bindingPath,
		before, after,
		authBefore, authAfter,
		catsBefore, mcpBefore,
		catsAfter, mcpAfter,
	)

	reloadNotes := reloadGuidance(client, cfgPath)
	customDataDir := strings.TrimSpace(opts.DataDir) != ""
	customConfig := isCustomCfg
	customTools := len(opts.Tools) > 0 || len(opts.MCPTools) > 0

	applyCmd := formatHooksCommand(op, client, canonProj, dataDir, cfgPath, cats, opts.MCPTools, customDataDir, customConfig, customTools && op == "install", digest, false)
	undoCmd := formatHooksCommand("remove", client, canonProj, dataDir, cfgPath, nil, nil, customDataDir, customConfig, false, "", true)
	managedChanges := computeManagedChanges(op, before, spec, events, matcher, cmd)
	var managedRecords []local.ManagedHookRecord
	if op == "install" {
		managedRecords = buildManagedHookRecords(events, matcher, cmd)
	}

	return &Plan{
		Operation:       op,
		Client:          client,
		ProjectID:       local.ProjectIDForPath(canonProj),
		ProjectPath:     canonProj,
		ConfigPath:      cfgPath,
		DataDir:         dataDir,
		BinaryPath:      binPath,
		Categories:      cats,
		MCPTools:        slices.Clone(opts.MCPTools),
		Events:          events,
		Matcher:         matcher,
		FileWillChange:  fileWillChange,
		AuthWillChange:  authWillChange,
		WillChange:      willChange,
		ConfirmDigest:   digest,
		ManagedChanges:  managedChanges,
		Conflicts:       conflicts,
		DiffPreview:     buildManagedDiffPreview(op, client, cfgPath, existed, fileWillChange, authWillChange, cats, opts.MCPTools, managedChanges, conflicts),
		ApplyCommand:    applyCmd,
		UndoCommand:     undoCmd,
		ReloadNotes:     reloadNotes,
		PrivacySummary:  "Records only structured tool metadata (client, project, tool name, action type, relative path, reported outcome) into your private local data directory. Never reads chat prompts, transcripts, file contents, diffs, raw shell commands, or credentials, and never uploads data.",
		beforeBytes:     before,
		afterBytes:      after,
		existedBefore:   existed,
		resolvedProject: canonProj,
		bindingPath:     bindingPath,
		isCustomConfig:  isCustomCfg,
		authBefore:      authBefore,
		catsBefore:      catsBefore,
		mcpBefore:       mcpBefore,
		managedRecords:  managedRecords,
	}, nil
}

// Apply writes a previewed Plan atomically under the cross-process hook lock
// after verifying the confirmation digest and ensuring neither the target
// config file nor authorization state changed concurrently.
func Apply(p *Plan, confirmDigest string) error {
	if p == nil {
		return errors.New("nil hook plan")
	}
	if len(p.Conflicts) > 0 {
		return fmt.Errorf("%w (%s: %s)", ErrManagedHookModified, p.Conflicts[0].Event, p.Conflicts[0].Reason)
	}
	if confirmDigest != "" && confirmDigest != p.ConfirmDigest {
		return ErrConfirmMismatch
	}
	// Re-validate symlink & project boundary before creating or locking dataDir.
	if err := validateConfigTargetPath(p.resolvedProject, p.ConfigPath, p.isCustomConfig); err != nil {
		return err
	}
	return local.WithHookLock(p.DataDir, true, local.DefaultHookLockTimeout, func() error {
		return applyLocked(p, confirmDigest)
	})
}

func applyLocked(p *Plan, confirmDigest string) error {
	if p == nil {
		return errors.New("nil hook plan")
	}
	if len(p.Conflicts) > 0 {
		return fmt.Errorf("%w (%s: %s)", ErrManagedHookModified, p.Conflicts[0].Event, p.Conflicts[0].Reason)
	}
	if confirmDigest != "" && confirmDigest != p.ConfirmDigest {
		return ErrConfirmMismatch
	}
	if err := validateConfigTargetPath(p.resolvedProject, p.ConfigPath, p.isCustomConfig); err != nil {
		return err
	}

	// Validate & open private local store BEFORE modifying the client config file
	// so corrupted or unwritable state never leaves an unregistered hook on disk.
	st, err := local.Open(p.DataDir)
	if err != nil {
		return err
	}

	// Verify authorization state has not drifted concurrently since plan was created.
	bindingCfg := p.bindingPath
	if bindingCfg == "" {
		bindingCfg = p.ConfigPath
	}
	curSnap, err := local.ReadStateUnderHookLock(p.DataDir)
	if err != nil {
		return err
	}
	if p.Operation == "install" {
		if otherCfg := findOtherBoundConfig(curSnap, p.ProjectID, p.resolvedProject, p.Client, bindingCfg); otherCfg != "" {
			removeCmd := formatHooksCommand("remove", p.Client, p.resolvedProject, p.DataDir, otherCfg, nil, nil, true, true, false, "", true)
			return fmt.Errorf(
				"%w: %s for %s is already bound to %s in %s; remove it first (`%s`) or use a separate --data-dir",
				ErrConfigAlreadyBound, p.Client, p.resolvedProject, otherCfg, p.DataDir, removeCmd,
			)
		}
	}
	curSpec := ownershipSpecFromReadOnly(curSnap, p.DataDir, p.Client, p.resolvedProject, bindingCfg)
	if curSpec.Authorized != p.authBefore ||
		!slices.Equal(normalizeSortedStrings(curSpec.AuthorizedCategories), p.catsBefore) ||
		!slices.Equal(normalizeSortedStrings(curSpec.AuthorizedMCPTools), p.mcpBefore) {
		return ErrConfigChanged
	}

	// Re-check file before writing to prevent overwriting concurrent user edits.
	nowBytes, nowExisted, err := readRegularFile(p.ConfigPath)
	if err != nil {
		return err
	}
	if nowExisted != p.existedBefore || !bytes.Equal(nowBytes, p.beforeBytes) {
		return ErrConfigChanged
	}

	if !p.FileWillChange && !p.AuthWillChange {
		return nil
	}

	// Persist a crash-recovery hook journal BEFORE modifying the client config
	// file or store so an abrupt process exit (e.g. SIGKILL / os.Exit) between
	// the config write and store commit can be recovered idempotently without
	// leaving orphaned hooks, duplicating entries, or superseding later revokes.
	// The journal stores ONLY safe metadata, AuthVersion, and SHA-256 digests —
	// never third-party config contents.
	txID := local.NewTxID("htx")
	txRec := hookTxWALRecord{
		TxID:               txID,
		Operation:          p.Operation,
		Client:             p.Client,
		ProjectID:          p.ProjectID,
		ProjectPath:        p.resolvedProject,
		ConfigPath:         p.ConfigPath,
		BindingPath:        bindingCfg,
		IsCustomConfig:     p.isCustomConfig,
		HasBaseAuthVersion: true,
		BaseAuthVersion:    curSnap.AuthVersion,
		Categories:         slices.Clone(p.Categories),
		MCPTools:           slices.Clone(p.MCPTools),
		ManagedRecords:     slices.Clone(p.managedRecords),
		FileWillChange:     p.FileWillChange,
		ExistedBefore:      p.existedBefore,
	}
	if p.existedBefore {
		txRec.BeforeSHA256 = sha256BytesHex(p.beforeBytes)
	}
	if p.FileWillChange && !(p.Operation == "remove" && !p.existedBefore) {
		txRec.AfterSHA256 = sha256BytesHex(p.afterBytes)
	}
	if err := writeHookTxWAL(p.DataDir, txRec); err != nil {
		return err
	}

	wroteConfig := false
	if p.FileWillChange {
		if p.Operation == "remove" && !p.existedBefore {
			// Nothing to write.
		} else {
			if err := os.MkdirAll(filepath.Dir(p.ConfigPath), 0o700); err != nil {
				removeHookTxWAL(p.DataDir)
				return err
			}
			if err := writeAtomicChecked(p.ConfigPath, p.beforeBytes, p.existedBefore, p.afterBytes); err != nil {
				removeHookTxWAL(p.DataDir)
				return err
			}
			wroteConfig = true
		}
	}

	// Update private local store authorization + decoupled hook ownership binding,
	// tagging commit.wal with txID so crash recovery links both journals strictly.
	var storeErr error
	if p.Operation == "install" {
		_, storeErr = st.RegisterProjectScopeWithTx(p.resolvedProject, p.Client, local.ClientScope{
			ConfigPath:   bindingCfg,
			Categories:   slices.Clone(p.Categories),
			MCPTools:     slices.Clone(p.MCPTools),
			ManagedHooks: slices.Clone(p.managedRecords),
		}, txID)
	} else {
		storeErr = st.UnregisterClientForConfigWithTx(p.resolvedProject, p.Client, bindingCfg, txID)
	}
	if storeErr != nil {
		// Compensate ONLY if the config file still matches our exact write (never
		// overwrite a concurrent user edit). Remove hook-tx.wal only once config
		// is cleanly back at its pre-operation state.
		if wroteConfig {
			if rollbackConfigIfUnchanged(p.ConfigPath, p.afterBytes, p.beforeBytes, p.existedBefore) {
				removeHookTxWAL(p.DataDir)
			}
		} else {
			removeHookTxWAL(p.DataDir)
		}
		return storeErr
	}
	removeHookTxWAL(p.DataDir)
	return nil
}

func rollbackConfigIfUnchanged(cfgPath string, expectedWritten, restoreBytes []byte, existedBefore bool) bool {
	cur, exists, err := readRegularFile(cfgPath)
	if err != nil || !exists || !bytes.Equal(cur, expectedWritten) {
		return false
	}
	if !existedBefore {
		return os.Remove(cfgPath) == nil
	}
	return writeAtomicChecked(cfgPath, expectedWritten, true, restoreBytes) == nil
}

type hookTxWALEnvelope struct {
	SchemaVersion int             `json:"schema_version"`
	SHA256        string          `json:"sha256"`
	Payload       json.RawMessage `json:"payload"`
}

type hookTxWALRecord struct {
	TxID               string                    `json:"tx_id"`
	Operation          string                    `json:"operation"`
	Client             string                    `json:"client"`
	ProjectID          string                    `json:"project_id"`
	ProjectPath        string                    `json:"project_path"`
	ConfigPath         string                    `json:"config_path"`
	BindingPath        string                    `json:"binding_path"`
	IsCustomConfig     bool                      `json:"is_custom_config,omitempty"`
	HasBaseAuthVersion bool                      `json:"has_base_auth_version,omitempty"`
	BaseAuthVersion    uint64                    `json:"base_auth_version,omitempty"`
	Categories         []string                  `json:"categories,omitempty"`
	MCPTools           []string                  `json:"mcp_tools,omitempty"`
	ManagedRecords     []local.ManagedHookRecord `json:"managed_records,omitempty"`
	FileWillChange     bool                      `json:"file_will_change"`
	ExistedBefore      bool                      `json:"existed_before"`
	BeforeSHA256       string                    `json:"before_sha256,omitempty"`
	AfterSHA256        string                    `json:"after_sha256,omitempty"`
}

func sha256BytesHex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func writeHookTxWAL(dataDir string, rec hookTxWALRecord) error {
	walPath := filepath.Join(dataDir, local.HookTxWALFileName)
	if info, err := os.Lstat(walPath); err == nil && !info.Mode().IsRegular() {
		return &local.CorruptedError{File: walPath, Reason: "hook journal is not a regular file"}
	} else if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	payload, err := json.Marshal(rec)
	if err != nil {
		return err
	}
	var compact bytes.Buffer
	if err := json.Compact(&compact, payload); err != nil {
		return err
	}
	env := hookTxWALEnvelope{
		SchemaVersion: local.SchemaVersion,
		SHA256:        sha256BytesHex(compact.Bytes()),
		Payload:       payload,
	}
	data, err := json.Marshal(env)
	if err != nil {
		return err
	}
	data = append(data, '\n')
	tmp, err := os.CreateTemp(dataDir, ".af-tmp-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	ok := false
	defer func() {
		if !ok {
			_ = os.Remove(tmpName)
		}
	}()
	if err := tmp.Chmod(0o600); err != nil {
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
	if err := os.Rename(tmpName, walPath); err != nil {
		return err
	}
	ok = true
	if d, err := os.Open(dataDir); err == nil {
		_ = d.Sync()
		_ = d.Close()
	}
	return nil
}

func removeHookTxWAL(dataDir string) {
	walPath := filepath.Join(dataDir, local.HookTxWALFileName)
	if err := os.Remove(walPath); err == nil {
		if d, err := os.Open(dataDir); err == nil {
			_ = d.Sync()
			_ = d.Close()
		}
	}
}

func parseHookTxWAL(path string, raw []byte) (hookTxWALRecord, error) {
	var env hookTxWALEnvelope
	if err := json.Unmarshal(raw, &env); err != nil {
		return hookTxWALRecord{}, &local.CorruptedError{File: path, Reason: "invalid hook journal JSON"}
	}
	if len(env.Payload) == 0 || env.SHA256 == "" {
		return hookTxWALRecord{}, &local.CorruptedError{File: path, Reason: "incomplete hook journal envelope"}
	}
	var compact bytes.Buffer
	if err := json.Compact(&compact, env.Payload); err != nil {
		return hookTxWALRecord{}, &local.CorruptedError{File: path, Reason: "invalid hook journal payload"}
	}
	if sha256BytesHex(compact.Bytes()) != env.SHA256 {
		return hookTxWALRecord{}, &local.CorruptedError{File: path, Reason: "hook journal checksum mismatch"}
	}
	var rec hookTxWALRecord
	if err := json.Unmarshal(env.Payload, &rec); err != nil {
		return hookTxWALRecord{}, &local.CorruptedError{File: path, Reason: "invalid hook journal record"}
	}
	if (rec.Operation != "install" && rec.Operation != "remove") || strings.TrimSpace(rec.Client) == "" || strings.TrimSpace(rec.ConfigPath) == "" {
		return hookTxWALRecord{}, &local.CorruptedError{File: path, Reason: "missing required fields in hook journal"}
	}
	return rec, nil
}

// RecoverPending replays any interrupted store transaction (commit.wal) and
// reconciles any interrupted hook installation/removal (hook-tx.wal) under the
// cross-process hook lock.
//
// Crucially, hook-tx.wal is inspected BEFORE commit.wal is replayed:
//   - If a later confirmed authorization change (such as UI RemoveProject) has
//     already advanced AuthVersion / ProjectRevokeVersion past BaseAuthVersion,
//     the stale hook-tx.wal (and its matching commit.wal) are discarded without
//     resurrecting authorization, preserving only non-authorizing fingerprints.
//   - If the client config file was manually edited after a crash (conflict),
//     the matching hook-owned commit.wal is discarded BEFORE local.Open so a
//     conflicted first install or scope change NEVER grants or expands
//     authorization; the user's file is preserved byte-for-byte untouched and
//     ErrManagedHookModified is returned.
//   - Unrelated non-hook commit.wal records (events, pause/resume) are always
//     preserved and replayed safely.
func RecoverPending(dataDir string) error {
	if strings.TrimSpace(dataDir) == "" {
		var err error
		dataDir, err = local.DefaultDataDir()
		if err != nil {
			return err
		}
	} else {
		var err error
		dataDir, err = filepath.Abs(dataDir)
		if err != nil {
			return err
		}
	}
	if err := local.SafeDir(dataDir); err != nil {
		return err
	}
	info, err := os.Lstat(dataDir)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if !info.IsDir() {
		return fmt.Errorf("refusing non-directory local data path %s", dataDir)
	}
	return local.WithHookLock(dataDir, false, local.DefaultHookLockTimeout, func() error {
		return recoverPendingLocked(dataDir)
	})
}

type hookTxState int

const (
	hookTxPending hookTxState = iota
	hookTxAlreadyCommitted
	hookTxSuperseded
)

// classifyHookTxState evaluates a hook-tx.wal record against a committed
// state.json snapshot (both BEFORE and AFTER any commit.wal replay) to decide
// whether this transaction already committed, was superseded by a later
// confirmed revocation or authorization change, or is still pending.
func classifyHookTxState(snap local.ReadOnlySnapshot, rec hookTxWALRecord) hookTxState {
	if rec.TxID != "" && snap.LastHookTxID == rec.TxID && snap.AuthVersion >= rec.BaseAuthVersion+1 {
		return hookTxAlreadyCommitted
	}
	revokedLater := rec.ProjectID != "" && snap.ProjectRevokeVersion[rec.ProjectID] > rec.BaseAuthVersion
	authMovedLater := rec.HasBaseAuthVersion && snap.AuthVersion > rec.BaseAuthVersion && (rec.TxID == "" || snap.LastHookTxID != rec.TxID)
	if revokedLater || authMovedLater {
		return hookTxSuperseded
	}
	return hookTxPending
}

type recoveryConfigMatch int

const (
	recoveryConfigReadyToCommit recoveryConfigMatch = iota
	recoveryConfigUnwrittenBefore
	recoveryConfigConflict
)

// classifyConfigForRecovery verifies the on-disk client config file against the
// snapshot captured in hook-tx.wal for BOTH file-modifying (FileWillChange=true)
// and auth-only (FileWillChange=false) transactions.
func classifyConfigForRecovery(rec hookTxWALRecord, curBytes []byte, curExisted bool) recoveryConfigMatch {
	beforeMatched := (!curExisted && !rec.ExistedBefore) ||
		(curExisted && rec.ExistedBefore && rec.BeforeSHA256 != "" && sha256BytesHex(curBytes) == rec.BeforeSHA256)

	if !rec.FileWillChange {
		if rec.Operation == "install" {
			// Auth-only re-authorization MUST confirm the exact previewed hook file
			// still exists and matches BeforeSHA256 byte-for-byte. Any edit or
			// deletion is a conflict and MUST NOT grant authorization.
			if rec.ExistedBefore && curExisted && rec.BeforeSHA256 != "" && sha256BytesHex(curBytes) == rec.BeforeSHA256 {
				return recoveryConfigReadyToCommit
			}
			return recoveryConfigConflict
		}
		// Auth/binding-only remove: file must still match pre-op snapshot.
		if beforeMatched {
			return recoveryConfigReadyToCommit
		}
		return recoveryConfigConflict
	}

	afterMatched := (curExisted && rec.AfterSHA256 != "" && sha256BytesHex(curBytes) == rec.AfterSHA256) ||
		(!curExisted && rec.AfterSHA256 == "" && rec.Operation == "remove")
	if afterMatched {
		return recoveryConfigReadyToCommit
	}
	if beforeMatched {
		return recoveryConfigUnwrittenBefore
	}
	return recoveryConfigConflict
}

func hasExactInstalledHookBinding(snap local.ReadOnlySnapshot, projID, canonProj, client, bindingCfg string, want []local.ManagedHookRecord) bool {
	for _, b := range snap.InstalledHooks {
		sameProj := b.ProjectID == projID || (b.ProjectPath != "" && local.SamePath(b.ProjectPath, canonProj))
		if sameProj && b.Client == client && local.SamePath(b.ConfigPath, bindingCfg) && slices.Equal(b.Hooks, want) {
			return true
		}
	}
	return false
}

func preserveNonAuthorizingHooksIfPresent(st *local.Store, snap local.ReadOnlySnapshot, rec hookTxWALRecord, bindingCfg string, curBytes []byte, curExisted bool) error {
	if rec.Operation != "install" || len(rec.ManagedRecords) == 0 || !curExisted {
		return nil
	}
	if hasExactInstalledHookBinding(snap, rec.ProjectID, rec.ProjectPath, rec.Client, bindingCfg, rec.ManagedRecords) {
		return nil
	}
	// Preserve non-authorizing ownership fingerprints ONLY when the file exists
	// on disk (so status/remove can detect conflicts or clean up hooks without
	// ever enabling collection or recreating deleted files).
	_ = curBytes
	return st.RecordInstalledHooksOnly(rec.ProjectPath, rec.Client, bindingCfg, rec.ManagedRecords)
}

func recoverPendingLocked(dataDir string) error {
	info, err := os.Lstat(dataDir)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if !info.IsDir() {
		return fmt.Errorf("refusing non-directory local data path %s", dataDir)
	}

	walPath := filepath.Join(dataDir, local.HookTxWALFileName)
	walInfo, err := os.Lstat(walPath)
	if errors.Is(err, os.ErrNotExist) {
		// No hook-tx.wal pending: open store to replay any non-hook commit.wal
		// and reconcile scope.json with state.json.
		_, openErr := local.Open(dataDir)
		return openErr
	}
	if err != nil {
		return err
	}
	if !walInfo.Mode().IsRegular() {
		return &local.CorruptedError{File: walPath, Reason: "hook journal is not a regular file"}
	}
	raw, err := os.ReadFile(walPath)
	if err != nil {
		return err
	}
	rec, err := parseHookTxWAL(walPath, raw)
	if err != nil {
		return err
	}
	if err := validateConfigTargetPath(rec.ProjectPath, rec.ConfigPath, rec.IsCustomConfig); err != nil {
		return err
	}

	// Inspect current committed state.json BEFORE replaying any commit.wal.
	curSnap, err := local.ReadStateForRecovery(dataDir)
	if err != nil {
		return err
	}
	bindingCfg := rec.BindingPath
	if bindingCfg == "" {
		bindingCfg = rec.ConfigPath
	}

	curBytes, curExisted, err := readRegularFile(rec.ConfigPath)
	if err != nil {
		return err
	}

	// 1. Pre-replay check: has this exact hook tx already committed or been
	// superseded by a later confirmed authorization change in state.json?
	switch classifyHookTxState(curSnap, rec) {
	case hookTxAlreadyCommitted:
		if err := local.DiscardHookCommitWAL(dataDir, rec.TxID); err != nil {
			return err
		}
		if _, err := local.Open(dataDir); err != nil {
			return err
		}
		removeHookTxWAL(dataDir)
		return nil
	case hookTxSuperseded:
		if err := local.DiscardHookCommitWAL(dataDir, rec.TxID); err != nil {
			return err
		}
		st, err := local.Open(dataDir)
		if err != nil {
			return err
		}
		postSnap, err := local.ReadStateForRecovery(dataDir)
		if err != nil {
			return err
		}
		// Never resurrect authorization. Preserve non-authorizing fingerprints
		// ONLY when the installed hook file matches the expected post-install digest.
		expectedHash := rec.AfterSHA256
		if !rec.FileWillChange {
			expectedHash = rec.BeforeSHA256
		}
		if curExisted && (expectedHash == "" || sha256BytesHex(curBytes) == expectedHash) {
			if err := preserveNonAuthorizingHooksIfPresent(st, postSnap, rec, bindingCfg, curBytes, curExisted); err != nil {
				return err
			}
		}
		removeHookTxWAL(dataDir)
		return nil
	}

	// 2. Verify the client config file on disk BEFORE deciding whether to allow
	// replay of commit.wal (applies uniformly to BOTH FileWillChange=true AND
	// auth-only FileWillChange=false transactions!).
	switch classifyConfigForRecovery(rec, curBytes, curExisted) {
	case recoveryConfigUnwrittenBefore:
		// Process exited before modifying the config file: discard ONLY our own
		// hook-owned commit.wal, replay any unrelated non-hook commit.wal, and clear.
		if err := local.DiscardHookCommitWAL(dataDir, rec.TxID); err != nil {
			return err
		}
		if _, err := local.Open(dataDir); err != nil {
			return err
		}
		removeHookTxWAL(dataDir)
		return nil

	case recoveryConfigConflict:
		// Config file was edited or deleted after the interrupted transaction.
		// Discard ONLY our own hook-owned commit.wal BEFORE calling local.Open so
		// conflicted installs, scope updates, or re-authorizations NEVER grant,
		// expand, or re-enable collection (while preserving any unrelated non-hook
		// event or revocation commit.wal!).
		if err := local.DiscardHookCommitWAL(dataDir, rec.TxID); err != nil {
			return err
		}
		st, err := local.Open(dataDir)
		if err != nil {
			return err
		}
		postSnap, err := local.ReadStateForRecovery(dataDir)
		if err != nil {
			return err
		}
		if err := preserveNonAuthorizingHooksIfPresent(st, postSnap, rec, bindingCfg, curBytes, curExisted); err != nil {
			return err
		}
		removeHookTxWAL(dataDir)
		if !curExisted && rec.ExistedBefore {
			return fmt.Errorf("%w: %s was removed after an interrupted %s; authorization was not applied; inspect with hooks status", ErrManagedHookModified, rec.ConfigPath, rec.Operation)
		}
		return fmt.Errorf("%w: %s changed after an interrupted %s and was preserved untouched; inspect with hooks status", ErrManagedHookModified, rec.ConfigPath, rec.Operation)
	}

	// 3. Config file matches the exact expected snapshot. Open store while
	// allowing replay of rec.TxID's commit.wal OR any newer non-hook commit.wal
	// (such as an interrupted UI revocation!).
	st, err := local.OpenForHookRecovery(dataDir, rec.TxID)
	if err != nil {
		return err
	}

	// 4. Post-replay check: ALWAYS re-evaluate ProjectRevokeVersion, AuthVersion,
	// and LastHookTxID AFTER OpenForHookRecovery has replayed commit.wal!
	// If commit.wal contained a newer revocation (e.g. RemoveProject interrupted
	// at before_state_rename), classifyHookTxState now returns hookTxSuperseded
	// and MUST NOT re-apply this older hook-tx.wal!
	afterSnap, err := local.ReadStateForRecovery(dataDir)
	if err != nil {
		return err
	}
	switch classifyHookTxState(afterSnap, rec) {
	case hookTxAlreadyCommitted:
		removeHookTxWAL(dataDir)
		return nil
	case hookTxSuperseded:
		if err := preserveNonAuthorizingHooksIfPresent(st, afterSnap, rec, bindingCfg, curBytes, curExisted); err != nil {
			return err
		}
		removeHookTxWAL(dataDir)
		return nil
	}

	// 5. Neither committed nor superseded after replay: complete store commit idempotently.
	if rec.Operation == "install" {
		if _, err := st.RegisterProjectScopeWithTx(rec.ProjectPath, rec.Client, local.ClientScope{
			ConfigPath:   bindingCfg,
			Categories:   slices.Clone(rec.Categories),
			MCPTools:     slices.Clone(rec.MCPTools),
			ManagedHooks: slices.Clone(rec.ManagedRecords),
		}, rec.TxID); err != nil {
			return err
		}
	} else {
		if err := st.UnregisterClientForConfigWithTx(rec.ProjectPath, rec.Client, bindingCfg, rec.TxID); err != nil {
			return err
		}
	}
	removeHookTxWAL(dataDir)
	return nil
}

// InspectStatus checks the real installation, config, binary path health,
// reload/trust state, and received-event count for one or all supported clients.
func InspectStatus(opts Options) ([]ClientStatus, error) {
	projDir := opts.ProjectDir
	if strings.TrimSpace(projDir) == "" {
		var err error
		projDir, err = os.Getwd()
		if err != nil {
			return nil, err
		}
	}
	canonProj, err := local.CanonicalProjectPath(projDir)
	if err != nil {
		return nil, err
	}
	dataDir := opts.DataDir
	if strings.TrimSpace(dataDir) == "" {
		dataDir, err = local.DefaultDataDir()
		if err != nil {
			return nil, err
		}
	}
	curBin := opts.BinaryPath
	if strings.TrimSpace(curBin) == "" {
		curBin, _ = os.Executable()
	}
	if curBin != "" {
		curBin, _ = filepath.Abs(curBin)
	}

	clients := SupportedClients
	if strings.TrimSpace(opts.Client) != "" {
		c, err := normalizeClient(opts.Client)
		if err != nil {
			return nil, err
		}
		clients = []string{c}
	}

	snap, err := local.ReadStateReadOnly(dataDir)
	if err != nil {
		return nil, err
	}
	projID := local.ProjectIDForPath(canonProj)
	var projRec *local.Project
	for i := range snap.Projects {
		if snap.Projects[i].ID == projID || local.SamePath(snap.Projects[i].CanonicalPath, canonProj) {
			projRec = &snap.Projects[i]
			break
		}
	}

	var out []ClientStatus
	for _, client := range clients {
		effectiveOverride := opts.ConfigPath
		if strings.TrimSpace(effectiveOverride) == "" {
			// When inspecting status without an explicit --config (e.g. from the local
			// console UI), check whether this data-dir has a bound custom config path
			// for (project, client) so UI status & cleanup commands stay accurately scoped.
			if boundCfg := lookupBoundConfigPath(snap, projID, canonProj, client); boundCfg != "" {
				if defCfg, _, _, dErr := resolveAndValidateConfigPath(client, projDir, canonProj, ""); dErr == nil && !local.SamePath(boundCfg, defCfg) {
					effectiveOverride = boundCfg
				}
			}
		}
		cfgPath, bindingPath, isCustomCfg, cfgErr := resolveAndValidateConfigPath(client, projDir, canonProj, effectiveOverride)
		if cfgErr != nil {
			// Surface symlink/boundary rejection clearly in status without touching any external file.
			cs := ClientStatus{
				Client:            client,
				ProjectID:         projID,
				ProjectPath:       canonProj,
				ConfigPath:        opts.ConfigPath,
				BinaryStatus:      "not_configured",
				ProjectAuthorized: false,
				Paused:            snap.Settings.Paused || (projRec != nil && projRec.Paused),
				ClientReadyNote:   cfgErr.Error(),
			}
			out = append(out, cs)
			continue
		}
		clientAuth := false
		activeOtherCfg := ""
		var savedScope local.ClientScope
		if projRec != nil {
			if sc, ok := projRec.ClientScopes[client]; ok {
				existingCfg := sc.ConfigPath
				if existingCfg != "" {
					if c, err := local.CanonicalFilePath(existingCfg); err == nil {
						existingCfg = c
					}
				}
				if existingCfg == "" || local.SamePath(existingCfg, bindingPath) {
					clientAuth = true
					savedScope = sc
				} else {
					activeOtherCfg = existingCfg
				}
			}
		}
		cs := ClientStatus{
			Client:            client,
			ProjectID:         projID,
			ProjectPath:       canonProj,
			ConfigPath:        cfgPath,
			OtherConfigPaths:  otherConfigPaths(client, canonProj, cfgPath),
			BinaryStatus:      "not_configured",
			ProjectAuthorized: clientAuth,
			Paused:            snap.Settings.Paused || (projRec != nil && projRec.Paused),
		}

		// 1. Check whether the client CLI binary is installed and runnable.
		binName := "codex"
		if client == ClientClaudeCode {
			binName = "claude"
		}
		if path, err := exec.LookPath(binName); err == nil {
			cs.ClientBinaryPath = path
			cmd := exec.Command(path, "--version")
			if verOut, verErr := cmd.CombinedOutput(); verErr == nil {
				cs.ClientInstalled = true
				cs.ClientVersion = strings.TrimSpace(strings.Split(string(verOut), "\n")[0])
			} else {
				cs.ClientInstalled = false
				cs.ClientNote = fmt.Sprintf("executable found at %s but failed version check (%s)", path, firstLine(string(verOut)))
			}
		} else {
			cs.ClientInstalled = false
			cs.ClientNote = fmt.Sprintf("%s CLI not found on PATH", binName)
		}

		// 2. Check Codex feature flag read-only in $CODEX_HOME/config.toml.
		if client == ClientCodex {
			enabled, note := inspectCodexHooksFeature()
			cs.CodexHooksEnabled = &enabled
			if !enabled {
				cs.ClientReadyNote = note
			}
		}

		// 3. Check hook config file and binary health using the shared read-only ownership classifier.
		spec := ownershipSpecFromReadOnly(snap, dataDir, client, canonProj, bindingPath)
		customDataDir := strings.TrimSpace(opts.DataDir) != ""
		customConfig := isCustomCfg
		if raw, existed, err := readRegularFile(cfgPath); err == nil && existed {
			evNames, hookBin, conflicts := inspectManagedEntries(raw, spec)
			cs.Conflicts = conflicts
			if len(conflicts) > 0 && cs.ClientReadyNote == "" {
				cs.ClientReadyNote = fmt.Sprintf("Action Firewall hook entry for %s requires manual review (%s).", conflicts[0].Event, conflicts[0].Reason)
			}
			if len(evNames) > 0 {
				cs.ConfigWritten = true
				cs.RegisteredEvents = evNames
				cs.HookBinaryPath = hookBin
				if hookBin == "" {
					cs.BinaryStatus = "missing"
				} else if _, statErr := os.Stat(hookBin); statErr != nil {
					cs.BinaryStatus = "missing"
				} else if curBin != "" && !local.SamePath(hookBin, curBin) {
					cs.BinaryStatus = "outdated"
				} else {
					cs.BinaryStatus = "current"
				}
				if cs.BinaryStatus == "missing" || cs.BinaryStatus == "outdated" {
					hasScope := len(savedScope.Categories) > 0 || len(savedScope.MCPTools) > 0
					cs.RepairCommand = formatHooksCommand(
						"plan", client, canonProj, dataDir, cfgPath,
						savedScope.Categories, savedScope.MCPTools,
						customDataDir, customConfig, hasScope, "", false,
					)
				}
			}
		}

		// 4. Check whether real events have been received from this client in this project.
		if stat, ok := snap.IngestStats.ProjectClients[projID+"|"+client]; ok && stat.Count > 0 {
			cs.RealEventsReceived = stat.Count
			cs.LastEventAt = stat.LastSeenAt.UTC().Format("2006-01-02T15:04:05Z")
		}

		if cs.ConfigWritten && activeOtherCfg != "" {
			// Legacy store where another config path is currently the active binding
			// in this data-dir while hooks remain in cfgPath: collection IS still
			// active for (project, client) in this data-dir, so never claim
			// "collection stopped"; surface the exact cleanup command instead.
			cs.ProjectAuthorized = true
			cs.CleanupCommand = formatHooksCommand(
				"remove", client, canonProj, dataDir, cfgPath,
				nil, nil,
				customDataDir, customConfig, false, "", true,
			)
			cs.ClientReadyNote = fmt.Sprintf(
				"Collection for %s in this project is active via %s in this data directory; %s also contains Action Firewall hooks targeting the same store. Run `%s` to remove the extra config.",
				client, activeOtherCfg, cfgPath, cs.CleanupCommand,
			)
		} else if cs.ConfigWritten && !cs.ProjectAuthorized {
			cs.CleanupCommand = formatHooksCommand(
				"remove", client, canonProj, dataDir, cfgPath,
				nil, nil,
				customDataDir, customConfig, false, "", true,
			)
			cs.ClientReadyNote = fmt.Sprintf(
				"Project authorization was revoked (collection stopped), while Action Firewall hooks remain in %s. Run `%s` to clean up or re-run `hooks plan` to re-enable.",
				cfgPath, cs.CleanupCommand,
			)
		} else if !cs.ConfigWritten && activeOtherCfg != "" && cs.ClientReadyNote == "" {
			cs.ClientReadyNote = fmt.Sprintf(
				"Collection for %s in this project is currently bound to %s in this data directory.",
				client, activeOtherCfg,
			)
		} else if cs.ClientReadyNote == "" && cs.ConfigWritten {
			if client == ClientClaudeCode {
				cs.ClientReadyNote = "Start a new Claude Code session in this project (or reload hooks) so settings.local.json is loaded."
			} else {
				cs.ClientReadyNote = "Trust this project in Codex and start a new session so .codex/hooks.json is loaded."
			}
		}

		out = append(out, cs)
	}
	return out, nil
}

func inspectCodexHooksFeature() (bool, string) {
	home, _ := os.UserHomeDir()
	base := os.Getenv("CODEX_HOME")
	if base == "" && home != "" {
		base = filepath.Join(home, ".codex")
	}
	if base == "" {
		return false, "Unable to locate CODEX_HOME/config.toml to verify [features].codex_hooks."
	}
	cfg := filepath.Join(base, "config.toml")
	raw, err := os.ReadFile(cfg)
	if err != nil {
		return false, fmt.Sprintf("Enable [features] codex_hooks = true in %s if your Codex version requires the feature flag.", cfg)
	}
	var doc map[string]any
	if toml.Unmarshal(raw, &doc) != nil {
		return false, fmt.Sprintf("Could not parse %s to verify codex_hooks feature flag.", cfg)
	}
	if feats, ok := doc["features"].(map[string]any); ok {
		if v, ok := feats["codex_hooks"].(bool); ok && v {
			return true, ""
		}
	}
	return false, fmt.Sprintf("Set [features] codex_hooks = true in %s (not modified automatically) and trust this project in Codex.", cfg)
}

func reloadGuidance(client, cfgPath string) []string {
	if client == ClientClaudeCode {
		return []string{
			fmt.Sprintf("Writes project-local hooks to %s without modifying existing hooks or global settings.", cfgPath),
			"Start a new Claude Code session in this project (or run /hooks) so Claude Code loads the updated configuration.",
			"Start `action-firewall local` to view records and receive reminders (events queue safely offline when stopped).",
		}
	}
	return []string{
		fmt.Sprintf("Writes project-local hooks to %s without modifying existing hooks or global config.toml.", cfgPath),
		"Ensure this project is trusted in Codex and `[features] codex_hooks = true` is enabled if required by your Codex version, then start a new Codex session.",
		"Start `action-firewall local` to view records and receive reminders (events queue safely offline when stopped).",
	}
}

func readRegularFile(path string) ([]byte, bool, error) {
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	if !info.Mode().IsRegular() {
		return nil, false, fmt.Errorf("refusing symlink or non-regular config file at %s", path)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, false, err
	}
	return raw, true, nil
}

func writeAtomicChecked(path string, expectedBefore []byte, expectedExisted bool, after []byte) error {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".af-hooks-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(after); err != nil {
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
	nowBytes, nowExisted, err := readRegularFile(path)
	if err != nil {
		return err
	}
	if nowExisted != expectedExisted || !bytes.Equal(nowBytes, expectedBefore) {
		return ErrConfigChanged
	}
	if err := os.Rename(tmpName, path); err != nil {
		return err
	}
	cleanup = false
	return nil
}

// applyInstallToJSON inserts or updates Action Firewall managed hook entries
// under root["hooks"][eventName] while preserving every existing key, every
// unrelated hook entry, any manually modified managed entry (flagged as a
// conflict), and their relative ordering.
func applyInstallToJSON(before []byte, spec ownershipSpec, events []string, matcher, command string) ([]byte, []ManagedConflict, error) {
	root := map[string]any{}
	if len(bytes.TrimSpace(before)) > 0 {
		if err := json.Unmarshal(before, &root); err != nil {
			return nil, nil, ErrInvalidConfig
		}
	}
	hooksMap, ok := root["hooks"].(map[string]any)
	if root["hooks"] != nil && !ok {
		return nil, nil, ErrInvalidConfig
	}
	if hooksMap == nil {
		hooksMap = map[string]any{}
	}

	desiredEntry := map[string]any{
		"matcher": matcher,
		"hooks": []any{
			map[string]any{
				"type":    "command",
				"command": command,
				"timeout": 5,
			},
		},
	}

	missingManaged := collectMissingManagedEvents(hooksMap, spec)
	var conflicts []ManagedConflict
	conflictEvents := map[string]bool{}

	// Remove ONLY verified Action Firewall exact-owned entries; preserve every
	// unrelated third-party entry and any user-modified managed entry.
	for evName, rawList := range hooksMap {
		arr, ok := rawList.([]any)
		if !ok {
			continue
		}
		cleaned, evConflicts := stripManagedFromList(evName, arr, spec, missingManaged)
		if len(evConflicts) > 0 {
			conflicts = append(conflicts, evConflicts...)
			conflictEvents[evName] = true
		}
		if !slices.Contains(events, evName) {
			if len(cleaned) == 0 {
				delete(hooksMap, evName)
			} else {
				hooksMap[evName] = cleaned
			}
		} else {
			hooksMap[evName] = cleaned
		}
	}

	if len(conflicts) > 0 {
		slices.SortFunc(conflicts, func(a, b ManagedConflict) int {
			return strings.Compare(a.Event, b.Event)
		})
		// Never mutate config bytes when a managed hook conflict is detected.
		return before, conflicts, nil
	}

	for _, evName := range events {
		if conflictEvents[evName] {
			continue
		}
		var existing []any
		if rawList, ok := hooksMap[evName]; ok {
			if arr, ok := rawList.([]any); ok {
				existing = arr
			} else {
				return nil, nil, ErrInvalidConfig
			}
		}
		hooksMap[evName] = append(existing, desiredEntry)
	}

	root["hooks"] = hooksMap
	out, err := json.MarshalIndent(root, "", "  ")
	if err != nil {
		return nil, nil, err
	}
	return append(out, '\n'), nil, nil
}

func applyRemoveToJSON(before []byte, spec ownershipSpec) ([]byte, []ManagedConflict, error) {
	if len(bytes.TrimSpace(before)) == 0 {
		return before, nil, nil
	}
	var root map[string]any
	if err := json.Unmarshal(before, &root); err != nil {
		return nil, nil, ErrInvalidConfig
	}
	hooksMap, ok := root["hooks"].(map[string]any)
	if !ok || hooksMap == nil {
		return before, nil, nil
	}
	missingManaged := collectMissingManagedEvents(hooksMap, spec)
	var conflicts []ManagedConflict
	changed := false
	for evName, rawList := range hooksMap {
		arr, ok := rawList.([]any)
		if !ok {
			continue
		}
		cleaned, evConflicts := stripManagedFromList(evName, arr, spec, missingManaged)
		if len(evConflicts) > 0 {
			conflicts = append(conflicts, evConflicts...)
		}
		if !jsonEqual(cleaned, arr) {
			changed = true
		}
		if len(cleaned) == 0 {
			delete(hooksMap, evName)
		} else {
			hooksMap[evName] = cleaned
		}
	}
	if len(conflicts) > 0 {
		slices.SortFunc(conflicts, func(a, b ManagedConflict) int {
			return strings.Compare(a.Event, b.Event)
		})
		return before, conflicts, nil
	}
	if !changed {
		return before, nil, nil
	}
	if len(hooksMap) == 0 {
		delete(root, "hooks")
	} else {
		root["hooks"] = hooksMap
	}
	out, err := json.MarshalIndent(root, "", "  ")
	if err != nil {
		return nil, nil, err
	}
	return append(out, '\n'), nil, nil
}

func jsonEqual(a, b any) bool {
	ab, errA := json.Marshal(a)
	bb, errB := json.Marshal(b)
	return errA == nil && errB == nil && bytes.Equal(ab, bb)
}

func stripManagedFromList(evName string, arr []any, spec ownershipSpec, missingManaged map[string]local.ManagedHookRecord) ([]any, []ManagedConflict) {
	out := make([]any, 0, len(arr))
	var conflicts []ManagedConflict
	seenConflict := false
	for _, elem := range arr {
		entry, ok := elem.(map[string]any)
		if !ok {
			out = append(out, elem)
			continue
		}
		matcher, _ := entry["matcher"].(string)
		inner, ok := entry["hooks"].([]any)
		if !ok {
			out = append(out, elem)
			continue
		}
		keptInner := make([]any, 0, len(inner))
		for _, h := range inner {
			hm, ok := h.(map[string]any)
			if !ok {
				keptInner = append(keptInner, h)
				continue
			}
			switch classifyHookEntry(spec, evName, matcher, hm, missingManaged) {
			case ownershipManagedExact:
				continue
			case ownershipManagedModified:
				if !seenConflict {
					conflicts = append(conflicts, ManagedConflict{
						Event:  evName,
						Reason: "Action Firewall hook entry was manually edited; preserved untouched",
					})
					seenConflict = true
				}
				keptInner = append(keptInner, h)
			case ownershipLegacyUnverified:
				if !seenConflict {
					conflicts = append(conflicts, ManagedConflict{
						Event:  evName,
						Reason: "legacy hook entry lacks install-time ownership fingerprint; preserved untouched (remove or migrate manually)",
					})
					seenConflict = true
				}
				keptInner = append(keptInner, h)
			default:
				keptInner = append(keptInner, h)
			}
		}
		if len(keptInner) == 0 && len(inner) > 0 {
			// Entire matcher entry belonged exclusively to Action Firewall.
			continue
		}
		if len(keptInner) != len(inner) {
			cloned := map[string]any{}
			for k, v := range entry {
				cloned[k] = v
			}
			cloned["hooks"] = keptInner
			out = append(out, cloned)
			continue
		}
		out = append(out, elem)
	}
	return out, conflicts
}

func inspectManagedEntries(raw []byte, spec ownershipSpec) (events []string, binPath string, conflicts []ManagedConflict) {
	var root map[string]any
	if json.Unmarshal(raw, &root) != nil {
		return nil, "", nil
	}
	hooksMap, ok := root["hooks"].(map[string]any)
	if !ok {
		return nil, "", nil
	}
	missingManaged := collectMissingManagedEvents(hooksMap, spec)
	seenConflict := map[string]bool{}
	for evName, rawList := range hooksMap {
		arr, ok := rawList.([]any)
		if !ok {
			continue
		}
		for _, elem := range arr {
			entry, ok := elem.(map[string]any)
			if !ok {
				continue
			}
			matcher, _ := entry["matcher"].(string)
			inner, ok := entry["hooks"].([]any)
			if !ok {
				continue
			}
			for _, h := range inner {
				hm, ok := h.(map[string]any)
				if !ok {
					continue
				}
				switch classifyHookEntry(spec, evName, matcher, hm, missingManaged) {
				case ownershipManagedExact:
					if !slices.Contains(events, evName) {
						events = append(events, evName)
					}
					if binPath == "" {
						cmd, _ := hm["command"].(string)
						binPath = extractBinaryFromCommand(cmd)
					}
				case ownershipManagedModified:
					if !seenConflict[evName] {
						conflicts = append(conflicts, ManagedConflict{
							Event:  evName,
							Reason: "Action Firewall hook entry was manually edited; preserved untouched",
						})
						seenConflict[evName] = true
					}
				case ownershipLegacyUnverified:
					if !seenConflict[evName] {
						conflicts = append(conflicts, ManagedConflict{
							Event:  evName,
							Reason: "legacy hook entry lacks install-time ownership fingerprint; preserved untouched (remove or migrate manually)",
						})
						seenConflict[evName] = true
					}
				}
			}
		}
	}
	slices.Sort(events)
	slices.SortFunc(conflicts, func(a, b ManagedConflict) int {
		return strings.Compare(a.Event, b.Event)
	})
	return events, binPath, conflicts
}

func normalizeSortedStrings(in []string) []string {
	if len(in) == 0 {
		return nil
	}
	seen := map[string]bool{}
	var out []string
	for _, s := range in {
		s = strings.TrimSpace(s)
		if s == "" || seen[s] {
			continue
		}
		seen[s] = true
		out = append(out, s)
	}
	slices.Sort(out)
	return out
}

func computeConfirmDigest(op, client, proj, cfg string, before, after []byte, authBefore, authAfter bool, catsBefore, mcpBefore, catsAfter, mcpAfter []string) string {
	h := sha256.New()
	fmt.Fprintf(h, "af-hooks-v2|%s|%s|%s|%s\n", op, client, proj, cfg)
	fmt.Fprintf(h, "auth:%t->%t|cats:%s->%s|mcp:%s->%s\n",
		authBefore, authAfter,
		strings.Join(catsBefore, ","), strings.Join(catsAfter, ","),
		strings.Join(mcpBefore, ","), strings.Join(mcpAfter, ","),
	)
	h.Write(before)
	h.Write([]byte("\n---\n"))
	h.Write(after)
	return hex.EncodeToString(h.Sum(nil))[:24]
}

func formatHooksCommand(verb, client, projectPath, dataDir, cfgPath string, categories, mcpTools []string, includeDataDir, includeConfig, includeTools bool, confirmDigest string, useApply bool) string {
	if runtime.GOOS == "windows" && !safeWindowsHookArgs(projectPath, dataDir, cfgPath, strings.Join(mcpTools, ","), strings.Join(categories, ",")) {
		return "" // Never suggest a potentially unsafe repair/removal command.
	}
	parts := []string{
		"action-firewall", "hooks", verb,
		"--client", client,
		"--project", quoteShellArg(projectPath),
	}
	if includeDataDir && strings.TrimSpace(dataDir) != "" {
		parts = append(parts, "--data-dir", quoteShellArg(dataDir))
	}
	if includeConfig && strings.TrimSpace(cfgPath) != "" {
		parts = append(parts, "--config", quoteShellArg(cfgPath))
	}
	if includeTools && len(categories) > 0 {
		parts = append(parts, "--tools", strings.Join(categories, ","))
	}
	if includeTools && len(mcpTools) > 0 {
		parts = append(parts, "--mcp-tools", quoteShellArg(strings.Join(mcpTools, ",")))
	}
	if confirmDigest != "" {
		parts = append(parts, "--confirm", confirmDigest)
	} else if useApply {
		parts = append(parts, "--apply")
	}
	return strings.Join(parts, " ")
}

func computeManagedChanges(op string, before []byte, spec ownershipSpec, events []string, matcher, command string) []ManagedChange {
	prevEvents, _, _ := inspectManagedEntries(before, spec)
	var changes []ManagedChange
	if op == "remove" {
		for _, ev := range prevEvents {
			// Never echo raw command text read from disk in removal previews.
			changes = append(changes, ManagedChange{
				Action: "remove",
				Event:  ev,
			})
		}
		return changes
	}
	for _, ev := range prevEvents {
		if !slices.Contains(events, ev) {
			changes = append(changes, ManagedChange{
				Action: "remove",
				Event:  ev,
			})
		}
	}
	for _, ev := range events {
		action := "add"
		if slices.Contains(prevEvents, ev) {
			action = "update"
		}
		changes = append(changes, ManagedChange{
			Action:  action,
			Event:   ev,
			Matcher: matcher,
			Command: command,
		})
	}
	return changes
}

// buildManagedDiffPreview renders ONLY Action Firewall's own managed hook entries
// and authorization changes. Unrelated keys (such as env vars, model settings, or
// user-authored hooks) and raw commands read from existing files are NEVER echoed.
func buildManagedDiffPreview(op, client, cfgPath string, existed, fileWillChange, authWillChange bool, categories, mcpTools []string, changes []ManagedChange, conflicts []ManagedConflict) string {
	var b strings.Builder
	if len(conflicts) > 0 {
		fmt.Fprintf(&b, "Conflict in %s: Action Firewall managed entries were manually edited and will NOT be overwritten:\n", cfgPath)
		for _, c := range conflicts {
			fmt.Fprintf(&b, "! hooks.%s: %s\n", c.Event, c.Reason)
		}
		return b.String()
	}
	if !fileWillChange && !authWillChange {
		return fmt.Sprintf("No changes to Action Firewall managed entries or authorization in %s", cfgPath)
	}
	if !fileWillChange && authWillChange {
		if op == "install" {
			scopeDesc := strings.Join(categories, ", ")
			if len(mcpTools) > 0 {
				scopeDesc += fmt.Sprintf(" (mcp_tools: %s)", strings.Join(mcpTools, ", "))
			}
			return fmt.Sprintf("No changes to hook file %s (existing Action Firewall hook retained).\nAuthorization change: enable local collection for %s (%s).", cfgPath, client, scopeDesc)
		}
		return fmt.Sprintf("No changes to hook file %s.\nAuthorization change: revoke local collection/binding for %s.", cfgPath, client)
	}
	if !existed {
		fmt.Fprintf(&b, "+++ %s (new file; Action Firewall managed entries only)\n", cfgPath)
	} else {
		fmt.Fprintf(&b, "--- %s (existing unrelated settings and hooks preserved)\n+++ %s (Action Firewall managed entries only)\n", cfgPath, cfgPath)
	}
	for _, ch := range changes {
		switch ch.Action {
		case "remove":
			fmt.Fprintf(&b, "- hooks.%s: remove Action Firewall managed entry (%s)\n", ch.Event, client)
		case "add":
			fmt.Fprintf(&b, "+ hooks.%s [matcher=%q]: %s\n", ch.Event, ch.Matcher, ch.Command)
		case "update":
			fmt.Fprintf(&b, "~ hooks.%s [matcher=%q]: %s\n", ch.Event, ch.Matcher, ch.Command)
		}
	}
	if authWillChange {
		if op == "install" {
			fmt.Fprintf(&b, "~ authorization: enable local collection for %s (%s)\n", client, strings.Join(categories, ", "))
		} else {
			fmt.Fprintf(&b, "~ authorization: revoke local collection for %s\n", client)
		}
	}
	return b.String()
}

func firstLine(s string) string {
	s = strings.TrimSpace(s)
	if idx := strings.IndexByte(s, '\n'); idx >= 0 {
		return strings.TrimSpace(s[:idx])
	}
	return s
}
