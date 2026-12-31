//go:build !js

// Package local implements the persistent personal observation store, bounded
// offline spool, safe hook event sanitization, local reminder rules, and
// opt-in OS desktop notifications for `action-firewall local`.
//
// Trust boundary note: in personal mode, data lives inside a private directory
// owned by the current OS user (0700 dirs, 0600 files). Any process running as
// the same OS user could theoretically access files on disk. Personal mode is
// local observability and reminders, never an enterprise enforcement boundary.
package local

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

const (
	SchemaVersion           = 1
	DefaultRetention        = 30
	MinRetentionDays        = 1
	MaxRetentionDays        = 365
	DefaultMaxBytes         = 64 << 20 // 64 MiB
	MinMaxBytes             = 1 << 20  // 1 MiB
	MaxMaxBytes             = 512 << 20
	MaxSpoolFiles           = 1000
	MaxSpoolBytes           = 16 << 20 // 16 MiB
	MaxTombstones           = 20000
	MaxAlertsRetained       = 5000
	MaxRules                = 200
	MaxProjects             = 100
	EvidenceClient          = "client_reported"
	EvidenceMCPProxy        = "mcp_proxy"
	EvidenceGatewayDecision = "gateway_decision"
	EvidenceDownstream      = "downstream_verified"
	VerifyUnverified        = "unverified"
	VerifyProxyObserved     = "proxy_observed"
	VerifyGatewayControlled = "gateway_controlled"
	VerifyDownstream        = "downstream_verified"
	IngestEnvGuard          = "AF_LOCAL_INGEST_ACTIVE"
	DataDirEnv              = "AF_LOCAL_DATA_DIR"
	stateFileName           = "state.json"
	eventsFileName          = "events.jsonl"
	commitWALFileName       = "commit.wal"
	HookTxWALFileName       = "hook-tx.wal"
	HookLockFileName        = ".hook.lock"
	scopeFileName           = "scope.json"
	healthFileName          = "ingest-health.json"
	lockFileName            = ".lock"
	spoolLockFileName       = ".spool.lock"
	spoolDirName            = "spool"
	socketFileName          = "ingest.sock"
)

// CorruptedError indicates an existing persistent file failed integrity or
// parse verification. The store preserves the original file untouched rather
// than silently recreating or clearing data.
type CorruptedError struct {
	File   string
	Reason string
}

func (e *CorruptedError) Error() string {
	return fmt.Sprintf("local store corrupted at %s (%s): original file preserved; inspect or move it before retrying", e.File, e.Reason)
}

var (
	ErrNotFound           = errors.New("not found")
	ErrInvalidInput       = errors.New("invalid input")
	ErrConflict           = errors.New("conflict")
	ErrSpoolFull          = errors.New("local event spool limit reached")
	ErrPendingTransaction = errors.New("local store has an uncommitted transaction journal; start 'action-firewall local' to recover before previewing hooks")
	ErrScopeLockTimeout   = errors.New("timed out waiting for local store lock")
	ErrScopeRead          = errors.New("failed to read local scope")
	ErrConfigAlreadyBound = errors.New("client already has a registered hook configuration in this data directory")
)

type Settings struct {
	RetentionDays        int   `json:"retention_days"`
	MaxBytes             int64 `json:"max_bytes"`
	Paused               bool  `json:"paused"`
	DesktopNotifyEnabled bool  `json:"desktop_notify_enabled"`
}

func DefaultSettings() Settings {
	return Settings{
		RetentionDays:        DefaultRetention,
		MaxBytes:             DefaultMaxBytes,
		Paused:               false,
		DesktopNotifyEnabled: false,
	}
}

// ManagedHookRecord stores the exact fingerprint of one hook entry installed
// by Action Firewall so plan, install, status, repair, and remove share one
// authoritative ownership record and never delete or overwrite third-party or
// user-edited hooks.
type ManagedHookRecord struct {
	Event         string `json:"event"`
	Matcher       string `json:"matcher"`
	Command       string `json:"command"`
	CommandSHA256 string `json:"command_sha256"`
	EntrySHA256   string `json:"entry_sha256"`
}

// ManagedHookBinding tracks Action Firewall-owned hook entries installed in one
// specific (project, client, canonical config file). It is strictly decoupled
// from active collection authorization (Projects / scope.json): revoking a
// project immediately halts collection while keeping the minimal fingerprints
// required for accurate status reporting, safe cleanup, and deduplicated re-install.
type ManagedHookBinding struct {
	ProjectID   string              `json:"project_id"`
	ProjectPath string              `json:"project_path"`
	Client      string              `json:"client"`
	ConfigPath  string              `json:"config_path"`
	Hooks       []ManagedHookRecord `json:"hooks"`
	UpdatedAt   time.Time           `json:"updated_at"`
}

// ClientScope records the exact authorized hook scope for one client in one project.
type ClientScope struct {
	ConfigPath   string              `json:"config_path,omitempty"`
	Categories   []string            `json:"categories,omitempty"` // "file", "terminal", "mcp"
	MCPTools     []string            `json:"mcp_tools,omitempty"`
	ManagedHooks []ManagedHookRecord `json:"managed_hooks,omitempty"`
	// Only the digest of the installed command is copied into scope.json.
	IngestCommandSHA256 string `json:"ingest_command_sha256,omitempty"`
}

type Project struct {
	ID            string                 `json:"id"`
	Name          string                 `json:"name"`
	CanonicalPath string                 `json:"canonical_path"`
	Paused        bool                   `json:"paused"`
	Clients       map[string]string      `json:"clients,omitempty"` // client -> config_path (legacy view)
	ClientScopes  map[string]ClientScope `json:"client_scopes,omitempty"`
	CreatedAt     time.Time              `json:"created_at"`
	UpdatedAt     time.Time              `json:"updated_at"`
}

type ActivityEvent struct {
	ID                 string    `json:"id"`
	DedupKey           string    `json:"dedup_key"`
	Source             string    `json:"source"`              // "codex" | "claude-code"
	EvidenceTier       string    `json:"evidence_tier"`       // always "client_reported"
	VerificationStatus string    `json:"verification_status"` // always "unverified"
	ProjectID          string    `json:"project_id"`
	ProjectName        string    `json:"project_name"`
	SessionID          string    `json:"session_id,omitempty"`
	CallID             string    `json:"call_id,omitempty"`
	ToolName           string    `json:"tool_name"`
	ActionType         string    `json:"action_type"` // "file_edit" | "file_read" | "terminal" | "mcp" | "tool_call"
	RelativePath       string    `json:"relative_path,omitempty"`
	RelativePaths      []string  `json:"relative_paths,omitempty"`
	MCPServer          string    `json:"mcp_server,omitempty"`
	MCPTool            string    `json:"mcp_tool,omitempty"`
	MCPBindingID       string    `json:"mcp_binding_id,omitempty"`
	ProxyDedupKey      string    `json:"proxy_dedup_key,omitempty"` // when a proxy call attaches to a Hook row
	MCPActionID        string    `json:"mcp_action_id,omitempty"`
	MCPDecision        string    `json:"mcp_decision,omitempty"`
	CorrelationID      string    `json:"correlation_id,omitempty"`
	HookAttached       bool      `json:"hook_attached,omitempty"`
	PossibleDuplicate  bool      `json:"possible_duplicate,omitempty"`
	DuplicateHintID    string    `json:"duplicate_hint_id,omitempty"`
	Outcome            string    `json:"outcome"` // "reported_ok" | "reported_failed" | "started" | "unknown" | "denied" | "pending_approval"
	Phase              string    `json:"phase"`   // "pre" | "post" | "failure"
	Summary            string    `json:"summary"`
	ObservedAt         time.Time `json:"observed_at"`
	UpdatedAt          time.Time `json:"updated_at"`
	ReceivedCount      int       `json:"received_count"`
	Truncated          bool      `json:"truncated,omitempty"`
	Redacted           bool      `json:"redacted,omitempty"`
}

type ReminderRule struct {
	MCPBindingID    string     `json:"mcp_binding_id,omitempty"`
	ID              string     `json:"id"`
	Name            string     `json:"name"`
	Enabled         bool       `json:"enabled"`
	ProjectID       string     `json:"project_id,omitempty"`
	Sources         []string   `json:"sources,omitempty"`
	Tools           []string   `json:"tools,omitempty"`
	ActionTypes     []string   `json:"action_types,omitempty"`
	PathPattern     string     `json:"path_pattern,omitempty"`
	PathMatch       string     `json:"path_match,omitempty"` // "exact" | "prefix" | "glob"
	Outcomes        []string   `json:"outcomes,omitempty"`
	CooldownSeconds int        `json:"cooldown_seconds,omitempty"`
	DesktopNotify   bool       `json:"desktop_notify"`
	MutedUntil      *time.Time `json:"muted_until,omitempty"`
	CreatedAt       time.Time  `json:"created_at"`
	UpdatedAt       time.Time  `json:"updated_at"`
}

const (
	DesktopDelivered    = "delivered"
	DesktopUnsupported  = "unsupported"
	DesktopUnauthorized = "unauthorized"
	DesktopDisabled     = "disabled"
	DesktopFailed       = "failed"
	DesktopThrottled    = "throttled"
)

type LocalAlert struct {
	ID                 string     `json:"id"`
	RuleID             string     `json:"rule_id"`
	RuleName           string     `json:"rule_name"`
	EventID            string     `json:"event_id"`
	DedupKey           string     `json:"dedup_key"`
	ProjectID          string     `json:"project_id"`
	ProjectName        string     `json:"project_name"`
	Source             string     `json:"source"`
	ToolName           string     `json:"tool_name"`
	ActionType         string     `json:"action_type"`
	RelativePath       string     `json:"relative_path,omitempty"`
	MatchedPaths       []string   `json:"matched_paths,omitempty"`
	Outcome            string     `json:"outcome"`
	EvidenceTier       string     `json:"evidence_tier"`
	VerificationStatus string     `json:"verification_status"`
	MatchedAt          time.Time  `json:"matched_at"`
	ReadAt             *time.Time `json:"read_at,omitempty"`
	DesktopStatus      string     `json:"desktop_status"`
	DesktopError       string     `json:"desktop_error,omitempty"`
}

type ClientEventStat struct {
	Count      int64     `json:"count"`
	LastSeenAt time.Time `json:"last_seen_at"`
}

type IngestStats struct {
	DroppedCount   int64                      `json:"dropped_count"`
	ErrorCount     int64                      `json:"error_count"`
	LastError      string                     `json:"last_error,omitempty"`
	LastErrorAt    *time.Time                 `json:"last_error_at,omitempty"`
	ByReason       map[string]int64           `json:"by_reason,omitempty"`
	LastEventAt    *time.Time                 `json:"last_event_at,omitempty"`
	ClientEvents   map[string]ClientEventStat `json:"client_events,omitempty"`
	ProjectClients map[string]ClientEventStat `json:"project_clients,omitempty"` // projectID + "|" + source
}

// ScopeProjection is the minimal read-only authorization file consulted by
// hook ingestion so write-only hooks never need access to history, rules, or alerts.
type ScopeProjection struct {
	SchemaVersion int            `json:"schema_version"`
	Paused        bool           `json:"paused"`
	Projects      []ScopeProject `json:"projects"`
}

type ScopeProject struct {
	ID            string                 `json:"id"`
	Name          string                 `json:"name"`
	CanonicalPath string                 `json:"canonical_path"`
	Paused        bool                   `json:"paused"`
	Clients       map[string]ClientScope `json:"clients,omitempty"`
}

type IngestHealth struct {
	BatchID      string           `json:"batch_id,omitempty"`
	DroppedCount int64            `json:"dropped_count"`
	ErrorCount   int64            `json:"error_count"`
	LastError    string           `json:"last_error,omitempty"`
	LastErrorAt  *time.Time       `json:"last_error_at,omitempty"`
	ByReason     map[string]int64 `json:"by_reason,omitempty"`
}

// DefaultDataDir returns the user-private local data directory.
func DefaultDataDir() (string, error) {
	if env := strings.TrimSpace(os.Getenv(DataDirEnv)); env != "" {
		return filepath.Abs(env)
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", fmt.Errorf("cannot locate user home directory: %w", err)
	}
	return filepath.Join(home, ".action-firewall", "local"), nil
}

// SafeDir ensures neither path nor any existing ancestor is a symlink or non-directory.
func SafeDir(path string) error {
	abs, err := filepath.Abs(path)
	if err != nil {
		return err
	}
	for p := filepath.Clean(abs); ; p = filepath.Dir(p) {
		info, err := os.Lstat(p)
		if err == nil && !info.IsDir() {
			if runtime.GOOS == "darwin" && (p == "/var" || p == "/tmp") {
				if dest, err := filepath.EvalSymlinks(p); err == nil && dest == "/private"+p {
					return nil
				}
			}
			return fmt.Errorf("refusing symlink or non-directory at %s", p)
		}
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		parent := filepath.Dir(p)
		if parent == p {
			return nil
		}
	}
}

// CanonicalProjectPath resolves symlinks and cleans a project directory path.
func CanonicalProjectPath(dir string) (string, error) {
	if strings.TrimSpace(dir) == "" {
		return "", fmt.Errorf("%w: project path is empty", ErrInvalidInput)
	}
	abs, err := filepath.Abs(dir)
	if err != nil {
		return "", err
	}
	resolved, err := filepath.EvalSymlinks(abs)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return filepath.Clean(abs), nil
		}
		return "", err
	}
	return filepath.Clean(resolved), nil
}

// ProjectIDForPath computes a stable opaque identifier for a canonical project path.
func ProjectIDForPath(canonical string) string {
	norm := canonical
	if runtime.GOOS == "darwin" || runtime.GOOS == "windows" {
		norm = strings.ToLower(norm)
	}
	sum := sha256.Sum256([]byte("af-local-project-v1:" + norm))
	return "proj_" + hex.EncodeToString(sum[:8])
}

// CanonicalFilePath resolves symlinks on existing ancestors and cleans a config
// file path so bindings match consistently even before the file exists.
func CanonicalFilePath(p string) (string, error) {
	if strings.TrimSpace(p) == "" {
		return "", fmt.Errorf("%w: file path is empty", ErrInvalidInput)
	}
	abs, err := filepath.Abs(p)
	if err != nil {
		return "", err
	}
	return resolveLongestExisting(abs), nil
}

// SamePath compares two canonical paths respecting OS case-sensitivity rules.
func SamePath(a, b string) bool {
	ca, cb := filepath.Clean(a), filepath.Clean(b)
	if runtime.GOOS == "darwin" || runtime.GOOS == "windows" {
		return strings.EqualFold(ca, cb)
	}
	return ca == cb
}

// resolveLongestExisting resolves symlinks on the deepest existing ancestor of p
// and re-attaches any non-existent trailing path components.
func resolveLongestExisting(p string) string {
	cur := filepath.Clean(p)
	var tail []string
	for {
		if resolved, err := filepath.EvalSymlinks(cur); err == nil {
			parts := append([]string{resolved}, tail...)
			return filepath.Clean(filepath.Join(parts...))
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			return filepath.Clean(p)
		}
		tail = append([]string{filepath.Base(cur)}, tail...)
		cur = parent
	}
}

// RelativeWithinProject returns a clean forward-slash relative path if candidate
// lies inside projectRoot (or empty string if it escapes or is outside).
func RelativeWithinProject(projectRoot, candidate string) (string, bool) {
	if strings.TrimSpace(projectRoot) == "" || strings.TrimSpace(candidate) == "" {
		return "", false
	}
	root := resolveLongestExisting(projectRoot)
	var target string
	if filepath.IsAbs(candidate) {
		target = filepath.Clean(candidate)
	} else {
		target = filepath.Clean(filepath.Join(root, candidate))
	}
	target = resolveLongestExisting(target)

	rel, err := filepath.Rel(root, target)
	if err != nil {
		return "", false
	}
	if runtime.GOOS == "darwin" || runtime.GOOS == "windows" {
		rootFold := strings.ToLower(root)
		targetFold := strings.ToLower(target)
		if targetFold == rootFold {
			return ".", true
		}
		sep := string(filepath.Separator)
		if !strings.HasPrefix(targetFold, rootFold+sep) && !strings.HasSuffix(rootFold, sep) {
			return "", false
		}
		if strings.HasPrefix(targetFold, rootFold+sep) {
			rel = target[len(root)+1:]
		}
	}
	if rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) || filepath.IsAbs(rel) {
		return "", false
	}
	return filepath.ToSlash(rel), true
}
