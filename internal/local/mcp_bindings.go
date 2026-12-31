//go:build !js

package local

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/ZhangX-Byte/action-firewall/internal/mcpexec"
)

const (
	MCPModeObserve    = "observe"
	MCPModeNotify     = "notify"
	MCPModeDeny       = "deny"
	MCPModeControlled = "controlled"
	MaxMCPBindings    = 100

	// GatewayCheckTTL bounds how long a successful gateway connection check is
	// considered fresh before degrading to unconfirmed.
	GatewayCheckTTL = 2 * time.Minute

	GatewayCheckConnected   = "connected"
	GatewayCheckUnreachable = "unreachable"
	GatewayCheckAuthFailed  = "auth_failed"
	GatewayCheckToolMissing = "tool_missing"
	GatewayCheckCallFailed  = "call_failed"
)

// MCPToolBinding pins one user-selected MCP tool's handling mode and canonical
// v2 contract digest (name, title, full description, schemas, annotations,
// icons, _meta) so any post-confirmation tampering forces re-confirmation.
type MCPToolBinding struct {
	Name               string `json:"name"`
	Mode               string `json:"mode"` // observe | notify | deny | controlled
	ContractSHA256     string `json:"contract_sha256"`
	ContractVersion    int    `json:"contract_version,omitempty"`
	GatewayTool        string `json:"gateway_tool,omitempty"`
	GatewayTargetID    string `json:"gateway_target_id,omitempty"`
	RequiresReconfirm  bool   `json:"requires_reconfirm,omitempty"`
	LastObservedSHA256 string `json:"last_observed_sha256,omitempty"`
}

// MCPPassthroughBinding pins the canonical contract digest and drift state for
// an explicitly authorized passthrough tool so passthrough tools receive the
// same Tool Poisoning and schema-drift protections as managed tools.
type MCPPassthroughBinding struct {
	Name               string `json:"name"`
	ContractSHA256     string `json:"contract_sha256"`
	ContractVersion    int    `json:"contract_version,omitempty"`
	RequiresReconfirm  bool   `json:"requires_reconfirm,omitempty"`
	LastObservedSHA256 string `json:"last_observed_sha256,omitempty"`
}

// MCPCoverageWarning records honest coverage limitations (M7) so the CLI and
// console never overclaim global protection when direct paths or unmanaged
// credentials remain active.
type MCPCoverageWarning struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}

// MCPBinding records an explicitly confirmed Action Firewall attachment for an
// existing MCP Server in one client configuration. It NEVER stores plaintext
// secrets or resolved environment variable values.
type MCPBinding struct {
	ID                      string                  `json:"id"`
	Client                  string                  `json:"client"` // codex | claude-code | cursor | antigravity | workbuddy | opencode
	ConfigPath              string                  `json:"config_path"`
	ServerName              string                  `json:"server_name"`
	Transport               string                  `json:"transport"` // "stdio" | "http"
	UpstreamCommand         string                  `json:"upstream_command,omitempty"`
	UpstreamArgs            []string                `json:"upstream_args,omitempty"`
	UpstreamEnvNames        []string                `json:"upstream_env_names,omitempty"`
	UpstreamURL             string                  `json:"upstream_url,omitempty"`
	UpstreamTokenEnv        string                  `json:"upstream_token_env,omitempty"`
	AllowLoopback           bool                    `json:"allow_loopback,omitempty"`
	GatewayURL              string                  `json:"gateway_url,omitempty"`
	GatewayDemo             bool                    `json:"gateway_demo,omitempty"`
	GatewayVerified         bool                    `json:"gateway_verified,omitempty"`
	GatewayVerifiedAt       *time.Time              `json:"gateway_verified_at,omitempty"`
	GatewayCheckStatus      string                  `json:"gateway_check_status,omitempty"`
	GatewayCheckedAt        *time.Time              `json:"gateway_checked_at,omitempty"`
	GatewayCheckFingerprint string                  `json:"gateway_check_fingerprint,omitempty"`
	GatewayCheckError       string                  `json:"gateway_check_error,omitempty"`
	SelectedTools           []MCPToolBinding        `json:"selected_tools"`
	PassthroughTools        []string                `json:"passthrough_tools,omitempty"`
	PassthroughBindings     []MCPPassthroughBinding `json:"passthrough_bindings,omitempty"`
	UnsupportedFeatures     []string                `json:"unsupported_features,omitempty"`
	CoverageWarnings        []MCPCoverageWarning    `json:"coverage_warnings,omitempty"`
	ManagedEntryHash        string                  `json:"managed_entry_hash,omitempty"`
	OriginalNonSecretRaw    string                  `json:"original_non_secret_raw,omitempty"`
	AddedEnvKeys            []string                `json:"added_env_keys,omitempty"`
	KeepOriginalDirect      bool                    `json:"keep_original_direct,omitempty"`
	Paused                  bool                    `json:"paused,omitempty"`
	CreatedAt               time.Time               `json:"created_at"`
	UpdatedAt               time.Time               `json:"updated_at"`
}

func cloneMCPBindings(in []MCPBinding) []MCPBinding {
	out := make([]MCPBinding, len(in))
	for i, b := range in {
		b.UpstreamArgs = slices.Clone(b.UpstreamArgs)
		b.UpstreamEnvNames = slices.Clone(b.UpstreamEnvNames)
		b.SelectedTools = slices.Clone(b.SelectedTools)
		b.PassthroughTools = slices.Clone(b.PassthroughTools)
		b.PassthroughBindings = slices.Clone(b.PassthroughBindings)
		b.UnsupportedFeatures = slices.Clone(b.UnsupportedFeatures)
		b.CoverageWarnings = slices.Clone(b.CoverageWarnings)
		b.AddedEnvKeys = slices.Clone(b.AddedEnvKeys)
		if b.GatewayVerifiedAt != nil {
			t := *b.GatewayVerifiedAt
			b.GatewayVerifiedAt = &t
		}
		if b.GatewayCheckedAt != nil {
			t := *b.GatewayCheckedAt
			b.GatewayCheckedAt = &t
		}
		out[i] = b
	}
	return out
}

// MCPGatewayConfigFingerprint computes a deterministic fingerprint of a
// binding's gateway endpoint, demo flag, loopback flag, and controlled tool
// mappings so any configuration change invalidates prior gateway checks.
func MCPGatewayConfigFingerprint(b MCPBinding) string {
	var sb strings.Builder
	sb.WriteString("gwcfg-v1|")
	sb.WriteString(strings.TrimSpace(b.GatewayURL))
	sb.WriteString("|demo=")
	if b.GatewayDemo {
		sb.WriteString("1")
	} else {
		sb.WriteString("0")
	}
	sb.WriteString("|loopback=")
	if b.AllowLoopback {
		sb.WriteString("1")
	} else {
		sb.WriteString("0")
	}
	var controlled []string
	for _, tb := range b.SelectedTools {
		if tb.Mode == MCPModeControlled {
			controlled = append(controlled, tb.Name+"="+tb.GatewayTool+"@"+tb.GatewayTargetID)
		}
	}
	sort.Strings(controlled)
	for _, c := range controlled {
		sb.WriteString("|")
		sb.WriteString(c)
	}
	sum := sha256.Sum256([]byte(sb.String()))
	return hex.EncodeToString(sum[:16])
}

// MCPGatewayCheckFingerprint combines the binding's gateway config fingerprint
// with a non-reversible digest of the caller identity token (never storing any
// plaintext credential).
func MCPGatewayCheckFingerprint(b MCPBinding, callerToken string) string {
	cfgFP := MCPGatewayConfigFingerprint(b)
	tok := strings.TrimSpace(callerToken)
	tokFP := "none"
	if tok != "" {
		ts := sha256.Sum256([]byte("af-caller-id-fp-v1:" + tok))
		tokFP = hex.EncodeToString(ts[:8])
	}
	return cfgFP + ":" + tokFP
}

func clearGatewayCheckState(b *MCPBinding) {
	b.GatewayVerified = false
	b.GatewayVerifiedAt = nil
	b.GatewayCheckStatus = ""
	b.GatewayCheckedAt = nil
	b.GatewayCheckFingerprint = ""
	b.GatewayCheckError = ""
}

func normalizeRuleSource(s string) string {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "codex":
		return "codex"
	case "claude", "claude-code", "claude_code":
		return "claude-code"
	case "cursor":
		return "cursor"
	case "antigravity":
		return "antigravity"
	case "workbuddy":
		return "workbuddy"
	case "opencode":
		return "opencode"
	case "mcp-proxy", "mcp_proxy":
		return "mcp-proxy"
	default:
		return ""
	}
}

func ValidMCPMode(mode string) bool {
	switch mode {
	case MCPModeObserve, MCPModeNotify, MCPModeDeny, MCPModeControlled:
		return true
	default:
		return false
	}
}

func evidenceRank(tier string) int {
	switch tier {
	case EvidenceDownstream:
		return 4
	case EvidenceGatewayDecision:
		return 3
	case EvidenceMCPProxy:
		return 2
	case EvidenceClient:
		return 1
	default:
		return 0
	}
}

func validateMCPBinding(b *MCPBinding) error {
	b.Client = normalizeRuleSource(b.Client)
	if b.Client == "" || b.Client == "mcp-proxy" {
		return fmt.Errorf("%w: unsupported MCP client", ErrInvalidInput)
	}
	b.ServerName = strings.TrimSpace(b.ServerName)
	if b.ServerName == "" || len(b.ServerName) > 128 {
		return fmt.Errorf("%w: server_name is required", ErrInvalidInput)
	}
	switch b.Transport {
	case "stdio":
		if strings.TrimSpace(b.UpstreamCommand) == "" {
			return fmt.Errorf("%w: stdio binding requires upstream_command", ErrInvalidInput)
		}
	case "http":
		if strings.TrimSpace(b.UpstreamURL) == "" {
			return fmt.Errorf("%w: http binding requires upstream_url", ErrInvalidInput)
		}
	default:
		return fmt.Errorf("%w: transport must be stdio or http", ErrInvalidInput)
	}
	if len(b.SelectedTools) == 0 {
		return fmt.Errorf("%w: at least one selected tool is required", ErrInvalidInput)
	}
	seen := map[string]bool{}
	for i := range b.SelectedTools {
		tb := &b.SelectedTools[i]
		tb.Name = strings.TrimSpace(tb.Name)
		if tb.Name == "" || seen[tb.Name] {
			return fmt.Errorf("%w: duplicate or empty tool name %q", ErrInvalidInput, tb.Name)
		}
		seen[tb.Name] = true
		if !ValidMCPMode(tb.Mode) {
			return fmt.Errorf("%w: invalid mode %q for tool %q", ErrInvalidInput, tb.Mode, tb.Name)
		}
		if len(tb.ContractSHA256) != 64 {
			return fmt.Errorf("%w: tool %q requires a 64-char contract_sha256 digest", ErrInvalidInput, tb.Name)
		}
	}
	return nil
}

// UpsertMCPBinding persists or updates an explicitly confirmed MCP attachment.
// Hook project authorizations (Projects) are intentionally kept separate and
// never grant MCP forwarding rights.
func (s *Store) UpsertMCPBinding(b MCPBinding) (MCPBinding, error) {
	if err := validateMCPBinding(&b); err != nil {
		return MCPBinding{}, err
	}
	if b.ConfigPath != "" {
		canon, err := CanonicalFilePath(b.ConfigPath)
		if err != nil {
			return MCPBinding{}, err
		}
		b.ConfigPath = canon
	}
	var out MCPBinding
	err := s.withLock(func() error {
		if err := s.ensureNoPendingHookJournalLocked(); err != nil {
			return err
		}
		st, err := s.loadStateLocked()
		if err != nil {
			return err
		}
		now := s.now()
		idx := -1
		for i := range st.MCPBindings {
			cur := st.MCPBindings[i]
			if (b.ID != "" && cur.ID == b.ID) ||
				(cur.Client == b.Client && SamePath(cur.ConfigPath, b.ConfigPath) && cur.ServerName == b.ServerName) {
				idx = i
				break
			}
		}
		if idx >= 0 {
			prev := st.MCPBindings[idx]
			b.ID = prev.ID
			b.CreatedAt = prev.CreatedAt
			b.UpdatedAt = now
			// Never inherit legacy GatewayVerified or stale checks when gateway config changed.
			b.GatewayVerified = false
			b.GatewayVerifiedAt = nil
			if MCPGatewayConfigFingerprint(prev) != MCPGatewayConfigFingerprint(b) {
				clearGatewayCheckState(&b)
			}
			st.MCPBindings[idx] = b
		} else {
			if len(st.MCPBindings) >= MaxMCPBindings {
				return fmt.Errorf("%w: maximum MCP binding count (%d) reached", ErrInvalidInput, MaxMCPBindings)
			}
			if b.ID == "" {
				b.ID = randomID("mcpb")
			}
			clearGatewayCheckState(&b)
			b.CreatedAt = now
			b.UpdatedAt = now
			st.MCPBindings = append(st.MCPBindings, b)
		}
		out = cloneMCPBindings([]MCPBinding{b})[0]
		return s.commitTransactionLocked(st, nil, false, true, nil, pendingHealth{})
	})
	return out, err
}

// SetMCPBindingPaused pauses/disables or re-enables an MCP binding without
// destroying recovery metadata needed for reversible CLI detach (P1-5).
func (s *Store) SetMCPBindingPaused(id string, paused bool) (MCPBinding, error) {
	var out MCPBinding
	err := s.withLock(func() error {
		if err := s.ensureNoPendingHookJournalLocked(); err != nil {
			return err
		}
		st, err := s.loadStateLocked()
		if err != nil {
			return err
		}
		for i := range st.MCPBindings {
			if st.MCPBindings[i].ID == id {
				st.MCPBindings[i].Paused = paused
				st.MCPBindings[i].UpdatedAt = s.now()
				out = cloneMCPBindings([]MCPBinding{st.MCPBindings[i]})[0]
				return s.commitTransactionLocked(st, nil, false, true, nil, pendingHealth{})
			}
		}
		return ErrNotFound
	})
	return out, err
}

// RecordMCPGatewayCheck records the timestamped, fingerprinted outcome of a
// live gateway connectivity/capability check without ever setting a permanent
// "verified" flag or storing plaintext credentials.
func (s *Store) RecordMCPGatewayCheck(id, fingerprint, status, errMsg string) error {
	return s.withLock(func() error {
		if err := s.ensureNoPendingHookJournalLocked(); err != nil {
			return err
		}
		st, err := s.loadStateLocked()
		if err != nil {
			return err
		}
		for i := range st.MCPBindings {
			if st.MCPBindings[i].ID == id {
				now := s.now()
				st.MCPBindings[i].GatewayVerified = false
				st.MCPBindings[i].GatewayVerifiedAt = nil
				st.MCPBindings[i].GatewayCheckStatus = strings.TrimSpace(status)
				st.MCPBindings[i].GatewayCheckedAt = &now
				st.MCPBindings[i].GatewayCheckFingerprint = strings.TrimSpace(fingerprint)
				msg := strings.TrimSpace(errMsg)
				if len(msg) > 160 {
					msg = msg[:157] + "..."
				}
				st.MCPBindings[i].GatewayCheckError = msg
				st.MCPBindings[i].UpdatedAt = now
				return s.commitTransactionLocked(st, nil, false, true, nil, pendingHealth{})
			}
		}
		return ErrNotFound
	})
}

// GetMCPBinding returns a single MCP binding by ID.
func (s *Store) GetMCPBinding(id string) (MCPBinding, error) {
	var out MCPBinding
	err := s.withLock(func() error {
		st, err := s.loadStateRawLocked()
		if err != nil {
			return err
		}
		for _, b := range st.MCPBindings {
			if b.ID == id {
				out = cloneMCPBindings([]MCPBinding{b})[0]
				return nil
			}
		}
		return ErrNotFound
	})
	return out, err
}

// ListMCPBindings returns all registered MCP server attachments.
func (s *Store) ListMCPBindings() ([]MCPBinding, error) {
	var out []MCPBinding
	err := s.withLock(func() error {
		st, err := s.loadStateRawLocked()
		if err != nil {
			return err
		}
		out = cloneMCPBindings(st.MCPBindings)
		return nil
	})
	return out, err
}

// RemoveMCPBinding deletes an MCP binding by ID.
func (s *Store) RemoveMCPBinding(id string) error {
	return s.withLock(func() error {
		if err := s.ensureNoPendingHookJournalLocked(); err != nil {
			return err
		}
		st, err := s.loadStateLocked()
		if err != nil {
			return err
		}
		next := make([]MCPBinding, 0, len(st.MCPBindings))
		found := false
		for _, b := range st.MCPBindings {
			if b.ID == id {
				found = true
				continue
			}
			next = append(next, b)
		}
		if !found {
			return ErrNotFound
		}
		st.MCPBindings = next
		return s.commitTransactionLocked(st, nil, false, true, nil, pendingHealth{})
	})
}

// MarkMCPToolDrift marks a bound selected or passthrough tool as requiring
// re-confirmation because its contract digest changed (M6 / P1-2).
func (s *Store) MarkMCPToolDrift(bindingID, toolName, observedSHA string) error {
	return s.withLock(func() error {
		if err := s.ensureNoPendingHookJournalLocked(); err != nil {
			return err
		}
		st, err := s.loadStateLocked()
		if err != nil {
			return err
		}
		for i := range st.MCPBindings {
			if st.MCPBindings[i].ID != bindingID {
				continue
			}
			for j := range st.MCPBindings[i].SelectedTools {
				if st.MCPBindings[i].SelectedTools[j].Name == toolName {
					st.MCPBindings[i].SelectedTools[j].RequiresReconfirm = true
					st.MCPBindings[i].SelectedTools[j].LastObservedSHA256 = observedSHA
					st.MCPBindings[i].UpdatedAt = s.now()
					return s.commitTransactionLocked(st, nil, false, true, nil, pendingHealth{})
				}
			}
			for j := range st.MCPBindings[i].PassthroughBindings {
				if st.MCPBindings[i].PassthroughBindings[j].Name == toolName {
					st.MCPBindings[i].PassthroughBindings[j].RequiresReconfirm = true
					st.MCPBindings[i].PassthroughBindings[j].LastObservedSHA256 = observedSHA
					st.MCPBindings[i].UpdatedAt = s.now()
					return s.commitTransactionLocked(st, nil, false, true, nil, pendingHealth{})
				}
			}
			// Legacy binding that listed toolName only in PassthroughTools:
			// record an explicit drifted PassthroughBinding so drift persists.
			if slices.Contains(st.MCPBindings[i].PassthroughTools, toolName) {
				st.MCPBindings[i].PassthroughBindings = append(st.MCPBindings[i].PassthroughBindings, MCPPassthroughBinding{
					Name:               toolName,
					RequiresReconfirm:  true,
					LastObservedSHA256: observedSHA,
				})
				st.MCPBindings[i].UpdatedAt = s.now()
				return s.commitTransactionLocked(st, nil, false, true, nil, pendingHealth{})
			}
			return ErrNotFound
		}
		return ErrNotFound
	})
}

// UpdateMCPToolMode updates a bound tool's handling mode (observe/notify/deny/controlled).
func (s *Store) UpdateMCPToolMode(bindingID, toolName, mode string) (MCPBinding, error) {
	if !ValidMCPMode(mode) {
		return MCPBinding{}, fmt.Errorf("%w: invalid MCP mode %q", ErrInvalidInput, mode)
	}
	var out MCPBinding
	err := s.withLock(func() error {
		if err := s.ensureNoPendingHookJournalLocked(); err != nil {
			return err
		}
		st, err := s.loadStateLocked()
		if err != nil {
			return err
		}
		for i := range st.MCPBindings {
			if st.MCPBindings[i].ID != bindingID {
				continue
			}
			if mode == MCPModeControlled && st.MCPBindings[i].GatewayURL == "" && !st.MCPBindings[i].GatewayDemo {
				return fmt.Errorf("%w: controlled mode requires an Action Firewall gateway connection", ErrInvalidInput)
			}
			for j := range st.MCPBindings[i].SelectedTools {
				if st.MCPBindings[i].SelectedTools[j].Name == toolName {
					prevFP := MCPGatewayConfigFingerprint(st.MCPBindings[i])
					st.MCPBindings[i].SelectedTools[j].Mode = mode
					if MCPGatewayConfigFingerprint(st.MCPBindings[i]) != prevFP {
						clearGatewayCheckState(&st.MCPBindings[i])
					}
					st.MCPBindings[i].UpdatedAt = s.now()
					out = cloneMCPBindings([]MCPBinding{st.MCPBindings[i]})[0]
					return s.commitTransactionLocked(st, nil, false, true, nil, pendingHealth{})
				}
			}
			return ErrNotFound
		}
		return ErrNotFound
	})
	return out, err
}

// mcpReminderScope checks the current binding for both replay and live reminders.
func mcpReminderScope(st *persistedState, ev ActivityEvent) bool {
	if st.Settings.Paused || ev.MCPBindingID == "" || ev.MCPTool == "" {
		return false
	}
	pinned := func(digest string, version int, drifted bool) bool {
		return !drifted && version >= mcpexec.ToolContractVersion && len(digest) == 64
	}
	for _, b := range st.MCPBindings {
		if b.ID != ev.MCPBindingID || b.Paused {
			continue
		}
		for _, t := range b.SelectedTools {
			if t.Name == ev.MCPTool {
				return pinned(t.ContractSHA256, t.ContractVersion, t.RequiresReconfirm)
			}
		}
		return slices.Contains(b.PassthroughTools, ev.MCPTool) && slices.ContainsFunc(b.PassthroughBindings, func(t MCPPassthroughBinding) bool {
			return t.Name == ev.MCPTool && pinned(t.ContractSHA256, t.ContractVersion, t.RequiresReconfirm)
		})
	}
	return false
}

// crossEvidenceMatch accepts only a single, unused pair of observations.
// Wire identifiers never populate CorrelationID. A trusted producer must also
// agree on the client, exact tool identity, project (if known) and time window.
func crossEvidenceMatch(events []ActivityEvent, ev ActivityEvent) int {
	if ev.ActionType != "mcp" || ev.CorrelationID == "" || ev.MCPServer == "" || ev.MCPTool == "" ||
		ev.Source == "" || ev.ObservedAt.IsZero() || ev.HookAttached {
		return -1
	}
	match := -1
	for i := range events {
		cur := &events[i]
		if cur.ActionType != "mcp" || cur.HookAttached || cur.ObservedAt.IsZero() ||
			cur.CorrelationID != ev.CorrelationID || cur.Source != ev.Source ||
			cur.MCPServer != ev.MCPServer || cur.MCPTool != ev.MCPTool ||
			cur.ObservedAt.Sub(ev.ObservedAt).Abs() > time.Minute {
			continue
		}
		hook, proxy := &ev, cur
		if cur.EvidenceTier == EvidenceClient {
			hook, proxy = cur, &ev
		}
		if hook.EvidenceTier != EvidenceClient || hook.MCPBindingID != "" || proxy.MCPBindingID == "" ||
			proxy.EvidenceTier == EvidenceClient || (proxy.ProjectID != "mcp_"+proxy.MCPBindingID && proxy.ProjectID != hook.ProjectID) {
			continue
		}
		if match >= 0 {
			return -1 // an ambiguous hint never chooses a winner
		}
		match = i
	}
	return match
}

// IngestMCPEvent persists a sanitized MCP proxy or gateway observation event.
// Authorization is checked strictly against registered MCPBindings (never
// inheriting v1.7.0 Hook project authorization).
//
// Correlation rules (M7):
//   - Only a unique trusted pair satisfying crossEvidenceMatch can attach,
//     retaining the higher EvidenceTier without duplicating alerts.
//   - If CorrelationID is empty or does not match, two observations are NEVER
//     merged by time proximity; both records are preserved and PossibleDuplicate
//     is flagged when a different evidence tier observed the same server+tool
//     within a short window.
func (s *Store) IngestMCPEvent(ev ActivityEvent) (IngestResult, error) {
	if ev.MCPBindingID == "" || ev.MCPServer == "" || ev.MCPTool == "" || ev.DedupKey == "" {
		return IngestResult{}, fmt.Errorf("%w: incomplete MCP activity event", ErrInvalidInput)
	}
	if ev.EvidenceTier != EvidenceMCPProxy && ev.EvidenceTier != EvidenceGatewayDecision && ev.EvidenceTier != EvidenceDownstream {
		ev.EvidenceTier = EvidenceMCPProxy
	}
	if ev.VerificationStatus == "" {
		switch ev.EvidenceTier {
		case EvidenceDownstream:
			ev.VerificationStatus = VerifyDownstream
		case EvidenceGatewayDecision:
			ev.VerificationStatus = VerifyGatewayControlled
		default:
			ev.VerificationStatus = VerifyProxyObserved
		}
	}
	ev.ActionType = "mcp"
	if ev.ToolName == "" {
		ev.ToolName = "mcp__" + ev.MCPServer + "__" + ev.MCPTool
	}
	var res IngestResult
	err := s.withLock(func() error {
		if err := s.ensureNoPendingHookJournalLocked(); err != nil {
			return err
		}
		st, err := s.loadStateLocked()
		if err != nil {
			return err
		}
		events, err := s.loadEventsLocked()
		if err != nil {
			return err
		}
		if _, err := s.commitPendingLocked(&st, &events); err != nil {
			return err
		}
		if st.Settings.Paused {
			res.Suppressed = true
			return nil
		}
		var binding *MCPBinding
		for i := range st.MCPBindings {
			if st.MCPBindings[i].ID == ev.MCPBindingID {
				binding = &st.MCPBindings[i]
				break
			}
		}
		if binding == nil || binding.Paused {
			res.Suppressed = true
			return nil
		}
		if ev.Source != "" && ev.Source != binding.Client {
			ev.CorrelationID = ""
		}
		ev.Source = binding.Client
		ev.ProxyDedupKey, ev.HookAttached = "", false
		if _, deleted := st.Tombstones[ev.DedupKey]; deleted {
			res.Suppressed = true
			return nil
		}

		now := s.now()
		if ev.ObservedAt.IsZero() {
			ev.ObservedAt = now
		}
		if ev.UpdatedAt.IsZero() {
			ev.UpdatedAt = ev.ObservedAt
		}
		if ev.ReceivedCount <= 0 {
			ev.ReceivedCount = 1
		}
		if ev.ProjectID == "" {
			ev.ProjectID = "mcp_" + binding.ID
		}
		if ev.ProjectName == "" {
			ev.ProjectName = binding.ServerName
		}
		if st.CommittedEvents == nil {
			st.CommittedEvents = map[string]committedEventMark{}
		}

		var pendingDesktop []pendingNotification

		// 1. Exact DedupKey match (same invocation), OR deterministic
		//    cross-evidence attachment ONLY between a Hook (EvidenceClient) and
		//    an MCP Proxy/Gateway observation sharing a trusted CorrelationID.
		//    NEVER merge two separate MCP proxy invocations (even across
		//    sessions reusing the same client-supplied correlation hint; P1-7).
		matchIdx := -1
		for i := range events {
			cur := &events[i]
			if cur.MCPBindingID == ev.MCPBindingID && (cur.DedupKey == ev.DedupKey || cur.ProxyDedupKey == ev.DedupKey) {
				matchIdx = i
				break
			}
		}
		if matchIdx < 0 {
			matchIdx = crossEvidenceMatch(events, ev)
		}

		if matchIdx >= 0 {
			cur := &events[matchIdx]
			beforeOutcome := cur.Outcome
			attached := cur.MCPBindingID == ""
			if evidenceRank(ev.EvidenceTier) > evidenceRank(cur.EvidenceTier) {
				cur.EvidenceTier = ev.EvidenceTier
				cur.VerificationStatus = ev.VerificationStatus
			}
			if outcomeRank(ev.Outcome) > outcomeRank(cur.Outcome) {
				cur.Outcome = ev.Outcome
				cur.Phase = ev.Phase
			}
			if attached {
				cur.MCPBindingID = ev.MCPBindingID
				cur.MCPTool = ev.MCPTool
				cur.ProxyDedupKey = ev.DedupKey
				cur.HookAttached = true
			}
			if ev.MCPActionID != "" {
				cur.MCPActionID = ev.MCPActionID
			}
			if ev.MCPDecision != "" {
				cur.MCPDecision = ev.MCPDecision
			}
			if ev.Summary != "" {
				cur.Summary = ev.Summary
			}
			if ev.ObservedAt.Before(cur.ObservedAt) {
				cur.ObservedAt = ev.ObservedAt
			}
			if ev.UpdatedAt.After(cur.UpdatedAt) {
				cur.UpdatedAt = ev.UpdatedAt
			}
			cur.ReceivedCount++
			cur.PossibleDuplicate = false
			cur.DuplicateHintID = ""

			var added int
			// A Hook can already have the final outcome before a connection is
			// known. Evaluate once on attachment; alerts still dedupe by rule/key.
			if cur.Outcome != beforeOutcome || attached {
				added, pendingDesktop = s.evaluateRulesLocked(&st, *cur)
			}
			st.Stats.LastEventAt = &now
			res = IngestResult{
				Event:       *cur,
				Merged:      true,
				Duplicate:   cur.Outcome == beforeOutcome,
				AlertsAdded: added,
			}
		} else {
			if ev.ID == "" {
				ev.ID = randomID("mcp")
			}
			// Never merge by time proximity; flag possible_duplicate instead.
			flagPossibleDuplicate(&ev, events)
			events = append(events, ev)
			var added int
			added, pendingDesktop = s.evaluateRulesLocked(&st, ev)
			// P2-1: Built-in binding-scoped notify reminder fires ONLY for this
			// exact (binding.ID, ev.MCPTool) when its active mode is "notify"
			// AND ev.MCPDecision is "notify" (never bleeding across unrelated
			// bindings, never persisting after switching to observe or detaching,
			// never touching user-maintained rules, and never enabling desktop or
			// external notifications).
			if added == 0 && bindingToolIsNotify(*binding, ev.MCPTool) && (ev.MCPDecision == "" || ev.MCPDecision == MCPModeNotify) && ev.Outcome != "started" && ev.Outcome != "denied" {
				st.Alerts = append(st.Alerts, LocalAlert{
					ID:                 randomID("alrt"),
					RuleID:             "mcp_notify:" + binding.ID + ":" + ev.MCPTool,
					RuleName:           fmt.Sprintf("MCP notify: %s.%s", binding.ServerName, ev.MCPTool),
					EventID:            ev.ID,
					DedupKey:           ev.DedupKey,
					ProjectID:          ev.ProjectID,
					ProjectName:        ev.ProjectName,
					Source:             ev.Source,
					ToolName:           ev.ToolName,
					ActionType:         ev.ActionType,
					Outcome:            ev.Outcome,
					EvidenceTier:       ev.EvidenceTier,
					VerificationStatus: ev.VerificationStatus,
					MatchedAt:          now,
					DesktopStatus:      DesktopDisabled,
				})
				if len(st.Alerts) > MaxAlertsRetained {
					st.Alerts = st.Alerts[len(st.Alerts)-MaxAlertsRetained:]
				}
				added++
			}
			st.CommittedEvents[ev.DedupKey] = committedEventMark{
				Outcome:     ev.Outcome,
				CommittedAt: now,
			}
			st.Stats.LastEventAt = &now
			cs := st.Stats.ClientEvents[ev.Source]
			cs.Count++
			cs.LastSeenAt = now
			st.Stats.ClientEvents[ev.Source] = cs
			res = IngestResult{
				Event:       ev,
				AlertsAdded: added,
			}
		}

		s.applyRetentionLocked(&st, &events)
		if err := s.commitTransactionLocked(st, events, true, true, nil, pendingHealth{}); err != nil {
			return err
		}
		if len(pendingDesktop) > 0 {
			s.dispatchDesktopNotificationsLocked(&st, pendingDesktop)
		}
		return nil
	})
	return res, err
}

func bindingToolIsNotify(b MCPBinding, toolName string) bool {
	for _, tb := range b.SelectedTools {
		if tb.Name == toolName && tb.Mode == MCPModeNotify {
			return true
		}
	}
	return false
}

// flagPossibleDuplicate marks an event as possibly overlapping with an
// uncorrelatable observation from a DIFFERENT evidence tier (Hook vs MCP Proxy)
// for the same MCP server and tool within 15 seconds, WITHOUT merging them.
func flagPossibleDuplicate(ev *ActivityEvent, existing []ActivityEvent) {
	const hintWindow = 15 * time.Second
	for i := len(existing) - 1; i >= 0; i-- {
		other := existing[i]
		if other.ActionType != "mcp" {
			continue
		}
		if other.Source != ev.Source || other.MCPServer != ev.MCPServer || other.MCPTool != ev.MCPTool {
			continue
		}
		if (other.EvidenceTier == EvidenceClient) == (ev.EvidenceTier == EvidenceClient) {
			continue
		}
		if ev.CorrelationID != "" && other.CorrelationID != "" && ev.CorrelationID != other.CorrelationID {
			continue
		}
		diff := ev.ObservedAt.Sub(other.ObservedAt)
		if diff < 0 {
			diff = -diff
		}
		if diff <= hintWindow {
			ev.PossibleDuplicate = true
			ev.DuplicateHintID = other.ID
			return
		}
	}
}
