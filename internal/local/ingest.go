//go:build !js

package local

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/ZhangX-Byte/action-firewall/internal/redact"
)

const MaxHookInputBytes = 256 << 10 // 256 KiB

// SanitizeResult contains the minimal safe event extracted from a hook payload.
type SanitizeResult struct {
	Event       ActivityEvent
	Ignored     bool
	IgnoreCause string
}

// SanitizeHookPayload extracts ONLY allow-listed structured metadata from a
// Codex or Claude Code hook JSON payload and immediately discards raw commands,
// file contents, diffs, prompts, transcripts, stdout/stderr, and credentials.
func SanitizeHookPayload(source, boundProjectDir string, raw []byte, truncated bool, scope ScopeProjection, now time.Time) (SanitizeResult, error) {
	source = normalizeSource(source)
	if source == "" {
		return SanitizeResult{}, fmt.Errorf("%w: unsupported hook source", ErrInvalidInput)
	}
	if scope.Paused {
		return SanitizeResult{Ignored: true, IgnoreCause: "paused"}, nil
	}

	// Parse only the top-level map; drop everything outside our allow-list.
	var payload map[string]any
	if len(raw) == 0 || json.Unmarshal(raw, &payload) != nil {
		if truncated {
			return sanitizeTruncated(source, boundProjectDir, raw, scope, now)
		}
		return SanitizeResult{}, fmt.Errorf("%w: malformed hook JSON", ErrInvalidInput)
	}

	hookEvent := strField(payload, "hook_event_name")
	phase := mapPhase(hookEvent)
	if phase == "ignored" {
		// Never capture conversation/prompt/session events.
		return SanitizeResult{Ignored: true, IgnoreCause: "non_tool_event"}, nil
	}

	cwd := strings.TrimSpace(strField(payload, "cwd"))
	proj, clientScope, cause := matchAuthorizedProject(scope, source, cwd, boundProjectDir)
	if cause != "" {
		return SanitizeResult{Ignored: true, IgnoreCause: cause}, nil
	}
	if proj.Paused {
		return SanitizeResult{Ignored: true, IgnoreCause: "project_paused"}, nil
	}

	toolName := cleanField(strField(payload, "tool_name"), 128)
	if toolName == "" {
		toolName = "unknown_tool"
	}

	actionType, mcpServer, mcpTool := classifyTool(toolName, payload)
	if !isActionAllowedByScope(clientScope, actionType, toolName, mcpServer, mcpTool) {
		return SanitizeResult{Ignored: true, IgnoreCause: "outside_tool_scope"}, nil
	}
	if actionType == "terminal" && isSelfHookCommand(payload, clientScope.IngestCommandSHA256) {
		return SanitizeResult{Ignored: true, IgnoreCause: "self_recursion"}, nil
	}

	sessionID, sessionRedacted := cleanID(strField(payload, "session_id"), 96)
	callID, callRedacted := cleanID(strField(payload, "tool_use_id"), 96)
	if callID == "" {
		callID, _ = cleanID(strField(payload, "call_id"), 96)
	}
	turnID, _ := cleanID(strField(payload, "turn_id"), 96)

	relPath, relPaths, pathRedacted := extractRelativePaths(toolName, actionType, proj.CanonicalPath, cwd, payload)
	outcome := deriveOutcome(phase, actionType, payload)

	redacted := sessionRedacted || callRedacted || pathRedacted
	if cleaned := redact.Text(toolName); cleaned != toolName {
		toolName = cleaned
		redacted = true
	}

	dedupKey := computeDedupKey(source, proj.ID, sessionID, callID, turnID, toolName, phase, now)
	summary := buildSafeSummary(toolName, actionType, relPath, relPaths, mcpServer, mcpTool, outcome)

	ev := ActivityEvent{
		ID:                 randomID("loc"),
		DedupKey:           dedupKey,
		Source:             source,
		EvidenceTier:       EvidenceClient,
		VerificationStatus: VerifyUnverified,
		ProjectID:          proj.ID,
		ProjectName:        proj.Name,
		SessionID:          sessionID,
		CallID:             callID,
		ToolName:           toolName,
		ActionType:         actionType,
		RelativePath:       relPath,
		RelativePaths:      relPaths,
		MCPServer:          mcpServer,
		MCPTool:            mcpTool,
		Outcome:            outcome,
		Phase:              phase,
		Summary:            summary,
		ObservedAt:         now.UTC(),
		UpdatedAt:          now.UTC(),
		ReceivedCount:      1,
		Truncated:          truncated,
		Redacted:           redacted,
	}
	return SanitizeResult{Event: ev}, nil
}

// sanitizeTruncated accepts an oversized truncated payload ONLY when its top-level
// cwd and tool_name can be reliably verified against the authorized project and
// boundProjectDir. Unverifiable truncated payloads are dropped rather than falling
// back to an authorized project.
func sanitizeTruncated(source, boundProjectDir string, raw []byte, scope ScopeProjection, now time.Time) (SanitizeResult, error) {
	cwd, cwdOK := probeTopLevelString(raw, "cwd", 512)
	if !cwdOK || strings.TrimSpace(cwd) == "" {
		return SanitizeResult{Ignored: true, IgnoreCause: "truncated_unverified_project"}, nil
	}
	proj, clientScope, cause := matchAuthorizedProject(scope, source, cwd, boundProjectDir)
	if cause != "" {
		return SanitizeResult{Ignored: true, IgnoreCause: cause}, nil
	}
	if proj.Paused {
		return SanitizeResult{Ignored: true, IgnoreCause: "project_paused"}, nil
	}
	hookEvent, _ := probeTopLevelString(raw, "hook_event_name", 32)
	phase := mapPhase(hookEvent)
	if phase == "ignored" {
		return SanitizeResult{Ignored: true, IgnoreCause: "non_tool_event"}, nil
	}
	toolName, toolOK := probeTopLevelString(raw, "tool_name", 64)
	if !toolOK || strings.TrimSpace(toolName) == "" {
		return SanitizeResult{Ignored: true, IgnoreCause: "truncated_unverified_tool"}, nil
	}
	actionType, mcpServer, mcpTool := classifyTool(toolName, nil)
	if !isActionAllowedByScope(clientScope, actionType, toolName, mcpServer, mcpTool) {
		return SanitizeResult{Ignored: true, IgnoreCause: "outside_tool_scope"}, nil
	}

	sessionID, _ := probeTopLevelString(raw, "session_id", 64)
	callID, _ := probeTopLevelString(raw, "tool_use_id", 64)
	outcome := "unknown"
	if phase == "pre" {
		outcome = "started"
	} else if phase == "failure" {
		outcome = "reported_failed"
	}
	cleanTool := redact.Text(cleanField(toolName, 64))
	ev := ActivityEvent{
		ID:                 randomID("loc"),
		DedupKey:           computeDedupKey(source, proj.ID, redact.Text(sessionID), redact.Text(callID), "", cleanTool, phase, now),
		Source:             source,
		EvidenceTier:       EvidenceClient,
		VerificationStatus: VerifyUnverified,
		ProjectID:          proj.ID,
		ProjectName:        proj.Name,
		SessionID:          redact.Text(sessionID),
		CallID:             redact.Text(callID),
		ToolName:           cleanTool,
		ActionType:         actionType,
		MCPServer:          mcpServer,
		MCPTool:            mcpTool,
		Outcome:            outcome,
		Phase:              phase,
		Summary:            buildSafeSummary(cleanTool, actionType, "", nil, mcpServer, mcpTool, outcome),
		ObservedAt:         now.UTC(),
		UpdatedAt:          now.UTC(),
		ReceivedCount:      1,
		Truncated:          true,
		Redacted:           true,
	}
	return SanitizeResult{Event: ev}, nil
}

// probeTopLevelString scans a truncated JSON object at brace depth 1 for an exact
// top-level key whose string value is completely closed (unescaped or valid JSON
// string escape). Returns ok=false if the value is absent, nested, or cut off.
func probeTopLevelString(raw []byte, targetKey string, maxLen int) (string, bool) {
	i := 0
	n := len(raw)
	for i < n && (raw[i] == ' ' || raw[i] == '\t' || raw[i] == '\r' || raw[i] == '\n') {
		i++
	}
	if i >= n || raw[i] != '{' {
		return "", false
	}
	i++
	depth := 1
	inStr := false
	for i < n && depth >= 1 {
		c := raw[i]
		if inStr {
			if c == '\\' {
				i += 2
				continue
			}
			if c == '"' {
				inStr = false
			}
			i++
			continue
		}
		if depth == 1 && c == '"' {
			key, nextIdx, ok := readJSONStringLiteral(raw, i)
			if !ok {
				return "", false
			}
			j := nextIdx
			for j < n && (raw[j] == ' ' || raw[j] == '\t' || raw[j] == '\r' || raw[j] == '\n') {
				j++
			}
			if j < n && raw[j] == ':' {
				j++
				for j < n && (raw[j] == ' ' || raw[j] == '\t' || raw[j] == '\r' || raw[j] == '\n') {
					j++
				}
				if key == targetKey {
					if j >= n || raw[j] != '"' {
						return "", false
					}
					val, _, vOK := readJSONStringLiteral(raw, j)
					if !vOK || len(val) > maxLen {
						return "", false
					}
					return val, true
				}
			}
			i = nextIdx
			continue
		}
		switch c {
		case '"':
			inStr = true
		case '{', '[':
			depth++
		case '}', ']':
			depth--
		}
		i++
	}
	return "", false
}

func readJSONStringLiteral(raw []byte, start int) (string, int, bool) {
	if start >= len(raw) || raw[start] != '"' {
		return "", start, false
	}
	i := start + 1
	for i < len(raw) {
		if raw[i] == '\\' {
			i += 2
			continue
		}
		if raw[i] == '"' {
			var s string
			if json.Unmarshal(raw[start:i+1], &s) != nil {
				return "", i + 1, false
			}
			return s, i + 1, true
		}
		i++
	}
	return "", len(raw), false
}

func normalizeSource(s string) string {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "codex":
		return "codex"
	case "claude", "claude-code", "claude_code":
		return "claude-code"
	default:
		return ""
	}
}

func mapPhase(eventName string) string {
	switch strings.TrimSpace(eventName) {
	case "PreToolUse":
		return "pre"
	case "PostToolUse", "":
		return "post"
	case "PostToolUseFailure":
		return "failure"
	default:
		// Reject UserPromptSubmit, Stop, SessionStart, SessionEnd, Notification, etc.
		return "ignored"
	}
}

// Only the complete, byte-for-byte installed invocation is our own hook.
// A reference in documentation, another command or an ambiguous input is
// observable. Older projections without a fingerprint retain observations.
func isSelfHookCommand(payload map[string]any, installed string) bool {
	if installed == "" {
		return false
	}
	input, _ := payload["tool_input"].(map[string]any)
	command, hasCommand := input["command"]
	cmd, hasCmd := input["cmd"]
	if hasCommand == hasCmd {
		return false
	}
	if hasCmd {
		command = cmd
	}
	raw, ok := command.(string)
	if !ok || raw == "" {
		return false
	}
	digest := sha256.Sum256([]byte(raw))
	return hex.EncodeToString(digest[:]) == installed
}

// matchAuthorizedProject strictly verifies project authorization without ever
// falling back from an out-of-scope cwd to a bound project argument.
func matchAuthorizedProject(scope ScopeProjection, source, cwd, boundProjectDir string) (ScopeProject, ClientScope, string) {
	var targetPath string
	if strings.TrimSpace(cwd) != "" {
		canonCWD, err := CanonicalProjectPath(cwd)
		if err != nil {
			return ScopeProject{}, ClientScope{}, "unresolvable_cwd"
		}
		// If the hook command was pinned to --project A, cwd MUST lie inside A.
		if strings.TrimSpace(boundProjectDir) != "" {
			canonBound, err := CanonicalProjectPath(boundProjectDir)
			if err != nil {
				return ScopeProject{}, ClientScope{}, "unresolvable_project"
			}
			if _, inside := RelativeWithinProject(canonBound, canonCWD); !inside {
				return ScopeProject{}, ClientScope{}, "project_mismatch"
			}
		}
		targetPath = canonCWD
	} else if strings.TrimSpace(boundProjectDir) != "" {
		canonBound, err := CanonicalProjectPath(boundProjectDir)
		if err != nil {
			return ScopeProject{}, ClientScope{}, "unresolvable_project"
		}
		targetPath = canonBound
	} else {
		return ScopeProject{}, ClientScope{}, "missing_project"
	}

	var best ScopeProject
	var bestScope ClientScope
	bestLen := -1
	for _, p := range scope.Projects {
		if _, inside := RelativeWithinProject(p.CanonicalPath, targetPath); !inside {
			continue
		}
		cs, authorized := p.Clients[source]
		if !authorized {
			continue
		}
		if len(p.CanonicalPath) > bestLen {
			best = p
			bestScope = cs
			bestLen = len(p.CanonicalPath)
		}
	}
	if bestLen < 0 {
		return ScopeProject{}, ClientScope{}, "unauthorized_project"
	}
	return best, bestScope, ""
}

func isActionAllowedByScope(cs ClientScope, actionType, toolName, mcpServer, mcpTool string) bool {
	if len(cs.Categories) == 0 {
		return true
	}
	switch actionType {
	case "file_edit", "file_read":
		return slices.Contains(cs.Categories, "file")
	case "terminal":
		return slices.Contains(cs.Categories, "terminal")
	case "mcp":
		if !slices.Contains(cs.Categories, "mcp") {
			return false
		}
		if len(cs.MCPTools) == 0 {
			return true
		}
		for _, allowed := range cs.MCPTools {
			a := strings.TrimSpace(allowed)
			if a == "" {
				continue
			}
			if strings.EqualFold(a, toolName) || (mcpServer != "" && strings.EqualFold(a, mcpServer)) || (mcpTool != "" && strings.EqualFold(a, mcpTool)) {
				return true
			}
		}
		return false
	default:
		// Generic/custom tools are only recorded when file or terminal observation is enabled,
		// not when the user restricted scope strictly to specific MCP tools.
		return slices.Contains(cs.Categories, "file") || slices.Contains(cs.Categories, "terminal")
	}
}

// classifyTool maps structured tool names to action_type without ever guessing
// that a terminal command performed a confirmed file edit.
func classifyTool(toolName string, payload map[string]any) (actionType, mcpServer, mcpTool string) {
	lower := strings.ToLower(strings.TrimSpace(toolName))

	if payload != nil {
		if m, ok := payload["mcp_server"].(map[string]any); ok {
			mcpServer = cleanField(strField(m, "name"), 64)
		} else if s, ok := payload["mcp_server"].(string); ok {
			mcpServer = cleanField(s, 64)
		}
	}
	if strings.HasPrefix(lower, "mcp__") {
		parts := strings.SplitN(toolName[5:], "__", 2)
		if len(parts) == 2 {
			if mcpServer == "" {
				mcpServer = cleanField(parts[0], 64)
			}
			mcpTool = cleanField(parts[1], 96)
		}
		return "mcp", mcpServer, mcpTool
	}
	if mcpServer != "" {
		return "mcp", mcpServer, cleanField(toolName, 96)
	}

	switch lower {
	case "bash", "shell", "shell_command", "exec_command", "terminal", "run_command", "local_shell":
		return "terminal", "", ""
	case "edit", "write", "multiedit", "notebookedit", "apply_patch", "edit_file", "write_file", "create_file", "patch_file", "str_replace_editor":
		return "file_edit", "", ""
	case "read", "read_file", "view_file", "glob", "grep", "ls", "list_dir":
		return "file_read", "", ""
	default:
		return "tool_call", "", ""
	}
}

func extractRelativePaths(toolName, actionType, projectRoot, cwd string, payload map[string]any) (primary string, all []string, redacted bool) {
	// Never try to parse file paths out of terminal command strings.
	if actionType == "terminal" || payload == nil {
		return "", nil, false
	}
	input, _ := payload["tool_input"].(map[string]any)
	if input == nil {
		return "", nil, false
	}

	base := projectRoot
	if cwd != "" {
		if _, inside := RelativeWithinProject(projectRoot, cwd); inside {
			base = cwd
		}
	}

	addCandidate := func(rawPath string) {
		rawPath = strings.TrimSpace(rawPath)
		if rawPath == "" {
			return
		}
		candidate := rawPath
		if !filepath.IsAbs(candidate) {
			candidate = filepath.Join(base, candidate)
		}
		rel, ok := RelativeWithinProject(projectRoot, candidate)
		if !ok || rel == "." {
			return
		}
		cleaned := redact.Text(rel)
		if cleaned != rel {
			redacted = true
		}
		cleaned = truncateString(cleaned, 256)
		if !slices.Contains(all, cleaned) && len(all) < 32 {
			all = append(all, cleaned)
		}
	}

	// 1. Standard structured path keys (Claude Code Edit/Write/MultiEdit, Codex edit_file/write_file).
	for _, k := range []string{"file_path", "path", "notebook_path", "target_file", "filename"} {
		if s := strings.TrimSpace(strField(input, k)); s != "" {
			addCandidate(s)
		}
	}

	// 2. Codex apply_patch structured header extraction ONLY (never diff body lines, never Bash).
	if strings.EqualFold(strings.TrimSpace(toolName), "apply_patch") {
		for _, k := range []string{"command", "patch", "input"} {
			if patchText := strField(input, k); patchText != "" {
				for _, p := range parseApplyPatchHeaders(patchText) {
					addCandidate(p)
				}
			}
		}
	}

	if len(all) == 0 {
		return "", nil, redacted
	}
	primary = all[0]
	if len(all) == 1 {
		// Keep RelativePaths nil when single-file to keep JSON compact; MatchRule checks both.
		all = nil
	}
	return primary, all, redacted
}

// parseApplyPatchHeaders extracts ONLY the file paths declared in real column-0
// Codex apply_patch section headers (*** Update/Add/Delete File:, *** Move to:).
// Leading characters are preserved strictly so diff context lines (" ..."),
// added lines ("+..."), deleted lines ("-..."), and explanatory text are NEVER
// misparsed as file headers, and patch diff bodies are never retained.
func parseApplyPatchHeaders(patchText string) []string {
	type patchState int
	const (
		stateBeforeBegin patchState = iota
		stateExpectFileHeader
		stateAfterUpdateHeader
		stateInUpdateExpectHunk
		stateInUpdateHunk
		stateInAddBody
	)

	var paths []string
	addPath := func(raw string) {
		p := strings.TrimSpace(raw)
		if p == "" || strings.ContainsAny(p, "\r\n\x00") {
			return
		}
		if !slices.Contains(paths, p) && len(paths) < 32 {
			paths = append(paths, p)
		}
	}

	normalized := strings.ReplaceAll(patchText, "\r\n", "\n")
	state := stateBeforeBegin

	handleHeaderAtCol0 := func(line string) (handled bool, done bool) {
		if line == "*** End Patch" {
			return true, true
		}
		if strings.HasPrefix(line, "*** Update File:") {
			addPath(strings.TrimPrefix(line, "*** Update File:"))
			state = stateAfterUpdateHeader
			return true, false
		}
		if strings.HasPrefix(line, "*** Add File:") {
			addPath(strings.TrimPrefix(line, "*** Add File:"))
			state = stateInAddBody
			return true, false
		}
		if strings.HasPrefix(line, "*** Delete File:") {
			addPath(strings.TrimPrefix(line, "*** Delete File:"))
			state = stateExpectFileHeader
			return true, false
		}
		return false, false
	}

	for _, rawLine := range strings.Split(normalized, "\n") {
		// Strip only trailing CR; NEVER trim leading spaces/tabs!
		line := strings.TrimRight(rawLine, "\r")

		if state == stateBeforeBegin {
			if line == "*** Begin Patch" {
				state = stateExpectFileHeader
			}
			continue
		}

		switch state {
		case stateExpectFileHeader:
			if handled, done := handleHeaderAtCol0(line); done {
				return paths
			} else if handled {
				continue
			}
			// Ignore blank separator lines; refuse unparseable column-0 prose.
			if line == "" {
				continue
			}
			return paths

		case stateAfterUpdateHeader:
			if strings.HasPrefix(line, "*** Move to:") {
				addPath(strings.TrimPrefix(line, "*** Move to:"))
				state = stateInUpdateExpectHunk
				continue
			}
			if line == "@@" || strings.HasPrefix(line, "@@ ") {
				state = stateInUpdateHunk
				continue
			}
			if handled, done := handleHeaderAtCol0(line); done {
				return paths
			} else if handled {
				continue
			}
			return paths

		case stateInUpdateExpectHunk:
			if line == "@@" || strings.HasPrefix(line, "@@ ") {
				state = stateInUpdateHunk
				continue
			}
			if handled, done := handleHeaderAtCol0(line); done {
				return paths
			} else if handled {
				continue
			}
			return paths

		case stateInUpdateHunk:
			// Diff body lines MUST start with ' ', '+', or '-' and are ALWAYS ignored.
			if len(line) > 0 && (line[0] == ' ' || line[0] == '+' || line[0] == '-') {
				continue
			}
			if line == "" || line == "*** End of File" || line == "@@" || strings.HasPrefix(line, "@@ ") {
				continue
			}
			if handled, done := handleHeaderAtCol0(line); done {
				return paths
			} else if handled {
				continue
			}
			// Unrecognized column-0 line inside hunk: never guess it as a file path.
			continue

		case stateInAddBody:
			// Added file content lines start with '+' and are ALWAYS ignored.
			if len(line) > 0 && line[0] == '+' {
				continue
			}
			if line == "" || line == "*** End of File" {
				continue
			}
			if handled, done := handleHeaderAtCol0(line); done {
				return paths
			} else if handled {
				continue
			}
			continue
		}
	}
	return paths
}

func parseIntExitCode(v any) (int, bool) {
	switch n := v.(type) {
	case float64:
		i := int(n)
		if float64(i) != n {
			return 0, false
		}
		return i, true
	case int:
		return n, true
	case int64:
		return int(n), true
	case json.Number:
		if i, err := n.Int64(); err == nil {
			return int(i), true
		}
	}
	return 0, false
}

func isNonEmptyErrorValue(v any) bool {
	if v == nil {
		return false
	}
	switch x := v.(type) {
	case bool:
		return x
	case string:
		return strings.TrimSpace(x) != ""
	case []any:
		return len(x) > 0
	case map[string]any:
		return len(x) > 0
	default:
		return true
	}
}

// deriveOutcome collects all structured result signals from the hook payload
// and tool_response before deciding an outcome. It NEVER treats arbitrary
// non-empty responses or unstructured text as success, NEVER allows lifecycle
// completion ("completed") to override a non-zero exit code or failure signal,
// and returns "unknown" whenever evidence is missing or contradictory.
func deriveOutcome(phase, actionType string, payload map[string]any) string {
	switch phase {
	case "pre":
		return "started"
	case "failure":
		return "reported_failed"
	}
	if payload == nil {
		return "unknown"
	}

	topFailure := false
	if v, ok := payload["is_error"].(bool); ok && v {
		topFailure = true
	}
	if v, ok := payload["isError"].(bool); ok && v {
		topFailure = true
	}
	if v, ok := payload["error"]; ok && isNonEmptyErrorValue(v) {
		topFailure = true
	}

	rawResp, hasResp := payload["tool_response"]
	if !hasResp || rawResp == nil {
		if topFailure {
			return "reported_failed"
		}
		return "unknown"
	}

	resp, isMap := rawResp.(map[string]any)
	if !isMap || len(resp) == 0 {
		// Never infer success or failure from unstructured strings/stdout/stderr.
		if topFailure {
			return "reported_failed"
		}
		return "unknown"
	}

	var (
		exitZero          bool
		exitNonZero       bool
		explicitFailure   bool
		explicitSuccess   bool
		boolNotError      bool
		unknownStatus     bool
		toolSchemaSuccess bool
	)

	// 1. Collect exit code signals (highest authority for terminal execution).
	for _, k := range []string{"exit_code", "exitCode", "return_code", "returnCode"} {
		if raw, exists := resp[k]; exists && raw != nil {
			if code, ok := parseIntExitCode(raw); ok {
				if code == 0 {
					exitZero = true
					explicitSuccess = true
				} else {
					exitNonZero = true
					explicitFailure = true
				}
			}
		}
	}

	// 2. Collect explicit error / interruption signals.
	if v, ok := resp["error"]; ok && isNonEmptyErrorValue(v) {
		explicitFailure = true
	}
	if v, ok := resp["interrupted"].(bool); ok && v {
		explicitFailure = true
	}
	for _, k := range []string{"is_error", "isError"} {
		if v, ok := resp[k].(bool); ok {
			if v {
				explicitFailure = true
			} else {
				boolNotError = true
			}
		}
	}

	// 3. Collect explicit success/ok boolean flags.
	for _, k := range []string{"success", "ok"} {
		if v, ok := resp[k].(bool); ok {
			if v {
				explicitSuccess = true
			} else {
				explicitFailure = true
			}
		}
	}

	// 4. Collect structured status string. Note: "completed"/"done"/"finished"
	// only indicate lifecycle completion and do NOT constitute success evidence
	// or override an explicit failure signal.
	if status := strings.ToLower(strings.TrimSpace(strField(resp, "status"))); status != "" {
		switch status {
		case "error", "failed", "failure", "denied", "rejected", "cancelled", "canceled", "timeout", "timed_out", "aborted":
			explicitFailure = true
		case "ok", "success", "succeeded":
			explicitSuccess = true
		case "completed", "done", "finished":
			// Lifecycle completion only; requires independent success/exit evidence.
		default:
			unknownStatus = true
		}
	}

	// 5. Client-specific structured file-edit result evidence (e.g. Claude Code
	// Edit/Write returning filePath/structuredPatch/type without error fields).
	if actionType == "file_edit" {
		hasFileField := strField(resp, "filePath") != "" || strField(resp, "file_path") != "" || resp["structuredPatch"] != nil || resp["originalFile"] != nil
		editType := strings.ToLower(strings.TrimSpace(strField(resp, "type")))
		validType := editType == "" || editType == "create" || editType == "update" || editType == "edit" || editType == "delete"
		if hasFileField && validType {
			toolSchemaSuccess = true
		}
	}

	// Unified signal resolution:
	if topFailure {
		return "reported_failed"
	}
	// Contradictory exit codes (e.g., exit_code=0 and exitCode=1) -> unknown.
	if exitZero && exitNonZero {
		return "unknown"
	}
	// Explicit non-zero exit code is a clear failure (even alongside status=completed).
	if exitNonZero {
		if explicitSuccess {
			// Contradictory explicit success (e.g. exit_code=1 AND success=true) -> unknown.
			return "unknown"
		}
		return "reported_failed"
	}
	// Conflicting positive vs negative signals (e.g., isError=false with status=failed) -> unknown.
	if explicitFailure && (explicitSuccess || boolNotError) {
		return "unknown"
	}
	if explicitFailure {
		return "reported_failed"
	}
	if unknownStatus {
		return "unknown"
	}
	if explicitSuccess || boolNotError || toolSchemaSuccess {
		return "reported_ok"
	}
	return "unknown"
}

func computeDedupKey(source, projectID, sessionID, callID, turnID, toolName, phase string, now time.Time) string {
	var material string
	if callID != "" {
		material = fmt.Sprintf("v1|%s|%s|%s|%s", source, projectID, sessionID, callID)
	} else {
		material = fmt.Sprintf("v1-nocall|%s|%s|%s|%s|%s|%s|%d|%s", source, projectID, sessionID, turnID, toolName, phase, now.UTC().UnixNano(), randomID("nc"))
	}
	sum := sha256.Sum256([]byte(material))
	return hex.EncodeToString(sum[:16])
}

func buildSafeSummary(toolName, actionType, relPath string, relPaths []string, mcpServer, mcpTool, outcome string) string {
	switch actionType {
	case "file_edit", "file_read":
		if relPath != "" {
			if len(relPaths) > 1 {
				return fmt.Sprintf("%s %s (+%d files)", toolName, relPath, len(relPaths)-1)
			}
			return fmt.Sprintf("%s %s", toolName, relPath)
		}
		return toolName
	case "mcp":
		if mcpServer != "" && mcpTool != "" {
			return fmt.Sprintf("MCP %s / %s", mcpServer, mcpTool)
		}
		return toolName
	case "terminal":
		return fmt.Sprintf("%s (terminal command)", toolName)
	default:
		if outcome == "unknown" {
			return fmt.Sprintf("%s (unknown outcome)", toolName)
		}
		return toolName
	}
}

func strField(m map[string]any, key string) string {
	if m == nil {
		return ""
	}
	v, ok := m[key]
	if !ok || v == nil {
		return ""
	}
	s, ok := v.(string)
	if !ok {
		return ""
	}
	return s
}

func cleanField(s string, maxLen int) string {
	s = strings.TrimSpace(s)
	s = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return -1
		}
		return r
	}, s)
	return truncateString(s, maxLen)
}

func cleanID(s string, maxLen int) (string, bool) {
	c := cleanField(s, maxLen)
	if c == "" {
		return "", false
	}
	r := redact.Text(c)
	return truncateString(r, maxLen), r != c
}

// IngestResult reports how an ingested event was handled.
type IngestResult struct {
	Event       ActivityEvent `json:"event"`
	Merged      bool          `json:"merged"`
	Duplicate   bool          `json:"duplicate"`
	Suppressed  bool          `json:"suppressed"`
	AlertsAdded int           `json:"alerts_added"`
}

// Ingest persists one sanitized activity event directly under the store lock,
// verifying active project/client/tool scope, merging duplicates/out-of-order
// phases, and evaluating reminder rules.
func (s *Store) Ingest(ev ActivityEvent) (IngestResult, error) {
	if ev.Source == "" || ev.ProjectID == "" || ev.DedupKey == "" {
		return IngestResult{}, fmt.Errorf("%w: incomplete activity event", ErrInvalidInput)
	}
	results, err := s.IngestBatch([]ActivityEvent{ev})
	if err != nil {
		return IngestResult{}, err
	}
	if len(results) == 0 {
		return IngestResult{}, nil
	}
	return results[0], nil
}

// IngestBatch persists a batch of sanitized activity events in a single
// lock-and-commit transaction so high-concurrency Unix IPC bursts coalesce
// into one atomic WAL/events/state commit while still checking every event
// individually against the latest effective pause, project, client, tool
// scope, tombstone, and retention state.
func (s *Store) IngestBatch(evs []ActivityEvent) ([]IngestResult, error) {
	if len(evs) == 0 {
		return nil, nil
	}
	for _, ev := range evs {
		if ev.Source == "" || ev.ProjectID == "" || ev.DedupKey == "" {
			return nil, fmt.Errorf("%w: incomplete activity event", ErrInvalidInput)
		}
	}
	results := make([]IngestResult, len(evs))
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

		var pendingDesktop []pendingNotification
		anyApplied := false
		for i, ev := range evs {
			if reason := s.checkIngestAuthorizedLocked(&st, ev); reason != "" {
				results[i] = IngestResult{Suppressed: true}
				continue
			}
			res, notes := s.ingestWithResultLocked(&st, &events, ev)
			results[i] = res
			pendingDesktop = append(pendingDesktop, notes...)
			anyApplied = true
		}
		if !anyApplied {
			return nil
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
	return results, err
}

func (s *Store) checkIngestAuthorizedLocked(st *persistedState, ev ActivityEvent) string {
	if st.Settings.Paused {
		return "paused"
	}
	var proj *Project
	for i := range st.Projects {
		if st.Projects[i].ID == ev.ProjectID {
			proj = &st.Projects[i]
			break
		}
	}
	if proj == nil || proj.Paused {
		return "project_paused_or_removed"
	}
	cs, ok := proj.ClientScopes[ev.Source]
	if !ok {
		return "client_unauthorized"
	}
	if !isActionAllowedByScope(cs, ev.ActionType, ev.ToolName, ev.MCPServer, ev.MCPTool) {
		return "outside_tool_scope"
	}
	if _, deleted := st.Tombstones[ev.DedupKey]; deleted {
		return "deleted_tombstone"
	}
	cutoff := s.now().Add(-time.Duration(st.Settings.RetentionDays) * 24 * time.Hour)
	if !ev.ObservedAt.IsZero() && ev.ObservedAt.Before(cutoff) && (ev.UpdatedAt.IsZero() || ev.UpdatedAt.Before(cutoff)) {
		return "expired_event"
	}
	return ""
}

func (s *Store) ingestOneLocked(st *persistedState, events *[]ActivityEvent, ev ActivityEvent) (bool, []pendingNotification) {
	if reason := s.checkIngestAuthorizedLocked(st, ev); reason != "" {
		if reason != "deleted_tombstone" && reason != "paused" {
			st.Stats.DroppedCount++
			st.Stats.ByReason[reason]++
			return true, nil
		}
		return false, nil
	}
	res, notes := s.ingestWithResultLocked(st, events, ev)
	return !res.Suppressed, notes
}

func (s *Store) ingestWithResultLocked(st *persistedState, events *[]ActivityEvent, ev ActivityEvent) (IngestResult, []pendingNotification) {
	// Only a proxy observation can attach a connection to a Hook event.
	ev.MCPBindingID, ev.ProxyDedupKey, ev.HookAttached = "", "", false
	ev.EvidenceTier = EvidenceClient
	ev.VerificationStatus = VerifyUnverified
	if ev.ObservedAt.IsZero() {
		ev.ObservedAt = s.now()
	}
	if ev.UpdatedAt.IsZero() {
		ev.UpdatedAt = ev.ObservedAt
	}
	if ev.ReceivedCount <= 0 {
		ev.ReceivedCount = 1
	}

	if st.CommittedEvents == nil {
		st.CommittedEvents = map[string]committedEventMark{}
	}

	now := s.now()
	// A redelivery of an existing Hook must never attach to a different
	// invocation, even if the correlation ID was reused.
	match := -1
	for i := range *events {
		cur := &(*events)[i]
		if cur.DedupKey == ev.DedupKey {
			if cur.Source != ev.Source || cur.ProjectID != ev.ProjectID || (cur.MCPBindingID != "" && !cur.HookAttached) {
				return IngestResult{Suppressed: true}, nil
			}
			match = i
			break
		}
	}
	attached := false
	if match < 0 {
		match = crossEvidenceMatch(*events, ev)
		attached = match >= 0
	}
	if match >= 0 {
		cur := &(*events)[match]
		if attached {
			// The Hook owns the project and primary key in either arrival order.
			// Preserve the proxy key for subsequent deliveries and tombstones.
			cur.ProxyDedupKey, cur.DedupKey = cur.DedupKey, ev.DedupKey
			cur.ProjectID, cur.ProjectName = ev.ProjectID, ev.ProjectName
			cur.HookAttached, cur.PossibleDuplicate, cur.DuplicateHintID = true, false, ""
			st.CommittedEvents[cur.DedupKey] = st.CommittedEvents[cur.ProxyDedupKey]
			delete(st.CommittedEvents, cur.ProxyDedupKey)
			for i := range st.Alerts {
				a := &st.Alerts[i]
				if a.EventID == cur.ID {
					a.DedupKey, a.ProjectID, a.ProjectName = cur.DedupKey, cur.ProjectID, cur.ProjectName
				}
			}
		}
		mark, wasCommitted := st.CommittedEvents[ev.DedupKey]
		beforeOutcome := cur.Outcome
		beforePath := cur.RelativePath
		beforePathsLen := len(cur.RelativePaths)

		// Determine BEFORE merging whether state.json was already behind
		// events.jsonl (interrupted commit recovery) vs a normal phase transition
		// such as PreToolUse ("started") followed by PostToolUse ("reported_ok").
		stateBehindBeforeMerge := !wasCommitted ||
			outcomeRank(beforeOutcome) > outcomeRank(mark.Outcome) ||
			(beforePath != "" && mark.RelativePath == "") ||
			beforePathsLen > mark.PathsCount

		if ev.ObservedAt.Before(cur.ObservedAt) {
			cur.ObservedAt = ev.ObservedAt
		}
		if ev.UpdatedAt.After(cur.UpdatedAt) {
			cur.UpdatedAt = ev.UpdatedAt
		}
		if outcomeRank(ev.Outcome) > outcomeRank(cur.Outcome) {
			cur.Outcome = ev.Outcome
			cur.Phase = ev.Phase
		}
		if cur.RelativePath == "" && ev.RelativePath != "" {
			cur.RelativePath = ev.RelativePath
		}
		for _, p := range ev.RelativePaths {
			if p != "" && !slices.Contains(cur.RelativePaths, p) && len(cur.RelativePaths) < 32 {
				cur.RelativePaths = append(cur.RelativePaths, p)
			}
		}
		if cur.MCPServer == "" && ev.MCPServer != "" {
			cur.MCPServer = ev.MCPServer
		}
		if cur.MCPTool == "" && ev.MCPTool != "" {
			cur.MCPTool = ev.MCPTool
		}
		cur.Truncated = cur.Truncated || ev.Truncated
		cur.Redacted = cur.Redacted || ev.Redacted
		if cur.MCPBindingID == "" || cur.Summary == "" {
			cur.Summary = buildSafeSummary(cur.ToolName, cur.ActionType, cur.RelativePath, cur.RelativePaths, cur.MCPServer, cur.MCPTool, cur.Outcome)
		}

		evAdvancedRow := cur.Outcome != beforeOutcome || cur.RelativePath != beforePath || len(cur.RelativePaths) != beforePathsLen
		// Increment received_count for every genuinely new observation (including
		// normal PreToolUse -> PostToolUse merges and duplicate deliveries), but
		// avoid double-counting when replaying the exact same uncommitted row
		// during interrupted-save recovery.
		if !stateBehindBeforeMerge || evAdvancedRow {
			cur.ReceivedCount++
		}
		st.Stats.LastEventAt = &now
		cs := st.Stats.ClientEvents[ev.Source]
		cs.Count++
		cs.LastSeenAt = now
		st.Stats.ClientEvents[ev.Source] = cs
		pcKey := ev.ProjectID + "|" + ev.Source
		pcs := st.Stats.ProjectClients[pcKey]
		pcs.Count++
		pcs.LastSeenAt = now
		st.Stats.ProjectClients[pcKey] = pcs

		duplicate := !stateBehindBeforeMerge && !evAdvancedRow
		var added int
		var notes []pendingNotification
		if !duplicate || attached {
			added, notes = s.evaluateRulesLocked(st, *cur)
		}
		st.CommittedEvents[ev.DedupKey] = committedEventMark{
			Outcome:      cur.Outcome,
			RelativePath: cur.RelativePath,
			PathsCount:   len(cur.RelativePaths),
			CommittedAt:  now,
		}
		return IngestResult{
			Event:       *cur,
			Merged:      true,
			Duplicate:   duplicate,
			AlertsAdded: added,
		}, notes
	}

	if ev.ID == "" {
		ev.ID = randomID("loc")
	}
	// If this Hook MCP observation cannot be reliably correlated via a trusted
	// correlation ID, keep both events separate and flag possible_duplicate when
	// an MCP proxy/gateway event for the same server+tool was seen nearby.
	if ev.ActionType == "mcp" && ev.MCPServer != "" && ev.MCPTool != "" {
		flagPossibleDuplicate(&ev, *events)
	}
	st.Stats.LastEventAt = &now
	cs := st.Stats.ClientEvents[ev.Source]
	cs.Count++
	cs.LastSeenAt = now
	st.Stats.ClientEvents[ev.Source] = cs
	pcKey := ev.ProjectID + "|" + ev.Source
	pcs := st.Stats.ProjectClients[pcKey]
	pcs.Count++
	pcs.LastSeenAt = now
	st.Stats.ProjectClients[pcKey] = pcs

	*events = append(*events, ev)
	added, notes := s.evaluateRulesLocked(st, ev)
	st.CommittedEvents[ev.DedupKey] = committedEventMark{
		Outcome:      ev.Outcome,
		RelativePath: ev.RelativePath,
		PathsCount:   len(ev.RelativePaths),
		CommittedAt:  now,
	}
	return IngestResult{
		Event:       ev,
		AlertsAdded: added,
	}, notes
}

func outcomeRank(outcome string) int {
	switch outcome {
	case "denied":
		return 5
	case "reported_failed":
		return 4
	case "reported_ok":
		return 3
	case "pending_approval":
		return 3
	case "unknown":
		return 2
	case "started":
		return 1
	default:
		return 0
	}
}

// ValidateEventInput ensures external callers cannot forge non-local evidence tiers.
func ValidateEventInput(ev *ActivityEvent) error {
	if normalizeSource(ev.Source) == "" {
		return errors.New("unsupported source")
	}
	ev.Source = normalizeSource(ev.Source)
	// Neither IPC nor a spool file authenticates a cross-layer correlation.
	ev.CorrelationID, ev.MCPActionID, ev.MCPDecision = "", "", ""
	ev.MCPBindingID, ev.ProxyDedupKey, ev.HookAttached = "", "", false
	ev.EvidenceTier = EvidenceClient
	ev.VerificationStatus = VerifyUnverified
	return nil
}
