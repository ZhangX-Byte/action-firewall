//go:build !js

package mcpexec

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync/atomic"
	"time"

	"github.com/ZhangX-Byte/action-firewall/internal/executor"
	"github.com/ZhangX-Byte/action-firewall/internal/redact"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

const (
	defaultClientName    = "action-firewall-worker"
	defaultClientVersion = "1.8.0"
	maxResponseBytes     = 1 << 20 // 1 MiB
)

// Config configures an MCP Streamable HTTP downstream executor.
type Config struct {
	Endpoint                string
	ToolName                string
	QueryToolName           string
	DownstreamToken         string
	ToolContractSHA256      string
	QueryToolContractSHA256 string
	AllowLoopback           bool
	VerifiesCredential      bool
	// HTTPClient is optional (used in tests). If nil, a hardened per-call
	// transport with redirect refusal and outbound IP validation is used.
	HTTPClient *http.Client
}

// Executor calls an approved downstream Streamable HTTP MCP tool once without
// automatic transport retries.
type Executor struct {
	cfg Config
}

// QueryExecutor extends Executor with executor.Querier using a separate
// read-only MCP tool for UNKNOWN outcome reconciliation.
type QueryExecutor struct {
	Executor
}

// New constructs an executor.Executor (and executor.Querier when QueryToolName
// is configured).
func New(cfg Config) executor.Executor {
	ex := Executor{cfg: cfg}
	if strings.TrimSpace(cfg.QueryToolName) != "" {
		return QueryExecutor{Executor: ex}
	}
	return ex
}

type writeTrackerTransport struct {
	base            http.RoundTripper
	downstreamToken string
	credential      string
	credentialKeyID string
	idempotencyKey  string
	actionID        string
	attemptID       string
	targetID        string
	actionHash      string
	trackWrites     bool
	writeSent       atomic.Bool
	dialFailedOnly  atomic.Bool
	toolCapture     *ExactToolListCapture
}

func (t *writeTrackerTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	req := r.Clone(r.Context())
	if t.downstreamToken != "" {
		req.Header.Set("Authorization", "Bearer "+t.downstreamToken)
	}
	if t.credential != "" {
		req.Header.Set("X-Action-Firewall-Credential", t.credential)
	}
	if t.credentialKeyID != "" {
		req.Header.Set("X-Action-Firewall-Key-ID", t.credentialKeyID)
	}
	if t.idempotencyKey != "" {
		req.Header.Set("Idempotency-Key", t.idempotencyKey)
	}
	if t.actionID != "" {
		req.Header.Set("X-Action-Firewall-Action-ID", t.actionID)
	}
	if t.attemptID != "" {
		req.Header.Set("X-Action-Firewall-Attempt-ID", t.attemptID)
	}
	if t.targetID != "" {
		req.Header.Set("X-Action-Firewall-Target-ID", t.targetID)
	}
	if t.actionHash != "" {
		req.Header.Set("X-Action-Firewall-Action-Hash", t.actionHash)
	}

	isToolCall := false
	if t.trackWrites && req.Body != nil {
		body, err := io.ReadAll(io.LimitReader(req.Body, maxResponseBytes+1))
		_ = req.Body.Close()
		if err != nil {
			return nil, err
		}
		if len(body) > maxResponseBytes {
			return nil, fmt.Errorf("outbound MCP request exceeds %d bytes", maxResponseBytes)
		}
		req.Body = io.NopCloser(bytes.NewReader(body))
		req.ContentLength = int64(len(body))
		// Prevent net/http from replaying POST bodies on dropped connections.
		req.GetBody = nil
		var probe struct {
			Method string `json:"method"`
		}
		if json.Unmarshal(body, &probe) == nil && probe.Method == "tools/call" {
			isToolCall = true
		}
	}

	var listReqIDs map[string]struct{}
	if t.toolCapture != nil {
		listReqIDs = InspectHTTPListToolsRequest(req)
	}
	if isToolCall {
		// Mark sent before RoundTrip writes to the wire; if dialing itself fails
		// cleanly via our guarded dialer, the error will be wrapped with errDialBeforeSend.
		t.writeSent.Store(true)
	}
	resp, err := t.base.RoundTrip(req)
	if err != nil {
		if isToolCall && errors.Is(err, errDialBeforeSend) {
			t.dialFailedOnly.Store(true)
		}
		return nil, err
	}
	if resp.StatusCode >= 300 && resp.StatusCode < 400 {
		_ = resp.Body.Close()
		return nil, fmt.Errorf("%w: downstream MCP redirect refused (HTTP %d)", errRedirectRefused, resp.StatusCode)
	}
	if len(listReqIDs) > 0 && t.toolCapture != nil {
		if err := InterceptHTTPListToolsResponse(resp, listReqIDs, t.toolCapture); err != nil {
			return nil, err
		}
	}
	return resp, nil
}

var (
	errDialBeforeSend  = errors.New("dial failed before send")
	errRedirectRefused = errors.New("redirect refused")
)

// ValidateEndpoint enforces HTTPS for non-loopback endpoints, explicit opt-in
// for loopback endpoints, and rejects credentials, query strings, and fragments.
func ValidateEndpoint(raw string, allowLoopback bool) (*url.URL, bool, error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Hostname() == "" || u.User != nil {
		return nil, false, fmt.Errorf("invalid MCP endpoint URL")
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return nil, false, fmt.Errorf("MCP endpoint must use http or https")
	}
	if u.RawQuery != "" || u.Fragment != "" || strings.ContainsAny(raw, "?#") {
		return nil, false, fmt.Errorf("MCP endpoint must not contain query or fragment")
	}
	host := strings.ToLower(u.Hostname())
	isLoopbackHost := host == "localhost"
	if ip := net.ParseIP(host); ip != nil {
		isLoopbackHost = ip.IsLoopback()
		if err := CheckOutboundIP(ip, isLoopbackHost); err != nil {
			return nil, false, err
		}
	}
	if isLoopbackHost {
		if !allowLoopback {
			return nil, true, fmt.Errorf("loopback MCP endpoint requires explicit allow_loopback")
		}
		return u, true, nil
	}
	if u.Scheme != "https" {
		return nil, false, fmt.Errorf("non-loopback MCP endpoint requires https")
	}
	return u, false, nil
}

// CheckOutboundIP verifies that a resolved IP address is permitted for outbound
// MCP traffic, blocking link-local/metadata/multicast/unspecified targets and
// enforcing strict loopback isolation.
func CheckOutboundIP(ip net.IP, expectLoopback bool) error {
	if ip.To16() == nil {
		return errors.New("invalid IP address")
	}
	// Shared address space includes cloud metadata targets. Check To4 so
	// IPv4-mapped IPv6 answers follow the same boundary as IPv4 literals.
	v4 := ip.To4()
	shared := v4 != nil && v4[0] == 100 && v4[1] >= 64 && v4[1] <= 127 // 100.64.0.0/10
	if (v4 != nil && v4[0] == 0) || shared ||
		ip.Equal(net.ParseIP("fd00:ec2::254")) || (!ip.IsLoopback() && !ip.IsGlobalUnicast()) {
		return fmt.Errorf("refusing outbound connection to restricted IP %s", ip.String())
	}
	if expectLoopback {
		if !ip.IsLoopback() {
			return fmt.Errorf("loopback endpoint resolved to non-loopback IP %s", ip.String())
		}
		return nil
	}
	if ip.IsLoopback() {
		return fmt.Errorf("non-loopback endpoint resolved to loopback IP %s", ip.String())
	}
	return nil
}

func (e Executor) newHTTPClient(expectLoopback bool, tracker *writeTrackerTransport) *http.Client {
	if e.cfg.HTTPClient != nil {
		base := e.cfg.HTTPClient.Transport
		if base == nil {
			base = http.DefaultTransport
		}
		tracker.base = base
		return &http.Client{
			Transport: tracker,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		}
	}
	tracker.base = NewOutboundTransport(expectLoopback)
	return &http.Client{
		Transport: tracker,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

// NewOutboundTransport is shared by probe, gateway and worker connections.
// Resolve once per dial, validate the entire answer and connect to a checked
// numeric address. The request hostname remains the TLS verification name.
func NewOutboundTransport(expectLoopback bool) *http.Transport {
	return outboundTransport(expectLoopback, net.DefaultResolver.LookupIPAddr)
}

func outboundTransport(expectLoopback bool, lookup func(context.Context, string) ([]net.IPAddr, error)) *http.Transport {
	dialer := &net.Dialer{Timeout: 10 * time.Second, KeepAlive: -1}
	return &http.Transport{
		Proxy:               nil, // never silently route through ambient HTTP_PROXY
		DisableKeepAlives:   true,
		TLSHandshakeTimeout: 10 * time.Second,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			host, port, err := net.SplitHostPort(addr)
			if err != nil {
				return nil, fmt.Errorf("%w: %v", errDialBeforeSend, err)
			}
			ctx, cancel := context.WithTimeout(ctx, dialer.Timeout)
			defer cancel()
			ips, err := lookup(ctx, host)
			if err != nil || len(ips) == 0 {
				return nil, fmt.Errorf("%w: resolve %s: %v", errDialBeforeSend, host, err)
			}
			for _, ip := range ips {
				if err := CheckOutboundIP(ip.IP, expectLoopback); err != nil {
					return nil, fmt.Errorf("%w: %v", errDialBeforeSend, err)
				}
			}
			var lastErr error
			for _, ip := range ips {
				conn, err := dialer.DialContext(ctx, network, net.JoinHostPort(ip.IP.String(), port))
				if err == nil {
					return conn, nil
				}
				lastErr = err
			}
			return nil, fmt.Errorf("%w: %v", errDialBeforeSend, lastErr)
		},
	}
}

func (e Executor) connect(ctx context.Context, tracker *writeTrackerTransport) (*mcp.ClientSession, error) {
	_, expectLoopback, err := ValidateEndpoint(e.cfg.Endpoint, e.cfg.AllowLoopback)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", executor.ErrNotSent, err)
	}
	httpClient := e.newHTTPClient(expectLoopback, tracker)
	transport := &mcp.StreamableClientTransport{
		Endpoint:             e.cfg.Endpoint,
		HTTPClient:           httpClient,
		MaxRetries:           -1, // NEVER auto-retry write calls on dropped connections
		DisableStandaloneSSE: true,
	}
	client := mcp.NewClient(&mcp.Implementation{
		Name:    defaultClientName,
		Version: defaultClientVersion,
	}, nil)
	session, err := client.Connect(ctx, transport, nil)
	if err != nil {
		if errors.Is(err, errDialBeforeSend) {
			return nil, fmt.Errorf("%w: %v", executor.ErrUnreachable, err)
		}
		return nil, fmt.Errorf("%w: MCP initialize failed: %v", executor.ErrNotSent, err)
	}
	return session, nil
}

// Check a fresh, exact tools/list on the same session immediately before
// every call. A read-only hint cannot replace the operator's contract pin.
func verifyContractBeforeSend(ctx context.Context, session *mcp.ClientSession, capture *ExactToolListCapture, name, pin string, query bool) error {
	tools, err := ListToolsExact(ctx, session, capture, 32)
	if err != nil {
		return fmt.Errorf("%w: failed to verify downstream tool contract: %v", executor.ErrNotSent, err)
	}
	matched, ok := tools[name]
	if !ok || matched == nil {
		return fmt.Errorf("%w: downstream tool %q not advertised by MCP server", executor.ErrNotSent, name)
	}
	if a := matched.Annotations; query && (a == nil || !a.ReadOnlyHint || a.DestructiveHint != nil && *a.DestructiveHint) {
		return fmt.Errorf("%w: MCP query tool %q must explicitly declare read-only access", executor.ErrNotSent, name)
	}
	got, err := ToolContractSHA256(matched)
	if err != nil {
		return fmt.Errorf("%w: %v", executor.ErrNotSent, err)
	}
	if got != pin {
		return fmt.Errorf("%w: downstream tool %q contract drifted (expected %s, got %s); re-confirmation required",
			executor.ErrNotSent, name, pin, got)
	}
	return nil
}

func isValidSHA256Hex(s string) bool {
	if len(s) != 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

// decodeJSONObjectExact decodes a JSON object while preserving exact numeric
// lexemes (json.Number) so large int64 values (> 2^53) never lose precision.
func decodeJSONObjectExact(raw []byte) (map[string]any, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return map[string]any{}, nil
	}
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.UseNumber()
	var val any
	if err := dec.Decode(&val); err != nil {
		return nil, err
	}
	if dec.More() {
		return nil, errors.New("trailing JSON data")
	}
	obj, ok := val.(map[string]any)
	if !ok || obj == nil {
		return nil, errors.New("arguments must be a JSON object")
	}
	return obj, nil
}

func (e Executor) Execute(ctx context.Context, r executor.Request) (json.RawMessage, error) {
	if strings.TrimSpace(e.cfg.ToolName) == "" {
		return nil, fmt.Errorf("%w: mcp_tool is not configured", executor.ErrNotSent)
	}
	if !isValidSHA256Hex(e.cfg.ToolContractSHA256) {
		return nil, fmt.Errorf("%w: pinned mcp_tool_contract_sha256 is required before controlled MCP execution", executor.ErrNotSent)
	}
	argsMap, err := decodeJSONObjectExact(r.Envelope.Action.Arguments)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid action arguments JSON: %v", executor.ErrNotSent, err)
	}

	tracker := &writeTrackerTransport{
		downstreamToken: e.cfg.DownstreamToken,
		credential:      r.Credential,
		credentialKeyID: r.CredentialKeyID,
		idempotencyKey:  r.IdempotencyKey,
		actionID:        r.Envelope.ActionID,
		attemptID:       r.AttemptID,
		targetID:        r.Envelope.Action.Target.ID,
		actionHash:      r.ActionHash,
		trackWrites:     true,
		toolCapture:     NewExactToolListCapture(),
	}

	session, err := e.connect(ctx, tracker)
	if err != nil {
		return nil, err
	}
	defer func() { _ = session.Close() }()

	if err := verifyContractBeforeSend(ctx, session, tracker.toolCapture, e.cfg.ToolName, e.cfg.ToolContractSHA256, false); err != nil {
		return nil, err
	}

	// Pass business idempotency & audit correlation via MCP _meta (separate from
	// JSON-RPC message IDs) and HTTP headers without mutating tool input schema.
	params := &mcp.CallToolParams{
		Name:      e.cfg.ToolName,
		Arguments: argsMap,
		Meta: mcp.Meta{
			"action_firewall": map[string]any{
				"action_id":       r.Envelope.ActionID,
				"attempt_id":      r.AttemptID,
				"idempotency_key": r.IdempotencyKey,
				"action_hash":     r.ActionHash,
				"target_id":       r.Envelope.Action.Target.ID,
				"tenant_id":       r.Envelope.TrustedContext.TenantID,
			},
		},
	}

	res, err := session.CallTool(ctx, params)
	if err != nil {
		if !tracker.writeSent.Load() || tracker.dialFailedOnly.Load() {
			if errors.Is(err, errRedirectRefused) {
				return nil, fmt.Errorf("%w: %v", executor.ErrNotSent, err)
			}
			return nil, fmt.Errorf("%w: %v", executor.ErrUnreachable, err)
		}
		// Write request left this process (including post-write HTTP 3xx redirect,
		// lost connection, timeout, or cancel): outcome is strictly UNKNOWN and
		// MUST NEVER be marked NOT_SENT or auto-retried (P1-2).
		return nil, fmt.Errorf("%w: downstream MCP call interrupted: %v", executor.ErrUnknownResult, err)
	}
	return classifyCallResult(res, r.Envelope.ActionID, r.IdempotencyKey)
}

func (q QueryExecutor) Query(ctx context.Context, req executor.QueryRequest) (executor.QueryResult, error) {
	if strings.TrimSpace(q.cfg.QueryToolName) == "" {
		return executor.QueryResult{Status: executor.QueryIndeterminate, VerifiesCredential: q.cfg.VerifiesCredential}, nil
	}
	if q.cfg.QueryToolName == q.cfg.ToolName || !isValidSHA256Hex(q.cfg.QueryToolContractSHA256) {
		return executor.QueryResult{Status: executor.QueryIndeterminate, Reason: "QUERY_CONTRACT_REQUIRED"}, nil
	}
	tracker := &writeTrackerTransport{
		downstreamToken: q.cfg.DownstreamToken,
		credential:      req.Credential,
		credentialKeyID: req.CredentialKeyID,
		idempotencyKey:  req.IdempotencyKey,
		actionID:        req.ActionID,
		attemptID:       req.AttemptID,
		actionHash:      req.ActionHash,
		trackWrites:     false,
		toolCapture:     NewExactToolListCapture(),
	}
	session, err := q.connect(ctx, tracker)
	if err != nil {
		return executor.QueryResult{}, err
	}
	defer func() { _ = session.Close() }()

	if err := verifyContractBeforeSend(ctx, session, tracker.toolCapture, q.cfg.QueryToolName, q.cfg.QueryToolContractSHA256, true); err != nil {
		return executor.QueryResult{Status: executor.QueryIndeterminate, Reason: "QUERY_CONTRACT_UNVERIFIED"}, nil
	}
	res, err := session.CallTool(ctx, &mcp.CallToolParams{
		Name: q.cfg.QueryToolName,
		Arguments: map[string]any{
			"tenant_id":       req.TenantID,
			"idempotency_key": req.IdempotencyKey,
			"action_id":       req.ActionID,
			"attempt_id":      req.AttemptID,
			"action_hash":     req.ActionHash,
		},
	})
	if err != nil {
		return executor.QueryResult{}, err
	}
	return classifyQueryResult(res, req, q.cfg.VerifiesCredential), nil
}

// extractStructuredObject extracts a JSON object from CallToolResult.StructuredContent
// or from a single JSON-object TextContent entry. Unstructured prose is never
// guessed as a business outcome.
func extractStructuredObject(res *mcp.CallToolResult) (map[string]any, json.RawMessage, bool) {
	if res == nil {
		return nil, nil, false
	}
	if res.StructuredContent != nil {
		raw, err := json.Marshal(res.StructuredContent)
		if err == nil {
			var m map[string]any
			if json.Unmarshal(raw, &m) == nil && m != nil {
				return m, redact.JSON(raw), true
			}
		}
	}
	if len(res.Content) == 1 {
		if tc, ok := res.Content[0].(*mcp.TextContent); ok && tc != nil {
			trimmed := strings.TrimSpace(tc.Text)
			if strings.HasPrefix(trimmed, "{") && strings.HasSuffix(trimmed, "}") {
				var m map[string]any
				if json.Unmarshal([]byte(trimmed), &m) == nil && m != nil {
					return m, redact.JSON(json.RawMessage(trimmed)), true
				}
			}
		}
	}
	return nil, nil, false
}

// extractOptionalStringField returns (value, present, ok). If the key exists
// with a non-string value, including null, ok is false so callers never mistake an
// invalid field type for an absent field (P1-2).
func extractOptionalStringField(obj map[string]any, key string) (string, bool, bool) {
	raw, exists := obj[key]
	if !exists {
		return "", false, true
	}
	s, ok := raw.(string)
	if !ok {
		return "", true, false
	}
	return s, true, true
}

// extractOptionalBoolField returns (value, present, ok). If the key exists
// with a non-boolean value (including null or the string "false"), ok is
// false so callers reject illegal evidence types rather than treating them as
// absent (P1-2).
func extractOptionalBoolField(obj map[string]any, key string) (bool, bool, bool) {
	raw, exists := obj[key]
	if !exists {
		return false, false, true
	}
	b, ok := raw.(bool)
	if !ok {
		return false, true, false
	}
	return b, true, true
}

// receiptIdentityError checks optional echoes in both write and query replies.
// If supplied, each identifier must describe this exact request.
func receiptIdentityError(obj map[string]any, actionID, idempotencyKey string) string {
	aid, present, valid := extractOptionalStringField(obj, "action_id")
	if !valid {
		return "INVALID_ACTION_ID_TYPE"
	}
	if present && (aid == "" || aid != actionID) {
		return "ACTION_ID_MISMATCH"
	}
	key, present, valid := extractOptionalStringField(obj, "idempotency_key")
	if !valid {
		return "INVALID_IDEMPOTENCY_TYPE"
	}
	if present && (key == "" || key != idempotencyKey) {
		return "IDEMPOTENCY_MISMATCH"
	}
	return ""
}

// classifyCallResult enforces strict separation between transport success,
// tool response, and confirmed business execution.
func classifyCallResult(res *mcp.CallToolResult, actionID, idempotencyKey string) (json.RawMessage, error) {
	if res == nil {
		return nil, fmt.Errorf("%w: empty MCP tool result", executor.ErrAmbiguousResult)
	}
	obj, raw, hasObj := extractStructuredObject(res)
	status := ""
	var appliedVal *bool
	var code string
	if hasObj {
		if reason := receiptIdentityError(obj, actionID, idempotencyKey); reason != "" {
			return nil, fmt.Errorf("%w: MCP receipt %s", executor.ErrAmbiguousResult, reason)
		}
		s, hasStatus, okStatus := extractOptionalStringField(obj, "status")
		if !okStatus {
			return nil, fmt.Errorf("%w: non-string status field in MCP result", executor.ErrAmbiguousResult)
		}
		if hasStatus {
			status = strings.ToUpper(strings.TrimSpace(s))
		}
		a, hasApplied, okApplied := extractOptionalBoolField(obj, "applied")
		if !okApplied {
			return nil, fmt.Errorf("%w: non-boolean applied field in MCP result", executor.ErrAmbiguousResult)
		}
		if hasApplied {
			appliedVal = &a
		}
		c, hasCode, okCode := extractOptionalStringField(obj, "code")
		if !okCode {
			return nil, fmt.Errorf("%w: non-string code field in MCP result", executor.ErrAmbiguousResult)
		}
		if hasCode {
			code = strings.ToUpper(strings.TrimSpace(c))
		}
	}

	if res.IsError {
		if !hasObj {
			// Unstructured tool error after request was sent cannot rule out a
			// partial side effect -> enter UNKNOWN safely.
			return nil, fmt.Errorf("%w: unstructured MCP tool error", executor.ErrAmbiguousResult)
		}
		switch status {
		case "PENDING", "ACCEPTED", "PROCESSING", "IN_PROGRESS", "UNKNOWN", "AMBIGUOUS":
			return nil, fmt.Errorf("%w: downstream reported %s", executor.ErrPendingResult, status)
		case "VERSION_CONFLICT":
			return nil, fmt.Errorf("%w: downstream version conflict", executor.ErrVersionConflict)
		}
		if code == "VERSION_CONFLICT" {
			return nil, fmt.Errorf("%w: downstream version conflict", executor.ErrVersionConflict)
		}
		if appliedVal != nil && *appliedVal {
			return nil, fmt.Errorf("%w: conflicting isError=true with applied=true", executor.ErrAmbiguousResult)
		}
		if (appliedVal != nil && !*appliedVal) ||
			status == "REJECTED" || status == "DENIED" || status == "FAILED" || status == "INVALID" || status == "NOT_APPLIED" {
			return nil, fmt.Errorf("%w: downstream refused action", executor.ErrRejected)
		}
		return nil, fmt.Errorf("%w: ambiguous MCP error payload", executor.ErrAmbiguousResult)
	}

	if !hasObj {
		// Unstructured plain-text content is never sufficient proof of business execution.
		return nil, fmt.Errorf("%w: MCP tool response lacks structured business confirmation", executor.ErrAmbiguousResult)
	}

	switch status {
	case "PENDING", "ACCEPTED", "PROCESSING", "IN_PROGRESS":
		return nil, fmt.Errorf("%w: downstream status=%s", executor.ErrPendingResult, status)
	case "UNKNOWN", "AMBIGUOUS":
		return nil, fmt.Errorf("%w: downstream status=%s", executor.ErrAmbiguousResult, status)
	case "VERSION_CONFLICT":
		if appliedVal != nil && *appliedVal {
			return nil, fmt.Errorf("%w: conflicting status=VERSION_CONFLICT with applied=true", executor.ErrAmbiguousResult)
		}
		return nil, fmt.Errorf("%w: downstream version conflict", executor.ErrVersionConflict)
	case "REJECTED", "DENIED", "FAILED", "NOT_APPLIED":
		if appliedVal != nil && *appliedVal {
			return nil, fmt.Errorf("%w: conflicting status=%s with applied=true", executor.ErrAmbiguousResult, status)
		}
		return nil, fmt.Errorf("%w: downstream status=%s", executor.ErrRejected, status)
	case "SUCCEEDED", "APPLIED", "OK", "COMPLETED":
		if appliedVal != nil && !*appliedVal {
			return nil, fmt.Errorf("%w: conflicting status=%s with applied=false", executor.ErrAmbiguousResult, status)
		}
		return raw, nil
	case "":
		if appliedVal != nil && *appliedVal {
			return raw, nil
		}
		if appliedVal != nil && !*appliedVal {
			return nil, fmt.Errorf("%w: downstream reported applied=false", executor.ErrRejected)
		}
		return nil, fmt.Errorf("%w: structured response missing status or applied confirmation", executor.ErrAmbiguousResult)
	default:
		return nil, fmt.Errorf("%w: unrecognized downstream status %q", executor.ErrAmbiguousResult, status)
	}
}

func classifyQueryResult(res *mcp.CallToolResult, req executor.QueryRequest, verifiesCred bool) executor.QueryResult {
	out := executor.QueryResult{
		Status:             executor.QueryIndeterminate,
		VerifiesCredential: verifiesCred,
	}
	if res == nil || res.IsError {
		out.Reason = "QUERY_TOOL_ERROR"
		return out
	}
	obj, raw, hasObj := extractStructuredObject(res)
	if !hasObj {
		out.Reason = "QUERY_UNSTRUCTURED"
		return out
	}
	if reason := receiptIdentityError(obj, req.ActionID, req.IdempotencyKey); reason != "" {
		out.Reason = "QUERY_" + reason
		return out
	}
	rawStatus, hasStatus, okStatus := extractOptionalStringField(obj, "status")
	if !okStatus {
		out.Reason = "QUERY_INVALID_STATUS_TYPE"
		return out
	}
	status := ""
	if hasStatus {
		status = strings.ToUpper(strings.TrimSpace(rawStatus))
	}
	a, hasApplied, okApplied := extractOptionalBoolField(obj, "applied")
	if !okApplied {
		// e.g., {"status":"APPLIED","applied":"false"} MUST stay UNKNOWN!
		out.Reason = "QUERY_INVALID_APPLIED_TYPE"
		return out
	}
	var appliedVal *bool
	if hasApplied {
		appliedVal = &a
	}
	switch status {
	case "APPLIED", "SUCCEEDED":
		if appliedVal != nil && !*appliedVal {
			// Contradictory evidence (e.g. status=APPLIED + applied=false) MUST keep UNKNOWN (P1-2).
			out.Reason = "QUERY_CONTRADICTORY_EVIDENCE"
			return out
		}
		out.Status = executor.QueryApplied
		out.Detail = raw
	case "NOT_APPLIED":
		if appliedVal != nil && *appliedVal {
			out.Reason = "QUERY_CONTRADICTORY_EVIDENCE"
			return out
		}
		out.Status = executor.QueryNotApplied
	case "REJECTED", "FAILED":
		if appliedVal != nil && *appliedVal {
			out.Reason = "QUERY_CONTRADICTORY_EVIDENCE"
			return out
		}
		out.Status = executor.QueryRejected
		out.Detail = raw
	case "IN_PROGRESS", "PENDING", "PROCESSING":
		out.Status = executor.QueryInProgress
	default:
		out.Status = executor.QueryIndeterminate
		out.Reason = "QUERY_UNKNOWN_STATUS"
	}
	return out
}
