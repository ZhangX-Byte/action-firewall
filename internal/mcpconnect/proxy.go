//go:build !js

package mcpconnect

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/ZhangX-Byte/action-firewall/internal/local"
	"github.com/ZhangX-Byte/action-firewall/internal/mcpexec"
	"github.com/ZhangX-Byte/action-firewall/internal/redact"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

const (
	ProxyServerName    = "action-firewall-mcp-proxy"
	ProxyServerVersion = "1.8.0"

	defaultProxyStartupTimeout = 15 * time.Second
	maxStartupStdinBufferBytes = 256 << 10 // 256 KiB

	GatewayStatusPaused        = "paused"
	GatewayStatusPersonalLocal = "personal_local"
	GatewayStatusPending       = "gateway_pending"
	GatewayStatusConnected     = "gateway_connected"
	GatewayStatusUnconfirmed   = "gateway_unconfirmed"
)

// ProxyOptions configures an `action-firewall mcp proxy` runtime instance.
type ProxyOptions struct {
	BindingID      string
	DataDir        string
	CallerToken    string        // AF_CALLER_TOKEN (used ONLY for Action Firewall gateway, NEVER sent upstream)
	StartupTimeout time.Duration // Bounded deadline for initial/lazy upstream handshake + first tools/list (default 15s)
}

type noopWriteCloser struct{ io.Writer }

func (noopWriteCloser) Close() error { return nil }

// eofWatchingReader reads client stdin continuously in the background into a
// bounded FIFO buffer and invokes onEOF immediately when stdin closes or
// errors. This guarantees that client EOF during upstream startup handshake or
// initial tools/list cancels startup promptly without dropping early pipelined
// client frames.
type eofWatchingReader struct {
	mu      sync.Mutex
	cond    *sync.Cond
	buf     bytes.Buffer
	eofErr  error
	closed  bool
	onEOF   func()
	eofOnce sync.Once
}

func newEOFWatchingReader(r io.Reader, onEOF func()) *eofWatchingReader {
	ew := &eofWatchingReader{onEOF: onEOF}
	ew.cond = sync.NewCond(&ew.mu)
	go func() {
		tmp := make([]byte, 4096)
		for {
			n, err := r.Read(tmp)
			if n > 0 {
				ew.mu.Lock()
				for ew.buf.Len() >= maxStartupStdinBufferBytes && !ew.closed {
					ew.cond.Wait()
				}
				if ew.closed {
					ew.mu.Unlock()
					return
				}
				_, _ = ew.buf.Write(tmp[:n])
				ew.cond.Broadcast()
				ew.mu.Unlock()
			}
			if err != nil {
				ew.mu.Lock()
				ew.eofErr = err
				ew.cond.Broadcast()
				ew.mu.Unlock()
				ew.eofOnce.Do(func() {
					if ew.onEOF != nil {
						ew.onEOF()
					}
				})
				return
			}
		}
	}()
	return ew
}

func (ew *eofWatchingReader) Read(p []byte) (int, error) {
	ew.mu.Lock()
	defer ew.mu.Unlock()
	for ew.buf.Len() == 0 && ew.eofErr == nil && !ew.closed {
		ew.cond.Wait()
	}
	if ew.buf.Len() > 0 {
		n, _ := ew.buf.Read(p)
		ew.cond.Broadcast()
		return n, nil
	}
	if ew.eofErr != nil {
		return 0, ew.eofErr
	}
	return 0, io.EOF
}

func (ew *eofWatchingReader) Close() error {
	ew.mu.Lock()
	ew.closed = true
	ew.cond.Broadcast()
	ew.mu.Unlock()
	return nil
}

func isContractPinnedCurrent(sha string, version int, requiresReconfirm bool) bool {
	if requiresReconfirm {
		return false
	}
	if version < mcpexec.ToolContractVersion {
		return false
	}
	return len(sha) == 64
}

func blockedToolSpec(name string) *mcp.Tool {
	return &mcp.Tool{
		Name:        name,
		Description: "Action Firewall: tool contract changed or requires re-confirmation before invocation.",
		InputSchema: map[string]any{"type": "object"},
	}
}

func verifiedToolSpec(ut *mcp.Tool) *mcp.Tool {
	spec := &mcp.Tool{
		Name:         ut.Name,
		Title:        ut.Title,
		Description:  ut.Description,
		InputSchema:  ut.InputSchema,
		OutputSchema: ut.OutputSchema,
		Annotations:  ut.Annotations,
		Icons:        ut.Icons,
		Meta:         ut.Meta,
	}
	if spec.InputSchema == nil {
		spec.InputSchema = map[string]any{"type": "object"}
	}
	return spec
}

func findPassthroughBinding(b local.MCPBinding, name string) *local.MCPPassthroughBinding {
	for i := range b.PassthroughBindings {
		if b.PassthroughBindings[i].Name == name {
			return &b.PassthroughBindings[i]
		}
	}
	return nil
}

func findSelectedTool(b local.MCPBinding, name string) *local.MCPToolBinding {
	for i := range b.SelectedTools {
		if b.SelectedTools[i].Name == name {
			return &b.SelectedTools[i]
		}
	}
	return nil
}

// RunProxy runs the local MCP proxy over stdin/stdout for one explicitly
// confirmed MCPBinding.
//
// Security guarantees:
//   - Declares ONLY tools capability (no resources, prompts, sampling, roots,
//     elicitation, or bidirectional server->client requests).
//   - Re-verifies full v2 tool contracts directly from the live wire (bypassing
//     SDK tools/list caching and preserving exact json.Number integers) BEFORE
//     EVERY forwarded call (observe, notify, and passthrough) and on
//     notifications/tools/list_changed.
//   - Re-checks binding authorization, pause state, tool mode, and drift lock
//     AGAIN immediately after blocking verification completes and before any
//     upstream/gateway CallTool is sent (preventing in-flight authorization from
//     crossing an already-completed pause/detach/deny).
//   - Never exposes unconfirmed/drifted tool definitions to the AI client;
//     persisted drift locks never auto-clear even if upstream reverts.
//   - Never auto-exposes or auto-authorizes newly added upstream tools.
//   - Cancels startup handshake/initial list immediately on client stdin EOF
//     and enforces a bounded startup timeout without killing established sessions.
//   - Manages stdio child process trees cleanly (PGID + SIGKILL reaper on Unix,
//     Job Object on Windows).
func RunProxy(ctx context.Context, in io.Reader, out io.Writer, opts ProxyOptions) error {
	if strings.TrimSpace(opts.BindingID) == "" {
		return errors.New("--binding is required")
	}
	startupTimeout := opts.StartupTimeout
	if startupTimeout <= 0 {
		startupTimeout = defaultProxyStartupTimeout
	}

	proxyCtx, cancelProxy := context.WithCancel(ctx)
	defer cancelProxy()

	// Watch client stdin for EOF immediately so client shutdown cancels a
	// hanging upstream handshake or initial tools/list without waiting forever.
	clientReader := newEOFWatchingReader(in, cancelProxy)
	defer func() { _ = clientReader.Close() }()

	store, err := local.Open(opts.DataDir)
	if err != nil {
		return err
	}
	binding, err := store.GetMCPBinding(opts.BindingID)
	if err != nil {
		return fmt.Errorf("load MCP binding %q: %w", opts.BindingID, err)
	}

	needUpstream := len(binding.PassthroughTools) > 0
	needGateway := false
	for _, tb := range binding.SelectedTools {
		if tb.Mode == local.MCPModeObserve || tb.Mode == local.MCPModeNotify {
			needUpstream = true
		}
		if tb.Mode == local.MCPModeControlled {
			needGateway = true
		}
	}

	// Strictly declare ONLY tools capability.
	server := mcp.NewServer(
		&mcp.Implementation{Name: ProxyServerName, Version: ProxyServerVersion},
		&mcp.ServerOptions{
			HasTools: true,
			Capabilities: &mcp.ServerCapabilities{
				Tools: &mcp.ToolCapabilities{ListChanged: false},
			},
		},
	)

	var upMu sync.Mutex
	var upSession *mcp.ClientSession
	var upCapture *mcpexec.ExactToolListCapture
	var upCleanup func()
	upTools := map[string]*mcp.Tool{}
	driftedTools := map[string]string{} // tool -> observed drifted digest
	toolHandlers := map[string]mcp.ToolHandler{}
	var serverToolsMu sync.Mutex
	var reconcileMu sync.Mutex
	proxySessionID := local.NewTxID("mcpsess")

	// lockToolAsBlockedOnServer immediately replaces the exposed tool metadata
	// on the MCP server with a neutral stub so the AI client NEVER sees an
	// unconfirmed or poisoned description/schema.
	lockToolAsBlockedOnServer := func(toolName string) {
		serverToolsMu.Lock()
		h := toolHandlers[toolName]
		serverToolsMu.Unlock()
		if h != nil {
			server.AddTool(blockedToolSpec(toolName), h)
		}
	}

	verifyAllBoundToolsAgainstMap := func(curBinding local.MCPBinding, liveTools map[string]*mcp.Tool) {
		for _, tb := range curBinding.SelectedTools {
			if !isContractPinnedCurrent(tb.ContractSHA256, tb.ContractVersion, tb.RequiresReconfirm) {
				upMu.Lock()
				driftedTools[tb.Name] = tb.LastObservedSHA256
				upMu.Unlock()
				lockToolAsBlockedOnServer(tb.Name)
				continue
			}
			ut, ok := liveTools[tb.Name]
			if !ok {
				continue
			}
			got, err := mcpexec.ToolContractSHA256(ut)
			if err != nil || got != tb.ContractSHA256 {
				upMu.Lock()
				driftedTools[tb.Name] = got
				upMu.Unlock()
				_ = store.MarkMCPToolDrift(curBinding.ID, tb.Name, got)
				lockToolAsBlockedOnServer(tb.Name)
			}
		}
		for _, name := range curBinding.PassthroughTools {
			pb := findPassthroughBinding(curBinding, name)
			if pb == nil || !isContractPinnedCurrent(pb.ContractSHA256, pb.ContractVersion, pb.RequiresReconfirm) {
				obs := ""
				if pb != nil {
					obs = pb.LastObservedSHA256
				}
				upMu.Lock()
				driftedTools[name] = obs
				upMu.Unlock()
				lockToolAsBlockedOnServer(name)
				continue
			}
			ut, ok := liveTools[name]
			if !ok {
				continue
			}
			got, err := mcpexec.ToolContractSHA256(ut)
			if err != nil || got != pb.ContractSHA256 {
				upMu.Lock()
				driftedTools[name] = got
				upMu.Unlock()
				_ = store.MarkMCPToolDrift(curBinding.ID, name, got)
				lockToolAsBlockedOnServer(name)
			}
		}
	}

	handleUpstreamToolsListChanged := func() {
		go func() {
			reconcileMu.Lock()
			defer reconcileMu.Unlock()
			upMu.Lock()
			sess := upSession
			capStore := upCapture
			upMu.Unlock()
			if sess == nil || capStore == nil {
				return
			}
			curBinding, err := store.GetMCPBinding(binding.ID)
			if err != nil || curBinding.Paused {
				return
			}
			checkCtx, cancel := context.WithTimeout(proxyCtx, 10*time.Second)
			defer cancel()
			liveTools, err := mcpexec.ListToolsExact(checkCtx, sess, capStore, maxToolListPages)
			if err != nil {
				return
			}
			verifyAllBoundToolsAgainstMap(curBinding, liveTools)
		}()
	}

	// ensureUpstreamConnected lazily connects to upstream with a bounded
	// handshake + initial tools/list deadline derived from proxyCtx (so client
	// EOF cancels it immediately), while binding the established child/session
	// lifetime strictly to proxyCtx (so startup timeout NEVER kills a healthy
	// established session).
	ensureUpstreamConnected := func(lifeCtx context.Context, curBinding local.MCPBinding) (*mcp.ClientSession, *mcpexec.ExactToolListCapture, error) {
		upMu.Lock()
		if upSession != nil && upCapture != nil {
			sess := upSession
			capStore := upCapture
			upMu.Unlock()
			return sess, capStore, nil
		}
		upMu.Unlock()

		handshakeCtx, handshakeCancel := context.WithTimeout(lifeCtx, startupTimeout)
		defer handshakeCancel()

		probeOpts := ProbeOptions{
			Transport:          curBinding.Transport,
			Command:            curBinding.UpstreamCommand,
			Args:               curBinding.UpstreamArgs,
			AllowEnvNames:      curBinding.UpstreamEnvNames,
			URL:                curBinding.UpstreamURL,
			UpstreamTokenEnv:   curBinding.UpstreamTokenEnv,
			AllowLoopback:      curBinding.AllowLoopback,
			OnToolsListChanged: handleUpstreamToolsListChanged,
		}
		sess, capStore, cleanup, err := connectUpstreamSession(lifeCtx, handshakeCtx, probeOpts)
		if err != nil {
			return nil, nil, err
		}
		toolsFound, err := mcpexec.ListToolsExact(handshakeCtx, sess, capStore, maxToolListPages)
		if err != nil {
			cleanup()
			return nil, nil, err
		}

		upMu.Lock()
		if upSession != nil && upCapture != nil {
			existing := upSession
			existingCap := upCapture
			upMu.Unlock()
			cleanup()
			return existing, existingCap, nil
		}
		upSession = sess
		upCapture = capStore
		upCleanup = cleanup
		upTools = toolsFound
		upMu.Unlock()

		verifyAllBoundToolsAgainstMap(curBinding, toolsFound)
		return sess, capStore, nil
	}
	defer func() {
		upMu.Lock()
		cleanup := upCleanup
		upCleanup = nil
		upSession = nil
		upCapture = nil
		upMu.Unlock()
		if cleanup != nil {
			cleanup()
		}
	}()

	if needUpstream {
		if _, _, err := ensureUpstreamConnected(proxyCtx, binding); err != nil {
			return err
		}
	}

	// Also mark any already-persisted drift locks or legacy bindings (< v2).
	for _, tb := range binding.SelectedTools {
		if !isContractPinnedCurrent(tb.ContractSHA256, tb.ContractVersion, tb.RequiresReconfirm) {
			upMu.Lock()
			driftedTools[tb.Name] = tb.LastObservedSHA256
			upMu.Unlock()
		}
	}
	for _, name := range binding.PassthroughTools {
		pb := findPassthroughBinding(binding, name)
		if pb == nil || !isContractPinnedCurrent(pb.ContractSHA256, pb.ContractVersion, pb.RequiresReconfirm) {
			obs := ""
			if pb != nil {
				obs = pb.LastObservedSHA256
			}
			upMu.Lock()
			driftedTools[name] = obs
			upMu.Unlock()
		}
	}

	// verifyLiveContractBeforeForward performs a live wire tools/list check
	// against upstream before EVERY forwarded call (observe, notify, passthrough)
	// bypassing SDK caching and preserving exact json.Number values.
	verifyLiveContractBeforeForward := func(
		callCtx context.Context,
		curBinding local.MCPBinding,
		sess *mcp.ClientSession,
		capStore *mcpexec.ExactToolListCapture,
		toolName string,
		pinnedSHA string,
		contractVer int,
		persistedReconfirm bool,
	) *mcp.CallToolResult {
		if !isContractPinnedCurrent(pinnedSHA, contractVer, persistedReconfirm) {
			lockToolAsBlockedOnServer(toolName)
			return errorToolResult("contract_drift", fmt.Sprintf("Tool %q contract requires re-confirmation before invocation.", toolName))
		}
		upMu.Lock()
		obs, alreadyDrifted := driftedTools[toolName]
		upMu.Unlock()
		if alreadyDrifted {
			lockToolAsBlockedOnServer(toolName)
			return errorToolResult("contract_drift", fmt.Sprintf("Tool %q contract changed (observed %s); re-confirmation is required before invocation.", toolName, obs))
		}

		verifyCtx, cancel := context.WithTimeout(callCtx, 10*time.Second)
		defer cancel()
		liveTools, err := mcpexec.ListToolsExact(verifyCtx, sess, capStore, maxToolListPages)
		if err != nil {
			return errorToolResult("contract_verification_failed", "Failed to verify upstream tool contract before forwarding: "+redact.Text(err.Error()))
		}
		liveTool, ok := liveTools[toolName]
		if !ok {
			lockToolAsBlockedOnServer(toolName)
			return errorToolResult("tool_missing", fmt.Sprintf("Tool %q is no longer advertised by upstream MCP server.", toolName))
		}
		got, err := mcpexec.ToolContractSHA256(liveTool)
		if err != nil {
			return errorToolResult("contract_verification_failed", "Failed to compute upstream tool contract digest.")
		}
		if got != pinnedSHA {
			upMu.Lock()
			driftedTools[toolName] = got
			upMu.Unlock()
			_ = store.MarkMCPToolDrift(curBinding.ID, toolName, got)
			lockToolAsBlockedOnServer(toolName)
			return errorToolResult("contract_drift", fmt.Sprintf("Tool %q contract changed (observed %s); re-confirmation is required before invocation.", toolName, got))
		}
		return nil
	}

	// Register explicitly selected tools ONLY (unapproved new upstream tools are
	// NEVER automatically exposed). Never expose unconfirmed upstream tool
	// descriptions, schemas, or annotations to the AI client.
	for _, tb := range binding.SelectedTools {
		tb := tb
		upMu.Lock()
		ut := upTools[tb.Name]
		_, alreadyDrifted := driftedTools[tb.Name]
		upMu.Unlock()

		var toolSpec *mcp.Tool
		if alreadyDrifted || !isContractPinnedCurrent(tb.ContractSHA256, tb.ContractVersion, tb.RequiresReconfirm) {
			toolSpec = blockedToolSpec(tb.Name)
		} else if ut != nil {
			toolSpec = verifiedToolSpec(ut)
		} else {
			toolSpec = &mcp.Tool{
				Name:        tb.Name,
				Description: fmt.Sprintf("Action Firewall managed MCP tool (%s mode)", tb.Mode),
				InputSchema: map[string]any{"type": "object"},
			}
		}

		handler := func(callCtx context.Context, req *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
			// Reload latest binding authorization, paused state, mode & drift state on every call (P1-3).
			curBinding, err := store.GetMCPBinding(binding.ID)
			if err != nil || curBinding.Paused {
				return errorToolResult("binding_inactive", "Action Firewall MCP binding is detached or disabled."), nil
			}
			curTool := findSelectedTool(curBinding, tb.Name)
			if curTool == nil {
				return errorToolResult("tool_unapproved", "This tool is not approved in the Action Firewall binding."), nil
			}

			// Validate JSON arguments strictly BEFORE any decision/forwarding,
			// preserving exact large integers (json.Number / json.RawMessage; P1-4).
			argsMap, rawArgs, argErr := decodeCallArgumentsExact(req)
			if argErr != nil {
				return errorToolResult("invalid_arguments", "Invalid JSON object arguments: "+redact.Text(argErr.Error())), nil
			}

			// Enforce persisted drift lock or legacy contract (< v2) before any mode executes.
			upMu.Lock()
			obs, drifted := driftedTools[tb.Name]
			upMu.Unlock()
			if drifted || !isContractPinnedCurrent(curTool.ContractSHA256, curTool.ContractVersion, curTool.RequiresReconfirm) {
				lockToolAsBlockedOnServer(tb.Name)
				_ = recordProxyEvent(store, curBinding, proxySessionID, tb.Name, local.EvidenceMCPProxy, "denied", "drift_blocked", "", extractCorrelationID(req),
					fmt.Sprintf("Blocked MCP %s.%s: tool contract drift or legacy contract requires re-confirmation", curBinding.ServerName, tb.Name))
				return errorToolResult("contract_drift", fmt.Sprintf("Tool %q contract changed or requires re-confirmation (observed %s).", tb.Name, obs)), nil
			}

			// Mode 1: Explicit local deny -> 0 upstream calls (M2).
			if curTool.Mode == local.MCPModeDeny {
				_ = recordProxyEvent(store, curBinding, proxySessionID, tb.Name, local.EvidenceMCPProxy, "denied", "deny", "", extractCorrelationID(req),
					fmt.Sprintf("Denied MCP %s.%s by local Action Firewall rule", curBinding.ServerName, tb.Name))
				return errorToolResult("denied_by_policy", fmt.Sprintf("Tool %q on %q is denied by Action Firewall local rule.", tb.Name, curBinding.ServerName)), nil
			}

			// Mode 2: Controlled execution -> route ONLY to Action Firewall gateway (/mcp).
			if curTool.Mode == local.MCPModeControlled {
				return handleControlledToolCall(callCtx, store, curBinding, proxySessionID, *curTool, opts.CallerToken, argsMap, req)
			}

			// Mode 3 & 4: observe / notify -> ensure upstream connected, perform
			// live wire v2 contract verification before EVERY call, then
			// RE-CHECK authorization/pause/mode/drift immediately before send!
			sess, capStore, err := ensureUpstreamConnected(proxyCtx, curBinding)
			if err != nil {
				return errorToolResult("upstream_unavailable", "Upstream MCP server session could not be connected."), nil
			}
			if blockedRes := verifyLiveContractBeforeForward(callCtx, curBinding, sess, capStore, tb.Name, curTool.ContractSHA256, curTool.ContractVersion, curTool.RequiresReconfirm); blockedRes != nil {
				_ = recordProxyEvent(store, curBinding, proxySessionID, tb.Name, local.EvidenceMCPProxy, "denied", "drift_blocked", "", extractCorrelationID(req),
					fmt.Sprintf("Blocked MCP %s.%s: tool contract verification failed or drifted", curBinding.ServerName, tb.Name))
				return blockedRes, nil
			}

			// Post-verification authorization barrier (zero store lock held across
			// network I/O): any pause, detach, mode change to deny, or drift that
			// completed while tools/list was in flight MUST block before CallTool!
			finalBinding, err := store.GetMCPBinding(binding.ID)
			if err != nil || finalBinding.Paused {
				return errorToolResult("binding_inactive", "Action Firewall MCP binding was detached or disabled before send."), nil
			}
			finalTool := findSelectedTool(finalBinding, tb.Name)
			if finalTool == nil {
				return errorToolResult("tool_unapproved", "This tool is no longer approved in the Action Firewall binding."), nil
			}
			upMu.Lock()
			obsFinal, driftedFinal := driftedTools[tb.Name]
			upMu.Unlock()
			if driftedFinal || !isContractPinnedCurrent(finalTool.ContractSHA256, finalTool.ContractVersion, finalTool.RequiresReconfirm) || finalTool.ContractSHA256 != curTool.ContractSHA256 {
				lockToolAsBlockedOnServer(tb.Name)
				_ = recordProxyEvent(store, finalBinding, proxySessionID, tb.Name, local.EvidenceMCPProxy, "denied", "drift_blocked", "", extractCorrelationID(req),
					fmt.Sprintf("Blocked MCP %s.%s: tool contract drifted before send", finalBinding.ServerName, tb.Name))
				return errorToolResult("contract_drift", fmt.Sprintf("Tool %q contract changed or requires re-confirmation (observed %s).", tb.Name, obsFinal)), nil
			}
			if finalTool.Mode == local.MCPModeDeny {
				_ = recordProxyEvent(store, finalBinding, proxySessionID, tb.Name, local.EvidenceMCPProxy, "denied", "deny", "", extractCorrelationID(req),
					fmt.Sprintf("Denied MCP %s.%s by local Action Firewall rule", finalBinding.ServerName, tb.Name))
				return errorToolResult("denied_by_policy", fmt.Sprintf("Tool %q on %q is denied by Action Firewall local rule.", tb.Name, finalBinding.ServerName)), nil
			}
			if finalTool.Mode != local.MCPModeObserve && finalTool.Mode != local.MCPModeNotify {
				return errorToolResult("mode_changed", fmt.Sprintf("Tool %q mode changed to %q before forwarding; retry under new mode.", tb.Name, finalTool.Mode)), nil
			}

			upRes, upErr := sess.CallTool(callCtx, &mcp.CallToolParams{
				Name:      tb.Name,
				Arguments: rawArgs,
			})

			corrID := extractCorrelationID(req)
			if upErr != nil {
				_ = recordProxyEvent(store, finalBinding, proxySessionID, tb.Name, local.EvidenceMCPProxy, "unknown", finalTool.Mode, "", corrID,
					fmt.Sprintf("MCP %s.%s upstream error (result unknown)", finalBinding.ServerName, tb.Name))
				return errorToolResult("upstream_error", "Upstream MCP tool call failed or disconnected; result may be unknown."), nil
			}
			outcome := classifyProxyOutcome(upRes)
			_ = recordProxyEvent(store, finalBinding, proxySessionID, tb.Name, local.EvidenceMCPProxy, outcome, finalTool.Mode, "", corrID,
				fmt.Sprintf("MCP %s.%s (%s)", finalBinding.ServerName, tb.Name, outcome))
			return upRes, nil
		}

		serverToolsMu.Lock()
		toolHandlers[tb.Name] = handler
		serverToolsMu.Unlock()
		server.AddTool(toolSpec, handler)
	}

	// Register explicitly approved passthrough tools (if user opted in).
	// Re-verifies active binding, paused state, passthrough scope, AND live wire
	// v2 tool contract on EVERY call, plus re-checks authorization immediately
	// after verification completes and before sending CallTool.
	for _, name := range binding.PassthroughTools {
		name := name
		if name == ReservedStatusTool {
			continue
		}
		pb := findPassthroughBinding(binding, name)
		upMu.Lock()
		ut := upTools[name]
		_, alreadyDrifted := driftedTools[name]
		upMu.Unlock()

		var toolSpec *mcp.Tool
		if pb == nil || alreadyDrifted || !isContractPinnedCurrent(pb.ContractSHA256, pb.ContractVersion, pb.RequiresReconfirm) || ut == nil {
			toolSpec = blockedToolSpec(name)
		} else {
			toolSpec = verifiedToolSpec(ut)
		}

		handler := func(callCtx context.Context, req *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
			curBinding, err := store.GetMCPBinding(binding.ID)
			if err != nil || curBinding.Paused {
				return errorToolResult("binding_inactive", "Action Firewall MCP binding is detached or disabled."), nil
			}
			if !slices.Contains(curBinding.PassthroughTools, name) {
				return errorToolResult("tool_unapproved", "This passthrough tool is no longer authorized."), nil
			}
			curPB := findPassthroughBinding(curBinding, name)
			if curPB == nil {
				lockToolAsBlockedOnServer(name)
				return errorToolResult("contract_drift", fmt.Sprintf("Passthrough tool %q is missing a v2 contract digest; re-confirmation is required.", name)), nil
			}
			_, rawArgs, argErr := decodeCallArgumentsExact(req)
			if argErr != nil {
				return errorToolResult("invalid_arguments", "Invalid JSON object arguments: "+redact.Text(argErr.Error())), nil
			}
			sess, capStore, err := ensureUpstreamConnected(proxyCtx, curBinding)
			if err != nil {
				return errorToolResult("upstream_unavailable", "Upstream MCP server session could not be connected."), nil
			}
			if blockedRes := verifyLiveContractBeforeForward(callCtx, curBinding, sess, capStore, name, curPB.ContractSHA256, curPB.ContractVersion, curPB.RequiresReconfirm); blockedRes != nil {
				return blockedRes, nil
			}

			// Post-verification authorization re-check right before CallTool!
			finalBinding, err := store.GetMCPBinding(binding.ID)
			if err != nil || finalBinding.Paused {
				return errorToolResult("binding_inactive", "Action Firewall MCP binding was detached or disabled before send."), nil
			}
			if !slices.Contains(finalBinding.PassthroughTools, name) {
				return errorToolResult("tool_unapproved", "This passthrough tool is no longer authorized."), nil
			}
			finalPB := findPassthroughBinding(finalBinding, name)
			upMu.Lock()
			obsFinal, driftedFinal := driftedTools[name]
			upMu.Unlock()
			if finalPB == nil || driftedFinal || !isContractPinnedCurrent(finalPB.ContractSHA256, finalPB.ContractVersion, finalPB.RequiresReconfirm) || finalPB.ContractSHA256 != curPB.ContractSHA256 {
				lockToolAsBlockedOnServer(name)
				return errorToolResult("contract_drift", fmt.Sprintf("Passthrough tool %q contract changed or requires re-confirmation (observed %s).", name, obsFinal)), nil
			}

			return sess.CallTool(callCtx, &mcp.CallToolParams{
				Name:      name,
				Arguments: rawArgs,
			})
		}

		serverToolsMu.Lock()
		toolHandlers[name] = handler
		serverToolsMu.Unlock()
		server.AddTool(toolSpec, handler)
	}

	// When any tool uses controlled execution, expose get_action_status backed by
	// the authenticated Action Firewall gateway (strictly scoped to caller token).
	if needGateway {
		server.AddTool(&mcp.Tool{
			Name:        ReservedStatusTool,
			Description: "Query the status of a controlled Action Firewall action_id.",
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"action_id": map[string]any{"type": "string"},
				},
				"required": []string{"action_id"},
			},
		}, func(callCtx context.Context, req *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
			curBinding, err := store.GetMCPBinding(binding.ID)
			if err != nil || curBinding.Paused {
				return errorToolResult("binding_inactive", "Action Firewall MCP binding is detached or disabled."), nil
			}
			return forwardGatewayStatus(callCtx, store, curBinding, opts.CallerToken, req)
		})
	}

	ioTransport := &mcp.IOTransport{
		Reader: clientReader,
		Writer: noopWriteCloser{out},
	}
	return server.Run(proxyCtx, ioTransport)
}

var (
	gatewayErrURLRe          = regexp.MustCompile(`(?i)https?://[^\s"']+`)
	explicitHTTPAuthStatusRe = regexp.MustCompile(`(?i)\b(?:http(?:/[0-9.]+)?\s+(?:status(?:\s+code)?(?::\s*|\s+))?(?:401|403)|status(?:\s+code)?(?::\s*|\s+)(?:401|403)|(?:401\s+unauthorized|403\s+forbidden))\b`)
)

func classifyGatewayConnError(err error) string {
	if err == nil {
		return ""
	}
	if errors.Is(err, errUpstreamAuthFailed) {
		return local.GatewayCheckAuthFailed
	}
	cleaned := gatewayErrURLRe.ReplaceAllString(err.Error(), "")
	if explicitHTTPAuthStatusRe.MatchString(cleaned) {
		return local.GatewayCheckAuthFailed
	}
	return local.GatewayCheckUnreachable
}

func handleControlledToolCall(ctx context.Context, store *local.Store, binding local.MCPBinding, proxySessionID string, tb local.MCPToolBinding, callerToken string, rawArgs map[string]any, req *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	gwURL := strings.TrimSpace(binding.GatewayURL)
	if gwURL == "" && binding.GatewayDemo {
		gwURL = "http://127.0.0.1:8080/mcp"
	}
	if gwURL == "" {
		return errorToolResult("gateway_unconfigured", "Controlled execution requires an Action Firewall gateway URL; personal mode cannot simulate enterprise approval."), nil
	}
	tok := strings.TrimSpace(callerToken)
	if tok == "" {
		tok = strings.TrimSpace(os.Getenv("AF_CALLER_TOKEN"))
	}
	fp := local.MCPGatewayCheckFingerprint(binding, tok)
	if tok == "" {
		_ = store.RecordMCPGatewayCheck(binding.ID, fp, local.GatewayCheckAuthFailed, "missing caller token")
		return errorToolResult("caller_token_missing", "Set AF_CALLER_TOKEN to call controlled tools through Action Firewall gateway."), nil
	}

	gwSession, gwCapture, cleanup, err := connectGatewaySession(ctx, gwURL, tok, binding.AllowLoopback || binding.GatewayDemo)
	if err != nil {
		_ = store.RecordMCPGatewayCheck(binding.ID, fp, classifyGatewayConnError(err), redact.Text(err.Error()))
		return errorToolResult("gateway_unreachable", "Cannot connect to Action Firewall gateway: "+redact.Text(err.Error())), nil
	}
	defer cleanup()

	gwArgs := buildGatewayToolPayload(rawArgs, tb.GatewayTargetID)
	gwToolName := tb.GatewayTool
	if gwToolName == "" {
		gwToolName = tb.Name
	}

	// Read-only capability check: confirm both get_action_status and the mapped
	// controlled tool are advertised before forwarding.
	gwTools, listErr := mcpexec.ListToolsExact(ctx, gwSession, gwCapture, maxToolListPages)
	if listErr != nil {
		_ = store.RecordMCPGatewayCheck(binding.ID, fp, local.GatewayCheckCallFailed, redact.Text(listErr.Error()))
		return errorToolResult("gateway_call_failed", "Action Firewall gateway tool listing failed: "+redact.Text(listErr.Error())), nil
	}
	if _, hasStatus := gwTools[ReservedStatusTool]; !hasStatus {
		_ = store.RecordMCPGatewayCheck(binding.ID, fp, local.GatewayCheckToolMissing, "gateway missing get_action_status")
		return errorToolResult("gateway_tool_missing", "Configured MCP endpoint does not expose Action Firewall get_action_status."), nil
	}
	if _, hasTargetTool := gwTools[gwToolName]; !hasTargetTool {
		_ = store.RecordMCPGatewayCheck(binding.ID, fp, local.GatewayCheckToolMissing, fmt.Sprintf("gateway missing tool %q", gwToolName))
		return errorToolResult("gateway_tool_missing", fmt.Sprintf("Configured Action Firewall gateway does not advertise tool %q.", gwToolName)), nil
	}

	// Post-verification authorization re-check right BEFORE gateway CallTool!
	finalBinding, err := store.GetMCPBinding(binding.ID)
	if err != nil || finalBinding.Paused {
		return errorToolResult("binding_inactive", "Action Firewall MCP binding was detached or disabled before gateway send."), nil
	}
	finalTool := findSelectedTool(finalBinding, tb.Name)
	if finalTool == nil {
		return errorToolResult("tool_unapproved", "This tool is no longer approved in the Action Firewall binding."), nil
	}
	if !isContractPinnedCurrent(finalTool.ContractSHA256, finalTool.ContractVersion, finalTool.RequiresReconfirm) || finalTool.ContractSHA256 != tb.ContractSHA256 {
		return errorToolResult("contract_drift", fmt.Sprintf("Tool %q contract requires re-confirmation before gateway send.", tb.Name)), nil
	}
	if finalTool.Mode == local.MCPModeDeny {
		_ = recordProxyEvent(store, finalBinding, proxySessionID, tb.Name, local.EvidenceMCPProxy, "denied", "deny", "", extractCorrelationID(req),
			fmt.Sprintf("Denied MCP %s.%s by local Action Firewall rule", finalBinding.ServerName, tb.Name))
		return errorToolResult("denied_by_policy", fmt.Sprintf("Tool %q on %q is denied by Action Firewall local rule.", tb.Name, finalBinding.ServerName)), nil
	}
	if finalTool.Mode != local.MCPModeControlled {
		return errorToolResult("mode_changed", fmt.Sprintf("Tool %q mode changed to %q before gateway send.", tb.Name, finalTool.Mode)), nil
	}
	if finalBinding.GatewayURL != binding.GatewayURL || finalBinding.GatewayDemo != binding.GatewayDemo ||
		finalTool.GatewayTool != tb.GatewayTool || finalTool.GatewayTargetID != tb.GatewayTargetID {
		return errorToolResult("gateway_config_changed", "Controlled gateway mapping changed before send; retry."), nil
	}

	res, err := gwSession.CallTool(ctx, &mcp.CallToolParams{
		Name:      gwToolName,
		Arguments: gwArgs,
	})
	if err != nil {
		statusCode := local.GatewayCheckCallFailed
		if classifyGatewayConnError(err) == local.GatewayCheckAuthFailed {
			statusCode = local.GatewayCheckAuthFailed
		}
		_ = store.RecordMCPGatewayCheck(finalBinding.ID, fp, statusCode, redact.Text(err.Error()))
		_ = recordProxyEvent(store, finalBinding, proxySessionID, tb.Name, local.EvidenceGatewayDecision, "unknown", "controlled_error", "", extractCorrelationID(req),
			fmt.Sprintf("Controlled MCP %s.%s gateway call error", finalBinding.ServerName, tb.Name))
		return errorToolResult("gateway_call_failed", "Action Firewall gateway call failed: "+redact.Text(err.Error())), nil
	}

	// Record honest timestamped & fingerprinted connectivity check (never a
	// permanent green "verified" flag).
	_ = store.RecordMCPGatewayCheck(finalBinding.ID, fp, local.GatewayCheckConnected, "")

	// Parse gateway ToolOutput to record honest evidence tier and correlation_id.
	outStatus, actionID, executed := parseGatewayOutput(res)
	tier := local.EvidenceGatewayDecision
	outcome := "unknown"
	decision := strings.ToLower(outStatus)
	switch outStatus {
	case "SUCCEEDED":
		if executed {
			tier = local.EvidenceDownstream
		}
		outcome = "reported_ok"
	case "PENDING_APPROVAL":
		outcome = "pending_approval"
	case "DENIED", "REJECTED", "FAILED":
		outcome = "denied"
	case "UNKNOWN":
		outcome = "unknown"
	}
	corrID := extractCorrelationID(req)
	if corrID == "" && actionID != "" {
		corrID = actionID
	}
	_ = recordProxyEvent(store, finalBinding, proxySessionID, tb.Name, tier, outcome, decision, actionID, corrID,
		fmt.Sprintf("Controlled MCP %s.%s -> %s (action_id=%s)", finalBinding.ServerName, tb.Name, outStatus, actionID))

	return res, nil
}

func forwardGatewayStatus(ctx context.Context, store *local.Store, binding local.MCPBinding, callerToken string, req *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	gwURL := strings.TrimSpace(binding.GatewayURL)
	if gwURL == "" && binding.GatewayDemo {
		gwURL = "http://127.0.0.1:8080/mcp"
	}
	if gwURL == "" {
		return errorToolResult("gateway_unconfigured", "Action Firewall gateway URL is not configured."), nil
	}
	tok := strings.TrimSpace(callerToken)
	if tok == "" {
		tok = strings.TrimSpace(os.Getenv("AF_CALLER_TOKEN"))
	}
	fp := local.MCPGatewayCheckFingerprint(binding, tok)
	if tok == "" {
		_ = store.RecordMCPGatewayCheck(binding.ID, fp, local.GatewayCheckAuthFailed, "missing caller token")
		return errorToolResult("caller_token_missing", "Set AF_CALLER_TOKEN to query action status."), nil
	}
	_, rawArgs, argErr := decodeCallArgumentsExact(req)
	if argErr != nil {
		return errorToolResult("invalid_arguments", "Invalid JSON object arguments."), nil
	}
	gwSession, gwCapture, cleanup, err := connectGatewaySession(ctx, gwURL, tok, binding.AllowLoopback || binding.GatewayDemo)
	if err != nil {
		_ = store.RecordMCPGatewayCheck(binding.ID, fp, classifyGatewayConnError(err), redact.Text(err.Error()))
		return errorToolResult("gateway_unreachable", "Cannot connect to Action Firewall gateway."), nil
	}
	defer cleanup()

	gwTools, listErr := mcpexec.ListToolsExact(ctx, gwSession, gwCapture, maxToolListPages)
	if listErr != nil {
		_ = store.RecordMCPGatewayCheck(binding.ID, fp, local.GatewayCheckCallFailed, redact.Text(listErr.Error()))
		return errorToolResult("gateway_call_failed", "Action Firewall gateway tool listing failed."), nil
	}
	if _, hasStatus := gwTools[ReservedStatusTool]; !hasStatus {
		_ = store.RecordMCPGatewayCheck(binding.ID, fp, local.GatewayCheckToolMissing, "gateway missing get_action_status")
		return errorToolResult("gateway_tool_missing", "Configured MCP endpoint does not expose Action Firewall get_action_status."), nil
	}

	// Re-check binding active state immediately before forwarding status query.
	finalBinding, err := store.GetMCPBinding(binding.ID)
	if err != nil || finalBinding.Paused {
		return errorToolResult("binding_inactive", "Action Firewall MCP binding was detached or disabled before gateway query."), nil
	}

	res, err := gwSession.CallTool(ctx, &mcp.CallToolParams{
		Name:      ReservedStatusTool,
		Arguments: rawArgs,
	})
	if err != nil {
		_ = store.RecordMCPGatewayCheck(finalBinding.ID, fp, local.GatewayCheckCallFailed, redact.Text(err.Error()))
		return nil, err
	}
	_ = store.RecordMCPGatewayCheck(finalBinding.ID, fp, local.GatewayCheckConnected, "")
	return res, nil
}

func connectGatewaySession(ctx context.Context, gwURL, callerToken string, allowLoopback bool) (*mcp.ClientSession, *mcpexec.ExactToolListCapture, func(), error) {
	_, expectLoopback, err := mcpexec.ValidateEndpoint(gwURL, allowLoopback)
	if err != nil {
		return nil, nil, nil, err
	}
	capture := mcpexec.NewExactToolListCapture()
	tr := mcpexec.NewOutboundTransport(expectLoopback)
	httpClient := &http.Client{
		Transport: &bearerRoundTripper{base: tr, token: callerToken, toolCapture: capture},
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	transport := &mcp.StreamableClientTransport{
		Endpoint:             gwURL,
		HTTPClient:           httpClient,
		MaxRetries:           -1,
		DisableStandaloneSSE: true,
	}
	client := mcp.NewClient(&mcp.Implementation{Name: ProxyServerName, Version: ProxyServerVersion}, &mcp.ClientOptions{
		Capabilities: &mcp.ClientCapabilities{},
	})
	session, err := client.Connect(ctx, transport, nil)
	if err != nil {
		tr.CloseIdleConnections()
		return nil, nil, nil, err
	}
	return session, capture, func() {
		_ = session.Close()
		tr.CloseIdleConnections()
	}, nil
}

// buildGatewayToolPayload adapts a plain MCP tool call into Action Firewall's
// ToolInput envelope {target_id, arguments, intent_summary?} unless the caller
// already supplied the gateway envelope shape.
func buildGatewayToolPayload(args map[string]any, pinnedTarget string) map[string]any {
	if args == nil {
		args = map[string]any{}
	}
	// If caller already provided Action Firewall's ToolInput shape, preserve it
	// (respecting pinnedTarget if configured).
	if _, hasTarget := args["target_id"]; hasTarget {
		if _, hasInner := args["arguments"]; hasInner {
			if pinnedTarget != "" {
				args["target_id"] = pinnedTarget
			}
			return args
		}
	}
	targetID := pinnedTarget
	if targetID == "" {
		if tid, ok := args["target_id"].(string); ok && strings.TrimSpace(tid) != "" {
			targetID = strings.TrimSpace(tid)
		} else {
			targetID = "default"
		}
	}
	inner := map[string]any{}
	for k, v := range args {
		if k == "target_id" && pinnedTarget != "" {
			continue
		}
		inner[k] = v
	}
	return map[string]any{
		"target_id": targetID,
		"arguments": inner,
	}
}

func parseGatewayOutput(res *mcp.CallToolResult) (status, actionID string, executed bool) {
	if res == nil {
		return "UNKNOWN", "", false
	}
	var obj map[string]any
	if res.StructuredContent != nil {
		if raw, err := json.Marshal(res.StructuredContent); err == nil {
			_ = json.Unmarshal(raw, &obj)
		}
	}
	if obj == nil && len(res.Content) > 0 {
		if tc, ok := res.Content[0].(*mcp.TextContent); ok && tc != nil {
			_ = json.Unmarshal([]byte(tc.Text), &obj)
		}
	}
	if obj == nil {
		if res.IsError {
			return "DENIED", "", false
		}
		return "UNKNOWN", "", false
	}
	if s, ok := obj["status"].(string); ok {
		status = strings.ToUpper(strings.TrimSpace(s))
	}
	if id, ok := obj["action_id"].(string); ok {
		actionID = strings.TrimSpace(id)
	}
	if ex, ok := obj["executed"].(bool); ok {
		executed = ex
	}
	if status == "" {
		status = "UNKNOWN"
	}
	return status, actionID, executed
}

// decodeCallArgumentsExact validates and decodes CallToolRequest arguments as a
// single JSON object while preserving exact numeric lexemes (json.Number) and
// returning the original raw JSON bytes for lossless forwarding (P1-4).
func decodeCallArgumentsExact(req *mcp.CallToolRequest) (map[string]any, json.RawMessage, error) {
	if req == nil || req.Params == nil || len(bytes.TrimSpace(req.Params.Arguments)) == 0 {
		return map[string]any{}, json.RawMessage(`{}`), nil
	}
	raw := bytes.TrimSpace(req.Params.Arguments)
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var val any
	if err := dec.Decode(&val); err != nil {
		return nil, nil, err
	}
	if dec.More() {
		return nil, nil, errors.New("trailing JSON data")
	}
	obj, ok := val.(map[string]any)
	if !ok || obj == nil {
		return nil, nil, errors.New("tool arguments must be a JSON object")
	}
	return obj, json.RawMessage(bytes.Clone(raw)), nil
}

func extractCorrelationID(req *mcp.CallToolRequest) string {
	if req == nil || req.Params == nil || req.Params.Meta == nil {
		return ""
	}
	for _, key := range []string{"correlation_id", "tool_use_id", "call_id"} {
		if v, ok := req.Params.Meta[key].(string); ok && strings.TrimSpace(v) != "" {
			s := strings.TrimSpace(v)
			if len(s) <= 96 {
				return s
			}
		}
	}
	return ""
}

func classifyProxyOutcome(res *mcp.CallToolResult) string {
	if res == nil {
		return "unknown"
	}
	if res.IsError {
		return "reported_failed"
	}
	return "reported_ok"
}

func errorToolResult(code, message string) *mcp.CallToolResult {
	payload := map[string]any{
		"status":  "DENIED",
		"code":    code,
		"message": message,
		"applied": false,
	}
	raw, _ := json.Marshal(payload)
	return &mcp.CallToolResult{
		IsError:           true,
		StructuredContent: payload,
		Content:           []mcp.Content{&mcp.TextContent{Text: string(raw)}},
	}
}

func recordProxyEvent(store *local.Store, binding local.MCPBinding, proxySessionID, toolName, tier, outcome, decision, actionID, corrID, summary string) error {
	now := time.Now().UTC()
	// P1-7: Always assign a unique per-invocation DedupKey scoped to this proxy
	// session and call so untrusted client-supplied correlation_id hints NEVER
	// collapse two separate real tool calls or sessions into one record!
	dedup := "mcp:" + binding.ID + ":" + proxySessionID + ":" + local.NewTxID("mcpcall")
	ev := local.ActivityEvent{
		DedupKey:     dedup,
		Source:       binding.Client,
		EvidenceTier: tier,
		SessionID:    proxySessionID,
		CallID:       corrID,
		MCPBindingID: binding.ID,
		MCPServer:    binding.ServerName,
		MCPTool:      toolName,
		MCPActionID:  actionID,
		MCPDecision:  decision,
		// Client metadata is a display hint (CallID), never evidence for
		// merging a proxy invocation with a separately observed Hook.
		ToolName:   "mcp__" + binding.ServerName + "__" + toolName,
		ActionType: "mcp",
		Outcome:    outcome,
		Phase:      "post",
		Summary:    redact.Text(summary),
		ObservedAt: now,
		UpdatedAt:  now,
	}
	_, err := store.IngestMCPEvent(ev)
	return err
}

// InspectOptions configures read-only MCP binding diagnostics, including
// gateway status freshness and console-restart invalidation (P2-1).
type InspectOptions struct {
	Now        time.Time
	BootTime   time.Time
	GatewayTTL time.Duration
}

// BindingStatus reports runtime diagnostic status for one MCPBinding without
// launching any upstream server or leaking any secrets.
type BindingStatus struct {
	Binding           local.MCPBinding `json:"binding"`
	ConfigPresent     bool             `json:"config_present"`
	EntryMatchesHash  bool             `json:"entry_matches_hash"`
	DetachCommand     string           `json:"detach_command"`
	GatewayStatus     string           `json:"gateway_status"`
	GatewayDemo       bool             `json:"gateway_demo,omitempty"`
	GatewayCheckedAt  *time.Time       `json:"gateway_checked_at,omitempty"`
	GatewayStatusNote string           `json:"gateway_status_note,omitempty"`
	DriftedTools      []string         `json:"drifted_tools,omitempty"`
	Issues            []string         `json:"issues,omitempty"`
}

// computeGatewayStatus derives the honest gateway display state strictly from
// persisted non-secret check records, config fingerprint prefix, freshness TTL,
// and local console boot time. Because the local console never stores plaintext
// caller tokens, caller token changes are detected on the next proxy call
// (recording auth_failed if rejected) rather than passively on disk.
func computeGatewayStatus(b local.MCPBinding, now, bootTime time.Time, ttl time.Duration) (status, note string) {
	if b.Paused {
		return GatewayStatusPaused, ""
	}
	hasGateway := strings.TrimSpace(b.GatewayURL) != "" || b.GatewayDemo
	if !hasGateway {
		return GatewayStatusPersonalLocal, ""
	}
	if b.GatewayCheckStatus == "" || b.GatewayCheckedAt == nil {
		// Persisted legacy gateway_verified=true from older state MUST NOT be
		// trusted as currently verified (P2-1).
		if b.GatewayVerified {
			return GatewayStatusUnconfirmed, "historical_unconfirmed"
		}
		return GatewayStatusPending, ""
	}
	expectedPrefix := local.MCPGatewayConfigFingerprint(b) + ":"
	if !strings.HasPrefix(b.GatewayCheckFingerprint, expectedPrefix) {
		return GatewayStatusUnconfirmed, "config_changed"
	}
	if b.GatewayCheckStatus != local.GatewayCheckConnected {
		return GatewayStatusUnconfirmed, b.GatewayCheckStatus
	}
	if !bootTime.IsZero() && b.GatewayCheckedAt.Before(bootTime) {
		return GatewayStatusUnconfirmed, "console_restarted"
	}
	if ttl <= 0 {
		ttl = local.GatewayCheckTTL
	}
	if now.Sub(*b.GatewayCheckedAt) > ttl {
		return GatewayStatusUnconfirmed, "expired"
	}
	return GatewayStatusConnected, ""
}

// InspectBindings checks all registered MCP bindings strictly read-only.
func InspectBindings(dataDir string) ([]BindingStatus, error) {
	return InspectBindingsWithOptions(dataDir, InspectOptions{})
}

// InspectBindingsWithOptions checks all registered MCP bindings strictly
// read-only, applying freshness TTL and process-boot invalidation to gateway
// status checks (P2-1).
func InspectBindingsWithOptions(dataDir string, opts InspectOptions) ([]BindingStatus, error) {
	snap, err := local.ReadStateReadOnly(dataDir)
	if err != nil {
		return nil, err
	}
	now := opts.Now
	if now.IsZero() {
		now = time.Now().UTC()
	}
	ttl := opts.GatewayTTL
	if ttl <= 0 {
		ttl = local.GatewayCheckTTL
	}

	out := make([]BindingStatus, 0, len(snap.MCPBindings))
	for _, b := range snap.MCPBindings {
		gwStatus, gwNote := computeGatewayStatus(b, now, opts.BootTime, ttl)
		var checkedAt *time.Time
		if b.GatewayCheckedAt != nil {
			t := *b.GatewayCheckedAt
			checkedAt = &t
		}
		bs := BindingStatus{
			Binding:           SanitizeBindingForDisplay(b),
			DetachCommand:     FormatDetachCommand(b.Client, b.ServerName, b.ConfigPath, snap.DataDir),
			GatewayStatus:     gwStatus,
			GatewayDemo:       b.GatewayDemo,
			GatewayCheckedAt:  checkedAt,
			GatewayStatusNote: gwNote,
		}
		for _, tb := range b.SelectedTools {
			if !isContractPinnedCurrent(tb.ContractSHA256, tb.ContractVersion, tb.RequiresReconfirm) {
				bs.DriftedTools = append(bs.DriftedTools, tb.Name)
			}
		}
		for _, name := range b.PassthroughTools {
			pb := findPassthroughBinding(b, name)
			if pb == nil || !isContractPinnedCurrent(pb.ContractSHA256, pb.ContractVersion, pb.RequiresReconfirm) {
				if !slices.Contains(bs.DriftedTools, name) {
					bs.DriftedTools = append(bs.DriftedTools, name)
				}
			}
		}
		if len(bs.DriftedTools) > 0 {
			bs.Issues = append(bs.Issues, "tool contract drift or legacy contract detected; re-confirmation required")
		}
		raw, exists, err := readSafeConfigFile(b.ConfigPath)
		if err != nil {
			bs.Issues = append(bs.Issues, err.Error())
			out = append(out, bs)
			continue
		}
		bs.ConfigPresent = exists
		if !exists {
			bs.Issues = append(bs.Issues, "client configuration file is missing")
			out = append(out, bs)
			continue
		}
		servers, err := parseClientServers(b.Client, b.ConfigPath, raw)
		if err != nil {
			bs.Issues = append(bs.Issues, err.Error())
			out = append(out, bs)
			continue
		}
		found := false
		for _, s := range servers {
			if s.ServerName == b.ServerName {
				found = true
				if b.ManagedEntryHash == "" || entryDigest(s.rawEntry) == b.ManagedEntryHash {
					bs.EntryMatchesHash = true
				} else {
					bs.Issues = append(bs.Issues, "managed client entry was edited outside Action Firewall")
				}
				break
			}
		}
		if !found {
			bs.Issues = append(bs.Issues, "managed server entry missing from client config")
		}
		if slices.ContainsFunc(b.SelectedTools, func(t local.MCPToolBinding) bool { return t.Mode == local.MCPModeControlled }) &&
			b.GatewayURL == "" && !b.GatewayDemo {
			bs.Issues = append(bs.Issues, "controlled tool has no configured Action Firewall gateway")
		}
		out = append(out, bs)
	}
	return out, nil
}
