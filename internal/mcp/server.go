// Package mcp adapts the generic firewall orchestrator to the official MCP Go
// SDK. Tools are registered dynamically from configured ActionDefinitions; no
// business tool name or parameter schema is hard-coded here.
package mcp

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"time"

	"github.com/ZhangX-Byte/action-firewall/internal/envelope"
	"github.com/ZhangX-Byte/action-firewall/internal/firewall"
	"github.com/ZhangX-Byte/action-firewall/internal/identity"
	"github.com/ZhangX-Byte/action-firewall/internal/ports"
	"github.com/ZhangX-Byte/action-firewall/internal/redact"
	"github.com/ZhangX-Byte/action-firewall/internal/staging"
	"github.com/modelcontextprotocol/go-sdk/jsonrpc"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

type Options struct {
	Service        *firewall.Service
	Authenticator  identity.Authenticator
	DefaultBinding *identity.Binding
	Name           string
	Version        string
}

// HTTPOptions configures the Streamable HTTP MCP adapter. Unlike in-process or
// stdio servers, HTTP mode strictly requires an Authenticator and deliberately
// provides no DefaultBinding fallback.
type HTTPOptions struct {
	Service       *firewall.Service
	Authenticator identity.Authenticator
	Name          string
	Version       string
	Streamable    *mcp.StreamableHTTPOptions
}

// RequestIdentity is an immutable, unforgeable per-HTTP-request identity
// attached only after transport-layer token authentication succeeds.
type RequestIdentity struct {
	binding identity.Binding
}

func (r RequestIdentity) Binding() identity.Binding { return r.binding.Clone() }

type requestIdentityKey struct{}

func withRequestIdentity(ctx context.Context, b identity.Binding) context.Context {
	cloned := b.Clone()
	ctx = identity.WithBinding(ctx, cloned)
	return context.WithValue(ctx, requestIdentityKey{}, RequestIdentity{binding: cloned})
}

func requestIdentityFromContext(ctx context.Context) (RequestIdentity, bool) {
	ri, ok := ctx.Value(requestIdentityKey{}).(RequestIdentity)
	return ri, ok
}

// ToolInput is the model-facing MCP input envelope. Trusted identity fields
// (tenant, actor, subject, agent, nonce, idempotency_key, action_id) are absent
// and rejected by additionalProperties: false.
type ToolInput struct {
	TargetID      string          `json:"target_id"`
	Arguments     json.RawMessage `json:"arguments"`
	EvidenceRefs  []string        `json:"evidence_refs,omitempty"`
	IntentSummary string          `json:"intent_summary,omitempty"`
}

// ToolOutput is returned immediately to the MCP client, including for
// asynchronous PENDING_APPROVAL outcomes.
type ToolOutput struct {
	Status          string         `json:"status"`
	ActionID        string         `json:"action_id"`
	IdempotencyKey  string         `json:"idempotency_key"`
	Decision        string         `json:"decision"`
	Reason          string         `json:"reason_code,omitempty"`
	ApprovalRoutes  []string       `json:"approval_routes,omitempty"`
	ExpiresAt       string         `json:"expires_at,omitempty"`
	Message         string         `json:"message,omitempty"`
	ShadowMode      bool           `json:"shadow_mode"`
	Executed        bool           `json:"executed"`
	ExecutionResult map[string]any `json:"execution_result,omitempty"`
	Replayed        bool           `json:"replayed"`
}

// NewServer constructs an MCP server that exposes every action registered on
// opts.Service.
func NewServer(opts Options) (*mcp.Server, error) {
	if opts.Service == nil {
		return nil, errors.New("firewall service is required")
	}
	defs := opts.Service.Definitions()
	if len(defs) == 0 {
		return nil, errors.New("at least one action definition must be registered")
	}
	if opts.DefaultBinding != nil {
		if err := opts.DefaultBinding.Validate(); err != nil {
			return nil, fmt.Errorf("invalid default identity binding: %w", err)
		}
	}
	if opts.Authenticator == nil && opts.DefaultBinding == nil {
		// Allowed when callers inject identity.WithBinding in transport middleware.
	}
	name := opts.Name
	if name == "" {
		name = "action-firewall"
	}
	version := opts.Version
	if version == "" {
		version = "dev"
	}
	server := mcp.NewServer(&mcp.Implementation{Name: name, Version: version}, nil)
	registerTools(server, opts.Service, defs, func(ctx context.Context, extra *mcp.RequestExtra) (identity.Binding, error) {
		return resolveBinding(ctx, extra, opts)
	})
	return server, nil
}

// NewStreamableHTTPHandler wraps the official SDK's
// mcp.NewStreamableHTTPHandler with strict per-request bearer/API-key
// authentication. In getServer(*http.Request), the server instance is bound to
// that HTTP request's authenticated RequestIdentity and never falls back to a
// global or default tenant/actor.
func NewStreamableHTTPHandler(opts HTTPOptions) (http.Handler, error) {
	if opts.Service == nil {
		return nil, errors.New("firewall service is required")
	}
	defs := opts.Service.Definitions()
	if len(defs) == 0 {
		return nil, errors.New("at least one action definition must be registered")
	}
	if opts.Authenticator == nil {
		return nil, errors.New("HTTP MCP handler requires an Authenticator")
	}
	name := opts.Name
	if name == "" {
		name = "action-firewall"
	}
	version := opts.Version
	if version == "" {
		version = "dev"
	}
	var streamOpts mcp.StreamableHTTPOptions
	if opts.Streamable != nil {
		streamOpts = *opts.Streamable
	} else {
		streamOpts.Stateless = true
	}

	getServer := func(r *http.Request) *mcp.Server {
		if r == nil {
			return nil
		}
		reqID, ok := requestIdentityFromContext(r.Context())
		if !ok {
			b, err := authenticateHTTPRequest(r, opts.Authenticator)
			if err != nil {
				return nil
			}
			reqID = RequestIdentity{binding: b.Clone()}
		}
		pinned := reqID.Binding()
		if err := pinned.Validate(); err != nil {
			return nil
		}
		server := mcp.NewServer(&mcp.Implementation{Name: name, Version: version}, nil)
		registerTools(server, opts.Service, opts.Service.DefinitionsFor(pinned), func(ctx context.Context, _ *mcp.RequestExtra) (identity.Binding, error) {
			// Enforce request-scoped identity; reject any cross-principal
			// session reuse in stateful HTTP mode and never consult a
			// default binding.
			if current, ok := requestIdentityFromContext(ctx); ok {
				cb := current.Binding()
				if cb.TenantID != pinned.TenantID || cb.Actor.ID != pinned.Actor.ID || cb.Actor.Type != pinned.Actor.Type {
					return identity.Binding{}, identity.ErrUnauthenticated
				}
				return cb, nil
			}
			return pinned.Clone(), nil
		})
		return server
	}

	streamHandler := mcp.NewStreamableHTTPHandler(getServer, &streamOpts)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		binding, err := authenticateHTTPRequest(r, opts.Authenticator)
		if err != nil {
			w.Header().Set("WWW-Authenticate", `Bearer realm="action-firewall"`)
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		streamHandler.ServeHTTP(w, r.WithContext(withRequestIdentity(r.Context(), binding)))
	}), nil
}

func authenticateHTTPRequest(r *http.Request, auth identity.Authenticator) (identity.Binding, error) {
	if r == nil || auth == nil {
		return identity.Binding{}, identity.ErrUnauthenticated
	}
	cred := r.Header.Get("Authorization")
	if cred == "" {
		cred = r.Header.Get("X-API-Key")
	}
	if cred == "" {
		return identity.Binding{}, identity.ErrUnauthenticated
	}
	b, err := auth.Authenticate(r.Context(), cred)
	if err != nil {
		return identity.Binding{}, err
	}
	if err := b.Validate(); err != nil {
		return identity.Binding{}, err
	}
	return b.Clone(), nil
}

type binder func(context.Context, *mcp.RequestExtra) (identity.Binding, error)

func registerTools(server *mcp.Server, svc *firewall.Service, defs []envelope.ActionDefinition, bind binder) {
	for _, def := range defs {
		registerTool(server, svc, def, bind)
	}
	registerStatusTool(server, svc, bind)
	server.AddReceivingMiddleware(restrictTools(svc, bind))
}

// restrictTools shows each caller the tools they may use (ADR 0001 section 10). A
// tool of somebody else gets the answer of the SDK for one that does not exist. The
// status tool is for everybody. Without an identity only tools without an access list
// are visible, and calling them fails as unauthorized.
func restrictTools(svc *firewall.Service, bind binder) mcp.Middleware {
	return func(next mcp.MethodHandler) mcp.MethodHandler {
		return func(ctx context.Context, method string, req mcp.Request) (mcp.Result, error) {
			caller := func() identity.Binding {
				binding, err := bind(ctx, req.GetExtra())
				if err != nil {
					return identity.Binding{}
				}
				if binding.TraceID == "" {
					binding.TraceID = firewall.NewTraceID()
				}
				return binding
			}
			if call, ok := req.(*mcp.CallToolRequest); ok && call.Params != nil && call.Params.Name != firewall.StatusToolName {
				if _, err := svc.Authorize(ctx, caller(), call.Params.Name, ""); err != nil {
					return nil, &jsonrpc.Error{Code: jsonrpc.CodeInvalidParams, Message: fmt.Sprintf("unknown tool %q", call.Params.Name)}
				}
			}
			result, err := next(ctx, method, req)
			if list, ok := result.(*mcp.ListToolsResult); ok && err == nil {
				usable := map[string]bool{firewall.StatusToolName: true}
				for _, def := range svc.DefinitionsFor(caller()) {
					usable[def.Tool.Name] = true
				}
				list.Tools = slices.DeleteFunc(slices.Clone(list.Tools), func(t *mcp.Tool) bool { return !usable[t.Name] })
			}
			return result, err
		}
	}
}

type statusInput struct {
	ActionID string `json:"action_id" jsonschema:"the action_id that the submission returned"`
}

// registerStatusTool lets an agent follow an action that was still running or
// waiting for approval when it was submitted. It sees what GET /v2/actions/{id}
// shows.
func registerStatusTool(server *mcp.Server, svc *firewall.Service, bind binder) {
	mcp.AddTool(server, &mcp.Tool{
		Name: firewall.StatusToolName,
		Description: "Returns the current state of an action you submitted earlier. Use it instead of submitting the action again. " +
			"The state is final when terminal is true.",
		Annotations: &mcp.ToolAnnotations{ReadOnlyHint: true},
	}, func(ctx context.Context, req *mcp.CallToolRequest, in statusInput) (*mcp.CallToolResult, firewall.ActionStatus, error) {
		none := firewall.ActionStatus{}
		binding, err := bind(ctx, req.Extra)
		if err != nil {
			return nil, none, toolError(map[string]string{"error": "unauthorized"})
		}
		sub, err := svc.Status(ctx, binding, in.ActionID)
		if errors.Is(err, ports.ErrNotFound) {
			return nil, none, toolError(map[string]string{"error": "not_found"})
		}
		if err != nil {
			return nil, none, submitError(firewall.StatusToolName, firewall.NewTraceID(), err)
		}
		return nil, sub.Status(), nil
	})
}

func registerTool(server *mcp.Server, svc *firewall.Service, def envelope.ActionDefinition, bind binder) {
	desc := def.Description
	if desc == "" {
		desc = fmt.Sprintf("Policy-controlled execution of %s (%s)", def.Tool.Name, def.TargetType)
	}
	mcp.AddTool(server, &mcp.Tool{
		Name:        def.Tool.Name,
		Description: desc,
		InputSchema: buildInputSchema(def),
	}, func(ctx context.Context, req *mcp.CallToolRequest, in ToolInput) (*mcp.CallToolResult, ToolOutput, error) {
		binding, err := bind(ctx, req.Extra)
		if err != nil {
			return nil, ToolOutput{}, toolError(map[string]string{"error": "unauthorized"})
		}
		if binding.TraceID == "" {
			binding.TraceID = firewall.NewTraceID()
		}
		sub, err := svc.Submit(ctx, firewall.SubmitRequest{
			Binding: binding,
			Action: envelope.UntrustedAction{
				Tool:          def.Tool,
				Target:        envelope.TargetRef{Type: def.TargetType, ID: in.TargetID},
				Arguments:     in.Arguments,
				EvidenceRefs:  in.EvidenceRefs,
				IntentSummary: redact.Text(in.IntentSummary),
			},
		})
		if err != nil {
			return nil, ToolOutput{}, submitError(def.Tool.Name, binding.TraceID, err)
		}
		out := ToolOutput{
			Status:         string(sub.Intent.State),
			ActionID:       sub.ActionID,
			IdempotencyKey: sub.IdempotencyKey,
			Decision:       string(sub.Evaluation.Decision),
			Reason:         redact.Text(sub.Evaluation.Reason),
			ApprovalRoutes: sub.Evaluation.ApprovalRoutes,
			Message:        sub.Message,
			ShadowMode:     sub.ShadowMode,
			Executed:       sub.Executed,
			Replayed:       sub.Replayed,
		}
		if sub.Intent.State == staging.PendingApproval {
			out.ExpiresAt = sub.Intent.ExpiresAt.UTC().Format(time.RFC3339)
		}
		if len(sub.ExecutionResult) > 0 {
			_ = json.Unmarshal(redact.JSON(sub.ExecutionResult), &out.ExecutionResult)
		}
		return nil, out, nil
	})
}

// submitError answers with the codes of the REST endpoint. The cause of an
// internal failure is only logged.
func submitError(tool, traceID string, err error) error {
	kind, code := firewall.ClassifySubmitError(err)
	body := map[string]string{"error": code}
	if kind == firewall.ErrorInternal {
		firewall.LogInternalError("mcp "+tool, traceID, err)
		body["trace_id"] = traceID
	}
	return toolError(body)
}

// toolError carries a JSON body as text: the SDK turns a handler error into a
// tool result with isError set and the error text as its content.
func toolError(body map[string]string) error {
	text, _ := json.Marshal(body)
	return errors.New(string(text))
}

func resolveBinding(ctx context.Context, extra *mcp.RequestExtra, opts Options) (identity.Binding, error) {
	if b, ok := identity.FromContext(ctx); ok {
		return b, b.Validate()
	}
	if opts.Authenticator != nil && extra != nil && extra.Header != nil {
		cred := extra.Header.Get("Authorization")
		if cred == "" {
			cred = extra.Header.Get("X-API-Key")
		}
		if cred != "" {
			return opts.Authenticator.Authenticate(ctx, cred)
		}
		return identity.Binding{}, identity.ErrUnauthenticated
	}
	if opts.DefaultBinding != nil {
		return *opts.DefaultBinding, nil
	}
	return identity.Binding{}, identity.ErrUnauthenticated
}

func buildInputSchema(def envelope.ActionDefinition) map[string]any {
	argProps := make(map[string]any, len(def.Arguments.Properties))
	for name, field := range def.Arguments.Properties {
		prop := map[string]any{"type": field.Type}
		if field.MaxLength > 0 {
			prop["maxLength"] = field.MaxLength
		}
		if len(field.Enum) > 0 {
			prop["enum"] = field.Enum
		}
		if field.Minimum != nil {
			prop["minimum"] = *field.Minimum
		}
		if field.Maximum != nil {
			prop["maximum"] = *field.Maximum
		}
		argProps[name] = prop
	}
	argSchema := map[string]any{
		"type":                 "object",
		"additionalProperties": false,
		"properties":           argProps,
	}
	if len(def.Arguments.Required) > 0 {
		argSchema["required"] = def.Arguments.Required
	}
	return map[string]any{
		"type":                 "object",
		"additionalProperties": false,
		"required":             []string{"target_id", "arguments"},
		"properties": map[string]any{
			"target_id": map[string]any{
				"type":      "string",
				"minLength": 1,
				"maxLength": 128,
			},
			"arguments": argSchema,
			"evidence_refs": map[string]any{
				"type":     "array",
				"maxItems": envelope.MaxEvidenceRefs,
				"items": map[string]any{
					"type":      "string",
					"minLength": 1,
					"maxLength": 128,
				},
			},
			"intent_summary": map[string]any{
				"type":      "string",
				"maxLength": envelope.MaxSummaryBytes,
			},
		},
	}
}
