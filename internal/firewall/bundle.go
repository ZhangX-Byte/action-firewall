package firewall

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/ZhangX-Byte/action-firewall/internal/audit"
	"github.com/ZhangX-Byte/action-firewall/internal/bundle"
	"github.com/ZhangX-Byte/action-firewall/internal/envelope"
	"github.com/ZhangX-Byte/action-firewall/internal/executor"
	"github.com/ZhangX-Byte/action-firewall/internal/facts"
	"github.com/ZhangX-Byte/action-firewall/internal/identity"
	"github.com/ZhangX-Byte/action-firewall/internal/inspect"
	"github.com/ZhangX-Byte/action-firewall/internal/keys"
	"github.com/ZhangX-Byte/action-firewall/internal/policy"
	"github.com/ZhangX-Byte/action-firewall/internal/ports"
	"github.com/ZhangX-Byte/action-firewall/internal/staging"
)

// RegisterBundle registers the tool of a bundle (ADR 0001 section 10). provider may
// be nil if the definition requests no facts.
//
// A tool is open to everybody exactly if it was registered with RegisterAction. Only
// this function sets ActionRegistration.bundle, and the access list of a bundle that
// names nobody permits nobody, so a forgotten list never opens a tool.
//
// credentials are the keys of Bundle.Executor.SecretEnv, and nil without it. They must
// not be those of anything else: every downstream that checks credentials knows them.
func (s *Service) RegisterBundle(b bundle.Bundle, provider facts.Provider, exec executor.Executor, credentials *keys.Ring) error {
	if b.Engine == nil {
		return errors.New("a bundle needs a compiled policy engine")
	}
	name := b.Engine.Definition().Tool.Name
	if exec == nil {
		return fmt.Errorf("tool %q: a bundle needs an executor", name)
	}
	if _, exists := s.tools.get(name); exists {
		return fmt.Errorf("tool %q is registered already", name)
	}
	if (credentials != nil) != (b.Executor.SecretEnv != "") {
		return fmt.Errorf("tool %q: a credential secret of its own belongs to executor.secret_env", name)
	}
	for _, global := range []*keys.Ring{s.idempotency, s.approvals, s.credentials, s.webhooks} {
		if credentials.Shares(global) {
			return fmt.Errorf("tool %q: %s has the value of a secret of the gateway", name, b.Executor.SecretEnv)
		}
	}
	reg := ActionRegistration{
		Engine: b.Engine, Watches: b.Watches,
		Facts: provider, Executor: exec,
		PolicyPath: b.PolicyPath, PolicyYAML: b.PolicyYAML,
		WatchesPath: b.WatchesPath, WatchesYAML: b.WatchesYAML,
		DistinctApprovers: b.Approval.DistinctApprovers, bundle: &b, credentials: credentials,
	}
	if err := CheckTiming(s.timeoutOf(reg), s.credentialTTL, s.executionWindow, 0); err != nil {
		return fmt.Errorf("tool %q: %w", name, err)
	}
	if after := b.Escalation.After; after > 0 && after >= s.approvalTTL(reg) {
		return fmt.Errorf("tool %q: approval.escalate_after %s must be shorter than the approval TTL of %s", name, after, s.approvalTTL(reg))
	}
	if err := s.ValidateNotifyChannels(b.Escalation.Notify); err != nil {
		return fmt.Errorf("tool %q: approval.escalate_notify: %w", name, err)
	}
	return s.RegisterAction(reg)
}

// WorkspaceScoped reports whether policy authors can bind individual identities
// without also changing the permissions of another tenant.
func (r ActionRegistration) WorkspaceScoped() bool {
	return r.bundle != nil && r.bundle.Access.SingleTenant()
}

// Bundle returns what the tool was registered with; ok is false if it has no bundle.
func (r ActionRegistration) Bundle() (b bundle.Bundle, ok bool) {
	if r.bundle == nil {
		return bundle.Bundle{}, false
	}
	return *r.bundle, true
}

// permits tells whether a caller may use the tool: the agent if there is one, else
// the actor.
func (r ActionRegistration) permits(tenantID string, agent *envelope.Principal, actor envelope.Principal) bool {
	if r.bundle == nil {
		return true
	}
	caller := actor.ID
	if agent != nil {
		caller = agent.ID
	}
	return r.bundle.Access.Permits(tenantID, caller)
}

// forbidsOwnApproval holds for every route, whatever the policy says.
func (r ActionRegistration) forbidsOwnApproval() bool {
	return r.bundle != nil && !r.bundle.Approval.AllowSelfApproval
}

// restrict adds to an evaluation what the bundle demands of its reviewers.
func (r ActionRegistration) restrict(eval policy.Result) policy.Result {
	if !r.forbidsOwnApproval() || len(eval.ApprovalRoutes) == 0 {
		return eval
	}
	eval.SelfApprovalDisallowed = map[string]bool{}
	for _, route := range eval.ApprovalRoutes {
		eval.SelfApprovalDisallowed[route] = true
	}
	return eval
}

// timeoutOf bounds one downstream call of a tool.
func (s *Service) timeoutOf(reg ActionRegistration) time.Duration {
	if reg.bundle == nil {
		return s.executionTimeout
	}
	return cmp.Or(reg.bundle.Executor.Timeout, s.executionTimeout)
}

// credentialsOf signs for the downstream of a tool.
func (s *Service) credentialsOf(reg ActionRegistration) *keys.Ring {
	return cmp.Or(reg.credentials, s.credentials)
}

// longestTimeout holds for every tool, also for one that is not registered any more.
func (s *Service) longestTimeout() time.Duration {
	longest := s.executionTimeout
	for _, reg := range s.tools.all() {
		longest = max(longest, s.timeoutOf(reg))
	}
	return longest
}

func (s *Service) factMaxAgeOf(reg ActionRegistration) time.Duration {
	if reg.bundle == nil || reg.bundle.Facts == nil {
		return s.factMaxAge
	}
	return reg.bundle.Facts.MaxAge
}

// ---------------------------------------------------------------------------
// Access

// Authorize returns the registration of a tool that the caller may use. Otherwise the
// error is ErrUnknownTool, whether the tool exists or not: only the audit log, in the
// chain of actionID, tells the difference.
func (s *Service) Authorize(ctx context.Context, b identity.Binding, tool, actionID string) (ActionRegistration, error) {
	reg, known := s.tools.get(tool)
	if known && reg.permits(b.TenantID, b.Agent, b.Actor) {
		return reg, nil
	}
	if known && b.Validate() == nil {
		if actionID == "" {
			actionID, _ = identity.RandomID("act_")
		}
		s.note(ctx, audit.Event{
			OccurredAt: s.clock(), EventType: "action.access_denied", TenantID: b.TenantID, ActionID: actionID,
			ActorID: b.Actor.ID, SubjectID: principalID(b.Subject), AgentID: principalID(b.Agent), TraceID: b.TraceID,
			Tool: tool, Decision: string(policy.Deny), Reason: "ACCESS_DENIED", PolicyVersion: reg.Engine.Version(),
		})
	}
	return ActionRegistration{}, fmt.Errorf("%w: %q", ErrUnknownTool, tool)
}

// DefinitionsFor returns the tools that a caller may use, in the order of their
// registration. Somebody without an identity gets those that are open to everybody.
func (s *Service) DefinitionsFor(b identity.Binding) []envelope.ActionDefinition {
	out := []envelope.ActionDefinition{}
	for _, reg := range s.tools.all() {
		if reg.permits(b.TenantID, b.Agent, b.Actor) {
			d := reg.Engine.Definition()
			if label, _ := reg.GateLabel(); label != "" {
				d.Description = label + " · " + d.Description
			}
			out = append(out, d)
		}
	}
	return out
}

// VisibleTo returns the tools that somebody in the tenant could use. A tenant must
// not learn about the bundles of another one.
func (s *Service) VisibleTo(tenantID string) []ActionRegistration {
	var out []ActionRegistration
	for _, reg := range s.tools.all() {
		if reg.bundle == nil || reg.bundle.Access.PermitsTenant(tenantID) {
			out = append(out, reg)
		}
	}
	return out
}

// ---------------------------------------------------------------------------
// Limits

// reservations is what an action submitted at now asks of the limits of its tool.
func reservations(reg ActionRegistration, env envelope.ActionEnvelope, args map[string]any, now time.Time) ([]staging.LimitReservation, error) {
	var out []staging.LimitReservation
	for _, l := range reg.Engine.Limits() {
		r, err := l.Reservation(env, args, now)
		switch {
		case errors.Is(err, staging.ErrSubjectRequired):
			return nil, &InvalidActionError{Code: "subject_required", Err: err}
		case errors.Is(err, staging.ErrUnusablePrincipal):
			return nil, &InvalidActionError{Code: "unusable_identity", Err: err}
		case err != nil:
			return nil, err
		}
		out = append(out, r)
	}
	return out, nil
}

// LimitUse is what one action takes from one limit.
type LimitUse struct {
	Name        string            `json:"name"`
	Dimension   staging.Dimension `json:"dimension"`
	Window      staging.Window    `json:"window"`
	Principal   string            `json:"principal"`
	WindowStart time.Time         `json:"window_start"`
	Amount      int64             `json:"amount"`
	// Before is the sum that the policy was told, without this action.
	Before int64 `json:"before"`
	// State is released for an action that was refused: it holds nothing.
	State staging.ReservationStatus `json:"state"`
}

// limitUses describes reservations for the audit log. after is the action once the
// event has happened. It is a list and no map, because the names are free and a key
// such as "tokens" would be redacted.
func limitUses(reg ActionRegistration, reserved []staging.LimitReservation, after staging.Intent) []LimitUse {
	limits := reg.Engine.Limits()
	out := make([]LimitUse, 0, len(reserved))
	for _, r := range reserved {
		use := LimitUse{Name: r.Name, Principal: r.Principal, WindowStart: r.WindowStart, Amount: r.Amount, Before: r.Before,
			State: staging.ReservationOf(after.State, after.FailureClass)}
		for _, l := range limits {
			if l.Name == r.Name && l.Spec() == r.Spec {
				use.Dimension, use.Window = l.Dimension, l.Window
			}
		}
		out = append(out, use)
	}
	return out
}

// explain adds to the details of an evaluation what its rules were told beyond facts
// and counters. A tool without limits and inspection gets no new fields.
func explain(details map[string]any, reg ActionRegistration, reserved []staging.LimitReservation, eval policy.Result, after staging.Intent) {
	if len(reserved) > 0 {
		details["limits"] = limitUses(reg, reserved, after)
	}
	if eval.Inspection != nil {
		details["inspection"] = eval.Inspection
	}
}

// Explanation is what the rules were told about an action beyond facts and counters.
type Explanation struct {
	Limits     []LimitUse
	Inspection *inspect.Report
}

// Explain reads it from the audit log: the row keeps the evaluation only until the
// answer of the downstream replaces it, and nothing about the limits of an action
// that was refused.
func (s *Service) Explain(ctx context.Context, it staging.Intent) (Explanation, error) {
	reg, known := s.tools.get(it.ToolName)
	if known && len(reg.Engine.Limits()) == 0 && reg.Engine.Inspector() == nil && len(ports.UsageKeysOf(it)) == 0 {
		return Explanation{}, nil
	}
	chain, err := s.store.AuditChain(ctx, it.TenantID, it.ActionID, 0, ports.MaxBatch)
	if err != nil {
		return Explanation{}, err
	}
	var out Explanation
	for _, row := range chain {
		var ev struct {
			Details struct {
				Limits     []LimitUse      `json:"limits"`
				Inspection *inspect.Report `json:"inspection"`
			} `json:"details"`
		}
		if json.Unmarshal(row.Payload, &ev) != nil {
			continue // the timeline tells that the chain is broken
		}
		if ev.Details.Limits != nil {
			out.Limits = ev.Details.Limits
		}
		if ev.Details.Inspection != nil {
			out.Inspection = ev.Details.Inspection
		}
	}
	for i := range out.Limits {
		out.Limits[i].State = staging.ReservationOf(it.State, it.FailureClass)
	}
	return out, nil
}
