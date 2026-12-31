package firewall

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"github.com/ZhangX-Byte/action-firewall/internal/audit"
	"github.com/ZhangX-Byte/action-firewall/internal/identity"
	"github.com/ZhangX-Byte/action-firewall/internal/policy"
	"github.com/ZhangX-Byte/action-firewall/internal/ports"
	"github.com/ZhangX-Byte/action-firewall/internal/redact"
	"github.com/ZhangX-Byte/action-firewall/internal/release"
)

// What people do with policy releases (ADR 0001 section 11). The caller checks that they
// are policy admins. The rules are in package release; this file adds what only a
// process knows: what is deployed, and which policy is active.

// PolicyTextError means that a policy text does not compile here.
type PolicyTextError struct{ Err error }

func (e *PolicyTextError) Error() string { return "the policy does not compile: " + e.Err.Error() }
func (e *PolicyTextError) Unwrap() error { return e.Err }

// ErrValidationRunning means that this process replays actions for somebody else.
var ErrValidationRunning = errors.New("another validation is running")

const replayPage = 100

// PolicyAdmin is who changes a release. The tenant is for the audit log only: a policy
// is valid for all of them.
type PolicyAdmin struct{ ID, TenantID string }

// ReleaseStep is a change of a release in the revision that the admin has seen.
type ReleaseStep struct {
	Tool, ReleaseID string
	Revision        uint64
	By              PolicyAdmin
	Reason          string
	// Acknowledged is for approvals, see release.Change.
	Acknowledged string
}

func (s *Service) deployed(ctx context.Context, tool string) (ActionRegistration, error) {
	reg, known, err := s.fresh(ctx, tool)
	if !known {
		return reg, fmt.Errorf("%w: %q", ErrUnknownTool, tool)
	}
	return reg, err
}

// audited describes a change in the chain of the tool.
func (s *Service) audited(eventType string, by PolicyAdmin, now time.Time, written *[]audit.Event, more func(ports.PolicyChange) map[string]any) ports.PolicyAuditFunc {
	return func(c ports.PolicyChange) ([]audit.Event, error) {
		details := map[string]any{"seq": c.Head.Seq, "admin_tenant": by.TenantID}
		if more != nil {
			for k, v := range more(c) {
				details[k] = v
			}
		}
		ev := policyEvent(eventType, c.Head.ToolName, by.ID, now, details)
		if r := c.Release; r != nil {
			ev.PolicyVersion, ev.State = r.PolicyVersion, string(r.State)
			details["release_id"], details["revision"] = r.ID, r.Revision
			if r.ReportHash != "" {
				details["report_hash"] = r.ReportHash
			}
		}
		*written = []audit.Event{ev}
		return *written, nil
	}
}

// CreateRelease stores a policy text as DRAFT. It has to compile already.
func (s *Service) CreateRelease(ctx context.Context, tool, text string, by PolicyAdmin) (release.Release, error) {
	return s.CreateReviewedDraft(ctx, tool, text, by, nil)
}

// CreateReviewedDraft binds a preview to both the active document and the
// activation sequence (even if a rollback restored the same document).
func (s *Service) CreateReviewedDraft(ctx context.Context, tool, text string, by PolicyAdmin, expected *release.Head) (release.Release, error) {
	return s.createDraft(ctx, tool, text, by, expected, "")
}

// HandoffID identifies the target change, not a local machine or event. Two
// independent previews of the same import contend on the release primary key.
func HandoffID(tenant string, reg ActionRegistration, text string) string {
	b, _ := json.Marshal([]any{"handoff/v1", tenant, reg.Engine.Definition().Tool.Name, reg.WorkspaceScoped(),
		reg.Policy().Seq, reg.Engine.Version(), text})
	sum := sha256.Sum256(b)
	return fmt.Sprintf("rel_h_%x", sum[:16])
}

func (s *Service) CreateHandoffDraft(ctx context.Context, tool, text string, by PolicyAdmin, expected *release.Head, id string) (release.Release, error) {
	if expected == nil || id == "" {
		return release.Release{}, ports.ErrInvalidInput
	}
	return s.createDraft(ctx, tool, text, by, expected, id)
}

func (s *Service) createDraft(ctx context.Context, tool, text string, by PolicyAdmin, expected *release.Head, handoff string) (release.Release, error) {
	reg, err := s.deployed(ctx, tool)
	if err != nil && !errors.Is(err, ErrPolicyUnavailable) { // a new release may be the way out
		return release.Release{}, err
	}
	if expected != nil && (err != nil || expected.Seq != reg.Policy().Seq || expected.Current != reg.Engine.Version()) {
		return release.Release{}, &ports.PolicyMovedError{ToolName: tool, Seq: reg.Policy().Seq}
	}
	engine, err := s.draft(reg, text)
	if err != nil {
		return release.Release{}, &PolicyTextError{err}
	}
	if engine.HasMemberSteps() && !reg.bundle.Access.PermitsTenant(by.TenantID) {
		return release.Release{}, &PolicyTextError{errors.New("invalid approval workspace")}
	}
	id := handoff
	var details func(ports.PolicyChange) map[string]any
	if handoff != "" {
		if handoff != HandoffID(by.TenantID, reg, text) {
			return release.Release{}, &ports.PolicyMovedError{ToolName: tool, Seq: reg.Policy().Seq}
		}
		details = func(ports.PolicyChange) map[string]any {
			return map[string]any{"source": "handoff", "workspace_scoped": reg.WorkspaceScoped()}
		}
	} else {
		id, err = identity.RandomID("rel_")
		if err != nil {
			return release.Release{}, err
		}
	}
	now := s.clock()
	var events []audit.Event
	r, err := s.store.CreateRelease(ctx, ports.CreateReleaseInput{ExpectedHead: expected, ToolName: tool, ReleaseID: id, Policy: text, Author: by.ID, Now: now,
		Audit: s.audited("policy.release_created", by, now, &events, details)})
	if err == nil {
		s.mirror(events...)
	}
	return r, err
}

// ValidateRelease replays stored actions of the tool under the release and under the
// active policy, and stores the report.
func (s *Service) ValidateRelease(ctx context.Context, step ReleaseStep) (release.Release, error) {
	reg, err := s.deployed(ctx, step.Tool)
	if err != nil {
		return release.Release{}, err
	}
	r, err := s.seen(ctx, step)
	if err != nil {
		return r, err
	}
	if _, err := release.Next(r.State, release.Validate); err != nil {
		return r, err
	}
	candidate, err := s.draft(reg, r.Policy)
	if err != nil {
		return r, &PolicyTextError{err}
	}
	// Interactive previews must never take this privileged validation slot.
	select {
	case s.validating <- struct{}{}:
		defer func() { <-s.validating }()
	default:
		return r, ErrValidationRunning
	}
	report, err := s.replayUnder(ctx, step.Tool, "", reg.Engine, candidate, s.replayBudget, release.MaxRecent)
	if err != nil {
		return r, err
	}
	return s.changeRelease(ctx, step, release.Change{Do: release.Validate, Report: report}, "policy.validated", func(ports.PolicyChange) map[string]any {
		return map[string]any{"replayed": report.Replayed, "loosened": report.Loosened.Total, "tightened": report.Tightened.Total,
			"active_version": report.ActiveVersion, "findings": report.Findings()}
	})
}

// seen returns a release if it is still in the revision that somebody has seen.
func (s *Service) seen(ctx context.Context, step ReleaseStep) (release.Release, error) {
	r, err := s.store.GetRelease(ctx, step.Tool, step.ReleaseID)
	if err == nil && r.Revision != step.Revision {
		err = &ports.ReleaseConflictError{Current: r.State, Revision: r.Revision}
	}
	return r, err
}

// PreviewImpact is read-only and never evaluates another tenant's samples.
// Full release validation remains a separate, privileged operation.
func (s *Service) PreviewImpact(ctx context.Context, tenant string, reg ActionRegistration, candidate *policy.Engine) (*release.Report, error) {
	if tenant == "" {
		return nil, ports.ErrInvalidInput
	}
	rep, err := s.replayUnder(ctx, reg.Engine.Definition().Tool.Name, tenant, reg.Engine, candidate, 4*time.Second, 500)
	if err == nil {
		rep.At = s.clock().UTC()
	}
	return rep, err
}

func (s *Service) replayUnder(ctx context.Context, tool, tenant string, active, candidate *policy.Engine, budget time.Duration, limit int) (*release.Report, error) {
	v, err := policy.NewValidation(active, candidate)
	if err != nil {
		return nil, err
	}
	limited, cancel := context.WithTimeout(ctx, budget)
	defer cancel()
	// timeUp tells the end of the budget from the end of the request.
	timeUp := func() bool { return ctx.Err() == nil && limited.Err() != nil }
	recent, err := s.store.RecentDecisions(limited, ports.RecentFilter{TenantID: tenant, ToolName: tool, Since: s.clock().Add(-release.ReplayWindow), Limit: limit})
	if err != nil && !timeUp() {
		return nil, err
	}
	former := make([]string, len(recent))
	for i, d := range recent {
		if tenant != "" && d.TenantID != tenant {
			return nil, ports.ErrInvalidInput
		}
		former[i] = d.Decision
		v.Found(d.Decision, 1)
	}
	chosen := release.Sample(former)
	for len(chosen) > 0 && !timeUp() {
		page := chosen[:min(replayPage, len(chosen))]
		ids := make([]ports.IntentID, len(page))
		for i, at := range page {
			ids[i] = recent[at].IntentID
		}
		rows, err := s.store.GetIntents(limited, ids)
		if err != nil && timeUp() {
			break
		}
		if err == nil {
			err = v.Replay(limited, rows)
		}
		if err != nil && timeUp() {
			break
		}
		if err != nil {
			return nil, err
		}
		chosen = chosen[len(page):]
	}
	if timeUp() {
		v.OutOfTime(len(chosen))
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return v.Report()
}

func (s *Service) changeRelease(ctx context.Context, step ReleaseStep, c release.Change, eventType string, more func(ports.PolicyChange) map[string]any) (release.Release, error) {
	now := s.clock()
	c.By, c.Reason = step.By.ID, redact.Text(step.Reason)
	var events []audit.Event
	r, err := s.store.ChangeRelease(ctx, ports.ChangeReleaseInput{ToolName: step.Tool, ReleaseID: step.ReleaseID, Revision: step.Revision, Change: c, Now: now,
		Audit: func(change ports.PolicyChange) ([]audit.Event, error) {
			written, err := s.audited(eventType, step.By, now, &events, more)(change)
			if err == nil {
				written[0].Reason = strings.TrimSpace(c.Reason)
			}
			return written, err
		}})
	if err == nil {
		s.mirror(events...)
	}
	return r, err
}

// ShadowRelease starts to evaluate a release next to the active policy.
func (s *Service) ShadowRelease(ctx context.Context, step ReleaseStep) (release.Release, error) {
	if _, err := s.deployed(ctx, step.Tool); err != nil {
		return release.Release{}, err
	}
	r, err := s.changeRelease(ctx, step, release.Change{Do: release.Watch}, "policy.shadow_started", nil)
	if err == nil {
		s.lookAtShadows(ctx)
	}
	return r, err
}

// lookAtShadows saves this process the wait for its next poll.
func (s *Service) lookAtShadows(ctx context.Context) {
	if err := s.refreshShadows(ctx); err != nil {
		slog.Warn("action-firewall could not read the releases in shadow", "error", redact.Text(err.Error()))
	}
}

// ApproveRelease is the consent of a second person. Whether it was in shadow before
// follows from the reviewed state, which release.Apply asks a reason for.
func (s *Service) ApproveRelease(ctx context.Context, step ReleaseStep) (release.Release, error) {
	reg, err := s.deployed(ctx, step.Tool)
	if err != nil {
		return release.Release{}, err
	}
	process, err := inUse(reg)
	if err != nil {
		return release.Release{}, err
	}
	before, err := s.seen(ctx, step)
	if err != nil {
		return before, err
	}
	r, err := s.changeRelease(ctx, step, release.Change{Do: release.Approve, Process: process, Acknowledged: step.Acknowledged}, "policy.approved",
		func(c ports.PolicyChange) map[string]any {
			return map[string]any{"author": c.Release.Author, "shadow_skipped": before.State != release.Shadow, "acknowledged": step.Acknowledged != ""}
		})
	if err == nil {
		s.lookAtShadows(ctx)
	}
	return r, err
}

// inUse is what this process would use a release with.
func inUse(reg ActionRegistration) (release.Process, error) {
	base, err := reg.Engine.Base()
	if err != nil {
		return release.Process{}, err
	}
	p := release.Process{Base: base, ActiveVersion: reg.Engine.Version()}
	if reg.broken != nil {
		p.ActiveVersion = "" // nobody can compare with it here
	}
	return p, nil
}

// RejectRelease ends a release that never became active.
func (s *Service) RejectRelease(ctx context.Context, step ReleaseStep) (release.Release, error) {
	r, err := s.changeRelease(ctx, step, release.Change{Do: release.Reject}, "policy.rejected", nil)
	if err == nil {
		s.lookAtShadows(ctx)
	}
	return r, err
}

// Activation is the wish to make a release the policy of its tool.
type Activation struct {
	Tool, ReleaseID string
	Replaces        uint64 // the seq that the admin has seen
	By              PolicyAdmin
	Reason          string
}

// ActivateRelease activates an APPROVED release.
func (s *Service) ActivateRelease(ctx context.Context, in Activation) (ports.Activated, error) {
	return s.activate(ctx, in, release.Approved, "policy.activated")
}

// RollbackRelease activates a RETIRED one.
func (s *Service) RollbackRelease(ctx context.Context, in Activation) (ports.Activated, error) {
	return s.activate(ctx, in, release.Retired, "policy.rolled_back")
}

func (s *Service) activate(ctx context.Context, in Activation, from release.State, eventType string) (ports.Activated, error) {
	reg, err := s.deployed(ctx, in.Tool)
	if err != nil && !errors.Is(err, ErrPolicyUnavailable) { // another release may be the way out
		return ports.Activated{}, err
	}
	if reg.seq != in.Replaces {
		return ports.Activated{}, &ports.PolicyMovedError{ToolName: in.Tool, Seq: reg.seq}
	}
	r, err := s.store.GetRelease(ctx, in.Tool, in.ReleaseID)
	if err != nil {
		return ports.Activated{}, err
	}
	// It can leave this state only with a new seq.
	if r.State != from {
		return ports.Activated{}, &release.TransitionError{From: r.State, Do: release.Activate}
	}
	process, err := inUse(reg)
	if err != nil {
		return ports.Activated{}, err
	}
	if _, err := s.draft(reg, r.Policy); err != nil {
		return ports.Activated{}, &PolicyTextError{err}
	}
	now := s.clock()
	reason := strings.TrimSpace(redact.Text(in.Reason))
	var events []audit.Event
	done, err := s.store.ActivateRelease(ctx, ports.ActivateInput{ToolName: in.Tool, ReleaseID: in.ReleaseID, Replaces: in.Replaces, By: in.By.ID,
		Reason: reason, Process: process, Now: now, Audit: activationAudit(eventType, in.By, reason, in.Replaces, now, &events)})
	if err != nil {
		return ports.Activated{}, err
	}
	s.mirror(events...)
	if _, err := s.load(ctx, in.Tool); err != nil { // the next poll does it
		slog.Warn("action-firewall could not load the policy it has activated", "tool", in.Tool, "error", redact.Text(err.Error()))
	}
	return done, nil
}

func activationAudit(eventType string, by PolicyAdmin, reason string, replaces uint64, now time.Time, written *[]audit.Event) ports.PolicyAuditFunc {
	return func(c ports.PolicyChange) ([]audit.Event, error) {
		details := map[string]any{"seq": c.Head.Seq, "replaces": replaces, "admin_tenant": by.TenantID}
		ev := policyEvent(eventType, c.Head.ToolName, by.ID, now, details)
		ev.Reason = reason
		if r := c.Release; r != nil {
			ev.PolicyVersion, ev.State = r.PolicyVersion, string(r.State)
			details["release_id"], details["report_hash"] = r.ID, r.ReportHash
			details["author"], details["reviewer"] = r.Author, r.Reviewer
		}
		if c.Retired != nil {
			details["retired_release_id"] = c.Retired.ID
		}
		*written = []audit.Event{ev}
		return *written, nil
	}
}

// UsePolicyFile makes a tool use the policy files again. It needs no service: it is the
// way out when the active release does not fit to the deployed files and serve does not
// start.
func UsePolicyFile(ctx context.Context, store ports.PolicyReleases, tool, by, reason string, now time.Time) (ports.Activated, error) {
	heads, err := store.PolicyHeads(ctx, []string{tool})
	if err != nil {
		return ports.Activated{}, err
	}
	now, reason = now.UTC().Truncate(time.Microsecond), strings.TrimSpace(redact.Text(reason))
	admin := PolicyAdmin{ID: by, TenantID: release.AuditTenant}
	return store.ActivateRelease(ctx, ports.ActivateInput{ToolName: tool, Replaces: heads[0].Seq, By: by, Reason: reason, Now: now,
		Audit: activationAudit("policy.files_restored", admin, reason, heads[0].Seq, now, new([]audit.Event))})
}
