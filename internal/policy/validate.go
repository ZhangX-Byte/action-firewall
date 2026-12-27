package policy

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/ZhangX-Byte/action-firewall/internal/envelope"
	"github.com/ZhangX-Byte/action-firewall/internal/inspect"
	"github.com/ZhangX-Byte/action-firewall/internal/redact"
	"github.com/ZhangX-Byte/action-firewall/internal/release"
	"github.com/ZhangX-Byte/action-firewall/internal/staging"
)

// Base names everything besides the policy text that the engine was compiled with, see
// release.Base.
func (e *Engine) Base() (string, error) {
	var inspected *inspect.Config
	if e.inspector != nil {
		inspected = &e.inspected
	}
	return release.Base(e.definition, e.limits, inspected)
}

// Validation asks two policies of a tool about the same stored actions and reports what
// the second one decides differently (ADR 0001 section 11). It reads nothing but the
// rows it is given, so the time of day and what has happened since do not matter.
//
// Both are asked without approvals and waivers, as at a submission. The settings of a
// bundle for its reviewers are not part of a policy and left out: a lifted ban on own
// approval is reported even if the bundle forbids it for now.
type Validation struct {
	active, candidate *Engine
	report            release.Report
	perAction         time.Duration
	err               error
}

// NewValidation compares candidate with active, which is what Engine.Draft of the
// active policy returns.
func NewValidation(active, candidate *Engine) (*Validation, error) {
	if active == nil || candidate == nil {
		return nil, fmt.Errorf("%w: a validation needs two policies", release.ErrInvalid)
	}
	base, err := candidate.Base()
	if err != nil {
		return nil, err
	}
	switch other, err := active.Base(); {
	case err != nil:
		return nil, err
	case other != base:
		return nil, fmt.Errorf("%w: the policies are for another definition, limits or inspection", release.ErrInvalid)
	}
	return &Validation{active: active, candidate: candidate, perAction: maxDuration, report: release.Report{
		PolicyVersion: candidate.version, Base: base, ActiveVersion: active.version, Rules: RuleChanges(active, candidate),
	}}, nil
}

// Found tells how many of the latest actions had got a decision when they were submitted,
// replayed or not.
func (v *Validation) Found(former string, n int) { v.report.AddFormer(former, n, 0) }

// OutOfTime tells that the time was up for the last n actions, see Replay.
func (v *Validation) OutOfTime(n int) { v.report.End(n) }

// Replay adds stored actions of the tool, for example one page of them. If the deadline of
// ctx passes, the report counts those that are left. If ctx is cancelled that is an error,
// and there will be no report.
//
// The evaluations of one action together have the time that one has in production. An
// action that takes longer tells nothing: the denial may come from a pause of the process.
func (v *Validation) Replay(ctx context.Context, rows []staging.Intent) error {
	for i, it := range rows {
		if v.err != nil {
			return v.err
		}
		if v.ended(ctx, len(rows)-i) {
			return v.err
		}
		in, skip := v.active.stored(it)
		if skip != "" {
			v.report.Skip(skip)
			continue
		}
		limited, cancel := context.WithTimeout(ctx, v.perAction)
		before, after := v.active.Evaluate(limited, in), v.candidate.Evaluate(limited, in)
		late := limited.Err() != nil
		cancel()
		if v.ended(ctx, len(rows)-i) {
			return v.err
		}
		if late {
			v.report.Skip(release.SkipTimeout)
			continue
		}
		if skip := cmp.Or(before.unusable(), after.unusable()); skip != "" {
			v.report.Skip(skip)
			continue
		}
		v.report.AddFormer(it.PolicyDecision(), 0, 1)
		v.report.Add(it.TenantID, it.ActionID, v.active.answer(before), v.candidate.answer(after))
		at := it.CreatedAt.UTC()
		if v.report.From.IsZero() || at.Before(v.report.From) {
			v.report.From = at
		}
		if at.After(v.report.To) {
			v.report.To = at
		}
	}
	return v.err
}

// Report returns the result for a release.Change, which adds the time.
func (v *Validation) Report() (*release.Report, error) {
	if v.err != nil {
		return nil, v.err
	}
	r := v.report
	return &r, nil
}

func (v *Validation) ended(ctx context.Context, left int) bool {
	switch err := ctx.Err(); {
	case err == nil:
		return false
	case errors.Is(err, context.DeadlineExceeded):
		v.report.End(left)
	default:
		v.err = err
	}
	return true
}

// ReasonTimeout is a denial that says nothing about the rules.
const ReasonTimeout = "EVALUATION_TIMEOUT"

// unusable says why an evaluation tells nothing about the rules, or nothing.
func (r Result) unusable() string {
	if len(r.Matched) > 0 {
		return ""
	}
	switch r.Reason {
	case ReasonTimeout:
		return release.SkipTimeout
	case "INVALID_ACTION", "INVALID_ACTION_ARGUMENTS", "MISSING_OR_INVALID_FACTS", "MISSING_OR_INVALID_USAGE", "LIMIT_OVERFLOW":
		return release.SkipNoRules
	}
	return ""
}

// stored returns what the policy was told at the last evaluation of an action, as far
// as the row still has it. Otherwise it says why the action cannot be replayed.
//
// The arguments are inspected again: they are stored as they were given, and the same
// text always gets the same report. Whether the idempotency slot was held is known only
// if that was the reason of the refusal. Any other action is replayed as a new one. If
// that is wrong, both policies would deny it, so this never hides a change.
func (e *Engine) stored(it staging.Intent) (in EvaluationInput, skip string) {
	if json.Unmarshal(it.ActionPayload, &in.Envelope) != nil {
		return in, release.SkipUnreadable
	}
	if hash, err := in.Envelope.ActionHash(); err != nil || hash != it.ActionHash {
		return in, release.SkipUnreadable
	}
	if it.State == staging.Rejected && it.FailureReason == "DUPLICATE_ACTION" || e.RefusesArguments(in.Envelope.Action.Arguments) {
		return in, release.SkipNoRules
	}
	if in.Facts, skip = storedFacts(it.FactSnapshot, e.definition.Facts.Requested); skip != "" {
		return in, skip
	}
	specs := make([]staging.CounterSpec, 0, len(e.definition.Counters))
	for _, name := range e.definition.Counters {
		spec, _ := staging.LookupCounter(name) // the definition was checked
		specs = append(specs, spec)
	}
	var complete bool
	if in.Counters, complete = it.SeenCounters(specs); !complete {
		return in, release.SkipCounters
	}
	if in.Usage, complete = it.SeenUsage(e.limits); !complete {
		return in, release.SkipUsage
	}
	in.IdempotencyKeySeen = new(bool)
	return in, ""
}

// storedFacts reads a column that was redacted and possibly cut, see columns.FactSnapshot.
func storedFacts(raw json.RawMessage, requested []string) (map[string]any, string) {
	out := map[string]any{}
	if len(requested) == 0 {
		return out, ""
	}
	if len(raw) == 0 { // the provider did not answer
		return nil, release.SkipFacts
	}
	value, err := envelope.NormalizeJSON(raw)
	all, isObject := value.(map[string]any)
	if err != nil || !isObject {
		return nil, release.SkipUnreadable
	}
	if _, cut := all["_truncated"]; cut { // no fact can have this name
		return nil, release.SkipTruncated
	}
	if bytes.Contains(raw, []byte(redact.Marker)) {
		return nil, release.SkipRedacted
	}
	for _, name := range requested {
		if out[name], isObject = all[name]; !isObject {
			return nil, release.SkipFacts
		}
	}
	return out, ""
}

// answer is what a report compares. Unlike Result it has the routes of a quarantine,
// too: they are asked once a reviewer has released it.
func (e *Engine) answer(res Result) release.Answer {
	a := release.Answer{Decision: string(res.Decision), Reason: res.Reason, Rules: res.Matched, Notify: slices.Sorted(slices.Values(res.NotifyChannels))}
	if res.Decision != Approve && res.Decision != Quarantine {
		return a
	}
	for _, r := range e.rules {
		switch {
		case !slices.Contains(res.Matched, r.ID):
		case r.Decision == Quarantine:
			a.Quarantine = append(a.Quarantine, r.ID)
		case r.Decision == Approve:
			if a.Routes == nil {
				a.Routes = map[string]bool{}
			}
			for _, route := range r.routes {
				a.Routes[route] = a.Routes[route] || r.disallowSelfApproval
			}
		}
	}
	return a
}
