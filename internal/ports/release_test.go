package ports

import (
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/ZhangX-Byte/action-firewall/internal/audit"
	"github.com/ZhangX-Byte/action-firewall/internal/release"
	"github.com/ZhangX-Byte/action-firewall/internal/staging"
)

func TestGovernanceInputValidation(t *testing.T) {
	now := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	later := now.Add(time.Minute)
	fx := func(staging.Intent) (Effects, error) { return Effects{}, nil }
	log := func(PolicyChange) ([]audit.Event, error) { return nil, nil }
	ref := Ref{TenantID: "tenant_a", ActionID: "act_1", ActionHash: "h", PolicyVersion: "p"}
	rules := &staging.ApprovalRules{}
	first, second := SlotKey{Key: "k1", KeyID: "id1"}, SlotKey{Key: "k2", KeyID: "id2"}

	stage := StageInput{Intent: staging.Intent{IdempotencyKey: "k1"}, KeyID: "id1", Previous: second, Now: now, Effects: fx,
		Decide: func(staging.DecisionContext) (staging.InitialDecision, error) { return staging.InitialDecision{}, nil }}
	replay := ReplayQuery{TenantID: "t", IdempotencyKey: "k1", PreviousKey: "k2", ActionHash: "h", ActorID: "a", Now: now}
	begin := BeginInput{Ref: ref, WorkerID: "w1", ExecutorID: "e1", AttemptID: "att_1", Lease: time.Second, Slots: []SlotKey{first, second}, NewVersion: "p2", Now: now, Effects: fx}
	refuse := FinishRecheckInput{Ref: ref, NewVersion: "p2", To: staging.Rejected, FailureReason: "DENIED", Now: now, Effects: fx}
	outdated := OutdatedInput{ToolName: "refund", Accepted: []string{"p2"}, RetryAt: later, Limit: 1, Now: now}
	ask := ReevaluateInput{Ref: ref, NewVersion: "p2", To: staging.PendingApproval, RequiredRoutes: []string{"ops"}, ApprovalRules: rules, Now: now, Effects: fx}
	allow := ReevaluateInput{Ref: ref, NewVersion: "p2", To: staging.Approved, PermitUntil: later, ApprovalRules: rules, Now: now, Effects: fx}
	deny := ReevaluateInput{Ref: ref, NewVersion: "p2", To: staging.Rejected, FailureReason: "DENIED", Now: now, Effects: fx}
	quarantine := ReevaluateInput{Ref: ref, NewVersion: "p2", To: staging.Quarantined, FailureReason: "RISKY", ApprovalRules: rules, Now: now, Effects: fx}
	giveBack := ReturnClaimInput{Ref: ref, NextRunAt: later, Now: now, Effects: fx}
	current := CurrentVersionInput{ToolName: "refund", Version: "p2", Now: now}
	create := CreateReleaseInput{ToolName: "refund", ReleaseID: "rel_1", Policy: "x", Author: "root", Now: now, Audit: log}
	change := ChangeReleaseInput{ToolName: "refund", ReleaseID: "rel_1", Change: release.Change{Do: release.Reject, By: "boss"}, Now: now, Audit: log}
	activate := ActivateInput{ToolName: "refund", By: "boss", Now: now, Audit: log}
	count := ShadowCount{ToolName: "refund", ReleaseID: "rel_1", Hour: now.Truncate(time.Hour), Active: "allow", Shadow: "deny", Evaluations: 1}
	rekey := RekeyInput{Slots: []Rekey{{TenantID: "t", From: "k1", ActionID: "act_1", To: "k2"}}, KeyID: "id2", Now: now}
	recent := RecentFilter{ToolName: "refund", Limit: MaxBatch}

	for name, in := range map[string]validator{
		"stage": stage, "stage with one secret": with(stage, func(in *StageInput) { in.Previous = SlotKey{} }),
		"replay": replay, "begin": begin, "begin as in v0.5": with(begin, func(in *BeginInput) { in.Slots, in.NewVersion = nil, "" }),
		"refuse": refuse, "outdated": outdated, "ask": ask, "allow": allow, "deny": deny, "quarantine": quarantine, "give back": giveBack,
		"current": current, "create": create, "change": change, "activate": activate, "count": count, "recent": recent,
		"rekey": rekey, "rekey without a new key": with(rekey, func(in *RekeyInput) { in.Slots = []Rekey{{TenantID: "t", From: "k1", ActionID: "act_1"}} }),
		"slots": SlotFilter{Limit: 1, After: &Slot{}}, "newest slots": SlotFilter{Limit: 1, Newest: true},
	} {
		if err := in.Validate(); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	for name, in := range map[string]validator{
		"stage with an id too long":        with(stage, func(in *StageInput) { in.KeyID = "123456789012345678901234567890123" }),
		"stage without a key id":           with(stage, func(in *StageInput) { in.KeyID = "" }),
		"stage with an incomplete key":     with(stage, func(in *StageInput) { in.Previous.KeyID = "" }),
		"stage with an unnamed key":        with(stage, func(in *StageInput) { in.Previous.Key = "" }),
		"stage with one key twice":         with(stage, func(in *StageInput) { in.Previous.Key = "k1" }),
		"stage with one id twice":          with(stage, func(in *StageInput) { in.Previous.KeyID = "id1" }),
		"replay with one key twice":        with(replay, func(in *ReplayQuery) { in.PreviousKey = "k1" }),
		"begin with one slot":              with(begin, func(in *BeginInput) { in.Slots = in.Slots[:1] }),
		"begin with one slot twice":        with(begin, func(in *BeginInput) { in.Slots = []SlotKey{first, first} }),
		"begin with the same version":      with(begin, func(in *BeginInput) { in.NewVersion = "p" }),
		"refuse with the same version":     with(refuse, func(in *FinishRecheckInput) { in.NewVersion = "p" }),
		"outdated without versions":        with(outdated, func(in *OutdatedInput) { in.Accepted = nil }),
		"outdated with an empty version":   with(outdated, func(in *OutdatedInput) { in.Accepted = []string{"p", ""} }),
		"outdated with an early retry":     with(outdated, func(in *OutdatedInput) { in.RetryAt = now }),
		"outdated without a limit":         with(outdated, func(in *OutdatedInput) { in.Limit = 0 }),
		"ask without a version":            with(ask, func(in *ReevaluateInput) { in.NewVersion = "" }),
		"ask with the same version":        with(ask, func(in *ReevaluateInput) { in.NewVersion = "p" }),
		"ask without routes":               with(ask, func(in *ReevaluateInput) { in.RequiredRoutes = nil }),
		"ask without rules":                with(ask, func(in *ReevaluateInput) { in.ApprovalRules = nil }),
		"ask with a window":                with(ask, func(in *ReevaluateInput) { in.PermitUntil = later }),
		"ask with a reason":                with(ask, func(in *ReevaluateInput) { in.FailureReason = "X" }),
		"allow without a window":           with(allow, func(in *ReevaluateInput) { in.PermitUntil = now }),
		"allow with routes":                with(allow, func(in *ReevaluateInput) { in.RequiredRoutes = []string{"ops"} }),
		"allow without rules":              with(allow, func(in *ReevaluateInput) { in.ApprovalRules = nil }),
		"deny without a reason":            with(deny, func(in *ReevaluateInput) { in.FailureReason = "" }),
		"quarantine without a reason":      with(quarantine, func(in *ReevaluateInput) { in.FailureReason = "" }),
		"execute":                          with(allow, func(in *ReevaluateInput) { in.To, in.PermitUntil = staging.Executing, time.Time{} }),
		"give back until now":              with(giveBack, func(in *ReturnClaimInput) { in.NextRunAt = now }),
		"current without a version":        with(current, func(in *CurrentVersionInput) { in.Version = "" }),
		"create without audit":             with(create, func(in *CreateReleaseInput) { in.Audit = nil }),
		"create without an author":         with(create, func(in *CreateReleaseInput) { in.Author = " " }),
		"change that activates":            with(change, func(in *ChangeReleaseInput) { in.Change.Do = release.Activate }),
		"change that retires":              with(change, func(in *ChangeReleaseInput) { in.Change.Do = release.Retire }),
		"activate by nobody":               with(activate, func(in *ActivateInput) { in.By = "" }),
		"activate for no tool":             with(activate, func(in *ActivateInput) { in.ToolName = "" }),
		"count of a minute":                with(count, func(in *ShadowCount) { in.Hour = now }),
		"count of an unknown decision":     with(count, func(in *ShadowCount) { in.Shadow = "maybe" }),
		"count of nothing":                 with(count, func(in *ShadowCount) { in.Evaluations = 0 }),
		"rekey without an id":              with(rekey, func(in *RekeyInput) { in.KeyID = "" }),
		"rekey of nothing":                 with(rekey, func(in *RekeyInput) { in.Slots = nil }),
		"rekey through nothing":            with(rekey, func(in *RekeyInput) { in.Slots = []Rekey{{TenantID: "t", From: "k", ActionID: "a", Via: "v"}} }),
		"rekey through the new slot":       with(rekey, func(in *RekeyInput) { in.Slots = []Rekey{{TenantID: "t", From: "k", ActionID: "a", To: "v", Via: "v"}} }),
		"rekey through the old slot":       with(rekey, func(in *RekeyInput) { in.Slots = []Rekey{{TenantID: "t", From: "k", ActionID: "a", To: "v", Via: "k"}} }),
		"taking over the own version":      with(current, func(in *CurrentVersionInput) { in.Stale = &SignOfLife{Version: in.Version} }),
		"taking over nothing":              with(current, func(in *CurrentVersionInput) { in.Stale = &SignOfLife{} }),
		"too many recent actions":          with(recent, func(in *RecentFilter) { in.Limit = MaxRecent + 1 }),
		"recent without a tool":            with(recent, func(in *RecentFilter) { in.ToolName = "" }),
		"newest slots after another one":   SlotFilter{Limit: 1, Newest: true, After: &Slot{}},
		"more slots than a batch may have": SlotFilter{Limit: MaxBatch + 1},
	} {
		if err := in.Validate(); !errors.Is(err, ErrInvalidInput) {
			t.Errorf("%s: got %v, want ErrInvalidInput", name, err)
		}
	}
}

func TestGovernanceErrors(t *testing.T) {
	moved := fmt.Errorf("stage: %w", &PolicyMovedError{ToolName: "refund", Seq: 3})
	changed := fmt.Errorf("approve: %w", &ReleaseConflictError{Current: release.Shadow, Revision: 2})
	if !errors.Is(moved, ErrPolicyMoved) || errors.Is(moved, ErrConflict) || !errors.Is(changed, ErrConflict) || errors.Is(changed, ErrPolicyMoved) {
		t.Error("the errors do not match what they should")
	}
}

func TestReevaluationDelay(t *testing.T) {
	for current, want := range map[time.Duration]time.Duration{-time.Hour: 30 * time.Second, 0: 30 * time.Second, time.Minute: 30 * time.Second,
		4 * time.Minute: 2 * time.Minute, 20 * time.Minute: 10 * time.Minute, 1000 * time.Hour: 10 * time.Minute} {
		if got := ReevaluationDelay(current); got != want {
			t.Errorf("ReevaluationDelay(%s) = %s, want %s", current, got, want)
		}
	}
}

func TestBuildPolicyAudit(t *testing.T) {
	c := PolicyChange{Head: release.Head{ToolName: "refund"}}
	good := audit.Event{TenantID: release.AuditTenant, ActionID: "policy:refund"}
	broken := errors.New("broken")
	for name, tc := range map[string]struct {
		events []audit.Event
		err    error
		want   error
	}{
		"good":           {[]audit.Event{good, good}, nil, nil},
		"none":           {nil, nil, ErrInvalidEffects},
		"another tool":   {[]audit.Event{good, {TenantID: release.AuditTenant, ActionID: "policy:payout"}}, nil, ErrInvalidEffects},
		"another tenant": {[]audit.Event{{TenantID: "tenant_a", ActionID: "policy:refund"}}, nil, ErrInvalidEffects},
		"broken":         {[]audit.Event{good}, broken, broken},
	} {
		events, err := BuildPolicyAudit(func(PolicyChange) ([]audit.Event, error) { return tc.events, tc.err }, c)
		if !errors.Is(err, tc.want) || (err == nil) != (len(events) > 0) {
			t.Errorf("%s: %d events, %v", name, len(events), err)
		}
	}
}
