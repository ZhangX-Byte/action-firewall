package storetest

import (
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ZhangX-Byte/action-firewall/internal/audit"
	"github.com/ZhangX-Byte/action-firewall/internal/ports"
	"github.com/ZhangX-Byte/action-firewall/internal/release"
	"github.com/ZhangX-Byte/action-firewall/internal/staging"
)

// RunGovernance executes the contract of ports.Governance (ADR 0001 section 11).
func RunGovernance(t *testing.T, open func(*testing.T) Harness) {
	for _, tc := range []struct {
		name string
		run  func(governed)
	}{
		{"CurrentVersion", testCurrentVersion},
		{"ReleaseLife", testReleaseLife},
		{"ReleaseChangesAreChecked", testReleaseChangesAreChecked},
		{"Activation", testActivation},
		{"ActivationIsChecked", testActivationIsChecked},
		{"FailedPolicyChangesLeaveNoTrace", testFailedPolicyChangesLeaveNoTrace},
		{"ListReleases", testListReleases},
		{"TakeOver", testTakeOver},
		{"RecentDecisions", testRecentDecisions},
		{"ShadowCounts", testShadowCounts},
		{"GovernanceRefusesMistakes", testGovernanceRefusesMistakes},

		{"DecisionsNeedTheActivePolicy", testDecisionsNeedTheActivePolicy},
		{"RechecksUnderANewVersion", testRechecksUnderANewVersion},
		{"ReturnClaim", testReturnClaim},
		{"ClaimOutdated", testClaimOutdated},
		{"RushReevaluation", testRushReevaluation},
		{"ReevaluationOutcomes", testReevaluationOutcomes},
		{"ReevaluationIsChecked", testReevaluationIsChecked},
		{"ReevaluationNeverProlongs", testReevaluationNeverProlongs},
		{"ReevaluationDropsGrants", testReevaluationDropsGrants},

		{"TwoSlots", testTwoSlots},
		{"TwoSlotsAreReleasedTogether", testTwoSlotsAreReleasedTogether},
		{"TwoOverdueHolders", testTwoOverdueHolders},
		{"BeginExecutionChecksBothSlots", testBeginExecutionChecksBothSlots},
		{"SlotsRemainWithoutTheirAction", testSlotsRemainWithoutTheirAction},
		{"ListSlots", testListSlots},
		{"RekeySlots", testRekeySlots},
		{"RekeyAfterAnEarlierRotation", testRekeyAfterAnEarlierRotation},

		{"ConcurrentActivationsHaveOneWinner", testConcurrentActivationsHaveOneWinner},
		{"ConcurrentActivationAndTraffic", testConcurrentActivationAndTraffic},
		{"ConcurrentCurrentVersions", testConcurrentCurrentVersions},
		{"ConcurrentTakeOver", testConcurrentTakeOver},
		{"ConcurrentSecretsClaimOnce", testConcurrentSecretsClaimOnce},
		{"ConcurrentRekeying", testConcurrentRekeying},
		{"ConcurrentReevaluations", testConcurrentReevaluations},
		{"ConcurrentReevaluationAndApproval", testConcurrentReevaluationAndApproval},
		{"ConcurrentReevaluationHasOneWinner", testConcurrentReevaluationHasOneWinner},
		{"RotationExecutesOnce", testRotationExecutesOnce},
		{"InterruptedRekeying", testInterruptedRekeying},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := open(t)
			tc.run(governed{h.Store, h.DropIntent,
				fixture{T: t, s: h.Store, putV03: h.PutV03, dropUsage: h.DropUsage, ctx: t.Context(), now: baseTime}})
		})
	}
}

type governed struct {
	g          ports.Governance
	dropIntent func(*testing.T, staging.Intent)
	fixture
}

func (f governed) at(d time.Duration) governed { f.fixture = f.fixture.at(d); return f }

// newVersion is current after becomeCurrent.
const newVersion = "policy-v2"

func (f governed) head(tool string) release.Head {
	f.Helper()
	heads := must(f.g.PolicyHeads(f.ctx, []string{tool}))(f.T)
	if len(heads) != 1 || heads[0].ToolName != tool {
		f.Fatalf("PolicyHeads(%s) = %+v", tool, heads)
	}
	return heads[0]
}

func (f governed) becomeCurrent(version string) release.Head {
	f.Helper()
	head, _, err := f.g.SetCurrentVersion(f.ctx, ports.CurrentVersionInput{ToolName: "refund", PolicySeq: f.head("refund").Seq, Version: version, Now: f.now})
	if err != nil || head.Current != version {
		f.Fatalf("SetCurrentVersion(%s) = %+v, %v", version, head, err)
	}
	return head
}

// log is the smallest valid audit of a policy change.
func log(c ports.PolicyChange) ([]audit.Event, error) {
	ev := audit.Event{TenantID: release.AuditTenant, ActionID: release.AuditAction(c.Head.ToolName), EventType: "policy.changed", Tool: c.Head.ToolName,
		OccurredAt: baseTime, Details: map[string]any{"seq": c.Head.Seq}}
	if c.Release != nil {
		ev.State = string(c.Release.State)
	}
	return []audit.Event{ev}, nil
}

var process = release.Process{Base: strings.Repeat("a", 64), ActiveVersion: policyVersion}

func report(version string) *release.Report {
	return &release.Report{PolicyVersion: version, Base: process.Base, ActiveVersion: process.ActiveVersion, Replayed: 1}
}

func (f governed) draftInput(tool, id string) ports.CreateReleaseInput {
	return ports.CreateReleaseInput{ToolName: tool, ReleaseID: id, Policy: "# " + id, Author: "root", Now: f.now, Audit: log}
}

func (f governed) draft(id string) release.Release {
	f.Helper()
	return must(f.g.CreateRelease(f.ctx, f.draftInput("refund", id)))(f.T)
}

func (f governed) changeInput(r release.Release, do release.Action) ports.ChangeReleaseInput {
	c := release.Change{Do: do, By: "boss", Reason: "checked", Process: process}
	if do == release.Validate {
		c.Report = report("version of " + r.ID)
	}
	return ports.ChangeReleaseInput{ToolName: r.ToolName, ReleaseID: r.ID, Revision: r.Revision, Change: c, Now: f.now, Audit: log}
}

func (f governed) advance(r release.Release, steps ...release.Action) release.Release {
	f.Helper()
	for _, do := range steps {
		r = must(f.g.ChangeRelease(f.ctx, f.changeInput(r, do)))(f.T)
	}
	return r
}

func (f governed) approved(id string) release.Release {
	f.Helper()
	return f.advance(f.draft(id), release.Validate, release.Approve)
}

func (f governed) activateInput(id string, replaces uint64) ports.ActivateInput {
	return ports.ActivateInput{ToolName: "refund", ReleaseID: id, Replaces: replaces, By: "boss", Reason: "go", Process: process, Now: f.now, Audit: log}
}

// activate returns the new seq.
func (f governed) activate(id string) uint64 {
	f.Helper()
	return must(f.g.ActivateRelease(f.ctx, f.activateInput(id, f.head("refund").Seq)))(f.T).Head.Seq
}

func (f governed) stored(r release.Release) release.Release {
	f.Helper()
	return must(f.g.GetRelease(f.ctx, r.ToolName, r.ID))(f.T)
}

func (f governed) wantStored(name string, r release.Release) {
	f.Helper()
	if got := f.stored(r); asJSON(got) != asJSON(r) {
		f.Errorf("%s: stored\n%s\nwant\n%s", name, asJSON(got), asJSON(r))
	}
}

// policyChain returns the number of events in the chain of refund.
func (f governed) policyChain() int {
	f.Helper()
	return len(f.chain(release.AuditTenant, release.AuditAction("refund")))
}

func (f governed) wantMoved(name string, err error, seq uint64) {
	f.Helper()
	var moved *ports.PolicyMovedError
	if !errors.As(err, &moved) || !errors.Is(err, ports.ErrPolicyMoved) || moved.Seq != seq || moved.ToolName != "refund" {
		f.Errorf("%s: %v, want a move to %d", name, err, seq)
	}
}

func withSeq(seq uint64) func(*ports.StageInput) {
	return func(in *ports.StageInput) { in.PolicySeq = seq }
}

func withVersion(version string) func(*ports.StageInput) {
	return func(in *ports.StageInput) { in.Intent.PolicyVersion = version }
}

// ---------------------------------------------------------------------------
// Releases

func testCurrentVersion(f governed) {
	heads := must(f.g.PolicyHeads(f.ctx, []string{"refund", "payout"}))(f.T)
	if want := []release.Head{{ToolName: "refund"}, {ToolName: "payout"}}; !slices.Equal(heads, want) {
		f.Fatalf("heads of new tools: %+v", heads)
	}
	if got := must(f.g.PolicyHeads(f.ctx, nil))(f.T); len(got) != 0 {
		f.Errorf("heads of no tool: %+v", got)
	}
	set := func(version string, after time.Duration) (release.Head, bool) {
		f.Helper()
		head, changed, err := f.g.SetCurrentVersion(f.ctx, ports.CurrentVersionInput{ToolName: "refund", Version: version, Now: f.now.Add(after)})
		if err != nil {
			f.Fatal(err)
		}
		if stored := f.head("refund"); stored != head {
			f.Errorf("SetCurrentVersion returned %+v, stored is %+v", head, stored)
		}
		return head, changed
	}
	us := time.Microsecond
	for i, step := range []struct {
		version string
		after   time.Duration
		since   time.Duration
		changed bool
	}{
		{"v1", 0, 0, true},
		{"v1", time.Hour, 0, false},
		{"v2", time.Minute, time.Minute, true},
		{"v3", time.Minute, time.Minute + us, true},
		{"v1", -time.Hour, time.Minute + 2*us, true}, // a clock that is behind
		{"v1", time.Hour, time.Minute + 2*us, false},
		{"v2", 2 * time.Minute, 2 * time.Minute, true},
	} {
		before := f.head("refund")
		head, changed := set(step.version, step.after)
		if head.Beat == before.Beat && head.Current == before.Current {
			f.Errorf("step %d gave no sign of life: %+v", i, head)
		}
		if head.Current != step.version || !head.CurrentSince.Equal(f.now.Add(step.since)) || changed != step.changed || head.Seq != 0 {
			f.Errorf("step %d: %+v, changed %v, want %+v", i, head, changed, step)
		}
	}
	if other := f.head("payout"); other.Current != "" || !other.CurrentSince.IsZero() {
		f.Errorf("another tool has a version: %+v", other)
	}

	// A process that has not noticed an activation cannot bring back its version.
	f.approved("rel_1")
	f.activate("rel_1")
	before := f.head("refund")
	_, changed, err := f.g.SetCurrentVersion(f.ctx, ports.CurrentVersionInput{ToolName: "refund", Version: "v1", Now: f.now.Add(time.Hour)})
	f.wantMoved("the version of a former activation", err, 1)
	if changed || f.head("refund") != before {
		f.Errorf("a refused version changed the head: %+v", f.head("refund"))
	}
}

func testReleaseLife(f governed) {
	r := f.draft("rel_1")
	if want := must(release.New("refund", "rel_1", "# rel_1", "root", f.now))(f.T); asJSON(r) != asJSON(want) {
		f.Errorf("draft %s, want %s", asJSON(r), asJSON(want))
	}
	f.wantStored("draft", r)
	if f.policyChain() != 1 {
		f.Errorf("a draft has %d events", f.policyChain())
	}
	for i, do := range []release.Action{release.Validate, release.Validate, release.Watch, release.Validate, release.Approve, release.Validate, release.Reject} {
		later := f.at(time.Duration(i+1) * time.Minute)
		in := later.changeInput(r, do)
		in.Change.Reason = "grün, 测试 " + strings.Repeat("x", 40)
		want := must(release.Apply(r, in.Change, in.Now))(f.T)
		got := must(f.g.ChangeRelease(f.ctx, in))(f.T)
		if asJSON(got) != asJSON(want) {
			f.Errorf("%s: got\n%s\nwant\n%s", do, asJSON(got), asJSON(want))
		}
		f.wantStored(string(do), want)
		if n := f.policyChain(); n != i+2 {
			f.Errorf("%s: %d events, want %d", do, n, i+2)
		}
		r = got
	}
	if r.State != release.Rejected {
		f.Errorf("the release ends as %s", r.State)
	}
	if h := f.head("refund"); h.Seq != 0 || h.ReleaseID != "" {
		f.Errorf("releases move the head: %+v", h)
	}
}

func testReleaseChangesAreChecked(f governed) {
	r := f.draft("rel_1")
	if _, err := f.g.CreateRelease(f.ctx, f.draftInput("refund", "rel_1")); !errors.Is(err, ports.ErrConflict) {
		f.Errorf("a used id: %v", err)
	}
	other := must(f.g.CreateRelease(f.ctx, f.draftInput("payout", "rel_1")))(f.T)

	in := f.changeInput(r, release.Validate)
	in.ReleaseID = "rel_9"
	if _, err := f.g.ChangeRelease(f.ctx, in); !errors.Is(err, ports.ErrReleaseNotFound) {
		f.Errorf("an unknown release: %v", err)
	}
	if _, err := f.g.GetRelease(f.ctx, "refund", "rel_9"); !errors.Is(err, ports.ErrReleaseNotFound) {
		f.Errorf("reading an unknown release: %v", err)
	}
	if _, err := f.g.ChangeRelease(f.ctx, f.changeInput(r, release.Approve)); !errors.Is(err, release.ErrTransition) {
		f.Errorf("approval of a draft: %v", err)
	}

	validated := f.advance(r, release.Validate)
	stale := f.changeInput(r, release.Reject)
	got, err := f.g.ChangeRelease(f.ctx, stale)
	var conflict *ports.ReleaseConflictError
	if !errors.As(err, &conflict) || !errors.Is(err, ports.ErrConflict) || conflict.Current != release.Validated || conflict.Revision != 1 || asJSON(got) != asJSON(validated) {
		f.Errorf("an outdated revision: %+v, %v", got, err)
	}
	author := f.changeInput(validated, release.Approve)
	author.Change.By = "ROOT"
	if _, err := f.g.ChangeRelease(f.ctx, author); !errors.Is(err, release.ErrSameAuthor) {
		f.Errorf("approval by the author: %v", err)
	}
	f.wantStored("refused changes", validated)

	shadow := f.advance(validated, release.Watch)
	second := f.advance(f.draft("rel_2"), release.Validate)
	if _, err := f.g.ChangeRelease(f.ctx, f.changeInput(second, release.Watch)); !errors.Is(err, ports.ErrShadowTaken) {
		f.Errorf("a second shadow: %v", err)
	}
	f.wantStored("a second shadow", second)
	f.advance(other, release.Validate, release.Watch) // of another tool
	f.advance(shadow, release.Reject)
	f.advance(second, release.Watch)
}

func testActivation(f governed) {
	one, two := f.approved("rel_1"), f.approved("rel_2")
	events := f.policyChain()

	first := must(f.g.ActivateRelease(f.ctx, f.activateInput("rel_1", 0)))(f.T)
	if first.Head.Seq != 1 || first.Head.ReleaseID != "rel_1" || first.Release == nil || first.Release.State != release.Active || first.Retired != nil {
		f.Errorf("first activation: %+v", first)
	}
	if want := (release.Activation{ToolName: "refund", Seq: 1, ReleaseID: "rel_1", By: "boss", Reason: "go", At: f.now}); asJSON(first.Activation) != asJSON(want) {
		f.Errorf("activation %+v, want %+v", first.Activation, want)
	}
	f.wantStored("active", *first.Release)
	if f.head("refund") != first.Head || !first.Head.UpdatedAt.Equal(f.now) || f.head("payout").Seq != 0 {
		f.Errorf("head %+v, returned %+v", f.head("refund"), first.Head)
	}

	later := f.at(time.Minute)
	second := must(f.g.ActivateRelease(f.ctx, later.activateInput("rel_2", 1)))(f.T)
	if second.Head.Seq != 2 || second.Release.ID != two.ID || second.Retired == nil || second.Retired.ID != one.ID || second.Retired.State != release.Retired ||
		!second.Retired.UpdatedAt.Equal(later.now) || second.Retired.Reviewer != "boss" {
		f.Errorf("second activation: %+v", second)
	}
	f.wantStored("retired", *second.Retired)
	f.wantStored("active", *second.Release)

	back := must(f.g.ActivateRelease(f.ctx, later.activateInput("rel_1", 2)))(f.T)
	if back.Head.Seq != 3 || back.Release.State != release.Active || back.Retired.ID != two.ID {
		f.Errorf("rollback: %+v", back)
	}

	files := must(f.g.ActivateRelease(f.ctx, later.activateInput("", 3)))(f.T)
	if files.Head.Seq != 4 || files.Head.ReleaseID != "" || files.Release != nil || files.Retired == nil || files.Retired.ID != one.ID || files.Activation.ReleaseID != "" {
		f.Errorf("back to the files: %+v", files)
	}
	if h := f.head("refund"); h != files.Head {
		f.Errorf("head %+v, returned %+v", h, files.Head)
	}
	again := must(f.g.ActivateRelease(f.ctx, later.activateInput("rel_2", 4)))(f.T)
	if again.Head.Seq != 5 || again.Retired != nil {
		f.Errorf("activation after the files: %+v", again)
	}

	list := must(f.g.ListActivations(f.ctx, "refund", 4))(f.T)
	var shown []string
	for _, a := range list {
		shown = append(shown, fmt.Sprintf("%d:%s", a.Seq, a.ReleaseID))
	}
	if !slices.Equal(shown, []string{"5:rel_2", "4:", "3:rel_1", "2:rel_2"}) || asJSON(list[1]) != asJSON(files.Activation) {
		f.Errorf("activations %v", shown)
	}
	if n := f.policyChain(); n != events+5 {
		f.Errorf("%d events for 5 activations", n-events)
	}
}

func testActivationIsChecked(f governed) {
	f.approved("rel_1")
	waiting := f.approved("rel_2")
	draft := f.draft("rel_3")
	f.activate("rel_1")
	before := f.head("refund")
	events := f.policyChain()
	for name, tc := range map[string]struct {
		in   ports.ActivateInput
		edit func(*ports.ActivateInput)
		want error
	}{
		"a seq too low":     {f.activateInput("rel_2", 0), nil, ports.ErrPolicyMoved},
		"a seq too high":    {f.activateInput("rel_2", 2), nil, ports.ErrPolicyMoved},
		"unknown release":   {f.activateInput("rel_9", 1), nil, ports.ErrReleaseNotFound},
		"a draft":           {f.activateInput("rel_3", 1), nil, release.ErrTransition},
		"the active one":    {f.activateInput("rel_1", 1), nil, release.ErrTransition},
		"another base":      {f.activateInput("rel_2", 1), func(in *ports.ActivateInput) { in.Process.Base = "b" }, release.ErrOutdated},
		"files, no reason":  {f.activateInput("", 1), func(in *ports.ActivateInput) { in.Reason = " " }, release.ErrReasonRequired},
		"files, wrong seq":  {f.activateInput("", 7), nil, ports.ErrPolicyMoved},
		"files, no process": {f.activateInput("", 7), func(in *ports.ActivateInput) { in.Process = release.Process{} }, ports.ErrPolicyMoved},
	} {
		if tc.edit != nil {
			tc.edit(&tc.in)
		}
		_, err := f.g.ActivateRelease(f.ctx, tc.in)
		if !errors.Is(err, tc.want) {
			f.Errorf("%s: %v, want %v", name, err, tc.want)
		}
		if tc.want == ports.ErrPolicyMoved {
			f.wantMoved(name, err, 1)
		}
	}
	if f.head("refund") != before || f.policyChain() != events || len(must(f.g.ListActivations(f.ctx, "refund", 10))(f.T)) != 1 {
		f.Error("a refused activation left something behind")
	}
	f.wantStored("refused", waiting)
	f.wantStored("refused", draft)

	unused := f.activateInput("", 0)
	unused.ToolName = "payout"
	if _, err := f.g.ActivateRelease(f.ctx, unused); !errors.Is(err, release.ErrTransition) {
		f.Errorf("files that are in use already: %v", err)
	}
}

func testFailedPolicyChangesLeaveNoTrace(f governed) {
	f.approved("rel_1")
	f.activate("rel_1")
	next := f.approved("rel_2")
	broken := errors.New("broken")
	for name, tc := range map[string]struct {
		audit ports.PolicyAuditFunc
		want  error
	}{
		"error": {func(ports.PolicyChange) ([]audit.Event, error) { return nil, broken }, broken},
		"none":  {func(ports.PolicyChange) ([]audit.Event, error) { return nil, nil }, ports.ErrInvalidEffects},
		"foreign chain": {func(c ports.PolicyChange) ([]audit.Event, error) {
			events, _ := log(c)
			events[0].TenantID = "tenant_a"
			return events, nil
		}, ports.ErrInvalidEffects},
	} {
		head, events := f.head("refund"), f.policyChain()
		create, change, activate, files := f.draftInput("refund", "rel_3"), f.changeInput(next, release.Validate), f.activateInput("rel_2", 1), f.activateInput("", 1)
		create.Audit, change.Audit, activate.Audit, files.Audit = tc.audit, tc.audit, tc.audit, tc.audit
		_, createErr := f.g.CreateRelease(f.ctx, create)
		_, changeErr := f.g.ChangeRelease(f.ctx, change)
		_, activateErr := f.g.ActivateRelease(f.ctx, activate)
		_, filesErr := f.g.ActivateRelease(f.ctx, files)
		for i, err := range []error{createErr, changeErr, activateErr, filesErr} {
			if !errors.Is(err, tc.want) {
				f.Errorf("%s, call %d: %v, want %v", name, i, err, tc.want)
			}
		}
		if _, err := f.g.GetRelease(f.ctx, "refund", "rel_3"); !errors.Is(err, ports.ErrReleaseNotFound) {
			f.Errorf("%s: the draft exists: %v", name, err)
		}
		f.wantStored(name, next)
		if active := f.stored(release.Release{ToolName: "refund", ID: "rel_1"}); active.State != release.Active || f.head("refund") != head || f.policyChain() != events {
			f.Errorf("%s: the policy changed: %s, %+v", name, active.State, f.head("refund"))
		}
	}
}

func testListReleases(f governed) {
	for i := range 5 {
		later := f.at(time.Duration(i/2) * time.Minute) // some at the same time
		later.draft(fmt.Sprint("rel_", i))
	}
	other := must(f.g.CreateRelease(f.ctx, f.draftInput("payout", "rel_p")))(f.T)
	f.advance(other, release.Validate)
	for _, tc := range []struct {
		filter ports.ReleaseFilter
		total  int64
		want   string
	}{
		{ports.ReleaseFilter{ToolName: "refund"}, 5, "rel_4 rel_3 rel_2 rel_1 rel_0"},
		{ports.ReleaseFilter{ToolName: "refund", Limit: 2, Offset: 1}, 5, "rel_3 rel_2"},
		{ports.ReleaseFilter{}, 6, "rel_4 rel_3 rel_2 rel_p rel_1 rel_0"},
		{ports.ReleaseFilter{State: release.Validated}, 1, "rel_p"},
		{ports.ReleaseFilter{ToolName: "refund", State: release.Validated}, 0, ""},
	} {
		list, total, err := f.g.ListReleases(f.ctx, tc.filter)
		var got []string
		for _, r := range list {
			got = append(got, r.ID)
			if r.Policy != "" || r.Report != "" || r.Author != "root" || (r.State == release.Validated) != (r.ReportHash != "") {
				f.Errorf("listed release: %+v", r)
			}
		}
		if err != nil || total != tc.total || strings.Join(got, " ") != tc.want {
			f.Errorf("%+v: %v of %d, %v, want %s of %d", tc.filter, got, total, err, tc.want, tc.total)
		}
	}
}

// Several processes with other versions see the same dead one.
func testTakeOver(f governed) {
	seen := func() ports.SignOfLife {
		h := f.head("refund")
		return ports.SignOfLife{Version: h.Current, Beat: h.Beat}
	}
	renew := func(tool string, sign ports.SignOfLife) bool {
		return must(f.g.RenewCurrentVersion(f.ctx, tool, sign))(f.T)
	}
	takeOver := func(version string, stale ports.SignOfLife) (release.Head, bool) {
		f.Helper()
		head, changed, err := f.g.SetCurrentVersion(f.ctx, ports.CurrentVersionInput{ToolName: "refund", PolicySeq: f.head("refund").Seq, Version: version, Stale: &stale, Now: f.now})
		if err != nil || head != f.head("refund") {
			f.Fatalf("%+v, %v, but stored is %+v", head, err, f.head("refund"))
		}
		return head, changed
	}
	if renew("refund", ports.SignOfLife{Version: "v1"}) {
		f.Error("a tool without a version is alive")
	}
	first := f.becomeCurrent("v1")
	dead := seen()
	if head := f.head("refund"); renew("payout", dead) || renew("refund", ports.SignOfLife{Version: "v2", Beat: dead.Beat}) || f.head("refund") != head {
		f.Errorf("a sign of life for something else: %+v", f.head("refund"))
	}
	if !renew("refund", dead) || renew("refund", dead) { // the second process of the version is too late, and that is fine
		f.Error("one of two processes gives the sign of life")
	}
	alive := f.head("refund")
	if want := first; alive.Beat == first.Beat || !alive.CurrentSince.Equal(want.CurrentSince) || alive.Current != "v1" {
		f.Errorf("renewed %+v to %+v", first, alive)
	}
	if head, changed := takeOver("v2", dead); changed || head != alive {
		f.Errorf("a version that is alive was replaced: %+v", head)
	}
	dead = seen()
	head, changed := takeOver("v2", dead)
	if !changed || head.Current != "v2" || !head.CurrentSince.After(alive.CurrentSince) {
		f.Errorf("the dead version was not replaced: %+v", head)
	}
	if head, changed := takeOver("v3", dead); changed || head.Current != "v2" {
		f.Errorf("a second process has won, too: %+v", head)
	}
	// The one that was replaced comes back. It may give its sign, which means nothing.
	renew("refund", dead)
	if got := f.head("refund"); got != head {
		f.Errorf("a version that is not current any more has changed the head: %+v", got)
	}
	// The same version and beat as before must not come again: v1 has to be seen anew.
	f.becomeCurrent("v1")
	if seen() == dead {
		f.Error("a version that has come back has its old sign of life")
	}
	f.approved("rel_1")
	f.activate("rel_1")
	stale := seen()
	_, _, err := f.g.SetCurrentVersion(f.ctx, ports.CurrentVersionInput{ToolName: "refund", Version: "v4", Stale: &stale, Now: f.now})
	f.wantMoved("a takeover after an activation", err, 1)
}

// Whoever is alive stays, whoever is dead has one successor.
func testConcurrentTakeOver(f governed) {
	const n = 8
	for round := range 12 {
		dead := f.becomeCurrent(fmt.Sprint("dead", round))
		sign := ports.SignOfLife{Version: dead.Current, Beat: dead.Beat}
		var won, renewed atomic.Int32
		parallel(n, func(i int) {
			if i == 0 && round%2 == 0 {
				if must(f.g.RenewCurrentVersion(f.ctx, "refund", sign))(f.T) {
					renewed.Add(1)
				}
				return
			}
			in := ports.CurrentVersionInput{ToolName: "refund", Version: fmt.Sprint("v", i), Stale: &sign, Now: f.now}
			if _, changed, err := f.g.SetCurrentVersion(f.ctx, in); err != nil {
				f.Error(err)
			} else if changed {
				won.Add(1)
			}
		})
		// A sign of life that comes after the takeover is for nobody any more.
		head := f.head("refund")
		if won.Load() > 1 || won.Load() == 0 && renewed.Load() == 0 || (won.Load() == 1) != (head.Current != dead.Current) {
			f.Errorf("round %d: %d winners, %d signs of life, current %+v", round, won.Load(), renewed.Load(), head)
		}
	}
}

func testRecentDecisions(f governed) {
	var want []staging.Intent
	for i := range 7 {
		later := f.at(time.Duration(i/2) * time.Minute)
		want = append(want, later.stage(ask("ops"), func(in *ports.StageInput) { in.Intent.TenantID = fmt.Sprint("tenant_", i%3) }))
	}
	f.stage(ask("ops"), func(in *ports.StageInput) { in.Intent.ToolName = "payout" })
	slices.SortFunc(want, func(a, b staging.Intent) int {
		return cmp.Or(b.CreatedAt.Compare(a.CreatedAt), cmp.Compare(b.TenantID, a.TenantID), cmp.Compare(b.ActionID, a.ActionID))
	})
	recent := func(filter ports.RecentFilter) (names []string, all []ports.IntentID) {
		filter.ToolName = "refund"
		for _, d := range must(f.g.RecentDecisions(f.ctx, filter))(f.T) {
			names, all = append(names, d.ActionID), append(all, d.IntentID)
		}
		return names, all
	}
	got, all := recent(ports.RecentFilter{Limit: ports.MaxRecent})
	if !slices.Equal(got, ids(want)) {
		f.Errorf("decisions %v, want %v", got, ids(want))
	}
	if got, _ := recent(ports.RecentFilter{Limit: 2}); !slices.Equal(got, ids(want[:2])) {
		f.Errorf("the newest two: %v, want %v", got, ids(want[:2]))
	}
	tenant := slices.DeleteFunc(slices.Clone(want), func(it staging.Intent) bool { return it.TenantID != "tenant_1" })
	if got, _ := recent(ports.RecentFilter{TenantID: "tenant_1", Limit: 2}); !slices.Equal(got, ids(tenant)) {
		f.Errorf("tenant must be filtered before limit: %v, want %v", got, ids(tenant))
	}
	if got, _ := recent(ports.RecentFilter{Since: f.now.Add(2 * time.Minute), Limit: 10}); !slices.Equal(got, ids(want[:3])) {
		f.Errorf("since two minutes: %v, want %v", got, ids(want[:3]))
	}
	slices.Reverse(all)
	slices.Reverse(want)
	rows := must(f.g.GetIntents(f.ctx, append([]ports.IntentID{{TenantID: "tenant_9", ActionID: all[0].ActionID}, {TenantID: "tenant_a", ActionID: "grün"}}, all...)))(f.T)
	if !slices.Equal(ids(rows), ids(want)) || show(rows[0]) != show(want[0]) {
		f.Errorf("rows %v, want %v", ids(rows), ids(want))
	}
	if rows := must(f.g.GetIntents(f.ctx, nil))(f.T); len(rows) != 0 {
		f.Errorf("rows of nothing: %v", ids(rows))
	}

	// What the policy said, whatever became of the action.
	other := func(d staging.InitialDecision) staging.Intent {
		return f.stage(d, func(in *ports.StageInput) { in.Intent.ToolName = "payout" })
	}
	inShadowMode := refuse()
	inShadowMode.FailureReason = "SHADOW_ALLOW"
	decisions := map[string]string{}
	expect := func(it staging.Intent, decision string) staging.Intent { decisions[it.ActionID] = decision; return it }
	expect(other(f.allow()), "allow")
	expect(other(ask("ops")), "approve")
	expect(other(refuse()), "deny")
	expect(other(inShadowMode), "allow")
	released := expect(other(quarantine()), "quarantine")
	must(f.s.ReleaseQuarantine(f.ctx, f.quarantineInput(ports.RefOf(released), note)))(f.T)
	for _, d := range must(f.g.RecentDecisions(f.ctx, ports.RecentFilter{ToolName: "payout", Limit: 10}))(f.T) {
		if want, ok := decisions[d.ActionID]; ok && d.Decision != want {
			f.Errorf("%s: %s, want %s", d.ActionID, d.Decision, want)
		}
		delete(decisions, d.ActionID)
	}
	if len(decisions) > 0 {
		f.Errorf("not listed: %v", decisions)
	}
}

func testShadowCounts(f governed) {
	hour := f.now.Truncate(time.Hour)
	c := func(id string, hours int, active, shadow string, n uint64) ports.ShadowCount {
		return ports.ShadowCount{ToolName: "refund", ReleaseID: id, Hour: hour.Add(time.Duration(hours) * time.Hour), Active: active, Shadow: shadow, Evaluations: n}
	}
	// The release need not exist, and one call may name a row twice.
	for _, batch := range [][]ports.ShadowCount{
		{c("rel_1", 1, "allow", "deny", 1), c("rel_1", 0, "deny", "deny", 2), c("rel_1", 0, "allow", "allow", 3), c("rel_1", 1, "allow", "deny", 4)},
		{c("rel_1", 0, "allow", "allow", 10), c("rel_2", 0, "allow", "allow", 7)},
		{},
	} {
		if err := f.g.AddShadowCounts(f.ctx, batch); err != nil {
			f.Fatal(err)
		}
	}
	want := []ports.ShadowCount{c("rel_1", 0, "allow", "allow", 13), c("rel_1", 0, "deny", "deny", 2), c("rel_1", 1, "allow", "deny", 5)}
	if got := must(f.g.ShadowCounts(f.ctx, "refund", "rel_1"))(f.T); asJSON(got) != asJSON(want) {
		f.Errorf("counts %s, want %s", asJSON(got), asJSON(want))
	}
	bad := []ports.ShadowCount{c("rel_1", 0, "allow", "allow", 1), c("rel_1", 0, "allow", "maybe", 1)}
	if err := f.g.AddShadowCounts(f.ctx, bad); !errors.Is(err, ports.ErrInvalidInput) {
		f.Errorf("an unknown decision: %v", err)
	}
	if got := must(f.g.ShadowCounts(f.ctx, "refund", "rel_1"))(f.T); asJSON(got) != asJSON(want) {
		f.Errorf("a refused call was counted: %s", asJSON(got))
	}
	parallel(8, func(i int) {
		batch := []ports.ShadowCount{c("rel_3", 0, "allow", "deny", 1), c("rel_3", 1, "allow", "deny", 1)}
		if i%2 == 0 {
			slices.Reverse(batch)
		}
		if err := f.g.AddShadowCounts(f.ctx, batch); err != nil {
			f.Error(err)
		}
	})
	if got := must(f.g.ShadowCounts(f.ctx, "refund", "rel_3"))(f.T); len(got) != 2 || got[0].Evaluations != 8 || got[1].Evaluations != 8 {
		f.Errorf("8 calls at once: %+v", got)
	}
}

func testGovernanceRefusesMistakes(f governed) {
	r := f.draft("rel_1")
	long := strings.Repeat("x", 129)
	it := f.stage(ask("ops"))
	f.becomeCurrent(newVersion)
	calls := map[string]func() error{
		"tool that is not ASCII": func() error {
			in := f.draftInput("grün", "rel_2")
			_, err := f.g.CreateRelease(f.ctx, in)
			return err
		},
		"release id with a space": func() error {
			_, err := f.g.CreateRelease(f.ctx, f.draftInput("refund", "rel 2"))
			return err
		},
		"author too long": func() error {
			in := f.draftInput("refund", "rel_2")
			in.Author = long
			_, err := f.g.CreateRelease(f.ctx, in)
			return err
		},
		"policy that is not UTF-8": func() error {
			in := f.draftInput("refund", "rel_2")
			in.Policy = "\xff"
			_, err := f.g.CreateRelease(f.ctx, in)
			return err
		},
		"reviewer too long": func() error {
			in := f.changeInput(r, release.Reject)
			in.Change.By = long
			_, err := f.g.ChangeRelease(f.ctx, in)
			return err
		},
		"activation in a change": func() error {
			_, err := f.g.ChangeRelease(f.ctx, f.changeInput(r, release.Activate))
			return err
		},
		"activated by a name too long": func() error {
			in := f.activateInput("rel_1", 0)
			in.By = long
			_, err := f.g.ActivateRelease(f.ctx, in)
			return err
		},
		"version that is not ASCII": func() error {
			_, _, err := f.g.SetCurrentVersion(f.ctx, ports.CurrentVersionInput{ToolName: "refund", Version: "grün", Now: f.now})
			return err
		},
		"new version that is not ASCII": func() error {
			in := f.reevaluateInput(it, staging.Rejected)
			in.NewVersion = "grün"
			_, err := f.g.ReevaluateIntent(f.ctx, in)
			return err
		},
		"key id that is not ASCII": func() error {
			_, err := f.g.RekeySlots(f.ctx, ports.RekeyInput{KeyID: "grün", Now: f.now, Slots: []ports.Rekey{{TenantID: "tenant_a", From: it.IdempotencyKey, ActionID: it.ActionID}}})
			return err
		},
		"new key that is no key": func() error {
			_, err := f.g.RekeySlots(f.ctx, ports.RekeyInput{KeyID: "id", Now: f.now, Slots: []ports.Rekey{{TenantID: "tenant_a", From: it.IdempotencyKey, ActionID: it.ActionID, To: "short"}}})
			return err
		},
		"previous key that is no key": func() error {
			_, err := f.s.StageIntent(f.ctx, f.input(ask("ops"), func(in *ports.StageInput) { in.KeyID, in.Previous = "id", ports.SlotKey{Key: "short", KeyID: "old"} }))
			return err
		},
		"page of recent actions without a limit": func() error {
			_, err := f.g.RecentDecisions(f.ctx, ports.RecentFilter{ToolName: "refund"})
			return err
		},
		"taking over the own version": func() error {
			_, _, err := f.g.SetCurrentVersion(f.ctx, ports.CurrentVersionInput{ToolName: "refund", Version: "v1", Stale: &ports.SignOfLife{Version: "v1"}, Now: f.now})
			return err
		},
		"more actions than a batch may have": func() error {
			_, err := f.g.GetIntents(f.ctx, make([]ports.IntentID, ports.MaxBatch+1))
			return err
		},
		"activations without a limit": func() error {
			_, err := f.g.ListActivations(f.ctx, "refund", 0)
			return err
		},
	}
	for name, call := range calls {
		if err := call(); !errors.Is(err, ports.ErrInvalidInput) {
			f.Errorf("%s: %v, want ErrInvalidInput", name, err)
		}
	}
	f.wantStored("mistakes", r)
	f.wantUnchanged("mistakes", it)
}

// ---------------------------------------------------------------------------
// Decisions under a policy that has changed

func (f governed) reevaluateInput(it staging.Intent, to staging.State) ports.ReevaluateInput {
	f.Helper()
	in := ports.ReevaluateInput{Ref: ports.RefOf(it), PolicySeq: f.head("refund").Seq, NewVersion: newVersion, To: to,
		Evaluation: json.RawMessage(`{"decision":"again"}`), Facts: ports.FactRecord{SnapshotHash: strings.Repeat("c", 64), SourceVersion: "s2", Snapshot: json.RawMessage(`{"n":2}`)},
		Now: f.now, Effects: note}
	switch to {
	case staging.PendingApproval:
		in.RequiredRoutes, in.ApprovalRules = []string{"finance"}, rulesFor("finance")
	case staging.Approved:
		in.PermitUntil, in.ApprovalRules = f.now.Add(window), rulesFor()
	case staging.Quarantined:
		in.FailureReason, in.ApprovalRules = "RISKY", quarantine().ApprovalRules
	default:
		in.FailureReason = "DENIED"
	}
	return in
}

func testDecisionsNeedTheActivePolicy(f governed) {
	// Before anything exists the seq is 0.
	_, err := f.s.StageIntent(f.ctx, f.input(f.allow(), withSeq(1)))
	f.wantMoved("a submission from nowhere", err, 0)

	f.approved("rel_1")
	recheck, begin, waiting := f.claimed(), f.claimed(), f.stage(ask("ops"))
	f.activate("rel_1")
	f.becomeCurrent(newVersion)

	called := false
	in := f.input(f.allow(), func(in *ports.StageInput) {
		in.Decide = func(staging.DecisionContext) (staging.InitialDecision, error) { called = true; return f.allow(), nil }
	})
	_, err = f.s.StageIntent(f.ctx, in)
	f.wantMoved("an outdated submission", err, 1)
	if _, err := f.s.GetIntent(f.ctx, in.Intent.TenantID, in.Intent.ActionID); called || !errors.Is(err, ports.ErrNotFound) {
		f.Errorf("the outdated submission was evaluated (%v) or stored: %v", called, err)
	}
	if len(f.chain(in.Intent.TenantID, in.Intent.ActionID)) != 0 {
		f.Error("an outdated submission has events")
	}
	in.PolicySeq = 1
	if res := must(f.s.StageIntent(f.ctx, in))(f.T); res.Intent.State != staging.Approved || res.Context.KeySeen {
		f.Errorf("the second try: %+v", res.Intent)
	}
	// Even a replay is answered by the active policy only.
	in.PolicySeq = 0
	_, err = f.s.StageIntent(f.ctx, in)
	f.wantMoved("an outdated repetition", err, 1)

	beginning := f.beginInput(ports.RefOf(begin), note)
	_, err = f.s.BeginExecution(f.ctx, beginning)
	f.wantMoved("an outdated execution", err, 1)
	f.wantUnchanged("an outdated execution", begin)
	if list := must(f.s.ListAttempts(f.ctx, begin.TenantID, begin.ActionID))(f.T); len(list) != 0 {
		f.Errorf("an outdated execution has an attempt: %+v", list)
	}
	beginning.PolicySeq = 1
	if it := must(f.s.BeginExecution(f.ctx, beginning))(f.T); it.State != staging.Executing || it.PolicyVersion != policyVersion {
		f.Errorf("the execution after a reload: %+v", it)
	}

	finish := ports.FinishRecheckInput{Ref: ports.RefOf(recheck), To: staging.Rejected, FailureReason: "DENIED", Now: f.now, Effects: note}
	_, err = f.s.FinishRecheck(f.ctx, finish)
	f.wantMoved("an outdated recheck", err, 1)
	f.wantUnchanged("an outdated recheck", recheck)
	finish.PolicySeq = 1
	must(f.s.FinishRecheck(f.ctx, finish))(f.T)

	again := f.reevaluateInput(waiting, staging.Approved)
	again.PolicySeq = 0
	_, err = f.g.ReevaluateIntent(f.ctx, again)
	f.wantMoved("an outdated reevaluation", err, 1)
	f.wantUnchanged("an outdated reevaluation", waiting)

	// Other tools have their own heads.
	f.stage(f.allow(), func(in *ports.StageInput) { in.Intent.ToolName = "payout" })
}

func testRechecksUnderANewVersion(f governed) {
	begin, reject, pend := f.claimed(), f.claimed(), f.claimed()
	starting := f.beginInput(ports.RefOf(begin), note)
	starting.NewVersion = newVersion
	finish := ports.FinishRecheckInput{Ref: ports.RefOf(reject), NewVersion: newVersion, To: staging.Rejected, FailureReason: "DENIED", Now: f.now, Effects: note}

	f.becomeCurrent("policy-v0") // of a process with other files
	if _, err := f.s.BeginExecution(f.ctx, starting); !errors.Is(err, ports.ErrVersionNotCurrent) {
		f.Errorf("execution under a version that is not current: %v", err)
	}
	if _, err := f.s.FinishRecheck(f.ctx, finish); !errors.Is(err, ports.ErrVersionNotCurrent) {
		f.Errorf("recheck under a version that is not current: %v", err)
	}
	f.wantUnchanged("not current", begin)
	f.wantUnchanged("not current", reject)

	f.becomeCurrent(newVersion)
	var told string
	starting.Effects = adding(func(after staging.Intent) (ports.Effects, error) { told = after.PolicyVersion; return note(after) },
		ports.AttemptChange{Start: &ports.AttemptStart{WorkerID: "worker_1", CredentialExpiresAt: f.now.Add(time.Minute)}})
	got := must(f.s.BeginExecution(f.ctx, starting))(f.T)
	if got.State != staging.Executing || got.PolicyVersion != newVersion || told != newVersion || show(got) != show(f.reload(begin)) {
		f.Errorf("execution: %s, effects told %s", show(got), told)
	}
	// Later changes are bound to the new version.
	settle := f.settleInput(ports.RefOf(got), got.ExecutionAttemptID, staging.Succeeded, "", note)
	must(f.s.SettleExecution(f.ctx, settle))(f.T)

	if got = must(f.s.FinishRecheck(f.ctx, finish))(f.T); got.PolicyVersion != newVersion || got.PolicyVersion != f.reload(reject).PolicyVersion {
		f.Errorf("rejected: %s", show(got))
	}
	finish.Ref, finish.To, finish.FailureReason = ports.RefOf(pend), staging.PendingApproval, ""
	finish.RequiredRoutes, finish.ApprovalRules, finish.ExpiresAt = []string{"ops"}, rulesFor("ops"), f.now.Add(time.Hour)
	if got = must(f.s.FinishRecheck(f.ctx, finish))(f.T); got.PolicyVersion != newVersion || got.ApprovalRound != 2 || !got.ExpiresAt.Equal(finish.ExpiresAt) {
		f.Errorf("pending again: %s", show(got))
	}
	// Without a new version, nobody asks which one is current.
	f.becomeCurrent("policy-v0")
	same := f.claimed()
	if got := must(f.s.BeginExecution(f.ctx, f.beginInput(ports.RefOf(same), note)))(f.T); got.PolicyVersion != policyVersion {
		f.Errorf("an accepted version changed: %s", got.PolicyVersion)
	}
}

func testReturnClaim(f governed) {
	it := f.stage(f.allow())
	for i := range ports.MaxClaims + 2 { // it is no failure, however often it happens
		later := f.at(time.Duration(i) * 6 * time.Second)
		claimed := must(f.s.ClaimNext(f.ctx, later.claimInput(1)))(f.T)
		if len(claimed) != 1 {
			f.Fatalf("claim %d: %d actions", i, len(claimed))
		}
		got := must(f.g.ReturnClaim(f.ctx, ports.ReturnClaimInput{Ref: ports.RefOf(claimed[0]), NextRunAt: later.now.Add(5 * time.Second), Now: later.now, Effects: note}))(f.T)
		if got.State != staging.Approved || got.LeaseOwner != "" || got.LeaseUntil != nil || !sameTime(got.NextRunAt, later.now.Add(5*time.Second)) ||
			got.ClaimCount != 0 || !got.ExpiresAt.Equal(it.ExpiresAt) || got.Version != claimed[0].Version+1 || show(got) != show(f.reload(it)) {
			f.Fatalf("returned claim %d: %s", i, show(got))
		}
		if early := must(f.s.ClaimNext(f.ctx, later.at(4*time.Second).claimInput(1)))(f.T); len(early) != 0 {
			f.Errorf("the action was claimed again at once: %v", ids(early))
		}
	}
	current := f.reload(it)
	if n := len(f.chain(it.TenantID, it.ActionID)); n != 1+2*(ports.MaxClaims+2) {
		f.Errorf("%d events", n)
	}
	got, err := f.g.ReturnClaim(f.ctx, ports.ReturnClaimInput{Ref: ports.RefOf(current), NextRunAt: f.now.Add(time.Hour), Now: f.now, Effects: note})
	f.wantConflict("return of an action that is not claimed", got, err, current)

	// Failed claims still count.
	other := f.claimed(func(in *ports.StageInput) { in.Intent.ActionID = "act_a" })
	later := f.at(ports.DefaultRecheckLease)
	must(f.s.ReleaseExpiredLeases(f.ctx, later.leaseInput()))(f.T)
	claimed := must(f.s.ClaimIntent(f.ctx, ports.ClaimIntentInput{Ref: ports.RefOf(f.reload(other)), WorkerID: "w", Lease: time.Second, Now: later.now, Effects: note}))(f.T)
	if back := must(f.g.ReturnClaim(f.ctx, ports.ReturnClaimInput{Ref: ports.RefOf(claimed), NextRunAt: later.now.Add(time.Second), Now: later.now, Effects: note}))(f.T); back.ClaimCount != 1 {
		f.Errorf("claim_count %d, want 1", back.ClaimCount)
	}
}

func (f governed) outdatedInput(limit int) ports.OutdatedInput {
	return ports.OutdatedInput{ToolName: "refund", Accepted: []string{newVersion, "alias"}, RetryAt: f.now.Add(time.Minute), Limit: limit, Now: f.now}
}

func testClaimOutdated(f governed) {
	named := func(id, version string, edits ...func(*ports.StageInput)) staging.Intent {
		return f.stage(ask("ops"), append(edits, withVersion(version), func(in *ports.StageInput) { in.Intent.ActionID = id })...)
	}
	at := func(d time.Duration) func(*ports.StageInput) {
		return func(in *ports.StageInput) { in.Now = f.now.Add(d) }
	}
	second := named("act_1", "v0", at(-time.Minute))
	first := named("act_2", "v0", at(-time.Hour), func(in *ports.StageInput) { in.Intent.TenantID = "tenant_b" })
	third := named("act_3", policyVersion)
	named("act_4", newVersion)
	named("act_5", "alias")
	named("act_6", "v0", func(in *ports.StageInput) { in.Intent.ToolName = "payout" })
	named("act_7", "v0", at(-time.Hour), func(in *ports.StageInput) { in.Intent.ExpiresAt = f.now }) // overdue
	f.stage(f.allow(), withVersion("v0"))
	f.stage(quarantine(), withVersion("v0"))

	// Versions in byte order: policy-v1 before v0.
	got := must(f.g.ClaimOutdated(f.ctx, f.outdatedInput(2)))(f.T)
	if !slices.Equal(ids(got), []string{"act_3", "act_2"}) {
		f.Fatalf("first page %v", ids(got))
	}
	for i, before := range []staging.Intent{third, first} {
		want := before
		want.NextRunAt = timeOf(f.now.Add(time.Minute))
		if show(got[i]) != show(want) || show(f.reload(before)) != show(want) {
			f.Errorf("claimed row %s, want %s", show(got[i]), show(want))
		}
		if n := len(f.chain(before.TenantID, before.ActionID)); n != 1 {
			f.Errorf("a claim wrote %d events", n-1)
		}
	}
	if got = must(f.g.ClaimOutdated(f.ctx, f.outdatedInput(10)))(f.T); !slices.Equal(ids(got), []string{"act_1"}) {
		f.Errorf("second page %v", ids(got))
	}
	if got = must(f.g.ClaimOutdated(f.ctx, f.at(time.Minute-time.Microsecond).outdatedInput(10)))(f.T); len(got) != 0 {
		f.Errorf("too early: %v", ids(got))
	}
	// Those that were tried come first.
	fresh := named("act_0", "v0", at(-2*time.Hour), func(in *ports.StageInput) { in.Intent.ExpiresAt = f.now.Add(time.Hour) })
	if got = must(f.g.ClaimOutdated(f.ctx, f.at(time.Minute).outdatedInput(10)))(f.T); !slices.Equal(ids(got), []string{"act_3", "act_2", "act_1", fresh.ActionID}) {
		f.Errorf("retries %v", ids(got))
	}
	// So do those that somebody is waiting for, whatever their version is.
	rushed := named("act_8", "v1")
	named("act_9", policyVersion)
	if err := f.g.RushReevaluation(f.ctx, rushed.TenantID, rushed.ActionID, rushed.PolicyVersion, f.now); err != nil {
		f.Fatal(err)
	}
	if got = must(f.g.ClaimOutdated(f.ctx, f.outdatedInput(1)))(f.T); !slices.Equal(ids(got), []string{"act_8"}) {
		f.Errorf("claimed %v before the action that somebody waits for", ids(got))
	}
	must(f.g.ClaimOutdated(f.ctx, f.outdatedInput(10)))(f.T)
	// The claim keeps nobody from deciding.
	must(f.s.DenyApproval(f.ctx, ports.DenyInput{Ref: ports.RefOf(second), DeniedBy: "bob", Now: f.now, Effects: note}))(f.T)

	seen := map[string]int{}
	for i := range 20 {
		named(fmt.Sprintf("act_p%02d", i), "v5")
	}
	pages := make([][]staging.Intent, 4)
	parallel(4, func(i int) {
		in := f.outdatedInput(6)
		in.Accepted = append(in.Accepted, "v0", policyVersion)
		pages[i], _ = f.g.ClaimOutdated(f.ctx, in)
	})
	for _, it := range slices.Concat(pages...) {
		seen[it.ActionID]++
		if seen[it.ActionID] > 1 || it.PolicyVersion != "v5" {
			f.Errorf("%s with %s was claimed %d times", it.ActionID, it.PolicyVersion, seen[it.ActionID])
		}
	}
	if len(seen) == 0 {
		f.Error("nobody claimed anything")
	}
}

func timeOf(t time.Time) *time.Time { return &t }

func testRushReevaluation(f governed) {
	old, rushed := f.stage(ask("ops"), func(in *ports.StageInput) { in.Now = f.now.Add(-time.Hour) }), f.stage(ask("ops"))
	if err := f.g.RushReevaluation(f.ctx, rushed.TenantID, rushed.ActionID, policyVersion, f.now); err != nil {
		f.Fatal(err)
	}
	want := rushed
	want.NextRunAt = &f.now
	if got := f.reload(rushed); show(got) != show(want) {
		f.Errorf("rushed row %s, want %s", show(got), show(want))
	}
	if got := must(f.g.ClaimOutdated(f.ctx, f.outdatedInput(1)))(f.T); !slices.Equal(ids(got), []string{rushed.ActionID}) {
		f.Errorf("the rushed action is not the next one: %v", ids(got))
	}
	// Even if it is waiting for its next try.
	if err := f.g.RushReevaluation(f.ctx, rushed.TenantID, rushed.ActionID, policyVersion, f.now); err != nil {
		f.Fatal(err)
	}
	if got := must(f.g.ClaimOutdated(f.ctx, f.outdatedInput(10)))(f.T); !slices.Equal(ids(got), []string{rushed.ActionID, old.ActionID}) {
		f.Errorf("claimed %v", ids(got))
	}

	allowed := f.stage(f.allow())
	for name, call := range map[string][3]string{
		"another version": {old.TenantID, old.ActionID, newVersion},
		"another state":   {allowed.TenantID, allowed.ActionID, policyVersion},
		"unknown":         {"tenant_a", "act_unknown", policyVersion},
	} {
		if err := f.g.RushReevaluation(f.ctx, call[0], call[1], call[2], f.now.Add(time.Second)); err != nil {
			f.Errorf("%s: %v", name, err)
		}
	}
	if got := f.reload(old); !sameTime(got.NextRunAt, f.now.Add(time.Minute)) {
		f.Errorf("next_run_at %v", got.NextRunAt)
	}
	f.wantUnchanged("an action that is not waiting", allowed)
}

func testReevaluationOutcomes(f governed) {
	f.becomeCurrent(newVersion)
	for _, to := range []staging.State{staging.PendingApproval, staging.Approved, staging.Quarantined, staging.Rejected} {
		day := f.limit("day_"+strings.ToLower(string(to)), "user/alice", 5)
		before := f.stage(ask("ops"), limits(day), withVersion("v0"))
		claimed := must(f.g.ClaimOutdated(f.ctx, f.outdatedInput(10)))(f.T)
		if len(claimed) != 1 {
			f.Fatalf("%d outdated actions", len(claimed))
		}
		later := f.at(time.Minute)
		in := later.reevaluateInput(claimed[0], to)
		got := must(f.g.ReevaluateIntent(f.ctx, in))(f.T)

		want := before
		want.PolicyVersion, want.State, want.FailureReason, want.Version, want.UpdatedAt = newVersion, to, in.FailureReason, before.Version+1, later.now
		want.ResultPayload, want.FactSnapshotHash, want.FactSourceVersion, want.FactSnapshot = in.Evaluation, in.Facts.SnapshotHash, in.Facts.SourceVersion, in.Facts.Snapshot
		if in.ApprovalRules != nil {
			want.ApprovalRules = must(json.Marshal(in.ApprovalRules))(f.T)
		}
		status := staging.ReservationHeld
		switch to {
		case staging.PendingApproval:
			want.ApprovalRound, want.RequiredRoutes, want.RoundStartedAt = 2, in.RequiredRoutes, &later.now
		case staging.Approved:
			want.RequiredRoutes, want.ExpiresAt, want.NextRunAt = nil, in.PermitUntil, &later.now
		case staging.Rejected:
			status = staging.ReservationReleased
		}
		if show(got) != show(want) || show(f.reload(before)) != show(want) {
			f.Errorf("%s: got\n%s\nwant\n%s", to, show(got), show(want))
		}
		f.wantStatus(string(to), before, day, 0, status)
		if f.slotHeld(before) != (to != staging.Rejected) {
			f.Errorf("%s: slot held: %v", to, f.slotHeld(before))
		}
		if records := f.chain(before.TenantID, before.ActionID); len(records) != 2 {
			f.Errorf("%s: %d events, want 2", to, len(records))
		}
	}
	if left := must(f.g.ClaimOutdated(f.ctx, f.at(time.Hour/3).outdatedInput(10)))(f.T); len(left) != 0 {
		f.Errorf("still outdated: %v", ids(left))
	}
}

func testReevaluationIsChecked(f governed) {
	it := f.stage(ask("ops"))
	in := f.reevaluateInput(it, staging.Approved)
	if _, err := f.g.ReevaluateIntent(f.ctx, in); !errors.Is(err, ports.ErrVersionNotCurrent) {
		f.Errorf("no version is current: %v", err)
	}
	f.becomeCurrent(newVersion)
	f.becomeCurrent("policy-v3")
	if _, err := f.g.ReevaluateIntent(f.ctx, in); !errors.Is(err, ports.ErrVersionNotCurrent) {
		f.Errorf("a version that was current: %v", err)
	}
	f.becomeCurrent(newVersion)

	unknown := in
	unknown.ActionID = "act_unknown"
	if _, err := f.g.ReevaluateIntent(f.ctx, unknown); !errors.Is(err, ports.ErrNotFound) {
		f.Errorf("an unknown action: %v", err)
	}
	stale := in
	stale.Version++
	got, err := f.g.ReevaluateIntent(f.ctx, stale)
	f.wantConflict("a stale ref", got, err, it)

	broken := errors.New("broken")
	failing := in
	failing.Effects = func(staging.Intent) (ports.Effects, error) { return ports.Effects{}, broken }
	if _, err := f.g.ReevaluateIntent(f.ctx, failing); !errors.Is(err, broken) {
		f.Errorf("failed effects: %v", err)
	}
	f.wantUnchanged("failed effects", it)

	for name, other := range map[string]staging.Intent{"approved": f.stage(f.allow()), "quarantined": f.stage(quarantine()), "rejected": f.stage(refuse())} {
		got, err := f.g.ReevaluateIntent(f.ctx, f.reevaluateInput(other, staging.Rejected))
		f.wantConflict(name, got, err, other)
	}

	late := f.at(30 * time.Minute)
	expired, err := f.g.ReevaluateIntent(f.ctx, late.reevaluateInput(it, staging.Approved))
	if !errors.Is(err, ports.ErrExpired) || expired.State != staging.Expired || expired.PolicyVersion != policyVersion || show(expired) != show(f.reload(it)) {
		f.Errorf("an overdue action: %s, %v", show(expired), err)
	}
}

// A policy that is replaced again and again must not keep an action waiting.
func testReevaluationNeverProlongs(f governed) {
	it := f.stage(ask("ops"))
	for i := range 5 {
		later := f.at(time.Duration(i+1) * 5 * time.Minute)
		version := fmt.Sprint("policy-n", i)
		later.becomeCurrent(version)
		in := later.reevaluateInput(f.reload(it), staging.PendingApproval)
		in.NewVersion = version
		got := must(f.g.ReevaluateIntent(f.ctx, in))(f.T)
		if !got.ExpiresAt.Equal(it.ExpiresAt) || got.ApprovalRound != uint32(i+2) {
			f.Errorf("evaluation %d: until %s in round %d, want %s", i, got.ExpiresAt, got.ApprovalRound, it.ExpiresAt)
		}
	}
	if got := must(f.s.ExpireOverdue(f.ctx, f.at(30*time.Minute).sweepInput()))(f.T); len(got) != 1 {
		f.Errorf("%d expired actions", len(got))
	}
}

func testReevaluationDropsGrants(f governed) {
	it := f.stage(ask("finance", "ops"))
	must(f.s.GrantApproval(f.ctx, f.grantInput(ports.RefOf(it), "finance", "bob", note)))(f.T)
	f.becomeCurrent(newVersion)
	in := f.reevaluateInput(f.reload(it), staging.PendingApproval)
	in.RequiredRoutes, in.ApprovalRules = []string{"finance"}, rulesFor("finance")
	again := must(f.g.ReevaluateIntent(f.ctx, in))(f.T)
	if grants := again.CurrentGrants(must(f.s.ListGrants(f.ctx, it.TenantID, it.ActionID))(f.T)); again.State != staging.PendingApproval || len(grants) != 0 {
		f.Errorf("%s with %d grants", again.State, len(grants))
	}
	// Neither a token of the old round nor one of the old version counts.
	old := f.grantInput(ports.RefOf(again), "finance", "bob", note)
	if _, err := f.s.GrantApproval(f.ctx, old); !errors.Is(err, ports.ErrGrantMismatch) {
		f.Errorf("a token of round 1: %v", err)
	}
	old.Round, old.PolicyVersion = 2, policyVersion
	if _, err := f.s.GrantApproval(f.ctx, old); !errors.Is(err, ports.ErrGrantMismatch) {
		f.Errorf("a token of the old version: %v", err)
	}
	grant := f.grantInput(ports.RefOf(again), "finance", "bob", note)
	grant.Round = 2
	if res := must(f.s.GrantApproval(f.ctx, grant))(f.T); !res.FullyApproved || res.Intent.PolicyVersion != newVersion {
		f.Errorf("a new grant: %+v", res)
	}
}
