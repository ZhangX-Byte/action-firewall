package storetest

import (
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

// The tests in this file are part of Run. They cover approval operations, audit anchors and
// retention (ADR 0001 section 11).

func runOperations(t *testing.T, open func(*testing.T) Harness) {
	for _, tc := range []struct {
		name string
		run  func(fixture)
	}{
		{"PeopleKeepTheirNames", testPeopleKeepTheirNames},
		{"SpellingsOfOnePerson", testSpellingsOfOnePerson},
		{"Reassignment", testReassignment},
		{"ReassignmentIsChecked", testReassignmentIsChecked},
		{"ReassignmentEndsWithTheRound", testReassignmentEndsWithTheRound},
		{"Delegations", testDelegations},
		{"DelegationsAreChecked", testDelegationsAreChecked},
		{"DelegatedGrants", testDelegatedGrants},
		{"DelegatedGrantsAreChecked", testDelegatedGrantsAreChecked},
		{"DelegatedDenials", testDelegatedDenials},
		{"Escalation", testEscalation},
		{"EscalationsStandAlone", testEscalationsStandAlone},
		{"Anchors", testAnchors},
		{"AnchorsSeeLateEvents", testAnchorsSeeLateEvents},
		{"AnchorsAreOneTransaction", testAnchorsAreOneTransaction},
		{"Verifications", testVerifications},
		{"PurgeOutbox", testPurgeOutbox},
		{"PurgeUsage", testPurgeUsage},

		{"ConcurrentReassignmentAndApproval", testConcurrentReassignmentAndApproval},
		{"ConcurrentEndAndUseOfADelegation", testConcurrentEndAndUseOfADelegation},
		{"ConcurrentDelegatedGrantsNeedDistinctPeople", testConcurrentDelegatedGrants},
		{"ConcurrentEscalations", testConcurrentEscalations},
		{"ConcurrentAnchors", testConcurrentAnchors},
		{"ConcurrentAnchorsAndAppends", testConcurrentAnchorsAndAppends},
		{"ConcurrentPurges", testConcurrentPurges},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := open(t)
			tc.run(fixture{T: t, s: h.Store, putV03: h.PutV03, dropUsage: h.DropUsage, ctx: t.Context(), now: baseTime})
		})
	}
}

func (f fixture) reassignInput(ref ports.Ref, route, by, to string, fx ports.EffectsFunc) ports.ReassignInput {
	return ports.ReassignInput{Ref: ref, RouteID: route, By: by, To: to, Reason: "on holiday", Now: f.now, Effects: fx}
}

func logDelegation(d staging.Delegation) ([]audit.Event, error) {
	return []audit.Event{{TenantID: d.TenantID, ActionID: ports.DelegationAudit(d.ID), EventType: "delegation.changed", OccurredAt: d.CreatedAt}}, nil
}

func (f fixture) delegationInput(id, route, from, to string) ports.CreateDelegationInput {
	return ports.CreateDelegationInput{TenantID: "tenant_a", DelegationID: id, RouteID: route, Delegator: from, Delegate: to, Reason: "on holiday",
		EndsAt: f.now.Add(24 * time.Hour), Now: f.now, Audit: logDelegation}
}

func (f fixture) delegate(id, route, from, to string) staging.Delegation {
	f.Helper()
	return must(f.s.CreateDelegation(f.ctx, f.delegationInput(id, route, from, to)))(f.T)
}

func (f fixture) endInput(id, by string) ports.EndDelegationInput {
	return ports.EndDelegationInput{TenantID: "tenant_a", DelegationID: id, By: by, Now: f.now, Audit: logDelegation}
}

func (f fixture) delegations(filter ports.DelegationFilter) (ids []string) {
	f.Helper()
	filter.TenantID, filter.Limit = "tenant_a", 100
	for _, d := range must(f.s.ListDelegations(f.ctx, filter))(f.T) {
		ids = append(ids, d.ID)
	}
	return ids
}

func testPeopleKeepTheirNames(f fixture) {
	for i, name := range []string{"审批人", "Ana Mari\u0301a", "bob ", strings.Repeat("\U0001F600", 128)} {
		it := f.stage(ask("ops", "finance"))
		must(f.s.GrantApproval(f.ctx, f.grantInput(ports.RefOf(it), "ops", name, note)))(f.T)
		if got := must(f.s.ListGrants(f.ctx, it.TenantID, it.ActionID))(f.T); len(got) != 1 || got[0].ApprovedBy != name || got[0].OnBehalfOf != "" || got[0].DelegationID != "" {
			f.Errorf("%d: grants = %+v", i, got)
		}
		review := f.quarantineInput(ports.RefOf(f.stage(quarantine())), note)
		review.ReviewedBy = name
		if got := f.reload(must(f.s.CloseQuarantine(f.ctx, review))(f.T)); got.QuarantineReviewedBy != name {
			f.Errorf("%d: reviewer = %q", i, got.QuarantineReviewedBy)
		}
		resolve := f.resolveInput(ports.RefOf(f.unknown()), ports.ResolvedSucceeded, note)
		resolve.ResolvedBy = name
		if got := f.reload(must(f.s.ResolveManually(f.ctx, resolve))(f.T)); got.ManualResolvedBy != name {
			f.Errorf("%d: resolver = %q", i, got.ManualResolvedBy)
		}
	}
}

// Two spellings of a name never count as two people, and never have each other's rights.
func testSpellingsOfOnePerson(f fixture) {
	const composed, decomposed = "jos\u00e9", "Jose\u0301"
	d := ask("ops", "finance")
	d.ApprovalRules.DistinctApprovers = true
	it := must(f.s.GrantApproval(f.ctx, f.grantInput(ports.RefOf(f.stage(d)), "ops", composed, note)))(f.T).Intent
	if _, err := f.s.GrantApproval(f.ctx, f.grantInput(ports.RefOf(it), "finance", decomposed, note)); !errors.Is(err, ports.ErrSameApprover) {
		f.Errorf("another spelling as the second approver = %v, want ErrSameApprover", err)
	}

	it = f.stage(ask("ops"), func(in *ports.StageInput) { in.Intent.ActorID = composed })
	f.delegate("d1", "ops", decomposed, "dave")
	in := f.grantInput(ports.RefOf(it), "ops", "dave", note)
	in.For = ports.ActingFor{DelegationID: "d1", Person: decomposed}
	if _, err := f.s.GrantApproval(f.ctx, in); !errors.Is(err, ports.ErrSelfApproval) {
		f.Errorf("a right lent by another spelling of the requester = %v, want ErrSelfApproval", err)
	}
	if _, err := f.s.ReassignRoute(f.ctx, f.reassignInput(ports.RefOf(it), "ops", "bob", decomposed, note)); !errors.Is(err, ports.ErrSelfApproval) {
		f.Errorf("a route assigned to another spelling of the requester = %v, want ErrSelfApproval", err)
	}
	if _, err := f.s.CreateDelegation(f.ctx, f.delegationInput("d2", "ops", composed, decomposed)); !errors.Is(err, ports.ErrInvalidInput) {
		f.Errorf("a delegation to another spelling = %v, want ErrInvalidInput", err)
	}

	it = must(f.s.ReassignRoute(f.ctx, f.reassignInput(ports.RefOf(f.stage(ask("ops"))), "ops", "bob", composed, note)))(f.T)
	for _, name := range []string{decomposed, "JOS\u00c9", composed + " "} {
		if _, err := f.s.GrantApproval(f.ctx, f.grantInput(ports.RefOf(it), "ops", name, note)); !errors.Is(err, ports.ErrReassigned) {
			f.Errorf("%q used the right of %q: %v", name, composed, err)
		}
	}
	f.delegate("d3", "ops", "erin", composed)
	in = f.grantInput(ports.RefOf(f.stage(ask("ops"))), "ops", decomposed, note)
	in.For = ports.ActingFor{DelegationID: "d3", Person: "erin"}
	if _, err := f.s.GrantApproval(f.ctx, in); !errors.Is(err, ports.ErrDelegationInvalid) {
		f.Errorf("another spelling of the delegate = %v, want ErrDelegationInvalid", err)
	}
	if _, err := f.s.EndDelegation(f.ctx, f.endInput("d3", decomposed)); !errors.Is(err, ports.ErrDelegationInvalid) {
		f.Errorf("ended by another spelling = %v, want ErrDelegationInvalid", err)
	}
	if got := f.delegations(ports.DelegationFilter{Delegate: decomposed}); len(got) != 0 {
		f.Errorf("another spelling finds %v", got)
	}
}

func testReassignment(f fixture) {
	it := f.stage(ask("ops", "finance"))
	later := f.at(time.Minute)
	moved := must(f.s.ReassignRoute(f.ctx, later.reassignInput(ports.RefOf(it), "ops", "bob", "dave", note)))(f.T)
	if moved.ApprovalRound != 1 || !moved.ExpiresAt.Equal(it.ExpiresAt) || !sameTime(moved.RoundStartedAt, f.now) {
		f.Errorf("the reassigned action = %s", show(moved))
	}
	want := staging.Reassignment{TenantID: it.TenantID, ActionID: it.ActionID, Round: 1, RouteID: "ops", AssignedTo: "dave", AssignedBy: "bob", Reason: "on holiday", AssignedAt: later.now}
	if got := must(f.s.ListReassignments(f.ctx, it.TenantID, it.ActionID))(f.T); len(got) != 1 || asJSON(got[0]) != asJSON(want) {
		f.Errorf("reassignments = %+v, want %+v", got, want)
	}
	for _, name := range []string{"bob", "erin"} {
		if _, err := f.s.GrantApproval(f.ctx, f.grantInput(ports.RefOf(moved), "ops", name, note)); !errors.Is(err, ports.ErrReassigned) {
			f.Errorf("%s = %v, want ErrReassigned", name, err)
		}
	}
	// Nobody but a policy admin names another one, not even the assignee.
	again := f.reassignInput(ports.RefOf(moved), "ops", "dave", "erin", note)
	if _, err := f.s.ReassignRoute(f.ctx, again); !errors.Is(err, ports.ErrReassigned) {
		f.Errorf("reassigned twice = %v, want ErrReassigned", err)
	}
	f.wantUnchanged("a refused reassignment", moved)
	again.By, again.ByAdmin = "root", true
	moved = must(f.s.ReassignRoute(f.ctx, again))(f.T)
	if got := must(f.s.ListReassignments(f.ctx, it.TenantID, it.ActionID))(f.T); len(got) != 1 || moved.AssigneeOf("ops", got) != "erin" || moved.AssigneeOf("finance", got) != "" {
		f.Errorf("after the admin: %+v", got)
	}
	if _, err := f.s.GrantApproval(f.ctx, f.grantInput(ports.RefOf(moved), "ops", "dave", note)); !errors.Is(err, ports.ErrReassigned) {
		f.Errorf("the former assignee = %v, want ErrReassigned", err)
	}
	// The other route is open to all, and the delegate of the assignee decides like him.
	moved = must(f.s.GrantApproval(f.ctx, f.grantInput(ports.RefOf(moved), "finance", "bob", note)))(f.T).Intent
	f.delegate("d1", "ops", "erin", "dave")
	f.delegate("d2", "ops", "bob", "dave")
	in := f.grantInput(ports.RefOf(moved), "ops", "dave", note)
	in.For = ports.ActingFor{DelegationID: "d2", Person: "bob"}
	if _, err := f.s.GrantApproval(f.ctx, in); !errors.Is(err, ports.ErrReassigned) {
		f.Errorf("the delegate of another approver = %v, want ErrReassigned", err)
	}
	in.For = ports.ActingFor{DelegationID: "d1", Person: "erin"}
	if res := must(f.s.GrantApproval(f.ctx, in))(f.T); !res.FullyApproved {
		f.Errorf("the delegate of the assignee = %+v", res)
	}
}

func testReassignmentIsChecked(f fixture) {
	d := ask("ops", "finance", "legal")
	d.ApprovalRules.DistinctApprovers = true
	it := must(f.s.GrantApproval(f.ctx, f.grantInput(ports.RefOf(f.stage(d)), "finance", "bob", note)))(f.T).Intent
	for name, tc := range map[string]struct {
		edit func(*ports.ReassignInput)
		want error
	}{
		"unknown route":         {func(in *ports.ReassignInput) { in.RouteID = "board" }, ports.ErrInvalidRoute},
		"granted route":         {func(in *ports.ReassignInput) { in.RouteID = "finance" }, ports.ErrConflict},
		"to the requester":      {func(in *ports.ReassignInput) { in.To = "ALICE" }, ports.ErrSelfApproval},
		"to the subject":        {func(in *ports.ReassignInput) { in.To = "carol" }, ports.ErrSelfApproval},
		"by the requester":      {func(in *ports.ReassignInput) { in.By, in.ByAdmin = "alice", true }, ports.ErrSelfApproval},
		"to an earlier one":     {func(in *ports.ReassignInput) { in.By, in.To = "erin", "Bob" }, ports.ErrSameApprover},
		"to oneself":            {func(in *ports.ReassignInput) { in.To = "erin" }, ports.ErrInvalidInput},
		"to nobody":             {func(in *ports.ReassignInput) { in.To = "" }, ports.ErrInvalidInput},
		"name with a line feed": {func(in *ports.ReassignInput) { in.To = "da\nve" }, ports.ErrInvalidInput},
		"stale version":         {func(in *ports.ReassignInput) { in.Version-- }, ports.ErrConflict},
	} {
		in := f.reassignInput(ports.RefOf(it), "ops", "erin", "dave", note)
		tc.edit(&in)
		if _, err := f.s.ReassignRoute(f.ctx, in); !errors.Is(err, tc.want) {
			f.Errorf("%s = %v, want %v", name, err, tc.want)
		}
		f.wantUnchanged(name, it)
	}
	if got := must(f.s.ListReassignments(f.ctx, it.TenantID, it.ActionID))(f.T); len(got) != 0 {
		f.Errorf("refused reassignments are stored: %+v", got)
	}
	failing := errors.New("no audit")
	if _, err := f.s.ReassignRoute(f.ctx, f.reassignInput(ports.RefOf(it), "ops", "erin", "dave", func(staging.Intent) (ports.Effects, error) { return ports.Effects{}, failing })); !errors.Is(err, failing) {
		f.Errorf("a failed audit = %v", err)
	}
	if got := must(f.s.ListReassignments(f.ctx, it.TenantID, it.ActionID))(f.T); len(got) != 0 {
		f.Errorf("a reassignment without its audit event is stored: %+v", got)
	}
}

func testReassignmentEndsWithTheRound(f fixture) {
	it := f.stage(ask("ops"))
	it = must(f.s.ReassignRoute(f.ctx, f.reassignInput(ports.RefOf(it), "ops", "bob", "dave", note)))(f.T)
	must(f.s.GrantApproval(f.ctx, f.grantInput(ports.RefOf(it), "ops", "dave", note)))(f.T)
	it = must(f.s.ClaimNext(f.ctx, f.claimInput(1)))(f.T)[0]
	later := f.at(time.Minute)
	it = must(f.s.FinishRecheck(f.ctx, ports.FinishRecheckInput{Ref: ports.RefOf(it), To: staging.PendingApproval, RequiredRoutes: []string{"ops"},
		ExpiresAt: f.now.Add(time.Hour), ApprovalRules: rulesFor("ops"), Now: later.now, Effects: note}))(f.T)
	if !sameTime(it.RoundStartedAt, later.now) {
		f.Errorf("the second round began at %v", it.RoundStartedAt)
	}
	in := f.grantInput(ports.RefOf(it), "ops", "erin", note)
	in.Round = 2
	if res := must(f.s.GrantApproval(f.ctx, in))(f.T); !res.FullyApproved {
		f.Errorf("anybody in the second round = %+v", res)
	}
	if got := must(f.s.ListReassignments(f.ctx, it.TenantID, it.ActionID))(f.T); len(got) != 1 || it.AssigneeOf("ops", got) != "" {
		f.Errorf("the reassignment of the first round = %+v", got)
	}
}

func testDelegations(f fixture) {
	first := f.delegate("d1", "ops", "bob", "审批人")
	want := staging.Delegation{TenantID: "tenant_a", ID: "d1", RouteID: "ops", Delegator: "bob", Delegate: "审批人", Reason: "on holiday", CreatedAt: f.now, EndsAt: f.now.Add(24 * time.Hour)}
	if got := must(f.s.ListDelegations(f.ctx, ports.DelegationFilter{TenantID: "tenant_a", DelegationID: "d1", Limit: 1}))(f.T); len(got) != 1 || asJSON(got[0]) != asJSON(want) || asJSON(first) != asJSON(want) {
		f.Errorf("stored %+v, returned %+v, want %+v", got, first, want)
	}
	f.at(time.Second).delegate("d2", "finance", "erin", "bob")
	f.at(2*time.Second).delegate("d3", "ops", "bob", "dave")
	other := f.delegationInput("d1", "ops", "bob", "dave")
	other.TenantID = "tenant_b"
	must(f.s.CreateDelegation(f.ctx, other))(f.T)

	later := f.at(time.Hour)
	ended := must(f.s.EndDelegation(f.ctx, later.endInput("d3", "dave")))(f.T)
	if !sameTime(ended.EndedAt, later.now) || ended.EndedBy != "dave" || ended.ActiveAt(later.now) {
		f.Errorf("ended = %+v", ended)
	}
	if again, err := f.s.EndDelegation(f.ctx, later.at(time.Hour).endInput("d3", "bob")); !errors.Is(err, ports.ErrDelegationEnded) || asJSON(again) != asJSON(ended) {
		f.Errorf("ended twice = %+v, %v, want the first end", again, err)
	}
	if got, err := f.s.EndDelegation(f.ctx, f.at(24*time.Hour).endInput("d1", "bob")); !errors.Is(err, ports.ErrDelegationEnded) || got.EndedAt != nil {
		f.Errorf("ended after its time = %+v, %v", got, err)
	}
	for name, tc := range map[string]struct {
		filter ports.DelegationFilter
		want   []string
	}{
		"all":            {ports.DelegationFilter{}, []string{"d3", "d2", "d1"}},
		"active":         {ports.DelegationFilter{ActiveAt: later.now}, []string{"d2", "d1"}},
		"later":          {ports.DelegationFilter{ActiveAt: f.now.Add(24 * time.Hour)}, []string{"d2"}},
		"of a delegator": {ports.DelegationFilter{Delegator: "bob"}, []string{"d3", "d1"}},
		"of a delegate":  {ports.DelegationFilter{Delegate: "bob"}, []string{"d2"}},
		"of a route":     {ports.DelegationFilter{RouteID: "ops", ActiveAt: later.now}, []string{"d1"}},
		"malformed":      {ports.DelegationFilter{RouteID: "审批"}, nil},
	} {
		if got := f.delegations(tc.filter); !slices.Equal(got, tc.want) {
			f.Errorf("%s: %v, want %v", name, got, tc.want)
		}
	}
	if n := len(f.chain("tenant_a", ports.DelegationAudit("d3"))); n != 2 {
		f.Errorf("%d events of d3, want 2", n)
	}
	admin := f.endInput("d2", "root")
	admin.ByAdmin = true
	must(f.s.EndDelegation(f.ctx, admin))(f.T)
}

func testDelegationsAreChecked(f fixture) {
	f.delegate("d1", "ops", "bob", "dave")
	failing := errors.New("no audit")
	for name, tc := range map[string]struct {
		edit func(*ports.CreateDelegationInput)
		want error
	}{
		"used id":       {func(in *ports.CreateDelegationInput) { in.DelegationID = "d1" }, ports.ErrConflict},
		"too long":      {func(in *ports.CreateDelegationInput) { in.EndsAt = f.now.Add(staging.MaxDelegation + time.Microsecond) }, ports.ErrInvalidInput},
		"over already":  {func(in *ports.CreateDelegationInput) { in.EndsAt = f.now }, ports.ErrInvalidInput},
		"to oneself":    {func(in *ports.CreateDelegationInput) { in.Delegate = "Bob" }, ports.ErrInvalidInput},
		"malformed id":  {func(in *ports.CreateDelegationInput) { in.DelegationID = "d 2" }, ports.ErrInvalidInput},
		"without audit": {func(in *ports.CreateDelegationInput) { in.Audit = nil }, ports.ErrInvalidInput},
		"without events": {func(in *ports.CreateDelegationInput) {
			in.Audit = func(staging.Delegation) ([]audit.Event, error) { return nil, nil }
		}, ports.ErrInvalidEffects},
		"failed audit": {func(in *ports.CreateDelegationInput) {
			in.Audit = func(staging.Delegation) ([]audit.Event, error) { return nil, failing }
		}, failing},
	} {
		in := f.delegationInput("d2", "ops", "bob", "dave")
		tc.edit(&in)
		if _, err := f.s.CreateDelegation(f.ctx, in); !errors.Is(err, tc.want) {
			f.Errorf("%s = %v, want %v", name, err, tc.want)
		}
	}
	longest := f.delegationInput("d3", "ops", "bob", "dave")
	longest.EndsAt = f.now.Add(staging.MaxDelegation)
	must(f.s.CreateDelegation(f.ctx, longest))(f.T)

	stranger, unknown, silent := f.endInput("d1", "erin"), f.endInput("d9", "bob"), f.endInput("d1", "bob")
	silent.Audit = func(staging.Delegation) ([]audit.Event, error) { return nil, failing }
	for name, tc := range map[string]struct {
		in   ports.EndDelegationInput
		want error
	}{"a stranger": {stranger, ports.ErrDelegationInvalid}, "an unknown one": {unknown, ports.ErrDelegationInvalid}, "a failed audit": {silent, failing}} {
		if _, err := f.s.EndDelegation(f.ctx, tc.in); !errors.Is(err, tc.want) {
			f.Errorf("%s = %v, want %v", name, err, tc.want)
		}
	}
	if got := f.delegations(ports.DelegationFilter{ActiveAt: f.now}); !slices.Equal(got, []string{"d3", "d1"}) {
		f.Errorf("active = %v", got)
	}
}

func testDelegatedGrants(f fixture) {
	f.delegate("d1", "ops", "bob", "dave")
	d := ask("ops", "finance", "legal")
	d.ApprovalRules.DistinctApprovers = true
	in := f.grantInput(ports.RefOf(f.stage(d)), "ops", "dave", note)
	in.For = ports.ActingFor{DelegationID: "d1", Person: "bob"}
	res := must(f.s.GrantApproval(f.ctx, in))(f.T)
	stored := must(f.s.ListGrants(f.ctx, res.Intent.TenantID, res.Intent.ActionID))(f.T)
	if len(stored) != 1 || asJSON(stored[0]) != asJSON(res.Grant) || res.Grant.ApprovedBy != "dave" || res.Grant.OnBehalfOf != "bob" || res.Grant.DelegationID != "d1" {
		f.Errorf("grant = %+v, stored %+v", res.Grant, stored)
	}
	for _, name := range []string{"dave", "BOB"} { // both are used up
		if _, err := f.s.GrantApproval(f.ctx, f.grantInput(ports.RefOf(res.Intent), "finance", name, note)); !errors.Is(err, ports.ErrSameApprover) {
			f.Errorf("%s on another route = %v, want ErrSameApprover", name, err)
		}
	}
	next := must(f.s.GrantApproval(f.ctx, f.grantInput(ports.RefOf(res.Intent), "finance", "erin", note)))(f.T)
	f.delegate("d2", "legal", "frank", "erin")
	f.delegate("d3", "legal", "bob", "grace")
	for _, lent := range []ports.ActingFor{{DelegationID: "d2", Person: "frank"}, {DelegationID: "d3", Person: "bob"}} {
		in := f.grantInput(ports.RefOf(next.Intent), "legal", map[string]string{"d2": "erin", "d3": "grace"}[lent.DelegationID], note)
		in.For = lent
		if _, err := f.s.GrantApproval(f.ctx, in); !errors.Is(err, ports.ErrSameApprover) {
			f.Errorf("a used person through %s = %v, want ErrSameApprover", lent.DelegationID, err)
		}
	}
	// A grant counts although its delegation ends later.
	must(f.s.EndDelegation(f.ctx, f.endInput("d1", "bob")))(f.T)
	if last := must(f.s.GrantApproval(f.ctx, f.grantInput(ports.RefOf(next.Intent), "legal", "grace", note)))(f.T); !last.FullyApproved {
		f.Errorf("the last route = %+v", last)
	}
}

func testDelegatedGrantsAreChecked(f fixture) {
	f.delegate("d1", "ops", "bob", "dave")
	f.delegate("chain", "ops", "dave", "erin")
	f.delegate("self", "ops", "alice", "dave")
	f.delegate("subject", "ops", "bob", "carol")
	f.delegate("ended", "ops", "bob", "dave")
	must(f.s.EndDelegation(f.ctx, f.endInput("ended", "bob")))(f.T)
	foreign := f.delegationInput("foreign", "ops", "bob", "dave")
	foreign.TenantID = "tenant_b"
	must(f.s.CreateDelegation(f.ctx, foreign))(f.T)

	open := ask("ops", "finance")
	open.ApprovalRules.Routes = map[string]staging.RouteRule{"ops": {}, "finance": {}} // everybody may approve an own action
	it := f.stage(open)
	good := f.grantInput(ports.RefOf(it), "ops", "dave", note)
	good.For = ports.ActingFor{DelegationID: "d1", Person: "bob"}
	for name, tc := range map[string]struct {
		edit func(*ports.GrantInput)
		want error
	}{
		"unknown":        {func(in *ports.GrantInput) { in.For.DelegationID = "d9" }, ports.ErrDelegationInvalid},
		"other tenant":   {func(in *ports.GrantInput) { in.For.DelegationID = "foreign" }, ports.ErrDelegationInvalid},
		"other route":    {func(in *ports.GrantInput) { in.RouteID = "finance" }, ports.ErrDelegationInvalid},
		"other delegate": {func(in *ports.GrantInput) { in.ApprovedBy = "erin" }, ports.ErrDelegationInvalid},
		// Erin has a right of dave, but dave has that of bob only for himself.
		"not further": {func(in *ports.GrantInput) {
			in.ApprovedBy, in.For = "erin", ports.ActingFor{DelegationID: "chain", Person: "bob"}
		}, ports.ErrDelegationInvalid},
		"ended":         {func(in *ports.GrantInput) { in.For.DelegationID = "ended" }, ports.ErrDelegationEnded},
		"after its end": {func(in *ports.GrantInput) { *in = f.at(24 * time.Hour).late(*in) }, ports.ErrDelegationEnded},
		"lent by the requester": {func(in *ports.GrantInput) {
			in.For = ports.ActingFor{DelegationID: "self", Person: "alice"}
		}, ports.ErrSelfApproval},
		"lent to the subject": {func(in *ports.GrantInput) {
			in.ApprovedBy, in.For.DelegationID = "carol", "subject"
		}, ports.ErrSelfApproval},
		"for oneself":          {func(in *ports.GrantInput) { in.ApprovedBy = "bob" }, ports.ErrInvalidInput},
		"without a delegation": {func(in *ports.GrantInput) { in.For.DelegationID = "" }, ports.ErrInvalidInput},
	} {
		in := good
		if name == "after its end" { // an action that lives longer than the delegation
			in.Ref = ports.RefOf(f.stage(open, func(in *ports.StageInput) { in.Intent.ExpiresAt = f.now.Add(7 * 24 * time.Hour) }))
		}
		tc.edit(&in)
		if _, err := f.s.GrantApproval(f.ctx, in); !errors.Is(err, tc.want) {
			f.Errorf("%s = %v, want %v", name, err, tc.want)
		}
		f.wantUnchanged(name, it)
	}
	must(f.s.GrantApproval(f.ctx, good))(f.T) // the token was not used up
}

// late moves a grant to the time of the fixture.
func (f fixture) late(in ports.GrantInput) ports.GrantInput {
	in.Now, in.TokenExpires, in.PermitUntil = f.now, f.now.Add(time.Minute), f.now.Add(window)
	return in
}

func testDelegatedDenials(f fixture) {
	f.delegate("d1", "ops", "bob", "dave")
	f.delegate("d2", "legal", "bob", "dave")
	it := f.stage(ask("ops", "finance"))
	it = must(f.s.ReassignRoute(f.ctx, f.reassignInput(ports.RefOf(it), "ops", "bob", "erin", note)))(f.T)
	in := ports.DenyInput{Ref: ports.RefOf(it), DeniedBy: "dave", For: ports.ActingFor{DelegationID: "d2", Person: "bob"}, Now: f.now, Effects: note}
	if _, err := f.s.DenyApproval(f.ctx, in); !errors.Is(err, ports.ErrDelegationInvalid) {
		f.Errorf("a delegation for a route that is not asked = %v, want ErrDelegationInvalid", err)
	}
	f.wantUnchanged("a refused denial", it)
	in.For.DelegationID = "d1"
	if got := must(f.s.DenyApproval(f.ctx, in))(f.T); got.State != staging.Rejected {
		f.Errorf("a delegated denial = %s", show(got))
	}
}

func (f fixture) escalateInput(after time.Duration, limit int) ports.EscalateInput {
	return ports.EscalateInput{ToolName: "refund", WaitingSince: f.now.Add(-after), Limit: limit, Now: f.now, Effects: remind}
}

// remind sends one message per escalation.
func remind(after staging.Intent) (ports.Effects, error) {
	fx, err := note(after)
	fx.Outbox = []ports.OutboxMessage{{Kind: "channel", Payload: json.RawMessage(fmt.Sprintf(`{"action":%q,"round":%d}`, after.ActionID, after.ApprovalRound))}}
	return fx, err
}

func testEscalation(f fixture) {
	long := func(in *ports.StageInput) { in.Intent.ExpiresAt = f.now.Add(24 * time.Hour) }
	old := f.stage(ask("ops", "finance"), long)
	short := f.at(time.Minute).stage(ask("ops"), func(in *ports.StageInput) { in.Intent.ExpiresAt = f.now.Add(time.Hour) })
	young := f.at(time.Hour).stage(ask("ops"), long)
	f.stage(ask("ops"), long, func(in *ports.StageInput) { in.Intent.ToolName = "payout" })
	f.stage(f.allow(), long)
	v03 := f.input(ask("ops"), long).Intent
	v03.State, v03.RequiredRoutes, v03.CreatedAt, v03.UpdatedAt = staging.PendingApproval, []string{"ops"}, f.now.Add(-time.Hour), f.now
	f.putV03(f.T, v03, true)

	at := f.at(time.Hour)
	if got := must(f.s.EscalateWaiting(f.ctx, f.at(59*time.Minute).escalateInput(2*time.Hour, 10)))(f.T); len(got) != 0 {
		f.Errorf("too early: %v", ids(got))
	}
	// A grant does not begin a round.
	old = must(f.s.GrantApproval(f.ctx, f.at(30*time.Minute).late(f.grantInput(ports.RefOf(old), "ops", "bob", note))))(f.T).Intent
	first := must(f.s.EscalateWaiting(f.ctx, at.escalateInput(time.Hour, 1)))(f.T)
	rest := must(f.s.EscalateWaiting(f.ctx, at.escalateInput(time.Hour, 10)))(f.T)
	if got := append(ids(first), ids(rest)...); !slices.Equal(got, []string{v03.ActionID, old.ActionID}) {
		f.Errorf("escalated %v, want the oldest first: %v (not %s, which is over, and not %s)", got, []string{v03.ActionID, old.ActionID}, short.ActionID, young.ActionID)
	}
	after := f.reload(old)
	if !sameTime(after.EscalatedAt, at.now) || after.Version != old.Version || !after.UpdatedAt.Equal(old.UpdatedAt) || after.State != old.State {
		f.Errorf("the escalated action = %s", show(after))
	}
	if got := must(f.s.EscalateWaiting(f.ctx, f.at(3*time.Hour).escalateInput(2*time.Hour, 10)))(f.T); !slices.Equal(ids(got), []string{young.ActionID}) {
		f.Errorf("later: %v, want only %s", ids(got), young.ActionID)
	}
	if got := f.messages(f.at(4*time.Hour).now, time.Minute, 10); len(got) != 3 {
		f.Errorf("%d messages, want 3", len(got))
	}
	// The approval that somebody had on the screen still fits, and a new round starts anew.
	grant := f.at(4 * time.Hour).late(f.grantInput(ports.RefOf(old), "finance", "bob", note))
	it := must(f.s.GrantApproval(f.ctx, grant))(f.T).Intent
	next := f.at(4 * time.Hour)
	it = must(f.s.ClaimIntent(f.ctx, ports.ClaimIntentInput{Ref: ports.RefOf(it), WorkerID: "w", Lease: time.Minute, Now: next.now, Effects: note}))(f.T)
	it = must(f.s.FinishRecheck(f.ctx, ports.FinishRecheckInput{Ref: ports.RefOf(it), To: staging.PendingApproval, RequiredRoutes: []string{"ops"},
		ExpiresAt: next.now.Add(12 * time.Hour), ApprovalRules: rulesFor("ops"), Now: next.now, Effects: note}))(f.T)
	if it.EscalatedAt != nil || !sameTime(it.RoundStartedAt, next.now) {
		f.Errorf("the new round = %s", show(it))
	}
	if got := must(f.s.EscalateWaiting(f.ctx, next.at(59*time.Minute).escalateInput(time.Hour, 10)))(f.T); len(got) != 0 {
		f.Errorf("the new round too early: %v", ids(got))
	}
	if got := must(f.s.EscalateWaiting(f.ctx, next.at(time.Hour).escalateInput(time.Hour, 10)))(f.T); !slices.Equal(ids(got), []string{it.ActionID}) {
		f.Errorf("the new round = %v", ids(got))
	}
}

func testEscalationsStandAlone(f fixture) {
	bad := f.stage(ask("ops"))
	good := f.at(time.Second).stage(ask("ops"))
	in := f.at(10*time.Minute).escalateInput(time.Minute, 10)
	broken := errors.New("broken")
	in.Effects = func(after staging.Intent) (ports.Effects, error) {
		if after.ActionID == bad.ActionID {
			return ports.Effects{}, broken
		}
		return remind(after)
	}
	got, err := f.s.EscalateWaiting(f.ctx, in)
	if !errors.Is(err, broken) || !slices.Equal(ids(got), []string{good.ActionID}) {
		f.Errorf("one bad row: %v, %v", ids(got), err)
	}
	f.wantUnchanged("a failed escalation", bad)
	in.Effects = remind // it is still due
	if got := must(f.s.EscalateWaiting(f.ctx, in))(f.T); !slices.Equal(ids(got), []string{bad.ActionID}) {
		f.Errorf("the next sweep: %v", ids(got))
	}
}

func (f fixture) happen(tenantID, actionID string) {
	f.Helper()
	if err := f.s.AppendAudit(f.ctx, audit.Event{TenantID: tenantID, ActionID: actionID, EventType: "x", OccurredAt: f.now}); err != nil {
		f.Fatal(err)
	}
}

// closeAll closes every hour that is due and checks the roots.
func (f fixture) closeAll() []ports.Anchor {
	f.Helper()
	var out []ports.Anchor
	for {
		a, closed, err := f.s.CloseAnchor(f.ctx, ports.CloseAnchorInput{Now: f.now})
		if err != nil {
			f.Fatal(err)
		}
		if !closed {
			f.checkAnchors()
			return out
		}
		out = append(out, a)
	}
}

// checkAnchors computes every anchor from its lines.
func (f fixture) checkAnchors() {
	f.Helper()
	previous := ports.Anchor{Root: audit.ZeroHash}
	for _, a := range must(f.s.ListAnchors(f.ctx, time.Time{}, 1000))(f.T) {
		if !previous.Hour.IsZero() && !a.Hour.Equal(previous.Hour.Add(time.Hour)) {
			f.Errorf("anchor %s follows %s", a.Hour, previous.Hour)
		}
		h, chains, events := ports.NewAnchorHash(previous.Root, a.Hour), uint64(0), uint64(0)
		for _, c := range f.lines(a.Hour) {
			h.Add(c.ChainHead)
			chains, events = chains+1, events+c.Events
			if c.Stored != c.Hash || !c.Hour.Equal(a.Hour) {
				f.Errorf("line %+v does not fit its chain", c)
			}
		}
		if a.Root != h.Root() || a.PreviousRoot != previous.Root || a.Chains != chains || a.Events != events {
			f.Errorf("anchor %+v has %d chains, %d events and the root %s", a, chains, events, h.Root())
		}
		previous = a
	}
}

// lines reads them in pages of 2.
func (f fixture) lines(hour time.Time) (out []ports.AnchoredChain) {
	f.Helper()
	var after audit.ChainHead
	for {
		page := must(f.s.AnchoredChains(f.ctx, hour, after, 2))(f.T)
		if out = append(out, page...); len(page) < 2 {
			return out
		}
		after = page[1].ChainHead
	}
}

func (f fixture) wantLines(name string, hour time.Time, want ...string) {
	f.Helper()
	var got []string
	for _, c := range f.lines(hour) {
		got = append(got, fmt.Sprintf("%s/%s %d +%d", c.TenantID, c.ActionID, c.Seq, c.Events))
	}
	if !slices.Equal(got, want) {
		f.Errorf("%s: lines %q, want %q", name, got, want)
	}
}

func testAnchors(f fixture) {
	hour := f.now.Truncate(time.Hour) // the fixture's time is 4:05 past it
	if _, found, err := f.s.LatestAnchor(f.ctx); found || err != nil {
		f.Errorf("an anchor of nothing: %v, %v", found, err)
	}
	f.at(-90*24*time.Hour).happen("tenant_a", "ancient")
	f.happen("tenant_b", "act_1")
	f.happen("tenant_a", "act_2")
	f.happen("tenant_a", "act_2")
	f.at(time.Hour).happen("tenant_a", "act_2") // belongs to the next hour
	at := f
	at.now = hour.Add(time.Hour + ports.AnchorDelay - time.Microsecond)
	first := at.closeAll()
	if len(first) != 1 || !first[0].Hour.Equal(hour.Add(-time.Hour)) || first[0].PreviousRoot != audit.ZeroHash {
		f.Fatalf("the first anchor = %+v, want that of the hour before", first)
	}
	f.wantLines("the first anchor", hour.Add(-time.Hour), "tenant_a/ancient 1 +1")

	at.now = at.now.Add(time.Microsecond)
	if got := at.closeAll(); len(got) != 1 || !got[0].Hour.Equal(hour) || got[0].Chains != 2 || got[0].Events != 3 || !got[0].ClosedAt.Equal(at.now) {
		f.Fatalf("the hour = %+v", got)
	}
	f.wantLines("the hour", hour, "tenant_a/act_2 2 +2", "tenant_b/act_1 1 +1")

	at.now = at.now.Add(3 * time.Hour) // nobody was there for a while, and little happened
	if got := at.closeAll(); len(got) != 3 || got[0].Events != 1 || got[1].Chains != 0 || got[1].Root == got[0].Root || got[2].PreviousRoot != got[1].Root {
		f.Errorf("the hours after = %+v", got)
	}
	f.wantLines("the next hour", hour.Add(time.Hour), "tenant_a/act_2 3 +1")
	if latest, found, err := f.s.LatestAnchor(f.ctx); err != nil || !found || !latest.Hour.Equal(hour.Add(3*time.Hour)) {
		f.Errorf("latest = %+v, %v, %v", latest, found, err)
	}
	if got := must(f.s.ListAnchors(f.ctx, hour, 2))(f.T); len(got) != 2 || !got[0].Hour.Equal(hour.Add(time.Hour)) {
		f.Errorf("a page of anchors = %+v", got)
	}
}

func testAnchorsSeeLateEvents(f fixture) {
	hour := f.now.Truncate(time.Hour)
	f.happen("tenant_a", "act_1")
	at := f
	at.now = hour.Add(time.Hour + ports.AnchorDelay)
	at.closeAll()
	// Their transactions were slow, or the clock of their process was.
	f.happen("tenant_a", "act_1")
	f.happen("tenant_a", "act_2")
	f.at(time.Hour).happen("tenant_a", "act_3")
	at.now = at.now.Add(time.Hour)
	at.closeAll()
	f.wantLines("the closed hour", hour, "tenant_a/act_1 1 +1")
	f.wantLines("the hour that saw them", hour.Add(time.Hour), "tenant_a/act_1 2 +1", "tenant_a/act_2 1 +1", "tenant_a/act_3 1 +1")
	at.now = at.now.Add(time.Hour)
	at.closeAll()
	f.wantLines("nothing is seen twice", hour.Add(2*time.Hour))
}

func testAnchorsAreOneTransaction(f fixture) {
	hour := f.now.Truncate(time.Hour)
	f.happen("tenant_a", "act_1")
	in := ports.CloseAnchorInput{Now: hour.Add(2 * time.Hour), Outbox: func(ports.Anchor) ([]ports.OutboxMessage, error) { return nil, errors.New("no") }}
	if _, closed, err := f.s.CloseAnchor(f.ctx, in); err == nil || closed {
		f.Fatalf("a failed message = %v, %v", closed, err)
	}
	if _, found, _ := f.s.LatestAnchor(f.ctx); found || len(f.lines(hour)) != 0 {
		f.Error("an anchor without its message was stored")
	}
	in.Outbox = func(a ports.Anchor) ([]ports.OutboxMessage, error) {
		b, err := json.Marshal(a)
		return []ports.OutboxMessage{{ID: "anchor_1", Kind: "anchor", Payload: b}}, err
	}
	a, closed, err := f.s.CloseAnchor(f.ctx, in)
	if err != nil || !closed || a.Chains != 1 {
		f.Fatalf("anchor = %+v, %v, %v", a, closed, err)
	}
	sent := f.messages(in.Now, time.Minute, 10)
	var told ports.Anchor
	if len(sent) != 1 || sent[0].TenantID != release.AuditTenant || sent[0].ActionID != ports.AnchorAudit || json.Unmarshal(sent[0].Payload, &told) != nil || told != a {
		f.Errorf("sent %+v, want %+v", sent, a)
	}
	// Giving it up is an event like any other.
	if err := f.s.MarkDead(f.ctx, ports.DeliveryFailure{EventID: "anchor_1", Attempts: 1, Error: "gone"}, in.Now,
		audit.Event{TenantID: release.AuditTenant, ActionID: ports.AnchorAudit, EventType: "anchor.failed", OccurredAt: in.Now}); err != nil {
		f.Error(err)
	}
}

func testVerifications(f fixture) {
	claim := func(at time.Duration, owner string) bool {
		f.Helper()
		return must(f.s.ClaimVerification(f.ctx, ports.VerificationClaim{Owner: owner, Every: 24 * time.Hour, Lease: time.Hour, Now: f.now.Add(at)}))(f.T)
	}
	if _, found, err := f.s.LastVerification(f.ctx); found || err != nil {
		f.Errorf("a verification that nobody made: %v, %v", found, err)
	}
	v := ports.Verification{StartedAt: f.now, FinishedAt: f.now.Add(time.Minute), Through: f.now.Truncate(time.Hour), Rechecked: f.now.Add(-9 * time.Hour).Truncate(time.Hour), Reread: f.now.Add(-8 * time.Hour).Truncate(time.Hour), Anchors: 1, Chains: 2, Events: 3, Breaks: 4, Complete: true, Detail: "审计"}
	if err := f.s.FinishVerification(f.ctx, "w1", v); !errors.Is(err, ports.ErrConflict) {
		f.Errorf("a result without a claim = %v, want ErrConflict", err)
	}
	if !claim(0, "w1") || claim(59*time.Minute, "w2") || !claim(time.Hour, "w2") {
		f.Error("a claim has to last for its lease and no longer")
	}
	if err := f.s.FinishVerification(f.ctx, "w1", v); !errors.Is(err, ports.ErrConflict) {
		f.Errorf("the result of the first owner = %v, want ErrConflict", err)
	}
	if err := f.s.FinishVerification(f.ctx, "w2", v); err != nil {
		f.Fatal(err)
	}
	if got, found, err := f.s.LastVerification(f.ctx); err != nil || !found || got != v {
		f.Errorf("last = %+v, %v, %v, want %+v", got, found, err, v)
	}
	if claim(24*time.Hour, "w1") || !claim(24*time.Hour+time.Minute, "w1") {
		f.Error("the next one is due a day after the last was finished")
	}
	if got, found, err := f.s.LastVerification(f.ctx); err != nil || !found || got != v {
		f.Errorf("a claim hides the last result: %+v, %v, %v", got, found, err)
	}
}

func testPurgeOutbox(f fixture) {
	f.post(ports.OutboxMessage{ID: "m1", Kind: "x", Payload: json.RawMessage(`{}`)}, ports.OutboxMessage{ID: "m2", Kind: "x", Payload: json.RawMessage(`{}`)},
		ports.OutboxMessage{ID: "m3", Kind: "x", Payload: json.RawMessage(`{}`)}, ports.OutboxMessage{ID: "open", Kind: "x", Payload: json.RawMessage(`{}`)})
	dead := f.post(ports.OutboxMessage{ID: "dead", Kind: "x", Payload: json.RawMessage(`{}`)})
	f.messages(f.now, time.Minute, 10)
	for i, id := range []string{"m1", "m2", "m3"} {
		if err := f.s.MarkDelivered(f.ctx, id, f.now.Add(time.Duration(i)*time.Hour)); err != nil {
			f.Fatal(err)
		}
	}
	if err := f.s.MarkDead(f.ctx, ports.DeliveryFailure{EventID: "dead", Attempts: 1}, f.now, audit.Event{TenantID: dead.TenantID, ActionID: dead.ActionID, EventType: "x", OccurredAt: f.now}); err != nil {
		f.Fatal(err)
	}
	purge := func(before time.Time, limit int) int {
		f.Helper()
		return must(f.s.PurgeOutbox(f.ctx, ports.PurgeOutboxInput{DeliveredBefore: before, Limit: limit}))(f.T)
	}
	cut := f.now.Add(2 * time.Hour)
	if got := []int{purge(cut, 1), purge(cut, 10), purge(cut, 10)}; !slices.Equal(got, []int{1, 1, 0}) {
		f.Errorf("purged %v", got)
	}
	if err := f.s.MarkDelivered(f.ctx, "m1", f.now); !errors.Is(err, ports.ErrNotFound) {
		f.Errorf("a removed message = %v, want ErrNotFound", err)
	}
	if err := f.s.MarkDelivered(f.ctx, "m3", f.now); err != nil {
		f.Errorf("a younger message: %v", err)
	}
	if err := f.s.MarkDelivered(f.ctx, "dead", f.now); !errors.Is(err, ports.ErrConflict) {
		f.Errorf("a dead message = %v, want ErrConflict", err)
	}
	if left := f.messages(f.now.Add(time.Hour), time.Minute, 10); len(left) != 1 || left[0].ID != "open" {
		f.Errorf("open messages = %+v", left)
	}
	if _, err := f.s.PurgeOutbox(f.ctx, ports.PurgeOutboxInput{Limit: 1}); !errors.Is(err, ports.ErrInvalidInput) {
		f.Errorf("without a time = %v", err)
	}
}

func testPurgeUsage(f fixture) {
	specs := []staging.CounterSpec{{Name: "recent", Dimension: staging.DimensionActor, Window: time.Hour}}
	stage := func(d staging.InitialDecision, principal string) staging.Intent {
		f.Helper()
		return f.stage(d, limits(f.limit("day", principal, 5)), func(in *ports.StageInput) { in.Counters = specs })
	}
	done := stage(ask("ops"), "user/denied")
	must(f.s.DenyApproval(f.ctx, ports.DenyInput{Ref: ports.RefOf(done), DeniedBy: "bob", Now: f.now, Effects: note}))(f.T)
	waiting, held := stage(ask("ops"), "user/waiting"), stage(quarantine(), "user/quarantined")
	f.limits = []staging.LimitReservation{f.limit("day", "user/unknown", 5)}
	unknown := f.unknown()
	f.limits = nil
	purge := func(after time.Duration) int {
		f.Helper()
		return must(f.s.PurgeUsage(f.ctx, ports.PurgeUsageInput{Now: f.now.Truncate(24 * time.Hour).Add(after), Limit: 10}))(f.T)
	}
	if n := purge(ports.UsageRetention + ports.LongestWindow); n != 0 {
		f.Errorf("%d rows removed too early", n)
	}
	if n := purge(ports.UsageRetention + ports.LongestWindow + time.Microsecond); n != 1 {
		f.Errorf("%d rows removed, want that of the denied action", n)
	}
	if _, found := f.row(done, f.limit("day", "user/denied", 5)); found {
		f.Error("the row of the denied action is left")
	}
	for name, it := range map[string]staging.Intent{"user/waiting": waiting, "user/quarantined": held, "user/unknown": unknown} {
		f.wantSums(name, it, f.limit("day", name, 5), 5, 0)
	}
	if got := f.ledger(ports.UsageFilter{TenantID: "tenant_a", LimitName: ports.SubmissionsLimit}); len(got) == 0 {
		f.Error("the rows that submissions lock are gone")
	}
	// Once the action is resolved, its row has the sum and can go.
	must(f.s.ResolveManually(f.ctx, f.resolveInput(ports.RefOf(unknown), ports.ResolvedSucceeded, note)))(f.T)
	f.wantSums("resolved", unknown, f.limit("day", "user/unknown", 5), 0, 5)
	if n := purge(100 * 24 * time.Hour); n != 1 {
		f.Errorf("%d rows removed, want that of the resolved action", n)
	}
}

func testConcurrentReassignmentAndApproval(f fixture) {
	for range 10 {
		it := f.stage(ask("ops"))
		var granted, moved atomic.Int32
		parallel(4, func(i int) {
			if i%2 == 0 {
				if _, err := f.s.GrantApproval(f.ctx, f.grantInput(ports.RefOf(it), "ops", "bob", note)); err == nil {
					granted.Add(1)
				} else if !errors.Is(err, ports.ErrConflict) {
					f.Errorf("grant: %v", err)
				}
			} else if _, err := f.s.ReassignRoute(f.ctx, f.reassignInput(ports.RefOf(it), "ops", "bob", fmt.Sprint("dave", i), note)); err == nil {
				moved.Add(1)
			} else if !errors.Is(err, ports.ErrConflict) {
				f.Errorf("reassignment: %v", err)
			}
		})
		if granted.Load()+moved.Load() != 1 {
			f.Errorf("%d approvals and %d reassignments of one version", granted.Load(), moved.Load())
		}
	}
}

// Whatever comes first, no approval is stored after the end of its delegation.
func testConcurrentEndAndUseOfADelegation(f fixture) {
	for i := range 10 {
		id := fmt.Sprint("d", i)
		f.delegate(id, "ops", "bob", "dave")
		its := []staging.Intent{f.stage(ask("ops")), f.stage(ask("ops")), f.stage(ask("ops"))}
		var used atomic.Int32
		parallel(4, func(i int) {
			if i == 3 {
				if _, err := f.s.EndDelegation(f.ctx, f.endInput(id, "bob")); err != nil {
					f.Errorf("end: %v", err)
				}
				return
			}
			in := f.grantInput(ports.RefOf(its[i]), "ops", "dave", note)
			in.For = ports.ActingFor{DelegationID: id, Person: "bob"}
			if _, err := f.s.GrantApproval(f.ctx, in); err == nil {
				used.Add(1)
			} else if !errors.Is(err, ports.ErrDelegationEnded) {
				f.Errorf("grant: %v", err)
			}
		})
		approved := 0
		for _, it := range its {
			if f.reload(it).State == staging.Approved {
				approved++
			}
		}
		if approved != int(used.Load()) {
			f.Errorf("%d approved, %d calls succeeded", approved, used.Load())
		}
	}
}

func testConcurrentDelegatedGrants(f fixture) {
	f.delegate("d1", "ops", "bob", "dave")
	for range 10 {
		d := ask("ops", "finance")
		d.ApprovalRules.DistinctApprovers = true
		it := f.stage(d)
		var granted atomic.Int32
		parallel(2, func(i int) {
			for range 3 { // the loser sees another version and tries again
				in := f.grantInput(ports.RefOf(f.reload(it)), "finance", "bob", note)
				if i == 0 {
					in.RouteID, in.ApprovedBy, in.For = "ops", "dave", ports.ActingFor{DelegationID: "d1", Person: "bob"}
				}
				_, err := f.s.GrantApproval(f.ctx, in)
				if err == nil {
					granted.Add(1)
				}
				if !errors.Is(err, ports.ErrConflict) {
					return
				}
			}
		})
		if got := f.reload(it); granted.Load() != 1 || got.State != staging.PendingApproval {
			f.Errorf("%d grants with the right of one person, %s", granted.Load(), got.State)
		}
	}
}

func testConcurrentEscalations(f fixture) {
	const actions = 30
	for i := range actions {
		f.at(time.Duration(i) * time.Millisecond).stage(ask("ops"))
	}
	at := f.at(10 * time.Minute)
	broken := errors.New("the worker died")
	var died atomic.Int32
	parallel(6, func(i int) {
		for range 40 {
			in := at.escalateInput(time.Minute, 5)
			in.Effects = func(after staging.Intent) (ports.Effects, error) {
				if i == 0 && died.Add(1) < 10 {
					return ports.Effects{}, broken
				}
				return remind(after)
			}
			got, err := f.s.EscalateWaiting(f.ctx, in)
			if err != nil && !errors.Is(err, broken) {
				f.Errorf("escalate: %v", err)
			}
			if len(got) == 0 && err == nil && i > 0 {
				break
			}
		}
	})
	for len(must(f.s.EscalateWaiting(f.ctx, at.escalateInput(time.Minute, 10)))(f.T)) > 0 { // what was locked by a worker that failed
	}
	told := map[string]int{}
	for _, m := range f.messages(at.now, time.Minute, 1000) {
		told[m.ActionID]++
	}
	for id, n := range told {
		if n != 1 {
			f.Errorf("%d messages for %s", n, id)
		}
	}
	if len(told) != actions {
		f.Errorf("%d of %d actions were escalated", len(told), actions)
	}
}

func testConcurrentAnchors(f fixture) {
	for i := range 20 {
		f.at(time.Duration(i)*10*time.Minute).happen("tenant_a", fmt.Sprint("act_", i%7))
	}
	at := f.now.Truncate(time.Hour).Add(time.Hour + ports.AnchorDelay)
	parallel(6, func(i int) {
		for range 40 { // their clocks differ
			if _, _, err := f.s.CloseAnchor(f.ctx, ports.CloseAnchorInput{Now: at.Add(time.Duration(i) * time.Hour)}); err != nil {
				f.Errorf("close: %v", err)
			}
		}
	})
	f.now = at.Add(5 * time.Hour)
	f.closeAll()
	if last, _, _ := f.s.LatestAnchor(f.ctx); !last.Hour.Equal(f.now.Truncate(time.Hour).Add(-time.Hour)) {
		f.Errorf("the latest anchor = %+v", last)
	}
	f.wantAllAnchored()
}

func testConcurrentAnchorsAndAppends(f fixture) {
	at := f.now.Truncate(time.Hour).Add(time.Hour + ports.AnchorDelay)
	parallel(5, func(i int) {
		for n := range 30 {
			if i == 0 {
				if _, _, err := f.s.CloseAnchor(f.ctx, ports.CloseAnchorInput{Now: at.Add(time.Duration(n) * time.Hour)}); err != nil {
					f.Errorf("close: %v", err)
				}
				continue
			}
			f.at(time.Duration(n)*time.Hour).happen("tenant_a", fmt.Sprint("act_", n%5))
		}
	})
	f.now = at.Add(31 * time.Hour)
	f.closeAll()
	f.wantAllAnchored()
}

// wantAllAnchored expects that every event is in exactly one anchor.
func (f fixture) wantAllAnchored() {
	f.Helper()
	seen, events := map[string]uint64{}, map[string]uint64{}
	for _, a := range must(f.s.ListAnchors(f.ctx, time.Time{}, 1000))(f.T) {
		for _, c := range f.lines(a.Hour) {
			seen[c.ActionID], events[c.ActionID] = max(seen[c.ActionID], c.Seq), events[c.ActionID]+c.Events
		}
	}
	for _, head := range must(f.s.AuditHeads(f.ctx, audit.ChainHead{}, 1000))(f.T) {
		if seen[head.ActionID] != head.Seq || events[head.ActionID] != head.Seq {
			f.Errorf("%s has %d events, the anchors have seen %d and counted %d", head.ActionID, head.Seq, seen[head.ActionID], events[head.ActionID])
		}
	}
}

func testConcurrentPurges(f fixture) {
	const rows = 40
	for i := range rows {
		it := f.stage(ask("ops"), limits(f.limit("day", fmt.Sprint("user/", i), 1)))
		if i%4 != 0 {
			must(f.s.DenyApproval(f.ctx, ports.DenyInput{Ref: ports.RefOf(it), DeniedBy: "bob", Now: f.now, Effects: note}))(f.T)
		}
	}
	var gone atomic.Int32
	parallel(4, func(int) {
		for range 20 {
			n, err := f.s.PurgeUsage(f.ctx, ports.PurgeUsageInput{Now: f.now.Add(50 * 24 * time.Hour), Limit: 3})
			if err != nil {
				f.Errorf("purge: %v", err)
			}
			gone.Add(int32(n))
		}
	})
	left := f.ledger(ports.UsageFilter{TenantID: "tenant_a"})
	if gone.Load() != rows*3/4 || len(left) != rows/4 || slices.ContainsFunc(left, func(u ports.Usage) bool { return u.Reserved != 1 }) {
		f.Errorf("%d rows purged and %d left", gone.Load(), len(left))
	}
}
