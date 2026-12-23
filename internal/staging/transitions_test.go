package staging

import (
	"encoding/json"
	"errors"
	"slices"
	"testing"
	"time"
)

var allStates = []State{Created, PendingApproval, Approved, Rechecking, Executing, Succeeded, Failed, Expired,
	Rejected, Quarantined, Unknown}

// The complete table of ADR 0001 section 3. An edge that is missing here must
// be refused.
func TestTransitionTable(t *testing.T) {
	legal := map[State][]State{
		Created:         {PendingApproval, Approved, Rejected, Quarantined, Expired},
		PendingApproval: {Approved, Rejected, Quarantined, Expired},
		Approved:        {Rechecking, Rejected, Expired},
		Rechecking:      {PendingApproval, Approved, Executing, Rejected, Quarantined, Expired},
		Executing:       {Succeeded, Failed, Unknown},
	}
	for _, from := range allStates {
		for _, to := range allStates {
			want := error(nil)
			if from == Unknown {
				want = ErrUnknownExecution
			} else if !slices.Contains(legal[from], to) {
				want = ErrInvalidTransition
			}
			if err := ValidateTransition(from, to); !errors.Is(err, want) {
				t.Errorf("ValidateTransition(%s, %s) = %v, want %v", from, to, err, want)
			}
		}
	}
}

func TestQuarantineReviewTargets(t *testing.T) {
	for _, from := range allStates {
		for _, to := range allStates {
			legal := from == Quarantined && slices.Contains([]State{Approved, Rejected}, to)
			if err := ValidateQuarantineReview(from, to); (err == nil) != legal {
				t.Errorf("ValidateQuarantineReview(%s, %s) = %v, legal: %v", from, to, err, legal)
			}
		}
	}
}

func TestReconciliationNeedsEvidence(t *testing.T) {
	const evidence = "query:att_1"
	legal := map[State][]string{
		Succeeded: {""},
		Failed:    {FailureDownstreamRejected, FailureNotApplied},
	}
	classes := []string{"", FailurePreExecution, FailureDownstreamRejected, FailureDownstreamTimeout,
		FailureDownstreamPending, FailureManualReconciled, FailureNotApplied}
	for _, from := range allStates {
		for _, to := range allStates {
			for _, class := range classes {
				ok := from == Unknown && slices.Contains(legal[to], class)
				if err := ValidateReconciliation(from, to, class, evidence); (err == nil) != ok {
					t.Errorf("ValidateReconciliation(%s, %s, %q) = %v, legal: %v", from, to, class, err, ok)
				}
			}
		}
	}
	for _, blank := range []string{"", " \t\n"} {
		if err := ValidateReconciliation(Unknown, Succeeded, "", blank); !errors.Is(err, ErrMissingEvidence) {
			t.Errorf("evidence %q: got %v, want ErrMissingEvidence", blank, err)
		}
	}
}

func TestSlotReleaseTable(t *testing.T) {
	for _, state := range allStates {
		for _, class := range []string{"", FailurePreExecution, FailureDownstreamRejected, FailureDownstreamTimeout,
			FailureDownstreamPending, FailureManualReconciled, FailureNotApplied} {
			want := state == Rejected || state == Expired || state == Failed &&
				(class == FailurePreExecution || class == FailureDownstreamRejected || class == FailureNotApplied)
			if got := ReleasesIdempotencySlot(state, class); got != want {
				t.Errorf("ReleasesIdempotencySlot(%s, %q) = %v, want %v", state, class, got, want)
			}
		}
	}
}

func TestApprovalRulesFailClosed(t *testing.T) {
	good := `{"routes":{"finance":{"disallow_self_approval":true},"secret_ops":{"disallow_self_approval":false}},` +
		`"distinct_approvers":true,"quarantine_rule_ids":["r1"]}`
	rules, err := ParseApprovalRules(json.RawMessage(good))
	if err != nil || !rules.DistinctApprovers || !slices.Equal(rules.QuarantineRuleIDs, []string{"r1"}) {
		t.Fatalf("ParseApprovalRules = %+v, %v", rules, err)
	}
	for route, want := range map[string]bool{"finance": true, "secret_ops": false, "not_listed": true} {
		if got := rules.SelfApprovalForbidden(route); got != want {
			t.Errorf("SelfApprovalForbidden(%s) = %v, want %v", route, got, want)
		}
	}
	if encoded, err := json.Marshal(rules); err != nil || string(encoded) != good {
		t.Errorf("round trip = %s, %v", encoded, err)
	}

	for _, incomplete := range []string{`{"routes":{"finance":{}}}`, `{"routes":{"finance":null}}`,
		`{"routes":{"finance":{"disallow_self_approval":null}}}`, `{}`} {
		if rules, err := ParseApprovalRules(json.RawMessage(incomplete)); err != nil || !rules.SelfApprovalForbidden("finance") {
			t.Errorf("%s must forbid self-approval, got %+v, %v", incomplete, rules, err)
		}
	}
	for _, unreadable := range []string{``, `null`, `[]`, `"[REDACTED]"`, `{`, `{} {}`, `{"new_restriction":true}`,
		`{"distinct_approvers":"yes"}`, `{"routes":{"finance":true}}`, `{"routes":{"finance":{"disallow_self_approval":"[REDACTED]"}}}`,
		`{"routes":{"finance":{"disallow_self_approval":false,"allowed_hours":"9-17"}}}`} {
		if rules, err := ParseApprovalRules(json.RawMessage(unreadable)); !errors.Is(err, ErrUnreadableRules) || !rules.SelfApprovalForbidden("finance") {
			t.Errorf("%q = %+v, %v, want ErrUnreadableRules", unreadable, rules, err)
		}
	}
}

func TestSamePrincipal(t *testing.T) {
	for _, tc := range []struct {
		a, b string
		want bool
	}{
		{"alice", "alice", true}, {" Alice ", "aLICE", true}, {"alice", "bob", false}, {"", "", false}, {" ", "", false},
		{"Jos\u00e9", "jose\u0301", true}, {"\uff21lice", "alice", true}, {"ali\u200bce", "alice", true}, {"ali\u034fce", "alice", true}, {"alice\ufe0f", "alice", true}, {"ali\U000e0100ce", "alice", true}, {"\u200b", "", false}, {"\u200b", "\u200b", false},
		{"stra\u00dfe", "STRASSE", true}, {" 审批人\u3000", "审批人", true}, {"jose", "jos\u00e9", false}, {"审批人", "审批员", false},
	} {
		if got := SamePrincipal(tc.a, tc.b); got != tc.want {
			t.Errorf("SamePrincipal(%q, %q) = %v", tc.a, tc.b, got)
		}
	}
}

func TestCurrentGrants(t *testing.T) {
	it := Intent{ActionHash: "h", PolicyVersion: "p", ApprovalRound: 2}
	past := time.Date(2020, 1, 1, 0, 0, 0, 0, time.UTC)
	grants := []ApprovalGrant{
		{RouteID: "old_round", Round: 1, ActionHash: "h", PolicyVersion: "p"},
		{RouteID: "old_policy", Round: 2, ActionHash: "h", PolicyVersion: "p0"},
		{RouteID: "other_action", Round: 2, ActionHash: "h0", PolicyVersion: "p"},
		// Waiting for a worker does not end a grant.
		{RouteID: "queued", Round: 2, ActionHash: "h", PolicyVersion: "p", ExpiresAt: past},
	}
	if got := it.CurrentGrants(grants); len(got) != 1 || got[0].RouteID != "queued" {
		t.Fatalf("CurrentGrants = %+v", got)
	}
	// Rows and grants written before rounds existed belong to round 1.
	it.ApprovalRound = 0
	if got := it.CurrentGrants([]ApprovalGrant{{Round: 0, ActionHash: "h", PolicyVersion: "p"}, {Round: 1, ActionHash: "h", PolicyVersion: "p"}}); len(got) != 2 {
		t.Fatalf("CurrentGrants before rounds = %+v", got)
	}
}
