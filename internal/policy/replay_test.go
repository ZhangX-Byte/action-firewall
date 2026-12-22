package policy

import (
	"testing"
)

func TestReplayDetectsSelfApprovalAndNotifyChanges(t *testing.T) {
	def := blueprintDefinition(
		"execute_sql", "database",
		[]string{"sql"},
		[]string{"environment", "database_write_allowed", "row_estimate_available", "estimated_rows"},
	)

	baseYAML := `tool:
  name: execute_sql
  version: "1"
policies:
  - id: approve-prod
    condition: 'facts["environment"] == "prod"'
    decision: approve
    reason_code: PROD_WRITE
    approval_route: tech_lead
    disallow_self_approval: true
    notify: [team-db-alerts]
  - id: allow-staging
    condition: 'facts["environment"] == "staging"'
    decision: allow
    reason_code: STAGING_WRITE
    notify: [team-db-alerts]
`
	candDisableSelfApproval := `tool:
  name: execute_sql
  version: "1"
policies:
  - id: approve-prod
    condition: 'facts["environment"] == "prod"'
    decision: approve
    reason_code: PROD_WRITE
    approval_route: tech_lead
    disallow_self_approval: false
    notify: [team-db-alerts]
  - id: allow-staging
    condition: 'facts["environment"] == "staging"'
    decision: allow
    reason_code: STAGING_WRITE
    notify: [team-db-alerts]
`
	candChangeNotify := `tool:
  name: execute_sql
  version: "1"
policies:
  - id: approve-prod
    condition: 'facts["environment"] == "prod"'
    decision: approve
    reason_code: PROD_WRITE
    approval_route: tech_lead
    disallow_self_approval: true
    notify: [team-db-alerts]
  - id: allow-staging
    condition: 'facts["environment"] == "staging"'
    decision: allow
    reason_code: STAGING_WRITE
    notify: [sec-audit-alerts]
`

	baseEng, err := Compile([]byte(baseYAML), def)
	if err != nil {
		t.Fatal(err)
	}
	candNoSA, err := Compile([]byte(candDisableSelfApproval), def)
	if err != nil {
		t.Fatal(err)
	}
	candNotify, err := Compile([]byte(candChangeNotify), def)
	if err != nil {
		t.Fatal(err)
	}

	prodIn := settlementEvaluationInput(t, map[string]any{"sql": "UPDATE t SET a=1 WHERE id=1"}, def)
	prodIn.Facts = map[string]any{"environment": "prod", "database_write_allowed": true, "row_estimate_available": true, "estimated_rows": int64(1)}
	stagingIn := settlementEvaluationInput(t, map[string]any{"sql": "UPDATE t SET a=1 WHERE id=1"}, def)
	stagingIn.Facts = map[string]any{"environment": "staging", "database_write_allowed": true, "row_estimate_available": true, "estimated_rows": int64(1)}

	fixtures := []ReplayFixture{
		{Name: "prod-case", EvaluationInput: prodIn},
		{Name: "staging-case", EvaluationInput: stagingIn},
	}

	// 1. Disabling disallow_self_approval MUST show as changed on prod-case.
	rep1 := Replay(t.Context(), baseEng, candNoSA, fixtures)
	if rep1.Changed != 1 || !rep1.Results[0].Changed || rep1.Results[1].Changed {
		t.Fatalf("expected only prod-case changed when toggling disallow_self_approval, got %+v", rep1)
	}
	if !rep1.Results[0].Baseline.SelfApprovalDisallowed["tech_lead"] || rep1.Results[0].Candidate.SelfApprovalDisallowed["tech_lead"] {
		t.Fatalf("expected diff to expose SelfApprovalDisallowed transition, got base=%v cand=%v",
			rep1.Results[0].Baseline.SelfApprovalDisallowed, rep1.Results[0].Candidate.SelfApprovalDisallowed)
	}

	// 2. Changing notify channels MUST show as changed on staging-case.
	rep2 := Replay(t.Context(), baseEng, candNotify, fixtures)
	if rep2.Changed != 1 || rep2.Results[0].Changed || !rep2.Results[1].Changed {
		t.Fatalf("expected only staging-case changed when switching notify channel, got %+v", rep2)
	}
	if len(rep2.Results[1].Candidate.NotifyChannels) != 1 || rep2.Results[1].Candidate.NotifyChannels[0] != "sec-audit-alerts" {
		t.Fatalf("expected candidate notify channel sec-audit-alerts, got %v", rep2.Results[1].Candidate.NotifyChannels)
	}
}
