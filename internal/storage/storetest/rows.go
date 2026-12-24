package storetest

import (
	"encoding/json"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/ZhangX-Byte/action-firewall/internal/ports"
	"github.com/ZhangX-Byte/action-firewall/internal/staging"
)

// The tests in this file are part of Run. They cover what a column holds of a long
// or secret value, and the queries.

// reasons returns, by the kind of change, the rows that carry text as their reason.
func (f fixture) reasons(text string) map[string]staging.Intent {
	f.Helper()
	refused := refuse()
	refused.FailureReason = text
	out := map[string]staging.Intent{"stage": f.stage(refused)}

	running := f.executing()
	failed := f.settleInput(ports.RefOf(running), running.ExecutionAttemptID, staging.Failed, staging.FailureDownstreamRejected, note)
	failed.FailureReason = text
	out["settle"] = must(f.s.SettleExecution(f.ctx, failed))(f.T)

	out["reject"] = must(f.s.DenyApproval(f.ctx, ports.DenyInput{Ref: ports.RefOf(f.stage(ask("ops"))), DeniedBy: "bob", Reason: text, Now: f.now, Effects: note}))(f.T)

	resolve := f.resolveInput(ports.RefOf(f.unknown()), ports.ResolvedFailed, note)
	resolve.Reason = text
	out["resolve"] = must(f.s.ResolveManually(f.ctx, resolve))(f.T)
	for name, it := range out {
		out[name] = f.reload(it)
	}
	return out
}

func testReasonsAreStoredByCharacter(f fixture) {
	long := strings.Repeat("核对银行回单后人工处理🏥", 60)
	check := func(field, got string, limit int) {
		f.Helper()
		if want := string([]rune(long)[:limit]); got != want {
			f.Errorf("%s holds %d characters (valid UTF-8: %v), want the first %d", field, utf8.RuneCountInString(got), utf8.ValidString(got), limit)
		}
	}
	for name, it := range f.reasons(long) {
		check(name, it.FailureReason, 128)
	}
	close := f.quarantineInput(ports.RefOf(f.stage(quarantine())), note)
	close.Reason = long
	check("quarantine_review_reason", f.reload(must(f.s.CloseQuarantine(f.ctx, close))(f.T)).QuarantineReviewReason, 256)
	resolve := f.resolveInput(ports.RefOf(f.unknown()), ports.ResolvedSucceeded, note)
	resolve.EvidenceRef = long
	check("manual_resolve_evidence_ref", f.reload(must(f.s.ResolveManually(f.ctx, resolve))(f.T)).ManualResolveEvidenceRef, 256)
}

// Secrets never reach a column. The ids of approval tokens do: an operator needs
// them to follow an approval.
func testSecretsAreNotStored(f fixture) {
	const secret = "af_syn_approval_secret_999"
	tokenID := "apr_" + randomHex(f.T, 16)
	signed := must(staging.IssueApprovalToken([]byte("0123456789abcdef0123456789abcdef"), staging.ApprovalClaims{
		TokenID: tokenID, TenantID: "tenant_a", ActionID: "act_1", RouteID: "ops", ActionHash: actionHash, PolicyVersion: policyVersion, ExpiresAt: f.now.Add(time.Hour),
	}))(f.T)
	tokenHash := staging.TokenHash(signed)
	check := func(field, got string, kept ...string) {
		f.Helper()
		if strings.Contains(got, secret) || strings.Contains(got, signed) || !strings.Contains(got, "[REDACTED]") {
			f.Errorf("%s is not redacted: %s", field, got)
		}
		for _, id := range kept {
			if !strings.Contains(got, id) {
				f.Errorf("%s lost %s: %s", field, id, got)
			}
		}
	}

	for name, it := range f.reasons("denied due to approval_token=" + secret) {
		check(name, it.FailureReason)
	}
	close := f.quarantineInput(ports.RefOf(f.stage(quarantine())), note)
	close.Reason = "note approval_token=" + secret
	check("quarantine_review_reason", f.reload(must(f.s.CloseQuarantine(f.ctx, close))(f.T)).QuarantineReviewReason)

	resolve := f.resolveInput(ports.RefOf(f.unknown()), ports.ResolvedSucceeded, note)
	resolve.EvidenceRef = "ref_" + tokenID + " Bearer " + secret + " approval_token=" + secret
	check("manual_resolve_evidence_ref", f.reload(must(f.s.ResolveManually(f.ctx, resolve))(f.T)).ManualResolveEvidenceRef, tokenID)

	running := f.executing(func(in *ports.StageInput) {
		in.Intent.FactSnapshot = json.RawMessage(`{"owner_id":"alice","token_id":"` + tokenID + `","note":"Bearer ` + secret + ` approval_token=` + secret + `"}`)
	})
	check("fact_snapshot", string(f.reload(running).FactSnapshot), tokenID)
	done := f.settleInput(ports.RefOf(running), running.ExecutionAttemptID, staging.Succeeded, "", note)
	done.Result = json.RawMessage(`{"ok":true,"token_id":"` + tokenID + `","token_hash":"` + tokenHash + `","approval_token":"` + signed +
		`","note":"ref ` + tokenID + ` approval_token=` + secret + `","bad_ref":{"token_id":"` + signed + `"}}`)
	result := f.reload(must(f.s.SettleExecution(f.ctx, done))(f.T)).ResultPayload
	check("result_payload", string(result), tokenID, tokenHash)
	var fields struct {
		Token  string `json:"approval_token"`
		BadRef struct {
			TokenID string `json:"token_id"`
		} `json:"bad_ref"`
	}
	if err := json.Unmarshal(result, &fields); err != nil || fields.Token != "[REDACTED]" || fields.BadRef.TokenID != "[REDACTED]" {
		f.Errorf("result_payload = %s, %v", result, err)
	}
}

func testQueries(f fixture) {
	by := func(actor, subject, tool string) func(*ports.StageInput) {
		return func(in *ports.StageInput) {
			in.Intent.ActorID, in.Intent.SubjectID, in.Intent.ToolName = actor, subject, tool
		}
	}
	old := f.at(-10*time.Minute-time.Microsecond).stage(refuse(), by("alice", "carol", "refund"))
	edge := f.at(-10*time.Minute).stage(refuse(), by("alice", "", "refund"))
	other := f.stage(refuse(), by("alice", "carol", "payout"))
	self := f.stage(ask("ops"), by("alice", "carol", "refund"))
	foreign := f.stage(refuse(), by("alice", "carol", "refund"), func(in *ports.StageInput) { in.Intent.TenantID = "tenant_b" })

	specs := []staging.CounterSpec{
		{Name: "actor", Dimension: staging.DimensionActor, Window: 10 * time.Minute},
		{Name: "subject", Dimension: staging.DimensionSubject, Window: time.Hour},
	}
	for exclude, want := range map[string][2]int64{self.ActionID: {1, 1}, "": {2, 2}} {
		got := must(f.s.CountIntents(f.ctx, specs, "tenant_a", "alice", "carol", "refund", f.now, exclude))(f.T)
		if got["actor"] != want[0] || got["subject"] != want[1] {
			f.Errorf("counters without %q = %v, want %v", exclude, got, want)
		}
	}
	// Nobody is not a subject whose actions are counted.
	if got := must(f.s.CountIntents(f.ctx, specs, "tenant_a", "alice", "", "refund", f.now, ""))(f.T); got["subject"] != 0 {
		f.Errorf("counters without a subject = %v", got)
	}

	if holder, blocks, err := f.s.SlotHolder(f.ctx, "tenant_a", self.IdempotencyKey, self.ActionID); err != nil || blocks || holder == nil || holder.ActionID != self.ActionID {
		f.Errorf("an action blocks itself: %v, %v, %v", holder, blocks, err)
	}
	if !f.slotHeld(self) {
		f.Error("the slot does not block another action")
	}

	for name, tc := range map[string]struct {
		filter ports.ListIntentsFilter
		want   []string
		total  int64
	}{
		"tenant":   {ports.ListIntentsFilter{TenantID: "tenant_b"}, []string{foreign.ActionID}, 1},
		"tool":     {ports.ListIntentsFilter{TenantID: "tenant_a", ToolName: "payout"}, []string{other.ActionID}, 1},
		"state":    {ports.ListIntentsFilter{TenantID: "tenant_a", State: staging.PendingApproval}, []string{self.ActionID}, 1},
		"actor":    {ports.ListIntentsFilter{TenantID: "tenant_a", ActorID: "bob"}, nil, 0},
		"last two": {ports.ListIntentsFilter{TenantID: "tenant_a", Limit: 2, Offset: 2}, []string{edge.ActionID, old.ActionID}, 4},
	} {
		got, total, err := f.s.ListIntents(f.ctx, tc.filter)
		if err != nil || total != tc.total || strings.Join(ids(got), " ") != strings.Join(tc.want, " ") {
			f.Errorf("%s: %v of %d, %v, want %v of %d", name, ids(got), total, err, tc.want, tc.total)
		}
	}
	if got := must(f.s.CountByState(f.ctx, "tenant_a"))(f.T); len(got) != 2 || got[staging.Rejected] != 3 || got[staging.PendingApproval] != 1 {
		f.Errorf("CountByState = %v", got)
	}
}

// An action keeps the counters of its submission, whatever is submitted later.
func testCountersOfTheSubmission(f fixture) {
	specs := []staging.CounterSpec{{Name: "actor", Dimension: staging.DimensionActor, Window: 10 * time.Minute}}
	f.stage(refuse())
	counted := f.stage(f.allow(), func(in *ports.StageInput) { in.Counters = specs })
	f.stage(refuse())
	claimed := must(f.s.ClaimIntent(f.ctx, ports.ClaimIntentInput{Ref: ports.RefOf(counted), WorkerID: "worker-1",
		Lease: ports.DefaultRecheckLease, Now: f.now, Effects: note}))(f.T)
	for _, it := range []staging.Intent{counted, claimed, f.reload(counted)} {
		if seen, ok := it.SeenCounters(specs); !ok || seen["actor"] != 1 {
			f.Errorf("%s has seen the counters %v, %v, want 1", it.State, seen, ok)
		}
	}
	if seen, ok := f.stage(refuse()).SeenCounters(specs); ok {
		f.Errorf("an action without counters has seen %v", seen)
	}
}
