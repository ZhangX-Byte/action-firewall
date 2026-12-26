package faulttest

import (
	"context"
	"encoding/json"
	"os/exec"
	"strings"
	"time"

	"github.com/ZhangX-Byte/action-firewall/internal/audit"
	"github.com/ZhangX-Byte/action-firewall/internal/demobackend"
	"github.com/ZhangX-Byte/action-firewall/internal/ports"
	"github.com/ZhangX-Byte/action-firewall/internal/staging"
)

// verify checks what has to hold after any fault, once everything is settled.
func (in *install) verify() {
	in.t.Helper()
	intents := in.allIntents()
	in.verifyEffects(intents)
	in.verifyLedger(intents)
	in.verifyDeadlines()
	for _, it := range intents {
		in.verifyChain(it)
	}
	in.verifyMessages(intents)
	in.verifyPolicies(intents)
	in.verifySlots(intents)

	cmd := exec.Command(program(in.t), "audit", "verify")
	cmd.Env = append(in.env[:len(in.env):len(in.env)], "ACTION_FIREWALL_MYSQL_DSN="+in.dsn)
	if out, err := cmd.CombinedOutput(); err != nil {
		in.t.Errorf("audit verify: %v\n%s", err, out)
	}
}

func (in *install) allIntents() []staging.Intent {
	in.t.Helper()
	rows, err := in.db.Query(`SELECT action_id FROM action_intents ORDER BY created_at, action_id`)
	if err != nil {
		in.t.Fatal(err)
	}
	defer rows.Close()
	var ids []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			in.t.Fatal(err)
		}
		ids = append(ids, id)
	}
	if err := rows.Err(); err != nil {
		in.t.Fatal(err)
	}
	var out []staging.Intent
	for _, id := range ids {
		out = append(out, in.intent(id))
	}
	return out
}

// verifyEffects: nothing was sent twice, nothing had an effect twice, and every
// final state tells the truth about the effect.
func (in *install) verifyEffects(intents []staging.Intent) {
	in.t.Helper()
	tally := func(entries []demobackend.Execution, by func(demobackend.Execution) string) map[string]int {
		n := map[string]int{}
		for _, e := range entries {
			n[by(e)]++
		}
		return n
	}
	byAction := func(e demobackend.Execution) string { return e.ActionID }
	journal := in.backend.Journal()
	received, applied := tally(journal.Received, byAction), tally(journal.Applied, byAction)
	// The backend refuses to repeat an effect, so what counts first is that nobody
	// asked it to.
	for id, n := range received {
		if n > 1 {
			in.t.Errorf("%s was sent %d times", id, n)
		}
	}
	for _, by := range []func(demobackend.Execution) string{
		func(e demobackend.Execution) string { return e.IdempotencyKey },
		func(e demobackend.Execution) string { return e.TargetID },
	} {
		for key, n := range tally(journal.Applied, by) {
			if n > 1 {
				in.t.Errorf("%s was applied %d times", key, n)
			}
		}
	}
	for _, it := range intents {
		want := 0
		switch it.State {
		case staging.Succeeded:
			want = 1
		case staging.Unknown, staging.Executing:
			continue
		}
		if applied[it.ActionID] != want {
			in.t.Errorf("%s is %s %s %s, but was applied %d times", it.ActionID, it.State, it.FailureClass, it.FailureReason, applied[it.ActionID])
		}
	}
}

func (in *install) verifyDeadlines() {
	in.t.Helper()
	late := time.Now().UTC().Add(-10 * time.Second) // more than any poll or sweep
	if n := in.number(`SELECT COUNT(*) FROM action_intents WHERE
  state IN ('PENDING_APPROVAL', 'APPROVED') AND expires_at < ?
  OR state IN ('RECHECKING', 'EXECUTING') AND (lease_until IS NULL OR lease_until < ?)
  OR state = 'UNKNOWN' AND (next_run_at IS NULL OR next_run_at < ?)`, late, late, late); n > 0 {
		in.t.Errorf("%d actions are past their deadline", n)
	}
}

// remarks are the events that change no action.
func remark(ev audit.Event, it staging.Intent) bool {
	switch ev.EventType {
	case "approval.invalid_token", "approval.rejected", "approval.self_approval_blocked", "quarantine.self_review_blocked",
		"unknown.self_review_blocked", "action.result_not_stored", "approval.escalated", "approval.reassignment_refused":
		return true
	case "policy.reevaluated":
		// In a recheck another event of the same change says what became of the action.
		return ev.Details["from_state"] != string(staging.PendingApproval)
	case "action.late_result":
		return ev.State == string(staging.Unknown) || !strings.HasPrefix(it.ManualResolveEvidenceRef, ports.LateResultEvidence)
	}
	return strings.HasPrefix(ev.EventType, "notification.") || strings.HasPrefix(ev.EventType, "watch.notification_")
}

// legal tells whether some rule allows the change. DeferReconciliation and the first
// of several approvals keep the state.
func legal(from, to staging.State) bool {
	return staging.CanTransition(from, to) || staging.ValidateQuarantineReview(from, to) == nil ||
		staging.ValidateManualResolution(from, to) == nil ||
		from == to && (from == staging.Unknown || from == staging.PendingApproval)
}

// verifyChain: the events of an action are an unbroken chain, tell of every change
// of its row, one event for each, and lead to the state it is in.
func (in *install) verifyChain(it staging.Intent) {
	in.t.Helper()
	records, err := in.store.AuditChain(context.Background(), it.TenantID, it.ActionID, 0, ports.MaxBatch)
	if err != nil {
		in.t.Errorf("chain of %s: %v", it.ActionID, err)
		return
	}
	if _, err := audit.VerifyChain(audit.ChainHead{}, records); err != nil {
		in.t.Error(err)
	}
	state, changes, unasked, path := staging.Created, 0, 0, []string{}
	for _, r := range records {
		ev, err := r.Event()
		if err != nil {
			in.t.Errorf("event %d of %s: %v", r.Seq, it.ActionID, err)
			return
		}
		path = append(path, ev.EventType+"="+ev.State)
		if remark(ev, it) {
			continue
		}
		if to := staging.State(ev.State); !legal(state, to) {
			in.t.Errorf("%s went from %s to %s: %v", it.ActionID, state, to, path)
		} else {
			state = to
		}
		changes++
		if ev.EventType == "action.reconcile_deferred" && ev.Details["query_result"] == "" {
			unasked++
		}
	}
	// The claim of a query changes the row, but not the action (ADR section 6). It counts only
	// if somebody could be asked.
	if want := int(it.Version) + 1 - int(it.ReconcileCount) - unasked; state != it.State || changes != want {
		in.t.Errorf("%s is %s after %d changes, but its events tell of %d: %v", it.ActionID, it.State, want, changes, path)
	}
}

// verifyMessages: every message was delivered, and every action that ended after its
// submission was announced in its final state.
func (in *install) verifyMessages(intents []staging.Intent) {
	in.t.Helper()
	rows, err := in.db.Query(`SELECT event_id, action_id, kind, payload, delivered_at IS NOT NULL FROM outbox_events`)
	if err != nil {
		in.t.Fatal(err)
	}
	defer rows.Close()
	announced := map[string]bool{}
	for rows.Next() {
		var id, action, kind string
		var payload []byte
		var delivered bool
		if err := rows.Scan(&id, &action, &kind, &payload, &delivered); err != nil {
			in.t.Fatal(err)
		}
		// An approval request is dropped if somebody decided before it was sent.
		if !delivered || kind == "result" && in.inbox.times(id) == 0 {
			in.t.Errorf("%s message %s of %s: delivered = %v, received %d times", kind, id, action, delivered, in.inbox.times(id))
		}
		var result struct{ State string }
		if kind == "result" && json.Unmarshal(payload, &result) == nil {
			announced[action+result.State] = true
		}
	}
	if err := rows.Err(); err != nil {
		in.t.Fatal(err)
	}
	for _, it := range intents {
		// The caller of a submission is told at once if it is refused or quarantined.
		if stopped := it.Version == 0 && (it.State == staging.Rejected || it.State == staging.Quarantined); !stopped && it.State != staging.PendingApproval && !announced[it.ActionID+string(it.State)] {
			in.t.Errorf("nobody was told that %s is %s", it.ActionID, it.State)
		}
	}
	in.inbox.mu.Lock()
	defer in.inbox.mu.Unlock()
	if len(in.inbox.bad) > 0 {
		in.t.Errorf("%d unacceptable messages, the first: %s", len(in.inbox.bad), in.inbox.bad[0])
	}
}
