package firewall

import (
	"errors"
	"testing"
	"testing/synctest"

	"github.com/ZhangX-Byte/action-firewall/internal/staging"
)

const burstPolicy = `tool: {name: run_change, version: "1"}
policies:
  - {id: burst, condition: 'counters["actor_tool_10m"] >= 2', decision: quarantine, reason_code: BURST}
  - {id: small, condition: 'action.arguments["amount"] >= 0', decision: allow, reason_code: SMALL}
`

func newBurstRig(t *testing.T, exec *countingExec) *rig {
	t.Helper()
	r := newQueuedRig(t, exec, nil)
	def := r.reg().Engine.Definition()
	def.Counters = []string{"actor_tool_10m"}
	r.useDefinition(t, def, burstPolicy, exec, nil)
	return r
}

// Counters say what happened before an action was submitted. Otherwise a burst
// would send the actions into quarantine that were permitted before it.
func TestLaterSubmissionsDoNotCountAgainstEarlierOnes(t *testing.T) {
	exec := &countingExec{}
	r := newBurstRig(t, exec)
	targets := []string{"db1", "db2", "db3"}
	submitted := []staging.State{staging.Approved, staging.Approved, staging.Quarantined}
	for i, target := range targets {
		if sub := r.submit(t, target, "10"); sub.Intent.State != submitted[i] {
			t.Fatalf("%s is %s after the submission, want %s", target, sub.Intent.State, submitted[i])
		}
	}
	r.work(t)
	processed := []staging.State{staging.Succeeded, staging.Succeeded, staging.Quarantined}
	for i, target := range targets {
		if it := r.intent(t, "act_"+target); it.State != processed[i] {
			t.Errorf("%s is %s %s after its recheck, want %s", target, it.State, it.FailureReason, processed[i])
		}
	}
	if exec.calls != 2 {
		t.Errorf("%d executions, want 2", exec.calls)
	}
}

// Rows of v0.3 do not say what the counters were, so they are counted again.
func TestRecheckCountsForActionsOfV03(t *testing.T) {
	for blinks, want := range map[int]string{0: "", 2: "", 1000: "RECHECK_COUNTER_QUERY_ERROR"} {
		synctest.Test(t, func(t *testing.T) {
			logBuffer(t)
			exec := &countingExec{}
			r := newBurstRig(t, exec)
			r.submit(t, "db1", "10")
			claimed, err := r.svc.Claim(t.Context(), 1)
			if err != nil || len(claimed) != 1 {
				t.Fatalf("claimed %d, %v", len(claimed), err)
			}
			claimed[0].Reservations = nil
			store := &blinkingStore{strictStore: r.store, blinks: blinks}
			store.slots, store.lists = blinks, blinks
			r.svc.store = store
			if _, err := r.svc.Process(t.Context(), claimed[0]); err != nil && !errors.Is(err, ErrRecheckFailed) {
				t.Fatal(err)
			}
			it := r.intent(t, "act_db1")
			if it.FailureReason != want || (it.State == staging.Succeeded) != (want == "") || store.counts == 0 {
				t.Errorf("%d failures: %s %q after %d counts, want reason %q", blinks, it.State, it.FailureReason, store.counts, want)
			}
		})
	}
}
