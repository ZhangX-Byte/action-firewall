package faulttest

import (
	"context"
	"database/sql"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/ZhangX-Byte/action-firewall/internal/staging"
)

// ---------------------------------------------------------------------------
// Changes of a policy

// The first statements of a change and of a decision.
const (
	headForChange   = "FROM policy_heads WHERE tool_name = ? FOR UPDATE"
	headForDecision = "FROM policy_heads WHERE tool_name = ? FOR SHARE"
)

// publish brings a policy text up to APPROVED.
func (in *install) publish(api *process, text string) *policyRelease {
	in.t.Helper()
	r := in.draft(api, text)
	r.step(api, "ben", "approve", fmt.Sprintf(`,"acknowledged_report":%q,"reason":"urgent"`, r.hash))
	return r
}

// ask requests an activation or a rollback, which may fail.
func (r *policyRelease) ask(ctx context.Context, api *process, do string, replaces int) (answer, error) {
	return request(ctx, "POST", api.base+releases+r.path+"/"+do, approverToken("ben"), "", fmt.Sprintf(`{"replaces_seq":%d,"reason":"a test"}`, replaces))
}

func (r *policyRelease) becomes(api *process, do string, replaces int) {
	r.in.t.Helper()
	r.in.decided(do, http.StatusOK)(r.ask(r.in.t.Context(), api, do, replaces))
}

// pair publishes and activates two texts. From then on each change is a rollback to the
// other one, which nobody has to validate. The second one is active, with the seq 2.
func (in *install) pair(api *process, first, second string) [2]*policyRelease {
	in.t.Helper()
	a := in.publish(api, first)
	a.becomes(api, "activate", 0)
	b := in.publish(api, second)
	b.becomes(api, "activate", 1)
	return [2]*policyRelease{a, b}
}

func (in *install) seq() int {
	in.t.Helper()
	return in.number(`SELECT COALESCE(MAX(seq), 0) FROM policy_heads`)
}

// current is the policy version that may replace others.
func (in *install) current() (version string) {
	in.t.Helper()
	if err := in.db.QueryRow(`SELECT policy_version FROM policy_versions ORDER BY current_since DESC LIMIT 1`).Scan(&version); err != nil {
		in.t.Fatal(err)
	}
	return version
}

func (in *install) reevaluations(id string) int {
	in.t.Helper()
	return in.number(`SELECT COUNT(*) FROM audit_events WHERE action_id = ? AND event_type = 'policy.reevaluated'`, id)
}

// record waits for the end of a transaction that has sent all these texts, and lets it
// pass. Then statements has the whole of it.
func (p *proxy) record(sent ...string) *fault {
	open := make(chan struct{})
	close(open)
	return p.add(fault{sent: sent, at: "COMMIT", wait: open})
}

// cuts are faults before and after each of n statements. The last one lets the
// transaction commit, and only its answer is lost.
func cuts(n int, sent ...string) (out []fault) {
	for i := 1; i <= n; i++ {
		out = append(out, fault{sent: sent, nth: i}, fault{sent: sent, nth: i, after: true})
	}
	return out
}

// A pointer, because the proxy may write to the rest of the fault meanwhile.
func (f *fault) String() string { return fmt.Sprintf("statement %d, after=%v", f.nth, f.after) }

// ---------------------------------------------------------------------------

// The connection breaks before and after each statement of an activation, and of the
// announcement that follows it. Either everything has happened or nothing, everybody
// else goes on, and the admin finds out by asking again.
func TestCutsInAnActivation(t *testing.T) {
	t.Parallel()
	in := newInstall(t, rules{}, "ACTION_FIREWALL_SYNC_WAIT=0s")
	link := newProxy(t, in.dsn)
	// Only a process with a worker announces a version.
	api, other := in.serve("all", link), in.serve("all", nil)
	in.serve("worker", nil)
	waiting := in.order("order_waiting", 600, 0).mustSubmit(t, other, 0, 202).id()
	texts := [2]string{in.policyText(rules{above: 50}), in.policyText(rules{above: 40})}
	pair := in.pair(api, texts[0], texts[1])
	seq := 2

	healthy, announced := link.record("INSERT INTO policy_activations"), link.record("INSERT INTO policy_versions")
	change := func() (answer, error) { return pair[seq%2].ask(t.Context(), api, "rollback", seq) }
	done := func() {
		t.Helper()
		in.decided("rollback", http.StatusOK)(change())
		seq++
	}
	done()
	happens(t, "an activation", healthy.hit)
	happens(t, "an announcement", announced.hit)
	t.Logf("an activation has %d statements, an announcement %d", len(healthy.statements), len(announced.statements))
	if len(healthy.statements) < 8 || len(announced.statements) < 4 {
		t.Fatalf("not the right transactions: %q, %q", healthy.statements, announced.statements)
	}

	n := 0
	goesOn := func(what string) {
		t.Helper()
		n++
		began := time.Now()
		a := in.order(fmt.Sprintf("order_next_%d", n), 45, 1+n%20).mustSubmit(t, other, 0, 202)
		// 45 needs an approval under one of the policies only.
		if want := []string{"PENDING_APPROVAL", "APPROVED"}[seq%2]; a.state() != want {
			t.Errorf("%s: %s under the policy of activation %d", what, a.state(), seq)
		}
		if took := time.Since(began); took > 2*time.Second {
			t.Errorf("%s: a submission took %s", what, took)
		}
	}
	for i, c := range cuts(len(healthy.statements), headForChange) {
		f := link.add(c)
		what := "activation cut at " + f.String()
		if a, err := change(); err != nil || a.status != http.StatusServiceUnavailable || a.body["error"] != "temporarily_unavailable" {
			t.Errorf("%s = %+v, %v", what, a, err)
		}
		happens(t, what, f.hit)
		committed := i == 2*len(healthy.statements)-1
		if committed {
			seq++
		}
		if got := in.seq(); got != seq {
			t.Fatalf("%s: the seq is %d, want %d", what, got, seq)
		}
		goesOn(what)
		if committed { // the admin repeats the same request
			if a, err := pair[(seq-1)%2].ask(t.Context(), api, "rollback", seq-1); err != nil || a.status != http.StatusConflict || a.body["error"] != "policy_changed" || a.body["current_seq"] != float64(seq) {
				t.Errorf("%s, repeated = %+v, %v", what, a, err)
			}
			continue
		}
		done()
	}
	for _, c := range cuts(len(announced.statements), headForChange) {
		c.skip = 1 // the activation itself
		what := "announcement cut at " + c.String()
		for tries := 0; ; tries++ {
			f := link.add(c)
			done() // whoever asked for it does not need the announcement
			select {
			case <-f.hit:
			default: // another process has announced the version before, so there was less to do
				if link.clear(); tries == 20 {
					t.Fatalf("%s did not happen", what)
				}
				continue
			}
			break
		}
		goesOn(what)
		n++
		a := in.order(fmt.Sprintf("order_next_%d", n), 45, 1+n%20).mustSubmit(t, api, 0, 202)
		if it := in.intent(a.id()); it.PolicyVersion != in.current() {
			t.Errorf("%s: this process decides under %s, but %s is current", what, it.PolicyVersion, in.current())
		}
	}

	// The night shift goes back to the files, but the answer of the COMMIT is lost.
	f := link.add(fault{sent: []string{"INSERT INTO policy_activations"}, at: "COMMIT", after: true})
	if out, code := in.commandOn(link.dsn(t, in.dsn), "policy", "use-file", "refund_order", "-reason", "it hurts"); code == 0 || in.seq() != seq+1 {
		t.Errorf("use-file without an answer = %d %s, the seq is %d after %d", code, out, in.seq(), seq)
	}
	happens(t, "the cut", f.hit)
	if out, code := in.command("policy", "use-file", "refund_order", "-reason", "again"); code == 0 || !strings.Contains(out, "uses its policy file already") {
		t.Errorf("use-file again = %d %s", code, out)
	}

	// An evaluation that has met the next activation is repeated after 30s.
	finalVersion := in.version()
	eventually(t, 60*time.Second, "the version of the files is that of the waiting action", func() error { return in.isAt(waiting, finalVersion) })
	t.Logf("%d activations, the waiting action was evaluated again %d times", seq, in.reevaluations(waiting))
	in.waitPolicyCutSettled("refund_order", finalVersion, true, 60*time.Second)
	in.verify()
}

// checkPolicyCutSettled checks all post-activation convergence invariants on a
// single consistent read-only MySQL snapshot:
//  1. policy_versions announces targetVersion for toolName (and when wantFileHead
//     is true, policy_heads.release_id IS NULL);
//  2. no PENDING_APPROVAL intent for toolName remains on an older policy_version
//     (legitimate PENDING_APPROVAL intents already at targetVersion may remain,
//     and historical terminal intents are not required to rewrite policy_version);
//  3. no intent is in APPROVED, RECHECKING, EXECUTING, or UNKNOWN;
//  4. no outbox event is undelivered.
func (in *install) checkPolicyCutSettled(toolName, targetVersion string, wantFileHead bool) error {
	ctx := in.t.Context()
	tx, err := in.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return fmt.Errorf("begin snapshot tx: %w", err)
	}
	defer tx.Rollback()

	if wantFileHead {
		var rel sql.NullString
		if err := tx.QueryRowContext(ctx, `SELECT release_id FROM policy_heads WHERE tool_name = ?`, toolName).Scan(&rel); err != nil {
			return fmt.Errorf("read policy_heads for %s: %w", toolName, err)
		}
		if rel.Valid {
			return fmt.Errorf("policy_heads for %s still points to release %q instead of policy file", toolName, rel.String)
		}
	}

	var curVersion string
	if err := tx.QueryRowContext(ctx, `SELECT policy_version FROM policy_versions WHERE tool_name = ? ORDER BY current_since DESC LIMIT 1`, toolName).Scan(&curVersion); err != nil {
		return fmt.Errorf("read current policy_version for %s: %w", toolName, err)
	}
	if curVersion != targetVersion {
		return fmt.Errorf("current policy_version for %s is %q, want %q", toolName, curVersion, targetVersion)
	}

	var stalePending int
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM action_intents WHERE tool_name = ? AND state = 'PENDING_APPROVAL' AND policy_version <> ?`, toolName, targetVersion).Scan(&stalePending); err != nil {
		return fmt.Errorf("count stale pending approvals: %w", err)
	}
	if stalePending > 0 {
		var sample sql.NullString
		_ = tx.QueryRowContext(ctx, `SELECT GROUP_CONCAT(CONCAT(action_id, '@', policy_version) SEPARATOR ', ') FROM action_intents WHERE tool_name = ? AND state = 'PENDING_APPROVAL' AND policy_version <> ?`, toolName, targetVersion).Scan(&sample)
		return fmt.Errorf("%d PENDING_APPROVAL intents for %s still on older policy_version (want %s): %s", stalePending, toolName, targetVersion, sample.String)
	}

	var activeIntents int
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM action_intents WHERE state IN ('APPROVED', 'RECHECKING', 'EXECUTING', 'UNKNOWN')`).Scan(&activeIntents); err != nil {
		return fmt.Errorf("count active intents: %w", err)
	}
	var pendingOutbox int
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM outbox_events WHERE delivered_at IS NULL AND dead_at IS NULL`).Scan(&pendingOutbox); err != nil {
		return fmt.Errorf("count pending outbox: %w", err)
	}
	if activeIntents+pendingOutbox > 0 {
		var left sql.NullString
		_ = tx.QueryRowContext(ctx, `SELECT GROUP_CONCAT(state, ' ', action_id, ' ', action_payload SEPARATOR ', ') FROM action_intents WHERE state IN ('APPROVED', 'RECHECKING', 'EXECUTING', 'UNKNOWN')`).Scan(&left)
		return fmt.Errorf("%d outbox messages and %d active intents remaining: %s", pendingOutbox, activeIntents, left.String)
	}
	return nil
}

func (in *install) waitPolicyCutSettled(toolName, targetVersion string, wantFileHead bool, limit time.Duration) {
	in.t.Helper()
	eventually(in.t, limit, "policy cut re-evaluation and execution settled", func() error {
		return in.checkPolicyCutSettled(toolName, targetVersion, wantFileHead)
	})
}

// Deterministic regression proving waitPolicyCutSettled does NOT return early
// while an outdated PENDING_APPROVAL intent is still awaiting re-evaluation
// (even after a sentinel waiting action has already reached the target policy
// version and in.settle() reports 0 active intents/messages).
func TestPolicyCutWaitDetectsOutdatedPendingApproval(t *testing.T) {
	t.Parallel()
	in := newInstall(t, rules{}, "ACTION_FIREWALL_SYNC_WAIT=0s")
	api := in.serve("all", nil)
	in.publish(api, in.policyText(rules{above: 40})).becomes(api, "activate", 0)
	waiting := in.order("order_waiting", 600, 0).mustSubmit(t, api, 0, 202).id()
	changing := in.order("order_changing", 45, 1).mustSubmit(t, api, 0, 202).id()
	in.settle(recoveryTime)

	finalVersion := in.version()
	before := in.intent(changing)
	if before.PolicyVersion == finalVersion || before.State != staging.PendingApproval {
		t.Fatalf("fixture not ready: state=%s policy=%s final=%s", before.State, before.PolicyVersion, finalVersion)
	}

	// Hold a row lock on `changing` so the background SKIP LOCKED re-evaluation
	// sweep updates `waiting` first while leaving `changing` at the old policy.
	tx, err := in.db.BeginTx(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	var locked string
	if err := tx.QueryRowContext(t.Context(), `SELECT action_id FROM action_intents WHERE tenant_id = ? AND action_id = ? FOR UPDATE`, tenant, changing).Scan(&locked); err != nil {
		t.Fatal(err)
	}

	if out, code := in.command("policy", "use-file", "refund_order", "-reason", "deterministic sync regression"); code != 0 {
		t.Fatalf("use-file exit %d %s", code, out)
	}
	eventually(t, 60*time.Second, "sentinel waiting action reaches file version", func() error { return in.isAt(waiting, finalVersion) })
	in.settle(recoveryTime)

	// While `changing` is still locked at the older policy version, the new
	// single-snapshot check MUST report it as NOT yet settled (never waiting on
	// itself while holding tx).
	if err := in.checkPolicyCutSettled("refund_order", finalVersion, true); err == nil {
		t.Fatalf("checkPolicyCutSettled returned nil while %s was still PENDING_APPROVAL at old policy version", changing)
	} else if !strings.Contains(err.Error(), changing) {
		t.Fatalf("expected diagnostic error mentioning %s, got: %v", changing, err)
	}

	// Release the row lock and verify waitPolicyCutSettled converges cleanly.
	if err := tx.Rollback(); err != nil {
		t.Fatal(err)
	}
	in.waitPolicyCutSettled("refund_order", finalVersion, true, 60*time.Second)

	afterChanging := in.intent(changing)
	if afterChanging.State != staging.Succeeded || afterChanging.PolicyVersion != finalVersion {
		t.Fatalf("changing = %s @ %s, want SUCCEEDED @ %s", afterChanging.State, afterChanging.PolicyVersion, finalVersion)
	}
	if reevals := in.reevaluations(changing); reevals != 1 {
		t.Fatalf("expected 1 re-evaluation of %s, got %d", changing, reevals)
	}
	afterWaiting := in.intent(waiting)
	if afterWaiting.State != staging.PendingApproval || afterWaiting.PolicyVersion != finalVersion {
		t.Fatalf("waiting = %s @ %s, want legitimate PENDING_APPROVAL @ %s", afterWaiting.State, afterWaiting.PolicyVersion, finalVersion)
	}
	in.verify()
}

// The connection breaks before and after each statement of the claim of an outdated
// action, and of the transaction that stores its new evaluation. It gets exactly one.
func TestCutsInAReevaluation(t *testing.T) {
	t.Parallel()
	in := newInstall(t, rules{}, "ACTION_FIREWALL_SYNC_WAIT=0s")
	link := newProxy(t, in.dsn)
	api, worker := in.serve("api", nil), in.serve("worker", link)
	submit := func(name string, by int) string {
		return in.order("order_"+name, 600, by).mustSubmit(t, api, 0, 202).id()
	}
	const claims = "ix_intents_policy"
	first := submit("first", 0)
	claim, store := link.record(claims, first), link.record(headForDecision, first)
	in.publish(api, in.policyText(rules{above: 50})).becomes(api, "activate", 0)
	in.reachesRound(first, 2)
	happens(t, "a claim", claim.hit)
	happens(t, "a new evaluation", store.hit)
	t.Logf("a claim has %d statements, a new evaluation %d", len(claim.statements), len(store.statements))
	if len(claim.statements) < 4 || len(store.statements) < 8 {
		t.Fatalf("not the right transactions: %q, %q", claim.statements, store.statements)
	}

	// Each round of a worker meets the next cut of its claim.
	in.settle(20 * time.Second)
	worker.kill()
	in.publish(api, in.policyText(rules{above: 40})).becomes(api, "activate", 1)
	var hit []*fault
	for _, c := range cuts(len(claim.statements), claims) {
		hit = append(hit, link.add(c))
	}
	in.serve("worker", link)
	for i, f := range hit {
		happens(t, "claim cut at "+f.String(), f.hit)
		if it := in.intent(first); it.ApprovalRound != 2 || (it.NextRunAt != nil) != (i == len(hit)-1) {
			t.Errorf("after a claim that was cut at %s it is in round %d and due again at %v", f, it.ApprovalRound, it.NextRunAt)
		}
	}

	// One action for each cut of its evaluation. The worker takes them at once.
	var ids []string
	points := cuts(len(store.statements))
	for i := range points {
		ids = append(ids, submit(fmt.Sprintf("store_%d", i), 1+i%20))
	}
	in.settle(20 * time.Second) // the messages, which also read the actions first
	hit = hit[:0]
	for i, c := range points {
		if c.sent = []string{ids[i], "FROM action_intents"}; c.nth > 1 {
			c.sent = append(c.sent, headForDecision)
		}
		hit = append(hit, link.add(c))
	}
	in.publish(api, in.policyText(rules{above: 30})).becomes(api, "activate", 2)
	for i, f := range hit {
		happens(t, "cut at "+f.String(), f.hit)
		round := uint32(1)
		if i == len(points)-1 {
			round = 2
		}
		if it := in.intent(ids[i]); it.ApprovalRound != round || it.NextRunAt == nil && round == 1 {
			t.Errorf("after a cut at %s it is in round %d and due again at %v", f, it.ApprovalRound, it.NextRunAt)
		}
	}
	for _, id := range append(ids, first) { // the next try is after 30s
		eventually(t, 60*time.Second, id+" is evaluated again", func() error {
			if it := in.intent(id); it.PolicyVersion != in.current() || id != first && it.ApprovalRound != 2 {
				return fmt.Errorf("%s in round %d", it.State, it.ApprovalRound)
			}
			return nil
		})
	}
	in.settle(recoveryTime)
	in.verify()
}

// A deployment is given up after one of its processes has announced itself. Another
// version has to take over, although its connection breaks at every point of that.
func TestCutsInATakeover(t *testing.T) {
	t.Parallel()
	if testing.Short() {
		t.Skip("takes three minutes")
	}
	in := newInstall(t, rules{}, "ACTION_FIREWALL_SYNC_WAIT=0s")
	link, newLink := newProxy(t, in.dsn), newProxy(t, in.dsn)
	api := in.serve("api", nil)
	in.serve("worker", link)
	kept := in.order("order_kept", 600, 0).mustSubmit(t, api, 0, 202).id()
	old := in.current()

	in.deploy(rules{above: 50})
	// The new worker dies at the end of its start, before it has touched a waiting action.
	announced := newLink.add(fault{sent: []string{"INSERT INTO policy_versions"}, at: "COMMIT", after: true, freeze: true})
	first := in.begin("worker", newLink)
	happens(t, "the announcement", announced.hit)
	first.kill()
	since := time.Now()
	given := in.version()
	if current := in.current(); current != given || given == old {
		t.Fatalf("%s is current, the files have %s and had %s", current, given, old)
	}
	next := in.serve("api", nil)
	pending := in.order("order_pending", 600, 1).mustSubmit(t, next, 0, 202).id()
	permitted := in.order("order_permitted", 45, 2).mustSubmit(t, next, 0, 202).id()
	next.kill()
	var hit []*fault
	for _, c := range cuts(len(announced.statements), headForChange) {
		hit = append(hit, link.add(c))
	}

	// Meanwhile everything else goes on, and the rest is left alone.
	in.decided("approve", http.StatusConflict)(approve(t.Context(), api, pending, "fin_1", "finance"))
	in.decided("approve", http.StatusOK)(approve(t.Context(), api, kept, "fin_1", "finance"))
	in.reaches(kept, 20*time.Second, staging.Succeeded)
	select {
	case <-hit[0].hit:
	case <-time.After(150 * time.Second):
		t.Fatal("nobody takes over")
	}
	took := time.Since(since)
	if t.Logf("the first try came after %s", took.Round(time.Second)); took < 110*time.Second || took > 140*time.Second {
		t.Errorf("the first try came after %s", took)
	}
	if a, b := in.intent(pending), in.intent(permitted); a.PolicyVersion != given || b.PolicyVersion != given || b.State != staging.Approved && b.State != staging.Rechecking {
		t.Errorf("before the takeover: %s %s and %s %s", a.State, a.PolicyVersion, b.State, b.PolicyVersion)
	}
	for i, f := range hit {
		happens(t, "takeover cut at "+f.String(), f.hit)
		want := given
		if i == len(hit)-1 {
			want = old
		}
		if got := in.current(); got != want {
			t.Errorf("cut at %s: %s is current, want %s", f, got, want)
		}
	}
	t.Logf("another version took over after %s", time.Since(since).Round(time.Second))
	in.reachesRoundAnd(pending, 2, old)
	in.reaches(permitted, 20*time.Second, staging.Succeeded)
	if it := in.intent(permitted); it.PolicyVersion != old {
		t.Errorf("sent under %s", it.PolicyVersion)
	}
	t.Logf("until then its claim was given back %d times",
		in.number(`SELECT COUNT(*) FROM audit_events WHERE action_id = ? AND event_type = 'action.claim_returned'`, permitted))
	in.decided("approve", http.StatusOK)(approve(t.Context(), api, pending, "fin_1", "finance"))
	in.reaches(pending, 20*time.Second, staging.Succeeded)
	in.settle(recoveryTime)
	in.verify()
}

func (in *install) reachesRoundAnd(id string, round uint32, version string) {
	in.t.Helper()
	in.reachesRound(id, round)
	if it := in.intent(id); it.PolicyVersion != version {
		in.t.Errorf("%s has the version %s, want %s", id, it.PolicyVersion, version)
	}
}
