package firewall

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"math/rand/v2"
	"slices"
	"testing"
	"time"

	"action-firewall/internal/audit"
	"action-firewall/internal/bundle"
	"action-firewall/internal/envelope"
	"action-firewall/internal/executor"
	"action-firewall/internal/facts"
	"action-firewall/internal/policy"
	"action-firewall/internal/ports"
	"action-firewall/internal/staging"
	"action-firewall/internal/storage/memory"
	"action-firewall/internal/storage/storetest"
)

var walkSeed = flag.Uint64("walk.seed", 0, "seed of TestRandomWalk; 0 picks one")

const walkPolicy = `
tool: {name: run_change, version: "1"}
policies:
  - {id: forbidden, condition: 'facts["mood"] == "deny"', decision: deny, reason_code: FORBIDDEN}
  - {id: risky, condition: 'facts["mood"] == "risky"', decision: quarantine, reason_code: RISKY}
  - {id: odd, condition: 'action.arguments["amount"] == 3', decision: quarantine, reason_code: ODD}
  - {id: large, condition: 'action.arguments["amount"] >= 2', decision: approve, reason_code: LARGE, approval_route: ops, disallow_self_approval: true}
  - {id: tense, condition: 'facts["mood"] == "tense"', decision: approve, reason_code: TENSE, approval_route: risk, disallow_self_approval: true}
  - {id: small, condition: 'action.arguments["amount"] < 2', decision: allow, reason_code: SMALL}
`

// The limits of a walk with a bundle. No sum may ever exceed them.
const walkLimits = `
  - {id: hourly, condition: 'usage["actor_hour"] + action.arguments["amount"] > 7', decision: deny, reason_code: HOURLY}
  - {id: daily, condition: 'usage["tenant_day"] + 1 > 5', decision: deny, reason_code: DAILY}
`

var walkMost = map[string]int64{"actor_hour": 7, "tenant_day": 5}

// walk performs random operations of callers, reviewers, workers and crashes and
// checks the invariants of ADR 0001 section 1 after every one.
type walk struct {
	t    *testing.T
	rnd  *rand.Rand
	r    *rig
	now  time.Time
	mood string // decides the facts

	bundled bool // with limits and an access list that changes

	actions []string
	claimed []staging.Intent
	tokens  []ApprovalCallback

	// The downstream. effects counts what really happened per slot.
	effects  map[string]int
	landing  map[string]string // attempt -> what a query would find
	inFlight map[string]func() // requests that land after the caller gave up
	sent     map[string]bool   // attempts

	fail map[string]int // store method -> 1: fail before, 2: fail after the commit
	last map[string]staging.Intent
	log  []string

	reached map[staging.State]int
	refused map[string]int // why a bundle refused something
}

func TestRandomWalk(t *testing.T) {
	previous := slog.Default()
	slog.SetDefault(slog.New(slog.DiscardHandler)) // crashes are part of the walk
	t.Cleanup(func() { slog.SetDefault(previous) })
	seed := *walkSeed
	if seed == 0 {
		seed = uint64(time.Now().UnixNano())
	}
	t.Logf("seed %d; repeat with -walk.seed=%d", seed, seed)
	const walks, steps = 60, 400
	reached, refused := map[staging.State]int{}, map[string]int{}
	for i := range uint64(walks) {
		w := newWalk(t, rand.New(rand.NewPCG(seed, i)), i%4 == 3, i%3 == 0)
		for step := range steps {
			w.step()
			if w.check(); t.Failed() {
				t.Fatalf("seed %d, walk %d, step %d. Last operations:\n%v", seed, i, step, w.log[max(0, len(w.log)-25):])
			}
		}
		w.settleDown()
		if t.Failed() {
			t.Fatalf("seed %d, walk %d, at the end. Last operations:\n%v", seed, i, w.log[max(0, len(w.log)-25):])
		}
		for state, n := range w.reached {
			reached[state] += n
		}
		for reason, n := range w.refused {
			refused[reason] += n
		}
	}
	t.Logf("states: %v, refused by bundles: %v", reached, refused)
	for _, reason := range []string{"HOURLY", "DAILY", "ACCESS_REVOKED", "no access"} {
		if refused[reason] == 0 {
			t.Errorf("no walk was refused because of %s", reason)
		}
	}
	for _, s := range []staging.State{staging.PendingApproval, staging.Approved, staging.Rechecking, staging.Executing, staging.Succeeded, staging.Failed, staging.Rejected, staging.Expired, staging.Quarantined, staging.Unknown} {
		if reached[s] == 0 {
			t.Errorf("no walk reached %s", s)
		}
	}
}

func newWalk(t *testing.T, rnd *rand.Rand, inline, bundled bool) *walk {
	w := &walk{t: t, rnd: rnd, now: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC), mood: "calm",
		effects: map[string]int{}, landing: map[string]string{}, inFlight: map[string]func(){}, sent: map[string]bool{},
		fail: map[string]int{}, last: map[string]staging.Intent{}, reached: map[staging.State]int{}, refused: map[string]int{}, bundled: bundled}
	w.r = newRig(t, w, factFunc(w.facts), func(c *Config) {
		if !inline {
			queuedMode(c)
		}
		c.Now = func() time.Time { return w.now }
		c.CredentialTTL = 3 * time.Minute // time for requests to land late
		c.ApprovalHook = func(_ context.Context, d ApprovalDispatch) error { return nil }
	})
	w.r.store.hook = w.hook
	def := w.r.svc.actions["run_change"].Engine.Definition()
	def.Facts.Requested = []string{"mood"}
	w.r.useDefinition(t, def, walkPolicy, w, nil)
	if bundled {
		w.r.useBundle(t, walkPolicy+walkLimits, policy.Options{Limits: []staging.Limit{
			{Name: "actor_hour", Dimension: staging.DimensionActor, Window: staging.WindowHour, Sum: "arguments.amount", Timezone: "Asia/Kolkata"},
			{Name: "tenant_day", Dimension: staging.DimensionTenant, Window: staging.WindowDay},
		}}, w, nil)
	}
	return w
}

// setAccess is what a restart with another access list does.
func (w *walk) setAccess(callers ...string) {
	reg := w.r.svc.actions["run_change"]
	b := *reg.bundle
	b.Access = bundle.Access{Tenants: []string{"acme"}, Callers: callers}
	reg.bundle = &b
	w.r.svc.actions["run_change"] = reg
	w.note("access %v", callers)
}

func (w *walk) facts(_ context.Context, q facts.Query) (facts.Snapshot, error) {
	if w.mood == "broken" {
		return facts.Snapshot{}, errors.New("fact service is down")
	}
	return facts.Snapshot{TenantID: q.TenantID, Target: q.Target, Facts: map[string]any{"mood": w.mood}, SourceVersion: w.mood, ObservedAt: w.now}, nil
}

func (w *walk) hook(method string, _ int, committed bool) error {
	switch f := w.fail[method]; {
	case f == 1 && !committed, f == 2 && committed:
		delete(w.fail, method)
		return ports.ErrInvalidInput // a crash: the engine must not try again
	}
	return nil
}

// Execute checks invariants 1 to 3 at the moment an effect would happen.
func (w *walk) Execute(_ context.Context, r executor.Request) (json.RawMessage, error) {
	id := r.Envelope.ActionID
	it := w.stored(id)
	w.note("  execute %s", id)
	if w.sent[r.AttemptID] {
		w.t.Errorf("attempt %s is sent twice", r.AttemptID)
	}
	w.sent[r.AttemptID] = true
	if it.State != staging.Executing || it.ExecutionAttemptID != r.AttemptID {
		w.t.Errorf("%s is sent while it is %s", id, it.State)
	}
	if it.FactSourceVersion != w.mood || w.mood == "deny" || w.mood == "broken" {
		w.t.Errorf("%s is sent on facts %q, but they are %q", id, it.FactSourceVersion, w.mood)
	}
	w.checkPermit(it)
	w.checkBundle(it, r.Envelope)

	slot := it.IdempotencyKey
	apply := func() {
		if w.effects[slot]++; w.effects[slot] > 1 {
			w.t.Errorf("%s: a second effect in slot %s", id, slot)
		}
		w.landing[r.AttemptID] = "applied"
	}
	w.landing[r.AttemptID] = "nothing"
	if w.rnd.IntN(4) == 0 { // slower than the lease
		w.now = w.now.Add(time.Minute)
		w.r.svc.Sweep(context.Background())
	}
	switch w.rnd.IntN(6) {
	case 0:
		w.landing[r.AttemptID] = "rejected"
		return nil, executor.ErrRejected
	case 1: // applied, but the answer is lost
		apply()
		return nil, executor.ErrUnknownResult
	case 2: // lost on the way
		return nil, executor.ErrUnknownResult
	case 3: // still on its way, and valid as long as its credential
		expires := w.now.Add(w.r.svc.credentialTTL)
		w.inFlight[r.AttemptID] = func() {
			if w.now.Before(expires) {
				apply()
			}
		}
		return nil, executor.ErrUnknownResult
	}
	apply()
	return json.RawMessage(`{"status":"SUCCEEDED"}`), nil
}

func (w *walk) Query(_ context.Context, r executor.QueryRequest) (executor.QueryResult, error) {
	res := executor.QueryResult{VerifiesCredential: true}
	switch found := w.landing[r.AttemptID]; {
	case w.rnd.IntN(4) == 0:
		return res, errors.New("query failed")
	case found == "applied":
		res.Status = executor.QueryApplied
	case found == "rejected":
		res.Status = executor.QueryRejected
	default:
		res.Status = executor.QueryNotApplied
	}
	return res, nil
}

// checkPermit is invariants 2 and 8: nothing runs without the consent it needs.
func (w *walk) checkPermit(it staging.Intent) {
	var env struct {
		Action struct {
			Arguments struct{ Amount int } `json:"arguments"`
		} `json:"untrusted_action"`
	}
	if err := json.Unmarshal(it.ActionPayload, &env); err != nil {
		w.t.Fatal(err)
	}
	grants, err := w.r.store.Store.ListGrants(context.Background(), it.TenantID, it.ActionID)
	if err != nil {
		w.t.Fatal(err)
	}
	granted := map[string]bool{}
	for _, g := range it.CurrentGrants(grants) {
		if g.ApprovedBy == it.ActorID {
			w.t.Errorf("%s was approved by its requester", it.ActionID)
		}
		granted[g.RouteID] = true
	}
	amount := env.Action.Arguments.Amount
	if amount >= 2 && !granted["ops"] || w.mood == "tense" && !granted["risk"] {
		w.t.Errorf("%s: amount %d, mood %s, but granted are %v", it.ActionID, amount, w.mood, granted)
	}
	if (amount == 3 || w.mood == "risky") && (it.QuarantineReviewedBy == "" || it.QuarantineReviewedBy == it.ActorID) {
		w.t.Errorf("%s left quarantine without a review", it.ActionID)
	}
}

// checkBundle is what a bundle promises at the moment an effect would happen.
func (w *walk) checkBundle(it staging.Intent, env envelope.ActionEnvelope) {
	if !w.bundled {
		return
	}
	caller := env.TrustedContext.Actor.ID
	if env.TrustedContext.Agent != nil {
		caller = env.TrustedContext.Agent.ID
	}
	if access := w.r.svc.actions["run_change"].bundle.Access; !access.Permits("acme", caller) {
		w.t.Errorf("%s of %s is sent, but access have %v", it.ActionID, caller, access.Callers)
	}
	seen, err := staging.ParseReservations(it.Reservations)
	if err != nil || len(seen.Limits) != len(walkMost) {
		w.t.Errorf("%s is sent with the reservations %s", it.ActionID, it.Reservations)
	}
	for _, r := range seen.Limits {
		if r.Before+r.Amount > walkMost[r.Name] {
			w.t.Errorf("%s is sent although %s allows %d: %+v", it.ActionID, r.Name, walkMost[r.Name], r)
		}
	}
}

// checkLedger compares the ledger with the actions and with what the rules allow.
func (w *walk) checkLedger() {
	storetest.CheckLedger(w.t, w.r.store.Store, "acme")
	rows, err := w.r.store.ListUsage(context.Background(), ports.UsageFilter{TenantID: "acme", Limit: ports.MaxBatch})
	if err != nil {
		w.t.Fatal(err)
	}
	for _, row := range rows {
		if row.Sum() > walkMost[row.LimitName] {
			w.t.Errorf("more is permitted than the rules allow: %+v", row)
		}
	}
}

func (w *walk) note(format string, args ...any) {
	w.log = append(w.log, fmt.Sprintf(format+"\n", args...))
}

func (w *walk) stored(id string) staging.Intent {
	it, err := w.r.store.Store.GetIntent(context.Background(), "acme", id)
	if err != nil {
		w.t.Fatal(err)
	}
	return it
}

func (w *walk) any() string {
	if len(w.actions) == 0 {
		return "act_none"
	}
	return w.actions[w.rnd.IntN(len(w.actions))]
}

func pick[T any](rnd *rand.Rand, of []T) T { return of[rnd.IntN(len(of))] }

func (w *walk) step() {
	ctx, svc := context.Background(), w.r.svc
	person := pick(w.rnd, []string{"alice", "bob", "carol"})
	switch op := w.rnd.IntN(21); op {
	case 0, 1, 2, 3:
		req := rigRequest(fmt.Sprint("db", w.rnd.IntN(4)), fmt.Sprint(1+w.rnd.IntN(3)))
		req.ActionID = fmt.Sprintf("act_%03d", len(w.log))
		if w.rnd.IntN(8) == 0 {
			req.Binding.Actor.ID = "mallory"
		}
		if w.rnd.IntN(4) == 0 {
			req.Binding.Agent = &envelope.Principal{Type: "agent", ID: "bot"}
		}
		if w.rnd.IntN(10) == 0 {
			w.fail["StageIntent"] = 1
		}
		before := w.effectsTotal()
		sub, err := svc.Submit(ctx, req)
		delete(w.fail, "StageIntent")
		w.note("submit %s %s amount %s -> %s replayed=%v %v", req.ActionID, req.Action.Target.ID, req.Action.Arguments, sub.Intent.State, sub.Replayed, err)
		if errors.Is(err, ErrUnknownTool) {
			w.refused["no access"]++
		} else if w.bundled {
			w.refused[sub.Evaluation.Reason]++
		}
		if sub.Replayed && (w.effectsTotal() != before || sub.Intent.ActorID != req.Binding.Actor.ID) {
			w.t.Error("a replay had an effect or showed the action of somebody else")
		}
		if _, err := w.r.store.Store.GetIntent(ctx, "acme", req.ActionID); err == nil {
			w.actions = append(w.actions, req.ActionID)
		}
	case 4, 5, 6:
		id := w.any()
		it, err := w.r.store.Store.GetIntent(ctx, "acme", id)
		if err != nil || it.State != staging.PendingApproval {
			return
		}
		cb := ApprovalCallback{TenantID: "acme", ActionID: id, ApprovedBy: person}
		cb.Token, _ = svc.IssueApprovalToken(ctx, "acme", id, pick(w.rnd, it.RequiredRoutes))
		w.tokens = append(w.tokens, cb)
		if w.rnd.IntN(4) == 0 { // an old token
			cb = pick(w.rnd, w.tokens)
			cb.ApprovedBy = person
		}
		_, err = svc.ApproveAndExecute(ctx, cb)
		w.note("approve %s by %s: %v", cb.ActionID, person, err)
	case 7:
		id := w.any()
		_, err := svc.Reject(ctx, "acme", id, person, "no")
		w.note("reject %s: %v", id, err)
	case 8:
		id := w.any()
		_, err := svc.Cancel(ctx, rigRequest("x", "1").Binding, id)
		w.note("cancel %s: %v", id, err)
	case 9, 10:
		id := w.any()
		mode := pick(w.rnd, []string{"recheck", "recheck", "recheck", "reject"})
		_, err := svc.ReleaseQuarantine(ctx, QuarantineReview{TenantID: "acme", ActionID: id, Mode: mode, ReviewedBy: person, Reason: "checked"})
		w.note("quarantine %s %s by %s: %v", mode, id, person, err)
	case 11:
		id := w.any()
		outcome := w.truth(id)
		_, err := svc.ResolveUnknown(ctx, "acme", id, outcome, person, "checked", "ticket")
		w.note("resolve %s as %s by %s: %v", id, outcome, person, err)
	case 12, 13:
		claimed, err := svc.Claim(ctx, 1+w.rnd.IntN(3))
		w.claimed = append(w.claimed, claimed...)
		w.note("claim %d: %v", len(claimed), err)
	case 14, 15:
		if len(w.claimed) == 0 {
			return
		}
		i := w.rnd.IntN(len(w.claimed))
		it := w.claimed[i]
		if w.rnd.IntN(5) > 0 { // else it is processed again later
			w.claimed = slices.Delete(w.claimed, i, i+1)
		}
		method := pick(w.rnd, []string{"", "", "", "BeginExecution", "FinishRecheck", "SettleExecution", "RecordLateResult"})
		if method != "" {
			w.fail[method] = 1 + w.rnd.IntN(2)
		}
		w.note("process %s, crash %q", it.ActionID, method)
		_, _ = svc.Process(ctx, it)
		delete(w.fail, method)
	case 16:
		svc.Sweep(ctx)
		w.note("sweep")
	case 17:
		w.reconcile()
	case 18:
		w.mood = pick(w.rnd, []string{"calm", "calm", "calm", "tense", "risky", "deny", "broken"})
		w.note("mood %s", w.mood)
	case 19:
		if w.bundled {
			w.setAccess(pick(w.rnd, [][]string{{"*"}, {"*"}, {"*"}, {"alice"}, {"bot", "mallory"}})...)
		}
	case 20:
		w.advance(pick(w.rnd, []time.Duration{time.Second, 20 * time.Second, time.Minute, 6 * time.Minute, 40 * time.Minute}))
	}
}

// truth is what a careful person finds out about an unknown result.
func (w *walk) truth(id string) ports.Resolution {
	it, err := w.r.store.Store.GetIntent(context.Background(), "acme", id)
	switch {
	case err == nil && w.landing[it.ExecutionAttemptID] == "applied":
		return ports.ResolvedSucceeded
	case err == nil && w.inFlight[it.ExecutionAttemptID] != nil && w.rnd.IntN(2) == 0:
		return ports.ResolvedNotApplied // too early, so the store must refuse it
	}
	return pick(w.rnd, []ports.Resolution{ports.ResolvedFailed, ports.ResolvedNotApplied})
}

func (w *walk) advance(d time.Duration) {
	w.note("advance %s", d)
	// Requests in flight land at any moment on the way.
	for _, id := range sortedKeys(w.inFlight) {
		if w.rnd.IntN(2) == 0 {
			land := w.inFlight[id]
			delete(w.inFlight, id)
			w.now = w.now.Add(d / 2)
			land()
			w.now = w.now.Add(-d / 2)
		}
	}
	w.now = w.now.Add(d)
}

func (w *walk) reconcile() {
	due, err := w.r.svc.ClaimReconciliations(context.Background(), 1+w.rnd.IntN(3))
	w.note("reconcile %d: %v", len(due), err)
	for _, d := range due {
		if w.rnd.IntN(5) > 0 {
			_ = w.r.svc.Reconcile(context.Background(), d)
		}
	}
}

func (w *walk) effectsTotal() (n int) {
	for _, e := range w.effects {
		n += e
	}
	return n
}

// final states are never left again. A person or evidence may still end UNKNOWN
// and QUARANTINED.
func final(s staging.State) bool {
	return staging.IsTerminal(s) && s != staging.Unknown && s != staging.Quarantined
}

func sortedKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	return keys
}

// check compares every action with the last look at it.
func (w *walk) check() {
	ctx := context.Background()
	changed := false
	open := map[string]string{} // slot -> action that may still have an effect
	for _, id := range w.actions {
		it := w.stored(id)
		before, known := w.last[id]
		w.last[id] = it
		if known && before.Version > it.Version || known && before.Version == it.Version && before.State != it.State {
			w.t.Errorf("%s went from %s v%d to %s v%d", id, before.State, before.Version, it.State, it.Version)
		}
		if known && final(before.State) && it.State != before.State {
			w.t.Errorf("%s left the final state %s for %s", id, before.State, it.State)
		}

		// 1: one action per slot may run or have had an effect.
		if !staging.ReleasesIdempotencySlot(it.State, it.FailureClass) {
			if other, taken := open[it.IdempotencyKey]; taken {
				w.t.Errorf("%s and %s share a slot", other, id)
			}
			open[it.IdempotencyKey] = id
		}
		applied := w.landing[it.ExecutionAttemptID] == "applied"
		if it.State == staging.Failed && it.FailureClass != staging.FailureManualReconciled && applied {
			w.t.Errorf("%s is FAILED/%s although it had an effect", id, it.FailureClass)
		}
		if it.State == staging.Succeeded && !applied {
			w.t.Errorf("%s is SUCCEEDED without an effect", id)
		}

		// 4: every state that is not final has a deadline, or is on a list of a person.
		switch it.State {
		case staging.PendingApproval, staging.Approved:
			if it.ExpiresAt.IsZero() {
				w.t.Errorf("%s is %s forever", id, it.State)
			}
		case staging.Rechecking, staging.Executing:
			if it.LeaseUntil == nil || it.LeaseUntil.After(w.now.Add(time.Hour)) {
				w.t.Errorf("%s is %s without a lease", id, it.State)
			}
		case staging.Quarantined, staging.Unknown, staging.Succeeded, staging.Failed, staging.Rejected, staging.Expired:
		default:
			w.t.Errorf("%s is %s", id, it.State)
		}
		if known && before.Version == it.Version {
			continue
		}
		changed = true
		w.reached[it.State]++
		if it.FailureReason == "ACCESS_REVOKED" {
			w.refused["ACCESS_REVOKED"]++
		}

		// 6: the last event names the state, and the chain is intact.
		chain, err := w.r.store.AuditChain(ctx, "acme", id, 0, 1000)
		if err != nil || len(chain) == 0 {
			w.t.Errorf("%s has no history: %v", id, err)
			continue
		}
		if _, err := audit.VerifyChain(audit.ChainHead{TenantID: "acme", ActionID: id}, chain); err != nil {
			w.t.Errorf("chain of %s: %v", id, err)
		}
		state := ""
		for _, row := range chain {
			ev, err := row.Event()
			if err != nil {
				w.t.Errorf("event of %s: %v", id, err)
			}
			if !slices.Contains([]string{"approval.rejected", "approval.invalid_token", "approval.self_approval_blocked", "quarantine.self_review_blocked",
				"unknown.self_review_blocked", "action.result_not_stored"}, ev.EventType) {
				state = ev.State
			}
		}
		if state != string(it.State) {
			w.t.Errorf("%s is %s, but its history ends with %s", id, it.State, state)
		}
	}
	if changed {
		w.checkLedger()
	}
}

// settleDown lets time pass without any new input: the system alone has to bring
// every action to a final state or to the list of a person.
func (w *walk) settleDown() {
	ctx := context.Background()
	w.mood, w.claimed, w.fail = "calm", nil, map[string]int{}
	for range 200 {
		w.advance(time.Minute)
		w.r.svc.Sweep(ctx)
		claimed, _ := w.r.svc.Claim(ctx, 100)
		for _, it := range claimed {
			_, _ = w.r.svc.Process(ctx, it)
		}
		w.reconcile()
	}
	if w.check(); w.t.Failed() {
		return
	}
	for id, it := range w.last {
		if !final(it.State) && it.State != staging.Quarantined && (it.State != staging.Unknown || it.NextRunAt != nil) {
			w.t.Errorf("%s is stuck in %s", id, it.State)
		}
	}
	if _, isMemory := w.r.store.Store.(*memory.Store); !isMemory {
		w.t.Error("the walk needs the memory store")
	}
}
