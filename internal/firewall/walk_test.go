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

	"github.com/ZhangX-Byte/action-firewall/internal/audit"
	"github.com/ZhangX-Byte/action-firewall/internal/bundle"
	"github.com/ZhangX-Byte/action-firewall/internal/envelope"
	"github.com/ZhangX-Byte/action-firewall/internal/executor"
	"github.com/ZhangX-Byte/action-firewall/internal/facts"
	"github.com/ZhangX-Byte/action-firewall/internal/policy"
	"github.com/ZhangX-Byte/action-firewall/internal/ports"
	"github.com/ZhangX-Byte/action-firewall/internal/release"
	"github.com/ZhangX-Byte/action-firewall/internal/staging"
	"github.com/ZhangX-Byte/action-firewall/internal/storage/memory"
	"github.com/ZhangX-Byte/action-firewall/internal/storage/storetest"
)

var walkSeed = flag.Uint64("walk.seed", 0, "seed of TestRandomWalk; 0 picks one")

// walkRules are the policies that a walk changes between, in files and in releases.
type walkRules struct {
	approve int  // the amount from which on ops have to approve
	odd     bool // an amount of 3 is quarantined
}

var allWalkRules = []walkRules{{2, true}, {2, false}, {1, true}, {3, false}, {4, true}}

const walkPolicy = `
tool: {name: run_change, version: "1"}
policies:
  - {id: forbidden, condition: 'facts["mood"] == "deny"', decision: deny, reason_code: FORBIDDEN}
  - {id: risky, condition: 'facts["mood"] == "risky"', decision: quarantine, reason_code: RISKY}
  - {id: odd, condition: 'action.arguments["amount"] == 3 && %t', decision: quarantine, reason_code: ODD}
  - {id: large, condition: 'action.arguments["amount"] >= %d', decision: approve, reason_code: LARGE, approval_route: ops, disallow_self_approval: true}
  - {id: tense, condition: 'facts["mood"] == "tense"', decision: approve, reason_code: TENSE, approval_route: risk, disallow_self_approval: true}
  - {id: small, condition: 'action.arguments["amount"] < 9', decision: allow, reason_code: SMALL}
`

func (w *walk) text(r walkRules) string {
	text := fmt.Sprintf(walkPolicy, r.odd, r.approve)
	if w.bundled {
		text += walkLimits
	}
	return text
}

// The limits of a walk with a bundle. No sum may ever exceed them.
const walkLimits = `
  - {id: hourly, condition: 'usage["actor_hour"] + action.arguments["amount"] > 7', decision: deny, reason_code: HOURLY}
  - {id: daily, condition: 'usage["tenant_day"] + 1 > 5', decision: deny, reason_code: DAILY}
`

var walkMost = map[string]int64{"actor_hour": 7, "tenant_day": 5}

// walk performs random operations of callers, reviewers, workers and crashes and
// checks the invariants of ADR 0001 section 1 after every one.
type walk struct {
	t   *testing.T
	rnd *rand.Rand
	// r has the store that all processes share, and is the first of them.
	r         *rig
	processes []*walkProcess
	inline    bool
	access    []string             // of the bundle
	rules     map[string]walkRules // by policy version

	changes  int             // of the current version
	current  time.Time       // since when it is that
	since    map[string]int  // action -> changes when it was submitted
	again    map[string]int  // action -> how often it was evaluated again
	consent  map[string]bool // see consentTo
	governed map[string]int  // what happened to policies, for the summary

	now  time.Time
	mood string // decides the facts

	bundled bool // with limits and an access list that changes

	actions []string
	claimed []walkClaim
	tokens  []ApprovalCallback

	// The downstream. effects counts what really happened per slot.
	effects  map[string]int
	landing  map[string]string // attempt -> what a query would find
	inFlight []walkRequest     // requests that land after the caller gave up, oldest first
	sent     map[string]bool   // attempts

	fail map[string]int // store method -> 1: fail before, 2: fail after the commit
	last map[string]staging.Intent
	log  []string

	reached map[staging.State]int
	refused map[string]int // why a bundle refused something

	loans    map[string]staging.Delegation // as the walk made and ended them
	lent     []string                      // their ids, which are random, in the order of the walk
	assigned map[string]string             // see routeKey
}

// routeKey is one route in one round, whatever the policy is.
func routeKey(it staging.Intent, route string) string {
	return fmt.Sprintf("%s round %d: %s", it.ActionID, max(it.ApprovalRound, 1), route)
}

const walkEscalation = 4 * time.Minute

// walkProcess is one process of the installation. A restart makes a new one.
type walkProcess struct {
	*walk
	r *rig
}

// walkRequest is one that is still on its way. Attempt ids are random, so nothing that
// draws from rnd may depend on their order: the same seed would give another walk.
type walkRequest struct {
	attemptID string
	land      func()
}

type walkClaim struct {
	by *walkProcess
	it staging.Intent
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
	reached, refused, governed := map[staging.State]int{}, map[string]int{}, map[string]int{}
	missing := func() (out []string) {
		for _, what := range []string{"activate", "rollback", "files", "restart", "reevaluated", "refused approval", "claim returned", "executed under a release", "taken over",
			"escalated", "reassigned", "executed for an assignee", "lent", "executed on a delegation", "refused delegation"} {
			if governed[what] == 0 {
				out = append(out, what)
			}
		}
		for _, reason := range []string{"HOURLY", "DAILY", "ACCESS_REVOKED", "no access"} {
			if refused[reason] == 0 {
				out = append(out, "refused because of "+reason)
			}
		}
		for _, s := range []staging.State{staging.PendingApproval, staging.Approved, staging.Rechecking, staging.Executing, staging.Succeeded, staging.Failed, staging.Rejected, staging.Expired, staging.Quarantined, staging.Unknown} {
			if reached[s] == 0 {
				out = append(out, "reached "+string(s))
			}
		}
		return out
	}
	// Something rare may need a few more walks. Most seeds need no more than walks.
	for i := uint64(0); i < walks || i < 3*walks && len(missing()) > 0; i++ {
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
		for what, n := range w.governed {
			governed[what] += n
		}
	}
	t.Logf("states: %v, refused by bundles: %v, policies: %v", reached, refused, governed)
	if what := missing(); len(what) > 0 {
		t.Errorf("no walk had: %v", what)
	}
}

func newWalk(t *testing.T, rnd *rand.Rand, inline, bundled bool) *walk {
	w := &walk{t: t, rnd: rnd, now: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC), mood: "calm",
		effects: map[string]int{}, landing: map[string]string{}, sent: map[string]bool{},
		fail: map[string]int{}, last: map[string]staging.Intent{}, reached: map[staging.State]int{}, refused: map[string]int{}, bundled: bundled,
		inline: inline, access: []string{"*"}, rules: map[string]walkRules{}, since: map[string]int{}, again: map[string]int{}, consent: map[string]bool{},
		governed: map[string]int{}, loans: map[string]staging.Delegation{}, assigned: map[string]string{}}
	first := w.start(allWalkRules[0])
	w.r = first.r
	w.r.store.hook = w.hook
	w.processes = []*walkProcess{first, w.start(allWalkRules[0])}
	return w
}

// start makes a process with these files. Like serve it loads its policies first, unless
// it is one that needs them only later.
func (w *walk) start(files walkRules) *walkProcess {
	p := &walkProcess{walk: w}
	p.r = newRig(w.t, p, factFunc(w.facts), func(c *Config) {
		if !w.inline {
			queuedMode(c)
		}
		c.Now = func() time.Time { return w.now }
		c.CredentialTTL = 3 * time.Minute // time for requests to land late
		c.ApprovalHook = func(_ context.Context, d ApprovalDispatch) error { return nil }
	})
	p.r.svc.reevaluators = 1
	if w.r != nil {
		p.r.store, p.r.svc.store = w.r.store, w.r.store
	}
	def := p.r.reg().Engine.Definition()
	def.Facts.Requested = []string{"mood"}
	p.r.useDefinition(w.t, def, fmt.Sprintf(walkPolicy, true, 2), p, nil)
	if w.bundled {
		p.r.useBundle(w.t, w.text(files), policy.Options{Limits: []staging.Limit{
			{Name: "actor_hour", Dimension: staging.DimensionActor, Window: staging.WindowHour, Sum: "arguments.amount", Timezone: "Asia/Kolkata"},
			{Name: "tenant_day", Dimension: staging.DimensionTenant, Window: staging.WindowDay},
		}}, p, func(b *bundle.Bundle) { b.Access.Callers, b.Escalation.After = w.access, walkEscalation })
	} else {
		p.r.usePolicy(w.t, w.text(files), p, nil)
	}
	for _, rules := range allWalkRules {
		engine, err := p.r.reg().Engine.Draft([]byte(w.text(rules)))
		if err != nil {
			w.t.Fatal(err)
		}
		w.rules[engine.Version()] = rules
	}
	if w.rnd.IntN(4) > 0 {
		if err := p.r.svc.LoadPolicies(context.Background()); err != nil {
			w.t.Error(err)
		}
	}
	return p
}

// setAccess is what a restart of everybody with another access list does.
func (w *walk) setAccess(callers ...string) {
	w.access = callers
	for _, p := range w.processes {
		_, files, _, _ := p.r.svc.tools.view("run_change")
		b := *files.bundle
		b.Access = bundle.Access{Tenants: []string{"acme"}, Callers: callers}
		files.bundle = &b
		p.r.svc.tools.put("run_change", files)
	}
	w.note("access %v", callers)
}

// govern changes the policy, or the process that has to follow it.
func (w *walk) govern() {
	ctx := context.Background()
	i := w.rnd.IntN(len(w.processes))
	p := w.processes[i]
	rules := pick(w.rnd, allWalkRules)
	op := w.rnd.IntN(9)
	if (op < 3 || op == 8) && w.rnd.IntN(3) == 0 {
		method := pick(w.rnd, []string{"SetCurrentVersion", "RenewCurrentVersion"})
		w.fail[method] = 1 + w.rnd.IntN(2)
		defer delete(w.fail, method)
	}
	switch op {
	case 8: // the others stand still
		before := w.head()
		for range 3 * time.Minute / PolicyPoll {
			w.now = w.now.Add(PolicyPoll)
			_ = p.r.svc.refreshPolicies(ctx)
		}
		if after := w.head(); after.Current != p.r.reg().Engine.Version() {
			w.t.Errorf("%d does not take over from a version without a sign of life", i)
		} else if after.Current != before.Current && after.Seq == before.Seq {
			w.governed["taken over"]++
		}
		w.note("only %d polls", i)
	case 0, 1, 2:
		err := p.r.svc.refreshPolicies(ctx)
		w.note("poll %d: %v", i, err)
	case 3: // with other files, or with the same ones
		w.processes[i] = w.start(rules)
		w.claimed = slices.DeleteFunc(w.claimed, func(c walkClaim) bool { return c.by == p }) // for the sweep
		w.governed["restart"]++
		w.note("restart %d with %+v", i, rules)
	case 4, 5:
		rel, err := p.r.svc.CreateRelease(ctx, "run_change", w.text(rules), ann)
		if err != nil {
			w.t.Fatal(err)
		}
		step := ReleaseStep{Tool: "run_change", ReleaseID: rel.ID, By: ann}
		if rel, err = p.r.svc.ValidateRelease(ctx, step); err != nil {
			w.t.Fatal(err)
		}
		step.Revision, step.By, step.Reason, step.Acknowledged = rel.Revision, ben, "urgent", rel.ReportHash
		if rel, err = p.r.svc.ApproveRelease(ctx, step); err != nil {
			w.t.Fatal(err)
		}
		if w.rnd.IntN(5) == 0 {
			w.fail["ActivateRelease"] = 1 + w.rnd.IntN(2)
		}
		_, err = p.r.svc.ActivateRelease(ctx, Activation{Tool: "run_change", ReleaseID: rel.ID, Replaces: p.r.reg().seq, By: ben})
		delete(w.fail, "ActivateRelease")
		w.governed["activate"]++
		w.note("activate %+v by %d: %v", rules, i, err)
	case 6:
		old, _, err := w.r.store.ListReleases(ctx, ports.ReleaseFilter{ToolName: "run_change", State: release.Retired, Limit: 5})
		if err != nil {
			w.t.Fatal(err)
		}
		if len(old) == 0 {
			return
		}
		back := pick(w.rnd, old)
		_, err = p.r.svc.RollbackRelease(ctx, Activation{Tool: "run_change", ReleaseID: back.ID, Replaces: w.head().Seq, By: ann, Reason: "back"})
		if err != nil {
			w.t.Errorf("rollback: %v", err)
		}
		w.governed["rollback"]++
		w.note("rollback to %+v by %d", w.rules[back.PolicyVersion], i)
	case 7:
		if w.head().ReleaseID == "" {
			return
		}
		if _, err := UsePolicyFile(ctx, w.r.store, "run_change", "operator", "back to the files", w.now); err != nil {
			w.t.Error(err)
		}
		w.governed["files"]++
		w.note("use the files")
	}
}

func (w *walk) head() release.Head {
	heads, err := w.r.store.Store.PolicyHeads(context.Background(), []string{"run_change"})
	if err != nil {
		w.t.Fatal(err)
	}
	return heads[0]
}

// noteCurrent counts the changes of the current version. Nothing else may make anybody
// evaluate a waiting action again.
func (w *walk) noteCurrent() {
	if since := w.head().CurrentSince; since.After(w.current) {
		w.current = since
		w.changes++
	}
}

// consentKey says to what exactly somebody has agreed.
func consentKey(it staging.Intent, route string) string {
	return fmt.Sprintf("%s round %d under %s: %s", it.ActionID, max(it.ApprovalRound, 1), it.PolicyVersion, route)
}

func (w *walk) facts(_ context.Context, q facts.Query) (facts.Snapshot, error) {
	if w.mood == "broken" {
		return facts.Snapshot{}, errors.New("fact service is down")
	}
	return facts.Snapshot{TenantID: q.TenantID, Target: q.Target, Facts: map[string]any{"mood": w.mood}, SourceVersion: w.mood, ObservedAt: w.now}, nil
}

func (w *walk) hook(method string, _ int, committed bool) error {
	w.noteCurrent()
	switch f := w.fail[method]; {
	case f == 1 && !committed, f == 2 && committed:
		delete(w.fail, method)
		return ports.ErrInvalidInput // a crash: the engine must not try again
	}
	return nil
}

// Execute checks invariants 1 to 3 at the moment an effect would happen.
func (w *walkProcess) Execute(_ context.Context, r executor.Request) (json.RawMessage, error) {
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
	w.checkPolicy(it)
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
	expires := w.now.Add(w.r.svc.credentialTTL) // as it was issued, however slow this request is
	if w.rnd.IntN(4) == 0 {                     // slower than the lease
		w.now = w.now.Add(time.Minute)
		pick(w.rnd, w.processes).r.svc.Sweep(context.Background())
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
		w.inFlight = append(w.inFlight, walkRequest{r.AttemptID, func() {
			if w.now.Before(expires) {
				apply()
			}
		}})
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

// checkPolicy: nothing is sent under a policy that is not in use when it begins. While
// the files decide, each process has its own.
func (w *walkProcess) checkPolicy(it staging.Intent) {
	head, version := w.head(), w.r.reg().Engine.Version()
	if head.ReleaseID != "" {
		rel, err := w.r.store.Store.GetRelease(context.Background(), "run_change", head.ReleaseID)
		if err != nil {
			w.t.Fatal(err)
		}
		version = rel.PolicyVersion
		w.governed["executed under a release"]++
	}
	if it.PolicyVersion != version {
		w.t.Errorf("%s is sent under %+v, but %+v is in use at %d", it.ActionID, w.rules[it.PolicyVersion], w.rules[version], head.Seq)
	}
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
		if g.PolicyVersion != it.PolicyVersion || !w.consent[consentKey(it, g.RouteID)] {
			w.t.Errorf("%s counts an approval of something else: %+v", it.ActionID, g)
		}
		granted[g.RouteID] = true
		right := g.ApprovedBy
		if d := w.loans[g.DelegationID]; g.DelegationID != "" {
			right = g.OnBehalfOf
			w.governed["executed on a delegation"]++
			if d.Delegate != g.ApprovedBy || d.Delegator != g.OnBehalfOf || d.RouteID != g.RouteID || g.OnBehalfOf == it.ActorID || !lentAt(d, g.ApprovedAt) {
				w.t.Errorf("%s counts an approval that %+v does not lend: %+v", it.ActionID, d, g)
			}
		}
		if to := w.assigned[routeKey(it, g.RouteID)]; to != "" {
			w.governed["executed for an assignee"]++
			if to != right {
				w.t.Errorf("%s is assigned to %s, but counts %+v", it.ActionID, to, g)
			}
		}
	}
	amount, rules := env.Action.Arguments.Amount, w.rules[it.PolicyVersion]
	if amount >= rules.approve && !granted["ops"] || w.mood == "tense" && !granted["risk"] {
		w.t.Errorf("%s: amount %d, mood %s, but granted are %v", it.ActionID, amount, w.mood, granted)
	}
	if (amount == 3 && rules.odd || w.mood == "risky") && (!w.consent[reviewKey(it)] || it.QuarantineReviewedBy == "" || it.QuarantineReviewedBy == it.ActorID) {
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
	if access := (bundle.Access{Tenants: []string{"acme"}, Callers: w.access}); !access.Permits("acme", caller) {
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

// waiting is any action too, but one that waits for approval if there is one.
func (w *walk) waiting() string {
	var ids []string
	for _, id := range w.actions {
		if w.stored(id).State == staging.PendingApproval {
			ids = append(ids, id)
		}
	}
	if len(ids) == 0 {
		return w.any()
	}
	return pick(w.rnd, ids)
}

func pick[T any](rnd *rand.Rand, of []T) T { return of[rnd.IntN(len(of))] }

func (w *walk) step() {
	process := pick(w.rnd, w.processes)
	ctx, svc := context.Background(), process.r.svc
	person := pick(w.rnd, []string{"alice", "bob", "carol"})
	switch op := w.rnd.IntN(26); op {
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
			w.since[req.ActionID] = w.changes
		}
	case 4, 5, 6:
		id := w.waiting()
		it, err := w.r.store.Store.GetIntent(ctx, "acme", id)
		if err != nil || it.State != staging.PendingApproval {
			return
		}
		cb := ApprovalCallback{TenantID: "acme", ActionID: id, ApprovedBy: person}
		route := pick(w.rnd, it.RequiredRoutes)
		if to := w.assigned[routeKey(it, route)]; to != "" && w.rnd.IntN(2) == 0 {
			cb.ApprovedBy, person = to, to
		}
		cb.Token, _ = svc.IssueApprovalToken(ctx, "acme", id, route)
		w.tokens = append(w.tokens, cb)
		if w.rnd.IntN(4) == 0 { // an old token
			cb = pick(w.rnd, w.tokens)
			cb.ApprovedBy = person
		}
		if len(w.loans) > 0 && w.rnd.IntN(2) == 0 {
			usable := slices.DeleteFunc(slices.Clone(w.lent), func(id string) bool { return w.loans[id].RouteID != route || !w.loans[id].ActiveAt(w.now) })
			if len(usable) == 0 || w.rnd.IntN(3) == 0 { // any, also one that is over
				usable = w.lent
			}
			d := w.loans[pick(w.rnd, usable)]
			cb.For = ports.ActingFor{DelegationID: d.ID, Person: d.Delegator}
			if w.rnd.IntN(4) > 0 {
				cb.ApprovedBy = d.Delegate
			}
		}
		person = cb.ApprovedBy
		w.agree(svc, cb)
		loan, lent := w.loans[cb.For.DelegationID]
		over, before := lent && !loan.ActiveAt(w.now), w.grantsThrough(cb)
		_, err = svc.ApproveAndExecute(ctx, cb)
		if over && w.grantsThrough(cb) != before {
			w.t.Errorf("%s has approved %s through %+v, which was over", person, cb.ActionID, loan)
		}
		if errors.Is(err, ports.ErrDelegationInvalid) || errors.Is(err, ports.ErrDelegationEnded) {
			w.governed["refused delegation"]++
		}
		if errors.Is(err, ErrPolicyChanged) {
			w.governed["refused approval"]++
		}
		w.note("approve %s by %s for %q: %v", cb.ActionID, person, cb.For.Person, err)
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
		if it, err := w.r.store.Store.GetIntent(ctx, "acme", id); err == nil && it.State == staging.Quarantined && mode == "recheck" {
			w.consent[reviewKey(it)] = true
		}
		_, err := svc.ReleaseQuarantine(ctx, QuarantineReview{TenantID: "acme", ActionID: id, Mode: mode, ReviewedBy: person, Reason: "checked"})
		w.note("quarantine %s %s by %s: %v", mode, id, person, err)
	case 11:
		id := w.any()
		outcome := w.truth(id)
		_, err := svc.ResolveUnknown(ctx, "acme", id, outcome, person, "checked", "ticket")
		w.note("resolve %s as %s by %s: %v", id, outcome, person, err)
	case 12, 13:
		claimed, err := svc.Claim(ctx, 1+w.rnd.IntN(3))
		for _, it := range claimed {
			w.claimed = append(w.claimed, walkClaim{process, it})
		}
		w.note("claim %d: %v", len(claimed), err)
	case 14, 15:
		if len(w.claimed) == 0 {
			return
		}
		i := w.rnd.IntN(len(w.claimed))
		claim := w.claimed[i]
		if w.rnd.IntN(5) > 0 { // else it is processed again later
			w.claimed = slices.Delete(w.claimed, i, i+1)
		}
		method := pick(w.rnd, []string{"", "", "", "BeginExecution", "FinishRecheck", "ReturnClaim", "SettleExecution", "RecordLateResult"})
		if method != "" {
			w.fail[method] = 1 + w.rnd.IntN(2)
		}
		w.note("process %s, crash %q", claim.it.ActionID, method)
		_, _ = claim.by.r.svc.Process(ctx, claim.it)
		delete(w.fail, method)
	case 16:
		if w.rnd.IntN(5) == 0 {
			w.fail["ReevaluateIntent"] = 1 + w.rnd.IntN(2)
		}
		if w.rnd.IntN(4) == 0 {
			w.fail["EscalateWaiting"] = 1 + w.rnd.IntN(2)
		}
		svc.Sweep(ctx)
		svc.Reevaluate(ctx)
		delete(w.fail, "ReevaluateIntent")
		delete(w.fail, "EscalateWaiting")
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
	case 21, 22:
		w.govern()
	case 23, 24:
		w.reassign(svc, person)
	case 25:
		w.lend(svc, person)
	}
}

func (w *walk) reassign(svc *Service, by string) {
	it, err := w.r.store.Store.GetIntent(context.Background(), "acme", w.waiting())
	if err != nil {
		return
	}
	in := Reassignment{TenantID: "acme", ActionID: it.ActionID, RouteID: pick(w.rnd, []string{"ops", "ops", "risk"}),
		To: pick(w.rnd, []string{"alice", "bob", "bob", "carol", "dave"}), By: by, ByAdmin: w.rnd.IntN(3) == 0}
	if in.To == by && !in.ByAdmin {
		return // the API refuses it
	}
	if w.rnd.IntN(6) == 0 {
		w.fail["ReassignRoute"] = 1 + w.rnd.IntN(2)
	}
	before := w.assigned[routeKey(it, in.RouteID)]
	_, _, err = svc.Reassign(context.Background(), in)
	delete(w.fail, "ReassignRoute")
	after := w.stored(it.ActionID)
	if after.Version != it.Version && after.State == staging.PendingApproval {
		w.assigned[routeKey(after, in.RouteID)] = in.To
		w.governed["reassigned"]++
		if it.State != staging.PendingApproval || in.To == it.ActorID || by == it.ActorID || before != "" && !in.ByAdmin {
			w.t.Errorf("%+v was accepted for %s, which was assigned to %q", in, it.State, before)
		}
	} else if err == nil {
		w.t.Errorf("%+v changed nothing", in)
	}
	w.note("reassign %+v: %v", in, err)
}

func (w *walk) lend(svc *Service, by string) {
	ctx := context.Background()
	if len(w.loans) > 0 && w.rnd.IntN(3) == 0 {
		id := pick(w.rnd, w.lent)
		d, err := svc.EndDelegation(ctx, "acme", id, by, false)
		if err == nil {
			w.loans[id] = d
		}
		if err == nil && by != d.Delegator && by != d.Delegate {
			w.t.Errorf("%s has ended a delegation of others: %+v", by, d)
		}
		w.note("end %s by %s: %v", id, by, err)
		return
	}
	in := NewDelegation{TenantID: "acme", RouteID: pick(w.rnd, []string{"ops", "ops", "risk"}), Delegator: by, Delegate: pick(w.rnd, []string{"alice", "bob", "carol", "dave"}),
		EndsAt: w.now.Add(pick(w.rnd, []time.Duration{time.Minute, time.Hour, 12 * time.Hour}))}
	d, err := svc.CreateDelegation(ctx, in)
	if (err == nil) != (in.Delegate != by) {
		w.t.Errorf("%+v: %v", in, err)
	}
	if err == nil {
		w.loans[d.ID], w.lent = d, append(w.lent, d.ID)
		w.governed["lent"]++
	}
	w.note("%s lends %s to %s: %v", by, in.RouteID, in.Delegate, err)
}

// lentAt tells whether a grant of this time can have been stored before the delegation
// ended. It stays valid after that. Both may have one time, so the walk also looks at each
// approval when it happens.
func lentAt(d staging.Delegation, granted time.Time) bool {
	return granted.Before(d.EndsAt) && (d.EndedAt == nil || !granted.After(*d.EndedAt))
}

func (w *walk) grantsThrough(cb ApprovalCallback) (n int) {
	if cb.For.DelegationID == "" {
		return 0
	}
	grants, err := w.r.store.Store.ListGrants(context.Background(), "acme", cb.ActionID)
	if err != nil {
		w.t.Fatal(err)
	}
	for _, g := range grants {
		if g.DelegationID == cb.For.DelegationID {
			n++
		}
	}
	return n
}

// reviewKey says which rules a reviewer has seen.
func reviewKey(it staging.Intent) string {
	return fmt.Sprintf("%s released under %s", it.ActionID, it.PolicyVersion)
}

// agree remembers what a person was shown who is about to approve. Whether it counts is
// for the store to decide.
func (w *walk) agree(svc *Service, cb ApprovalCallback) {
	it, err := w.r.store.Store.GetIntent(context.Background(), "acme", cb.ActionID)
	if err != nil {
		return
	}
	if claims, err := svc.VerifyApprovalToken(cb.Token, "acme", cb.ActionID); err == nil && claims.Round == max(it.ApprovalRound, 1) && claims.PolicyVersion == it.PolicyVersion {
		w.consent[consentKey(it, claims.RouteID)] = true
	}
}

// truth is what a careful person finds out about an unknown result.
func (w *walk) truth(id string) ports.Resolution {
	it, err := w.r.store.Store.GetIntent(context.Background(), "acme", id)
	switch {
	case err == nil && w.landing[it.ExecutionAttemptID] == "applied":
		return ports.ResolvedSucceeded
	case err == nil && slices.ContainsFunc(w.inFlight, func(r walkRequest) bool { return r.attemptID == it.ExecutionAttemptID }) && w.rnd.IntN(2) == 0:
		return ports.ResolvedNotApplied // too early, so the store must refuse it
	}
	return pick(w.rnd, []ports.Resolution{ports.ResolvedFailed, ports.ResolvedNotApplied})
}

func (w *walk) advance(d time.Duration) {
	w.note("advance %s", d)
	// Requests in flight land at any moment on the way.
	w.inFlight = slices.DeleteFunc(w.inFlight, func(r walkRequest) bool {
		if w.rnd.IntN(2) > 0 {
			return false
		}
		w.now = w.now.Add(d / 2)
		r.land()
		w.now = w.now.Add(-d / 2)
		return true
	})
	w.now = w.now.Add(d)
}

func (w *walk) reconcile() {
	svc := pick(w.rnd, w.processes).r.svc
	due, err := svc.ClaimReconciliations(context.Background(), 1+w.rnd.IntN(3))
	w.note("reconcile %d: %v", len(due), err)
	for _, d := range due {
		if w.rnd.IntN(5) > 0 {
			_ = svc.Reconcile(context.Background(), d)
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
		state, again, reminders := "", 0, map[string]int{}
		for _, row := range chain {
			ev, err := row.Event()
			if err != nil {
				w.t.Errorf("event of %s: %v", id, err)
			}
			if !slices.Contains([]string{"approval.rejected", "approval.invalid_token", "approval.self_approval_blocked", "approval.reassignment_refused", "quarantine.self_review_blocked",
				"unknown.self_review_blocked", "action.result_not_stored"}, ev.EventType) {
				state = ev.State
			}
			switch ev.EventType {
			case "policy.reevaluated":
				again++
			case "approval.escalated":
				w.governed["escalated"]++
				if round := fmt.Sprint(ev.Details["round"]); reminders[round] > 0 {
					w.t.Errorf("%s was escalated twice in round %s", id, round)
				} else {
					reminders[round]++
				}
			case "action.claim_returned":
				w.governed["claim returned"]++
			}
		}
		// Each change of the policy lets an action be evaluated again at most once. One
		// more is for a submission under a version that was not the current one.
		if most := w.changes - w.since[id] + 1; again > most {
			w.t.Errorf("%s was evaluated again %d times after %d changes of the policy", id, again, most-1)
		}
		w.governed["reevaluated"] += max(again-w.again[id], 0)
		w.again[id] = again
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
		for _, p := range w.processes {
			if err := p.r.svc.refreshPolicies(ctx); err != nil {
				w.t.Error(err)
			}
			p.r.svc.Sweep(ctx)
			p.r.svc.Reevaluate(ctx)
			claimed, _ := p.r.svc.Claim(ctx, 100)
			for _, it := range claimed {
				_, _ = p.r.svc.Process(ctx, it)
			}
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
